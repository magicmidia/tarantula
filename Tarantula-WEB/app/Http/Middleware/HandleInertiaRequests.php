<?php

namespace App\Http\Middleware;

use App\Services\ServerApi;
use App\Support\RoleCatalog;
use Illuminate\Http\Request;
use Inertia\Middleware;
use Symfony\Component\HttpFoundation\Response;

class HandleInertiaRequests extends Middleware
{
    protected $rootView = 'app';

    private const ID_PATTERN = '/^[A-Za-z0-9._-]{1,64}$/';

    /**
     * A organização ativa fica na sessão do servidor (nunca em cookie legível pelo JS).
     * Vem da rota /organizations/{id}/... ou de ?active_organization={id|all}; o SERVER
     * continua sendo a autoridade: o valor só é exposto se estiver na lista que ele devolve.
     *
     * Limite conhecido: o ?active_organization= grava uma PREFERÊNCIA de exibição na sessão por GET (sem CSRF).
     * Não altera dado nem concede acesso (a autorização é do SERVER em cada chamada); o pior caso é a tela abrir
     * em outra organização que o usuário já tem. Só ids no formato esperado são guardados e só entram no shell
     * os que constam da lista devolvida pelo SERVER.
     */
    public function handle(Request $request, \Closure $next): Response
    {
        if ($request->hasSession() && $request->session()->has('server_token')) {
            $requested = $request->query('active_organization');
            if ($requested === 'all') {
                $request->session()->forget('active_organization_id');
            } else {
                $id = is_string($requested) ? $requested : $request->route('organizationId');
                if (is_string($id) && preg_match(self::ID_PATTERN, $id) === 1) {
                    $request->session()->put('active_organization_id', $id);
                }
            }
        }

        return parent::handle($request, $next);
    }

    public function share(Request $request): array
    {
        return [
            ...parent::share($request),
            'shell' => fn () => $this->shell($request),
            // 04-T14: resultado do relatório de problema (flash de uma visita), para o diálogo do rodapé.
            'problemReport' => fn () => $request->hasSession() ? $request->session()->get('problemReport') : null,
        ];
    }

    private function shell(Request $request): array
    {
        $shell = ['organizations' => null, 'activeOrganizationId' => null, 'instanceName' => null, 'version' => (string) config('app.version'), 'roles' => [], 'capabilities' => null,
            // DEC-139: o que o SERVER disse no login (e a tela de Segurança atualiza): decide só QUAL prova a tela pergunta (código ou senha atual); quem julga é o SERVER. Ausente vale ligado.
            'mfaEnabled' => ! $request->hasSession() || $request->session()->get('mfa_enabled') !== false];
        $token = $request->hasSession() ? $request->session()->get('server_token') : null;
        // Com a troca de senha pendente o SERVER recusa a lista (403): nada a pedir, e o seletor fica vazio.
        if (! is_string($token) || $token === '' || $request->session()->get('must_change_password') === true) {
            return $shell;
        }
        try {
            // ponytail: primeira página (50) basta para o seletor; paginar quando houver mais organizações por usuário.
            $response = app(ServerApi::class)->getOnce($token, '/api/v1/organizations?limit=50');
        } catch (\Throwable) {
            return $shell;
        }
        if (! $response->successful() || ! is_array($response->json('data'))) {
            return $shell;
        }
        $organizations = collect($response->json('data'))
            ->filter(fn ($item) => is_array($item) && is_string($item['id'] ?? null) && is_string($item['name'] ?? null))
            ->map(fn (array $item) => ['id' => $item['id'], 'name' => $item['name'], 'status' => (string) ($item['status'] ?? 'active')])
            ->values();
        $shell['organizations'] = $organizations->all();
        $shell['instanceName'] = $this->instanceName($token);
        $shell['roles'] = $this->roles($token);
        $active = $request->session()->get('active_organization_id');
        $shell['activeOrganizationId'] = $organizations->contains('id', $active) ? $active : ($organizations->count() === 1 ? $organizations->first()['id'] : null); // uma só organização: já é a ativa
        $shell['capabilities'] = $shell['activeOrganizationId'] === null ? null : $this->capabilities($response->json('data'), $shell['activeOrganizationId']);

        return $shell;
    }

    /**
     * O que o papel da pessoa permite na organização ativa (ROLE): o campo `capabilities` do item da lista do SERVER, decidido pela
     * mesma matriz que decide cada requisição. Só dica de menu: ausente ou fora da forma vira `null` (não esconde nada; o SERVER recusa).
     *
     * @return list<string>|null
     */
    private function capabilities(mixed $data, string $organizationId): ?array
    {
        foreach (is_array($data) ? $data : [] as $item) {
            if (is_array($item) && ($item['id'] ?? null) === $organizationId) {
                $list = $item['capabilities'] ?? null;

                return is_array($list) && array_is_list($list) ? array_values(array_filter($list, 'is_string')) : null;
            }
        }

        return null;
    }

    /**
     * Nomes dos papéis do catálogo do SERVER (`GET /roles`, DEC-122), só id e nome: o rótulo do papel no perfil do shell não
     * é texto fixo da WEB. Sem catálogo (falha, forma inesperada) a lista é vazia e o shell não afirma papel nenhum.
     *
     * @return list<array{id:string,name:string}>
     */
    private function roles(string $token): array
    {
        try {
            $catalog = RoleCatalog::from(app(ServerApi::class)->getOnce($token, '/api/v1/roles'));
        } catch (\Throwable) {
            return [];
        }

        return array_map(fn (array $role): array => ['id' => $role['id'], 'name' => $role['name']], $catalog['data']);
    }

    /** Nome da instância (DEC-094) só para o título da página; qualquer falha cai no padrão. */
    private function instanceName(string $token): ?string
    {
        try {
            $name = app(ServerApi::class)->getOnce($token, '/api/v1/instance')->json('instance_name');
        } catch (\Throwable) {
            return null;
        }

        return is_string($name) && $name !== '' ? $name : null;
    }
}

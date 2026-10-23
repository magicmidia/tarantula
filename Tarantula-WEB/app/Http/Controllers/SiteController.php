<?php

namespace App\Http\Controllers;

use App\Services\OrganizationAdminProbe;
use App\Services\ServerApi;
use Illuminate\Http\Client\Response as ServerResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Sites da organização (01R-T6): a WEB só adapta as chamadas (DEC-034). Nome único, redes canônicas (CIDR) e a recusa de
 * excluir um site em uso são regras do SERVER; aqui ficam a forma do que a tela envia e as mensagens.
 */
class SiteController extends Controller
{
    public function index(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $q = is_string($request->query('q')) ? trim($request->query('q')) : '';
        $query = ['limit' => 50];
        if (is_string($request->query('cursor')) && $request->query('cursor') !== '') {
            $query['cursor'] = $request->query('cursor');
        }
        if ($q !== '') {
            $query['q'] = $q;
        }
        try {
            $identity = $api->request($token)->get('/api/v1/auth/me');
            $sites = $api->request($token)->get('/api/v1/organizations/'.rawurlencode($organizationId).'/sites?'.http_build_query($query));
        } catch (\Throwable) {
            return $this->render($request, $organizationId, $q, ['serverState' => 'unavailable']);
        }
        if ($identity->unauthorized() || $sites->unauthorized()) {
            return $this->expired($request);
        }
        if ($sites->status() === 403 || $sites->status() === 404) {
            abort($sites->status());
        }
        $user = $identity->successful() ? $identity->json() : $request->session()->get('server_user');
        if ($sites->status() === 400) {
            return $this->render($request, $organizationId, $q, ['user' => $user, 'filterError' => 'A busca não é válida. Revise o texto buscado.']);
        }
        if (! $sites->successful()) {
            return $this->render($request, $organizationId, $q, ['user' => $user, 'serverState' => 'unavailable']);
        }

        return $this->render($request, $organizationId, $q, [
            'user' => $user,
            'sites' => $sites->json('data') ?? [],
            'nextCursor' => $sites->json('next_cursor'),
            // Dica de interface: quem administra vê os botões; o SERVER decide cada operação e recusa as demais com 403.
            'canManage' => OrganizationAdminProbe::isAdministrator($api, $token, $organizationId, (bool) ($user['is_global_administrator'] ?? false)),
        ]);
    }

    public function store(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate($this->rules());
        $payload = ['name' => $input['name'], 'description' => $input['description'] ?? null, 'cidrs' => $input['cidrs'] ?? []];
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['Idempotency-Key' => $input['idempotency_key']])
                ->post('/api/v1/organizations/'.rawurlencode($organizationId).'/sites', $payload);
        } catch (\Throwable) {
            return $this->uncertain('site');
        }

        return $this->finish($request, $response, $organizationId, 'Site criado no SERVER.');
    }

    public function update(Request $request, string $organizationId, string $siteId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate($this->rules() + ['revision' => ['required', 'integer', 'min:1']]);
        // SitePatch: campos omitidos ficam; `cidrs` substitui a lista inteira; a descrição se limpa por clear_fields.
        $payload = ['name' => $input['name']];
        if (($input['description'] ?? null) !== null) {
            $payload['description'] = $input['description'];
        }
        $payload['cidrs'] = $input['cidrs'] ?? [];
        if (($input['description'] ?? null) === null) {
            $payload['clear_fields'] = ['description'];
        }
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key']])
                ->patch('/api/v1/organizations/'.rawurlencode($organizationId).'/sites/'.rawurlencode($siteId), $payload);
        } catch (\Throwable) {
            return $this->uncertain('site');
        }

        return $this->finish($request, $response, $organizationId, 'Site atualizado no SERVER.');
    }

    public function destroy(Request $request, string $organizationId, string $siteId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules()]);
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key']])
                ->delete('/api/v1/organizations/'.rawurlencode($organizationId).'/sites/'.rawurlencode($siteId));
        } catch (\Throwable) {
            return $this->uncertain('site');
        }

        return $this->finish($request, $response, $organizationId, 'Site excluído no SERVER.');
    }

    /** Só a forma (DEC-034): o SERVER normaliza o nome, a descrição e as redes e decide o que é válido. */
    private function rules(): array
    {
        return [
            'name' => ['required', 'string', 'max:160'],
            'description' => ['nullable', 'string', 'max:500'],
            'cidrs' => ['nullable', 'array', 'max:100'],
            'cidrs.*' => ['string', 'max:64'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ];
    }

    private function finish(Request $request, ServerResponse $response, string $organizationId, string $success): RedirectResponse
    {
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('site');
        }
        if (! $response->successful()) {
            return back()->withErrors($this->errorFor($response));
        }

        return redirect($this->returnUrl($request, $organizationId))->with('success', $success);
    }

    /** A própria lista de origem (busca e cursor), reconstruída só com caminho e consulta, nunca com o host do Referer. */
    private function returnUrl(Request $request, string $organizationId): string
    {
        $index = '/organizations/'.rawurlencode($organizationId).'/sites';
        $parts = parse_url((string) $request->headers->get('referer'));

        if (! is_array($parts) || ($parts['host'] ?? null) !== $request->getHost() || ($parts['path'] ?? '') !== $index) {
            return $index;
        }

        return $index.(isset($parts['query']) ? '?'.$parts['query'] : '');
    }

    /** @param array<string,mixed> $props */
    private function render(Request $request, string $organizationId, string $q, array $props): Response
    {
        return Inertia::render('Sites/Index', $props + [
            'user' => $request->session()->get('server_user'),
            'organizationId' => $organizationId,
            'sites' => [],
            'nextCursor' => null,
            'filters' => ['q' => $q],
            'filterError' => null,
            'serverState' => 'ready',
            'success' => $request->session()->get('success'),
            'canManage' => false,
        ]);
    }

    /** O 400 traz `errors` (campo => código): erro do campo da tela. Sem ele, e nos demais status, mensagem geral. */
    private function errorFor(ServerResponse $response): array
    {
        if ($response->status() === 400) {
            $fields = self::serverFieldErrors($response, ['name', 'description', 'cidrs'], 'site');
            $cidrs = match ($response->json('errors.cidrs')) {
                'invalid_format' => 'Uma ou mais redes são inválidas. Use o formato 192.0.2.0/24, com o endereço de rede, sem bits de host.',
                'duplicate' => 'Há redes repetidas na lista.',
                'too_many' => 'No máximo 32 redes por site.',
                default => null,
            };
            if ($cidrs !== null) {
                $fields['cidrs'] = $cidrs;
            }
            if ($fields !== []) {
                return $fields;
            }
        }
        $code = $response->json('code');

        return match (true) {
            $response->status() === 403 => ['site' => 'Seu papel não permite administrar sites nesta organização. Só administradores da organização gerenciam sites.'],
            $response->status() === 404 => ['site' => 'Organização ou site não encontrado (o site pode ter sido excluído).'],
            $response->status() === 409 && $code === 'site_name_exists' => ['name' => 'Já existe um site com este nome nesta organização (maiúsculas e minúsculas não diferenciam).'],
            $response->status() === 409 && $code === 'site_in_use' => ['site' => 'Este site ainda está em uso: há dispositivos (inclusive excluídos que o SERVER ainda retém) ou permissões de operador ativas que o usam. Mova ou remova esses vínculos e tente de novo.'],
            $response->status() === 409 => ['site' => 'A chave de operação foi reutilizada com outros dados. Recarregue a página e tente de novo.'],
            $response->status() === 412 => ['revision' => 'O site mudou desde a leitura. Os dados foram recarregados; revise e repita a operação.'],
            in_array($response->status(), [400, 413, 422], true) => ['site' => 'O SERVER recusou os dados do site. Revise nome, descrição e redes.'],
            default => ['site' => 'O SERVER não confirmou a operação. Consulte o estado antes de tentar novamente.'],
        };
    }
}

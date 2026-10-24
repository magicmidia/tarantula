<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use App\Support\ServerPage;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Atividade (leitura da auditoria, 01R-T9/T11): a WEB só repassa os filtros e o cursor ao SERVER e mostra o que ele devolve.
 * Quem pode ler (administrador da organização e administrador global; operador e leitor não), a redação de `details`
 * e a validação dos filtros são do SERVER. Nunca há evento inventado: sem resposta válida o estado diz por quê.
 */
class AuditController extends Controller
{
    /** Filtros do SERVER, na ordem em que vão na consulta (todos opcionais). */
    private const FILTERS = ['actor_id', 'action', 'outcome', 'from_unix_seconds', 'to_unix_seconds'];

    private const PAGE_SIZE = 50;

    /** Texto do SERVER para o código curto de `errors` de cada filtro (campo => código => mensagem). */
    private const FILTER_MESSAGES = [
        'actor_id' => ['invalid_format' => 'O identificador da conta só pode ter letras, números e hífens.'],
        'action' => ['invalid_format' => 'A ação só pode ter letras minúsculas, números, ponto e sublinhado (por exemplo site.).'],
        'outcome' => ['invalid_value' => 'Escolha um dos resultados da lista.'],
        'from_unix_seconds' => ['out_of_range' => 'A data inicial está fora da faixa aceita.'],
        'to_unix_seconds' => ['out_of_range' => 'A data final está fora da faixa aceita.', 'not_after_from' => 'A data final deve ser depois da inicial.'],
        'cursor' => ['invalid_format' => 'Esta página não vale mais para os filtros atuais. Volte ao início da lista.'],
    ];

    public function organization(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        return $this->page($request, $api, $organizationId);
    }

    /** Auditoria da instalação inteira: só o administrador global lê; o SERVER responde 403 aos demais. */
    public function installation(Request $request, ServerApi $api): Response|RedirectResponse
    {
        return $this->page($request, $api, null);
    }

    private function page(Request $request, ServerApi $api, ?string $organizationId): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $filters = [];
        $query = ['limit' => self::PAGE_SIZE];
        foreach (self::FILTERS as $key) {
            $value = $request->query($key);
            $filters[$key] = is_string($value) ? trim($value) : '';
            if ($filters[$key] !== '') {
                $query[$key] = $filters[$key];
            }
        }
        $cursor = ServerPage::cursor($request->query('cursor'));
        if ($cursor !== null) {
            $query['cursor'] = $cursor;
        }
        $path = $organizationId === null ? '/api/v1/audit-events' : '/api/v1/organizations/'.rawurlencode($organizationId).'/audit-events';
        try {
            $identity = $api->request($token)->get('/api/v1/auth/me');
            $events = $api->request($token)->get($path.'?'.http_build_query($query));
        } catch (\Throwable) {
            return $this->render($request, $organizationId, $filters, ['state' => 'unavailable', 'serverState' => 'unavailable']);
        }
        if ($identity->unauthorized() || $events->unauthorized()) {
            return $this->expired($request);
        }
        // Organização que o usuário não vê é indistinguível de uma que não existe (mesma regra do SERVER).
        if ($events->status() === 404) {
            abort(404);
        }
        $user = $identity->successful() ? $identity->json() : $request->session()->get('server_user');
        if ($events->status() === 400) {
            return $this->render($request, $organizationId, $filters, ['user' => $user, 'filterErrors' => $this->filterErrors($events)]);
        }
        $result = ServerPage::from($events);

        return $this->render($request, $organizationId, $filters, [
            'user' => $user,
            'state' => $result['state'],
            'serverState' => $result['state'] === 'unavailable' ? 'unavailable' : 'ready',
            'events' => self::events($result['data']),
            'nextCursor' => $result['nextCursor'],
        ]);
    }

    /**
     * Eventos com a forma do contrato (`AuditEvent`); o que não tem a forma é descartado e o resto passa sem alteração:
     * `details` já vem redigido pelo SERVER.
     *
     * @param  list<mixed>  $data
     * @return list<array<string,mixed>>
     */
    public static function events(array $data): array
    {
        $events = [];
        foreach ($data as $item) {
            if (! is_array($item) || ! is_string($item['id'] ?? null) || ! is_string($item['action'] ?? null)
                || ! is_string($item['outcome'] ?? null) || ! is_int($item['occurred_at_unix_seconds'] ?? null)) {
                continue;
            }
            $events[] = [
                'id' => $item['id'],
                'organization_id' => is_string($item['organization_id'] ?? null) ? $item['organization_id'] : null,
                'actor_user_id' => is_string($item['actor_user_id'] ?? null) ? $item['actor_user_id'] : null,
                'action' => $item['action'],
                'outcome' => $item['outcome'],
                'correlation_id' => is_string($item['correlation_id'] ?? null) ? $item['correlation_id'] : '',
                'occurred_at_unix_seconds' => $item['occurred_at_unix_seconds'],
                'details' => is_array($item['details'] ?? null) ? $item['details'] : [],
            ];
        }

        return $events;
    }

    /** @return array<string,string> campo do filtro => mensagem */
    private function filterErrors(\Illuminate\Http\Client\Response $response): array
    {
        $errors = $response->json('errors');
        $result = [];
        foreach (is_array($errors) ? $errors : [] as $field => $code) {
            if (is_string($field) && is_string($code) && isset(self::FILTER_MESSAGES[$field])) {
                $result[$field] = self::FILTER_MESSAGES[$field][$code] ?? 'Valor inválido.';
            }
        }

        return $result === [] ? ['filters' => 'O SERVER não aceitou os filtros. Revise-os e tente de novo.'] : $result;
    }

    /** @param array<string,mixed> $props */
    private function render(Request $request, ?string $organizationId, array $filters, array $props): Response
    {
        return Inertia::render('Activity/Index', $props + [
            'user' => $request->session()->get('server_user'),
            'scope' => $organizationId === null ? 'installation' : 'organization',
            'organizationId' => $organizationId,
            'state' => 'ready',
            'serverState' => 'ready',
            'events' => [],
            'nextCursor' => null,
            'filters' => $filters,
            'filterErrors' => [],
        ]);
    }
}

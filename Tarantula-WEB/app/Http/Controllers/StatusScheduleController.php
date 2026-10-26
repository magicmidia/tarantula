<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use Illuminate\Http\Client\Response as ServerReply;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

class StatusScheduleController extends Controller
{
    private const PAGE_SIZE = 100;

    /** Teto declarado de páginas de agendas por carregamento (10 x 100); acima disso a tela avisa que truncou. */
    private const MAX_PAGES = 10;

    public function index(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $assetQuery = is_string($request->query('asset_q')) ? trim($request->query('asset_q')) : '';
        $base = '/api/v1/organizations/'.rawurlencode($organizationId);
        try {
            $identity = $api->request($token)->get('/api/v1/auth/me');
            $agents = $api->request($token)->get($base.'/status-agents?limit='.self::PAGE_SIZE);
            $schedules = $api->request($token)->get($base.'/status-schedules?limit='.self::PAGE_SIZE);
            $assets = $api->request($token)->get($base.'/assets?'.http_build_query(array_filter([
                'limit' => 100,
                'q' => $assetQuery,
            ], fn ($value): bool => $value !== '')));
        } catch (\Throwable) {
            return $this->unavailable($request, $organizationId, $assetQuery);
        }
        if ($identity->unauthorized() || $agents->unauthorized() || $schedules->unauthorized() || $assets->unauthorized()) {
            return $this->expired($request);
        }
        foreach ([$agents, $schedules, $assets] as $response) {
            if ($response->status() === 403 || $response->status() === 404) {
                abort($response->status());
            }
        }
        if (! $identity->successful() || ! $agents->successful() || ! $schedules->successful() || ! $assets->successful()) {
            return $this->unavailable($request, $organizationId, $assetQuery, $identity->successful() ? $identity->json() : null);
        }

        // Nunca descartar next_cursor: segue as páginas até o teto e, se ainda sobrar, avisa na tela.
        try {
            $schedulePages = $this->followPages($api, $token, $base.'/status-schedules', $schedules);
            $agentPages = $this->followPages($api, $token, $base.'/status-agents', $agents);
        } catch (\Throwable) {
            return $this->unavailable($request, $organizationId, $assetQuery, $identity->json());
        }
        if ($schedulePages === 'expired' || $agentPages === 'expired') {
            return $this->expired($request);
        }
        if ($schedulePages === null || $agentPages === null) {
            return $this->unavailable($request, $organizationId, $assetQuery, $identity->json());
        }
        [$items, $next] = $schedulePages;
        [$agentItems, $agentNext] = $agentPages;

        $request->session()->put('server_user', $identity->json());

        return Inertia::render('StatusSchedules/Index', [
            'user' => $identity->json(),
            'organizationId' => $organizationId,
            'agents' => $agentItems,
            'agentsTruncated' => is_string($agentNext) && $agentNext !== '',
            'schedules' => $items,
            'schedulesTruncated' => is_string($next) && $next !== '',
            'assets' => $assets->json('data') ?? [],
            'assetQuery' => $assetQuery,
            'assetNextCursor' => $assets->json('next_cursor'),
            'serverState' => 'ready',
            'success' => $request->session()->get('success'),
        ]);
    }

    /**
     * Segue `next_cursor` de uma lista do SERVER até o teto de páginas.
     *
     * @return array{0: array<int, mixed>, 1: mixed}|'expired'|null itens e cursor restante; null se uma página falhou
     */
    private function followPages(ServerApi $api, string $token, string $path, ServerReply $first): array|string|null
    {
        $items = $first->json('data') ?? [];
        $next = $first->json('next_cursor');
        for ($page = 1; is_string($next) && $next !== '' && $page < self::MAX_PAGES; $page++) {
            $more = $api->request($token)->get($path.'?'.http_build_query(['limit' => self::PAGE_SIZE, 'cursor' => $next]));
            if ($more->unauthorized()) {
                return 'expired';
            }
            if (! $more->successful()) {
                return null;
            }
            $items = [...$items, ...($more->json('data') ?? [])];
            $next = $more->json('next_cursor');
        }

        return [$items, $next];
    }

    public function store(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $input = $this->validatedSchedule($request);
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['Idempotency-Key' => $input['idempotency_key']])
                ->post('/api/v1/organizations/'.rawurlencode($organizationId).'/status-schedules', $this->payload($input));
        } catch (\Throwable) {
            return $this->uncertain('schedule');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('schedule');
        }
        if (! $response->successful()) {
            return back()->withErrors($this->errorFor($response));
        }

        return redirect()->route('organizations.status-schedules.index', $organizationId)->with('success', 'Agenda gravada no SERVER.');
    }

    public function update(Request $request, string $organizationId, string $scheduleId, ServerApi $api): RedirectResponse
    {
        $input = $this->validatedSchedule($request) + $request->validate([
            'revision' => ['required', 'integer', 'min:1'],
        ]);
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders([
                    'If-Match' => '"'.$input['revision'].'"',
                    'Idempotency-Key' => $input['idempotency_key'],
                ])
                ->patch('/api/v1/organizations/'.rawurlencode($organizationId).'/status-schedules/'.rawurlencode($scheduleId), $this->payload($input));
        } catch (\Throwable) {
            return $this->uncertain('schedule');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('schedule');
        }
        if (! $response->successful()) {
            return back()->withErrors($this->errorFor($response));
        }

        return redirect()->route('organizations.status-schedules.index', $organizationId)->with('success', 'Agenda atualizada no SERVER.');
    }

    public function destroy(Request $request, string $organizationId, string $scheduleId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders([
                    'If-Match' => '"'.$input['revision'].'"',
                    'Idempotency-Key' => $input['idempotency_key'],
                ])
                ->delete('/api/v1/organizations/'.rawurlencode($organizationId).'/status-schedules/'.rawurlencode($scheduleId));
        } catch (\Throwable) {
            return $this->uncertain('schedule', sameKey: false);
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('schedule', sameKey: false);
        }
        if (! $response->successful()) {
            return back()->withErrors($this->errorFor($response));
        }

        return redirect()->route('organizations.status-schedules.index', $organizationId)->with('success', 'Revogação confirmada pelo SERVER.');
    }

    /**
     * Só o formato de transporte (DEC-034): números inteiros e textos limitados. Faixas de porta, intervalo e
     * timeout e a ordem das datas são política do SERVER, que responde 400 e a tela mostra.
     */
    private function validatedSchedule(Request $request): array
    {
        return $request->validate([
            'agent_instance_id' => ['required', 'string', 'max:64'],
            'asset_id' => ['required', 'string', 'max:64'],
            'port' => ['required', 'integer'],
            'interval_seconds' => ['required', 'integer'],
            'next_due_at_unix_seconds' => ['required', 'integer'],
            'expires_at_unix_seconds' => ['required', 'integer'],
            'timeout_millis' => ['required', 'integer'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
    }

    private function payload(array $input): array
    {
        return [
            'agent_instance_id' => $input['agent_instance_id'],
            'asset_id' => $input['asset_id'],
            'port' => (int) $input['port'],
            'interval_seconds' => (int) $input['interval_seconds'],
            'next_due_at_unix_seconds' => (int) $input['next_due_at_unix_seconds'],
            'expires_at_unix_seconds' => (int) $input['expires_at_unix_seconds'],
            'timeout_millis' => (int) $input['timeout_millis'],
        ];
    }

    /** O 400 traz `errors` (campo => código): erro do campo da tela. Sem ele, e nos demais status, mensagem geral. */
    private function errorFor(ServerReply $response): array
    {
        if ($response->status() === 400) {
            $fields = self::serverFieldErrors($response, ['agent_instance_id', 'asset_id', 'port', 'interval_seconds', 'next_due_at_unix_seconds',
                'expires_at_unix_seconds', 'timeout_millis'], 'schedule');
            if ($fields !== []) {
                return $fields;
            }
        }

        return ['schedule' => $this->errorMessage($response->status())];
    }

    private function errorMessage(int $status): string
    {
        return match ($status) {
            400, 422 => 'O SERVER recusou os dados da agenda. Revise porta, intervalo, timeout e as datas de primeira verificação e expiração.',
            403 => 'Seu papel não permite administrar agendas nesta organização.',
            404 => 'Organização, ativo, agente ou agenda não encontrado.',
            409 => 'A chave de operação foi reutilizada com outros dados.',
            412 => 'A agenda mudou desde a leitura. Atualize a lista antes de tentar novamente.',
            default => 'O SERVER não confirmou a operação. Tente novamente após verificar o estado.',
        };
    }

    private function unavailable(Request $request, string $organizationId, string $assetQuery, ?array $user = null): Response
    {
        return Inertia::render('StatusSchedules/Index', [
            'user' => $user ?? $request->session()->get('server_user'),
            'organizationId' => $organizationId,
            'agents' => [],
            'agentsTruncated' => false,
            'schedules' => [],
            'schedulesTruncated' => false,
            'assets' => [],
            'assetQuery' => $assetQuery,
            'assetNextCursor' => null,
            'serverState' => 'unavailable',
            'success' => $request->session()->get('success'),
        ]);
    }
}

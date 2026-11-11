<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use App\Support\OpsRead;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response as HttpResponse;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Logs do AGENT (04-T11/T14). O log é estruturado e já sanitizado pelo AGENT e pelo SERVER (código estável, componente, campos curtos);
 * a WEB só consulta. "Ao vivo" é polling do navegador por esta rota (`after` = o `cursor` devolvido), que repassa a posição sem tocar no
 * resto. Quem lê é decisão do SERVER (`agent_log.read`: leitor recebe 403, mostrado como "sem permissão"). Contador de entradas
 * descartadas/expulsas é mostrado, nunca omitido.
 */
class AgentLogController extends Controller
{
    private const LEVELS = ['error', 'warn', 'info'];

    private const COMPONENTS = ['session', 'collector', 'scheduler', 'vault', 'storage', 'time', 'package', 'change'];

    private const PERIODS = ['1h' => 3600, '24h' => 86400, '7d' => 604800];

    private const ENTRY = ['id' => 's', 'received_at_unix_seconds' => 'i', 'observed_at_unix_seconds' => '?i', 'level' => 's', 'component' => 's', 'code' => 's', 'fields' => '?a'];

    private const COUNTERS = ['stored' => 'i', 'dropped' => 'i', 'rejected_batches' => 'i', 'evicted' => 'i', 'last_batch_at_unix_seconds' => '?i'];

    public function index(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $user = $request->session()->get('server_user');
        $base = '/api/v1/organizations/'.rawurlencode($organizationId);

        $agentsRead = $this->agents($api, $token, $base);
        if ($agentsRead['state'] === 'expired') {
            return $this->expired($request);
        }
        if ($agentsRead['state'] === 'not_found') {
            abort(404);
        }
        $agentList = $agentsRead['data'];
        $agents = $agentsRead['state'] === 'ready' ? $agentList : null;

        // Só lê o log de um AGENT escolhido (cada leitura é auditada pelo SERVER). O id hex pedido vale como veio, mesmo fora da primeira página
        // de 100 AGENTs: o SERVER decide (404 se não é desta organização); nunca se troca em silêncio por outro AGENT.
        $asked = $request->query('agent');
        $selected = is_string($asked) && preg_match('/^[0-9a-fA-F]{32}$/D', $asked) === 1 ? $asked : null;
        $filters = $this->filters($request);
        $logs = ['state' => $agents === null ? $agentsRead['state'] : 'idle', 'data' => [], 'cursor' => null, 'nextCursor' => null, 'counters' => null, 'retryAfter' => null];
        if ($selected !== null) {
            $query = ['limit' => 100, 'since' => time() - self::PERIODS[$filters['period']]] + array_filter(['level' => $filters['level'], 'component' => $filters['component'], 'code' => $filters['code']], fn ($v) => $v !== null);
            $after = OpsRead::cursor($request->query('after'));
            if ($after !== null) {
                $query['after'] = $after;
            }
            $logs = $this->page(OpsRead::get($api, $token, $base.'/agents/'.$selected.'/logs?'.http_build_query($query)));
            if ($logs['state'] === 'expired') {
                return $this->expired($request);
            }
        }

        return Inertia::render('Alerts/Logs', [
            'user' => $user, 'serverState' => 'ready', 'organizationId' => $organizationId, 'caps' => OpsRead::caps($api, $token, $organizationId, is_array($user) ? $user : null),
            'agents' => ['state' => $agentsRead['state'], 'data' => $agentList], 'selected' => $selected, 'filters' => $filters, 'logs' => $logs,
            'reports' => $this->reports($api, $token, $base), 'error' => $request->session()->get('logDownloadError'),
        ]);
    }

    /**
     * Lista de AGENTs (JSON) para o diálogo do relatório de problema, com a dica de capacidade (`canReport`: administrador ou operador; quem só
     * lê vê o diálogo explicando, e o SERVER recusa de qualquer forma).
     */
    public function agentList(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $token = (string) $request->session()->get('server_token');
        $user = $request->session()->get('server_user');
        $read = $this->agents($api, $token, '/api/v1/organizations/'.rawurlencode($organizationId));
        $canReport = $read['state'] === 'expired' ? false : OpsRead::caps($api, $token, $organizationId, is_array($user) ? $user : null)['operate'];

        return response()->json(['state' => $read['state'], 'data' => $read['data'], 'canReport' => $canReport], $read['state'] === 'expired' ? 401 : 200)->header('Cache-Control', 'no-store');
    }

    /** @return array{state:string,data:list<array{id:string,label:?string,binding_status:string,presence:?string}>} */
    private function agents(ServerApi $api, string $token, string $base): array
    {
        $read = OpsRead::get($api, $token, $base.'/agents?limit=100');
        $rows = $read['state'] === 'ready' ? OpsRead::rows($read['json']['data'] ?? null, ['id' => 's', 'label' => '?s', 'binding_status' => 's', 'presence' => '?a']) : null;
        if ($read['state'] === 'ready' && $rows === null) {
            $read['state'] = 'unavailable';
        }
        $rows = array_values(array_filter($rows ?? [], fn (array $a): bool => preg_match('/^[0-9a-fA-F]{32}$/D', $a['id']) === 1));

        return ['state' => $read['state'], 'data' => array_map(fn (array $a): array => ['id' => $a['id'], 'label' => $a['label'], 'binding_status' => $a['binding_status'],
            'presence' => is_array($a['presence']) && is_string($a['presence']['state'] ?? null) ? $a['presence']['state'] : null], $rows)];
    }

    /** Polling do "ao vivo" (JSON): uma consulta por vez; a página só chama de novo depois da resposta. */
    public function poll(Request $request, string $organizationId, string $agentId, ServerApi $api): JsonResponse
    {
        $token = (string) $request->session()->get('server_token');
        $filters = $this->filters($request);
        $after = OpsRead::cursor($request->query('after'));
        $since = $request->query('since');
        // Sem posição (a página inicial veio vazia), o "ao vivo" começa do instante em que foi ligado, nunca do começo do log.
        $since = $after === null && is_string($since) && ctype_digit($since) && (int) $since <= 4102444800 ? (int) $since : null;
        $query = ['limit' => 200] + array_filter(['level' => $filters['level'], 'component' => $filters['component'], 'code' => $filters['code'], 'after' => $after, 'since' => $since], fn ($v) => $v !== null);
        $page = $this->page(OpsRead::get($api, $token, '/api/v1/organizations/'.rawurlencode($organizationId).'/agents/'.$agentId.'/logs?'.http_build_query($query)));

        return response()->json($page, $page['state'] === 'expired' ? 401 : 200)->header('Cache-Control', 'no-store');
    }

    /** NDJSON do SERVER (até 7 dias e 10 MiB; acima disso o SERVER recusa com 413 e nada é cortado em silêncio). */
    public function download(Request $request, string $organizationId, string $agentId, ServerApi $api): HttpResponse|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $filters = $this->filters($request);
        $query = ['since' => time() - self::PERIODS[$filters['period']]] + array_filter(['level' => $filters['level'], 'component' => $filters['component'], 'code' => $filters['code']], fn ($v) => $v !== null);
        try {
            $response = $api->request($token, slow: true)->get('/api/v1/organizations/'.rawurlencode($organizationId).'/agents/'.$agentId.'/logs/download?'.http_build_query($query));
        } catch (\Throwable) {
            return back()->with('logDownloadError', 'Não foi possível baixar o log: o SERVER não respondeu. Nada foi baixado.');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if (! $response->successful()) {
            return back()->with('logDownloadError', match ($response->status()) {
                413 => 'O log passa do limite de download (7 dias ou 10 MiB). Escolha um período menor: nada foi cortado em silêncio.',
                403 => 'Sua conta não pode ler o log deste AGENT.',
                404 => 'AGENT ou organização não encontrado.',
                default => $response->serverError() ? 'O SERVER não conseguiu entregar o log agora. Tente de novo; nada foi baixado.' : 'O SERVER recusou o download do log.',
            });
        }

        return response($response->body(), 200, [
            'Content-Type' => 'application/x-ndjson', 'Content-Disposition' => 'attachment; filename="agent-'.$agentId.'-logs.ndjson"',
            'Cache-Control' => 'no-store', 'X-Content-Type-Options' => 'nosniff',
        ]);
    }

    /** @return array{level:?string,component:?string,code:?string,period:string} */
    private function filters(Request $request): array
    {
        $code = $request->query('code');
        $period = $request->query('period');

        return [
            'level' => OpsRead::oneOf($request->query('level'), self::LEVELS), 'component' => OpsRead::oneOf($request->query('component'), self::COMPONENTS),
            'code' => is_string($code) && preg_match('/^[A-Za-z0-9_.-]{1,48}$/D', $code) === 1 ? $code : null,
            'period' => is_string($period) && isset(self::PERIODS[$period]) ? $period : '1h',
        ];
    }

    /**
     * @param  array<string,mixed>  $read
     * @return array{state:string,data:list<array<string,mixed>>,cursor:?string,nextCursor:?string,counters:?array<string,mixed>,retryAfter:?int}
     */
    private function page(array $read): array
    {
        $empty = ['state' => $read['state'], 'data' => [], 'cursor' => null, 'nextCursor' => null, 'counters' => null, 'retryAfter' => $read['retryAfter']];
        if ($read['state'] !== 'ready') {
            return $empty;
        }
        $rows = OpsRead::rows($read['json']['data'] ?? null, self::ENTRY);
        $counters = OpsRead::pick($read['json']['counters'] ?? null, self::COUNTERS);
        if ($rows === null || $counters === null) {
            return ['state' => 'unavailable'] + $empty;
        }
        $cursor = $read['json']['cursor'] ?? null;
        $next = $read['json']['next_cursor'] ?? null;

        return ['state' => 'ready', 'data' => array_map(function (array $row): array {
            $fields = [];
            foreach (is_array($row['fields']) ? array_slice($row['fields'], 0, 8, true) : [] as $key => $value) {
                if (is_string($key) && is_string($value)) {
                    $fields[mb_substr($key, 0, 32)] = mb_substr($value, 0, 64);
                }
            }

            return ['fields' => (object) $fields] + $row;
        }, $rows), 'cursor' => is_string($cursor) && $cursor !== '' ? $cursor : null, 'nextCursor' => is_string($next) && $next !== '' ? $next : null,
            'counters' => $counters, 'retryAfter' => null];
    }

    /** @return array{state:string,data:list<array<string,mixed>>} */
    private function reports(ServerApi $api, string $token, string $base): array
    {
        $read = OpsRead::get($api, $token, $base.'/problem-reports?limit=20');
        $rows = $read['state'] === 'ready' ? OpsRead::rows($read['json']['data'] ?? null, ['id' => 's', 'state' => 's', 'created_at_unix_seconds' => 'i', 'expires_at_unix_seconds' => 'i', 'size_bytes' => 'i', 'agent_id' => '?s', 'mine' => 'b']) : null;

        return $rows === null ? ['state' => $read['state'] === 'ready' ? 'unavailable' : $read['state'], 'data' => []] : ['state' => 'ready', 'data' => $rows];
    }
}

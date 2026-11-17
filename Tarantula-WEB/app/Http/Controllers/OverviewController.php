<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use App\Support\ComplianceShapes;
use App\Support\CredentialList;
use App\Support\OpsRead;
use App\Support\ServerPage;
use Illuminate\Http\Client\Response as HttpResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Visão geral (DEC-092/093). A WEB só repassa os agregados do SERVER (`assets/summary`) e soma os de
 * várias organizações; a soma é apresentação, a autorização e a contagem continuam no SERVER.
 * Resposta malformada ou ausente nunca vira zero: vira erro.
 */
class OverviewController extends Controller
{
    private const STATUS = ['planned', 'active', 'maintenance', 'decommissioning', 'decommissioned'];

    private const OBSERVED = ['unknown', 'reachable', 'unreachable', 'degraded', 'auth_failed', 'collection_failed'];

    private const TOP_VENDORS = 8;

    public function index(Request $request, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        try {
            $identity = $api->request($token)->get('/api/v1/auth/me');
            $listing = $api->getOnce($token, '/api/v1/organizations?limit=50');
            if ($identity->unauthorized() || $listing->unauthorized()) {
                return $this->expired($request);
            }
            if (! $identity->successful() || ! $listing->successful() || ! is_array($listing->json('data'))) {
                return $this->render($request, null, 'unavailable');
            }
            $user = $identity->json();
            $request->session()->put('server_user', $user);
            $organizations = collect($listing->json('data'))
                ->filter(fn ($item) => is_array($item) && is_string($item['id'] ?? null) && is_string($item['name'] ?? null))
                ->values();
            $truncated = is_string($listing->json('next_cursor')) && $listing->json('next_cursor') !== '';

            // Mesma regra do seletor da barra: só vale a organização que o SERVER lista; quem não é administrador global não tem "Todas".
            $selected = $organizations->firstWhere('id', $request->session()->get('active_organization_id'))
                ?? ((($user['is_global_administrator'] ?? false) === true && $organizations->count() !== 1) ? null : $organizations->first()); // uma só organização: já é a ativa
            if ($selected === null && ! (($user['is_global_administrator'] ?? false) === true)) {
                return $this->render($request, ['kind' => 'none'], null, user: $user);
            }

            $targets = $selected ? [$selected] : $organizations->all();
            $responses = count($targets) === 1
                ? [$targets[0]['id'] => $api->request($token)->get($this->summaryPath($targets[0]['id']))]
                : $api->getMany($token, collect($targets)->mapWithKeys(fn ($o) => [$o['id'] => $this->summaryPath($o['id'])])->all());
        } catch (\Throwable) {
            return $this->render($request, null, 'unavailable');
        }

        $summaries = [];
        $statuses = [];
        foreach ($targets as $organization) {
            $response = $responses[$organization['id']] ?? null;
            if ($response instanceof HttpResponse && $response->unauthorized()) {
                return $this->expired($request);
            }
            $summary = $response instanceof HttpResponse && $response->successful() ? $this->parse($response->json()) : null;
            if ($summary !== null) {
                $summaries[] = $summary;
            }
            $statuses[] = $response instanceof HttpResponse ? $response->status() : 0;
        }

        $scope = $selected
            ? ['kind' => 'organization', 'organization' => ['id' => $selected['id'], 'name' => $selected['name']]]
            : ['kind' => 'all', 'listed' => count($targets), 'included' => count($summaries), 'failed' => count($targets) - count($summaries), 'truncated' => $truncated];
        if (count($targets) > 0 && $summaries === []) {
            $problem = $selected ? match ($statuses[0]) {
                403 => 'forbidden',
                404 => 'not_found',
                default => 'unavailable',
            } : 'unavailable';

            return $this->render($request, $scope, $problem, user: $user);
        }

        $activity = $this->activity($request, $api, $token, $user, $selected);
        $operational = $selected ? $this->operational($request, $api, $token, $user, $selected['id']) : null;
        if ($activity['state'] === 'expired' || ($operational['expired'] ?? false)) {
            return $this->expired($request);
        }
        unset($operational['expired']);

        return $this->render($request, $scope, null, $this->merge($summaries), $selected ? [] : $organizations->all(), $truncated ? $listing->json('next_cursor') : null, $user, $activity, $operational);
    }

    /** Janela do cartão de coletas e teto declarado de páginas lidas (3 x 100 pedidos, do mais novo ao mais velho). */
    private const WINDOW_SECONDS = 86400;

    private const JOB_PAGES = 3;

    private const SOON_SECONDS = 604800; // credenciais que vencem em até 7 dias (o mesmo limiar de lib/credentials.ts)

    /**
     * Coletas, AGENTs, validade das credenciais, retenção, conformidade, alertas críticos e mudanças de configuração da organização
     * escolhida (03-T21, OVR), como o SERVER os entrega: cada
     * cartão tem o seu estado (`ready`, `forbidden`, `unavailable`) e nunca vira zero por falha. Só uma organização: as
     * leituras são por organização e a do administrador global sem vínculo fica na auditoria (DEC-105), então para ele só
     * acontecem a pedido (`?activity=1`, o mesmo botão da atividade recente).
     *
     * @return array<string,mixed>
     */
    private function operational(Request $request, ServerApi $api, string $token, array $user, string $organizationId): array
    {
        $empty = ['state' => 'ready', 'jobs' => null, 'agents' => null, 'credentials' => null, 'retention' => null, 'compliance' => null, 'alerts' => null, 'changes' => null];
        if (($user['is_global_administrator'] ?? false) === true && $request->query('activity') !== '1') {
            return ['state' => 'not_loaded'] + $empty;
        }
        $base = '/api/v1/organizations/'.rawurlencode($organizationId);
        $down = ['state' => 'unavailable'];
        try {
            $first = $api->getMany($token, [
                'jobs' => $base.'/collections?limit=100', 'agents' => $base.'/agents?limit=100', 'retention' => $base.'/retention-policy',
                'compliance' => $base.'/compliance/summary?days=1', 'alerts' => $base.'/alerts?state=open&severity=critical&limit=3', 'changes' => $base.'/changes?limit=100',
            ]);
            $credentials = CredentialList::load($api, $token, $organizationId, maxPages: 2);
            $jobs = $this->windowedPages($api, $token, $base.'/collections', $first['jobs'] ?? null, $this->collectionItems(...));
            $changes = $this->windowedPages($api, $token, $base.'/changes', $first['changes'] ?? null, $this->changeItems(...));
        } catch (\Throwable) {
            return ['state' => 'ready', 'jobs' => $down, 'agents' => $down, 'credentials' => $down, 'retention' => $down, 'compliance' => $down, 'alerts' => $down, 'changes' => $down];
        }
        foreach ([$first['jobs'] ?? null, $first['agents'] ?? null, $first['retention'] ?? null, $first['compliance'] ?? null, $first['alerts'] ?? null, $first['changes'] ?? null] as $response) {
            if ($response instanceof HttpResponse && $response->unauthorized()) {
                return ['expired' => true] + $empty;
            }
        }
        if ($jobs === 'expired' || $changes === 'expired' || $credentials['status'] === 'expired') {
            return ['expired' => true] + $empty;
        }

        return [
            'state' => 'ready',
            'jobs' => $jobs,
            'agents' => $this->agents($first['agents'] ?? null),
            'credentials' => $this->credentialSummary($credentials),
            'retention' => $this->retention($first['retention'] ?? null),
            'compliance' => $this->compliance($first['compliance'] ?? null),
            'alerts' => $this->alerts($first['alerts'] ?? null),
            'changes' => $changes,
        ];
    }

    /**
     * Lista do mais novo ao mais velho com `created_at_unix_seconds`: segue as páginas só enquanto o último item lido ainda está dentro
     * da janela; o teto é declarado em `truncated`.
     *
     * @param  callable(list<mixed>):list<array<string,mixed>>  $shape
     * @return array<string,mixed>|string 'expired' quando a sessão acabou
     */
    private function windowedPages(ServerApi $api, string $token, string $path, mixed $first, callable $shape): array|string
    {
        $page = ServerPage::from($first);
        if ($page['state'] !== 'ready') {
            return ['state' => $page['state']];
        }
        $items = $shape($page['data']);
        $next = $page['nextCursor'];
        $limit = now()->timestamp - self::WINDOW_SECONDS;
        for ($pages = 1; $next !== null && $items !== [] && end($items)['created_at_unix_seconds'] >= $limit && $pages < self::JOB_PAGES; $pages++) {
            $more = $api->request($token)->get($path.'?'.http_build_query(['limit' => 100, 'cursor' => $next]));
            if ($more->unauthorized()) {
                return 'expired';
            }
            $parsed = ServerPage::from($more);
            if ($parsed['state'] !== 'ready') {
                return ['state' => 'unavailable'];
            }
            $items = [...$items, ...$shape($parsed['data'])];
            $next = $parsed['nextCursor'];
        }

        return ['state' => 'ready', 'items' => $items, 'truncated' => $next !== null && $items !== [] && end($items)['created_at_unix_seconds'] >= $limit];
    }

    /**
     * Mudanças de configuração (`GET changes`, `change.read`) só com os campos que a tela usa: o motivo (texto livre do operador), os
     * passos e as evidências nunca saem do PHP. Item fora da forma do contrato é descartado, nunca contado.
     *
     * @return list<array<string,mixed>>
     */
    private function changeItems(array $data): array
    {
        $states = ['requested', 'authorized', 'prepared', 'started', 'verifying', 'completed', 'failed', 'uncertain', 'cancelled'];
        $items = [];
        foreach ($data as $item) {
            if (! is_array($item) || ! is_string($item['id'] ?? null) || ! is_string($item['asset_id'] ?? null) || ! is_int($item['created_at_unix_seconds'] ?? null)
                || ! in_array($item['state'] ?? null, $states, true) || ! in_array($item['origin'] ?? null, ['manual', 'approval', 'automatic'], true)) {
                continue;
            }
            $items[] = ['id' => $item['id'], 'asset_id' => $item['asset_id'], 'origin' => $item['origin'], 'state' => $item['state'],
                'requested_by' => is_string($item['requested_by'] ?? null) ? $item['requested_by'] : null, 'created_at_unix_seconds' => $item['created_at_unix_seconds']];
        }

        return $items;
    }

    /**
     * Totais da conformidade como o SERVER os calculou (o percentual é dele); fora da forma do contrato, indisponível: nunca 0%.
     *
     * @return array<string,mixed>
     */
    private function compliance(mixed $response): array
    {
        if ($response instanceof HttpResponse && $response->status() === 403) {
            return ['state' => 'forbidden'];
        }
        $summary = $response instanceof HttpResponse && $response->successful() ? ComplianceShapes::summary($response->json()) : null;
        $totals = is_array($summary) ? ($summary['totals'] ?? null) : null;

        return is_array($totals) ? ['state' => 'ready', 'totals' => $totals] : ['state' => 'unavailable'];
    }

    /**
     * Alertas críticos abertos e total de abertos (`counts` é da organização inteira, não da página) e os 3 primeiros críticos
     * (tipo e assunto, sem `detail`).
     *
     * @return array<string,mixed>
     */
    private function alerts(mixed $response): array
    {
        if ($response instanceof HttpResponse && $response->status() === 403) {
            return ['state' => 'forbidden'];
        }
        $json = $response instanceof HttpResponse && $response->successful() ? $response->json() : null;
        $open = is_array($json) ? OpsRead::pick($json['counts']['open'] ?? null, ['critical' => 'i', 'total' => 'i']) : null;
        $first = [];
        foreach (is_array($json) && is_array($json['data'] ?? null) ? $json['data'] : [] as $alert) {
            $picked = is_array($alert) ? OpsRead::pick($alert, ['id' => 's', 'type' => 's', 'subject' => 'a']) : null;
            $subject = $picked === null ? null : OpsRead::pick($picked['subject'], ['kind' => 's', 'id' => 's', 'hostname' => '?s']);
            if ($picked === null || $subject === null) {
                return ['state' => 'unavailable'];
            }
            $first[] = ['id' => $picked['id'], 'type' => $picked['type'], 'subject' => $subject];
        }

        return $open === null ? ['state' => 'unavailable'] : ['state' => 'ready', 'open_critical' => $open['critical'], 'open_total' => $open['total'], 'first' => $first];
    }

    /**
     * Pedidos de coleta com a forma do contrato (CollectionListItem); o que não tiver a forma é descartado, nunca vira zero.
     *
     * @return list<array<string,mixed>>
     */
    private function collectionItems(array $data): array
    {
        $states = ['accepted', 'dispatched', 'running', 'completed', 'failed', 'uncertain', 'cancelled'];
        $items = [];
        foreach ($data as $item) {
            if (! is_array($item) || ! is_string($item['id'] ?? null) || ! is_int($item['created_at_unix_seconds'] ?? null) || ! is_array($item['counts'] ?? null)) {
                continue;
            }
            $counts = [];
            foreach ($states as $state) {
                if (! is_int($item['counts'][$state] ?? null) || $item['counts'][$state] < 0) {
                    continue 2;
                }
                $counts[$state] = $item['counts'][$state];
            }
            $items[] = ['id' => $item['id'], 'mode' => ($item['mode'] ?? '') === 'batch' ? 'batch' : 'asset', 'asset_count' => is_int($item['asset_count'] ?? null) ? $item['asset_count'] : 0,
                'created_at_unix_seconds' => $item['created_at_unix_seconds'], 'counts' => $counts];
        }

        return $items;
    }

    /** @return array<string,mixed> */
    private function agents(mixed $response): array
    {
        $page = ServerPage::from($response);
        if ($page['state'] !== 'ready') {
            return ['state' => $page['state']];
        }
        $items = [];
        foreach ($page['data'] as $agent) {
            $presence = is_array($agent) ? ($agent['presence'] ?? null) : null;
            if (! is_array($agent) || ! is_string($agent['id'] ?? null) || ! is_array($presence) || ! in_array($presence['state'] ?? null, ['online', 'delayed', 'offline'], true)
                || ! in_array($agent['binding_status'] ?? null, ['active', 'revoked', 'suspended'], true) || ! in_array($agent['identity_status'] ?? null, ['active', 'revoked'], true)) {
                continue;
            }
            $reported = is_array($agent['reported'] ?? null) ? $agent['reported'] : [];
            $storage = is_array($agent['storage'] ?? null) ? $agent['storage'] : null;
            $items[] = [
                'id' => $agent['id'], 'label' => is_string($agent['label'] ?? null) ? $agent['label'] : null,
                'binding_status' => $agent['binding_status'], 'identity_status' => $agent['identity_status'],
                'presence' => ['state' => $presence['state'], 'last_seen_at_unix_seconds' => is_int($presence['last_seen_at_unix_seconds'] ?? null) ? $presence['last_seen_at_unix_seconds'] : null],
                'reported' => ['version' => is_string($reported['version'] ?? null) ? $reported['version'] : null, 'platform' => is_string($reported['platform'] ?? null) ? $reported['platform'] : null],
                // O que o AGENT relatou do volume (REQ-019): vocabulário fechado; qualquer outra forma é "nunca relatou".
                'storage' => $storage !== null && in_array($storage['level'] ?? null, ['ok', 'low', 'full'], true) && is_int($storage['free_mib'] ?? null)
                    && is_bool($storage['collection_paused'] ?? null) && is_int($storage['reported_at_unix_seconds'] ?? null)
                    ? ['level' => $storage['level'], 'free_mib' => $storage['free_mib'], 'collection_paused' => $storage['collection_paused'], 'reported_at_unix_seconds' => $storage['reported_at_unix_seconds']]
                    : null,
            ];
        }

        return ['state' => 'ready', 'items' => $items, 'truncated' => $page['nextCursor'] !== null];
    }

    /**
     * Quantas credenciais expiraram ou vencem em 7 dias (só administradores leem: operador e leitor recebem 403) e as 3 que
     * vencem primeiro, com o nome. Sem segredo: a API nem o devolve.
     *
     * @param  array{status:string,data:list<array<string,mixed>>,truncated:bool}  $list
     * @return array<string,mixed>
     */
    private function credentialSummary(array $list): array
    {
        if ($list['status'] !== 'ready') {
            return ['state' => $list['status'] === 'forbidden' ? 'forbidden' : 'unavailable'];
        }
        $now = now()->timestamp;
        $due = [];
        $expired = 0;
        foreach ($list['data'] as $credential) {
            $at = $credential['expires_at_unix_seconds'] ?? null;
            if (! is_string($credential['id'] ?? null) || ! is_string($credential['name'] ?? null)) {
                continue;
            }
            if (($credential['state'] ?? null) === 'expired') {
                $expired++;
                $due[] = ['id' => $credential['id'], 'name' => $credential['name'], 'state' => 'expired', 'expires_at_unix_seconds' => is_int($at) ? $at : null];
            } elseif (is_int($at) && $at - $now <= self::SOON_SECONDS) {
                $due[] = ['id' => $credential['id'], 'name' => $credential['name'], 'state' => 'active', 'expires_at_unix_seconds' => $at];
            }
        }
        usort($due, fn (array $a, array $b): int => ($a['expires_at_unix_seconds'] ?? 0) <=> ($b['expires_at_unix_seconds'] ?? 0));

        return ['state' => 'ready', 'expired' => $expired, 'soon' => count($due) - $expired, 'first' => array_slice($due, 0, 3), 'truncated' => $list['truncated']];
    }

    /** @return array<string,mixed> */
    private function retention(mixed $response): array
    {
        if ($response instanceof HttpResponse && $response->status() === 403) {
            return ['state' => 'forbidden'];
        }
        $json = $response instanceof HttpResponse && $response->successful() ? $response->json() : null;
        if (! is_array($json) || ! is_bool($json['enabled'] ?? null) || ! is_int($json['revision'] ?? null)) {
            return ['state' => 'unavailable'];
        }

        return ['state' => 'ready', 'enabled' => $json['enabled'], 'max_age_days' => is_int($json['max_age_days'] ?? null) ? $json['max_age_days'] : null,
            'keep_versions' => is_int($json['keep_versions'] ?? null) ? $json['keep_versions'] : null];
    }

    /**
     * Cartão “Atividade recente” (W3): os 5 eventos mais novos da auditoria, quando o SERVER deixa a conta ler (administrador da
     * organização ou global; operador e leitor recebem 403 e a tela explica). Para o administrador global a leitura só acontece
     * a pedido (`?activity=1`): cada leitura dele sem vínculo ativo na organização deixa um `audit.read` na própria auditoria
     * (DEC-105), e abrir a Visão geral não deve encher a trilha.
     *
     * @return array{state:string,events:list<array<string,mixed>>,href:string}
     */
    private function activity(Request $request, ServerApi $api, string $token, array $user, ?array $selected): array
    {
        $href = $selected ? '/organizations/'.rawurlencode($selected['id']).'/activity' : '/activity';
        if (($user['is_global_administrator'] ?? false) === true && $request->query('activity') !== '1') {
            return ['state' => 'not_loaded', 'events' => [], 'href' => $href];
        }
        $path = $selected ? '/api/v1/organizations/'.rawurlencode($selected['id']).'/audit-events' : '/api/v1/audit-events';
        try {
            $response = $api->request($token)->get($path.'?limit=5');
        } catch (\Throwable) {
            return ['state' => 'unavailable', 'events' => [], 'href' => $href];
        }
        if ($response->unauthorized()) {
            return ['state' => 'expired', 'events' => [], 'href' => $href];
        }
        $page = ServerPage::from($response);

        return ['state' => $page['state'], 'events' => array_slice(AuditController::events($page['data']), 0, 5), 'href' => $href];
    }

    private function summaryPath(string $organizationId): string
    {
        return '/api/v1/organizations/'.rawurlencode($organizationId).'/assets/summary';
    }

    private function render(Request $request, ?array $scope, ?string $problem, ?array $summary = null, array $organizations = [], ?string $nextCursor = null, ?array $user = null, ?array $activity = null, ?array $operational = null): Response
    {
        return Inertia::render('Overview/Index', [
            'user' => $user ?? $request->session()->get('server_user'),
            'serverState' => $problem === 'unavailable' ? 'unavailable' : 'ready',
            'generatedAt' => now()->toIso8601String(),
            'scope' => $scope,
            'summary' => $summary,
            'problem' => $problem,
            'organizations' => $organizations,
            'nextCursor' => $nextCursor,
            'activity' => $activity,
            'operational' => $operational,
            'success' => $request->session()->get('success'),
        ]);
    }

    /** Valida o formato do contrato (admin.openapi.yaml, AssetSummary); qualquer divergência descarta a resposta. */
    private function parse(mixed $json): ?array
    {
        $count = fn (mixed $value): bool => is_int($value) && $value >= 0;
        $group = function (mixed $values, array $keys) use ($count): ?array {
            if (! is_array($values)) {
                return null;
            }
            $out = [];
            foreach ($keys as $key) {
                if (! $count($values[$key] ?? null)) {
                    return null;
                }
                $out[$key] = $values[$key];
            }

            return $out;
        };
        if (! is_array($json) || ! $count($json['total'] ?? null)) {
            return null;
        }
        $byStatus = $group($json['by_status'] ?? null, self::STATUS);
        $byObserved = $group($json['by_observed_status'] ?? null, self::OBSERVED);
        $vendors = $json['by_vendor'] ?? null;
        if ($byStatus === null || $byObserved === null || ! is_array($vendors) || ! is_array($vendors['top'] ?? null)
            || ! $count($vendors['other_count'] ?? null) || ! $count($vendors['unspecified_count'] ?? null)) {
            return null;
        }
        $top = [];
        foreach ($vendors['top'] as $row) {
            if (! is_array($row) || ! is_string($row['vendor'] ?? null) || ! $count($row['count'] ?? null)) {
                return null;
            }
            $top[] = ['vendor' => $row['vendor'], 'count' => $row['count']];
        }

        return [
            'total' => $json['total'], 'by_status' => $byStatus, 'by_observed_status' => $byObserved,
            'by_vendor' => ['top' => $top, 'other_count' => $vendors['other_count'], 'unspecified_count' => $vendors['unspecified_count']],
        ];
    }

    /**
     * Soma os resumos. Fabricantes com a mesma grafia somam; fora dos 8 maiores vão para "outros"
     * (ponytail: o top de cada organização já vem cortado em 8; o que ficou fora dele já está em other_count).
     */
    private function merge(array $summaries): array
    {
        $sum = fn (string $field, array $keys): array => array_combine($keys, array_map(
            fn (string $key) => array_sum(array_column(array_column($summaries, $field), $key)),
            $keys,
        ));
        $vendors = [];
        $other = 0;
        $unspecified = 0;
        foreach ($summaries as $summary) {
            foreach ($summary['by_vendor']['top'] as $row) {
                $vendors[$row['vendor']] = ($vendors[$row['vendor']] ?? 0) + $row['count'];
            }
            $other += $summary['by_vendor']['other_count'];
            $unspecified += $summary['by_vendor']['unspecified_count'];
        }
        $rows = [];
        foreach ($vendors as $name => $total) {
            $rows[] = ['vendor' => (string) $name, 'count' => $total];
        }
        usort($rows, fn ($a, $b) => $b['count'] <=> $a['count'] ?: strcmp($a['vendor'], $b['vendor']));
        $top = array_slice($rows, 0, self::TOP_VENDORS);
        $other += array_sum(array_column(array_slice($rows, self::TOP_VENDORS), 'count'));

        return [
            'total' => array_sum(array_column($summaries, 'total')),
            'by_status' => $sum('by_status', self::STATUS),
            'by_observed_status' => $sum('by_observed_status', self::OBSERVED),
            'by_vendor' => ['top' => $top, 'other_count' => $other, 'unspecified_count' => $unspecified],
        ];
    }
}

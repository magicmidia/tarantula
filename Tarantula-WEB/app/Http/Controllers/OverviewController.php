<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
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
                ?? (($user['is_global_administrator'] ?? false) === true ? null : $organizations->first());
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
        if ($activity['state'] === 'expired') {
            return $this->expired($request);
        }

        return $this->render($request, $scope, null, $this->merge($summaries), $selected ? [] : $organizations->all(), $truncated ? $listing->json('next_cursor') : null, $user, $activity);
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

    private function render(Request $request, ?array $scope, ?string $problem, ?array $summary = null, array $organizations = [], ?string $nextCursor = null, ?array $user = null, ?array $activity = null): Response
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

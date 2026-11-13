<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * KPIs "Em conformidade", "Alertas críticos" e "Mudanças de config" da Visão geral (OVR, DEC-113): vêm das operações do SERVER
 * (`compliance/summary`, `alerts`, `changes`), cada uma com o seu estado; falha, 403 ou forma errada nunca vira zero, e nada além
 * dos campos conhecidos chega ao navegador (texto livre de pedido ou de alerta não passa).
 */
class OverviewKpisTest extends TestCase
{
    private const TOKEN = 'ovr-kpis-token-0123456789abcdef0123456789abcdef0123456789abcdef012345';

    private function counts(array $over = []): array
    {
        return $over + ['compliant' => 0, 'violation' => 0, 'not_applicable' => 0, 'insufficient_data' => 0, 'error' => 0, 'percent_compliant' => null];
    }

    private function complianceSummary(array $totals): array
    {
        return ['time_zone' => 'UTC', 'totals' => $totals, 'by_severity' => ['critical' => $totals], 'by_policy' => [], 'by_site' => [], 'trend' => []];
    }

    private function alertCounts(int $critical, int $total): array
    {
        $zero = ['critical' => 0, 'medium' => 0, 'low' => 0, 'total' => 0];

        return ['open' => ['critical' => $critical, 'medium' => $total - $critical, 'low' => 0, 'total' => $total], 'acknowledged' => $zero, 'resolved' => $zero, 'silenced' => 0];
    }

    private function alert(string $id, string $type, ?string $hostname, array $over = []): array
    {
        return $over + ['id' => $id, 'type' => $type, 'severity' => 'critical', 'state' => 'open', 'subject' => ['kind' => 'asset', 'id' => "a-$id", 'hostname' => $hostname],
            'detail' => ['code' => 'x'], 'first_seen_at_unix_seconds' => 1, 'last_seen_at_unix_seconds' => 2, 'occurrences' => 1, 'resolution_mode' => 'auto', 'revision' => 1];
    }

    private function change(string $id, int $age, array $over = []): array
    {
        return $over + ['id' => $id, 'asset_id' => 'a1', 'origin' => 'manual', 'state' => 'completed', 'row_version' => 1, 'requested_by' => 'u1', 'action_type' => 'manual',
            'reason' => 'texto livre do operador', 'steps_count' => 1, 'created_at_unix_seconds' => time() - $age];
    }

    /** @param array<string,mixed> $override stubs que trocam os padrões (primeiro a casar vence) */
    private function fakeServer(bool $global = false, array $override = []): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake($override + [
            '*auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => $global]),
            '*organizations?limit=50' => Http::response(['data' => [['id' => 'org-1', 'name' => 'Org um', 'status' => 'active', 'revision' => 1]], 'next_cursor' => null]),
            '*organizations/org-1/assets/summary' => Http::response(['total' => 1, 'by_status' => ['planned' => 0, 'active' => 1, 'maintenance' => 0, 'decommissioning' => 0, 'decommissioned' => 0],
                'by_observed_status' => ['unknown' => 1, 'reachable' => 0, 'unreachable' => 0, 'degraded' => 0, 'auth_failed' => 0, 'collection_failed' => 0],
                'by_vendor' => ['top' => [], 'other_count' => 0, 'unspecified_count' => 1]]),
            '*organizations/org-1/compliance/summary*' => Http::response($this->complianceSummary($this->counts(['compliant' => 75, 'violation' => 5, 'insufficient_data' => 11, 'error' => 2, 'percent_compliant' => 93.8]))),
            '*organizations/org-1/alerts*' => Http::response(['data' => [$this->alert('x', 'credential_expiring', 'acc-sw-17')], 'next_cursor' => null, 'counts' => $this->alertCounts(2, 7)]),
            '*organizations/org-1/changes*' => Http::response(['data' => [$this->change('c1', 60), $this->change('c2', 7200, ['state' => 'failed'])], 'next_cursor' => null]),
            '*organizations/org-1/retention-policy' => Http::response(['organization_id' => 'org-1', 'enabled' => false, 'max_age_days' => null, 'keep_versions' => null, 'revision' => 1]),
            '*' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);
    }

    private function overview(array $session = ['active_organization_id' => 'org-1'], string $uri = '/')
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN] + $session)->get($uri);
    }

    public function test_a_member_gets_compliance_alerts_and_changes_exactly_as_the_server_returned_them(): void
    {
        $this->fakeServer();

        $this->overview()->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('operational.compliance', ['state' => 'ready', 'totals' => $this->counts(['compliant' => 75, 'violation' => 5, 'insufficient_data' => 11, 'error' => 2, 'percent_compliant' => 93.8])])
            ->where('operational.alerts.state', 'ready')->where('operational.alerts.open_critical', 2)->where('operational.alerts.open_total', 7)
            ->where('operational.alerts.first', [['id' => 'x', 'type' => 'credential_expiring', 'subject' => ['kind' => 'asset', 'id' => 'a-x', 'hostname' => 'acc-sw-17']]])
            ->where('operational.changes.state', 'ready')->has('operational.changes.items', 2)->where('operational.changes.items.1.state', 'failed')->where('operational.changes.truncated', false));

        Http::assertSent(fn ($request) => str_ends_with($request->url(), '/organizations/org-1/compliance/summary?days=1'));
        Http::assertSent(fn ($request) => str_ends_with($request->url(), '/organizations/org-1/alerts?state=open&severity=critical&limit=3'));
        Http::assertSent(fn ($request) => str_ends_with($request->url(), '/organizations/org-1/changes?limit=100'));
    }

    public function test_only_the_known_fields_reach_the_browser_never_free_text_of_a_request_or_an_alert(): void
    {
        $this->fakeServer(false, [
            '*organizations/org-1/alerts*' => Http::response(['data' => [$this->alert('x', 'agent_offline', null, ['detail' => ['texto' => 'NAO-DEVE-SAIR-ALERTA']])], 'next_cursor' => null, 'counts' => $this->alertCounts(1, 1)]),
            '*organizations/org-1/changes*' => Http::response(['data' => [$this->change('c1', 60, ['reason' => 'NAO-DEVE-SAIR-MOTIVO', 'evidence' => ['base_sha256' => 'NAO-DEVE-SAIR-HASH'], 'steps' => [['text' => 'NAO-DEVE-SAIR-PASSO']]])], 'next_cursor' => null]),
        ]);

        $html = (string) $this->overview()->getContent();

        $this->assertStringNotContainsString('NAO-DEVE-SAIR', $html);
    }

    public function test_each_source_fails_on_its_own_and_never_becomes_zero(): void
    {
        $this->fakeServer(false, [
            '*organizations/org-1/compliance/summary*' => Http::response(['code' => 'unavailable'], 503),
            '*organizations/org-1/alerts*' => fn () => throw new ConnectionException('down'),
            '*organizations/org-1/changes*' => Http::response(['data' => 'nao-e-lista', 'next_cursor' => null]),
        ]);

        $this->overview()->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('operational.compliance', ['state' => 'unavailable'])->where('operational.alerts', ['state' => 'unavailable'])->where('operational.changes', ['state' => 'unavailable'])
            ->where('operational.agents.state', 'ready')->where('summary.total', 1));
    }

    public function test_a_denied_read_is_forbidden_not_empty(): void
    {
        $this->fakeServer(false, [
            '*organizations/org-1/compliance/summary*' => Http::response(['code' => 'forbidden'], 403),
            '*organizations/org-1/alerts*' => Http::response(['code' => 'forbidden'], 403),
            '*organizations/org-1/changes*' => Http::response(['code' => 'forbidden'], 403),
        ]);

        $this->overview()->assertInertia(fn (Assert $page) => $page
            ->where('operational.compliance', ['state' => 'forbidden'])->where('operational.alerts', ['state' => 'forbidden'])->where('operational.changes', ['state' => 'forbidden']));
    }

    public function test_an_answer_out_of_the_contract_shape_is_unavailable_never_a_zero_percent(): void
    {
        $this->fakeServer(false, [
            '*organizations/org-1/compliance/summary*' => Http::response(['time_zone' => 'UTC', 'totals' => ['compliant' => 'muitos'], 'by_severity' => [], 'by_policy' => [], 'by_site' => []]),
            '*organizations/org-1/alerts*' => Http::response(['data' => [], 'next_cursor' => null, 'counts' => ['open' => ['critical' => 'dois']]]),
        ]);

        $this->overview()->assertInertia(fn (Assert $page) => $page->where('operational.compliance', ['state' => 'unavailable'])->where('operational.alerts', ['state' => 'unavailable']));
    }

    public function test_changes_without_the_contract_shape_are_dropped_not_counted(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/changes*' => Http::response(['data' => [
            $this->change('ok', 60), ['id' => 'ruim', 'asset_id' => 'a1', 'state' => 'completed', 'created_at_unix_seconds' => 'ontem'], $this->change('estado-novo', 60, ['state' => 'inventado']), 'texto',
        ], 'next_cursor' => null])]);

        $this->overview()->assertInertia(fn (Assert $page) => $page->has('operational.changes.items', 1)->where('operational.changes.items.0.id', 'ok'));
    }

    public function test_more_change_pages_are_followed_only_while_the_last_one_is_inside_the_window_and_the_ceiling_is_declared(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/changes*' => Http::response(['data' => [$this->change('r', 100)], 'next_cursor' => 'mais'])]);

        $this->overview()->assertInertia(fn (Assert $page) => $page->has('operational.changes.items', 3)->where('operational.changes.truncated', true));
        Http::assertSent(fn ($request) => str_contains($request->url(), '/changes?limit=100&cursor=mais'));
    }

    public function test_change_paging_stops_when_the_last_one_is_older_than_the_window(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/changes*' => Http::response(['data' => [$this->change('novo', 100), $this->change('velho', 3 * 86400)], 'next_cursor' => 'mais'])]);

        $this->overview()->assertInertia(fn (Assert $page) => $page->has('operational.changes.items', 2)->where('operational.changes.truncated', false));
        Http::assertNotSent(fn ($request) => str_contains($request->url(), 'cursor=mais'));
    }

    public function test_the_global_administrator_reads_the_three_sources_only_on_request(): void
    {
        $this->fakeServer(true);

        $this->overview()->assertInertia(fn (Assert $page) => $page->where('operational.compliance', null)->where('operational.alerts', null)->where('operational.changes', null));
        foreach (['compliance/summary', 'alerts', 'changes'] as $path) {
            Http::assertNotSent(fn ($request) => str_contains($request->url(), "organizations/org-1/$path"));
        }

        $this->overview(uri: '/?activity=1')->assertInertia(fn (Assert $page) => $page->where('operational.compliance.state', 'ready')->where('operational.alerts.state', 'ready')->where('operational.changes.state', 'ready'));
    }

    public function test_an_expired_session_on_any_of_the_three_goes_to_login(): void
    {
        foreach (['compliance/summary', 'alerts', 'changes'] as $path) {
            $this->fakeServer(false, ["*organizations/org-1/$path*" => Http::response(['code' => 'unauthorized'], 401)]);

            $this->overview()->assertRedirect('/login');
        }
    }

    public function test_the_three_kpis_no_longer_carry_a_coming_soon_marker_in_the_page(): void
    {
        $index = (string) file_get_contents(resource_path('js/Pages/Overview/Index.vue'));

        $this->assertStringNotContainsStringIgnoringCase('em breve', $index);
        $this->assertStringNotContainsString('pendingKpis', $index);
    }
}

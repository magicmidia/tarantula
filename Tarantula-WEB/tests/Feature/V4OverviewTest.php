<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * Visão geral operacional (03-T21): coletas, AGENTs, validade das credenciais e retenção da organização, como o SERVER os entrega.
 * Cada cartão tem o seu estado; nenhum número vem de outro lugar e falha nunca vira zero.
 */
class V4OverviewTest extends TestCase
{
    private const TOKEN = 'v4-overview-token-0123456789abcdef0123456789abcdef0123456789abcdef0123';

    private function counts(array $override = []): array
    {
        return $override + ['accepted' => 0, 'dispatched' => 0, 'running' => 0, 'completed' => 0, 'failed' => 0, 'uncertain' => 0, 'cancelled' => 0];
    }

    private function request(string $id, int $age, array $counts = []): array
    {
        return ['id' => $id, 'mode' => 'asset', 'requested_by' => 'u1', 'asset_count' => 1, 'created_at_unix_seconds' => time() - $age, 'counts' => $this->counts($counts)];
    }

    private function agent(string $id, string $presence, array $override = []): array
    {
        return $override + ['id' => $id, 'organization_id' => 'org-1', 'label' => null, 'binding_status' => 'active', 'identity_status' => 'active', 'bound_at_unix_seconds' => 1,
            'binding_revoked_at_unix_seconds' => null, 'presence' => ['state' => $presence, 'last_seen_at_unix_seconds' => time() - 30], 'reported' => ['version' => '0.1.0', 'platform' => 'linux', 'reported_at_unix_seconds' => 1], 'revision' => 1];
    }

    private function credential(string $id, ?int $expires, string $state = 'active'): array
    {
        return ['id' => $id, 'organization_id' => 'org-1', 'name' => "perfil-$id", 'type' => 'ssh_password', 'description' => null, 'username' => 'u', 'expires_at_unix_seconds' => $expires,
            'state' => $state, 'revision' => 1, 'secret_revision' => 1, 'created_at_unix_seconds' => 1, 'updated_at_unix_seconds' => 1];
    }

    private function summary(): array
    {
        return ['total' => 1, 'by_status' => ['planned' => 0, 'active' => 1, 'maintenance' => 0, 'decommissioning' => 0, 'decommissioned' => 0],
            'by_observed_status' => ['unknown' => 1, 'reachable' => 0, 'unreachable' => 0, 'degraded' => 0, 'auth_failed' => 0, 'collection_failed' => 0],
            'by_vendor' => ['top' => [], 'other_count' => 0, 'unspecified_count' => 1]];
    }

    /** @param array<string,mixed> $override stubs que trocam os padrões (primeiro a casar vence) */
    private function fakeServer(bool $global = false, array $override = []): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake($override + [
            '*auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => $global]),
            '*organizations?limit=50' => Http::response(['data' => [['id' => 'org-1', 'name' => 'Org um', 'status' => 'active', 'revision' => 1]], 'next_cursor' => null]),
            '*organizations/org-1/assets/summary' => Http::response($this->summary()),
            '*organizations/org-1/audit-events*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*organizations/org-1/collections*' => Http::response(['data' => [$this->request('c1', 600, ['completed' => 3, 'failed' => 1]), $this->request('c2', 7200, ['running' => 2, 'uncertain' => 1])], 'next_cursor' => null]),
            '*organizations/org-1/agents*' => Http::response(['data' => [$this->agent('a1', 'online'), $this->agent('a2', 'offline'), $this->agent('a3', 'delayed')], 'next_cursor' => null]),
            '*organizations/org-1/credentials*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*organizations/org-1/retention-policy' => Http::response(['organization_id' => 'org-1', 'enabled' => false, 'max_age_days' => null, 'keep_versions' => null, 'revision' => 1]),
            '*' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);
    }

    private function overview(array $session = ['active_organization_id' => 'org-1'], string $uri = '/')
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN] + $session)->get($uri);
    }

    public function test_an_organization_member_sees_jobs_agents_credentials_and_retention_read_from_the_server(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/credentials*' => Http::response(['data' => [
            $this->credential('x', null),
            $this->credential('soon', time() + 3 * 86400),
            $this->credential('gone', time() - 100, 'expired'),
            $this->credential('far', time() + 90 * 86400),
        ], 'next_cursor' => null])]);

        $this->overview()->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('operational.state', 'ready')
            ->where('operational.jobs.state', 'ready')->has('operational.jobs.items', 2)->where('operational.jobs.items.0.counts.completed', 3)->where('operational.jobs.truncated', false)
            ->where('operational.agents.state', 'ready')->has('operational.agents.items', 3)->where('operational.agents.items.1.presence.state', 'offline')
            ->where('operational.credentials.state', 'ready')->where('operational.credentials.expired', 1)->where('operational.credentials.soon', 1)
            ->where('operational.credentials.first.0.name', 'perfil-gone')->where('operational.credentials.first.1.name', 'perfil-soon')->has('operational.credentials.first', 2)
            ->where('operational.retention', ['state' => 'ready', 'enabled' => false, 'max_age_days' => null, 'keep_versions' => null]));

        Http::assertSent(fn ($request) => str_ends_with($request->url(), '/organizations/org-1/collections?limit=100'));
        Http::assertSent(fn ($request) => str_ends_with($request->url(), '/organizations/org-1/agents?limit=100'));
    }

    public function test_the_credential_block_carries_names_and_dates_only_never_a_secret_member(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/credentials*' => Http::response(['data' => [$this->credential('soon', time() + 86400) + ['secret' => 'NAO-DEVE-SAIR', 'password' => 'NAO-DEVE-SAIR']], 'next_cursor' => null])]);

        $html = (string) $this->overview()->getContent();

        $this->assertStringNotContainsString('NAO-DEVE-SAIR', $html);
    }

    public function test_a_reader_gets_forbidden_only_for_the_credentials_and_keeps_the_other_cards(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/credentials*' => Http::response(['code' => 'forbidden'], 403)]);

        $this->overview()->assertInertia(fn (Assert $page) => $page
            ->where('operational.credentials', ['state' => 'forbidden'])->where('operational.jobs.state', 'ready')->where('operational.agents.state', 'ready'));
    }

    public function test_each_source_fails_on_its_own_and_never_becomes_zero(): void
    {
        $this->fakeServer(false, [
            '*organizations/org-1/collections*' => Http::response(['code' => 'unavailable'], 503),
            '*organizations/org-1/agents*' => fn () => throw new ConnectionException('down'),
            '*organizations/org-1/retention-policy' => Http::response(['enabled' => 'sim', 'revision' => 1]),
        ]);

        $this->overview()->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('operational.jobs', ['state' => 'unavailable'])->where('operational.agents', ['state' => 'unavailable'])->where('operational.retention', ['state' => 'unavailable'])
            ->where('operational.credentials.state', 'ready')->where('summary.total', 1));
    }

    public function test_the_storage_the_agent_reported_goes_through_and_anything_outside_the_vocabulary_is_never_reported(): void
    {
        $storage = fn (string $level, array $extra = []) => ['level' => $level, 'free_mib' => 9, 'collection_paused' => $level === 'full', 'reported_at_unix_seconds' => 5] + $extra;
        $this->fakeServer(false, [
            '*organizations/org-1/agents*' => Http::response(['data' => [
                $this->agent('a1', 'online', ['storage' => $storage('full')]),
                $this->agent('a2', 'online', ['storage' => null]),
                $this->agent('a3', 'online'),
                $this->agent('a4', 'online', ['storage' => $storage('critical')]),
                $this->agent('a5', 'online', ['storage' => ['level' => 'low', 'free_mib' => '9', 'collection_paused' => false, 'reported_at_unix_seconds' => 5]]),
            ], 'next_cursor' => null]),
        ]);

        $this->overview()->assertInertia(fn (Assert $page) => $page->has('operational.agents.items', 5)
            ->where('operational.agents.items.0.storage', ['level' => 'full', 'free_mib' => 9, 'collection_paused' => true, 'reported_at_unix_seconds' => 5])
            ->where('operational.agents.items.1.storage', null)->where('operational.agents.items.2.storage', null)
            ->where('operational.agents.items.3.storage', null)->where('operational.agents.items.4.storage', null));
    }

    public function test_items_without_the_contract_shape_are_dropped_not_counted_as_zero(): void
    {
        $this->fakeServer(false, [
            '*organizations/org-1/collections*' => Http::response(['data' => [$this->request('ok', 60, ['completed' => 1]), ['id' => 'ruim', 'created_at_unix_seconds' => time(), 'counts' => ['completed' => 'um']], 'texto'], 'next_cursor' => null]),
            '*organizations/org-1/agents*' => Http::response(['data' => [$this->agent('a1', 'online'), $this->agent('a2', 'talvez'), ['id' => 'a3']], 'next_cursor' => null]),
        ]);

        $this->overview()->assertInertia(fn (Assert $page) => $page->has('operational.jobs.items', 1)->where('operational.jobs.items.0.id', 'ok')->has('operational.agents.items', 1)->where('operational.agents.items.0.id', 'a1'));
    }

    public function test_more_pages_are_followed_while_the_last_request_is_still_inside_the_window_and_the_ceiling_is_declared(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/collections*' => Http::response(['data' => [$this->request('r', 100)], 'next_cursor' => 'mais'])]);

        $this->overview()->assertInertia(fn (Assert $page) => $page->has('operational.jobs.items', 3)->where('operational.jobs.truncated', true));
        Http::assertSent(fn ($request) => str_contains($request->url(), '/collections?limit=100&cursor=mais'));
    }

    public function test_paging_stops_when_the_last_request_is_older_than_the_window(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/collections*' => Http::response(['data' => [$this->request('novo', 100), $this->request('velho', 3 * 86400)], 'next_cursor' => 'mais'])]);

        $this->overview()->assertInertia(fn (Assert $page) => $page->has('operational.jobs.items', 2)->where('operational.jobs.truncated', false));
        Http::assertNotSent(fn ($request) => str_contains($request->url(), 'cursor=mais'));
    }

    public function test_the_global_administrator_loads_the_operational_cards_only_on_request(): void
    {
        $this->fakeServer(true);

        $this->overview()->assertInertia(fn (Assert $page) => $page->where('operational.state', 'not_loaded')->where('operational.jobs', null)->where('operational.agents', null)->where('operational.credentials', null));
        foreach (['collections', 'agents', 'credentials', 'retention-policy'] as $path) {
            Http::assertNotSent(fn ($request) => str_contains($request->url(), "organizations/org-1/$path"));
        }

        $this->overview(uri: '/?activity=1')->assertInertia(fn (Assert $page) => $page->where('operational.state', 'ready')->where('operational.jobs.state', 'ready'));
        Http::assertSent(fn ($request) => str_contains($request->url(), 'organizations/org-1/collections'));
    }

    public function test_without_a_chosen_organization_there_is_no_operational_block(): void
    {
        // Duas organizações: com uma só ela é a ativa e há bloco operacional.
        $this->fakeServer(true, ['*organizations?limit=50' => Http::response(['data' => [['id' => 'org-1', 'name' => 'Org um', 'status' => 'active', 'revision' => 1], ['id' => 'org-2', 'name' => 'Org dois', 'status' => 'active', 'revision' => 1]], 'next_cursor' => null])]);

        $this->overview([], '/?activity=1')->assertInertia(fn (Assert $page) => $page->where('scope.kind', 'all')->where('operational', null));
        Http::assertNotSent(fn ($request) => str_contains($request->url(), '/collections'));
    }

    public function test_an_expired_session_on_any_operational_call_goes_to_login(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/agents*' => Http::response(['code' => 'unauthorized'], 401)]);
        $this->overview()->assertRedirect('/login');

        $this->fakeServer(false, ['*organizations/org-1/credentials*' => Http::response(['code' => 'unauthorized'], 401)]);
        $this->overview()->assertRedirect('/login');
    }

    public function test_the_screen_is_not_built_when_the_summary_failed(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/assets/summary' => Http::response(['code' => 'unavailable'], 503)]);

        $this->overview()->assertInertia(fn (Assert $page) => $page->where('operational', null)->where('problem', 'unavailable'));
        Http::assertNotSent(fn ($request) => str_contains($request->url(), '/collections'));
    }

    public function test_the_cards_that_now_have_an_api_carry_no_coming_soon_marker(): void
    {
        $index = (string) file_get_contents(resource_path('js/Pages/Overview/Index.vue'));

        // Conformidade, alertas e mudanças de config seguem sem API (declarados); jobs, coletas, AGENTs e atenção são reais.
        $this->assertStringNotContainsString("title: 'Jobs nas últimas 24 h', note: 'sem dados de execução ainda'", $index);
        $this->assertStringNotContainsString('title="Fila de sincronização"', $index);
        $this->assertStringNotContainsString('title="Alertas abertos"', $index);
        $this->assertStringNotContainsString('title="Backups nas últimas 24 h"', $index);
        foreach (['JobsChart', 'AgentsCard', 'AttentionCard'] as $card) {
            $this->assertStringNotContainsString('Em breve', (string) file_get_contents(resource_path("js/Pages/Overview/$card.vue")));
        }
    }
}

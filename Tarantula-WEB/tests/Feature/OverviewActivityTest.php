<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * Cartão “Atividade recente” da Visão geral (W3): os 5 eventos mais novos que o SERVER entrega a quem pode ler; operador e
 * leitor veem o estado explicativo; o administrador global carrega a pedido (cada leitura dele deixa `audit.read`, DEC-105).
 */
class OverviewActivityTest extends TestCase
{
    private const TOKEN = 'overview-activity-token-0123456789abcdef0123456789abcdef0123456789abcd';

    private function summary(): array
    {
        return [
            'total' => 1, 'by_status' => ['planned' => 0, 'active' => 1, 'maintenance' => 0, 'decommissioning' => 0, 'decommissioned' => 0],
            'by_observed_status' => ['unknown' => 1, 'reachable' => 0, 'unreachable' => 0, 'degraded' => 0, 'auth_failed' => 0, 'collection_failed' => 0],
            'by_vendor' => ['top' => [], 'other_count' => 0, 'unspecified_count' => 1],
        ];
    }

    private function event(int $n): array
    {
        return ['id' => "ev-$n", 'organization_id' => 'org-1', 'actor_user_id' => 'u-1', 'action' => 'site.created', 'outcome' => 'completed',
            'correlation_id' => "c-$n", 'occurred_at_unix_seconds' => 1_777_000_000 + $n, 'details' => ['count' => $n]];
    }

    private function fakeServer(bool $global, array $first = []): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake($first + [
            '*auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => $global]),
            '*organizations?limit=50' => Http::response(['data' => [['id' => 'org-1', 'name' => 'Org um', 'status' => 'active', 'revision' => 1]], 'next_cursor' => null]),
            '*organizations/org-1/assets/summary' => Http::response($this->summary()),
            '*organizations/org-1/audit-events*' => Http::response(['data' => array_map(fn ($n) => $this->event($n), range(1, 5)), 'next_cursor' => 'more']),
            '*api/v1/audit-events*' => Http::response(['data' => [$this->event(9)], 'next_cursor' => null]),
            '*' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);
    }

    private function overview(array $session = ['active_organization_id' => 'org-1'], string $uri = '/')
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN] + $session)->get($uri);
    }

    public function test_an_organization_administrator_sees_the_five_latest_events_read_from_the_server(): void
    {
        $this->fakeServer(false);

        $this->overview()->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('activity.state', 'ready')->has('activity.events', 5)->where('activity.events.0.id', 'ev-1')
            ->where('activity.href', '/organizations/org-1/activity'));

        Http::assertSent(fn ($request) => $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/audit-events?limit=5');
    }

    public function test_the_card_never_shows_more_than_five_even_if_the_server_sent_more(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/audit-events*' => Http::response(['data' => array_map(fn ($n) => $this->event($n), range(1, 9)), 'next_cursor' => null])]);

        $this->overview()->assertInertia(fn (Assert $page) => $page->has('activity.events', 5));
    }

    public function test_an_operator_or_reader_gets_the_explanatory_state_and_no_events(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/audit-events*' => Http::response(['code' => 'forbidden'], 403)]);

        $this->overview()->assertOk()->assertInertia(fn (Assert $page) => $page->where('activity.state', 'forbidden')->where('activity.events', []));
    }

    public function test_the_server_failing_or_down_is_unavailable_never_an_empty_list(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/audit-events*' => Http::response(['code' => 'unavailable'], 503)]);
        $this->overview()->assertInertia(fn (Assert $page) => $page->where('activity.state', 'unavailable')->where('activity.events', []));

        $this->fakeServer(false, ['*organizations/org-1/audit-events*' => fn () => throw new ConnectionException('down')]);
        $this->overview()->assertInertia(fn (Assert $page) => $page->where('activity.state', 'unavailable'));
    }

    public function test_an_expired_session_on_the_card_goes_to_login(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/audit-events*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->overview()->assertRedirect('/login');
    }

    public function test_the_global_administrator_loads_the_card_only_on_request_so_the_overview_does_not_fill_the_audit(): void
    {
        $this->fakeServer(true);

        $this->overview()->assertInertia(fn (Assert $page) => $page->where('activity.state', 'not_loaded')->where('activity.events', [])->where('activity.href', '/organizations/org-1/activity'));
        Http::assertNotSent(fn ($request) => str_contains($request->url(), 'audit-events'));

        $this->overview(uri: '/?activity=1')->assertInertia(fn (Assert $page) => $page->where('activity.state', 'ready')->has('activity.events', 5));
        Http::assertSent(fn ($request) => str_contains($request->url(), '/organizations/org-1/audit-events'));
    }

    public function test_the_global_administrator_without_an_organization_reads_the_installation_audit_on_request(): void
    {
        // Duas organizações: com uma só ela é a ativa e o cartão lê a auditoria dela, não a da instalação.
        $this->fakeServer(true, ['*organizations?limit=50' => Http::response(['data' => [['id' => 'org-1', 'name' => 'Org um', 'status' => 'active', 'revision' => 1], ['id' => 'org-2', 'name' => 'Org dois', 'status' => 'active', 'revision' => 1]], 'next_cursor' => null])]);

        $this->overview([], '/?activity=1')->assertInertia(fn (Assert $page) => $page
            ->where('activity.state', 'ready')->where('activity.events.0.id', 'ev-9')->where('activity.href', '/activity'));

        Http::assertSent(fn ($request) => $request->url() === 'http://127.0.0.1:8080/api/v1/audit-events?limit=5');
    }

    public function test_the_card_is_not_part_of_a_screen_that_could_not_load_the_summary(): void
    {
        $this->fakeServer(false, ['*organizations/org-1/assets/summary' => Http::response(['code' => 'unavailable'], 503)]);

        $this->overview()->assertInertia(fn (Assert $page) => $page->where('activity', null)->where('problem', 'unavailable'));
        Http::assertNotSent(fn ($request) => str_contains($request->url(), 'audit-events'));
    }

    public function test_the_card_has_no_coming_soon_marker_left(): void
    {
        $source = (string) file_get_contents(resource_path('js/Pages/Overview/Index.vue'));

        $this->assertStringNotContainsString('A trilha de auditoria ainda não é exibida aqui', $source);
    }
}

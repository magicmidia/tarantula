<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/** Visão geral (DEC-092/093): agregados do SERVER por organização ou somados; nunca números inventados. */
class OverviewTest extends TestCase
{
    private const ADMIN = ['id' => 'u1', 'username' => 'root', 'display_name' => 'Root', 'is_global_administrator' => true];

    private const READER = ['id' => 'u2', 'username' => 'leitor', 'display_name' => 'Leitor', 'is_global_administrator' => false];

    private function authed(array $extra = []): array
    {
        return ['server_token' => str_repeat('o', 64)] + $extra;
    }

    private function org(string $id, ?string $name = null, string $status = 'active'): array
    {
        return ['id' => $id, 'name' => $name ?? strtoupper($id), 'status' => $status, 'revision' => 1];
    }

    /** Resumo válido do SERVER; $observed define as contagens observadas, $vendors o top. */
    private function summary(int $total, array $observed = [], array $vendors = [], int $other = 0, int $unspecified = 0): array
    {
        $observedAll = ['unknown' => 0, 'reachable' => 0, 'unreachable' => 0, 'degraded' => 0, 'auth_failed' => 0, 'collection_failed' => 0];
        $observedAll = $observed === [] ? ['unknown' => $total] + $observedAll : array_merge($observedAll, $observed);

        return [
            'total' => $total,
            'by_status' => ['planned' => 0, 'active' => $total, 'maintenance' => 0, 'decommissioning' => 0, 'decommissioned' => 0],
            'by_observed_status' => $observedAll,
            'by_vendor' => ['top' => $vendors, 'other_count' => $other, 'unspecified_count' => $unspecified],
        ];
    }

    private function fakeServer(array $user, array $organizations, array $summaries = [], ?string $nextCursor = null): void
    {
        $routes = [
            '*auth/me' => Http::response($user),
            '*organizations?limit=50' => Http::response(['data' => $organizations, 'next_cursor' => $nextCursor]),
        ];
        foreach ($summaries as $id => $response) {
            $routes['*organizations/'.$id.'/assets/summary'] = $response;
        }
        Http::fake($routes);
    }

    public function test_overview_requires_a_server_session(): void
    {
        $this->get('/')->assertRedirect('/login');
    }

    public function test_login_lands_on_the_overview(): void
    {
        Http::fake(['*' => Http::response(['token' => str_repeat('a', 64)])]);

        $this->post('/login', ['username' => 'root', 'password' => 'x', 'totp' => '123456'])->assertRedirect('/');
    }

    public function test_active_organization_shows_only_its_aggregates(): void
    {
        $this->fakeServer(self::ADMIN, [$this->org('org-1', 'Datacenter'), $this->org('org-2', 'Edge')], [
            'org-1' => Http::response($this->summary(5, ['reachable' => 3, 'unreachable' => 2], [['vendor' => 'Cisco', 'count' => 4]], 0, 1)),
        ]);

        $this->withSession($this->authed(['active_organization_id' => 'org-1']))->get('/')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Overview/Index')
                ->where('serverState', 'ready')
                ->where('problem', null)
                ->where('scope.kind', 'organization')
                ->where('scope.organization.name', 'Datacenter')
                ->where('summary.total', 5)
                ->where('summary.by_observed_status.reachable', 3)
                ->where('summary.by_vendor.top.0.vendor', 'Cisco')
                ->where('organizations', []));

        Http::assertSent(fn ($request) => str_ends_with($request->url(), '/api/v1/organizations/org-1/assets/summary')
            && $request->hasHeader('Authorization', 'Bearer '.str_repeat('o', 64)));
        Http::assertNotSent(fn ($request) => str_contains($request->url(), 'org-2/assets'));
    }

    public function test_the_only_listed_organization_is_the_active_one_even_for_a_global_administrator(): void
    {
        $this->fakeServer(self::ADMIN, [$this->org('org-1', 'Datacenter')], ['org-1' => Http::response($this->summary(5))]);

        $this->withSession($this->authed())->get('/')
            ->assertInertia(fn (Assert $page) => $page
                ->where('scope.kind', 'organization')
                ->where('scope.organization.id', 'org-1')
                ->where('shell.activeOrganizationId', 'org-1'));
    }

    public function test_global_administrator_without_active_organization_sums_all_listed_organizations(): void
    {
        $this->fakeServer(self::ADMIN, [$this->org('org-1', 'A'), $this->org('org-2', 'B')], [
            'org-1' => Http::response($this->summary(5, ['reachable' => 3, 'degraded' => 2], [['vendor' => 'Cisco', 'count' => 4], ['vendor' => 'Juniper', 'count' => 1]], 0, 0)),
            'org-2' => Http::response($this->summary(3, ['reachable' => 1, 'unreachable' => 2], [['vendor' => 'Cisco', 'count' => 1]], 1, 1)),
        ]);

        $this->withSession($this->authed())->get('/')
            ->assertInertia(fn (Assert $page) => $page
                ->where('scope.kind', 'all')
                ->where('scope.listed', 2)
                ->where('scope.included', 2)
                ->where('scope.failed', 0)
                ->where('scope.truncated', false)
                ->where('summary.total', 8)
                ->where('summary.by_observed_status.reachable', 4)
                ->where('summary.by_observed_status.degraded', 2)
                ->where('summary.by_observed_status.unreachable', 2)
                ->where('summary.by_vendor.top', [['vendor' => 'Cisco', 'count' => 5], ['vendor' => 'Juniper', 'count' => 1]])
                ->where('summary.by_vendor.other_count', 1)
                ->where('summary.by_vendor.unspecified_count', 1)
                ->where('organizations.1.name', 'B'));
    }

    public function test_merged_vendors_keep_eight_and_fold_the_rest_into_other(): void
    {
        $first = array_map(fn ($i) => ['vendor' => 'V'.$i, 'count' => 10 - $i], range(1, 8));
        $second = [['vendor' => 'V9', 'count' => 1], ['vendor' => 'V1', 'count' => 1]];
        $this->fakeServer(self::ADMIN, [$this->org('org-1'), $this->org('org-2')], [
            'org-1' => Http::response($this->summary(44, vendors: $first)),
            'org-2' => Http::response($this->summary(2, vendors: $second)),
        ]);

        // V1 = 9 + 1 = 10; V2 = 8 ... V8 = 2; V9 = 1 sai do top e entra em "Outros".
        $this->withSession($this->authed())->get('/')
            ->assertInertia(fn (Assert $page) => $page
                ->has('summary.by_vendor.top', 8)
                ->where('summary.by_vendor.top.0', ['vendor' => 'V1', 'count' => 10])
                ->where('summary.by_vendor.other_count', 1)
                ->where('summary.total', 46));
    }

    public function test_truncation_to_the_first_page_of_organizations_is_labelled(): void
    {
        $this->fakeServer(self::ADMIN, [$this->org('org-1'), $this->org('org-2')], ['org-1' => Http::response($this->summary(1)), 'org-2' => Http::response($this->summary(1))], 'next-page');

        $this->withSession($this->authed())->get('/')
            ->assertInertia(fn (Assert $page) => $page
                ->where('scope.truncated', true)
                ->where('scope.listed', 2)
                ->where('nextCursor', 'next-page'));
    }

    public function test_partial_failure_counts_only_the_organizations_that_answered(): void
    {
        $this->fakeServer(self::ADMIN, [$this->org('org-1'), $this->org('org-2'), $this->org('org-3')], [
            'org-1' => Http::response($this->summary(5)),
            'org-2' => Http::response(['code' => 'unavailable'], 503),
            'org-3' => fn () => throw new ConnectionException('offline'),
        ]);

        $this->withSession($this->authed())->get('/')
            ->assertInertia(fn (Assert $page) => $page
                ->where('problem', null)
                ->where('scope.included', 1)
                ->where('scope.failed', 2)
                ->where('scope.listed', 3)
                ->where('summary.total', 5));
    }

    public function test_malformed_summary_is_a_failure_not_zeros(): void
    {
        $this->fakeServer(self::ADMIN, [$this->org('org-1')], ['org-1' => Http::response(['total' => 'muitos'])]);

        $this->withSession($this->authed())->get('/')
            ->assertInertia(fn (Assert $page) => $page
                ->where('problem', 'unavailable')
                ->where('summary', null));
    }

    public function test_every_organization_failing_is_an_error_without_numbers(): void
    {
        $this->fakeServer(self::ADMIN, [$this->org('org-1'), $this->org('org-2')], [
            'org-1' => Http::response([], 500),
            'org-2' => Http::response([], 500),
        ]);

        $this->withSession($this->authed())->get('/')
            ->assertInertia(fn (Assert $page) => $page
                ->where('problem', 'unavailable')
                ->where('summary', null)
                ->where('serverState', 'unavailable'));
    }

    public static function singleOrganizationErrors(): array
    {
        return ['proibido' => [403, 'forbidden'], 'inexistente' => [404, 'not_found'], 'indisponivel' => [500, 'unavailable']];
    }

    #[DataProvider('singleOrganizationErrors')]
    public function test_single_organization_errors_never_show_numbers(int $status, string $problem): void
    {
        $this->fakeServer(self::ADMIN, [$this->org('org-1')], ['org-1' => Http::response(['code' => 'x'], $status)]);

        $this->withSession($this->authed(['active_organization_id' => 'org-1']))->get('/')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page->where('problem', $problem)->where('summary', null));
    }

    public function test_unreachable_server_renders_an_error_state(): void
    {
        Http::fake(['*' => fn () => throw new ConnectionException('offline')]);

        $this->withSession($this->authed())->get('/')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Overview/Index')
                ->where('problem', 'unavailable')
                ->where('summary', null)
                ->where('serverState', 'unavailable'));
    }

    public function test_expired_session_goes_back_to_login(): void
    {
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->withSession($this->authed())->get('/')->assertRedirect('/login');
        $this->assertFalse(session()->has('server_token'));
    }

    public function test_expired_session_during_a_summary_goes_back_to_login(): void
    {
        $this->fakeServer(self::ADMIN, [$this->org('org-1')], ['org-1' => Http::response([], 401)]);

        $this->withSession($this->authed())->get('/')->assertRedirect('/login');
    }

    public function test_non_administrator_without_organizations_gets_an_explanatory_empty_state(): void
    {
        $this->fakeServer(self::READER, []);

        $this->withSession($this->authed())->get('/')
            ->assertInertia(fn (Assert $page) => $page
                ->where('scope.kind', 'none')
                ->where('summary', null)
                ->where('problem', null));
        Http::assertNotSent(fn ($request) => str_contains($request->url(), '/summary'));
    }

    public function test_non_administrator_uses_the_first_organization_when_none_is_active(): void
    {
        $this->fakeServer(self::READER, [$this->org('org-1', 'Alfa'), $this->org('org-2')], [
            'org-1' => Http::response($this->summary(2)),
        ]);

        $this->withSession($this->authed())->get('/')
            ->assertInertia(fn (Assert $page) => $page
                ->where('scope.kind', 'organization')
                ->where('scope.organization.id', 'org-1')
                ->where('summary.total', 2));
    }

    public function test_active_organization_missing_from_the_server_list_is_not_queried(): void
    {
        // Duas organizações: com uma só ela é a ativa (a regra do seletor), e "Todas" não existe.
        $this->fakeServer(self::ADMIN, [$this->org('org-1'), $this->org('org-2')], ['org-1' => Http::response($this->summary(1))]);

        $this->withSession($this->authed(['active_organization_id' => 'org-9']))->get('/')
            ->assertInertia(fn (Assert $page) => $page->where('scope.kind', 'all'));
        Http::assertNotSent(fn ($request) => str_contains($request->url(), 'org-9'));
    }

    public function test_organization_changes_made_on_the_overview_return_to_it(): void
    {
        Http::fake(['*' => Http::response(['id' => 'org-new', 'name' => 'NOC', 'status' => 'active', 'revision' => 1], 201)]);

        $this->from('http://localhost/')->withSession($this->authed())->post('/organizations', ['name' => 'NOC'])->assertRedirect('/');
    }
}

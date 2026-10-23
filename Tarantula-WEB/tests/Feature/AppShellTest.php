<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

class AppShellTest extends TestCase
{
    private const ADMIN = [
        'id' => 'user-1', 'username' => 'net-admin', 'display_name' => 'Network Admin',
        'is_global_administrator' => true,
    ];

    private function fakeServer(?array $organizations = null): void
    {
        $organizations ??= [
            ['id' => 'org-1', 'name' => 'Datacenter', 'status' => 'active', 'revision' => 2],
            ['id' => 'org-2', 'name' => 'Edge', 'status' => 'suspended', 'revision' => 1],
        ];
        Http::fake([
            '*auth/me' => Http::response(self::ADMIN),
            '*organizations?limit=50' => Http::response(['data' => $organizations, 'next_cursor' => null]),
            '*organizations/org-2/assets*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*organizations/org-9/assets*' => Http::response(['code' => 'forbidden'], 403),
            '*users*' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);
    }

    private function authed(): array
    {
        return ['server_token' => str_repeat('b', 64)];
    }

    public function test_shell_lists_only_the_organizations_returned_by_the_server(): void
    {
        $this->fakeServer();

        $this->withSession($this->authed())->get('/users')
            ->assertInertia(fn (Assert $page) => $page
                ->where('shell.organizations', [
                    ['id' => 'org-1', 'name' => 'Datacenter', 'status' => 'active'],
                    ['id' => 'org-2', 'name' => 'Edge', 'status' => 'suspended'],
                ])
                ->where('shell.activeOrganizationId', null));
    }

    public function test_visiting_an_organization_route_makes_it_the_active_organization_for_later_pages(): void
    {
        $this->fakeServer();

        $this->withSession($this->authed())->get('/organizations/org-2/assets')
            ->assertInertia(fn (Assert $page) => $page->where('shell.activeOrganizationId', 'org-2'));

        $this->get('/users')
            ->assertInertia(fn (Assert $page) => $page->where('shell.activeOrganizationId', 'org-2'));
    }

    public function test_active_organization_is_ignored_when_the_server_does_not_list_it(): void
    {
        $this->fakeServer();

        $this->withSession($this->authed())->get('/organizations/org-9/assets');

        $this->get('/users')
            ->assertInertia(fn (Assert $page) => $page->where('shell.activeOrganizationId', null));
    }

    public function test_query_selects_and_clears_the_active_organization(): void
    {
        $this->fakeServer();

        $this->withSession($this->authed())->get('/users?active_organization=org-1')
            ->assertInertia(fn (Assert $page) => $page->where('shell.activeOrganizationId', 'org-1'));
        $this->get('/users')
            ->assertInertia(fn (Assert $page) => $page->where('shell.activeOrganizationId', 'org-1'));
        $this->get('/users?active_organization=all')
            ->assertInertia(fn (Assert $page) => $page->where('shell.activeOrganizationId', null));
        $this->get('/users')
            ->assertInertia(fn (Assert $page) => $page->where('shell.activeOrganizationId', null));
    }

    public function test_malformed_active_organization_query_is_not_stored(): void
    {
        $this->fakeServer();

        $this->withSession($this->authed())->get('/users?active_organization='.rawurlencode('../x<script>'));

        $this->assertNull(session('active_organization_id'));
    }

    public function test_active_organization_stays_out_of_cookies_readable_by_scripts(): void
    {
        $this->fakeServer();

        $response = $this->withSession($this->authed())->get('/organizations/org-2/assets');

        foreach ($response->headers->getCookies() as $cookie) {
            $this->assertStringNotContainsString('org-2', (string) $cookie->getValue());
        }
        $this->assertSame('org-2', session('active_organization_id'));
    }

    public function test_shell_degrades_without_organizations_when_the_server_fails(): void
    {
        Http::fake([
            '*auth/me' => Http::response(self::ADMIN),
            '*organizations?limit=50' => fn () => throw new \RuntimeException('offline'),
        ]);

        $this->withSession($this->authed() + ['active_organization_id' => 'org-1'])->get('/users')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->where('shell.organizations', null)
                ->where('shell.activeOrganizationId', null));
    }

    public function test_login_page_does_not_call_the_server_for_the_shell(): void
    {
        Http::fake();

        $this->get('/login')->assertInertia(fn (Assert $page) => $page
            ->where('shell.organizations', null)
            ->where('shell.activeOrganizationId', null));

        Http::assertNothingSent();
    }

    public function test_shell_exposes_the_configured_build_version(): void
    {
        $this->fakeServer();
        config(['app.version' => '9.8.7']);

        $this->withSession($this->authed())->get('/users')
            ->assertInertia(fn (Assert $page) => $page->where('shell.version', '9.8.7'));

        $this->assertNotEmpty(config('app.version'));
        $this->assertStringNotContainsString('0.0.8', (string) file_get_contents(base_path('config/app.php')));
    }
}

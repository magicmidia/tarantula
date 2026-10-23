<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

class SettingsScreensTest extends TestCase
{
    private const ADMIN = [
        'id' => 'admin-1', 'username' => 'root', 'display_name' => 'Root', 'is_global_administrator' => true,
    ];

    private function authed(): array
    {
        return ['server_token' => str_repeat('s', 64)];
    }

    public function test_security_settings_page_loads_identity_from_the_server(): void
    {
        Http::fake(['*auth/me' => Http::response(self::ADMIN)]);

        $this->withSession($this->authed())->get('/settings/security')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Settings/Security')
                ->where('serverState', 'ready')
                ->where('user.username', 'root'));
    }

    public function test_security_settings_page_reports_an_unavailable_server_without_claiming_changes(): void
    {
        Http::fake(['*auth/me' => fn () => throw new \RuntimeException('offline')]);

        $this->withSession($this->authed())->get('/settings/security')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page->component('Settings/Security')->where('serverState', 'unavailable'));
    }

    public function test_legacy_password_url_redirects_to_security_settings(): void
    {
        $this->withSession($this->authed())->get('/account/password')->assertRedirect('/settings/security');
    }

    public function test_security_settings_requires_a_server_session(): void
    {
        $this->get('/settings/security')->assertRedirect('/login');
    }

    public function test_organizations_settings_page_lists_organizations_from_the_server(): void
    {
        Http::fake([
            '*auth/me' => Http::response(self::ADMIN),
            '*organizations?limit=50&cursor=abc' => Http::response([
                'data' => [['id' => 'org-2', 'name' => 'Edge', 'status' => 'active', 'revision' => 1]],
                'next_cursor' => 'def',
            ]),
        ]);

        $this->withSession($this->authed())->get('/settings/organizations?cursor=abc')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Settings/Organizations')
                ->where('serverState', 'ready')
                ->where('organizations.0.name', 'Edge')
                ->where('nextCursor', 'def'));
    }

    public function test_organizations_settings_page_reports_an_unavailable_server(): void
    {
        Http::fake(['*' => fn () => throw new \RuntimeException('offline')]);

        $this->withSession($this->authed())->get('/settings/organizations')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Settings/Organizations')
                ->where('serverState', 'unavailable')
                ->where('organizations', []));
    }

    public function test_organization_changes_made_in_settings_return_to_settings(): void
    {
        Http::fake(['*' => Http::response(['id' => 'org-new', 'name' => 'NOC', 'status' => 'active', 'revision' => 1], 201)]);

        $this->withSession($this->authed())->from('/settings/organizations')
            ->post('/organizations', ['name' => 'NOC'])
            ->assertRedirect('/settings/organizations');
    }

    public function test_organization_status_change_made_in_settings_returns_to_settings(): void
    {
        Http::fake(['*' => Http::response(['id' => 'org-1', 'name' => 'NOC', 'status' => 'suspended', 'revision' => 5])]);

        $this->withSession($this->authed())->from('/settings/organizations')
            ->patch('/organizations/org-1', ['status' => 'suspended', 'revision' => 4, 'idempotency_key' => 'org-suspend-2'])
            ->assertRedirect('/settings/organizations')
            ->assertSessionHas('success', 'Estado da organização atualizado pelo SERVER.');
    }

    public function test_account_list_counts_roles_only_when_the_page_covers_every_account(): void
    {
        Http::fake([
            '*auth/me' => Http::response(self::ADMIN),
            '*/api/v1/users?limit=50' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/api/v1/users?limit=50&cursor=abc' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);

        $this->withSession($this->authed())->get('/users')
            ->assertInertia(fn (Assert $page) => $page->where('listComplete', true));
        $this->get('/users?cursor=abc')
            ->assertInertia(fn (Assert $page) => $page->where('listComplete', false));
    }

    public function test_account_list_is_not_complete_when_the_server_has_another_page(): void
    {
        Http::fake([
            '*auth/me' => Http::response(self::ADMIN),
            '*/api/v1/users?limit=50' => Http::response(['data' => [], 'next_cursor' => 'more']),
        ]);
        $this->withSession($this->authed())->get('/users')->assertInertia(fn (Assert $page) => $page->where('listComplete', false));
    }

    public function test_member_list_counts_roles_only_when_the_page_covers_every_member(): void
    {
        Http::fake([
            '*auth/me' => Http::response(self::ADMIN),
            '*memberships?limit=50' => Http::response(['data' => [], 'next_cursor' => null]),
            '*memberships?limit=50&cursor=abc' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);

        $this->withSession($this->authed())->get('/organizations/org-1/members')
            ->assertInertia(fn (Assert $page) => $page->where('listComplete', true));
        $this->get('/organizations/org-1/members?cursor=abc')
            ->assertInertia(fn (Assert $page) => $page->where('listComplete', false));
    }

    public function test_member_list_is_not_complete_when_the_server_has_another_page(): void
    {
        Http::fake([
            '*auth/me' => Http::response(self::ADMIN),
            '*memberships?limit=50' => Http::response(['data' => [], 'next_cursor' => 'more']),
        ]);
        $this->withSession($this->authed())->get('/organizations/org-1/members')->assertInertia(fn (Assert $page) => $page->where('listComplete', false));
    }

    public function test_member_list_is_not_declared_complete_when_the_server_fails(): void
    {
        Http::fake([
            '*auth/me' => Http::response(self::ADMIN),
            '*memberships?limit=50' => Http::response(['code' => 'database_unavailable'], 503),
        ]);

        $this->withSession($this->authed())->get('/organizations/org-1/members')
            ->assertInertia(fn (Assert $page) => $page->where('serverState', 'unavailable')->where('listComplete', false));
    }

    public function test_forbidden_members_page_shows_the_permission_state_without_claiming_access(): void
    {
        Http::fake([
            '*auth/me' => Http::response(self::ADMIN),
            '*memberships?limit=50' => Http::response(['code' => 'forbidden'], 403),
        ]);

        $this->withSession($this->authed())->get('/organizations/org-1/members')
            ->assertForbidden()
            ->assertSee('Sem permissão');
    }
}

<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

class ServerSessionFlowTest extends TestCase
{
    public function test_login_uses_server_and_stores_only_its_session_token(): void
    {
        Http::fake(['*' => Http::response(['token' => str_repeat('a', 64)], 200)]);

        $this->post('/login', [
            'username' => 'net-admin',
            'password' => 'correct horse battery staple',
            'totp' => '123456',
        ])->assertRedirect('/')->assertSessionHas('server_token', str_repeat('a', 64));
        $this->assertFalse(session()->has('password'));
        Http::assertSent(fn ($request) => $request->url() === 'http://127.0.0.1:8080/api/v1/auth/login'
            && $request['username'] === 'net-admin'
            && $request['totp'] === '123456');
    }

    public function test_dashboard_reads_user_and_organization_data_from_server(): void
    {
        Http::fake([
            '*auth/me' => Http::response([
                'id' => 'user-1', 'username' => 'net-admin', 'display_name' => 'Network Admin',
                'is_global_administrator' => true,
            ]),
            '*organizations?limit=50' => Http::response([
                'data' => [['id' => 'org-1', 'name' => 'Datacenter', 'status' => 'active', 'revision' => 2]],
                'next_cursor' => null,
            ]),
        ]);

        $this->withSession(['server_token' => str_repeat('b', 64)])
            ->get('/organizations')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Organizations/Index')
                ->where('serverState', 'ready')
                ->where('organizations.0.name', 'Datacenter')
                ->where('user.username', 'net-admin'));
    }

    public function test_organization_page_forwards_cursor_and_exposes_next_page(): void
    {
        Http::fake([
            '*auth/me' => Http::response([
                'id' => 'user-1', 'username' => 'net-admin', 'display_name' => 'Network Admin',
                'is_global_administrator' => true,
            ]),
            '*organizations?limit=50&cursor=abc123' => Http::response([
                'data' => [['id' => 'org-2', 'name' => 'Edge', 'status' => 'active', 'revision' => 1]],
                'next_cursor' => 'def456',
            ]),
        ]);

        $this->withSession(['server_token' => str_repeat('b', 64)])
            ->get('/organizations?cursor=abc123')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Organizations/Index')
                ->where('organizations.0.id', 'org-2')
                ->where('nextCursor', 'def456'));

        Http::assertSent(fn ($request) => str_contains($request->url(), '/api/v1/organizations?limit=50&cursor=abc123'));
    }

    public function test_server_login_failure_is_reported_without_persisting_credentials(): void
    {
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->from('/login')->post('/login', [
            'username' => 'net-admin', 'password' => 'wrong', 'totp' => '000000',
        ])->assertRedirect('/login')->assertSessionHasErrors('credentials');
        $this->assertFalse(session()->has('server_token'));
    }

    public function test_global_administrator_creates_an_organization_through_server_with_idempotency_key(): void
    {
        Http::fake(['*' => Http::response([
            'id' => 'org-new', 'name' => 'NOC', 'status' => 'active', 'revision' => 1,
        ], 201)]);

        $this->withSession(['server_token' => str_repeat('c', 64)])
            ->post('/organizations', ['name' => 'NOC'])
            ->assertRedirect('/organizations')
            ->assertSessionHas('success', 'Organização criada.');

        Http::assertSent(fn ($request) => $request->method() === 'POST'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations'
            && $request->hasHeader('Idempotency-Key')
            && $request['name'] === 'NOC');
    }

    public function test_organization_is_not_reported_as_created_when_server_denies_it(): void
    {
        Http::fake(['*' => Http::response(['code' => 'forbidden'], 403)]);

        $this->from('/organizations')
            ->withSession(['server_token' => str_repeat('d', 64)])
            ->post('/organizations', ['name' => 'NOC'])
            ->assertRedirect('/organizations')
            ->assertSessionHasErrors('organization');

        Http::assertSent(fn ($request) => $request->method() === 'POST'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations');
    }

    public function test_organization_is_not_reported_as_created_when_server_is_unavailable(): void
    {
        Http::fake(['*organizations' => fn () => throw new \RuntimeException('offline')]);

        $this->from('/organizations')
            ->withSession(['server_token' => str_repeat('e', 64)])
            ->post('/organizations', ['name' => 'NOC'])
            ->assertRedirect('/organizations')
            ->assertSessionHasErrors('organization');
    }

    public function test_members_are_loaded_from_server_for_the_selected_organization(): void
    {
        Http::fake([
            '*auth/me' => Http::response([
                'id' => 'user-1', 'username' => 'admin', 'display_name' => 'Admin',
                'is_global_administrator' => true,
            ]),
            '*memberships?limit=50' => Http::response([
                'data' => [[
                    'user_id' => 'user-2', 'username' => 'operator', 'display_name' => 'Operator',
                    'role' => 'operator', 'status' => 'active', 'revision' => 3,
                ]],
                'next_cursor' => null,
            ]),
        ]);

        $this->withSession(['server_token' => str_repeat('f', 64)])
            ->get('/organizations/org-1/members')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Organizations/Members')
                ->where('serverState', 'ready')
                ->where('members.0.username', 'operator')
                ->where('members.0.revision', 3));
    }

    public function test_member_creation_is_sent_to_server_with_idempotency_key(): void
    {
        Http::fake(['*' => Http::response([
            'user_id' => 'user-2', 'username' => 'operator', 'display_name' => 'Operator',
            'role' => 'operator', 'status' => 'active', 'revision' => 1,
        ], 201)]);

        $this->withSession(['server_token' => str_repeat('1', 64)])
            ->post('/organizations/org-1/members', [
                'username' => 'operator', 'role' => 'operator', 'idempotency_key' => 'web-create-1',
            ])
            ->assertRedirect('/organizations/org-1/members')
            ->assertSessionHas('success', 'Vínculo criado.');

        Http::assertSent(fn ($request) => $request->method() === 'POST'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/memberships'
            && $request->hasHeader('Idempotency-Key', 'web-create-1')
            && $request['role'] === 'operator');
    }

    public function test_member_role_update_uses_revision_and_idempotency(): void
    {
        Http::fake(['*' => Http::response([
            'user_id' => 'user-2', 'username' => 'operator', 'display_name' => 'Operator',
            'role' => 'reader', 'status' => 'revoked', 'revision' => 4,
        ], 200)]);

        $this->withSession(['server_token' => str_repeat('2', 64)])
            ->patch('/organizations/org-1/members/user-2', [
                'role' => 'reader', 'status' => 'revoked', 'revision' => 3,
                'idempotency_key' => 'web-update-1',
            ])
            ->assertRedirect('/organizations/org-1/members')
            ->assertSessionHas('success', 'Vínculo atualizado.');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/memberships/user-2'
            && $request->hasHeader('If-Match', '"3"')
            && $request->hasHeader('Idempotency-Key', 'web-update-1')
            && $request['status'] === 'revoked');
    }

    public function test_global_account_list_is_rendered_from_server(): void
    {
        Http::fake([
            '*auth/me' => Http::response(['id' => 'admin-1', 'username' => 'root', 'display_name' => 'Root', 'is_global_administrator' => true]),
            '*/api/v1/users?limit=50' => Http::response([
                'data' => [[
                    'id' => 'user-2', 'username' => 'operator', 'email' => null, 'display_name' => 'Operator',
                    'is_global_administrator' => false, 'status' => 'active', 'revision' => 1,
                ]],
                'next_cursor' => null,
            ]),
        ]);

        $this->withSession(['server_token' => str_repeat('3', 64)])
            ->get('/users')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Users/Index')
                ->where('serverState', 'ready')
                ->where('users.0.username', 'operator'));
    }

    public function test_account_creation_forwards_initial_totp_without_flashing_secrets(): void
    {
        Http::fake(['*/api/v1/users' => Http::response([
            'id' => 'user-new', 'username' => 'operator', 'email' => null, 'display_name' => 'Operator',
            'is_global_administrator' => false, 'status' => 'active', 'revision' => 1,
        ], 201)]);
        $secret = str_repeat('A', 32);
        $password = 'a sufficiently long passphrase';

        $this->withSession(['server_token' => str_repeat('4', 64)])
            ->post('/users', [
                'username' => 'operator', 'email' => '', 'display_name' => 'Operator',
                'password' => $password, 'password_confirmation' => $password,
                'totp_secret_base32' => $secret, 'totp_code' => '123456',
                'is_global_administrator' => false, 'idempotency_key' => 'new-user-op-1',
            ])
            ->assertRedirect('/users')
            ->assertSessionHas('success', 'Conta criada com TOTP validado pelo SERVER.')
            ->assertSessionMissing('_old_input');

        Http::assertSent(fn ($request) => $request->method() === 'POST'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/users'
            && $request->hasHeader('Idempotency-Key', 'new-user-op-1')
            && $request['password'] === $password
            && $request['totp_secret_base32'] === $secret
            && $request['totp_code'] === '123456');
    }

    public function test_invalid_account_creation_does_not_flash_password_or_totp_secret(): void
    {
        $password = 'short';
        $secret = str_repeat('A', 32);
        $this->from('/users')->withSession(['server_token' => str_repeat('5', 64)])
            ->post('/users', [
                'username' => 'operator', 'display_name' => 'Operator', 'password' => $password,
                'password_confirmation' => 'different', 'totp_secret_base32' => $secret,
                'totp_code' => '123456', 'idempotency_key' => 'new-user-invalid-1',
            ])
            ->assertRedirect('/users')
            ->assertSessionHasErrors(['password'])
            ->assertSessionMissing('_old_input');
        Http::assertNothingSent();
    }

    public function test_user_status_change_uses_revision_and_idempotency(): void
    {
        Http::fake(['*/api/v1/users/user-2' => Http::response([
            'id' => 'user-2', 'username' => 'operator', 'email' => null, 'display_name' => 'Operator',
            'is_global_administrator' => false, 'status' => 'suspended', 'revision' => 4,
        ])]);

        $this->withSession(['server_token' => str_repeat('6', 64)])
            ->patch('/users/user-2', ['status' => 'suspended', 'revision' => 3, 'idempotency_key' => 'user-suspend-1'])
            ->assertRedirect('/users')
            ->assertSessionHas('success', 'Estado da conta atualizado pelo SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/users/user-2'
            && $request->hasHeader('If-Match', '"3"')
            && $request->hasHeader('Idempotency-Key', 'user-suspend-1')
            && $request['status'] === 'suspended');
    }

    public function test_organization_status_change_uses_revision_and_idempotency(): void
    {
        Http::fake(['*/api/v1/organizations/org-1' => Http::response([
            'id' => 'org-1', 'name' => 'NOC', 'status' => 'suspended', 'revision' => 5,
        ])]);

        $this->withSession(['server_token' => str_repeat('7', 64)])
            ->patch('/organizations/org-1', ['status' => 'suspended', 'revision' => 4, 'idempotency_key' => 'org-suspend-1'])
            ->assertRedirect('/organizations')
            ->assertSessionHas('success', 'Estado da organização atualizado pelo SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1'
            && $request->hasHeader('If-Match', '"4"')
            && $request->hasHeader('Idempotency-Key', 'org-suspend-1')
            && $request['status'] === 'suspended');
    }

    public function test_asset_inventory_page_reads_a_server_cursor_page(): void
    {
        Http::fake([
            '*/api/v1/auth/me' => Http::response(['id' => 'user-1', 'username' => 'operator', 'display_name' => 'Operator', 'is_global_administrator' => false]),
            '*/api/v1/organizations/org-1/sites*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/api/v1/organizations/org-1/assets*' => Http::response([
                'data' => [[
                    'id' => 'asset-1', 'hostname' => 'edge-01.example.net', 'display_name' => 'Edge 01',
                    'management_ip' => '192.0.2.1', 'status' => 'active', 'observed_status' => 'unknown',
                    'revision' => 1, 'tags' => [], 'custom_fields' => (object) [],
                ]],
                'next_cursor' => 'deadbeef',
            ]),
        ]);

        $this->withSession(['server_token' => str_repeat('a', 64)])
            ->get('/organizations/org-1/assets?q=edge-01&status=active&observed_status=unknown')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Assets/Index')
                ->where('serverState', 'ready')
                ->where('assets.0.hostname', 'edge-01.example.net')
                ->where('assets.0.observed_status', 'unknown')
                ->where('filters.q', 'edge-01')
                ->where('filters.status', 'active')
                ->where('filters.observed_status', 'unknown')
                ->where('nextCursor', 'deadbeef'));

        Http::assertSent(fn ($request) => $request->method() === 'GET'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/assets?limit=50&q=edge-01&status=active&observed_status=unknown');
    }

    public function test_asset_create_forwards_inventory_fields_and_idempotency(): void
    {
        Http::fake(['*/api/v1/organizations/org-1/assets' => Http::response([
            'id' => 'asset-new', 'hostname' => 'edge-01.example.net', 'revision' => 1,
        ], 201)]);

        $this->withSession(['server_token' => str_repeat('b', 64)])
            ->post('/organizations/org-1/assets', [
                'hostname' => 'edge-01.example.net', 'display_name' => 'Edge 01',
                'management_ip' => '192.0.2.1', 'vendor' => 'Example', 'platform' => 'router',
                'model' => 'R-1', 'serial_number' => '', 'os_version' => '', 'site_id' => 'site-lab',
                'rack' => '', 'tenant' => '', 'asset_role' => 'edge', 'environment' => 'test',
                'criticality' => 'medium', 'status' => 'planned', 'tags' => ['lab', 'edge'],
                'custom_fields' => ['room' => 'A1'], 'idempotency_key' => 'asset-create-1',
            ])
            ->assertRedirect('/organizations/org-1/assets')
            ->assertSessionHas('success', 'Ativo cadastrado no SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'POST'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/assets'
            && $request->hasHeader('Idempotency-Key', 'asset-create-1')
            && $request['tags'] === ['lab', 'edge']
            && is_object($request['custom_fields']));
    }

    public function test_asset_edit_forwards_revision_precondition(): void
    {
        Http::fake(['*/api/v1/organizations/org-1/assets/asset-1' => Http::response([
            'id' => 'asset-1', 'hostname' => 'edge-01.example.net', 'revision' => 2,
        ])]);

        $this->withSession(['server_token' => str_repeat('c', 64)])
            ->patch('/organizations/org-1/assets/asset-1', [
                'hostname' => 'edge-01.example.net', 'display_name' => 'Edge Core',
                'management_ip' => '192.0.2.1', 'vendor' => 'Example', 'platform' => 'router',
                'model' => 'R-1', 'serial_number' => '', 'os_version' => '', 'site_id' => 'site-lab',
                'rack' => '', 'tenant' => '', 'asset_role' => 'edge', 'environment' => 'test',
                'criticality' => 'medium', 'status' => 'active', 'tags' => ['lab'],
                'custom_fields' => [], 'revision' => 1, 'idempotency_key' => 'asset-edit-1',
            ])
            ->assertRedirect('/organizations/org-1/assets')
            ->assertSessionHas('success', 'Ativo atualizado no SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/assets/asset-1'
            && $request->hasHeader('If-Match', '"1"')
            && $request->hasHeader('Idempotency-Key', 'asset-edit-1')
            && $request['display_name'] === 'Edge Core'
            && in_array('serial_number', $request['clear_fields'], true));
    }

    public function test_status_schedule_page_loads_schedules_agents_and_searchable_assets_from_server(): void
    {
        Http::fake([
            '*/api/v1/auth/me' => Http::response(['id' => 'admin-1', 'username' => 'root', 'display_name' => 'Root', 'is_global_administrator' => true]),
            '*/api/v1/organizations/org-1/status-agents?limit=100' => Http::response(['data' => [
                ['agent_instance_id' => str_repeat('a', 32), 'last_seen_at_unix_seconds' => 1_800_000_000],
            ], 'next_cursor' => null]),
            '*/api/v1/organizations/org-1/status-schedules?limit=100' => Http::response(['data' => [
                ['schedule_id' => 'schedule-1', 'asset_id' => 'asset-1', 'status' => 'active', 'revision' => 2],
            ], 'next_cursor' => null]),
            '*/api/v1/organizations/org-1/assets?limit=100&q=edge' => Http::response(['data' => [
                ['id' => 'asset-1', 'hostname' => 'edge-01.example.net', 'management_ip' => '192.0.2.1'],
            ], 'next_cursor' => null]),
        ]);

        $this->withSession(['server_token' => str_repeat('a', 64)])
            ->get('/organizations/org-1/status-schedules?asset_q=edge')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('StatusSchedules/Index')
                ->where('serverState', 'ready')
                ->where('agents.0.agent_instance_id', str_repeat('a', 32))
                ->where('schedules.0.schedule_id', 'schedule-1')
                ->where('assets.0.hostname', 'edge-01.example.net')
                ->where('assetQuery', 'edge'));
    }

    public function test_status_schedule_create_forwards_bounded_data_and_idempotency(): void
    {
        Http::fake(['*/api/v1/organizations/org-1/status-schedules' => Http::response([
            'schedule_id' => 'schedule-new', 'revision' => 1, 'status' => 'active',
        ], 201)]);

        $this->withSession(['server_token' => str_repeat('b', 64)])
            ->post('/organizations/org-1/status-schedules', [
                'agent_instance_id' => str_repeat('a', 32), 'asset_id' => 'asset-1', 'port' => 22,
                'interval_seconds' => 300, 'next_due_at_unix_seconds' => 1_800_000_100,
                'expires_at_unix_seconds' => 1_800_003_700, 'timeout_millis' => 1500,
                'idempotency_key' => 'schedule-create-1',
            ])
            ->assertRedirect('/organizations/org-1/status-schedules')
            ->assertSessionHas('success', 'Agenda gravada no SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'POST'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/status-schedules'
            && $request->hasHeader('Idempotency-Key', 'schedule-create-1')
            && $request['agent_instance_id'] === str_repeat('a', 32)
            && $request['port'] === 22);
    }

    public function test_status_schedule_edit_uses_revision_precondition_and_idempotency(): void
    {
        Http::fake(['*/api/v1/organizations/org-1/status-schedules/schedule-1' => Http::response([
            'schedule_id' => 'schedule-1', 'revision' => 3, 'status' => 'active',
        ])]);

        $this->withSession(['server_token' => str_repeat('c', 64)])
            ->patch('/organizations/org-1/status-schedules/schedule-1', [
                'agent_instance_id' => str_repeat('a', 32), 'asset_id' => 'asset-1', 'port' => 443,
                'interval_seconds' => 120, 'next_due_at_unix_seconds' => 1_800_000_100,
                'expires_at_unix_seconds' => 1_800_003_700, 'timeout_millis' => 2000,
                'revision' => 2, 'idempotency_key' => 'schedule-update-1',
            ])
            ->assertRedirect('/organizations/org-1/status-schedules')
            ->assertSessionHas('success', 'Agenda atualizada no SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/status-schedules/schedule-1'
            && $request->hasHeader('If-Match', '"2"')
            && $request->hasHeader('Idempotency-Key', 'schedule-update-1')
            && $request['port'] === 443);
    }

    public function test_status_schedule_revocation_uses_revision_precondition(): void
    {
        Http::fake(['*/api/v1/organizations/org-1/status-schedules/schedule-1' => Http::response([
            'schedule_id' => 'schedule-1', 'revision' => 4, 'status' => 'revoked',
        ])]);

        $this->withSession(['server_token' => str_repeat('d', 64)])
            ->delete('/organizations/org-1/status-schedules/schedule-1', [
                'revision' => 3, 'idempotency_key' => 'schedule-revoke-1',
            ])
            ->assertRedirect('/organizations/org-1/status-schedules')
            ->assertSessionHas('success', 'Revogação confirmada pelo SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'DELETE'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/status-schedules/schedule-1'
            && $request->hasHeader('If-Match', '"3"')
            && $request->hasHeader('Idempotency-Key', 'schedule-revoke-1'));
    }

    public function test_password_change_page_loads_identity_from_server(): void
    {
        Http::fake(['*auth/me' => Http::response([
            'id' => 'user-1', 'username' => 'net-admin', 'display_name' => 'Network Admin',
            'is_global_administrator' => true,
        ])]);

        $this->withSession(['server_token' => str_repeat('p', 64)])
            ->get('/settings/security')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Settings/Security')
                ->where('user.username', 'net-admin')
                ->where('serverState', 'ready'));
    }

    public function test_password_change_forwards_credentials_then_closes_web_session(): void
    {
        Http::fake(['*auth/password' => Http::response([], 204)]);

        $this->withSession(['server_token' => str_repeat('q', 64)])
            ->post('/account/password', [
                'current_password' => 'old long passphrase',
                'new_password' => 'a new secure passphrase for this account',
                'new_password_confirmation' => 'a new secure passphrase for this account',
                'totp' => '123456',
            ])
            ->assertRedirect('/login')
            ->assertSessionMissing('server_token');

        Http::assertSent(fn ($request) => $request->method() === 'POST'
            && str_ends_with($request->url(), '/api/v1/auth/password')
            && $request['current_password'] === 'old long passphrase'
            && $request['new_password'] === 'a new secure passphrase for this account'
            && $request['totp'] === '123456');
    }

    public function test_password_change_errors_do_not_flash_any_credentials(): void
    {
        Http::fake(['*auth/password' => Http::response([
            'code' => 'password_blocked', 'detail' => 'Choose another password.',
        ], 422)]);

        $this->from('/account/password')->withSession(['server_token' => str_repeat('r', 64)])
            ->post('/account/password', [
                'current_password' => 'old long passphrase',
                'new_password' => 'a new secure passphrase for this account',
                'new_password_confirmation' => 'a new secure passphrase for this account',
                'totp' => '123456',
            ])
            ->assertRedirect('/account/password')
            ->assertSessionHasErrors('new_password')
            ->assertSessionMissing('_old_input');
    }

    public function test_password_change_uncertain_server_result_is_not_claimed_as_failure(): void
    {
        Http::fake(['*auth/password' => Http::response(['code' => 'database_unavailable'], 503)]);

        $this->from('/account/password')->withSession(['server_token' => str_repeat('s', 64)])
            ->post('/account/password', [
                'current_password' => 'old long passphrase',
                'new_password' => 'a new secure passphrase for this account',
                'new_password_confirmation' => 'a new secure passphrase for this account',
                'totp' => '123456',
            ])
            ->assertRedirect('/account/password')
            ->assertSessionHasErrors(['service' => 'Não foi possível confirmar se a senha mudou. Entre novamente; se a autenticação falhar, repita o fluxo.'])
            ->assertSessionHas('server_token', str_repeat('s', 64))
            ->assertSessionMissing('_old_input');
    }

    public function test_totp_rotation_forwards_both_proofs_and_closes_web_session(): void
    {
        Http::fake(['*auth/totp' => Http::response([], 204)]);

        $this->withSession(['server_token' => str_repeat('t', 64)])
            ->post('/account/totp', [
                'current_password' => 'old long passphrase',
                'current_totp' => '123456',
                'new_secret_base32' => 'GU2TKNJVGU2TKNJVGU2TKNJVGU2TKNJV',
                'new_totp' => '654321',
            ])
            ->assertRedirect('/login')
            ->assertSessionMissing('server_token');

        Http::assertSent(fn ($request) => $request->method() === 'POST'
            && str_ends_with($request->url(), '/api/v1/auth/totp')
            && $request['current_password'] === 'old long passphrase'
            && $request['current_totp'] === '123456'
            && $request['new_secret_base32'] === 'GU2TKNJVGU2TKNJVGU2TKNJVGU2TKNJV'
            && $request['new_totp'] === '654321');
    }

    public function test_totp_rotation_failure_does_not_flash_secret_or_claim_success(): void
    {
        Http::fake(['*auth/totp' => Http::response(['code' => 'database_unavailable'], 503)]);
        $secret = 'GU2TKNJVGU2TKNJVGU2TKNJVGU2TKNJV';

        $this->from('/account/password')->withSession(['server_token' => str_repeat('u', 64)])
            ->post('/account/totp', [
                'current_password' => 'old long passphrase',
                'current_totp' => '123456',
                'new_secret_base32' => $secret,
                'new_totp' => '654321',
            ])
            ->assertRedirect('/account/password')
            ->assertSessionHasErrors('service')
            ->assertSessionHas('server_token', str_repeat('u', 64))
            ->assertSessionMissing('_old_input');
    }
}

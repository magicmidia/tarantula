<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

class AgentEnrollmentTest extends TestCase
{
    public function test_grant_page_reads_only_metadata_from_the_server(): void
    {
        Http::fake([
            '*/api/v1/auth/me' => Http::response(['id' => 'admin-1', 'username' => 'net-admin', 'display_name' => 'Net Admin', 'is_global_administrator' => true]),
            '*/api/v1/organizations/org-1/agent-enrollment-grants' => Http::response(['data' => [
                ['grant_id' => str_repeat('a', 32), 'status' => 'issued', 'issued_at_unix_seconds' => 1_800_000_000,
                    'expires_at_unix_seconds' => 1_800_001_800, 'consumed_at_unix_seconds' => null, 'revoked_at_unix_seconds' => null],
            ]]),
        ]);

        $this->withSession(['server_token' => str_repeat('b', 64)])
            ->get('/organizations/org-1/agent-enrollment-grants')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('AgentEnrollment/Index')
                ->where('serverState', 'ready')
                ->where('grants.0.grant_id', str_repeat('a', 32))
                ->missing('grants.0.enrollment_token'));

        Http::assertSent(fn ($request) => $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/agent-enrollment-grants'
            && $request->method() === 'GET'
            && $request->hasHeader('Authorization', 'Bearer '.str_repeat('b', 64)));
    }

    public function test_first_issue_flashes_the_one_time_secret_and_forwards_idempotency(): void
    {
        $secret = 'TARENR_'.str_repeat('a', 64);
        Http::fake([
            '*/api/v1/auth/me' => Http::response(['id' => 'admin-1', 'username' => 'net-admin', 'display_name' => 'Net Admin', 'is_global_administrator' => true]),
            '*/api/v1/organizations/org-1/agent-enrollment-grants' => Http::sequence()
                ->push([
                    'grant_id' => str_repeat('b', 32), 'status' => 'issued', 'expires_at_unix_seconds' => 1_800_001_800,
                    'enrollment_token' => $secret,
                ], 201)
                ->push(['data' => []])
                ->push(['data' => []]),
        ]);

        $this->withSession(['server_token' => str_repeat('c', 64)])
            ->post('/organizations/org-1/agent-enrollment-grants', [
                'expires_in_seconds' => 1800,
                'idempotency_key' => 'grant-create-001',
            ])
            ->assertRedirect('/organizations/org-1/agent-enrollment-grants')
            ->assertSessionHas('issuedGrantToken', fn (string $encryptedToken): bool => $encryptedToken !== $secret
                && Crypt::decryptString($encryptedToken) === $secret);

        $this->get('/organizations/org-1/agent-enrollment-grants')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('AgentEnrollment/Index')
                ->missing('issuedGrantToken')
                ->hasFlash('issuedGrantToken', $secret));
        $this->get('/organizations/org-1/agent-enrollment-grants')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->missing('issuedGrantToken')
                ->missingFlash('issuedGrantToken'));

        Http::assertSent(fn ($request) => $request->method() === 'POST'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/agent-enrollment-grants'
            && $request->hasHeader('Idempotency-Key', 'grant-create-001')
            && $request['expires_in_seconds'] === 1800);
    }

    public function test_idempotent_replay_does_not_reflash_a_secret(): void
    {
        Http::fake(['*/api/v1/organizations/org-1/agent-enrollment-grants' => Http::response([
            'grant_id' => str_repeat('b', 32), 'status' => 'issued', 'expires_at_unix_seconds' => 1_800_001_800,
            'enrollment_token' => null,
        ], 200)]);

        $this->withSession(['server_token' => str_repeat('c', 64)])
            ->post('/organizations/org-1/agent-enrollment-grants', [
                'expires_in_seconds' => 1800,
                'idempotency_key' => 'grant-create-001',
            ])
            ->assertRedirect('/organizations/org-1/agent-enrollment-grants')
            ->assertSessionMissing('issuedGrantToken')
            ->assertSessionHas('success');
    }

    public function test_revoke_is_reported_only_after_server_confirmation(): void
    {
        Http::fake(['*/api/v1/organizations/org-1/agent-enrollment-grants/*' => Http::response([], 204)]);

        $this->withSession(['server_token' => str_repeat('c', 64)])
            ->delete('/organizations/org-1/agent-enrollment-grants/'.str_repeat('a', 32))
            ->assertRedirect('/organizations/org-1/agent-enrollment-grants')
            ->assertSessionHas('success', 'Revogação confirmada pelo SERVER.');
    }

    private function agent(string $id, array $over = []): array
    {
        return $over + [
            'id' => $id, 'organization_id' => 'org-1', 'label' => 'Filial Sul', 'binding_status' => 'active', 'identity_status' => 'active',
            'bound_at_unix_seconds' => 1_700_000_000, 'binding_revoked_at_unix_seconds' => null,
            'presence' => ['state' => 'online', 'last_seen_at_unix_seconds' => 1_800_000_000],
            'reported' => ['version' => '1.4.0', 'platform' => 'linux-x86_64', 'reported_at_unix_seconds' => 1_800_000_000],
            'storage' => ['level' => 'low', 'free_mib' => 512, 'collection_paused' => false, 'reported_at_unix_seconds' => 1_800_000_000],
            'certificate' => ['not_after_unix_seconds' => 1_900_000_000], 'revision' => 3,
        ];
    }

    public function test_the_page_lists_the_agents_with_what_the_server_knows_and_a_failing_list_does_not_hide_the_grants(): void
    {
        $id = str_repeat('a', 32);
        Http::fake([
            '*/api/v1/auth/me' => Http::response(['id' => 'admin-1', 'username' => 'net-admin', 'display_name' => 'Net Admin', 'is_global_administrator' => false]),
            '*/api/v1/organizations/org-1/agent-enrollment-grants*' => Http::response(['data' => []]),
            '*/api/v1/organizations/org-1/agents?*' => Http::sequence()->push(['data' => [
                $this->agent($id, ['secret_extra' => 'x']),
                ['id' => 'not-an-agent'],
                $this->agent(str_repeat('b', 32), ['label' => null, 'storage' => null, 'certificate' => null, 'binding_status' => 'suspended']),
            ], 'next_cursor' => str_repeat('b', 32)])->push([], 503),
        ]);
        $session = ['server_token' => str_repeat('b', 64)];

        $this->withSession($session)->get('/organizations/org-1/agent-enrollment-grants')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('agentsState', 'ready')
            ->has('agents', 2)
            ->where('agents.0.id', $id)->where('agents.0.label', 'Filial Sul')->where('agents.0.revision', 3)
            ->where('agents.0.storage.free_mib', 512)->where('agents.0.certificate_not_after_unix_seconds', 1_900_000_000)
            ->missing('agents.0.secret_extra')
            ->where('agents.1.certificate_not_after_unix_seconds', null)->where('agents.1.storage', null)->where('agents.1.binding_status', 'suspended')
            ->where('agentsNextCursor', str_repeat('b', 32)));
        Http::assertSent(fn ($request) => str_contains($request->url(), '/organizations/org-1/agents?') && str_contains($request->url(), 'limit=50'));

        $this->withSession($session)->get('/organizations/org-1/agent-enrollment-grants')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('serverState', 'ready')->where('agentsState', 'unavailable')->where('agents', []));
    }

    public function test_revoking_the_binding_forwards_revision_key_and_proof_and_never_keeps_the_proof(): void
    {
        $id = str_repeat('a', 32);
        $url = "*/api/v1/organizations/org-1/agents/$id/revoke-binding";
        Http::fake([$url => Http::sequence()
            ->push($this->agent($id, ['binding_status' => 'revoked']), 200)
            ->push(['code' => 'reauthentication_failed', 'status' => 403], 403)]);
        $session = ['server_token' => str_repeat('c', 64)];

        $this->withSession($session)
            ->post("/organizations/org-1/agents/$id/revoke-binding", ['revision' => 3, 'totp_code' => '123456', 'idempotency_key' => 'revoke-binding-001'])
            ->assertRedirect('/organizations/org-1/agent-enrollment-grants')
            ->assertSessionHas('success')
            ->assertSessionMissing('totp_code');
        Http::assertSent(fn ($request) => $request->method() === 'POST' && str_contains($request->url(), "/agents/$id/revoke-binding")
            && $request->hasHeader('If-Match', '"3"') && $request->hasHeader('Idempotency-Key', 'revoke-binding-001')
            && $request->data() === ['totp_code' => '123456']);

        $this->withSession($session)
            ->post("/organizations/org-1/agents/$id/revoke-binding", ['revision' => 3, 'current_password' => 'wrong', 'idempotency_key' => 'revoke-binding-002'])
            ->assertSessionHasErrors('proof')
            ->assertSessionMissing('success');
        $this->post('/organizations/org-1/agents/zz/revoke-binding', ['revision' => 3, 'idempotency_key' => 'revoke-binding-003'])->assertNotFound();
    }

    public function test_reconfirming_forwards_revision_key_and_proof_and_names_the_second_factor_refusals(): void
    {
        $id = str_repeat('a', 32);
        Http::fake(["*/api/v1/organizations/org-1/agents/$id/reconfirm-binding" => Http::sequence()
            ->push($this->agent($id), 200)
            ->push(['code' => 'mfa_required', 'status' => 403], 403)
            ->push(['code' => 'organization_second_factor_required', 'status' => 403], 403)]);
        $session = ['server_token' => str_repeat('c', 64)];
        $body = ['revision' => 3, 'totp_code' => '123456', 'idempotency_key' => 'reconfirm-0001'];

        $this->withSession($session)->post("/organizations/org-1/agents/$id/reconfirm-binding", $body)
            ->assertRedirect('/organizations/org-1/agent-enrollment-grants')->assertSessionHas('success');
        Http::assertSent(fn ($request) => str_contains($request->url(), '/reconfirm-binding') && $request->hasHeader('If-Match', '"3"')
            && $request->hasHeader('Idempotency-Key', 'reconfirm-0001') && $request->data() === ['totp_code' => '123456']);

        $this->withSession($session)->post("/organizations/org-1/agents/$id/reconfirm-binding", $body)
            ->assertSessionHasErrors(['proof' => 'Esta ação exige o segundo fator ligado na sua conta. Ligue-o em Segurança e tente de novo.']);
        $this->withSession($session)->post("/organizations/org-1/agents/$id/reconfirm-binding", $body)
            ->assertSessionHasErrors('agent');
    }

    public function test_reenrolling_flashes_the_secret_once_and_a_replay_shows_none(): void
    {
        $id = str_repeat('a', 32);
        $secret = 'TARENR_'.str_repeat('d', 64);
        Http::fake(["*/api/v1/organizations/org-1/agents/$id/reenrollment-grants" => Http::sequence()
            ->push(['grant_id' => str_repeat('e', 32), 'status' => 'issued', 'expires_at_unix_seconds' => 1_800_001_800, 'enrollment_token' => $secret], 201)
            ->push(['grant_id' => str_repeat('e', 32), 'status' => 'issued', 'expires_at_unix_seconds' => 1_800_001_800, 'enrollment_token' => null], 200)
            ->push(['code' => 'agent_not_reenrollable', 'status' => 409], 409)]);
        $session = ['server_token' => str_repeat('c', 64)];
        $body = ['expires_in_seconds' => 600, 'totp_code' => '123456', 'idempotency_key' => 'reenroll-0001'];

        $this->withSession($session)->post("/organizations/org-1/agents/$id/reenrollment-grants", $body)
            ->assertRedirect('/organizations/org-1/agent-enrollment-grants')
            ->assertSessionHas('issuedGrantToken', fn (string $encrypted): bool => $encrypted !== $secret && Crypt::decryptString($encrypted) === $secret);
        Http::assertSent(fn ($request) => str_contains($request->url(), '/reenrollment-grants') && ! $request->hasHeader('If-Match')
            && $request->data() === ['expires_in_seconds' => 600, 'totp_code' => '123456']);

        $this->withSession($session)->post("/organizations/org-1/agents/$id/reenrollment-grants", $body)
            ->assertSessionMissing('issuedGrantToken')->assertSessionHas('success');
        $this->withSession($session)->post("/organizations/org-1/agents/$id/reenrollment-grants", $body)
            ->assertSessionHasErrors('agent');
    }

    public function test_the_label_is_set_or_cleared_with_the_revision(): void
    {
        $id = str_repeat('a', 32);
        Http::fake(["*/api/v1/organizations/org-1/agents/$id" => Http::response($this->agent($id), 200)]);
        $session = ['server_token' => str_repeat('c', 64)];

        $this->withSession($session)->patch("/organizations/org-1/agents/$id", ['label' => '  Filial Norte ', 'revision' => 3, 'idempotency_key' => 'label-000001'])->assertSessionHas('success');
        $this->withSession($session)->patch("/organizations/org-1/agents/$id", ['label' => '', 'revision' => 3, 'idempotency_key' => 'label-000002'])->assertSessionHas('success');
        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->hasHeader('If-Match', '"3"') && $request->data() === ['label' => 'Filial Norte']);
        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->data() === ['clear_fields' => ['label']]);
    }
}

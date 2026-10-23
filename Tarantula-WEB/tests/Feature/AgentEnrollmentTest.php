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
}

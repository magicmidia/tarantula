<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * Configurações > Escrita (A7; 04-T7, DEC-020/024/035): política de escrita offline e autorizações de escrita. A WEB só adapta: não decide papel, prova,
 * teto nem se a revogação cabe; mostra o que o SERVER respondeu e NUNCA deixa a prova (código ou senha, só no corpo) em resposta, sessão, URL ou log.
 */
class WriteSettingsTest extends TestCase
{
    private const TOKEN = 'write-token-0123456789abcdef0123456789abcdef0123456789abcdef0123456789';

    private const TOTP = '482915';

    private const PASSWORD = 'senha-sentinela-Zq81!';

    private const PAGE = '/organizations/org-1/settings/write';

    private const AUTH = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';

    private function policy(array $override = []): array
    {
        return $override + ['offline_write_enabled' => false, 'ceilings' => ['manual' => null, 'restore' => 0, 'remediation' => 3600],
            'effective_ceilings' => ['manual' => 14400, 'restore' => 0, 'remediation' => 3600], 'max_ceiling_seconds' => 604800, 'row_version' => 3, 'updated_by' => 'u-admin'];
    }

    private function authorization(array $override = []): array
    {
        return $override + ['id' => self::AUTH, 'change_id' => 'chg-1', 'asset_id' => 'as-1', 'agent_id' => 'ag-1', 'origin' => 'manual', 'authorized_by' => 'u-admin', 'action_type' => 'manual',
            'offline_ok' => true, 'state' => 'issued', 'issued_at_unix_seconds' => 1_777_000_000, 'not_before_unix_seconds' => 1_777_000_000, 'valid_until_unix_seconds' => 1_777_014_400,
            'revoked_at_unix_seconds' => null, 'revoked_code' => null, 'row_version' => 2];
    }

    private function fake(array $first = []): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake($first + [
            '*/organizations/org-1/write-policy' => Http::response($this->policy()),
            '*/organizations/org-1/write-authorizations?*' => Http::response(['data' => [$this->authorization(), $this->authorization(['id' => str_repeat('b', 32), 'state' => 'expired'])], 'next_cursor' => 'c2']),
            '*/organizations/org-1/write-authorizations/*/revoke' => Http::response($this->authorization(['state' => 'revoked', 'revoked_code' => 'cancelled', 'revoked_at_unix_seconds' => 1_777_000_500, 'row_version' => 3]) + ['cancel' => 'done']),
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => false]),
            '*/organizations/org-1/memberships*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/api/v1/organizations?limit=50' => Http::response(['data' => [['id' => 'org-1', 'name' => 'org-um', 'status' => 'active']], 'next_cursor' => null]),
            '*/api/v1/instance' => Http::response(['instance_name' => 'inst', 'revision' => 1]),
        ]);
    }

    private function sent(string $method, string $suffix): ?Request
    {
        $found = Http::recorded(fn (Request $request) => $request->method() === $method && str_ends_with(strtok($request->url(), '?'), $suffix))->last();

        return $found[0] ?? null;
    }

    private function authed()
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN]);
    }

    public function test_the_screen_shows_the_policy_and_the_authorizations_with_only_the_known_fields(): void
    {
        $leak = $this->authorization() + ['signature' => 'SEGREDO-ASSINATURA', 'config_hash' => 'SEGREDO-HASH'];
        $this->fake(['*/organizations/org-1/write-authorizations?*' => Http::response(['data' => [$leak], 'next_cursor' => 'c2'])]);

        $response = $this->authed()->get(self::PAGE.'?state=issued&cursor=abc')->assertOk();
        $response->assertInertia(fn (Assert $page) => $page->component('Settings/Write')->where('organizationId', 'org-1')->where('policy.state', 'ready')->where('policy.data.row_version', 3)
            ->where('policy.data.ceilings.restore', 0)->where('policy.data.effective_ceilings.manual', 14400)->where('authorizations.state', 'ready')->where('authorizations.data.0.id', self::AUTH)
            ->where('authorizations.nextCursor', 'c2')->where('filter', 'issued'));
        $this->assertStringNotContainsString('SEGREDO', (string) $response->getContent());
        $url = $this->sent('GET', '/write-authorizations')->url();
        $this->assertStringContainsString('state=issued', $url);
        $this->assertStringContainsString('cursor=abc', $url);
    }

    public function test_a_hostile_filter_is_dropped_and_a_failure_never_looks_like_an_empty_list(): void
    {
        $this->fake();
        $this->authed()->get(self::PAGE.'?state=drop%20table')->assertOk();
        $this->assertStringNotContainsString('state=', $this->sent('GET', '/write-authorizations')->url());

        foreach ([[403, 'forbidden'], [503, 'unavailable']] as [$status, $state]) {
            $this->fake(['*/organizations/org-1/write-authorizations?*' => Http::response(['code' => 'x'], $status), '*/organizations/org-1/write-policy' => Http::response(['code' => 'x'], $status)]);
            $this->authed()->get(self::PAGE)->assertOk()->assertInertia(fn (Assert $page) => $page->where('authorizations.state', $state)->where('authorizations.data', [])->where('policy.state', $state)->where('policy.data', null));
        }
        // Forma fora do contrato (estado inventado): lista inválida, nunca vazia.
        $this->fake(['*/organizations/org-1/write-authorizations?*' => Http::response(['data' => [$this->authorization(['state' => 'mágico'])], 'next_cursor' => null])]);
        $this->authed()->get(self::PAGE)->assertInertia(fn (Assert $page) => $page->where('authorizations.state', 'unavailable')->where('authorizations.data', []));
    }

    public function test_the_screen_needs_a_session_and_an_unknown_organization_is_not_found(): void
    {
        $this->fake(['*/organizations/org-1/write-authorizations?*' => Http::response([], 404), '*/organizations/org-1/write-policy' => Http::response([], 404)]);
        $this->authed()->get(self::PAGE)->assertNotFound();
        $this->fake();
        $this->flushSession();
        $this->get(self::PAGE)->assertRedirect('/login');
        $this->assertNull($this->sent('GET', '/write-policy'));
    }

    public function test_saving_the_policy_relays_the_whole_document_the_revision_and_the_proof_only_in_the_body(): void
    {
        $this->fake(['*/organizations/org-1/write-policy' => Http::response($this->policy(['offline_write_enabled' => true, 'row_version' => 4]))]);

        $response = $this->authed()->putJson(self::PAGE, ['offline_write_enabled' => true, 'ceilings' => ['manual' => 7200, 'restore' => null, 'remediation' => 900], 'totp_code' => self::TOTP, 'revision' => 3]);

        $response->assertOk()->assertJson(['ok' => true, 'data' => ['offline_write_enabled' => true, 'row_version' => 4]]);
        $request = $this->sent('PUT', '/write-policy');
        $this->assertSame(['offline_write_enabled' => true, 'ceilings' => ['manual' => 7200, 'remediation' => 900], 'totp_code' => self::TOTP], json_decode($request->body(), true));
        $this->assertSame('"3"', $request->header('If-Match')[0]);
        $this->assertStringNotContainsString(self::TOTP, (string) $response->getContent());
        $this->assertStringNotContainsString(self::TOTP, json_encode(session()->all(), JSON_PARTIAL_OUTPUT_ON_ERROR));
        $this->assertStringNotContainsString(self::TOTP, $request->url());
        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
    }

    public function test_the_password_proof_of_an_account_without_a_second_factor_goes_in_its_own_field_and_an_empty_ceiling_set_is_still_an_object(): void
    {
        $this->fake();
        $response = $this->authed()->putJson(self::PAGE, ['offline_write_enabled' => true, 'ceilings' => [], 'current_password' => self::PASSWORD, 'revision' => 3]);

        $response->assertOk();
        $this->assertStringNotContainsString(self::PASSWORD, (string) $response->getContent());
        $this->assertSame('{"offline_write_enabled":true,"ceilings":{},"current_password":"'.self::PASSWORD.'"}', $this->sent('PUT', '/write-policy')->body());
    }

    public function test_the_web_does_not_decide_whether_a_proof_is_needed_and_relays_the_refusals_with_their_code(): void
    {
        foreach ([[403, 'reauthentication_failed'], [429, 'reauthentication_locked'], [403, 'forbidden'], [412, 'precondition_failed']] as [$status, $code]) {
            $this->fake(['*/organizations/org-1/write-policy' => Http::response(['code' => $code], $status)]);
            $this->authed()->putJson(self::PAGE, ['offline_write_enabled' => true, 'ceilings' => (object) [], 'revision' => 3])
                ->assertStatus($status)->assertJson(['ok' => false, 'state' => 'refused', 'status' => $status, 'code' => $code]);
            $this->assertArrayNotHasKey('totp_code', $this->sent('PUT', '/write-policy')->data());
        }
    }

    public function test_a_failure_after_sending_is_uncertain_never_a_not_done(): void
    {
        foreach ([fn () => throw new ConnectionException('fora'), fn () => Http::response(['code' => 'database_unavailable'], 503), fn () => Http::response(['offline_write_enabled' => 'sim'], 200)] as $answer) {
            $this->fake(['*/organizations/org-1/write-policy' => $answer]);
            $this->authed()->putJson(self::PAGE, ['offline_write_enabled' => true, 'ceilings' => ['manual' => 900], 'totp_code' => self::TOTP, 'revision' => 3])->assertOk()->assertJson(['ok' => false, 'state' => 'uncertain']);
        }
    }

    public function test_an_invalid_policy_never_reaches_the_server(): void
    {
        $this->fake();
        foreach ([
            ['offline_write_enabled' => 'talvez', 'ceilings' => [], 'revision' => 3],
            ['offline_write_enabled' => true, 'revision' => 3],
            ['offline_write_enabled' => true, 'ceilings' => ['manual' => 604801], 'revision' => 3],
            ['offline_write_enabled' => true, 'ceilings' => ['manual' => -1], 'revision' => 3],
            ['offline_write_enabled' => true, 'ceilings' => [], 'totp_code' => '12', 'revision' => 3],
            ['offline_write_enabled' => true, 'ceilings' => []],
        ] as $input) {
            $this->authed()->putJson(self::PAGE, $input)->assertStatus(400)->assertJson(['ok' => false, 'code' => 'invalid_request']);
        }
        $this->assertNull($this->sent('PUT', '/write-policy'));
    }

    public function test_revoking_sends_the_revision_without_a_body_and_shows_what_happened_to_the_change(): void
    {
        $this->fake();
        $this->authed()->postJson('/organizations/org-1/write-authorizations/'.self::AUTH.'/revoke', ['revision' => 2])
            ->assertOk()->assertJson(['ok' => true, 'data' => ['state' => 'revoked', 'cancel' => 'done']]);
        $request = $this->sent('POST', '/write-authorizations/'.self::AUTH.'/revoke');
        $this->assertSame('"2"', $request->header('If-Match')[0]);
        $this->assertSame([], $request->data());

        $this->fake(['*/write-authorizations/*/revoke' => Http::response($this->authorization(['state' => 'issued']) + ['cancel' => 'requested'])]);
        $this->authed()->postJson('/organizations/org-1/write-authorizations/'.self::AUTH.'/revoke', ['revision' => 2])->assertJson(['ok' => true, 'data' => ['cancel' => 'requested']]);
    }

    public function test_the_refusals_of_a_revocation_reach_the_screen_and_a_bad_request_never_reaches_the_server(): void
    {
        foreach ([[409, 'change_in_progress'], [409, 'authorization_final'], [412, 'precondition_failed'], [403, 'forbidden'], [404, 'not_found']] as [$status, $code]) {
            $this->fake(['*/write-authorizations/*/revoke' => Http::response(['code' => $code], $status)]);
            $this->authed()->postJson('/organizations/org-1/write-authorizations/'.self::AUTH.'/revoke', ['revision' => 2])->assertStatus($status)->assertJson(['ok' => false, 'code' => $code]);
        }
        $this->fake();
        $this->authed()->postJson('/organizations/org-1/write-authorizations/'.self::AUTH.'/revoke', [])->assertStatus(400);
        $this->authed()->postJson('/organizations/org-1/write-authorizations/..%2Fx/revoke', ['revision' => 2])->assertNotFound();
        $this->assertNull($this->sent('POST', '/revoke'));

        // Resposta do SERVER sem o resultado do cancelamento: incerta, nunca "revogada".
        $this->fake(['*/write-authorizations/*/revoke' => Http::response($this->authorization(['state' => 'revoked']))]);
        $this->authed()->postJson('/organizations/org-1/write-authorizations/'.self::AUTH.'/revoke', ['revision' => 2])->assertJson(['ok' => false, 'state' => 'uncertain']);
    }
}

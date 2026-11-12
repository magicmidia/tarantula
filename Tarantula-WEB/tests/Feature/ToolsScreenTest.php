<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * Ferramentas (05-T10) sobre a API REAL (admin.openapi.yaml) com o SERVER simulado e valores sentinela. A WEB só adapta: aqui se prova que escopo, execução, candidato e
 * resultado vêm da API (nada do mockup), que o SERVER decide (erros `422 target_out_of_scope`, `429`, `409` chegam com o código; a sessão "administrador global" não muda nada),
 * que a evidência da rede é reduzida ao vocabulário conhecido e tratada como texto, que o endereço de um ativo nunca é enviado pela WEB e que resultado incerto nunca vira "não foi feito".
 */
class ToolsScreenTest extends TestCase
{
    private const TOKEN = 'tools-token-0123456789abcdef0123456789abcdef0123456789abcdef0123';

    private const API = '/organizations/org-1/tools/api';

    private const AGENT = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    private function scope(array $o = []): array
    {
        return $o + ['id' => 'sc1', 'revision' => 2, 'state' => 'enabled', 'name' => 'Matriz', 'site_id' => 'site-1', 'agent_id' => self::AGENT, 'allow' => ['192.0.2.0/24'], 'exclude' => [], 'tcp_ports' => [22, 443],
            'protocols' => ['icmp', 'tcp', 'snmp'], 'snmp_credentials' => ['cred-1'], 'allow_snmp_v2c' => false, 'window' => null, 'max_hosts' => 256, 'rate_hosts_per_second' => 10, 'concurrency' => 16,
            'changed_by' => 'u1', 'created_at_unix_seconds' => 1, 'updated_at_unix_seconds' => 2];
    }

    private function scanRun(array $o = []): array
    {
        return $o + ['id' => 'r1', 'scope_id' => 'sc1', 'scope_revision' => 2, 'scope_name' => 'Matriz', 'state' => 'running', 'wait_reason' => null, 'progress' => 40, 'cancel_requested' => false, 'targets' => ['192.0.2.0/25'],
            'tcp_ports' => [22], 'protocols' => ['icmp'], 'effective_hosts' => 126, 'summary' => ['received_hosts' => 3, 'batches' => 1, 'sanitized_fields' => 2, 'probed' => 60, 'alive' => 3, 'icmp_unavailable' => 0, 'oculto' => 9],
            'failure_code' => null, 'stopped_reason' => null, 'requested_by' => 'u1', 'authorized_until_unix_seconds' => 9_999_999_999, 'created_at_unix_seconds' => 5, 'started_at_unix_seconds' => 6, 'finished_at_unix_seconds' => null, 'revision' => 3];
    }

    private function candidate(array $o = []): array
    {
        return $o + ['id' => 'c1', 'ip' => '192.0.2.7', 'scope_id' => 'sc1', 'site_id' => 'site-1', 'state' => 'new', 'match_kind' => null, 'matched_asset_ids' => [], 'registered_asset_id' => null, 'registered_resolution' => null,
            'first_seen_at_unix_seconds' => 1, 'last_seen_at_unix_seconds' => 2, 'seen_count' => 1, 'identity_changed_at_unix_seconds' => null, 'revision' => 4,
            'evidence' => ['ip' => '192.0.2.7', 'via' => 'icmp', 'latency_ms' => 3, 'ports' => [22], 'ssh_banner' => 'SSH-2.0-x', 'snmp' => ['sys_name' => 'sw-lab', 'sys_descr' => 'Switch', 'serial' => 'SN1'], 'mac' => 'aa:bb:cc:dd:ee:ff']];
    }

    private function check(array $o = []): array
    {
        return $o + ['id' => 'pc1', 'mode' => 'scope', 'scope_id' => 'sc1', 'scope_revision' => 2, 'asset_id' => null, 'ip' => '192.0.2.7', 'ports' => [22, 23], 'state' => 'completed', 'wait_reason' => null, 'failure_code' => null,
            'results' => [['port' => 22, 'state' => 'open', 'latency_ms' => 4], ['port' => 23, 'state' => 'filtered', 'latency_ms' => null]], 'requested_by' => 'u1', 'authorized_until_unix_seconds' => 9_999_999_999,
            'created_at_unix_seconds' => 1, 'started_at_unix_seconds' => 2, 'finished_at_unix_seconds' => 3, 'revision' => 5];
    }

    private function fake(array|callable $first = []): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake(is_callable($first) ? $first : $first + [
            '*/organizations/org-1/discovery-scopes/sc1' => Http::response($this->scope(['revision' => 3])),
            '*/organizations/org-1/discovery-scopes*' => Http::response(['data' => [$this->scope()], 'next_cursor' => null]),
            '*/organizations/org-1/discovery-runs/r1/cancel' => Http::response($this->scanRun(['state' => 'running', 'cancel_requested' => true, 'revision' => 4])),
            '*/organizations/org-1/discovery-runs/r1' => Http::response($this->scanRun()),
            '*/organizations/org-1/discovery-runs*' => Http::response(['data' => [$this->scanRun()], 'next_cursor' => null]),
            '*/organizations/org-1/discovery-candidates/c1/*' => Http::response($this->candidate(['state' => 'ignored', 'revision' => 5])),
            '*/organizations/org-1/discovery-candidates*' => Http::response(['data' => [$this->candidate()], 'next_cursor' => null]),
            '*/organizations/org-1/port-checks/pc1/cancel' => Http::response($this->check(['state' => 'cancelled'])),
            '*/organizations/org-1/port-checks/pc1' => Http::response($this->check()),
            '*/organizations/org-1/port-checks' => Http::response(['id' => 'pc1', 'state' => 'queued', 'wait_reason' => 'waiting_agent', 'mode' => 'scope', 'scope_id' => 'sc1', 'scope_revision' => 2, 'authorized_until_unix_seconds' => 9_999_999_999, 'created_at_unix_seconds' => 1], 202),
            '*/organizations/org-1/memberships*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/problem-reports*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/agents*' => Http::response(['data' => [['id' => self::AGENT, 'label' => 'coletor', 'binding_status' => 'active', 'extra' => 'x']], 'next_cursor' => null]),
            '*/organizations/org-1/credentials*' => Http::response(['data' => [['id' => 'cred-1', 'name' => 'snmp-descoberta', 'type' => 'snmp_v3', 'purpose' => 'discovery', 'state' => 'active'], ['id' => 'cred-2', 'name' => 'coleta', 'type' => 'ssh', 'purpose' => 'collection', 'state' => 'active']], 'next_cursor' => null]),
            '*/organizations/org-1/sites*' => Http::response(['data' => [['id' => 'site-1', 'name' => 'Matriz']], 'next_cursor' => null]),
            '*/organizations/org-1/assets*' => Http::response(['data' => [['id' => 'a1', 'hostname' => 'sw-1', 'display_name' => null, 'management_ip' => '192.0.2.10']], 'next_cursor' => null]),
        ]);
    }

    private function authed(array $user = ['is_global_administrator' => false])
    {
        $this->app->forgetScopedInstances();

        return $this->withoutVite()->withSession(['server_token' => self::TOKEN, 'server_user' => $user + ['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA']]);
    }

    private function sent(string $method, string $suffix): ?Request
    {
        $found = Http::recorded(fn (Request $r) => $r->method() === $method && str_ends_with(strtok($r->url(), '?'), $suffix))->last();

        return $found[0] ?? null;
    }

    private function key(): string
    {
        return 'key-'.bin2hex(random_bytes(8));
    }

    // ---------------------------------------------------------------- página

    public function test_the_page_hints_follow_the_role_and_the_tab_comes_from_a_closed_list(): void
    {
        $this->fake();
        $this->authed()->get('/organizations/org-1/tools?tab=portas')->assertOk()->assertInertia(fn (Assert $p) => $p->component('Tools/Index')->where('tab', 'portas')->where('caps.admin', true)->where('caps.operate', true));
        $this->authed()->get('/organizations/org-1/tools?tab=<script>')->assertInertia(fn (Assert $p) => $p->where('tab', 'scanner'));
        $this->fake(['*/organizations/org-1/memberships*' => Http::response([], 403), '*/organizations/org-1/problem-reports*' => Http::response([], 403)]);
        $this->authed()->get('/organizations/org-1/tools')->assertInertia(fn (Assert $p) => $p->where('caps.admin', false)->where('caps.operate', false));
    }

    public function test_the_page_and_every_api_route_require_a_server_session(): void
    {
        $this->fake();
        $this->withoutVite()->get('/organizations/org-1/tools')->assertRedirect();
        $this->withoutVite()->getJson(self::API.'/scopes')->assertRedirect();
        $this->withoutVite()->postJson(self::API.'/runs', [])->assertRedirect();
        $this->withoutVite()->postJson(self::API.'/port-checks', [])->assertRedirect();
    }

    // ---------------------------------------------------------------- escopos

    public function test_scopes_come_from_the_api_reduced_to_known_fields_and_an_operator_with_no_grant_sees_an_empty_list_not_an_error(): void
    {
        $scope = $this->scope();
        $scope['credencial_em_claro'] = 'segredo-plantado';
        $this->fake(['*/organizations/org-1/discovery-scopes*' => Http::response(['data' => [$scope], 'next_cursor' => 'proximo'])]);
        $r = $this->authed()->getJson(self::API.'/scopes')->assertOk();
        $r->assertJsonPath('data.scopes.0.name', 'Matriz')->assertJsonPath('data.scopes.0.snmp_credentials.0', 'cred-1')->assertJsonPath('data.next_cursor', 'proximo');
        $this->assertStringNotContainsString('segredo-plantado', $r->getContent());
        $this->fake(['*/organizations/org-1/discovery-scopes*' => Http::response(['data' => [], 'next_cursor' => null])]);
        $this->authed()->getJson(self::API.'/scopes')->assertOk()->assertJsonPath('ok', true)->assertJsonPath('data.scopes', []);
        $this->fake(['*/organizations/org-1/discovery-scopes*' => Http::response(['code' => 'forbidden'], 403)]);
        $this->authed()->getJson(self::API.'/scopes')->assertStatus(403)->assertJsonPath('state', 'refused')->assertJsonPath('status', 403);
        $this->fake(['*/organizations/org-1/discovery-scopes*' => Http::response(['data' => [['id' => 'x']]])]);
        $this->authed()->getJson(self::API.'/scopes')->assertJsonPath('state', 'unavailable');
    }

    public function test_creating_and_editing_a_scope_forwards_the_whole_scope_with_idempotency_and_if_match(): void
    {
        $this->fake(['*/organizations/org-1/discovery-scopes' => Http::response($this->scope(['revision' => 1]), 201)]);
        $body = ['name' => 'Matriz', 'site_id' => 'site-1', 'agent_id' => self::AGENT, 'allow' => ['192.0.2.0/24'], 'exclude' => ['192.0.2.1/32'], 'tcp_ports' => [22, 443], 'protocols' => ['icmp', 'tcp'],
            'snmp_credentials' => ['cred-1'], 'allow_snmp_v2c' => false, 'window' => null, 'max_hosts' => 100, 'rate_hosts_per_second' => 5, 'concurrency' => 8, 'state' => 'enabled'];
        $key = $this->key();
        $this->authed()->postJson(self::API.'/scopes', $body + ['idempotency_key' => $key])->assertOk()->assertJsonPath('data.scope.revision', 1);
        $sent = $this->sent('POST', '/discovery-scopes');
        $this->assertSame($key, $sent->header('Idempotency-Key')[0]);
        $this->assertSame($body, $sent->data());

        $this->fake();
        $this->authed()->putJson(self::API.'/scopes/sc1', $body + ['revision' => 2, 'idempotency_key' => $this->key()])->assertOk()->assertJsonPath('data.scope.revision', 3);
        $this->assertSame('"2"', $this->sent('PUT', '/discovery-scopes/sc1')->header('If-Match')[0]);
        $this->authed()->deleteJson(self::API.'/scopes/sc1', ['revision' => 3, 'idempotency_key' => $this->key()])->assertOk();
        $this->assertSame('"3"', $this->sent('DELETE', '/discovery-scopes/sc1')->header('If-Match')[0]);
    }

    public function test_the_servers_scope_refusals_reach_the_screen_with_their_codes_and_the_session_role_decides_nothing(): void
    {
        $body = ['name' => 'X', 'agent_id' => self::AGENT, 'allow' => ['8.8.8.0/24'], 'protocols' => ['icmp']];
        foreach (['range_not_private' => 422, 'credential_not_allowed' => 422, 'limit_over_ceiling' => 422, 'scope_name_taken' => 409] as $code => $status) {
            $this->fake(['*/organizations/org-1/discovery-scopes' => Http::response(['code' => $code], $status)]);
            $this->authed(['is_global_administrator' => true])->postJson(self::API.'/scopes', $body + ['idempotency_key' => $this->key()])->assertStatus($status)->assertJsonPath('code', $code)->assertJsonPath('state', 'refused');
        }
        $this->fake(['*/organizations/org-1/discovery-scopes' => Http::response(['code' => 'forbidden'], 403)]);
        $this->authed(['is_global_administrator' => true])->postJson(self::API.'/scopes', $body + ['idempotency_key' => $this->key()])->assertStatus(403);
        // controle positivo: o mesmo corpo, autorizado pelo SERVER, é aceito
        $this->fake(['*/organizations/org-1/discovery-scopes' => Http::response($this->scope(), 201)]);
        $this->authed()->postJson(self::API.'/scopes', $body + ['idempotency_key' => $this->key()])->assertOk()->assertJsonPath('ok', true);
    }

    public function test_pickers_list_only_discovery_credentials_and_known_fields(): void
    {
        $this->fake();
        $creds = $this->authed()->getJson(self::API.'/pickers?part=credentials')->assertOk();
        $creds->assertJsonCount(1, 'data.credentials')->assertJsonPath('data.credentials.0.id', 'cred-1');
        $this->assertStringNotContainsString('cred-2', $creds->getContent(), 'perfil de outra finalidade nunca é oferecido a um escopo');
        $agents = $this->authed()->getJson(self::API.'/pickers?part=agents')->assertOk()->assertJsonPath('data.agents.0.label', 'coletor');
        $this->assertStringNotContainsString('"extra"', $agents->getContent());
        $this->authed()->getJson(self::API.'/pickers?part=assets&q=sw')->assertJsonPath('data.assets.0.hostname', 'sw-1');
        $this->authed()->getJson(self::API.'/pickers?part=sites')->assertJsonPath('data.sites.0.name', 'Matriz');
        $this->fake(['*/organizations/org-1/credentials*' => Http::response(['code' => 'forbidden'], 403)]);
        $this->authed()->getJson(self::API.'/pickers?part=credentials')->assertStatus(403)->assertJsonPath('state', 'refused');
    }

    // ---------------------------------------------------------------- execuções

    public function test_a_scan_request_forwards_only_the_documented_fields_and_returns_the_receipt(): void
    {
        $this->fake(['*/organizations/org-1/discovery-runs' => Http::response(['id' => 'r1', 'state' => 'queued', 'wait_reason' => 'waiting_agent', 'scope_id' => 'sc1', 'scope_revision' => 2, 'effective_hosts' => 126, 'authorized_until_unix_seconds' => 9_999_999_999, 'created_at_unix_seconds' => 5], 202)]);
        $key = $this->key();
        $this->authed()->postJson(self::API.'/runs', ['scope_id' => 'sc1', 'targets' => ['192.0.2.0/25'], 'tcp_ports' => [22], 'idempotency_key' => $key, 'ignorado' => 'x'])
            ->assertOk()->assertJsonPath('data.id', 'r1')->assertJsonPath('data.effective_hosts', 126)->assertJsonPath('data.wait_reason', 'waiting_agent');
        $sent = $this->sent('POST', '/discovery-runs');
        $this->assertSame($key, $sent->header('Idempotency-Key')[0]);
        $this->assertSame(['scope_id' => 'sc1', 'targets' => ['192.0.2.0/25'], 'tcp_ports' => [22]], $sent->data());
    }

    public function test_a_range_outside_the_scope_shows_the_servers_422_and_the_other_refusals_keep_their_codes(): void
    {
        foreach ([[422, 'target_out_of_scope'], [409, 'scope_disabled'], [429, 'discovery_limit_reached'], [403, 'forbidden'], [422, 'over_host_limit']] as [$status, $code]) {
            $this->fake(['*/organizations/org-1/discovery-runs' => Http::response(['code' => $code], $status, $status === 429 ? ['Retry-After' => '12'] : [])]);
            $r = $this->authed(['is_global_administrator' => true])->postJson(self::API.'/runs', ['scope_id' => 'sc1', 'targets' => ['10.0.0.0/8'], 'idempotency_key' => $this->key()])
                ->assertStatus($status)->assertJsonPath('code', $code);
            if ($status === 429) {
                $r->assertJsonPath('retry_after', 12);
            }
        }
        $this->fake(['*/organizations/org-1/discovery-runs' => Http::response([], 503)]);
        $this->authed()->postJson(self::API.'/runs', ['scope_id' => 'sc1', 'targets' => ['192.0.2.0/24'], 'idempotency_key' => $this->key()])->assertOk()->assertJsonPath('state', 'uncertain');
        $this->assertCount(1, Http::recorded(fn (Request $r) => str_ends_with($r->url(), '/discovery-runs')), 'sem reenvio automático');
        $this->fake(fn () => throw new ConnectionException('timeout'));
        $this->authed()->postJson(self::API.'/runs', ['scope_id' => 'sc1', 'targets' => ['192.0.2.0/24'], 'idempotency_key' => $this->key()])->assertJsonPath('state', 'uncertain');
    }

    public function test_run_form_is_validated_without_calling_the_server(): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake();
        foreach ([['scope_id' => '../x', 'targets' => ['192.0.2.0/24']], ['scope_id' => 'sc1', 'targets' => []], ['scope_id' => 'sc1'], ['scope_id' => 'sc1', 'targets' => ['192.0.2.0/24'], 'tcp_ports' => [70000]],
            ['scope_id' => 'sc1', 'targets' => array_fill(0, 65, '192.0.2.0/24')]] as $bad) {
            $this->authed()->postJson(self::API.'/runs', $bad + ['idempotency_key' => $this->key()])->assertStatus(422)->assertJsonPath('code', 'invalid_request');
        }
        $this->authed()->postJson(self::API.'/runs', ['scope_id' => 'sc1', 'targets' => ['192.0.2.0/24']])->assertStatus(422);
        Http::assertNothingSent();
    }

    public function test_following_a_run_returns_counts_only_and_cancelling_carries_the_revision(): void
    {
        $this->fake();
        $r = $this->authed()->getJson(self::API.'/runs/r1')->assertOk();
        $r->assertJsonPath('data.run.state', 'running')->assertJsonPath('data.run.summary.alive', 3)->assertJsonPath('data.run.progress', 40);
        $this->assertStringNotContainsString('oculto', $r->getContent(), 'contagem fora do vocabulário não passa');
        $this->authed()->postJson(self::API.'/runs/r1/cancel', ['revision' => 3])->assertOk()->assertJsonPath('data.run.cancel_requested', true);
        $this->assertSame('"3"', $this->sent('POST', '/discovery-runs/r1/cancel')->header('If-Match')[0]);
        $this->fake(['*/organizations/org-1/discovery-runs/r1' => Http::response(['code' => 'not_found'], 404)]);
        $this->authed()->getJson(self::API.'/runs/r1')->assertStatus(404)->assertJsonPath('state', 'refused');
        $this->fake(['*/organizations/org-1/discovery-runs/r1' => Http::response($this->scanRun(['state' => 'queued', 'wait_reason' => 'agent_outdated']))]);
        $this->authed()->getJson(self::API.'/runs/r1')->assertJsonPath('data.run.wait_reason', 'agent_outdated');
        $this->fake(['*/organizations/org-1/discovery-runs/r1' => Http::response($this->scanRun(['state' => 'failed', 'failure_code' => 'scope_changed']))]);
        $this->authed()->getJson(self::API.'/runs/r1')->assertJsonPath('data.run.failure_code', 'scope_changed');
        $this->fake(['*/organizations/org-1/discovery-runs/r1' => Http::response(['id' => 'r1'])]);
        $this->authed()->getJson(self::API.'/runs/r1')->assertJsonPath('state', 'unavailable');
    }

    // ---------------------------------------------------------------- candidatos

    public function test_candidate_evidence_is_reduced_to_the_known_vocabulary_as_data_and_truncated(): void
    {
        $c = $this->candidate();
        $c['evidence']['ssh_banner'] = '<script>alert(1)</script>'.str_repeat('x', 900);
        $c['evidence']['desconhecido'] = 'nao-deve-passar';
        $c['evidence']['snmp']['community'] = 'public-plantada';
        $this->fake(['*/organizations/org-1/discovery-runs/r1/candidates*' => Http::response(['data' => [$c], 'next_cursor' => null])]);
        $r = $this->authed()->getJson(self::API.'/candidates?state=new&network=192.0.2.0/24&run=r1')->assertOk();
        $this->assertStringContainsString('/discovery-runs/r1/candidates', (string) $this->sent('GET', '/candidates')->url());
        $evidence = $r->json('data.candidates.0.evidence');
        $this->assertStringStartsWith('<script>alert(1)</script>', $evidence['ssh_banner']);
        $this->assertSame(600, mb_strlen($evidence['ssh_banner']));
        $this->assertStringNotContainsString('nao-deve-passar', $r->getContent());
        $this->assertStringNotContainsString('public-plantada', $r->getContent());
        $this->assertSame('sw-lab', $evidence['snmp']['sys_name']);
        $this->assertSame('aa:bb:cc:dd:ee:ff', $evidence['mac']);
    }

    public function test_candidate_list_filters_are_validated_and_a_malformed_candidate_is_unavailable_not_empty(): void
    {
        $this->fake();
        $this->authed()->getJson(self::API.'/candidates?state=ignored&scope=sc1&cursor=abc')->assertOk();
        $url = (string) $this->sent('GET', '/discovery-candidates')->url();
        foreach (['state=ignored', 'scope=sc1', 'cursor=abc'] as $part) {
            $this->assertStringContainsString($part, $url);
        }
        $this->authed()->getJson(self::API.'/candidates?state=talvez')->assertStatus(422);
        $this->authed()->getJson(self::API.'/candidates?network=lixo')->assertStatus(422);
        $bad = $this->candidate();
        unset($bad['state']);
        $this->fake(['*/organizations/org-1/discovery-candidates*' => Http::response(['data' => [$bad], 'next_cursor' => null])]);
        $this->authed()->getJson(self::API.'/candidates')->assertJsonPath('state', 'unavailable');
        $this->fake(['*/organizations/org-1/discovery-candidates*' => Http::response(['code' => 'forbidden'], 403)]);
        $this->authed()->getJson(self::API.'/candidates')->assertStatus(403);
    }

    public function test_ignore_and_restore_carry_the_revision_and_idempotency(): void
    {
        $this->fake();
        $this->authed()->postJson(self::API.'/candidates/c1/ignore', ['revision' => 4, 'idempotency_key' => $this->key()])->assertOk()->assertJsonPath('data.candidate.state', 'ignored');
        $this->assertSame('"4"', $this->sent('POST', '/discovery-candidates/c1/ignore')->header('If-Match')[0]);
        $this->assertNotEmpty($this->sent('POST', '/discovery-candidates/c1/ignore')->header('Idempotency-Key'));
        $this->authed()->postJson(self::API.'/candidates/c1/restore', ['revision' => 5, 'idempotency_key' => $this->key()])->assertOk();
        $this->assertSame('"5"', $this->sent('POST', '/discovery-candidates/c1/restore')->header('If-Match')[0]);
        $this->authed()->postJson(self::API.'/candidates/c1/ignore', ['idempotency_key' => $this->key()])->assertStatus(422);
        $this->fake(['*/organizations/org-1/discovery-candidates/c1/*' => Http::response(['code' => 'candidate_registered'], 409)]);
        $this->authed()->postJson(self::API.'/candidates/c1/ignore', ['revision' => 4, 'idempotency_key' => $this->key()])->assertStatus(409)->assertJsonPath('code', 'candidate_registered');
    }

    public function test_registering_creates_with_the_candidates_address_never_typed_or_links_to_one_named_asset(): void
    {
        $result = fn (string $resolution, array $filled) => ['candidate' => $this->candidate(['state' => 'registered', 'revision' => 6]), 'asset_id' => 'a9', 'resolution' => $resolution, 'filled' => $filled];
        $this->fake(['*/organizations/org-1/discovery-candidates/c1/register' => Http::response($result('create', []), 201)]);
        $this->authed()->postJson(self::API.'/candidates/c1/register', ['resolution' => 'create', 'asset' => ['hostname' => 'sw-lab', 'display_name' => '', 'site_id' => 'site-1', 'use_serial' => true, 'management_ip' => '1.2.3.4'], 'revision' => 4, 'idempotency_key' => $this->key()])
            ->assertOk()->assertJsonPath('data.asset_id', 'a9')->assertJsonPath('data.resolution', 'create');
        $sent = $this->sent('POST', '/discovery-candidates/c1/register');
        $this->assertSame(['resolution' => 'create', 'acknowledge_ambiguity' => false, 'asset' => ['hostname' => 'sw-lab', 'display_name' => null, 'site_id' => 'site-1', 'use_serial' => true]], $sent->data(), 'o endereço NÃO é enviado pela WEB');
        $this->assertSame('"4"', $sent->header('If-Match')[0]);

        $this->fake(['*/organizations/org-1/discovery-candidates/c1/register' => Http::response($result('link', ['serial_number']))]);
        $this->authed()->postJson(self::API.'/candidates/c1/register', ['resolution' => 'link', 'asset_id' => 'a1', 'acknowledge_ambiguity' => true, 'revision' => 4, 'idempotency_key' => $this->key()])->assertOk()->assertJsonPath('data.filled.0', 'serial_number');
        $this->assertSame(['resolution' => 'link', 'acknowledge_ambiguity' => true, 'asset_id' => 'a1'], $this->sent('POST', '/discovery-candidates/c1/register')->data());

        foreach ([['resolution' => 'create'], ['resolution' => 'link'], ['resolution' => 'create', 'asset' => ['display_name' => 'x']], ['resolution' => 'outra']] as $bad) {
            $this->authed()->postJson(self::API.'/candidates/c1/register', $bad + ['revision' => 4, 'idempotency_key' => $this->key()])->assertStatus(422);
        }
    }

    public function test_register_refusals_keep_their_codes_and_an_uncertain_result_is_never_reported_as_not_done(): void
    {
        $body = ['resolution' => 'create', 'asset' => ['hostname' => 'x'], 'revision' => 4];
        foreach (['already_known', 'ambiguity_not_acknowledged', 'hostname_taken', 'candidate_ignored'] as $code) {
            $this->fake(['*/organizations/org-1/discovery-candidates/c1/register' => Http::response(['code' => $code], 409)]);
            $this->authed()->postJson(self::API.'/candidates/c1/register', $body + ['idempotency_key' => $this->key()])->assertStatus(409)->assertJsonPath('code', $code);
        }
        $this->fake(['*/organizations/org-1/discovery-candidates/c1/register' => Http::response([], 500)]);
        $this->authed()->postJson(self::API.'/candidates/c1/register', $body + ['idempotency_key' => $this->key()])->assertOk()->assertJsonPath('state', 'uncertain');
        $this->fake(['*/organizations/org-1/discovery-candidates/c1/register' => Http::response(['candidate' => 'x'], 200)]);
        $this->authed()->postJson(self::API.'/candidates/c1/register', $body + ['idempotency_key' => $this->key()])->assertJsonPath('state', 'uncertain');
    }

    // ---------------------------------------------------------------- verificador de portas

    public function test_a_port_check_by_scope_sends_the_ip_and_by_asset_never_sends_an_address(): void
    {
        $this->fake();
        $this->authed()->postJson(self::API.'/port-checks', ['scope_id' => 'sc1', 'ip' => '192.0.2.7', 'ports' => [22, 23], 'idempotency_key' => $this->key()])->assertOk()->assertJsonPath('data.id', 'pc1')->assertJsonPath('data.wait_reason', 'waiting_agent');
        $this->assertSame(['scope_id' => 'sc1', 'ip' => '192.0.2.7', 'ports' => [22, 23]], $this->sent('POST', '/port-checks')->data());
        $this->authed()->postJson(self::API.'/port-checks', ['asset_id' => 'a1', 'ports' => [22], 'idempotency_key' => $this->key()])->assertOk();
        $this->assertSame(['asset_id' => 'a1', 'ports' => [22]], $this->sent('POST', '/port-checks')->data());

        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake();
        foreach ([['asset_id' => 'a1', 'ip' => '192.0.2.7', 'ports' => [22]], ['asset_id' => 'a1', 'scope_id' => 'sc1', 'ports' => [22]], ['ports' => [22]], ['scope_id' => 'sc1', 'ports' => [22]], ['scope_id' => 'sc1', 'ip' => 'host.exemplo', 'ports' => [22]],
            ['asset_id' => 'a1', 'ports' => []], ['asset_id' => 'a1', 'ports' => range(1, 17)], ['asset_id' => 'a1', 'ports' => [0]]] as $bad) {
            $this->authed()->postJson(self::API.'/port-checks', $bad + ['idempotency_key' => $this->key()])->assertStatus(422);
        }
        Http::assertNothingSent();
    }

    public function test_port_check_result_states_and_the_servers_refusals(): void
    {
        $this->fake();
        $this->authed()->getJson(self::API.'/port-checks/pc1')->assertOk()->assertJsonPath('data.check.results.0.state', 'open')->assertJsonPath('data.check.results.1.state', 'filtered');
        $this->authed()->postJson(self::API.'/port-checks/pc1/cancel', ['revision' => 5])->assertOk()->assertJsonPath('data.check.state', 'cancelled');
        $this->assertSame('"5"', $this->sent('POST', '/port-checks/pc1/cancel')->header('If-Match')[0]);
        foreach ([[422, 'asset_outside_discovery_scope'], [422, 'target_out_of_scope'], [422, 'range_not_private'], [422, 'asset_without_address'], [429, 'port_check_limit_reached'], [409, 'scope_disabled'], [403, 'forbidden']] as [$status, $code]) {
            $this->fake(['*/organizations/org-1/port-checks' => Http::response(['code' => $code], $status)]);
            $this->authed(['is_global_administrator' => true])->postJson(self::API.'/port-checks', ['asset_id' => 'a1', 'ports' => [22], 'idempotency_key' => $this->key()])->assertStatus($status)->assertJsonPath('code', $code);
        }
        $this->fake(['*/organizations/org-1/port-checks/pc1' => Http::response($this->check(['state' => 'expired', 'results' => []]))]);
        $this->authed()->getJson(self::API.'/port-checks/pc1')->assertJsonPath('data.check.state', 'expired');
        $this->fake(['*/organizations/org-1/port-checks/pc1' => Http::response($this->check(['results' => [['port' => 22]]]))]);
        $this->authed()->getJson(self::API.'/port-checks/pc1')->assertJsonPath('state', 'unavailable');
    }

    /** Cada estado operacional do quadro do 05-T10 tem texto próprio no código das telas (sem DOM de teste: nenhuma dependência nova). */
    public function test_every_operational_state_has_its_own_text_in_the_tools_screens(): void
    {
        $scanner = (string) file_get_contents(resource_path('js/Pages/Tools/Scanner.vue'));
        foreach (['Nenhum escopo de descoberta', 'Sem permissão para usar o scanner', 'Não foi possível consultar os escopos', 'Carregando os candidatos', 'Sem permissão para ver candidatos',
            'Não foi possível consultar os candidatos', 'Nenhum candidato ainda', 'Nenhum candidato com estes filtros', 'Um administrador define as redes que podem ser varridas'] as $text) {
            $this->assertStringContainsString($text, $scanner, $text);
        }
        $runs = (string) file_get_contents(resource_path('js/lib/tools/runs.ts')).(string) file_get_contents(resource_path('js/Components/Tools/RunProgress.vue'));
        foreach (['Na fila', 'Em andamento', 'Concluída', 'Parcial', 'Falhou', 'Cancelada', 'Expirada', 'agent_outdated', 'waiting_package', 'waiting_window', 'waiting_slot', 'O escopo mudou depois do pedido; refaça a varredura'] as $text) {
            $this->assertStringContainsString($text, $runs, $text);
        }
        $this->assertStringContainsString('Sem permissão para usar o verificador', (string) file_get_contents(resource_path('js/Pages/Tools/PortCheck.vue')));
        $this->assertStringContainsString('A credencial de descoberta é apresentada a todos os hosts vivos do escopo, inclusive os não cadastrados', (string) file_get_contents(resource_path('js/Components/Tools/ScopeDialog.vue')));
        $this->assertStringContainsString('A community v2c trafega em claro para todos os hosts vivos', (string) file_get_contents(resource_path('js/Components/Tools/ScopeDialog.vue')));
        foreach (['Sem permissão para ver os vizinhos', 'Ainda não há coleta de vizinhos', 'Nenhum vizinho nesta coleta'] as $text) {
            $this->assertStringContainsString($text, (string) file_get_contents(resource_path('js/Components/AssetNeighborsPanel.vue')), $text);
        }
    }
}

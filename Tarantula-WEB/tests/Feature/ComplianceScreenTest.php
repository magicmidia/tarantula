<?php

namespace Tests\Feature;

use App\Http\Middleware\HandleInertiaRequests;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * Conformidade (04-T13) sobre a API REAL (admin.openapi.yaml), com o SERVER simulado por Http::fake. A WEB só adapta: aqui se prova o que a tela
 * lê (estado por causa, nunca vazio no lugar de falha), o que envia (cabeçalhos e corpo corretos, TOTP só no `confirm`, nunca em URL), que o
 * leitor nunca recebe a dica de operar e que a evidência vinda de equipamento chega como texto.
 */
class ComplianceScreenTest extends TestCase
{
    private const TOKEN = 'compliance-token-0123456789abcdef0123456789abcdef0123456789abcdef01';

    private const ORG = 'http://127.0.0.1:8080/api/v1/organizations/org-1';

    private const API = '/organizations/org-1/compliance/api';

    private function item(array $o = []): array
    {
        return $o + ['id' => 'pol-1', 'name' => 'Acesso v4', 'status' => 'active', 'mode' => 'alert', 'rule_count' => 2, 'current_revision' => 3, 'has_draft' => false,
            'created_at_unix_seconds' => 1_777_000_000, 'updated_at_unix_seconds' => 1_777_000_500];
    }

    private function document(array $o = []): array
    {
        return $o + ['schema' => 'tarantula.policy/v1', 'name' => 'Acesso v4', 'scope' => ['all' => true], 'mode' => 'fix_with_approval', 'frequency_seconds' => 1800, 'default_severity' => 'medium',
            'rules' => [
                ['id' => 'r1', 'title' => 'Sem telnet', 'kind' => 'lines_absent', 'lines' => [['text' => 'transport input telnet', 'match' => 'exact']], 'remediation' => ['action' => 'disable_telnet', 'params' => ['vty' => '0 4']]],
                ['id' => 'r2', 'title' => 'NTP', 'kind' => 'lines_present', 'lines' => [['text' => 'ntp server 10.0.0.1', 'match' => 'exact']]],
            ]];
    }

    private function revision(array $o = []): array
    {
        return $o + ['revision' => 3, 'status' => 'published', 'row_version' => null, 'mode' => 'fix_with_approval', 'rule_count' => 2, 'document_sha256' => str_repeat('a', 64), 'author_id' => 'u1',
            'updated_at_unix_seconds' => 1_777_000_000, 'published_by' => 'u1', 'published_at_unix_seconds' => 1_777_000_100, 'document' => $this->document()];
    }

    private function policy(array $o = []): array
    {
        return $o + ['id' => 'pol-1', 'name' => 'Acesso v4', 'status' => 'active', 'mode' => 'fix_with_approval', 'rule_count' => 2, 'current_revision' => 3, 'current' => $this->revision(), 'draft' => null,
            'created_by' => 'u1', 'created_at_unix_seconds' => 1_776_000_000, 'retired_at_unix_seconds' => null, 'retired_by' => null];
    }

    private function counts(array $o = []): array
    {
        return $o + ['compliant' => 8, 'violation' => 2, 'not_applicable' => 1, 'insufficient_data' => 5, 'error' => 0, 'percent_compliant' => 80.0];
    }

    private function summary(array $o = []): array
    {
        return $o + ['time_zone' => 'UTC', 'totals' => $this->counts(), 'by_severity' => ['critical' => $this->counts(['violation' => 1]), 'medium' => $this->counts()], 'by_policy' => [$this->counts(['policy_id' => 'pol-1', 'name' => 'Acesso v4'])],
            'by_site' => [$this->counts(['site_id' => 'site-1'])], 'trend' => [$this->counts(['day' => '2026-11-10'])]];
    }

    private function evidence(array $o = []): array
    {
        return $o + ['explanation' => ['code' => 'lines_present_missing', 'params' => ['line' => 'ntp server 10.0.0.1']], 'lines' => [['line_no' => 12, 'text' => '<script>alert(1)</script>']], 'omitted' => 0, 'redacted' => 0];
    }

    private function assetResult(array $o = []): array
    {
        return $o + ['policy_id' => 'pol-1', 'policy_name' => 'Acesso v4', 'policy_status' => 'active', 'policy_revision' => 3, 'rule_id' => 'r1', 'outcome' => 'violation', 'severity' => 'critical',
            'reason' => null, 'since_unix_seconds' => 1_777_000_100, 'last_evaluated_at_unix_seconds' => 1_777_000_200, 'config_version_id' => 'a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5', 'evidence' => $this->evidence()];
    }

    /** SERVER feliz; o teste troca o que importa (a primeira rota que casar vale). */
    private function fake(array|callable $first = []): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake(is_callable($first) ? $first : $first + [
            '*/organizations/org-1/policies/pol-1/results*' => Http::response(['data' => [['asset_id' => 'a1', 'hostname' => 'sw-1', 'rule_id' => 'r1', 'outcome' => 'violation', 'severity' => 'critical', 'reason' => null,
                'policy_revision' => 3, 'since_unix_seconds' => 1_777_000_000, 'config_version_id' => null, 'evidence' => $this->evidence()]], 'next_cursor' => null]),
            '*/organizations/org-1/policies/pol-1/exceptions*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/policies/pol-1/revisions*' => Http::response(['data' => [$this->revision()], 'next_cursor' => null]),
            '*/organizations/org-1/policies/pol-1' => Http::response($this->policy()),
            '*/organizations/org-1/policies?*' => Http::response(['data' => [$this->item()], 'next_cursor' => null]),
            '*/organizations/org-1/compliance/summary*' => Http::response($this->summary()),
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => false]),
            '*/organizations/org-1/sites*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/memberships*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/auth/me/grants*' => Http::response(['data' => [['id' => 'g1', 'organization_id' => 'org-1', 'capability' => 'change.apply', 'state' => 'active']], 'next_cursor' => null]),
            '*/organizations/org-1/changes?*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/assets/a1/compliance*' => Http::response(['data' => [$this->assetResult(), $this->assetResult(['rule_id' => 'r2', 'outcome' => 'insufficient_data', 'reason' => 'no_version'])], 'next_cursor' => null]),
        ]);
    }

    private function authed()
    {
        // O ServerApi memoriza GETs por requisição; o teste faz várias na mesma aplicação, então cada chamada começa limpa.
        $this->app->forgetScopedInstances();

        return $this->withoutVite()->withSession(['server_token' => self::TOKEN]);
    }

    private function sent(string $method, string $suffix): ?Request
    {
        $found = Http::recorded(fn (Request $r) => $r->method() === $method && str_ends_with(strtok($r->url(), '?'), $suffix))->last();

        return $found[0] ?? null;
    }

    // ---------------------------------------------------------------- leitura

    public function test_the_list_shows_the_server_percentage_unchanged_with_insufficient_data_beside_it(): void
    {
        $this->fake();
        $this->authed()->get('/organizations/org-1/compliance')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Compliance/Index')->where('state', 'ready')->where('policies.data.0.name', 'Acesso v4')
            // O percentual é o do SERVER (80,0): a WEB não soma `insufficient_data` (5) aos conformes nem recalcula.
            ->where('summary.data.totals.percent_compliant', 80)->where('summary.data.totals.insufficient_data', 5)->where('summary.data.totals.compliant', 8)
            ->where('summary.data.by_policy.0.policy_id', 'pol-1')->where('access.manage', true)->where('access.apply', true));
    }

    public function test_nothing_decided_keeps_a_null_percentage_and_a_malformed_summary_is_unavailable_never_zero(): void
    {
        $this->fake(['*/organizations/org-1/compliance/summary*' => Http::response($this->summary(['totals' => $this->counts(['compliant' => 0, 'violation' => 0, 'percent_compliant' => null])]))]);
        $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('summary.data.totals.percent_compliant', null)->where('summary.state', 'ready'));

        $broken = $this->summary();
        unset($broken['totals']['violation']);
        $this->fake(['*/organizations/org-1/compliance/summary*' => Http::response($broken)]);
        $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('summary.state', 'unavailable')->where('summary.data', null)->where('state', 'ready'));
    }

    public function test_list_states_forbidden_unavailable_malformed_expired_not_found_and_connection_down(): void
    {
        $this->fake(['*/organizations/org-1/policies?*' => Http::response(['code' => 'forbidden'], 403)]);
        $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('state', 'forbidden')->where('policies.data', []));

        $this->fake(['*/organizations/org-1/policies?*' => Http::response([], 503)]);
        $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable')->where('policies.data', []));

        foreach ([['data' => 'x'], ['data' => [['id' => 'p', 'name' => 'n']]]] as $body) {
            $this->fake(['*/organizations/org-1/policies?*' => Http::response($body)]);
            $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable')->where('policies.data', []));
        }
        $this->fake(['*/organizations/org-1/policies?*' => Http::response([], 429, ['Retry-After' => '7'])]);
        $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('state', 'busy')->where('policies.retryAfter', 7));

        $this->fake(['*/organizations/org-1/policies?*' => Http::response([], 404)]);
        $this->authed()->get('/organizations/org-1/compliance')->assertNotFound();
        $this->fake(['*/organizations/org-1/policies?*' => Http::response([], 401)]);
        $this->authed()->get('/organizations/org-1/compliance')->assertRedirect('/login');
        $this->fake(fn () => throw new ConnectionException('down'));
        $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable'));
    }

    public function test_capability_hints_hide_what_the_server_would_refuse_and_never_reach_a_reader(): void
    {
        // Leitor: a lista de vínculos (só de administradores) responde 403 e ele não tem grant `change.apply`.
        $this->fake(['*/organizations/org-1/memberships*' => Http::response([], 403), '*/auth/me/grants*' => Http::response(['data' => [], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('access.manage', false)->where('access.apply', false));

        // Operador com grant ativo mas sem papel administrativo: aplica, não administra.
        $this->fake(['*/organizations/org-1/memberships*' => Http::response([], 403)]);
        $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('access.manage', false)->where('access.apply', true));

        // Grant de outra organização, expirado ou de outra capacidade não conta (controle positivo acima).
        $grants = ['data' => [['organization_id' => 'org-2', 'capability' => 'change.apply', 'state' => 'active'], ['organization_id' => 'org-1', 'capability' => 'change.apply', 'state' => 'scheduled'],
            ['organization_id' => 'org-1', 'capability' => 'collection.run', 'state' => 'active']], 'next_cursor' => null];
        $this->fake(['*/auth/me/grants*' => Http::response($grants)]);
        $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('access.apply', false)->where('access.manage', true));
    }

    public function test_the_policy_page_loads_the_tab_and_keeps_the_planted_html_as_plain_text(): void
    {
        $this->fake();
        $this->authed()->get('/organizations/org-1/compliance?policy=pol-1&tab=resultados&outcome=violation&severity=critical')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Compliance/Index')->where('selected', 'pol-1')->where('detail.state', 'ready')->where('detail.policy.name', 'Acesso v4')->where('tab', 'resultados')->where('detail.results.state', 'ready')
            ->where('detail.results.data.0.evidence.lines.0.text', '<script>alert(1)</script>')->where('detail.filters.outcome', 'violation')->where('detail.summary.data.trend.0.day', '2026-11-10'));
        $this->assertTrue($this->sentWith('/results?', 'outcome=violation'));
        $this->assertTrue($this->sentWith('/results?', 'severity=critical'));

        $this->authed()->get('/organizations/org-1/compliance?policy=pol-1&tab=versoes')->assertInertia(fn (Assert $page) => $page->where('detail.revisions.data.0.revision', 3)->where('detail.results', null)->where('detail.exceptions', null));
        // Valor de filtro fora do vocabulário nunca chega ao SERVER.
        $this->authed()->get('/organizations/org-1/compliance?policy=pol-1&tab=resultados&outcome=x%27%20or%201')->assertOk();
        $this->assertFalse($this->sentWith('/results?', 'outcome=x'));
    }

    private function sentWith(string $part, string $needle): bool
    {
        return Http::recorded(fn (Request $r) => str_contains($r->url(), $part) && str_contains($r->url(), $needle))->isNotEmpty();
    }

    public function test_policy_page_states_not_found_forbidden_malformed_and_retired(): void
    {
        $this->fake(['*/organizations/org-1/policies/pol-1' => Http::response([], 404)]);
        $this->authed()->get('/organizations/org-1/compliance?policy=pol-1')->assertOk()->assertInertia(fn (Assert $page) => $page->where('detail.state', 'not_found')->where('detail.policy', null)->where('state', 'ready'));

        $this->fake(['*/organizations/org-1/policies/pol-1' => Http::response([], 403)]);
        $this->authed()->get('/organizations/org-1/compliance?policy=pol-1')->assertInertia(fn (Assert $page) => $page->where('detail.state', 'forbidden')->where('detail.policy', null));

        $this->fake(['*/organizations/org-1/policies/pol-1' => Http::response(['id' => 'pol-1'])]);
        $this->authed()->get('/organizations/org-1/compliance?policy=pol-1')->assertInertia(fn (Assert $page) => $page->where('detail.state', 'unavailable')->where('detail.policy', null));

        $this->fake(['*/organizations/org-1/policies/pol-1' => Http::response($this->policy(['status' => 'retired', 'retired_by' => 'u1', 'retired_at_unix_seconds' => 1_777_100_000]))]);
        $this->authed()->get('/organizations/org-1/compliance?policy=pol-1')->assertInertia(fn (Assert $page) => $page->where('detail.policy.status', 'retired')->where('detail.policy.retired_by', 'u1'));
    }

    public function test_the_asset_tab_lists_results_by_rule_and_offers_the_fix_only_with_the_apply_hint_and_a_current_remediation(): void
    {
        $this->fake(['*/organizations/org-1/assets/a1' => Http::response($this->asset())]);
        $this->authed()->get('/organizations/org-1/assets/a1?tab=conformidade')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('tab', 'conformidade')->where('compliance.state', 'ready')
            ->where('compliance.data.0.rule_id', 'r1')->where('compliance.data.0.outcome', 'violation')
            ->where('compliance.data.0.fix', ['action' => 'disable_telnet', 'params' => ['vty' => '0 4']])
            // `insufficient_data` fica como tal, com o motivo, e nunca ganha correção.
            ->where('compliance.data.1.outcome', 'insufficient_data')->where('compliance.data.1.reason', 'no_version')->where('compliance.data.1.fix', null)
            ->where('compliance.access.apply', true));

        // Sem permissão de aplicar (leitor): nenhuma referência de correção sai, e a política nem é lida.
        $this->fake(['*/organizations/org-1/assets/a1' => Http::response($this->asset()), '*/auth/me/grants*' => Http::response(['data' => [], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/assets/a1?tab=conformidade')->assertInertia(fn (Assert $page) => $page->where('compliance.data.0.fix', null)->where('compliance.access.apply', false));
        Http::assertNotSent(fn (Request $r) => str_ends_with($r->url(), '/policies/pol-1'));

        // Resultado de uma revisão que já não é a vigente: a correção da vigente não vale para ele.
        $this->fake(['*/organizations/org-1/assets/a1' => Http::response($this->asset()),
            '*/organizations/org-1/assets/a1/compliance*' => Http::response(['data' => [$this->assetResult(['policy_revision' => 2])], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/assets/a1?tab=conformidade')->assertInertia(fn (Assert $page) => $page->where('compliance.data.0.fix', null));
    }

    public function test_the_asset_tab_states_and_the_empty_case_never_pretend_compliance(): void
    {
        foreach ([403 => 'forbidden', 503 => 'unavailable', 429 => 'busy'] as $status => $state) {
            $this->fake(['*/organizations/org-1/assets/a1' => Http::response($this->asset()), '*/organizations/org-1/assets/a1/compliance*' => Http::response([], $status)]);
            $this->authed()->get('/organizations/org-1/assets/a1?tab=conformidade')->assertInertia(fn (Assert $page) => $page->where('compliance.state', $state)->where('compliance.data', []));
        }
        $this->fake(['*/organizations/org-1/assets/a1' => Http::response($this->asset()), '*/organizations/org-1/assets/a1/compliance*' => Http::response(['data' => [['policy_id' => 'x']], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/assets/a1?tab=conformidade')->assertInertia(fn (Assert $page) => $page->where('compliance.state', 'unavailable')->where('compliance.data', []));
        $this->fake(['*/organizations/org-1/assets/a1' => Http::response($this->asset()), '*/organizations/org-1/assets/a1/compliance*' => Http::response(['data' => [], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/assets/a1?tab=conformidade')->assertInertia(fn (Assert $page) => $page->where('compliance.state', 'ready')->where('compliance.data', []));
        $this->fake(['*/organizations/org-1/assets/a1' => Http::response($this->asset()), '*/organizations/org-1/assets/a1/compliance*' => Http::response([], 401)]);
        $this->authed()->get('/organizations/org-1/assets/a1?tab=conformidade')->assertRedirect('/login');
    }

    private function asset(): array
    {
        return ['id' => 'a1', 'organization_id' => 'org-1', 'hostname' => 'sw-1', 'display_name' => 'sw-1', 'status' => 'active', 'observed_status' => 'reachable', 'revision' => 1, 'tags' => [], 'custom_fields' => []];
    }

    public function test_the_changes_page_lists_states_and_filters_with_the_vocabulary_only(): void
    {
        $row = ['id' => 'chg-1', 'asset_id' => 'a1', 'origin' => 'manual', 'state' => 'prepared', 'row_version' => 4, 'steps_count' => 1, 'cancel_requested_at_unix_seconds' => 1_777_000_300, 'created_at_unix_seconds' => 1_777_000_000];
        $this->fake(['*/organizations/org-1/changes?*' => Http::response(['data' => [$row], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/compliance/changes?state=prepared&asset=a1&change=chg-1')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Compliance/Changes')->where('changes.data.0.state', 'prepared')->where('changes.data.0.cancel_requested_at_unix_seconds', 1_777_000_300)->where('open', 'chg-1')->where('filters.state', 'prepared'));
        $this->authed()->get('/organizations/org-1/compliance/changes?state=hack&change=../x')->assertInertia(fn (Assert $page) => $page->where('filters.state', null)->where('open', null));
        $this->assertFalse($this->sentWith('/changes?', 'hack'));
    }

    // ---------------------------------------------------------------- operações (JSON)

    private function api(string $method, string $uri, array $payload = [])
    {
        return $this->authed()->json($method, self::API.$uri, $payload, ['Accept' => 'application/json']);
    }

    public function test_creating_a_policy_forwards_the_document_with_the_idempotency_key_and_returns_the_draft_version(): void
    {
        $this->fake(['*/organizations/org-1/policies' => Http::response($this->policy(['current' => null, 'current_revision' => null, 'draft' => $this->revision(['revision' => 1, 'status' => 'draft', 'row_version' => 1])]), 201, ['ETag' => '"1"'])]);
        $this->api('POST', '/policies', ['document' => $this->document(), 'idempotency_key' => 'key-0123456789'])->assertOk()->assertJson(['ok' => true, 'status' => 201, 'row_version' => 1, 'data' => ['id' => 'pol-1']]);
        $sent = $this->sent('POST', '/organizations/org-1/policies');
        $this->assertSame('key-0123456789', $sent->header('Idempotency-Key')[0]);
        $this->assertSame('tarantula.policy/v1', $sent->data()['schema']);
        $this->assertArrayNotHasKey('idempotency_key', $sent->data());
        $this->assertArrayNotHasKey('document', $sent->data());

        // Sem a chave de idempotência nada vai ao SERVER.
        $this->fake();
        $this->api('POST', '/policies', ['document' => $this->document()])->assertStatus(422)->assertJson(['ok' => false, 'code' => 'invalid_request']);
        Http::assertNothingSent();
    }

    public function test_saving_the_draft_sends_if_match_and_a_concurrent_edit_412_is_reported_not_overwritten(): void
    {
        $this->fake(['*/organizations/org-1/policies/pol-1/draft' => Http::response(['code' => 'precondition_failed'], 412)]);
        $this->api('PUT', '/policies/pol-1/draft', ['document' => $this->document(), 'row_version' => 4, 'idempotency_key' => 'key-0123456789'])
            ->assertStatus(412)->assertJson(['ok' => false, 'state' => 'refused', 'status' => 412, 'code' => 'precondition_failed']);
        $this->assertSame('"4"', $this->sent('PUT', '/policies/pol-1/draft')->header('If-Match')[0]);

        // Controle positivo: com a versão em dia o SERVER aceita e a WEB devolve a nova versão do rascunho.
        $this->fake(['*/organizations/org-1/policies/pol-1/draft' => Http::response($this->policy(['draft' => $this->revision(['status' => 'draft', 'row_version' => 5])]), 200, ['ETag' => '"5"'])]);
        $this->api('PUT', '/policies/pol-1/draft', ['document' => $this->document(), 'row_version' => 4, 'idempotency_key' => 'key-0123456789'])->assertOk()->assertJson(['ok' => true, 'row_version' => 5]);
        $this->api('PUT', '/policies/pol-1/draft', ['document' => $this->document(), 'idempotency_key' => 'key-0123456789'])->assertStatus(422); // sem If-Match
    }

    public function test_publish_retire_duplicate_and_restore_send_the_right_calls_and_the_server_refusal_is_never_success(): void
    {
        $this->fake(['*/organizations/org-1/policies/pol-1/publish' => Http::response(['code' => 'policy_draft_changed'], 409)]);
        $this->api('POST', '/policies/pol-1/publish', ['row_version' => 3, 'idempotency_key' => 'key-0123456789'])->assertStatus(409)->assertJson(['ok' => false, 'code' => 'policy_draft_changed']);
        $this->assertSame('"3"', $this->sent('POST', '/policies/pol-1/publish')->header('If-Match')[0]);

        $this->fake(['*/organizations/org-1/policies/pol-1/retire' => Http::response($this->policy(['status' => 'retired']))]);
        $this->api('POST', '/policies/pol-1/retire', ['idempotency_key' => 'key-0123456789'])->assertOk()->assertJson(['ok' => true, 'data' => ['status' => 'retired']]);

        $this->fake(['*/organizations/org-1/policies/pol-1/duplicate' => Http::response($this->policy(['id' => 'pol-2', 'name' => 'Cópia']), 201)]);
        $this->api('POST', '/policies/pol-1/duplicate', ['name' => 'Cópia', 'idempotency_key' => 'key-0123456789'])->assertOk()->assertJson(['ok' => true, 'data' => ['id' => 'pol-2']]);
        $this->assertSame('Cópia', $this->sent('POST', '/policies/pol-1/duplicate')->data()['name']);

        $this->fake(['*/organizations/org-1/policies/pol-1/draft' => Http::response($this->policy(['draft' => $this->revision(['status' => 'draft', 'row_version' => 6])]), 201)]);
        $this->api('POST', '/policies/pol-1/draft', ['from_revision' => 2, 'idempotency_key' => 'key-0123456789'])->assertOk();
        $this->assertSame(2, $this->sent('POST', '/policies/pol-1/draft')->data()['from_revision']);
        // Nunca publica por conta própria: restaurar não chama `publish`.
        Http::assertNotSent(fn (Request $r) => str_ends_with($r->url(), '/publish'));
    }

    public function test_a_server_error_after_the_send_is_uncertain_never_not_done_and_a_401_ends_the_session(): void
    {
        $this->fake(['*/organizations/org-1/policies/pol-1/retire' => Http::response([], 500)]);
        $this->api('POST', '/policies/pol-1/retire', ['idempotency_key' => 'key-0123456789'])->assertOk()->assertJson(['ok' => false, 'state' => 'uncertain']);
        $this->fake(fn () => throw new ConnectionException('down'));
        $this->api('POST', '/policies/pol-1/retire', ['idempotency_key' => 'key-0123456789'])->assertJson(['ok' => false, 'state' => 'uncertain']);
        // Leitura: indisponível, não "incerta".
        $this->api('GET', '/policies/pol-1/simulations/sim-1')->assertJson(['ok' => false, 'state' => 'unavailable']);
        // Sucesso com forma inesperada numa mutação também é incerto (o SERVER pode ter aplicado).
        $this->fake(['*/organizations/org-1/policies/pol-1/retire' => Http::response(['id' => 'pol-1'])]);
        $this->api('POST', '/policies/pol-1/retire', ['idempotency_key' => 'key-0123456789'])->assertJson(['ok' => false, 'state' => 'uncertain']);

        $this->fake(['*/organizations/org-1/policies/pol-1/retire' => Http::response([], 401)]);
        $this->api('POST', '/policies/pol-1/retire', ['idempotency_key' => 'key-0123456789'])->assertStatus(401)->assertJson(['state' => 'unauthorized']);
    }

    public function test_a_503_on_a_mutation_is_uncertain_unless_the_code_is_on_the_closed_nothing_written_list(): void
    {
        $key = 'key-0123456789';
        $mutations = [
            ['POST', '/changes', '*/organizations/org-1/changes', ['preview_id' => 'prev-1', 'digest' => str_repeat('d', 64), 'reason' => 'janela aprovada', 'idempotency_key' => $key]],
            ['POST', '/changes/chg-1/confirm', '*/organizations/org-1/changes/chg-1/confirm', ['row_version' => 1, 'digest' => str_repeat('d', 64), 'reason' => 'janela aprovada', 'totp_code' => '123456', 'idempotency_key' => $key]],
            ['POST', '/policies/pol-1/publish', '*/organizations/org-1/policies/pol-1/publish', ['row_version' => 3, 'idempotency_key' => $key]],
        ];
        foreach ($mutations as [$method, $path, $pattern, $body]) {
            // 503 `database_unavailable` pode ser falha no COMMIT: o SERVER pode ter gravado.
            $this->fake([$pattern => Http::response(['code' => 'database_unavailable'], 503)]);
            $this->api($method, $path, $body)->assertOk()->assertJson(['ok' => false, 'state' => 'uncertain']);
            // 503 sem código também.
            $this->fake([$pattern => Http::response([], 503)]);
            $this->api($method, $path, $body)->assertOk()->assertJson(['ok' => false, 'state' => 'uncertain']);
            // Controle positivo: código da lista fechada "nada gravado" é recusa definitiva, com o código à vista.
            $this->fake([$pattern => Http::response(['code' => 'artifact_storage_unavailable'], 503)]);
            $this->api($method, $path, $body)->assertStatus(503)->assertJson(['ok' => false, 'state' => 'refused', 'status' => 503, 'code' => 'artifact_storage_unavailable']);
            // Um código novo, fora da lista, nunca vira "nada gravado".
            $this->fake([$pattern => Http::response(['code' => 'qualquer_outro'], 503)]);
            $this->api($method, $path, $body)->assertOk()->assertJson(['ok' => false, 'state' => 'uncertain']);
        }
        // Leitura com 503 continua "indisponível".
        $this->fake(['*/organizations/org-1/policies/pol-1/simulations/sim-1' => Http::response(['code' => 'database_unavailable'], 503)]);
        $this->api('GET', '/policies/pol-1/simulations/sim-1')->assertJson(['ok' => false, 'state' => 'unavailable']);
    }

    public function test_the_forced_url_of_someone_who_cannot_gets_the_servers_403_without_text(): void
    {
        $this->fake(['*/organizations/org-1/policies/pol-1/publish' => Http::response(['code' => 'forbidden', 'detail' => 'segredo interno do SERVER'], 403)]);
        $reply = $this->api('POST', '/policies/pol-1/publish', ['row_version' => 3, 'idempotency_key' => 'key-0123456789'])->assertStatus(403);
        $reply->assertJson(['ok' => false, 'state' => 'refused', 'status' => 403]);
        $this->assertStringNotContainsString('segredo interno', $reply->getContent());
    }

    public function test_simulation_asks_for_the_draft_or_a_revision_and_the_counts_pass_through_exactly(): void
    {
        $sim = ['id' => 'sim-1', 'policy_id' => 'pol-1', 'source' => 'draft', 'source_revision' => 1, 'document_sha256' => str_repeat('b', 64), 'status' => 'completed', 'error_code' => null, 'cancel_requested' => false,
            'assets_in_scope' => 161, 'assets_evaluated' => 161, 'assets_errored' => 0, 'assets_covered_elsewhere' => 138,
            'rules' => [['rule_id' => 'r1', 'counts' => ['compliant' => 100, 'violation' => 10, 'not_applicable' => 1, 'insufficient_data' => 50, 'error' => 0], 'affected' => 60, 'kept' => 60, 'truncated' => false]],
            'parse_errors' => [], 'created_at_unix_seconds' => 1, 'expires_at_unix_seconds' => 3601, 'finished_at_unix_seconds' => 2];
        $this->fake(['*/organizations/org-1/policies/pol-1/simulate' => Http::response(array_merge($sim, ['status' => 'running']), 202), '*/organizations/org-1/policies/pol-1/simulations/sim-1' => Http::response($sim)]);
        $this->api('POST', '/policies/pol-1/simulate', ['source' => 'draft', 'idempotency_key' => 'key-0123456789'])->assertOk()->assertJson(['ok' => true, 'data' => ['status' => 'running']]);
        $this->assertSame('draft', $this->sent('POST', '/simulate')->data()['source']);
        $this->api('POST', '/policies/pol-1/simulate', ['source' => '3', 'idempotency_key' => 'key-0123456789'])->assertOk();
        $this->assertSame(['revision' => 3], $this->sent('POST', '/simulate')->data()['source']);
        $this->api('POST', '/policies/pol-1/simulate', ['source' => 'x', 'idempotency_key' => 'key-0123456789'])->assertStatus(422);

        $reply = $this->api('GET', '/policies/pol-1/simulations/sim-1')->assertOk()->json();
        $this->assertSame(161, $reply['data']['assets_in_scope']);
        // `insufficient_data` (50) continua separado de `compliant` (100) na contagem por regra.
        $this->assertSame(50, $reply['data']['rules'][0]['counts']['insufficient_data']);
        $this->assertSame(100, $reply['data']['rules'][0]['counts']['compliant']);

        $this->fake(['*/organizations/org-1/policies/pol-1/simulate' => Http::response(['code' => 'simulation_busy'], 429, ['Retry-After' => '30'])]);
        $this->api('POST', '/policies/pol-1/simulate', ['source' => 'draft', 'idempotency_key' => 'key-0123456789'])->assertStatus(429)->assertJson(['code' => 'simulation_busy', 'retry_after' => 30]);
    }

    public function test_candidates_always_arrive_unselected_and_the_skipped_counts_are_kept(): void
    {
        $body = ['candidates' => [['selected' => true, 'line' => 3, 'rule' => ['id' => 'c3', 'title' => 'x', 'kind' => 'lines_present', 'lines' => [['text' => 'a', 'match' => 'exact']]]]],
            'omitted' => 4, 'skipped_sensitive' => 2, 'skipped_volatile' => 1, 'skipped_invalid' => 0, 'policy_id' => 'pol-1', 'asset_id' => 'a1', 'version_id' => 'v'];
        $this->fake(['*/organizations/org-1/policies/pol-1/import-reference' => Http::response($body), '*/organizations/org-1/policies/pol-1/from-diff' => Http::response($body)]);
        $one = $this->api('POST', '/policies/pol-1/import-reference', ['asset_id' => 'a1'])->assertOk()->json('data');
        // Mesmo que o SERVER mandasse `selected: true`, a WEB entrega desmarcado: quem escolhe é a pessoa.
        $this->assertFalse($one['candidates'][0]['selected']);
        $this->assertSame([4, 2, 1], [$one['omitted'], $one['skipped_sensitive'], $one['skipped_volatile']]);
        $this->assertSame(['asset_id' => 'a1'], $this->sent('POST', '/import-reference')->data());
        $this->api('POST', '/policies/pol-1/from-diff', ['asset_id' => 'a1', 'from_version' => str_repeat('a', 32), 'to_version' => str_repeat('b', 32)])->assertOk();
        $this->api('POST', '/policies/pol-1/from-diff', ['asset_id' => 'a1', 'from_version' => 'nope', 'to_version' => str_repeat('b', 32)])->assertStatus(422);
        // Nada disto grava política: nenhuma escrita de rascunho foi chamada.
        Http::assertNotSent(fn (Request $r) => str_ends_with($r->url(), '/draft') || str_ends_with($r->url(), '/publish'));
    }

    // ---------------------------------------------------------------- mudanças

    private function preview(array $o = []): array
    {
        return $o + ['asset_id' => 'a1', 'model_sha256' => str_repeat('c', 64), 'base_version_id' => 'v1', 'steps' => [['action' => 'disable_telnet', 'command' => 'no transport input telnet']],
            'preconditions' => [['met' => true]], 'transport' => 'ssh', 'max_duration_ms' => 30000, 'blocked' => [],
            'preview' => ['id' => 'prev-1', 'digest' => str_repeat('d', 64), 'expires_at_unix_seconds' => 1_777_000_600]];
    }

    public function test_restoring_a_version_relays_to_the_server_and_a_blocked_restore_can_never_be_confirmed(): void
    {
        $version = str_repeat('a', 32);
        $restore = ['version_id' => $version, 'predicted' => [['vlan' => '10', 'from' => 'velho', 'to' => 'voz']], 'not_restorable' => [['kind' => 'vlan_removal', 'vlan' => '30']], 'not_restorable_total' => 1];
        $this->fake(['*/organizations/org-1/assets/a1/versions/'.$version.'/restore' => Http::response($this->preview(['restore' => $restore]))]);
        $ok = $this->api('POST', '/assets/a1/versions/'.$version.'/restore')->assertOk()->json('data');
        $this->assertSame('prev-1', $ok['preview']['id']);
        $this->assertSame($restore, $ok['restore']);
        $this->assertNotNull($this->sent('POST', '/assets/a1/versions/'.$version.'/restore'));

        // Bloqueada (nada a restaurar): sem `preview`, mesmo que o SERVER mandasse uma referência.
        $this->fake(['*/organizations/org-1/assets/a1/versions/'.$version.'/restore' => Http::response($this->preview(['restore' => $restore, 'blocked' => ['nothing_restorable']]))]);
        $blocked = $this->api('POST', '/assets/a1/versions/'.$version.'/restore')->assertOk()->json('data');
        $this->assertSame(['nothing_restorable'], $blocked['blocked']);
        $this->assertNull($blocked['preview']);

        // Sem a seção `restore` a forma é inesperada; um id de versão que não é o do SERVER nem chega a ele.
        $this->fake(['*/organizations/org-1/assets/a1/versions/'.$version.'/restore' => Http::response($this->preview())]);
        $this->api('POST', '/assets/a1/versions/'.$version.'/restore')->assertJson(['ok' => false, 'state' => 'unavailable']);
        $this->api('POST', '/assets/a1/versions/not-a-version/restore')->assertNotFound();
    }

    public function test_a_blocked_preview_is_explained_and_can_never_be_confirmed_even_if_the_server_sent_a_ref(): void
    {
        $this->fake(['*/organizations/org-1/changes/preview' => Http::response($this->preview(['blocked' => ['action_not_writable']]))]);
        $reply = $this->api('POST', '/changes/preview', ['asset_id' => 'a1', 'steps' => [['action' => 'disable_telnet', 'params' => ['vty' => '0 4'], 'rule_id' => 'r1', 'policy_id' => 'pol-1']]])->assertOk()->json('data');
        $this->assertSame(['action_not_writable'], $reply['blocked']);
        $this->assertNull($reply['preview']);
        $this->assertSame('0 4', $this->sent('POST', '/changes/preview')->data()['steps'][0]['params']['vty']);

        // Controle positivo: sem bloqueio a prévia traz a referência que a confirmação repete.
        $this->fake(['*/organizations/org-1/changes/preview' => Http::response($this->preview())]);
        $ok = $this->api('POST', '/changes/preview', ['asset_id' => 'a1', 'steps' => [['action' => 'disable_telnet']]])->assertOk()->json('data');
        $this->assertSame('prev-1', $ok['preview']['id']);
        // Parâmetros vazios nunca viram `[]` (o SERVER recusaria um objeto vazio): a chave sai.
        $this->assertArrayNotHasKey('params', $this->sent('POST', '/changes/preview')->data()['steps'][0]);

        // Código de bloqueio fora do formato é forma inesperada: nunca vira prévia.
        $this->fake(['*/organizations/org-1/changes/preview' => Http::response($this->preview(['blocked' => ["x\ny"]]))]);
        $this->api('POST', '/changes/preview', ['asset_id' => 'a1', 'steps' => [['action' => 'disable_telnet']]])->assertJson(['ok' => false, 'state' => 'unavailable']);
        $this->api('POST', '/changes/preview', ['asset_id' => 'a1', 'steps' => []])->assertStatus(422);
    }

    public function test_confirming_sends_the_totp_only_in_the_body_of_the_confirm_never_in_a_url_and_repeats_the_digest(): void
    {
        $this->fake([
            '*/organizations/org-1/changes' => Http::response(['id' => 'chg-1', 'asset_id' => 'a1', 'state' => 'requested', 'row_version' => 1], 201),
            '*/organizations/org-1/changes/chg-1/confirm' => Http::response(['id' => 'chg-1', 'state' => 'authorized', 'row_version' => 2, 'authorized_until_unix_seconds' => 1_777_001_000, 'snapshot_collection_id' => 's', 'offline_ok' => false], 200, ['ETag' => '"2"']),
        ]);
        $this->api('POST', '/changes', ['preview_id' => 'prev-1', 'digest' => str_repeat('d', 64), 'reason' => 'janela aprovada', 'idempotency_key' => 'key-create-0123'])->assertOk()->assertJson(['ok' => true, 'data' => ['state' => 'requested']]);
        $this->api('POST', '/changes/chg-1/confirm', ['row_version' => 1, 'digest' => str_repeat('d', 64), 'reason' => 'janela aprovada', 'totp_code' => '123456', 'idempotency_key' => 'key-confirm-0123'])
            ->assertOk()->assertJson(['ok' => true, 'data' => ['state' => 'authorized']]);

        $confirm = $this->sent('POST', '/changes/chg-1/confirm');
        $this->assertSame('123456', $confirm->data()['totp_code']);
        $this->assertSame(str_repeat('d', 64), $confirm->data()['digest']);
        $this->assertFalse($confirm->data()['allow_offline']);
        $this->assertSame('"1"', $confirm->header('If-Match')[0]);
        // O código nunca aparece em URL nem no corpo da criação, nem na resposta devolvida ao navegador.
        Http::assertNotSent(fn (Request $r) => str_contains($r->url(), '123456'));
        $this->assertArrayNotHasKey('totp_code', $this->sent('POST', '/organizations/org-1/changes')->data());
        $this->assertStringNotContainsString('123456', $this->api('POST', '/changes/chg-1/confirm', ['row_version' => 1, 'digest' => str_repeat('d', 64), 'reason' => 'janela aprovada', 'totp_code' => '123456', 'idempotency_key' => 'key-confirm-0123'])->getContent());
        // Formato de TOTP errado não chega ao SERVER.
        $this->api('POST', '/changes/chg-1/confirm', ['row_version' => 1, 'digest' => str_repeat('d', 64), 'reason' => 'janela', 'totp_code' => '12 34', 'idempotency_key' => 'key-confirm-0123'])->assertStatus(422);
    }

    public function test_preview_stale_asset_busy_reauthentication_and_offline_refusals_are_all_forwarded_with_their_codes(): void
    {
        foreach ([[409, 'preview_stale'], [409, 'asset_busy'], [403, 'reauthentication_failed'], [429, 'reauthentication_locked'], [403, 'offline_write_not_enabled']] as [$status, $code]) {
            $this->fake(['*/organizations/org-1/changes/chg-1/confirm' => Http::response(['code' => $code], $status, $status === 429 ? ['Retry-After' => '900'] : [])]);
            $this->api('POST', '/changes/chg-1/confirm', ['row_version' => 1, 'digest' => str_repeat('d', 64), 'reason' => 'janela', 'totp_code' => '123456', 'idempotency_key' => 'key-confirm-0123'])
                ->assertStatus($status)->assertJson(['ok' => false, 'state' => 'refused', 'code' => $code]);
        }
        $this->fake(['*/organizations/org-1/changes' => Http::response(['code' => 'asset_busy'], 409)]);
        $this->api('POST', '/changes', ['preview_id' => 'prev-1', 'digest' => str_repeat('d', 64), 'reason' => 'janela', 'idempotency_key' => 'key-create-0123'])->assertStatus(409)->assertJson(['code' => 'asset_busy']);
    }

    public function test_resolving_an_uncertain_change_needs_the_totp_and_a_decision_from_the_vocabulary_with_if_match(): void
    {
        $this->fake(['*/organizations/org-1/changes/chg-1/resolve' => Http::response(['id' => 'chg-1', 'state' => 'failed', 'row_version' => 7], 200, ['ETag' => '"7"'])]);
        $this->api('POST', '/changes/chg-1/resolve', ['row_version' => 6, 'decision' => 'failed', 'note' => 'conferi a configuração', 'totp_code' => '654321'])->assertOk()->assertJson(['ok' => true, 'data' => ['state' => 'failed']]);
        $sent = $this->sent('POST', '/changes/chg-1/resolve');
        $this->assertSame('"6"', $sent->header('If-Match')[0]);
        $this->assertSame(['decision' => 'failed', 'note' => 'conferi a configuração', 'totp_code' => '654321'], $sent->data());
        $this->api('POST', '/changes/chg-1/resolve', ['row_version' => 6, 'decision' => 'retry', 'note' => 'abc', 'totp_code' => '654321'])->assertStatus(422); // não existe "tentar de novo"
        $this->api('POST', '/changes/chg-1/resolve', ['row_version' => 6, 'decision' => 'failed', 'note' => 'abc'])->assertStatus(422); // sem TOTP
        $this->fake(['*/organizations/org-1/changes/chg-1/resolve' => Http::response(['code' => 'forbidden'], 403)]);
        $this->api('POST', '/changes/chg-1/resolve', ['row_version' => 6, 'decision' => 'failed', 'note' => 'abc', 'totp_code' => '654321'])->assertStatus(403);
    }

    public function test_the_change_read_keeps_cancel_requested_prepared_distinct_from_cancelled_and_caps_the_lists(): void
    {
        $change = ['id' => 'chg-1', 'asset_id' => 'a1', 'origin' => 'manual', 'state' => 'prepared', 'row_version' => 4, 'steps_count' => 1, 'cancel_requested_at_unix_seconds' => 1_777_000_300,
            'steps' => array_fill(0, 30, ['action' => 'x']), 'events' => [['to' => 'prepared']]];
        $this->fake(['*/organizations/org-1/changes/chg-1' => Http::response($change)]);
        $data = $this->api('GET', '/changes/chg-1')->assertOk()->json('data');
        $this->assertSame('prepared', $data['state']);
        $this->assertSame(1_777_000_300, $data['cancel_requested_at_unix_seconds']);
        $this->assertCount(20, $data['steps']);
        $this->fake(['*/organizations/org-1/changes/chg-1' => Http::response(['id' => 'chg-1'])]);
        $this->api('GET', '/changes/chg-1')->assertJson(['ok' => false, 'state' => 'unavailable']);
    }

    public function test_the_write_settings_forward_if_match_and_the_totp_only_when_turning_confirmation_off(): void
    {
        $this->fake(['*/organizations/org-1/change-settings' => Http::response(['totp_required' => false, 'row_version' => 2, 'updated_by' => 'u1'], 200, ['ETag' => '"2"'])]);
        $this->api('PUT', '/change-settings', ['row_version' => 1, 'totp_required' => false, 'totp_code' => '111222'])->assertOk()->assertJson(['ok' => true, 'data' => ['totp_required' => false]]);
        $off = $this->sent('PUT', '/change-settings');
        $this->assertSame('"1"', $off->header('If-Match')[0]);
        $this->assertSame(['totp_required' => false, 'totp_code' => '111222'], $off->data());
        $this->api('PUT', '/change-settings', ['row_version' => 2, 'totp_required' => true])->assertOk();
        $this->assertSame(['totp_required' => true], $this->sent('PUT', '/change-settings')->data()); // ligar não leva código
        $this->fake(['*/organizations/org-1/change-settings' => Http::response(['code' => 'forbidden'], 403)]);
        $this->api('GET', '/change-settings')->assertStatus(403);
    }

    public function test_the_overview_cards_get_real_site_names_and_server_percentages_and_failures_are_not_empty_lists(): void
    {
        $this->fake(['*/organizations/org-1/sites*' => Http::response(['data' => [['id' => 'site-1', 'name' => 'DC1 · São Paulo']], 'next_cursor' => null]),
            '*/organizations/org-1/compliance/changes*' => Http::response(['data' => [['id' => 7, 'asset_id' => 'a1', 'hostname' => 'sw-1', 'policy_id' => 'pol-1', 'policy_name' => 'Acesso v4', 'rule_id' => 'r1', 'from_outcome' => 'compliant',
                'to_outcome' => 'violation', 'severity' => 'critical', 'reason' => null, 'policy_revision' => 3, 'config_version_id' => null, 'at_unix_seconds' => 1_777_000_000]], 'next_cursor' => null])]);
        $summary = $this->api('GET', '/overview?part=summary')->assertOk()->json('data');
        $this->assertSame(['DC1 · São Paulo'], array_column($summary['sites'], 'name'));
        $this->assertSame(80, (int) $summary['sites'][0]['percent_compliant']);
        $this->assertSame(5, $summary['sites'][0]['insufficient_data']); // à parte do percentual
        $this->assertSame('violation', $this->api('GET', '/overview?part=changes')->assertOk()->json('data.changes.0.to_outcome'));
        $this->api('GET', '/overview?part=x')->assertStatus(422);

        // Site que o SERVER não nomeia aparece pelo id; sem site, "Sem site". Falha é falha, nunca lista vazia.
        $this->fake(['*/organizations/org-1/sites*' => Http::response([], 503), '*/organizations/org-1/compliance/summary*' => Http::response($this->summary(['by_site' => [$this->counts(['site_id' => null]), $this->counts(['site_id' => 'site-9'])]]))]);
        $this->assertSame(['Sem site', 'site-9'], array_column($this->api('GET', '/overview?part=summary')->json('data.sites'), 'name'));
        $this->fake(['*/organizations/org-1/compliance/changes*' => Http::response([], 503)]);
        $this->api('GET', '/overview?part=changes')->assertJson(['ok' => false, 'state' => 'unavailable']);
    }

    public function test_the_screen_is_master_detail_the_first_policy_is_selected_and_the_old_address_redirects(): void
    {
        $this->fake();
        // Sem `policy` na URL a primeira da lista fica escolhida (como o mockup) e o detalhe já vem junto.
        $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('selected', 'pol-1')->where('detail.policy.id', 'pol-1')->where('tab', 'regras')->has('policies.data', 1));
        // Lista vazia: nada escolhido e nenhuma leitura de detalhe.
        $this->fake(['*/organizations/org-1/policies?*' => Http::response(['data' => [], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('selected', null)->where('detail', null));
        Http::assertNotSent(fn (Request $r) => str_ends_with(strtok($r->url(), '?'), '/policies/pol-1'));
        // Endereço antigo da política segue para a tela única, preservando aba e filtros do vocabulário.
        $this->authed()->get('/organizations/org-1/compliance/policies/pol-1?tab=resultados&outcome=violation')->assertRedirect('/organizations/org-1/compliance?policy=pol-1&tab=resultados&outcome=violation');
    }

    public function test_choosing_another_policy_is_a_partial_reload_that_only_reads_the_detail(): void
    {
        $this->fake(['*/organizations/org-1/policies/pol-2' => Http::response($this->policy(['id' => 'pol-2', 'name' => 'Borda']))]);
        $reply = $this->authed()->withHeaders(['X-Inertia' => 'true', 'X-Inertia-Version' => (string) app(HandleInertiaRequests::class)->version(request()), 'X-Inertia-Partial-Component' => 'Compliance/Index', 'X-Inertia-Partial-Data' => 'selected,tab,detail'])
            ->get('/organizations/org-1/compliance?policy=pol-2')->assertOk();
        $props = $reply->json('props');
        $this->assertSame('pol-2', $props['selected']);
        $this->assertSame('Borda', $props['detail']['policy']['name']);
        // Os indicadores não foram relidos nem reenviados.
        $this->assertArrayNotHasKey('summary', $props);
        $this->assertArrayNotHasKey('automatic', $props);
        Http::assertNotSent(fn (Request $r) => str_contains($r->url(), 'origin=automatic'));
        Http::assertNotSent(fn (Request $r) => str_contains($r->url(), '/compliance/summary?days=30') && ! str_contains($r->url(), 'policy='));
    }

    public function test_the_automatic_corrections_card_shows_real_data_and_a_failed_read_is_not_a_zero(): void
    {
        $recent = time() - 3600;
        $this->fake(['*/organizations/org-1/changes?*' => Http::response(['data' => [['id' => 'c1', 'state' => 'completed', 'created_at_unix_seconds' => $recent], ['id' => 'c2', 'state' => 'failed', 'created_at_unix_seconds' => $recent],
            ['id' => 'c3', 'state' => 'completed', 'created_at_unix_seconds' => time() - 40 * 86400]], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('automatic.state', 'ready')->where('automatic.completed', 1)->where('automatic.total', 2)->where('automatic.failed', 1));
        $this->assertTrue($this->sentWith('/changes?', 'origin=automatic'));
        // Nenhuma automática (padrão: desligada) é 0 de verdade; falha de leitura NÃO vira 0.
        $this->fake(['*/organizations/org-1/changes?*' => Http::response(['data' => [], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('automatic.state', 'ready')->where('automatic.completed', 0)->where('automatic.total', 0));
        $this->fake(['*/organizations/org-1/changes?*' => Http::response([], 503)]);
        $this->authed()->get('/organizations/org-1/compliance')->assertInertia(fn (Assert $page) => $page->where('automatic.state', 'unavailable'));
    }

    public function test_cycle_blocks_list_and_release_with_reason_if_match_and_the_servers_refusals(): void
    {
        $block = ['id' => 'blk-1', 'asset_id' => 'a1', 'policy_id' => 'pol-1', 'rule_id' => 'r1', 'blocked_at_unix_seconds' => 1_777_000_000, 'released_by' => null, 'released_at_unix_seconds' => null, 'release_reason' => null, 'row_version' => 2];
        $this->fake(['*/organizations/org-1/change-cycle-blocks*' => Http::response(['data' => [$block]])]);
        $this->api('GET', '/change-cycle-blocks')->assertOk()->assertJson(['ok' => true, 'data' => ['blocks' => [['id' => 'blk-1', 'rule_id' => 'r1']]]]);
        $this->assertTrue($this->sentWith('/change-cycle-blocks', 'released=false'));
        $this->api('GET', '/change-cycle-blocks?released=1')->assertOk();
        $this->assertTrue($this->sentWith('/change-cycle-blocks', 'released=true'));
        $this->api('GET', '/change-cycle-blocks?released=x')->assertStatus(422);

        $this->fake(['*/organizations/org-1/change-cycle-blocks/blk-1/release' => Http::response(['id' => 'blk-1', 'released' => true, 'row_version' => 3], 200, ['ETag' => '"3"'])]);
        $this->api('POST', '/change-cycle-blocks/blk-1/release', ['row_version' => 2, 'reason' => 'ciclo investigado', 'idempotency_key' => 'key-release-0123'])->assertOk()->assertJson(['ok' => true, 'data' => ['released' => true]]);
        $sent = $this->sent('POST', '/change-cycle-blocks/blk-1/release');
        $this->assertSame('"2"', $sent->header('If-Match')[0]);
        $this->assertSame('key-release-0123', $sent->header('Idempotency-Key')[0]);
        $this->assertSame(['reason' => 'ciclo investigado'], $sent->data());
        $this->api('POST', '/change-cycle-blocks/blk-1/release', ['row_version' => 2, 'reason' => 'ab', 'idempotency_key' => 'key-release-0123'])->assertStatus(422);

        // Operador (sem `automation.manage`) e bloqueio já liberado: recusas do SERVER chegam com o código.
        foreach ([[403, 'forbidden'], [409, 'block_released'], [412, 'precondition_failed']] as [$status, $code]) {
            $this->fake(['*/organizations/org-1/change-cycle-blocks/blk-1/release' => Http::response(['code' => $code], $status)]);
            $this->api('POST', '/change-cycle-blocks/blk-1/release', ['row_version' => 2, 'reason' => 'ciclo investigado', 'idempotency_key' => 'key-release-0123'])->assertStatus($status)->assertJson(['ok' => false, 'code' => $code]);
        }
        $this->fake(['*/organizations/org-1/change-cycle-blocks*' => Http::response(['data' => [['id' => 'x']]])]);
        $this->api('GET', '/change-cycle-blocks')->assertJson(['ok' => false, 'state' => 'unavailable']);
    }

    public function test_route_ids_that_could_rewrite_the_server_path_never_reach_it(): void
    {
        $this->fake();
        foreach (['/organizations/org-1/compliance/policies/..', '/organizations/org-1/compliance/api/changes/..', '/organizations/org-1/compliance/api/policies/%2e%2e/draft'] as $uri) {
            $this->authed()->getJson($uri)->assertNotFound();
        }
        Http::assertNothingSent();
    }
}

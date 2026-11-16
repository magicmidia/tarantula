<?php

namespace Tests\Feature;

use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Correção automática na tela de Políticas (07-T18, P-47) sobre a API REAL (admin.openapi.yaml: `automation-settings` e `automation-authorizations`),
 * com o SERVER simulado por Http::fake. A WEB só adapta: aqui se prova o que o PHP repassa (método, caminho, `If-Match`, `Idempotency-Key`), que o
 * TOTP vai só no corpo e só ao ligar, que a forma recusada nunca chega ao SERVER e que a recusa do SERVER (papel, estado, teto) volta com o código
 * e nunca como sucesso. O PHP não decide papel: o 403 é do SERVER.
 */
class AutomationScreenTest extends TestCase
{
    private const TOKEN = 'automation-token-0123456789abcdef0123456789abcdef0123456789abcdef01';

    private const API = '/organizations/org-1/compliance/api';

    private const SETTINGS = '*/organizations/org-1/automation-settings';

    private const AUTHS = '*/organizations/org-1/automation-authorizations*';

    private function settings(array $o = []): array
    {
        return $o + ['enabled' => false, 'offline_write_enabled' => false, 'max_valid_for_seconds' => 86400, 'row_version' => 1, 'updated_by' => null];
    }

    private function authorization(array $o = []): array
    {
        return $o + ['id' => 'aut-1', 'revision' => 2, 'state' => 'active', 'policy_id' => 'pol-1', 'policy_name' => 'Acesso v4', 'rule_id' => 'r1', 'action' => 'disable_telnet',
            'scope' => ['kind' => 'site', 'site_id' => 'site-1'], 'allow_offline' => false, 'authorized_by' => 'u-admin', 'authorized_at_unix_seconds' => 1_777_000_000,
            'valid_until_unix_seconds' => 1_777_086_400, 'inactive_owner' => false,
            'last_run' => ['outcome' => 'skipped', 'code' => 'cycle_blocked', 'change_id' => null, 'outside_window' => null, 'at_unix_seconds' => 1_777_000_500]];
    }

    private function fake(array $routes): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake($routes);
    }

    private function api(string $method, string $uri, array $payload = [])
    {
        // O ServerApi memoriza GETs por requisição; cada chamada do teste começa limpa.
        $this->app->forgetScopedInstances();

        return $this->withoutVite()->withSession(['server_token' => self::TOKEN])->json($method, self::API.$uri, $payload, ['Accept' => 'application/json']);
    }

    private function sent(string $method, string $suffix): ?Request
    {
        return Http::recorded(fn (Request $r) => $r->method() === $method && str_ends_with(strtok($r->url(), '?'), $suffix))->last()[0] ?? null;
    }

    private function input(array $o = []): array
    {
        return $o + ['policy_id' => 'pol-1', 'rule_id' => 'r1', 'scope' => ['kind' => 'site', 'site_id' => 'site-1'], 'allow_offline' => false, 'valid_for_seconds' => 3600, 'idempotency_key' => 'key-auto-0123456'];
    }

    // ---------------------------------------------------------------- chave da organização

    public function test_the_switch_is_read_with_its_version_ceiling_and_offline_flag_and_a_malformed_answer_is_unavailable(): void
    {
        $this->fake([self::SETTINGS => Http::response($this->settings(['offline_write_enabled' => true]), 200, ['ETag' => '"1"'])]);
        $this->api('GET', '/automation-settings')->assertOk()->assertJson(['ok' => true, 'row_version' => 1, 'data' => ['enabled' => false, 'offline_write_enabled' => true, 'max_valid_for_seconds' => 86400]]);

        // Sem o teto não há o que oferecer: nunca um padrão inventado pela WEB.
        $this->fake([self::SETTINGS => Http::response(['enabled' => true, 'row_version' => 1])]);
        $this->api('GET', '/automation-settings')->assertJson(['ok' => false, 'state' => 'unavailable']);
    }

    public function test_turning_it_on_sends_if_match_and_the_totp_only_in_the_body_and_turning_it_off_never_sends_the_code(): void
    {
        $this->fake([self::SETTINGS => Http::response($this->settings(['enabled' => true, 'row_version' => 4]), 200, ['ETag' => '"4"'])]);
        $this->api('PUT', '/automation-settings', ['row_version' => 3, 'enabled' => true, 'totp_code' => '123456'])->assertOk()->assertJson(['ok' => true, 'row_version' => 4, 'data' => ['enabled' => true]])->assertDontSee('123456');
        $on = $this->sent('PUT', '/automation-settings');
        $this->assertSame('"3"', $on->header('If-Match')[0]);
        $this->assertSame(['enabled' => true, 'totp_code' => '123456'], $on->data());
        $this->assertStringNotContainsString('123456', $on->url());

        // Desligar não pede código: mesmo que o navegador o mande, ele não segue ao SERVER.
        $this->api('PUT', '/automation-settings', ['row_version' => 4, 'enabled' => false, 'totp_code' => '654321'])->assertOk();
        $this->assertSame(['enabled' => false], $this->sent('PUT', '/automation-settings')->data());
    }

    #[DataProvider('badSettings')]
    public function test_a_malformed_switch_never_reaches_the_server(array $payload): void
    {
        $this->fake([self::SETTINGS => Http::response($this->settings())]);
        $this->api('PUT', '/automation-settings', $payload)->assertStatus(422)->assertJson(['ok' => false, 'state' => 'refused', 'code' => 'invalid_request'])->assertDontSee('12345');
        Http::assertNothingSent();
    }

    public static function badSettings(): array
    {
        return [
            'sem versão' => [['enabled' => true, 'totp_code' => '123456']],
            'versão zero' => [['row_version' => 0, 'enabled' => true, 'totp_code' => '123456']],
            'sem estado' => [['row_version' => 1, 'totp_code' => '123456']],
            'código com 5 dígitos' => [['row_version' => 1, 'enabled' => true, 'totp_code' => '12345']],
            'código com letras' => [['row_version' => 1, 'enabled' => true, 'totp_code' => '12345a']],
        ];
    }

    /** O SERVER decide quem pode ligar, o código e a trava de tentativas: a recusa chega com o código, nunca como sucesso. */
    #[DataProvider('settingsRefusals')]
    public function test_the_servers_refusal_of_the_switch_arrives_with_its_code(int $status, string $code): void
    {
        $this->fake([self::SETTINGS => Http::response(['code' => $code], $status, $status === 429 ? ['Retry-After' => '30'] : [])]);
        $this->api('PUT', '/automation-settings', ['row_version' => 1, 'enabled' => true, 'totp_code' => '123456'])->assertStatus($status)->assertJson(['ok' => false, 'state' => 'refused', 'code' => $code]);
    }

    public static function settingsRefusals(): array
    {
        return [[403, 'forbidden'], [403, 'reauthentication_failed'], [412, 'precondition_failed'], [429, 'reauthentication_locked']];
    }

    // ---------------------------------------------------------------- lista e leitura

    public function test_the_list_asks_for_the_policy_with_cursor_and_limit_and_keeps_the_nested_scope_and_last_run(): void
    {
        $this->fake([self::AUTHS => Http::response(['data' => [$this->authorization(), $this->authorization(['id' => 'aut-2', 'last_run' => null, 'scope' => ['kind' => 'organization'], 'inactive_owner' => true])], 'next_cursor' => 'cur-2'])]);
        $this->api('GET', '/automation-authorizations?policy=pol-1&limit=25&cursor=cur-1&state=active')->assertOk()
            ->assertJson(['ok' => true, 'data' => ['next_cursor' => 'cur-2', 'data' => [
                ['id' => 'aut-1', 'revision' => 2, 'state' => 'active', 'scope' => ['kind' => 'site', 'site_id' => 'site-1'], 'inactive_owner' => false, 'last_run' => ['outcome' => 'skipped', 'code' => 'cycle_blocked']],
                ['id' => 'aut-2', 'inactive_owner' => true, 'last_run' => null],
            ]]]);
        $url = $this->sent('GET', '/automation-authorizations')->url();
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $this->assertEquals(['policy' => 'pol-1', 'limit' => '25', 'cursor' => 'cur-1', 'state' => 'active'], $query);
    }

    /** Revisão do Sênior (07-T18, item 1): o motivo "precisa renovar" e a revisão da política chegam à tela; o que o SERVER não manda é nulo, não some. */
    public function test_the_list_keeps_the_renewal_reason_and_the_policy_revision_the_server_sent(): void
    {
        $this->fake([self::AUTHS => Http::response(['data' => [$this->authorization(['policy_revision' => 3, 'renewal_reason' => 'remediation_changed']), $this->authorization(['id' => 'aut-2'])], 'next_cursor' => null])]);
        $this->api('GET', '/automation-authorizations')->assertOk()
            ->assertJson(['ok' => true, 'data' => ['data' => [
                ['id' => 'aut-1', 'policy_revision' => 3, 'renewal_reason' => 'remediation_changed'],
                ['id' => 'aut-2', 'policy_revision' => null, 'renewal_reason' => null],
            ]]]);
    }

    /** O controle positivo do teste anterior: nada além do pedido sobe. */
    public function test_the_list_sends_only_what_was_asked(): void
    {
        $this->fake([self::AUTHS => Http::response(['data' => [], 'next_cursor' => null])]);
        $this->api('GET', '/automation-authorizations')->assertOk()->assertJson(['ok' => true, 'data' => ['data' => [], 'next_cursor' => null]]);
        $this->assertSame('', (string) parse_url($this->sent('GET', '/automation-authorizations')->url(), PHP_URL_QUERY));
    }

    #[DataProvider('badQueries')]
    public function test_a_malformed_list_query_never_reaches_the_server(string $query): void
    {
        $this->fake([self::AUTHS => Http::response(['data' => [], 'next_cursor' => null])]);
        $this->api('GET', '/automation-authorizations'.$query)->assertStatus(422)->assertJson(['ok' => false, 'code' => 'invalid_request']);
        Http::assertNothingSent();
    }

    public static function badQueries(): array
    {
        return ['política com barra' => ['?policy=a/b'], 'política com ..' => ['?policy=..'], 'estado fora do vocabulário' => ['?state=all'], 'limite zero' => ['?limit=0'], 'limite acima de 100' => ['?limit=101'], 'cursor enorme' => ['?cursor='.str_repeat('a', 1025)]];
    }

    public function test_a_list_that_leaves_the_shape_is_unavailable_never_an_empty_list(): void
    {
        foreach ([['data' => [['id' => 'aut-1']], 'next_cursor' => null], ['data' => 'x'], ['data' => [$this->authorization(['scope' => 'site'])], 'next_cursor' => null],
            ['data' => [$this->authorization(['last_run' => ['outcome' => 'skipped']])], 'next_cursor' => null]] as $body) {
            $this->fake([self::AUTHS => Http::response($body)]);
            $this->api('GET', '/automation-authorizations')->assertJson(['ok' => false, 'state' => 'unavailable']);
        }
    }

    /** Sem permissão (operador, leitor, Administrador global sem vínculo), organização suspensa e SERVER fora: cada causa chega distinta, sem lista. */
    public function test_the_states_without_permission_not_found_and_server_down_are_never_a_list(): void
    {
        foreach ([403, 404] as $status) {
            $this->fake([self::AUTHS => Http::response(['code' => 'forbidden'], $status)]);
            $this->api('GET', '/automation-authorizations?policy=pol-1')->assertStatus($status)->assertJson(['ok' => false, 'state' => 'refused', 'status' => $status])->assertJsonMissingPath('data');
        }
        $this->fake([self::AUTHS => Http::response([], 503)]);
        $this->api('GET', '/automation-authorizations')->assertJson(['ok' => false, 'state' => 'unavailable'])->assertJsonMissingPath('data');
        $this->fake([self::AUTHS => Http::response([], 401)]);
        $this->api('GET', '/automation-authorizations')->assertStatus(401)->assertJson(['ok' => false, 'state' => 'unauthorized']);
    }

    public function test_one_authorization_is_read_by_its_id_and_an_id_that_could_rewrite_the_path_never_reaches_the_server(): void
    {
        $this->fake(['*/organizations/org-1/automation-authorizations/aut-1' => Http::response($this->authorization(), 200, ['ETag' => '"2"'])]);
        $this->api('GET', '/automation-authorizations/aut-1')->assertOk()->assertJson(['ok' => true, 'row_version' => 2, 'data' => ['id' => 'aut-1', 'action' => 'disable_telnet']]);
        Http::assertSentCount(1);
        foreach (['..', '%2e%2e', 'a%2Fb'] as $id) {
            $this->api('GET', "/automation-authorizations/{$id}")->assertNotFound();
        }
        Http::assertSentCount(1);
    }

    // ---------------------------------------------------------------- criar

    public function test_creating_sends_the_idempotency_key_and_only_the_known_body_and_the_key_never_enters_the_body(): void
    {
        $this->fake([self::AUTHS => Http::response($this->authorization(['revision' => 1]), 201, ['ETag' => '"1"'])]);
        $this->api('POST', '/automation-authorizations', $this->input(['scope' => ['kind' => 'site', 'site_id' => 'site-1', 'tag' => 'ignorada', 'x' => 'y'], 'extra' => 'ignorado']))
            ->assertOk()->assertJson(['ok' => true, 'status' => 201, 'row_version' => 1, 'data' => ['id' => 'aut-1']]);
        $sent = $this->sent('POST', '/organizations/org-1/automation-authorizations');
        $this->assertSame('key-auto-0123456', $sent->header('Idempotency-Key')[0]);
        $this->assertSame(['policy_id' => 'pol-1', 'rule_id' => 'r1', 'scope' => ['kind' => 'site', 'site_id' => 'site-1'], 'allow_offline' => false, 'valid_for_seconds' => 3600], $sent->data());
    }

    public function test_each_scope_sends_only_its_own_identifier(): void
    {
        $this->fake([self::AUTHS => Http::response($this->authorization(), 201, ['ETag' => '"1"'])]);
        foreach ([
            [['kind' => 'organization', 'site_id' => 'site-1'], ['kind' => 'organization']],
            [['kind' => 'tag', 'tag' => 'borda', 'asset_id' => 'a1'], ['kind' => 'tag', 'tag' => 'borda']],
            [['kind' => 'asset', 'asset_id' => 'a1', 'tag' => 'borda'], ['kind' => 'asset', 'asset_id' => 'a1']],
        ] as [$given, $expected]) {
            $this->api('POST', '/automation-authorizations', $this->input(['scope' => $given]))->assertOk();
            $this->assertSame($expected, $this->sent('POST', '/organizations/org-1/automation-authorizations')->data()['scope']);
        }
    }

    #[DataProvider('badCreations')]
    public function test_a_malformed_creation_never_reaches_the_server(array $override, array $drop = []): void
    {
        $this->fake([self::AUTHS => Http::response($this->authorization(), 201)]);
        $payload = array_diff_key($this->input($override), array_flip($drop));
        $this->api('POST', '/automation-authorizations', $payload)->assertStatus(422)->assertJson(['ok' => false, 'state' => 'refused', 'code' => 'invalid_request']);
        Http::assertNothingSent();
    }

    public static function badCreations(): array
    {
        return [
            'sem chave de idempotência' => [[], ['idempotency_key']],
            'validade abaixo de 60 s' => [['valid_for_seconds' => 59]],
            'validade acima de 7 dias' => [['valid_for_seconds' => 604801]],
            'validade em texto' => [['valid_for_seconds' => 'uma hora']],
            'regra fora do padrão' => [['rule_id' => 'R1 ../x']],
            'política com barra' => [['policy_id' => 'a/b']],
            'escopo desconhecido' => [['scope' => ['kind' => 'global']]],
            'site sem id' => [['scope' => ['kind' => 'site']]],
            'tag sem nome' => [['scope' => ['kind' => 'tag']]],
            'ativo sem id' => [['scope' => ['kind' => 'asset']]],
            'permissão offline em texto' => [['allow_offline' => 'sim']],
            'sem permissão offline declarada' => [[], ['allow_offline']],
        ];
    }

    /** As recusas próprias do SERVER chegam com o código (o painel traduz); nenhuma vira sucesso nem some. */
    #[DataProvider('creationRefusals')]
    public function test_the_servers_refusal_of_a_creation_arrives_with_its_code(int $status, string $code): void
    {
        $this->fake([self::AUTHS => Http::response(['code' => $code], $status)]);
        $this->api('POST', '/automation-authorizations', $this->input())->assertStatus($status)->assertJson(['ok' => false, 'state' => 'refused', 'status' => $status, 'code' => $code]);
    }

    public static function creationRefusals(): array
    {
        return [
            [403, 'forbidden'], [404, 'not_found'], [409, 'automation_quota_exceeded'], [422, 'policy_not_automatic'], [422, 'rule_not_automatic'], [422, 'policy_not_active'],
            [422, 'offline_write_not_enabled'], [400, 'invalid_request'],
        ];
    }

    public function test_a_server_error_after_the_send_is_uncertain_never_not_done(): void
    {
        $this->fake([self::AUTHS => Http::response([], 500)]);
        $this->api('POST', '/automation-authorizations', $this->input())->assertJson(['ok' => false, 'state' => 'uncertain']);
        $this->fake([self::AUTHS => Http::response(['code' => 'database_unavailable'], 503)]);
        $this->api('POST', '/automation-authorizations', $this->input())->assertJson(['ok' => false, 'state' => 'uncertain']);
    }

    // ---------------------------------------------------------------- renovar e revogar

    public function test_renewing_sends_the_revision_as_if_match_and_the_same_body_as_the_creation(): void
    {
        $this->fake(['*/organizations/org-1/automation-authorizations/aut-1' => Http::response($this->authorization(['revision' => 3]), 200, ['ETag' => '"3"'])]);
        $this->api('PUT', '/automation-authorizations/aut-1', $this->input(['row_version' => 2, 'valid_for_seconds' => 14400]))->assertOk()->assertJson(['ok' => true, 'row_version' => 3, 'data' => ['revision' => 3]]);
        $sent = $this->sent('PUT', '/organizations/org-1/automation-authorizations/aut-1');
        $this->assertSame('"2"', $sent->header('If-Match')[0]);
        $this->assertSame(['policy_id' => 'pol-1', 'rule_id' => 'r1', 'scope' => ['kind' => 'site', 'site_id' => 'site-1'], 'allow_offline' => false, 'valid_for_seconds' => 14400], $sent->data());

        // Sem revisão não há renovação: o PHP não escolhe uma.
        $this->api('PUT', '/automation-authorizations/aut-1', $this->input())->assertStatus(422);
        Http::assertSentCount(1);
    }

    public function test_revoking_sends_the_revision_as_if_match_and_returns_what_was_cancelled(): void
    {
        $this->fake(['*/organizations/org-1/automation-authorizations/aut-1' => Http::response($this->authorization(['state' => 'removed', 'revision' => 3, 'cancelled_changes' => 2]), 200, ['ETag' => '"3"'])]);
        $this->api('DELETE', '/automation-authorizations/aut-1', ['row_version' => 2])->assertOk()->assertJson(['ok' => true, 'data' => ['state' => 'removed', 'cancelled_changes' => 2]]);
        $sent = $this->sent('DELETE', '/organizations/org-1/automation-authorizations/aut-1');
        $this->assertSame('"2"', $sent->header('If-Match')[0]);
        $this->assertSame([], $sent->data());

        $this->api('DELETE', '/automation-authorizations/aut-1')->assertStatus(422);
        Http::assertSentCount(1);
    }

    #[DataProvider('changeRefusals')]
    public function test_a_stale_or_final_authorization_is_refused_with_the_servers_status_and_never_overwritten(string $method, int $status, string $code): void
    {
        $this->fake(['*/organizations/org-1/automation-authorizations/aut-1' => Http::response(['code' => $code], $status)]);
        $payload = $method === 'PUT' ? $this->input(['row_version' => 2]) : ['row_version' => 2];
        $this->api($method, '/automation-authorizations/aut-1', $payload)->assertStatus($status)->assertJson(['ok' => false, 'state' => 'refused', 'status' => $status, 'code' => $code]);
    }

    public static function changeRefusals(): array
    {
        return [
            'renovar com versão velha' => ['PUT', 412, 'precondition_failed'], 'renovar revogada' => ['PUT', 409, 'automation_removed'], 'renovar sem permissão' => ['PUT', 403, 'forbidden'],
            'renovar além do teto' => ['PUT', 400, 'invalid_request'], 'revogar com versão velha' => ['DELETE', 412, 'precondition_failed'], 'revogar já revogada' => ['DELETE', 409, 'automation_removed'],
            'revogar sem permissão' => ['DELETE', 403, 'forbidden'],
        ];
    }

    public function test_the_valid_for_seconds_range_error_keeps_its_field_so_the_screen_can_say_which_limit(): void
    {
        $this->fake([self::AUTHS => Http::response(['code' => 'invalid_request', 'errors' => ['valid_for_seconds' => 'out_of_range', 'inventado' => 'x y']], 400)]);
        $this->api('POST', '/automation-authorizations', $this->input())->assertStatus(400)->assertJson(['ok' => false, 'code' => 'invalid_request', 'errors' => ['valid_for_seconds' => 'out_of_range']])->assertJsonMissingPath('errors.inventado');
    }

    // ---------------------------------------------------------------- sessão e autoridade

    public function test_without_a_session_nothing_reaches_the_server(): void
    {
        $this->fake([self::AUTHS => Http::response(['data' => [], 'next_cursor' => null])]);
        $this->withoutVite()->getJson(self::API.'/automation-authorizations')->assertRedirectContains('login');
        $this->withoutVite()->putJson(self::API.'/automation-settings', ['row_version' => 1, 'enabled' => true, 'totp_code' => '123456'])->assertRedirectContains('login');
        Http::assertNothingSent();
    }

    /** O PHP não tem regra de papel: sem consulta de papel, a decisão é a do SERVER, e o corpo da recusa dele não vaza detalhe. */
    public function test_the_php_asks_the_server_and_never_decides_the_role_and_its_refusal_text_does_not_leak(): void
    {
        $this->fake([self::AUTHS => Http::response(['code' => 'forbidden', 'detail' => 'role=operator mapped to capability automation.manage at db host 10.0.0.9'], 403)]);
        $this->api('GET', '/automation-authorizations?policy=pol-1')->assertStatus(403)->assertJson(['ok' => false, 'code' => 'forbidden'])->assertDontSee('10.0.0.9')->assertDontSee('automation.manage');
        Http::assertSentCount(1);
    }

    public function test_the_totp_is_never_in_a_url_a_header_or_a_response(): void
    {
        $this->fake([self::SETTINGS => Http::response($this->settings(['enabled' => true]), 200, ['ETag' => '"2"'])]);
        $this->api('PUT', '/automation-settings', ['row_version' => 1, 'enabled' => true, 'totp_code' => '918273'])->assertOk()->assertDontSee('918273');
        foreach (Http::recorded() as [$request]) {
            $this->assertStringNotContainsString('918273', $request->url());
            $this->assertStringNotContainsString('918273', json_encode($request->headers()));
        }
        $this->assertSame('918273', $this->sent('PUT', '/automation-settings')->data()['totp_code']); // controle positivo: só no corpo
    }

    // ---------------------------------------------------------------- a tela (dados da página e forma do código Vue)

    /** O painel só existe pelo DOCUMENTO vigente: ele chega à tela com o modo e `auto` por regra, e carregar a página não chama a automação (o painel lê depois, e só para administradores). */
    public function test_the_policy_page_carries_the_document_mode_and_rule_flags_and_never_calls_the_automation_on_load(): void
    {
        $document = ['schema' => 'tarantula.policy/v1', 'name' => 'Acesso v4', 'scope' => ['all' => true], 'mode' => 'fix_automatically', 'frequency_seconds' => 1800, 'default_severity' => 'medium',
            'rules' => [['id' => 'r1', 'title' => 'Sem telnet', 'kind' => 'lines_absent', 'lines' => [['text' => 'transport input telnet', 'match' => 'exact']], 'remediation' => ['action' => 'disable_telnet'], 'auto' => true]]];
        $policy = ['id' => 'pol-1', 'name' => 'Acesso v4', 'status' => 'active', 'mode' => 'fix_automatically', 'rule_count' => 1, 'current_revision' => 3, 'draft' => null, 'created_by' => 'u1',
            'created_at_unix_seconds' => 1_776_000_000, 'retired_at_unix_seconds' => null, 'retired_by' => null,
            'current' => ['revision' => 3, 'status' => 'published', 'row_version' => null, 'mode' => 'fix_automatically', 'rule_count' => 1, 'author_id' => 'u1', 'updated_at_unix_seconds' => 1_777_000_000,
                'published_by' => 'u1', 'published_at_unix_seconds' => 1_777_000_100, 'document' => $document]];
        $this->fake([
            '*/organizations/org-1/policies/pol-1' => Http::response($policy),
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => false]),
            '*' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);
        $this->app->forgetScopedInstances();
        $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/compliance?policy=pol-1')->assertOk()->assertInertia(fn ($page) => $page
            ->where('detail.policy.current.document.mode', 'fix_automatically')->where('detail.policy.current.document.rules.0.auto', true)
            ->where('detail.policy.current.document.rules.0.remediation.action', 'disable_telnet'));
        $this->assertSame([], Http::recorded(fn (Request $r) => str_contains($r->url(), 'automation'))->all());
    }

    /** @return array<string,string> */
    private function vue(): array
    {
        $strip = fn (string $file): string => (string) preg_replace('~(^|[\s;{}])//[^\n]*~', '$1', (string) file_get_contents($file));

        return ['panel' => $strip(resource_path('js/Components/Compliance/AutomationPanel.vue')), 'detail' => $strip(resource_path('js/Components/Compliance/PolicyDetail.vue')), 'lib' => $strip(resource_path('js/lib/automation.ts'))];
    }

    /** Esconder o que o SERVER negaria: o painel chama o SERVER só para administradores, e a dica é tudo que as demais pessoas recebem. */
    public function test_the_panel_calls_the_server_only_for_administrators_and_everyone_else_gets_only_the_hint(): void
    {
        $vue = $this->vue();
        $this->assertStringContainsString('<AutomationPanel v-if="automatic"', $vue['detail']);
        $this->assertStringContainsString(':can-manage="access.manage"', $vue['detail']);
        $this->assertMatchesRegularExpression('/onMounted\(\(\) => \{ if \(props\.canManage\) \{ void loadSwitch\(\); void loadList\(\); \} \}\);/', $vue['panel']);
        $this->assertMatchesRegularExpression('/<p v-if="!canManage" class="notice" role="note">[^<]*Administrador da organização/', $vue['panel']);
        $this->assertStringContainsString('<template v-else>', $vue['panel']);
        $this->assertStringContainsString('<section v-if="canManage" class="list-card"', $vue['panel']); // a lista nem é montada para outros papéis
        // O modo vem do documento da revisão VIGENTE, nunca da coluna cache nem do rascunho.
        $this->assertStringContainsString("props.policy?.current?.document?.mode === 'fix_automatically'", $vue['detail']);
        // 403 do SERVER é um estado próprio ("sem permissão"), nunca lista vazia.
        $this->assertStringContainsString("reply.status === 403 ? { kind: 'forbidden' }", $vue['panel']);
        foreach (['Sem permissão para a chave da organização', 'Sem permissão para as autorizações', 'Nenhuma autorização', 'Não foi possível consultar as autorizações'] as $state) {
            $this->assertStringContainsString($state, $vue['panel']);
        }
    }

    public function test_the_totp_goes_only_in_the_body_that_turns_it_on_and_is_cleared_before_the_answer_and_never_stored(): void
    {
        $panel = $this->vue()['panel'];
        $this->assertDoesNotMatchRegularExpression('/(localStorage|sessionStorage|indexedDB)/', $panel);
        $this->assertDoesNotMatchRegularExpression('/totp[^\n]{0,60}(location\.|history\.|router\.|URLSearchParams)/i', $panel);
        $this->assertDoesNotMatchRegularExpression('/console\.(log|info|debug)/', $panel);
        $this->assertStringNotContainsString('v-html', $panel);
        // Controle positivo: lido do campo, apagado antes de esperar o SERVER e enviado só ao ligar.
        $this->assertMatchesRegularExpression("/const code = totp\.value;.*?totp\.value = '';.*?await mutate<Settings>\('automation-settings', 'PUT'.*?\{ row_version: current\.row_version, enabled, \.\.\.\(enabled \? reauthBody\(factorOn\.value, code\) : \{\}\) \}/s", $panel);
        // DEC-139: o corpo certo (código ou senha atual) vem do componente comum, que só vai ao SERVER quando liga.
        $this->assertStringContainsString('<ReauthInput', $panel);
        $this->assertStringContainsString('autocomplete="one-time-code"', file_get_contents(dirname(__DIR__, 2).'/resources/js/Components/ReauthInput.vue'));
    }

    /** Conflito e versão velha: a tela manda a revisão que leu, recarrega no 409/412 e nunca sobrescreve; revogar e renovar não têm "tentar de novo" automático. */
    public function test_renewing_and_revoking_send_the_revision_read_and_a_conflict_reloads_instead_of_overwriting(): void
    {
        $panel = $this->vue()['panel'];
        $this->assertStringContainsString('{ ...body, row_version: renewing.revision }', $panel);
        $this->assertStringContainsString('{ row_version: auth.revision }', $panel);
        $this->assertStringContainsString("mutate<Authorization>(`automation:new:\${props.policyId}`, 'POST'", $panel); // a criação leva a chave de idempotência (mutate)
        $this->assertSame(3, preg_match_all('/reply\.status === 412 \|\| reply\.status === 409\) void load(List|Switch)\(\)/', $panel));
        $this->assertStringNotContainsString('setTimeout', $panel);
        $this->assertStringNotContainsString('setInterval', $panel);
        // Revogar e desligar dizem que só o que o AGENT ainda não recebeu é cancelado; "renova sozinha" nunca aparece como promessa.
        $this->assertStringContainsString('A autorização não se renova sozinha.', $panel);
        $this->assertStringContainsString('cancelledText(reply.data.cancelled_changes ?? 0)', $panel);
        $this->assertStringNotContainsStringIgnoringCase('renova automaticamente', $panel);
        $this->assertStringNotContainsStringIgnoringCase('em breve', $panel);
    }

    public function test_the_form_only_offers_what_the_server_published_and_the_body_comes_from_the_one_builder(): void
    {
        $vue = $this->vue();
        $this->assertStringContainsString('v-if="offlineOffered(settings)"', $vue['panel']); // offline só com a organização habilitada
        $this->assertStringContainsString('durationOptions(settings.value?.max_valid_for_seconds ?? 0)', $vue['panel']); // validade só até o teto lido
        $this->assertStringContainsString('authorizationBody(props.policyId, form.value, current)', $vue['panel']);
        $this->assertStringContainsString(':disabled="busy || issues.length > 0"', $vue['panel']);
        $this->assertStringContainsString('allow_offline: form.allow_offline && offlineOffered(settings)', $vue['lib']);
    }
}

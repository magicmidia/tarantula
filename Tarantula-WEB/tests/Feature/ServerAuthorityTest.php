<?php

namespace Tests\Feature;

use App\Http\Controllers\AssetController;
use App\Services\ServerApi;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * M4 (resultado incerto), M5 (paginação de agendas), M6 (a WEB não copia política do SERVER: DEC-034) e timeouts.
 */
class ServerAuthorityTest extends TestCase
{
    private function authed(): static
    {
        return $this->withSession(['server_token' => str_repeat('a', 64)]);
    }

    private function inertia(string $method, string $uri, array $payload)
    {
        return $this->authed()->json($method, $uri, $payload, ['X-Inertia' => 'true', 'Accept' => 'text/html, application/xhtml+xml']);
    }

    // ---- M4: erro depois do envio = resultado INCERTO ----

    public static function mutations(): array
    {
        $asset = ['hostname' => 'h', 'status' => 'planned', 'tags' => [], 'custom_fields' => (object) [], 'idempotency_key' => 'k-idem-001'];
        $schedule = ['agent_instance_id' => str_repeat('a', 32), 'asset_id' => 'a1', 'port' => 22, 'interval_seconds' => 60,
            'next_due_at_unix_seconds' => 10, 'expires_at_unix_seconds' => 20, 'timeout_millis' => 100, 'idempotency_key' => 'k-idem-001'];

        return [
            'criar organização' => ['POST', '/organizations', ['name' => 'x', 'idempotency_key' => 'k-idem-001'], 'organization'],
            'suspender organização' => ['PATCH', '/organizations/o1', ['status' => 'suspended', 'revision' => 1, 'idempotency_key' => 'k-idem-001'], 'organization'],
            'criar conta' => ['POST', '/users', ['username' => 'u', 'display_name' => 'U', 'password' => 'p', 'password_confirmation' => 'p',
                'totp_secret_base32' => 'A', 'totp_code' => '123456', 'idempotency_key' => 'k-idem-001'], 'user'],
            'suspender conta' => ['PATCH', '/users/u1', ['status' => 'suspended', 'revision' => 1, 'idempotency_key' => 'k-idem-001'], 'user'],
            'criar vínculo' => ['POST', '/organizations/o1/members', ['username' => 'u', 'role' => 'reader', 'idempotency_key' => 'k-idem-001'], 'membership'],
            'alterar vínculo' => ['PATCH', '/organizations/o1/members/u1', ['role' => 'reader', 'status' => 'active', 'revision' => 1, 'idempotency_key' => 'k-idem-001'], 'membership'],
            'criar ativo' => ['POST', '/organizations/o1/assets', $asset, 'asset'],
            'editar ativo' => ['PATCH', '/organizations/o1/assets/a1', $asset + ['revision' => 1], 'asset'],
            'criar agenda' => ['POST', '/organizations/o1/status-schedules', $schedule, 'schedule'],
            'editar agenda' => ['PATCH', '/organizations/o1/status-schedules/s1', $schedule + ['revision' => 1], 'schedule'],
            'revogar agenda' => ['DELETE', '/organizations/o1/status-schedules/s1', ['revision' => 1, 'idempotency_key' => 'k-idem-001'], 'schedule'],
            'criar grant' => ['POST', '/organizations/o1/agent-enrollment-grants', ['expires_in_seconds' => 1800, 'idempotency_key' => 'abcdefgh-1'], 'grant'],
            'revogar grant' => ['DELETE', '/organizations/o1/agent-enrollment-grants/'.str_repeat('a', 32), [], 'grant'],
            'configurações gerais' => ['PATCH', '/settings/general', ['instance_name' => 'x', 'revision' => 1, 'idempotency_key' => 'k-idem-001'], 'instance'],
        ];
    }

    #[DataProvider('mutations')]
    public function test_timeout_after_sending_says_the_result_is_uncertain(string $method, string $uri, array $payload, string $field): void
    {
        Http::fake(['*' => fn () => throw new ConnectionException('cURL error 28: Operation timed out')]);

        $this->inertia($method, $uri, $payload)->assertSessionHasErrors($field);

        $this->assertUncertain(session('errors')->first($field));
    }

    #[DataProvider('mutations')]
    public function test_5xx_after_sending_says_the_result_is_uncertain(string $method, string $uri, array $payload, string $field): void
    {
        Http::fake(['*' => Http::response(['code' => 'database_unavailable'], 503)]);

        $this->inertia($method, $uri, $payload)->assertSessionHasErrors($field);

        $this->assertUncertain(session('errors')->first($field));
    }

    private function assertUncertain(string $message): void
    {
        $this->assertStringContainsString('Não foi possível confirmar o resultado', $message);
        $this->assertStringContainsString('Confira a lista antes de repetir', $message);
        $this->assertDoesNotMatchRegularExpression('/não foi (criad|alterad|aplicad)|não foram alterad/iu', $message);
    }

    public function test_retry_hint_about_the_idempotency_key_is_only_given_where_the_screen_really_reuses_it(): void
    {
        Http::fake(['*' => fn () => throw new ConnectionException('timeout')]);

        // Formulários guardam a chave até o sucesso: a dica vale.
        $this->inertia('POST', '/organizations', ['name' => 'x', 'idempotency_key' => 'k-idem-001'])->assertSessionHasErrors('organization');
        $this->assertStringContainsString('mesma chave de idempotência', session('errors')->first('organization'));
        // Ações de um clique geram chave nova a cada clique: não prometer o que não acontece.
        $this->inertia('PATCH', '/organizations/o1', ['status' => 'suspended', 'revision' => 1, 'idempotency_key' => 'k-idem-001'])->assertSessionHasErrors('organization');
        $this->assertStringNotContainsString('mesma chave', session('errors')->first('organization'));
    }

    public function test_slow_operations_use_the_longer_configurable_timeout(): void
    {
        config(['services.tarantula.timeout' => 5, 'services.tarantula.slow_timeout' => 20]);
        $api = app(ServerApi::class);

        $this->assertSame(5, $api->request('t')->getOptions()['timeout']);
        $this->assertSame(20, $api->request('t', slow: true)->getOptions()['timeout']);

        config(['services.tarantula.slow_timeout' => 45]);
        $this->assertSame(45, $api->request('t', slow: true)->getOptions()['timeout']);
    }

    // ---- M5: nunca perder agendas em silêncio ----

    private function fakeSchedulePages(int $pages): void
    {
        Http::fake([
            '*auth/me' => Http::response(['id' => 'u', 'username' => 'root', 'display_name' => 'R', 'is_global_administrator' => true]),
            '*status-agents*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/assets*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*status-schedules*' => function (Request $request) use ($pages) {
                parse_str((string) parse_url($request->url(), PHP_URL_QUERY), $query);
                $page = isset($query['cursor']) ? (int) substr($query['cursor'], 1) : 1;

                return Http::response([
                    'data' => [['schedule_id' => "s$page", 'asset_id' => 'a', 'agent_instance_id' => 'x', 'status' => 'active', 'revision' => 1]],
                    'next_cursor' => $page < $pages ? 'c'.($page + 1) : null,
                ]);
            },
        ]);
    }

    public function test_every_schedule_page_is_loaded(): void
    {
        $this->fakeSchedulePages(3);

        $this->authed()->get('/organizations/o1/status-schedules')->assertInertia(fn (Assert $page) => $page
            ->where('schedulesTruncated', false)
            ->has('schedules', 3)
            ->where('schedules.2.schedule_id', 's3'));
    }

    public function test_schedules_beyond_the_declared_cap_are_flagged_as_truncated(): void
    {
        $this->fakeSchedulePages(50);

        $this->authed()->get('/organizations/o1/status-schedules')->assertInertia(fn (Assert $page) => $page
            ->where('schedulesTruncated', true)
            ->has('schedules', 10));
    }

    public function test_every_agent_page_is_loaded_and_the_cap_is_flagged(): void
    {
        $pages = 3;
        Http::fake([
            '*auth/me' => Http::response(['id' => 'u', 'username' => 'root', 'display_name' => 'R', 'is_global_administrator' => true]),
            '*/assets*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*status-schedules*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*status-agents*' => function (Request $request) use (&$pages) {
                parse_str((string) parse_url($request->url(), PHP_URL_QUERY), $query);
                $page = isset($query['cursor']) ? (int) substr($query['cursor'], 1) : 1;

                return Http::response([
                    'data' => [['agent_instance_id' => str_pad((string) $page, 32, '0', STR_PAD_LEFT), 'last_seen_at_unix_seconds' => null]],
                    'next_cursor' => $page < $pages ? 'c'.($page + 1) : null,
                ]);
            },
        ]);

        $this->authed()->get('/organizations/o1/status-schedules')->assertInertia(fn (Assert $page) => $page
            ->where('agentsTruncated', false)
            ->has('agents', 3)
            ->where('agents.2.agent_instance_id', str_pad('3', 32, '0', STR_PAD_LEFT)));

        $pages = 50;
        $this->authed()->get('/organizations/o1/status-schedules')->assertInertia(fn (Assert $page) => $page
            ->where('agentsTruncated', true)
            ->has('agents', 10));
    }

    public function test_a_failing_later_agent_page_is_an_unavailable_state_not_a_short_list(): void
    {
        Http::fake([
            '*auth/me' => Http::response(['id' => 'u', 'username' => 'root', 'display_name' => 'R', 'is_global_administrator' => true]),
            '*/assets*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*status-schedules*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*status-agents?limit=100' => Http::response(['data' => [['agent_instance_id' => str_repeat('a', 32)]], 'next_cursor' => 'c2']),
            '*status-agents*cursor*' => Http::response(['code' => 'database_unavailable'], 503),
        ]);

        $this->authed()->get('/organizations/o1/status-schedules')->assertInertia(fn (Assert $page) => $page
            ->where('serverState', 'unavailable')->where('agents', []));
    }

    public function test_a_failing_later_schedule_page_is_an_unavailable_state_not_a_short_list(): void
    {
        Http::fake([
            '*auth/me' => Http::response(['id' => 'u', 'username' => 'root', 'display_name' => 'R', 'is_global_administrator' => true]),
            '*status-agents*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/assets*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*status-schedules?limit=100' => Http::response(['data' => [['schedule_id' => 's1']], 'next_cursor' => 'c2']),
            '*status-schedules*cursor*' => Http::response(['code' => 'database_unavailable'], 503),
        ]);

        $this->authed()->get('/organizations/o1/status-schedules')->assertInertia(fn (Assert $page) => $page
            ->where('serverState', 'unavailable')->where('schedules', []));
    }

    // ---- M6: a política é do SERVER (DEC-034) ----

    public function test_short_password_login_with_symbols_and_out_of_range_numbers_reach_the_server_which_decides(): void
    {
        Http::fake(['*' => Http::response(['code' => 'password_policy'], 422)]);

        // senha curta, login "estranho": a WEB repassa; o 422 do SERVER vira erro no campo da senha.
        $this->inertia('POST', '/users', [
            'username' => 'Maria Silva!', 'email' => 'nao-e-email', 'display_name' => 'M', 'password' => 'curta', 'password_confirmation' => 'curta',
            'totp_secret_base32' => 'ABC', 'totp_code' => '123456', 'idempotency_key' => 'k-idem-001',
        ])->assertSessionHasErrors('password');
        Http::assertSent(fn (Request $r) => $r->url() === 'http://127.0.0.1:8080/api/v1/users' && $r['username'] === 'Maria Silva!' && $r['password'] === 'curta');
        $this->assertStringContainsString('política de senhas do SERVER', session('errors')->first('password'));
    }

    public function test_server_codes_map_to_the_matching_account_form_fields(): void
    {
        $body = ['username' => 'u', 'display_name' => 'U', 'password' => 'p', 'password_confirmation' => 'p', 'totp_secret_base32' => 'A', 'totp_code' => '123456', 'idempotency_key' => 'k-idem-001'];

        Http::fake(['*' => Http::sequence()
            ->push(['code' => 'username_exists'], 409)
            ->push(['code' => 'password_blocked'], 422)
            ->push(['code' => 'invalid_request'], 400)]);

        $this->inertia('POST', '/users', $body)->assertSessionHasErrors('username');
        $this->inertia('POST', '/users', $body)->assertSessionHasErrors('password');
        $this->inertia('POST', '/users', $body)->assertSessionHasErrors('user');
    }

    public function test_password_change_does_not_copy_the_minimum_length(): void
    {
        Http::fake(['*auth/password' => Http::response(['code' => 'password_policy'], 422)]);

        $this->inertia('POST', '/account/password', [
            'current_password' => 'atual', 'new_password' => 'curta', 'new_password_confirmation' => 'curta', 'totp' => '123456',
        ])->assertSessionHasErrors('new_password');
        Http::assertSent(fn (Request $r) => str_ends_with($r->url(), '/auth/password') && $r['new_password'] === 'curta');
    }

    public function test_grant_ttl_schedule_ranges_dates_and_locale_are_decided_by_the_server(): void
    {
        Http::fake(['*' => Http::response(['code' => 'invalid_request'], 400)]);

        $this->inertia('POST', '/organizations/o1/agent-enrollment-grants', ['expires_in_seconds' => 5, 'idempotency_key' => 'abcdefgh-1'])->assertSessionHasErrors('grant');
        Http::assertSent(fn (Request $r) => str_contains($r->url(), 'agent-enrollment-grants') && $r['expires_in_seconds'] === 5);

        $this->inertia('POST', '/organizations/o1/status-schedules', [
            'agent_instance_id' => 'agente', 'asset_id' => 'a 1', 'port' => 70000, 'interval_seconds' => 0,
            'next_due_at_unix_seconds' => 200, 'expires_at_unix_seconds' => 100, 'timeout_millis' => 99999, 'idempotency_key' => 'k-idem-001',
        ])->assertSessionHasErrors('schedule');
        Http::assertSent(fn (Request $r) => str_contains($r->url(), 'status-schedules') && $r['port'] === 70000 && $r['expires_at_unix_seconds'] === 100);

        $this->inertia('PATCH', '/settings/general', ['locale' => 'en-US', 'revision' => 1, 'idempotency_key' => 'k-idem-001'])->assertSessionHasErrors('instance');
        Http::assertSent(fn (Request $r) => str_ends_with($r->url(), '/api/v1/instance') && $r['locale'] === 'en-US');
    }

    public function test_users_page_has_no_local_role_gate_the_server_403_decides(): void
    {
        // O SERVER diz 403: vira a página 403.
        Http::fake([
            '*auth/me' => Http::response(['id' => 'u', 'username' => 'op', 'display_name' => 'Op', 'is_global_administrator' => false]),
            '*users*' => Http::response(['code' => 'forbidden'], 403),
        ]);
        $this->withoutVite();
        $this->authed()->get('/users')->assertForbidden();
        Http::assertSent(fn (Request $r) => str_contains($r->url(), '/api/v1/users?'));
    }

    public function test_an_unauthorized_server_denial_is_not_replaced_by_a_local_one(): void
    {
        // Se o SERVER liberar (200), a WEB mostra: a decisão não é duplicada em PHP.
        Http::fake([
            '*auth/me' => Http::response(['id' => 'u', 'username' => 'op', 'display_name' => 'Op', 'is_global_administrator' => false]),
            '*users*' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);

        $this->authed()->get('/users')->assertOk();
    }

    /** IDs de rota seguem o formato dos IDs do SERVER; "." e ".." (que reescreveriam o caminho da chamada) e lixo nem casam a rota. */
    #[DataProvider('badRouteIds')]
    public function test_route_ids_that_could_rewrite_the_server_path_are_not_routable(string $id): void
    {
        Http::fake();
        $this->withoutVite();

        $this->authed()->get('/organizations/'.$id.'/assets')->assertNotFound();
        $this->inertia('PATCH', '/users/'.$id, ['status' => 'suspended', 'revision' => 1, 'idempotency_key' => 'idem-key-0001'])->assertNotFound();
        Http::assertNothingSent();
    }

    public static function badRouteIds(): array
    {
        return ['ponto' => ['.'], 'dois pontos' => ['..'], 'codificado' => ['%2E%2E'], 'barra' => ['a%2Fb'], 'interrogação' => ['x%3Fy'], 'espaço' => ['a%20b'], 'longo' => [str_repeat('a', 65)]];
    }

    #[DataProvider('goodRouteIds')]
    public function test_real_server_id_formats_are_routable_and_encoded(string $id): void
    {
        Http::fake(['*' => Http::response([], 200)]);

        $this->inertia('PATCH', '/users/'.$id, ['status' => 'suspended', 'revision' => 1, 'idempotency_key' => 'idem-key-0001']);

        Http::assertSent(fn (Request $r) => $r->url() === 'http://127.0.0.1:8080/api/v1/users/'.$id);
    }

    public static function goodRouteIds(): array
    {
        return ['uuid' => ['627a201b-01a4-448f-9584-38bdbb5113fd'], 'hex32' => [str_repeat('ab', 16)], 'com ponto e sublinhado' => ['a.b_c-d']];
    }

    /** Idempotency-Key: ASCII imprimível sem espaço, 8 a 128; o que sai disso nem chega ao SERVER. */
    #[DataProvider('badKeys')]
    public function test_idempotency_key_format_is_enforced_by_every_controller_that_accepts_it(string $key): void
    {
        Http::fake();
        $schedule = ['agent_instance_id' => str_repeat('a', 32), 'asset_id' => 'a1', 'port' => 22, 'interval_seconds' => 60,
            'next_due_at_unix_seconds' => 10, 'expires_at_unix_seconds' => 20, 'timeout_millis' => 100];
        $asset = ['hostname' => 'h', 'status' => 'planned', 'tags' => [], 'custom_fields' => (object) []];
        $requests = [
            ['POST', '/organizations', ['name' => 'x']],
            ['PATCH', '/organizations/o1', ['status' => 'suspended', 'revision' => 1]],
            ['POST', '/users', ['username' => 'u', 'display_name' => 'U', 'password' => 'p', 'password_confirmation' => 'p', 'totp_secret_base32' => 'A', 'totp_code' => '123456']],
            ['PATCH', '/users/u1', ['status' => 'suspended', 'revision' => 1]],
            ['POST', '/organizations/o1/members', ['username' => 'u', 'role' => 'reader']],
            ['PATCH', '/organizations/o1/members/u1', ['role' => 'reader', 'status' => 'active', 'revision' => 1]],
            ['POST', '/organizations/o1/assets', $asset],
            ['PATCH', '/organizations/o1/assets/a1', $asset + ['revision' => 1]],
            ['POST', '/organizations/o1/status-schedules', $schedule],
            ['PATCH', '/organizations/o1/status-schedules/s1', $schedule + ['revision' => 1]],
            ['DELETE', '/organizations/o1/status-schedules/s1', ['revision' => 1]],
            ['POST', '/organizations/o1/agent-enrollment-grants', ['expires_in_seconds' => 1800]],
            ['PATCH', '/settings/general', ['instance_name' => 'x', 'revision' => 1]],
        ];

        foreach ($requests as [$method, $uri, $payload]) {
            $this->inertia($method, $uri, $payload + ['idempotency_key' => $key])->assertSessionHasErrors('idempotency_key');
        }
        Http::assertNothingSent();
    }

    public static function badKeys(): array
    {
        return ['curta' => ['abc'], 'com espaço' => ['abcd efgh'], 'com acento' => ['chave-ação-1'], 'longa' => [str_repeat('a', 129)], 'quebra de linha' => ["abcdefgh\nX"]];
    }

    public function test_editing_an_asset_without_a_display_name_keeps_it_because_the_server_cannot_clear_it(): void
    {
        Http::fake(['*' => Http::response(['id' => 'a1', 'revision' => 2])]);

        $this->inertia('PATCH', '/organizations/o1/assets/a1', ['hostname' => 'h', 'display_name' => '', 'status' => 'active', 'tags' => [], 'custom_fields' => (object) [], 'revision' => 1, 'idempotency_key' => 'idem-key-0001']);

        // AssetPatch: display_name é string (nunca null) e não está em clear_fields: omitido = mantido.
        Http::assertSent(fn (Request $r) => $r->method() === 'PATCH' && ! array_key_exists('display_name', $r->data()) && ! in_array('display_name', $r['clear_fields'], true));
    }

    public function test_custom_fields_that_cannot_be_read_are_a_validation_error_not_an_uncertain_result(): void
    {
        $controller = new AssetController;
        $method = new \ReflectionMethod($controller, 'customFields');
        $broken = \Illuminate\Http\Request::create('/x', 'POST', content: '{"custom_fields": {"a": ', server: ['CONTENT_TYPE' => 'application/json']);
        $this->assertNull($method->invoke($controller, $broken, []));

        // E o tamanho acima do teto continua sendo erro de campo, sem chamar o SERVER.
        Http::fake();
        $this->inertia('POST', '/organizations/o1/assets', ['hostname' => 'h', 'status' => 'planned', 'tags' => [], 'custom_fields' => (object) ['x' => str_repeat('a', 9000)], 'idempotency_key' => 'idem-key-0001'])
            ->assertSessionHasErrors('custom_fields');
        Http::assertNothingSent();
    }

    // ---- M1: senhas e segredos chegam ao SERVER exatamente como digitados ----

    public function test_login_password_with_edge_spaces_reaches_the_server_untouched(): void
    {
        Http::fake(['*' => Http::response(['token' => str_repeat('t', 64)])]);

        $this->json('POST', '/login', ['username' => ' qa-admin ', 'password' => '  frase com espaços nas pontas  ', 'totp' => ' 123456 '], ['X-Inertia' => 'true']);

        Http::assertSent(fn (Request $r) => str_ends_with($r->url(), '/auth/login')
            && $r['password'] === '  frase com espaços nas pontas  ' && $r['totp'] === '123456' && $r['username'] === 'qa-admin');
    }

    public function test_new_account_password_and_secret_keep_edge_spaces_and_the_confirmation_is_not_forwarded(): void
    {
        Http::fake(['*' => Http::response(['id' => 'u1'], 201)]);
        $password = ' frase longa com espaço no início e no fim ';

        $this->inertia('POST', '/users', [
            'username' => 'qa-user', 'email' => '', 'display_name' => ' QA ', 'password' => $password, 'password_confirmation' => $password,
            'totp_secret_base32' => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 'totp_code' => '123456', 'is_global_administrator' => false, 'idempotency_key' => 'idem-key-0001',
        ])->assertRedirect('/users');

        Http::assertSent(fn (Request $r) => $r['password'] === $password && $r['display_name'] === 'QA' && ! array_key_exists('password_confirmation', $r->data()));
    }

    public function test_password_change_sends_exactly_the_contract_fields_with_spaces_preserved(): void
    {
        Http::fake(['*' => Http::response([], 204)]);

        $this->inertia('POST', '/account/password', [
            'current_password' => ' senha atual ', 'new_password' => ' nova frase-senha ', 'new_password_confirmation' => ' nova frase-senha ', 'totp' => '123456',
        ])->assertRedirect('/login');

        Http::assertSent(function (Request $r) {
            $body = $r->data();
            ksort($body);

            return str_ends_with($r->url(), '/auth/password')
                && $body === ['current_password' => ' senha atual ', 'new_password' => ' nova frase-senha ', 'totp' => '123456'];
        });
    }

    public function test_a_confirmation_that_differs_only_by_edge_spaces_is_still_a_mismatch(): void
    {
        Http::fake();

        $this->inertia('POST', '/account/password', [
            'current_password' => 'atual', 'new_password' => 'nova frase-senha', 'new_password_confirmation' => 'nova frase-senha ', 'totp' => '123456',
        ])->assertSessionHasErrors('new_password');
        Http::assertNothingSent();
    }

    public function test_totp_rotation_secret_is_not_trimmed_or_altered(): void
    {
        Http::fake(['*' => Http::response([], 204)]);

        $this->inertia('POST', '/account/totp', [
            'current_password' => ' senha ', 'current_totp' => '123456', 'new_secret_base32' => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 'new_totp' => '654321',
        ]);

        Http::assertSent(fn (Request $r) => str_ends_with($r->url(), '/auth/totp') && $r['current_password'] === ' senha ' && $r['new_secret_base32'] === 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567');
    }

    // ---- sensibilidade de dados ----

    public function test_validation_failures_never_flash_totp_codes_or_secrets_back_to_the_form(): void
    {
        Http::fake();

        $this->from('/login')->post('/login', ['username' => 'u', 'password' => '', 'totp' => '123456'])
            ->assertSessionHasErrors('password')
            ->assertSessionMissing('_old_input.totp')
            ->assertSessionMissing('_old_input.password');
    }
}

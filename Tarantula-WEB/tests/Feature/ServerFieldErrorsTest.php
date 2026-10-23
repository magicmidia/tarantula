<?php

namespace Tests\Feature;

use GuzzleHttp\Promise\PromiseInterface;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * O SERVER devolve `errors` (campo => código curto) nos 400 de ativos, agendas, contas, organizações, vínculos e
 * Geral. A WEB mapeia cada campo ao campo do formulário (FieldError) e só cai na mensagem geral quando o membro
 * falta ou o campo não existe na tela. Também: limite de senha em BYTES (B8) e revogação do token antigo no login (B10).
 */
class ServerFieldErrorsTest extends TestCase
{
    private const TOKEN = 'field-errors-token-0123456789abcdef0123456789abcdef0123456789abcdef0';

    private function inertia(string $method, string $uri, array $payload)
    {
        return $this->withSession(['server_token' => self::TOKEN])
            ->json($method, $uri, $payload, ['X-Inertia' => 'true', 'X-Requested-With' => 'XMLHttpRequest', 'Accept' => 'text/html, application/xhtml+xml']);
    }

    /** Erros de validação flasheados na sessão: campo => lista de mensagens. */
    private function errors(): array
    {
        $bag = session('errors');

        return is_array($bag) ? $bag['default']['messages'] : $bag->getBag('default')->toArray();
    }

    private function badRequest(?array $errors): PromiseInterface
    {
        return Http::response(['code' => 'invalid_request'] + ($errors === null ? [] : ['errors' => $errors]), 400);
    }

    private static function asset(): array
    {
        return ['hostname' => 'sw-01', 'status' => 'planned', 'tags' => [], 'custom_fields' => (object) [], 'idempotency_key' => 'k-asset-0001'];
    }

    private static function schedule(): array
    {
        return [
            'agent_instance_id' => str_repeat('a', 32), 'asset_id' => 'asset-1', 'port' => 22, 'interval_seconds' => 300,
            'next_due_at_unix_seconds' => 1_800_000_100, 'expires_at_unix_seconds' => 1_800_003_700, 'timeout_millis' => 1500,
            'revision' => 1, 'idempotency_key' => 'k-schedule-0001',
        ];
    }

    public static function formsWithFieldErrors(): array
    {
        $account = ['username' => 'qa-op', 'email' => '', 'display_name' => 'QA', 'password' => 'uma frase-senha bem longa', 'password_confirmation' => 'uma frase-senha bem longa',
            'totp_secret_base32' => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 'totp_code' => '123456', 'is_global_administrator' => false, 'idempotency_key' => 'k-account-0001'];

        return [
            'ativo (criar)' => ['POST', '/organizations/org-1/assets', self::asset(), ['hostname' => 'invalid_format', 'management_ip' => 'invalid_format', 'tags' => 'too_many'],
                ['hostname' => 'Formato inválido.', 'management_ip' => 'Formato inválido.', 'tags' => 'Itens demais.']],
            'ativo (editar)' => ['PATCH', '/organizations/org-1/assets/a1', self::asset() + ['revision' => 2], ['display_name' => 'too_long', 'custom_fields' => 'too_large'],
                ['display_name' => 'Valor longo demais.', 'custom_fields' => 'Valor grande demais.']],
            'agenda (criar)' => ['POST', '/organizations/org-1/status-schedules', self::schedule(), ['port' => 'out_of_range', 'expires_at_unix_seconds' => 'before_next_due', 'asset_id' => 'not_schedulable'],
                ['port' => 'Valor fora da faixa permitida.', 'expires_at_unix_seconds' => 'A expiração deve ser posterior à primeira verificação.', 'asset_id' => 'Este ativo não pode receber uma agenda.']],
            'agenda (editar)' => ['PATCH', '/organizations/org-1/status-schedules/s1', self::schedule(), ['agent_instance_id' => 'not_active'],
                ['agent_instance_id' => 'O AGENT escolhido não tem vínculo ativo com a organização.']],
            'conta' => ['POST', '/users', $account, ['username' => 'invalid_format', 'email' => 'too_long', 'totp_code' => 'invalid_format'],
                ['username' => 'Formato inválido.', 'email' => 'Valor longo demais.', 'totp_code' => 'Formato inválido.']],
            'organização' => ['POST', '/organizations', ['name' => 'x', 'idempotency_key' => 'k-org-00001'], ['name' => 'too_long'], ['name' => 'Valor longo demais.']],
            'vínculo (criar)' => ['POST', '/organizations/org-1/members', ['username' => 'qa', 'role' => 'reader', 'idempotency_key' => 'k-member-0001'], ['username' => 'required', 'role' => 'invalid_value'],
                ['username' => 'Campo obrigatório.', 'role' => 'Valor inválido.']],
            'Geral' => ['PATCH', '/settings/general', ['revision' => 1, 'idempotency_key' => 'k-general-001', 'instance_name' => 'NOC', 'timezone' => 'Mars/Base'], ['timezone' => 'unknown_timezone', 'public_url' => 'invalid_format'],
                ['timezone' => 'Fuso horário desconhecido.', 'public_url' => 'Formato inválido.']],
        ];
    }

    #[DataProvider('formsWithFieldErrors')]
    public function test_the_errors_member_becomes_field_errors_of_the_form(string $method, string $uri, array $payload, array $serverErrors, array $expected): void
    {
        Http::fake(['*' => $this->badRequest($serverErrors)]);

        $response = $this->inertia($method, $uri, $payload);

        $response->assertRedirect();
        $errors = $this->errors();
        foreach ($expected as $field => $message) {
            $this->assertSame([$message], $errors[$field] ?? null, "campo $field");
        }
        $this->assertSame(array_keys($expected), array_keys($errors), 'nada além dos campos que o SERVER apontou');
    }

    public static function formsWithGeneralMessage(): array
    {
        $cases = self::formsWithFieldErrors();

        return [
            'ativo' => [...array_slice($cases['ativo (criar)'], 0, 3), 'asset', 'O SERVER recusou os dados do ativo.'],
            'agenda' => [...array_slice($cases['agenda (criar)'], 0, 3), 'schedule', 'O SERVER recusou os dados da agenda.'],
            'conta' => [...array_slice($cases['conta'], 0, 3), 'user', 'O SERVER recusou os dados.'],
            'Geral' => [...array_slice($cases['Geral'], 0, 3), 'instance', 'O SERVER recusou os valores'],
        ];
    }

    /** Resposta sem `errors` (ou vazia, ou malformada): continua a mensagem geral de antes, nunca erro nenhum. */
    #[DataProvider('formsWithGeneralMessage')]
    public function test_without_the_errors_member_the_general_message_is_kept(string $method, string $uri, array $payload, string $key, string $starts): void
    {
        $variants = [null, [], 'texto', [['a']]];
        $sequence = Http::sequence();
        foreach ($variants as $errors) {
            $sequence->push(['code' => 'invalid_request'] + ($errors === null ? [] : ['errors' => $errors]), 400);
        }
        Http::fake(['*' => $sequence]);
        foreach ($variants as $_) {

            $this->inertia($method, $uri, $payload)->assertRedirect()->assertSessionHasErrors($key);

            $this->assertStringStartsWith($starts, $this->errors()[$key][0]);
            $this->assertSame([$key], array_keys($this->errors()));
        }
    }

    public function test_a_field_the_screen_does_not_have_goes_to_the_general_message_with_its_name(): void
    {
        Http::fake(['*' => $this->badRequest(['hostname' => 'invalid_format', 'clear_fields' => 'duplicate'])]);

        $this->inertia('POST', '/organizations/org-1/assets', self::asset())->assertRedirect();

        $errors = $this->errors();
        $this->assertSame(['Formato inválido.'], $errors['hostname']);
        $this->assertSame(['O SERVER recusou: clear_fields: Valor repetido.'], $errors['asset']);
    }

    public function test_server_error_text_is_never_echoed_into_the_form(): void
    {
        Http::fake(['*' => $this->badRequest(['hostname' => '<script>alert(1)</script>', '../x' => 'invalid_format', 'port' => ['x']])]);

        $this->inertia('POST', '/organizations/org-1/assets', self::asset())->assertRedirect();

        // Nada do que veio fora do formato `[a-z0-9_]` é aproveitado: a tela mostra só a mensagem geral de antes.
        $errors = $this->errors();
        $this->assertSame(['asset'], array_keys($errors));
        $this->assertStringStartsWith('O SERVER recusou os dados do ativo.', $errors['asset'][0]);
        $this->assertStringNotContainsString('script', json_encode($errors));
    }

    // ---- B8: senha em bytes e mensagens distintas ----

    private function accountWith(string $password): array
    {
        return ['username' => 'qa-op', 'email' => '', 'display_name' => 'QA', 'password' => $password, 'password_confirmation' => $password,
            'totp_secret_base32' => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 'totp_code' => '123456', 'is_global_administrator' => false, 'idempotency_key' => 'k-account-0002'];
    }

    public function test_password_limit_is_in_bytes_like_the_server(): void
    {
        Http::fake(['*' => Http::response(['id' => 'u1'], 201)]);
        $atLimit = str_repeat('é', 512); // 1024 bytes, 512 caracteres
        $over = str_repeat('é', 513);    // 1026 bytes, 513 caracteres: passaria num "max:1024" em caracteres

        $this->inertia('POST', '/users', $this->accountWith($atLimit))->assertRedirect('/users');
        Http::assertSentCount(1);

        $this->inertia('POST', '/users', $this->accountWith($over))->assertSessionHasErrors('password');
        $this->assertStringContainsString('longa demais', $this->errors()['password'][0]);
        $this->inertia('POST', '/users', $this->accountWith(str_repeat('a', 1025)))->assertSessionHasErrors('password');
        Http::assertSentCount(1); // nada do que passou do limite chegou ao SERVER
    }

    public function test_password_change_applies_the_byte_limit_to_both_passwords(): void
    {
        Http::fake();
        $over = str_repeat('é', 513);
        $payload = ['current_password' => 'senha atual', 'new_password' => 'nova frase-senha bem longa', 'new_password_confirmation' => 'nova frase-senha bem longa', 'totp' => '123456'];

        $this->inertia('POST', '/account/password', ['current_password' => $over] + $payload)->assertSessionHasErrors('current_password');
        $this->inertia('POST', '/account/password', ['new_password' => $over, 'new_password_confirmation' => $over] + $payload)->assertSessionHasErrors('new_password');
        $this->inertia('POST', '/account/totp', ['current_password' => $over, 'current_totp' => '123456', 'new_secret_base32' => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 'new_totp' => '654321'])->assertSessionHasErrors('current_password');
        Http::assertNothingSent();
    }

    public function test_short_and_too_long_passwords_get_distinct_messages(): void
    {
        Http::fake(['*' => Http::sequence()->push(['code' => 'password_policy'], 422)->push(['code' => 'payload_too_large'], 413)]);
        $this->inertia('POST', '/users', $this->accountWith('curta demais!!'))->assertSessionHasErrors('password');
        $short = $this->errors()['password'][0];

        $this->inertia('POST', '/users', $this->accountWith('uma frase-senha bem longa'))->assertSessionHasErrors('password');
        $tooLargeBody = $this->errors()['password'][0];

        $this->inertia('POST', '/users', $this->accountWith(str_repeat('é', 513)))->assertSessionHasErrors('password');
        $long = $this->errors()['password'][0];

        $this->assertStringContainsString('curta demais', $short);
        $this->assertStringContainsString('longa demais', $long);
        $this->assertSame($long, $tooLargeBody);
        $this->assertNotSame($short, $long);
    }

    public function test_password_change_maps_policy_blocklist_and_long_body_to_the_new_password_field(): void
    {
        $payload = ['current_password' => 'senha atual', 'new_password' => 'nova frase-senha bem longa', 'new_password_confirmation' => 'nova frase-senha bem longa', 'totp' => '123456'];
        Http::fake(['*' => Http::sequence()->push(['code' => 'password_policy'], 422)->push(['code' => 'password_blocked'], 422)->push(['code' => 'payload_too_large'], 413)]);
        $messages = [];
        foreach (['password_policy', 'password_blocked', 'payload_too_large'] as $code) {
            $this->inertia('POST', '/account/password', $payload)->assertSessionHasErrors('new_password');
            $messages[$code] = $this->errors()['new_password'][0];
        }

        $this->assertStringContainsString('curta demais', $messages['password_policy']);
        $this->assertStringContainsString('vazamentos conhecidos', $messages['password_blocked']);
        $this->assertStringContainsString('longa demais', $messages['payload_too_large']);
    }

    // ---- B10: login com sessão anterior de outro usuário ----

    public function test_login_over_another_users_session_revokes_the_old_token_best_effort(): void
    {
        $new = 'novo-token-'.str_repeat('c', 60);
        Http::fake(['*auth/logout' => Http::response([], 204), '*auth/login' => Http::response(['token' => $new])]);
        $this->withSession(['server_token' => self::TOKEN, 'server_user' => ['id' => 'outro']])->startSession();

        $this->post('/login', ['_token' => csrf_token(), 'username' => 'u', 'password' => 'p', 'totp' => '123456'])
            ->assertRedirect()->assertSessionHas('server_token', $new)->assertSessionMissing('server_user');

        Http::assertSent(fn ($request) => str_ends_with($request->url(), '/api/v1/auth/logout') && $request->hasHeader('Authorization', 'Bearer '.self::TOKEN));
        Http::assertSent(fn ($request) => str_ends_with($request->url(), '/api/v1/auth/login') && ! $request->hasHeader('Authorization'));
    }

    public static function failingRevocations(): array
    {
        return [
            'SERVER recusa o token antigo (401)' => [fn () => Http::response(['code' => 'unauthorized'], 401)],
            'SERVER fora do ar' => [fn () => throw new ConnectionException('fora do ar')],
        ];
    }

    #[DataProvider('failingRevocations')]
    public function test_a_failing_revocation_never_blocks_the_new_login(\Closure $logout): void
    {
        $new = 'novo-token-'.str_repeat('d', 60);
        Http::fake(['*auth/logout' => $logout, '*auth/login' => Http::response(['token' => $new])]);
        $this->withSession(['server_token' => self::TOKEN])->startSession();

        $this->post('/login', ['_token' => csrf_token(), 'username' => 'u', 'password' => 'p', 'totp' => '123456'])
            ->assertRedirect()->assertSessionHas('server_token', $new);
    }

    public function test_no_revocation_without_a_previous_token(): void
    {
        Http::fake(['*auth/logout' => Http::response([], 204), '*auth/login' => Http::response(['token' => 'novo-token-'.str_repeat('e', 60)])]);
        $this->startSession();

        $this->post('/login', ['_token' => csrf_token(), 'username' => 'u', 'password' => 'p', 'totp' => '123456'])->assertRedirect();

        Http::assertNotSent(fn ($request) => str_ends_with($request->url(), '/auth/logout'));
    }

    public function test_a_refused_login_neither_revokes_nor_drops_the_current_session(): void
    {
        Http::fake(['*auth/logout' => Http::response([], 204), '*auth/login' => Http::response(['code' => 'unauthorized'], 401)]);
        $this->withSession(['server_token' => self::TOKEN])->startSession();

        $this->post('/login', ['_token' => csrf_token(), 'username' => 'u', 'password' => 'errada', 'totp' => '123456'])->assertSessionHasErrors('credentials');

        Http::assertNotSent(fn ($request) => str_ends_with($request->url(), '/auth/logout'));
        $this->assertSame(self::TOKEN, session('server_token'));
    }
}

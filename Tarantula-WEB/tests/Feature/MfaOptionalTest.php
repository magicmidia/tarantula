<?php

namespace Tests\Feature;

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * 07-T19 (DEC-139): o segundo fator (TOTP) é opcional por conta. O SERVER decide tudo (quando o código é exigido, a senha
 * atual, o código novo, as sessões que caem, a auditoria); o WEB só leva o pedido, não exige o código por conta própria e
 * traduz a resposta, sem devolver à tela nada do que foi digitado.
 */
class MfaOptionalTest extends TestCase
{
    private const SECRET = 'GU2TKNJVGU2TKNJVGU2TKNJVGU2TKNJV';

    private function signedIn(): array
    {
        return ['server_token' => str_repeat('m', 64)];
    }

    public function test_login_without_a_code_reaches_the_server_with_no_code_member(): void
    {
        Http::fake(['*' => Http::response(['token' => str_repeat('a', 64)], 200)]);

        $this->post('/login', ['username' => 'net-admin', 'password' => 'correct horse battery staple'])
            ->assertRedirect('/')->assertSessionHas('server_token', str_repeat('a', 64));
        // A caixa deixada em branco chega como cadeia vazia: também vira "sem código".
        $this->flushSession();
        $this->post('/login', ['username' => 'net-admin', 'password' => 'correct horse battery staple', 'totp' => ''])
            ->assertRedirect('/');

        Http::assertSentCount(2);
        Http::assertSent(fn (Request $request) => str_ends_with($request->url(), '/auth/login') && ! array_key_exists('totp', $request->data()));
    }

    public function test_a_malformed_code_is_still_refused_before_the_server_is_called(): void
    {
        Http::fake();

        $this->from('/login')->post('/login', ['username' => 'u', 'password' => 'p', 'totp' => '12'])
            ->assertSessionHasErrors('totp')
            ->assertSessionMissing('_old_input.totp');
        Http::assertNothingSent();
    }

    public function test_the_password_change_sends_the_code_only_when_one_was_typed(): void
    {
        Http::fake(['*auth/password' => Http::response([], 204)]);
        $body = ['current_password' => 'old long passphrase', 'new_password' => 'a new secure passphrase for this account', 'new_password_confirmation' => 'a new secure passphrase for this account'];

        $this->withSession($this->signedIn())->post('/account/password', $body)
            ->assertRedirect('/login')
            ->assertSessionHas('status', 'Senha alterada. Entre novamente com a nova senha.');
        $this->withSession($this->signedIn())->post('/account/password', $body + ['totp' => '123456'])
            ->assertSessionHas('status', 'Senha alterada. Entre novamente com a nova senha e o TOTP.');

        $sent = Http::recorded()->map(fn (array $pair) => $pair[0]->data())->values();
        $this->assertArrayNotHasKey('totp', $sent[0]);
        $this->assertSame('123456', $sent[1]['totp']);
    }

    #[DataProvider('states')]
    public function test_the_security_page_tells_the_state_of_the_factor_as_the_server_said_it(bool $state): void
    {
        Http::fake(['*auth/me' => Http::response([
            'id' => 'user-1', 'username' => 'net-admin', 'display_name' => 'Network Admin',
            'is_global_administrator' => false, 'mfa_enabled' => $state, 'must_change_password' => false,
        ])]);

        $this->withSession($this->signedIn())->get('/settings/security')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page->component('Settings/Security')->where('user.mfa_enabled', $state)->where('shell.mfaEnabled', $state));
    }

    /** @return array<string,array{bool}> */
    public static function states(): array
    {
        return ['off' => [false], 'on' => [true]];
    }

    public function test_turning_the_factor_off_forwards_both_proofs_and_keeps_the_web_session(): void
    {
        Http::fake(['*auth/mfa/disable' => Http::response('', 204)]);

        $this->withSession($this->signedIn())
            ->post('/account/mfa/disable', ['current_password' => ' senha atual ', 'totp' => '123456'])
            ->assertRedirect('/settings/security')
            ->assertSessionHas('server_token', str_repeat('m', 64))
            ->assertSessionHas('success')
            ->assertSessionMissing('_old_input');

        Http::assertSent(fn (Request $request) => $request->method() === 'POST'
            && str_ends_with($request->url(), '/api/v1/auth/mfa/disable')
            && $request->data() === ['current_password' => ' senha atual ', 'totp' => '123456']);
    }

    public function test_turning_the_factor_off_asks_for_a_well_formed_code_and_never_calls_the_server_without_one(): void
    {
        Http::fake();

        foreach ([['current_password' => 'x'], ['current_password' => 'x', 'totp' => '12345'], ['totp' => '123456']] as $body) {
            $this->from('/settings/security')->withSession($this->signedIn())->post('/account/mfa/disable', $body)
                ->assertSessionHasErrors();
        }
        Http::assertNothingSent();
    }

    public function test_turning_the_factor_on_forwards_the_new_secret_once_and_never_flashes_it(): void
    {
        Http::fake(['*auth/mfa/enable' => Http::response('', 204)]);

        $this->withSession($this->signedIn())
            ->post('/account/mfa/enable', ['current_password' => 'old long passphrase', 'new_secret_base32' => self::SECRET, 'new_totp' => '654321'])
            ->assertRedirect('/settings/security')
            ->assertSessionHas('success')
            ->assertSessionMissing('_old_input');

        Http::assertSent(fn (Request $request) => str_ends_with($request->url(), '/api/v1/auth/mfa/enable')
            && $request->data() === ['current_password' => 'old long passphrase', 'new_secret_base32' => self::SECRET, 'new_totp' => '654321']);
    }

    public function test_turning_the_factor_on_refuses_a_secret_that_is_not_base32_of_the_right_size(): void
    {
        Http::fake();

        foreach (['SHORT', strtolower(self::SECRET), self::SECRET.'A', '!'.substr(self::SECRET, 1)] as $secret) {
            $this->from('/settings/security')->withSession($this->signedIn())
                ->post('/account/mfa/enable', ['current_password' => 'x', 'new_secret_base32' => $secret, 'new_totp' => '654321'])
                ->assertSessionHasErrors('new_secret_base32');
        }
        Http::assertNothingSent();
    }

    #[DataProvider('refusals')]
    public function test_the_server_refusals_become_messages_and_the_session_survives_a_wrong_proof(int $status, array $json, string $key, ?string $text): void
    {
        Http::fake(['*auth/mfa/disable' => Http::response($json, $status)]);

        $response = $this->from('/settings/security')->withSession($this->signedIn())
            ->post('/account/mfa/disable', ['current_password' => 'old long passphrase', 'totp' => '123456'])
            ->assertRedirect('/settings/security')
            ->assertSessionHasErrors($key)
            ->assertSessionHas('server_token', str_repeat('m', 64))
            ->assertSessionMissing('_old_input');
        if ($text !== null) {
            $response->assertSessionHasErrors([$key => $text]);
        }
    }

    /** @return array<string,array{int,array<string,string>,string,?string}> */
    public static function refusals(): array
    {
        return [
            'wrong proof' => [401, ['code' => 'factor_rotation_unauthorized'], 'mfa', 'A senha ou o código está incorreto.'],
            'already in that state' => [409, ['code' => 'mfa_state_conflict'], 'mfa', 'O segundo fator já estava nesse estado. Recarregue a página.'],
            'locked' => [429, ['code' => 'authentication_throttled'], 'mfa', 'Muitas tentativas. Aguarde o desbloqueio para tentar novamente.'],
            'refused data' => [400, ['code' => 'invalid_request'], 'mfa', null],
            'unavailable' => [503, ['code' => 'database_unavailable'], 'service', null],
        ];
    }

    public function test_an_expired_server_session_sends_the_person_to_the_login_instead_of_blaming_the_proof(): void
    {
        Http::fake(['*auth/mfa/disable' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->withSession($this->signedIn())
            ->post('/account/mfa/disable', ['current_password' => 'old long passphrase', 'totp' => '123456'])
            ->assertRedirect('/login');
    }

    public function test_the_factor_routes_need_the_web_session(): void
    {
        Http::fake();

        $this->post('/account/mfa/disable', ['current_password' => 'x', 'totp' => '123456'])->assertRedirect('/login');
        $this->post('/account/mfa/enable', ['current_password' => 'x', 'new_secret_base32' => self::SECRET, 'new_totp' => '123456'])->assertRedirect('/login');
        Http::assertNothingSent();
    }
}

<?php

namespace Tests\Feature;

use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * 07-T19b (DEC-139): as reconfirmações sensíveis levam ao SERVER a prova que a tela perguntou: o código (`totp_code`) ou, para a conta
 * sem segundo fator, a senha atual (`current_password`). A WEB só adapta: não decide qual vale (o SERVER recusa a errada), não apara a
 * senha, não a devolve (resposta, sessão, flash) e a manda uma vez, no corpo da chamada ao SERVER.
 */
class MfaReauthTest extends TestCase
{
    private const TOKEN = 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc';

    private const PASSWORD = '  uma senha atual com espacos  ';

    private function server(array $routes): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake($routes);
    }

    private function relay(string $method, string $uri, array $payload)
    {
        $this->app->forgetScopedInstances();

        return $this->withoutVite()->withSession(['server_token' => self::TOKEN])->json($method, $uri, $payload, ['Accept' => 'application/json']);
    }

    private function sent(string $method, string $suffix): ?Request
    {
        return Http::recorded(fn (Request $r) => $r->method() === $method && str_ends_with(strtok($r->url(), '?'), $suffix))->last()[0] ?? null;
    }

    /** @return array<string,array{string,string,string,array<string,mixed>,string,array<string,mixed>}> */
    public static function operations(): array
    {
        $digest = str_repeat('d', 64);

        return [
            'confirmar' => ['POST', '/organizations/org-1/compliance/api/changes/chg-1/confirm', '*/organizations/org-1/changes/chg-1/confirm',
                ['row_version' => 1, 'digest' => $digest, 'reason' => 'janela aprovada', 'idempotency_key' => 'key-confirm-0123'], 'ok', ['id' => 'chg-1', 'state' => 'authorized', 'row_version' => 2]],
            'resolver' => ['POST', '/organizations/org-1/compliance/api/changes/chg-1/resolve', '*/organizations/org-1/changes/chg-1/resolve',
                ['row_version' => 6, 'decision' => 'failed', 'note' => 'conferi a configuracao'], 'ok', ['id' => 'chg-1', 'state' => 'failed', 'row_version' => 7]],
            'ajuste da confirmacao' => ['PUT', '/organizations/org-1/compliance/api/change-settings', '*/organizations/org-1/change-settings',
                ['row_version' => 1, 'totp_required' => false], 'ok', ['totp_required' => false, 'row_version' => 2, 'updated_by' => 'u']],
            'automacao' => ['PUT', '/organizations/org-1/compliance/api/automation-settings', '*/organizations/org-1/automation-settings',
                ['row_version' => 1, 'enabled' => true], 'ok', ['enabled' => true, 'offline_write_enabled' => false, 'max_valid_for_seconds' => 3600, 'row_version' => 2, 'updated_by' => 'u']],
            'terminal ajustes' => ['PUT', '/organizations/org-1/settings/terminal', '*/organizations/org-1/terminal-settings',
                ['telnet_enabled' => true, 'revision' => 1, 'idempotency_key' => 'key-terminal-0123'], 'ok', ['telnet_enabled' => true, 'recording_enabled' => false, 'idle_seconds' => 300, 'max_seconds' => 3600, 'revision' => 2]],
            'terminal credenciais' => ['PUT', '/organizations/org-1/assets/asset-1/terminal-credentials', '*/organizations/org-1/assets/asset-1/terminal-credentials',
                ['credential_ids' => ['cred-1'], 'declaration' => true, 'revision' => 1, 'idempotency_key' => 'key-cred-0123456'], 'ok', ['credential_ids' => ['cred-1'], 'revision' => 2]],
        ];
    }

    #[DataProvider('operations')]
    public function test_the_password_of_an_account_without_the_factor_reaches_the_server_untrimmed_and_the_code_does_not_go_with_it(string $method, string $uri, string $server, array $body, string $unused, array $reply): void
    {
        $this->server([$server => Http::response($reply, 200)]);

        $response = $this->relay($method, $uri, $body + ['current_password' => self::PASSWORD]);

        $response->assertOk()->assertDontSee('uma senha atual');
        $sent = $this->sent($method, substr($server, strlen('*')));
        $this->assertNotNull($sent, 'a chamada ao SERVER');
        $this->assertSame(self::PASSWORD, $sent->data()['current_password'], 'a senha vai como foi digitada');
        $this->assertArrayNotHasKey('totp_code', $sent->data());
        $this->assertStringNotContainsString('senha', $sent->url(), 'nunca em URL');
        $this->assertNull(session('current_password'));
    }

    #[DataProvider('operations')]
    public function test_the_code_still_goes_as_a_code_and_a_blank_password_is_not_sent(string $method, string $uri, string $server, array $body, string $unused, array $reply): void
    {
        $this->server([$server => Http::response($reply, 200)]);

        $this->relay($method, $uri, $body + ['totp_code' => '123456', 'current_password' => ''])->assertOk();

        $sent = $this->sent($method, substr($server, strlen('*')));
        $this->assertSame('123456', $sent->data()['totp_code']);
        $this->assertArrayNotHasKey('current_password', $sent->data());
    }

    #[DataProvider('operations')]
    public function test_a_password_past_the_limit_never_reaches_the_server(string $method, string $uri, string $server, array $body, string $unused = '', array $reply = []): void
    {
        $this->server([$server => Http::response([], 200)]);

        $this->assertContains($this->relay($method, $uri, $body + ['current_password' => str_repeat('x', 1025)])->getStatusCode(), [400, 422]);
        Http::assertNothingSent();
    }

    public function test_the_shell_tells_which_proof_to_ask_from_what_the_server_said_at_login_and_the_security_screen_keeps_it_current(): void
    {
        Http::fake(['*' => Http::response(['token' => str_repeat('a', 64), 'mfa_enabled' => false], 200)]);
        $this->post('/login', ['username' => 'net-admin', 'password' => 'correct horse battery staple'])->assertRedirect('/');
        $this->assertFalse(session('mfa_enabled'));

        $this->server(['*auth/mfa/enable' => Http::response('', 204)]);
        $this->withSession(['server_token' => str_repeat('m', 64), 'mfa_enabled' => false])
            ->post('/account/mfa/enable', ['current_password' => 'x', 'new_secret_base32' => 'GU2TKNJVGU2TKNJVGU2TKNJVGU2TKNJV', 'new_totp' => '123456'])
            ->assertSessionHas('mfa_enabled', true);

        $this->server(['*auth/mfa/disable' => Http::response('', 204)]);
        $this->withSession(['server_token' => str_repeat('m', 64), 'mfa_enabled' => true])
            ->post('/account/mfa/disable', ['current_password' => 'x', 'totp' => '123456'])
            ->assertSessionHas('mfa_enabled', false);

        // Uma recusa não muda o espelho.
        $this->server(['*auth/mfa/disable' => Http::response(['code' => 'factor_rotation_unauthorized'], 401)]);
        $this->withSession(['server_token' => str_repeat('m', 64), 'mfa_enabled' => true])
            ->post('/account/mfa/disable', ['current_password' => 'x', 'totp' => '123456'])
            ->assertSessionHas('mfa_enabled', true);
    }
}

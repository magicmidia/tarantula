<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/** Configurações > Segurança (01R-T11): perfil próprio, sessões ativas e as próprias permissões de operação. */
class OwnProfileSessionsTest extends TestCase
{
    private const TOKEN = 'own-profile-token-0123456789abcdef0123456789abcdef0123456789abcdef0';

    private const CURRENT = '11111111-2222-4333-8444-555555555555';

    private const OTHER = '66666666-7777-4888-9999-000000000000';

    private const ME = ['id' => 'u-7', 'username' => 'op7', 'display_name' => 'Pessoa Própria', 'is_global_administrator' => false, 'email' => 'eu@example.test', 'revision' => 5, 'last_login_at_unix_seconds' => 1_777_000_555, 'must_change_password' => false];

    private function authed(): array
    {
        return ['server_token' => self::TOKEN];
    }

    private function fakeRead(array $override = [], array $me = []): void
    {
        Http::fake($override + [
            '*/api/v1/auth/me' => Http::response($me + self::ME),
            '*/api/v1/auth/sessions*' => Http::response(['data' => [
                ['id' => self::CURRENT, 'current' => true, 'created_at_unix_seconds' => 10, 'last_activity_at_unix_seconds' => 20, 'expires_at_unix_seconds' => 30, 'origin' => 'Chrome 126 em Linux'],
                ['id' => self::OTHER, 'current' => false, 'created_at_unix_seconds' => 11, 'last_activity_at_unix_seconds' => 21, 'expires_at_unix_seconds' => 31, 'origin' => null],
            ], 'next_cursor' => 'scur']),
            '*/api/v1/auth/me/grants*' => Http::response(['data' => [
                ['id' => 'g-1', 'organization_id' => 'org-1', 'user_id' => 'u-7', 'username' => 'op7', 'capability' => 'terminal.open', 'scope' => ['kind' => 'organization'], 'valid_from_unix_seconds' => 1, 'valid_until_unix_seconds' => 9_999_999_999, 'reason' => 'r', 'granted_by' => 'adm', 'state' => 'active', 'revoked_at_unix_seconds' => null, 'revoked_cause' => null, 'revision' => 1],
            ], 'next_cursor' => null]),
            '*/api/v1/roles' => Http::response(['data' => [['id' => 'operator', 'name' => 'Operador', 'description' => 'd', 'scope' => 'organization', 'assignable' => true, 'permissions' => []]]]),
        ]);
    }

    public function test_security_lists_the_own_sessions_grants_and_profile_from_the_server(): void
    {
        $this->fakeRead();

        $this->withSession($this->authed())->get('/settings/security?sessions_cursor=abc')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Settings/Security')
                ->where('user.email', 'eu@example.test')
                ->where('user.revision', 5)
                ->where('sessions.state', 'ready')
                ->where('sessions.data.0.current', true)
                ->where('sessions.data.1.origin', null)
                ->where('sessions.nextCursor', 'scur')
                ->where('ownGrants.state', 'ready')
                ->where('ownGrants.data.0.capability', 'terminal.open')
                ->where('ownGrants.more', false)
                ->where('roles.state', 'ready'));

        Http::assertSent(fn ($request) => str_contains($request->url(), '/auth/sessions?') && str_contains($request->url(), 'cursor=abc'));
    }

    public function test_security_does_not_ask_for_sessions_while_a_password_change_is_owed(): void
    {
        $this->fakeRead(me: ['must_change_password' => true]);

        $this->withSession($this->authed())->get('/settings/security')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page->where('sessions.state', 'blocked')->where('ownGrants.state', 'blocked'));

        Http::assertNotSent(fn ($request) => str_contains($request->url(), '/auth/sessions'));
        Http::assertNotSent(fn ($request) => str_contains($request->url(), '/grants'));
    }

    public function test_security_sections_fail_one_by_one(): void
    {
        $this->fakeRead([
            '*/api/v1/auth/sessions*' => Http::response(['code' => 'unavailable'], 503),
            '*/api/v1/auth/me/grants*' => Http::response(['code' => 'forbidden'], 403),
        ]);

        $this->withSession($this->authed())->get('/settings/security')
            ->assertInertia(fn (Assert $page) => $page
                ->where('serverState', 'ready')
                ->where('sessions.state', 'unavailable')->where('sessions.data', [])
                ->where('ownGrants.state', 'forbidden'));
    }

    public function test_profile_sends_only_the_changes_with_the_revision_the_page_read(): void
    {
        Http::fake(['*/api/v1/auth/me' => Http::response([...self::ME, 'display_name' => 'Outro', 'revision' => 6])]);

        $this->withSession($this->authed())->from('/settings/security')
            ->patch('/account/profile', ['display_name' => 'Outro', 'revision' => 5, 'idempotency_key' => 'own-profile-001'])
            ->assertRedirect('/settings/security')
            ->assertSessionHas('success', 'Perfil atualizado pelo SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/auth/me'
            && $request->hasHeader('If-Match', '"5"')
            && $request->hasHeader('Idempotency-Key', 'own-profile-001')
            && $request->data() === ['display_name' => 'Outro']);
    }

    public function test_profile_cannot_carry_login_status_or_administrator_flags_to_the_server(): void
    {
        Http::fake(['*' => Http::response(self::ME)]);

        $this->withSession($this->authed())
            ->patch('/account/profile', ['display_name' => 'Outro', 'username' => 'invasor', 'status' => 'suspended', 'is_global_administrator' => true, 'revision' => 5, 'idempotency_key' => 'own-profile-002']);

        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->data() === ['display_name' => 'Outro']);
    }

    public function test_profile_field_errors_stay_on_the_fields(): void
    {
        Http::fake(['*' => Http::response(['code' => 'invalid_request', 'errors' => ['email' => 'invalid_format', 'display_name' => 'too_long']], 400)]);

        $this->withSession($this->authed())->from('/settings/security')
            ->patch('/account/profile', ['email' => 'x', 'display_name' => 'y', 'revision' => 5, 'idempotency_key' => 'own-profile-003'])
            ->assertSessionHasErrors(['email' => 'Formato inválido.', 'display_name' => 'Valor longo demais.']);
    }

    public static function profileProblems(): array
    {
        return [
            'revisão antiga' => [412, 'Seu perfil foi alterado desde a leitura. Recarregue a página antes de tentar novamente.'],
            'revisão ausente' => [428, 'Seu perfil foi alterado desde a leitura. Recarregue a página antes de tentar novamente.'],
            'chave reutilizada' => [409, 'A chave de operação foi reutilizada com dados diferentes. Recarregue a página e tente de novo.'],
        ];
    }

    #[DataProvider('profileProblems')]
    public function test_profile_explains_refusals(int $status, string $message): void
    {
        Http::fake(['*' => Http::response(['code' => 'problem'], $status)]);

        $this->withSession($this->authed())->from('/settings/security')
            ->patch('/account/profile', ['display_name' => 'Outro', 'revision' => 5, 'idempotency_key' => 'own-profile-004'])
            ->assertSessionHasErrors(['profile' => $message]);
    }

    public function test_profile_is_uncertain_after_a_server_failure_and_expired_after_401(): void
    {
        Http::fake(['*' => Http::response(['code' => 'unavailable'], 502)]);
        $this->withSession($this->authed())->from('/settings/security')
            ->patch('/account/profile', ['display_name' => 'Outro', 'revision' => 5, 'idempotency_key' => 'own-profile-005'])
            ->assertSessionHasErrors('profile');
        $this->assertStringContainsString('pode ter aplicado', session('errors')->first('profile'));
    }

    public function test_profile_with_an_expired_session_goes_to_login(): void
    {
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->withSession($this->authed())
            ->patch('/account/profile', ['display_name' => 'Outro', 'revision' => 5, 'idempotency_key' => 'own-profile-006'])
            ->assertRedirect('/login');
    }

    public function test_profile_shape_is_checked_before_calling_the_server(): void
    {
        Http::fake();

        $this->withSession($this->authed())->from('/settings/security')
            ->patch('/account/profile', ['revision' => 5, 'idempotency_key' => 'own-profile-007'])
            ->assertSessionHasErrors('profile');
        $this->withSession($this->authed())->from('/settings/security')
            ->patch('/account/profile', ['display_name' => str_repeat('a', 121), 'revision' => 5, 'idempotency_key' => 'own-profile-007'])
            ->assertSessionHasErrors('display_name');

        Http::assertNothingSent();
    }

    public function test_one_session_is_ended_by_its_public_id(): void
    {
        Http::fake(['*' => Http::response('', 204)]);

        $this->withSession($this->authed())->from('/settings/security')
            ->delete('/account/sessions/'.self::OTHER)
            ->assertRedirect('/settings/security')
            ->assertSessionHas('success', 'Sessão encerrada pelo SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'DELETE'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/auth/sessions/'.self::OTHER
            && $request->hasHeader('Idempotency-Key'));
    }

    public function test_other_sessions_are_ended_keeping_the_current_one(): void
    {
        Http::fake(['*' => Http::response('', 204)]);

        $this->withSession($this->authed())->from('/settings/security')
            ->post('/account/sessions/revoke-others')
            ->assertRedirect('/settings/security')
            ->assertSessionHas('success', 'As outras sessões foram encerradas pelo SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'POST' && $request->url() === 'http://127.0.0.1:8080/api/v1/auth/sessions/revoke-others' && $request->hasHeader('Idempotency-Key'));
    }

    public function test_a_session_that_is_not_ours_answers_like_a_missing_one(): void
    {
        Http::fake(['*' => Http::response(['code' => 'not_found'], 404)]);

        $this->withSession($this->authed())->from('/settings/security')
            ->delete('/account/sessions/'.self::OTHER)
            ->assertSessionHasErrors(['session' => 'A sessão já não existe ou não pertence à sua conta.']);
    }

    public function test_session_changes_are_blocked_while_a_password_change_is_owed(): void
    {
        Http::fake();

        $this->withSession($this->authed() + ['must_change_password' => true])
            ->delete('/account/sessions/'.self::OTHER)
            ->assertRedirect('/settings/security');

        Http::assertNothingSent();
    }

    public function test_login_reports_only_browser_and_system_to_the_server(): void
    {
        Http::fake(['*' => Http::response(['token' => str_repeat('a', 64)])]);

        $this->withHeaders(['User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:130.0) Gecko/20100101 Firefox/130.0'])
            ->post('/login', ['username' => 'op7', 'password' => 'uma frase-senha bem longa', 'totp' => '123456'])
            ->assertRedirect('/');

        Http::assertSent(fn ($request) => str_ends_with($request->url(), '/auth/login') && $request->hasHeader('X-Client-Info', 'Firefox 130 em Windows'));
    }

    public function test_login_without_a_recognized_agent_sends_no_client_info(): void
    {
        Http::fake(['*' => Http::response(['token' => str_repeat('a', 64)])]);

        $this->withHeaders(['User-Agent' => 'curl/8.5.0'])
            ->post('/login', ['username' => 'op7', 'password' => 'uma frase-senha bem longa', 'totp' => '123456']);

        Http::assertSent(fn ($request) => str_ends_with($request->url(), '/auth/login') && ! $request->hasHeader('X-Client-Info'));
    }
}

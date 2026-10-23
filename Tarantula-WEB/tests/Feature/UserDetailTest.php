<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Usuários e permissões, tela da conta (01R-T11): detalhe, edição de nome/e-mail, vínculos, último acesso e sessões.
 * O SERVER é a autoridade: aqui o ServerApi é falso e cada teste prova o que a WEB repassa e o que ela mostra.
 */
class UserDetailTest extends TestCase
{
    private const TOKEN = 'user-detail-token-0123456789abcdef0123456789abcdef0123456789abcdef0';

    private const SESSION = '3f2b8c1e-5a4d-4e7f-9b21-0c6d8a1e7f42';

    private const ME = ['id' => 'adm-1', 'username' => 'root', 'display_name' => 'Root', 'is_global_administrator' => true, 'email' => null, 'revision' => 1, 'last_login_at_unix_seconds' => 1, 'must_change_password' => false];

    private const ACCOUNT = ['id' => 'u-2', 'username' => 'op1', 'email' => 'op1@example.test', 'display_name' => 'Pessoa Sentinela', 'is_global_administrator' => false, 'status' => 'active', 'revision' => 3, 'last_login_at_unix_seconds' => 1_777_000_123];

    private function authed(): array
    {
        return ['server_token' => self::TOKEN];
    }

    /** Respostas de leitura da tela da conta; `$override` troca uma delas (a chave é o fim do caminho). */
    private function fakeRead(array $override = []): void
    {
        Http::fake($override + [
            '*/api/v1/auth/me' => Http::response(self::ME),
            '*/api/v1/users/u-2/memberships*' => Http::response(['data' => [
                ['organization_id' => 'org-9', 'organization_name' => 'Organização Sentinela', 'organization_status' => 'active', 'role' => 'operator', 'status' => 'active', 'revision' => 4],
            ], 'next_cursor' => 'mcur']),
            '*/api/v1/users/u-2/sessions*' => Http::response(['data' => [
                ['id' => self::SESSION, 'created_at_unix_seconds' => 1_777_000_000, 'last_activity_at_unix_seconds' => 1_777_000_100, 'expires_at_unix_seconds' => 1_777_028_800, 'origin' => 'Firefox 130 em Windows'],
            ], 'next_cursor' => null]),
            '*/api/v1/users/u-2' => Http::response(self::ACCOUNT),
            '*/api/v1/roles' => Http::response(['data' => [['id' => 'operator', 'name' => 'Operador', 'description' => 'd', 'scope' => 'organization', 'assignable' => true, 'permissions' => []]]]),
        ]);
    }

    public function test_detail_shows_what_the_server_returned_including_the_last_access(): void
    {
        $this->fakeRead();

        $this->withSession($this->authed())->get('/users/u-2')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Users/Show')
                ->where('serverState', 'ready')
                ->where('account.display_name', 'Pessoa Sentinela')
                ->where('account.last_login_at_unix_seconds', 1_777_000_123)
                ->where('account.revision', 3)
                ->where('memberships.state', 'ready')
                ->where('memberships.data.0.organization_name', 'Organização Sentinela')
                ->where('memberships.nextCursor', 'mcur')
                ->where('sessions.state', 'ready')
                ->where('sessions.data.0.id', self::SESSION)
                ->where('sessions.data.0.origin', 'Firefox 130 em Windows')
                ->where('roles.state', 'ready')
                ->where('roles.data.0.id', 'operator')
                ->where('user.username', 'root'));
    }

    public function test_detail_forwards_each_list_cursor_separately(): void
    {
        $this->fakeRead();

        $this->withSession($this->authed())->get('/users/u-2?memberships_cursor=m1&sessions_cursor=s1')->assertOk();

        Http::assertSent(fn ($request) => str_contains($request->url(), '/users/u-2/memberships?') && str_contains($request->url(), 'cursor=m1') && ! str_contains($request->url(), 's1'));
        Http::assertSent(fn ($request) => str_contains($request->url(), '/users/u-2/sessions?') && str_contains($request->url(), 'cursor=s1') && ! str_contains($request->url(), 'm1'));
    }

    public function test_detail_degrades_per_section_without_inventing_data(): void
    {
        $this->fakeRead([
            '*/api/v1/users/u-2/memberships*' => Http::response(['code' => 'unavailable'], 503),
            '*/api/v1/users/u-2/sessions*' => Http::response(['code' => 'forbidden'], 403),
            '*/api/v1/roles' => Http::response(['code' => 'unavailable'], 503),
        ]);

        $this->withSession($this->authed())->get('/users/u-2')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->where('serverState', 'ready')
                ->where('account.username', 'op1')
                ->where('memberships.state', 'unavailable')->where('memberships.data', [])
                ->where('sessions.state', 'forbidden')
                ->where('roles.state', 'unavailable'));
    }

    #[DataProvider('deniedStatuses')]
    public function test_detail_denied_or_missing_account_is_a_403_or_404_page(int $status): void
    {
        $this->fakeRead(['*/api/v1/users/u-2' => Http::response(['code' => 'problem'], $status)]);

        $this->withSession($this->authed())->get('/users/u-2')->assertStatus($status);
    }

    public static function deniedStatuses(): array
    {
        return ['sem permissão' => [403], 'inexistente' => [404]];
    }

    public function test_detail_with_an_expired_server_session_goes_to_login(): void
    {
        $this->fakeRead(['*/api/v1/users/u-2' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->withSession($this->authed())->get('/users/u-2')->assertRedirect('/login');
    }

    public function test_detail_reports_the_server_as_unavailable_without_claiming_an_account(): void
    {
        Http::fake(['*' => fn () => throw new \RuntimeException('offline')]);

        $this->withSession($this->authed())->get('/users/u-2')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Users/Show')
                ->where('serverState', 'unavailable')
                ->where('account', null)
                ->where('memberships.data', [])
                ->where('sessions.data', []));
    }

    public function test_route_ids_that_could_rewrite_the_server_path_never_reach_the_server(): void
    {
        Http::fake();

        $this->withSession($this->authed())->get('/users/..')->assertNotFound();
        $this->withSession($this->authed())->delete('/users/u-2/sessions/not-a-session-id')->assertNotFound();

        Http::assertNothingSent();
    }

    public function test_edit_sends_only_what_changed_with_the_revision_and_returns_to_the_detail(): void
    {
        Http::fake(['*/api/v1/users/u-2' => Http::response([...self::ACCOUNT, 'display_name' => 'Novo Nome', 'revision' => 4])]);

        $this->withSession($this->authed())->from('/users/u-2')
            ->patch('/users/u-2/profile', ['display_name' => 'Novo Nome', 'revision' => 3, 'idempotency_key' => 'profile-key-0001'])
            ->assertRedirect('/users/u-2')
            ->assertSessionHas('success', 'Perfil da conta atualizado pelo SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/users/u-2'
            && $request->hasHeader('If-Match', '"3"')
            && $request->hasHeader('Idempotency-Key', 'profile-key-0001')
            && $request->data() === ['display_name' => 'Novo Nome']);
    }

    public function test_an_empty_email_clears_it_instead_of_being_dropped(): void
    {
        Http::fake(['*/api/v1/users/u-2' => Http::response(self::ACCOUNT)]);

        $this->withSession($this->authed())
            ->patch('/users/u-2/profile', ['email' => '', 'revision' => 3, 'idempotency_key' => 'profile-key-0002'])
            ->assertSessionHasNoErrors();

        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->data() === ['email' => null]);
    }

    public function test_edit_without_any_field_is_not_sent(): void
    {
        Http::fake();

        $this->withSession($this->authed())->from('/users/u-2')
            ->patch('/users/u-2/profile', ['revision' => 3, 'idempotency_key' => 'profile-key-0003'])
            ->assertSessionHasErrors('profile');

        Http::assertNothingSent();
    }

    public function test_edit_form_shape_is_checked_before_calling_the_server(): void
    {
        Http::fake();

        $this->withSession($this->authed())->from('/users/u-2')
            ->patch('/users/u-2/profile', ['display_name' => str_repeat('a', 121), 'revision' => 0, 'idempotency_key' => 'x'])
            ->assertSessionHasErrors(['display_name', 'revision', 'idempotency_key']);

        Http::assertNothingSent();
    }

    public function test_server_field_errors_land_on_the_fields_and_the_login_stays_immutable(): void
    {
        Http::fake(['*/api/v1/users/u-2' => Http::response(['code' => 'invalid_request', 'errors' => ['email' => 'invalid_format', 'username' => 'immutable']], 400)]);

        $this->withSession($this->authed())->from('/users/u-2')
            ->patch('/users/u-2/profile', ['email' => 'isto nao e email', 'revision' => 3, 'idempotency_key' => 'profile-key-0004'])
            ->assertRedirect('/users/u-2')
            ->assertSessionHasErrors(['email' => 'Formato inválido.', 'profile']);
    }

    public static function profileProblems(): array
    {
        return [
            'sem permissão' => [403, 'Somente um administrador global pode editar contas.'],
            'conta inexistente' => [404, 'A conta não existe nesta instalação.'],
            'revisão antiga' => [412, 'A conta foi alterada desde a leitura. Recarregue a página antes de tentar novamente.'],
            'revisão ausente' => [428, 'A conta foi alterada desde a leitura. Recarregue a página antes de tentar novamente.'],
            'chave reutilizada' => [409, 'A chave de operação foi reutilizada com dados diferentes. Recarregue a página e tente de novo.'],
        ];
    }

    #[DataProvider('profileProblems')]
    public function test_edit_explains_each_refusal_in_portuguese(int $status, string $message): void
    {
        Http::fake(['*/api/v1/users/u-2' => Http::response(['code' => 'problem'], $status)]);

        $this->withSession($this->authed())->from('/users/u-2')
            ->patch('/users/u-2/profile', ['display_name' => 'Outro', 'revision' => 3, 'idempotency_key' => 'profile-key-0005'])
            ->assertSessionHasErrors(['profile' => $message]);
    }

    public function test_edit_after_a_server_failure_never_says_it_was_not_applied(): void
    {
        Http::fake(['*/api/v1/users/u-2' => Http::response(['code' => 'unavailable'], 503)]);
        $response = $this->withSession($this->authed())->from('/users/u-2')
            ->patch('/users/u-2/profile', ['display_name' => 'Outro', 'revision' => 3, 'idempotency_key' => 'profile-key-0006']);
        $response->assertSessionHasErrors('profile');
        $this->assertStringContainsString('pode ter aplicado', session('errors')->first('profile'));
    }

    public function test_edit_with_the_server_unreachable_is_also_uncertain(): void
    {
        Http::fake(['*' => fn () => throw new \RuntimeException('offline')]);

        $this->withSession($this->authed())->from('/users/u-2')
            ->patch('/users/u-2/profile', ['display_name' => 'Outro', 'revision' => 3, 'idempotency_key' => 'profile-key-0006'])
            ->assertSessionHasErrors('profile');
        $this->assertStringContainsString('pode ter aplicado', session('errors')->first('profile'));
    }

    public function test_edit_with_an_expired_server_session_goes_to_login(): void
    {
        Http::fake(['*/api/v1/users/u-2' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->withSession($this->authed())
            ->patch('/users/u-2/profile', ['display_name' => 'Outro', 'revision' => 3, 'idempotency_key' => 'profile-key-0007'])
            ->assertRedirect('/login');
    }

    public function test_status_change_made_on_the_detail_returns_to_the_detail(): void
    {
        Http::fake(['*/api/v1/users/u-2' => Http::response([...self::ACCOUNT, 'status' => 'suspended', 'revision' => 4])]);

        $this->withSession($this->authed())->from('/users/u-2')
            ->patch('/users/u-2', ['status' => 'suspended', 'revision' => 3, 'idempotency_key' => 'status-key-0001'])
            ->assertRedirect('/users/u-2');
    }

    public function test_a_session_is_ended_through_the_server_and_the_list_is_reloaded(): void
    {
        Http::fake(['*' => Http::response('', 204)]);

        $this->withSession($this->authed())->from('/users/u-2')
            ->delete('/users/u-2/sessions/'.self::SESSION)
            ->assertRedirect('/users/u-2')
            ->assertSessionHas('success', 'Sessão encerrada pelo SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'DELETE'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/users/u-2/sessions/'.self::SESSION
            && $request->hasHeader('Idempotency-Key'));
    }

    public function test_all_sessions_of_the_account_are_ended_with_one_call(): void
    {
        Http::fake(['*' => Http::response('', 204)]);

        $this->withSession($this->authed())->from('/users/u-2')
            ->delete('/users/u-2/sessions')
            ->assertRedirect('/users/u-2')
            ->assertSessionHas('success', 'Todas as sessões da conta foram encerradas pelo SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'DELETE' && $request->url() === 'http://127.0.0.1:8080/api/v1/users/u-2/sessions' && $request->hasHeader('Idempotency-Key'));
    }

    public static function sessionRefusals(): array
    {
        return [
            'sem permissão' => [403, 'Somente um administrador global pode encerrar sessões de outras contas.'],
            'sessão inexistente' => [404, 'A sessão já não existe ou não pertence a esta conta.'],
        ];
    }

    #[DataProvider('sessionRefusals')]
    public function test_session_refusals_are_explained_and_nothing_is_claimed(int $status, string $message): void
    {
        Http::fake(['*' => Http::response(['code' => 'problem'], $status)]);

        $this->withSession($this->authed())->from('/users/u-2')->delete('/users/u-2/sessions/'.self::SESSION)
            ->assertSessionHasErrors(['session' => $message]);
    }

    public function test_ending_all_sessions_after_a_server_failure_is_reported_as_uncertain(): void
    {
        Http::fake(['*' => Http::response(['code' => 'unavailable'], 503)]);

        $this->withSession($this->authed())->from('/users/u-2')->delete('/users/u-2/sessions')->assertSessionHasErrors('session');
        $this->assertStringContainsString('pode ter aplicado', session('errors')->first('session'));
    }
}

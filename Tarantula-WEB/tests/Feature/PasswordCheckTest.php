<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Consulta remota de senhas comprometidas (DEC-063/098/108) e troca obrigatória de senha. O SERVER é falso: nada aqui
 * chama o serviço real. A política (quem muda o quê, o que é bloqueado) é do SERVER; estes testes cobrem o que a WEB faz
 * com as respostas dele: payload, cabeçalhos, mapeamento de erros, o espelho `must_change_password` e os redirecionamentos.
 */
class PasswordCheckTest extends TestCase
{
    private const TOKEN = 'pc-token-0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab';

    private const GLOBAL_ADMIN = ['id' => 'a-1', 'username' => 'root', 'display_name' => 'Root', 'is_global_administrator' => true, 'must_change_password' => false];

    private const MEMBER = ['id' => 'u-2', 'username' => 'ana', 'display_name' => 'Ana', 'is_global_administrator' => false, 'must_change_password' => false];

    private const SETTINGS = [
        'endpoint' => null, 'effective_endpoint' => 'https://api.pwnedpasswords.com/range', 'timeout_ms' => null,
        'effective_timeout_ms' => 3000, 'revision' => 1, 'updated_at_unix_seconds' => 1790000000, 'updated_by' => null,
    ];

    private const PROBLEM_MUST_CHANGE = ['type' => 'about:blank', 'title' => 'Password change required', 'status' => 403, 'code' => 'password_change_required'];

    private function asUser(array $extra = []): static
    {
        return $this->withSession(['server_token' => self::TOKEN] + $extra);
    }

    // ---- Configurações > Segurança: cartão da instalação (somente administrador global) ----

    public function test_card_is_loaded_only_for_the_global_administrator(): void
    {
        Http::fake(['*auth/me' => Http::response(self::GLOBAL_ADMIN), '*api/v1/password-check' => Http::response(self::SETTINGS)]);
        $this->asUser()->get('/settings/security')->assertInertia(fn (Assert $page) => $page
            ->component('Settings/Security')
            ->where('mustChangePassword', false)
            ->where('passwordCheck.state', 'ready')
            ->where('passwordCheck.settings.effective_endpoint', 'https://api.pwnedpasswords.com/range')
            ->where('passwordCheck.settings.revision', 1));
    }

    public function test_card_is_not_even_requested_for_a_non_global_account(): void
    {
        Http::fake(['*auth/me' => Http::response(self::MEMBER), '*api/v1/password-check' => Http::response(self::SETTINGS)]);

        $this->asUser()->get('/settings/security')->assertInertia(fn (Assert $page) => $page->where('passwordCheck', null));

        Http::assertNotSent(fn ($request) => str_ends_with($request->url(), '/api/v1/password-check'));
    }

    public function test_card_states_forbidden_and_unavailable_are_reported_without_values(): void
    {
        Http::fake(['*auth/me' => Http::response(self::GLOBAL_ADMIN), '*api/v1/password-check' => Http::response(['code' => 'forbidden'], 403)]);
        $this->asUser()->get('/settings/security')->assertInertia(fn (Assert $page) => $page->where('passwordCheck', ['state' => 'forbidden']));

        Http::fake(['*auth/me' => Http::response(self::GLOBAL_ADMIN), '*api/v1/password-check' => fn () => throw new \RuntimeException('offline')]);
        $this->asUser()->get('/settings/security')->assertInertia(fn (Assert $page) => $page->where('passwordCheck', ['state' => 'unavailable']));

        Http::fake(['*auth/me' => Http::response(self::GLOBAL_ADMIN), '*api/v1/password-check' => Http::response(['code' => 'not_found'], 404)]);
        $this->asUser()->get('/settings/security')->assertInertia(fn (Assert $page) => $page->where('passwordCheck', ['state' => 'unavailable']));
    }

    public function test_installation_save_sends_only_changed_fields_with_revision_and_idempotency(): void
    {
        Http::fake(['*' => Http::response(array_replace(self::SETTINGS, ['endpoint' => 'https://hibp.interno.example/range', 'timeout_ms' => 2500, 'revision' => 2]))]);

        $this->asUser()->from('/settings/security')
            ->patch('/settings/security/password-check', ['revision' => 1, 'idempotency_key' => 'pcheck-key-0001', 'endpoint' => 'https://hibp.interno.example/range', 'timeout_ms' => 2500])
            ->assertRedirect('/settings/security')->assertSessionHas('success');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH'
            && str_ends_with($request->url(), '/api/v1/password-check')
            && $request->header('If-Match') === ['"1"']
            && $request->header('Idempotency-Key') === ['pcheck-key-0001']
            && $request->data() === ['endpoint' => 'https://hibp.interno.example/range', 'timeout_ms' => 2500]);
    }

    public function test_installation_blank_values_clear_the_overrides_with_null(): void
    {
        Http::fake(['*' => Http::response(self::SETTINGS)]);

        $this->asUser()->patch('/settings/security/password-check', ['revision' => 4, 'idempotency_key' => 'pcheck-key-0002', 'endpoint' => '', 'timeout_ms' => ''])
            ->assertSessionHasNoErrors();

        Http::assertSent(fn ($request) => $request->data() === ['endpoint' => null, 'timeout_ms' => null]);
    }

    public function test_installation_save_without_changes_or_with_a_bad_value_does_not_call_the_server(): void
    {
        Http::fake();
        $this->asUser()->patch('/settings/security/password-check', ['revision' => 1, 'idempotency_key' => 'pcheck-key-0003'])
            ->assertSessionHasErrors('password_check');
        $this->asUser()->patch('/settings/security/password-check', ['revision' => 1, 'idempotency_key' => 'pcheck-key-0003', 'timeout_ms' => 'abc'])
            ->assertSessionHasErrors('timeout_ms');
        $this->asUser()->patch('/settings/security/password-check', ['revision' => 1, 'idempotency_key' => 'pcheck-key-0003', 'timeout_ms' => 30001])
            ->assertSessionHasErrors('timeout_ms');
        $this->asUser()->patch('/settings/security/password-check', ['revision' => 1, 'endpoint' => 'https://x.example/'])
            ->assertSessionHasErrors('idempotency_key');

        Http::assertNothingSent();
    }

    public function test_installation_server_field_errors_land_on_their_fields(): void
    {
        Http::fake(['*' => Http::response(['code' => 'invalid_request', 'errors' => ['endpoint' => 'invalid_format', 'timeout_ms' => 'out_of_range']], 400)]);

        $response = $this->asUser()->patch('/settings/security/password-check', ['revision' => 1, 'idempotency_key' => 'pcheck-key-0004', 'endpoint' => 'http://10.0.0.1', 'timeout_ms' => 5]);

        $response->assertSessionHasErrors(['endpoint', 'timeout_ms']);
        $this->assertStringContainsString('https://nome-dns', session('errors')->first('endpoint'));
        $this->assertStringContainsString('fora da faixa', session('errors')->first('timeout_ms'));
    }

    #[DataProvider('installationFailures')]
    public function test_installation_failures_are_reported_without_claiming_success(int $status, string $expected): void
    {
        Http::fake(['*' => Http::response(['code' => 'x'], $status)]);

        $response = $this->asUser()->patch('/settings/security/password-check', ['revision' => 1, 'idempotency_key' => 'pcheck-key-0005', 'timeout_ms' => 1000]);

        $response->assertSessionHasErrors('password_check')->assertSessionMissing('success');
        $this->assertStringContainsString($expected, session('errors')->first('password_check'));
    }

    public static function installationFailures(): array
    {
        return [
            '403 só administrador global' => [403, 'administrador global'],
            '409 chave reutilizada' => [409, 'chave de operação'],
            '412 revisão velha' => [412, 'alterada por outra pessoa'],
            '500 resultado incerto' => [500, 'pode ter aplicado'],
        ];
    }

    public function test_installation_unauthorized_ends_the_web_session(): void
    {
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->asUser()->patch('/settings/security/password-check', ['revision' => 1, 'idempotency_key' => 'pcheck-key-0006', 'timeout_ms' => 1000])
            ->assertRedirect('/login');
        $this->assertFalse(session()->has('server_token'));
    }

    // ---- Configurações > Organizações: interruptor por organização ----

    public function test_organizations_page_reads_each_switch_from_the_server(): void
    {
        $list = ['data' => [
            ['id' => 'org-a', 'name' => 'A', 'status' => 'active', 'revision' => 1],
            ['id' => 'org-b', 'name' => 'B', 'status' => 'active', 'revision' => 1],
            ['id' => 'org-c', 'name' => 'C', 'status' => 'suspended', 'revision' => 1],
            ['id' => 'org-d', 'name' => 'D', 'status' => 'active', 'revision' => 1],
        ], 'next_cursor' => null];
        Http::fake([
            '*auth/me' => Http::response(self::GLOBAL_ADMIN),
            '*org-a/password-check' => Http::response(['organization_id' => 'org-a', 'enabled' => true, 'revision' => 3, 'updated_at_unix_seconds' => 1, 'affected_accounts' => 4]),
            '*org-b/password-check' => Http::response(['code' => 'forbidden'], 403),
            '*org-c/password-check' => Http::response(['code' => 'oops'], 500),
            '*org-d/password-check' => fn () => throw new \RuntimeException('offline'),
            '*api/v1/organizations?*' => Http::response($list),
        ]);

        $this->asUser()->get('/settings/organizations')->assertInertia(fn (Assert $page) => $page
            ->component('Settings/Organizations')
            ->where('restricted', false)
            ->where('passwordChecks.org-a', ['state' => 'ready', 'enabled' => true, 'revision' => 3, 'affected_accounts' => 4])
            ->where('passwordChecks.org-b', ['state' => 'forbidden'])
            ->where('passwordChecks.org-c', ['state' => 'unavailable'])
            ->where('passwordChecks.org-d', ['state' => 'unavailable']));
    }

    public function test_the_other_organization_pages_do_not_read_the_switch(): void
    {
        Http::fake([
            '*auth/me' => Http::response(self::GLOBAL_ADMIN),
            '*' => Http::response(['data' => [['id' => 'org-a', 'name' => 'A', 'status' => 'active', 'revision' => 1]], 'next_cursor' => null]),
        ]);

        $this->asUser()->get('/organizations')->assertInertia(fn (Assert $page) => $page->component('Organizations/Index')->missing('passwordChecks'));
        Http::assertNotSent(fn ($request) => str_contains($request->url(), 'password-check'));
    }

    public function test_switching_an_organization_sends_enabled_with_revision_and_idempotency(): void
    {
        Http::fake(['*' => Http::response(['organization_id' => 'org-a', 'enabled' => true, 'revision' => 4, 'updated_at_unix_seconds' => 1])]);

        $this->asUser(['must_change_password' => true])->from('/settings/organizations')
            ->patch('/organizations/org-a/password-check', ['enabled' => true, 'revision' => 3, 'idempotency_key' => 'pcheck-org-key-1'])
            ->assertRedirect('/settings/organizations')
            ->assertSessionHas('success', 'Consulta remota de senhas ligada pelo SERVER para a organização.');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH'
            && str_ends_with($request->url(), '/api/v1/organizations/org-a/password-check')
            && $request->header('If-Match') === ['"3"']
            && $request->header('Idempotency-Key') === ['pcheck-org-key-1']
            && $request->data() === ['enabled' => true]);
        // Com sucesso, o espelho velho é solto; o SERVER o religa na próxima chamada se ainda houver pendência.
        $this->assertFalse(session()->has('must_change_password'));
    }

    public function test_switching_off_reports_what_the_server_returned(): void
    {
        Http::fake(['*' => Http::response(['organization_id' => 'org-a', 'enabled' => false, 'revision' => 5, 'updated_at_unix_seconds' => 1])]);

        $this->asUser()->patch('/organizations/org-a/password-check', ['enabled' => false, 'revision' => 4, 'idempotency_key' => 'pcheck-org-key-2'])
            ->assertSessionHas('success', 'Consulta remota de senhas desligada pelo SERVER para a organização.');
        Http::assertSent(fn ($request) => $request->data() === ['enabled' => false]);
    }

    public function test_switching_validates_the_shape_before_calling_the_server(): void
    {
        Http::fake();
        $base = ['enabled' => true, 'revision' => 1, 'idempotency_key' => 'pcheck-org-key-3'];

        foreach ([['enabled' => 'talvez'], ['enabled' => null], ['revision' => 0], ['idempotency_key' => 'curta']] as $override) {
            $this->asUser()->patch('/organizations/org-a/password-check', $override + $base)->assertSessionHasErrors();
        }
        $this->asUser()->patch('/organizations/.hidden/password-check', $base)->assertNotFound();

        Http::assertNothingSent();
    }

    #[DataProvider('organizationFailures')]
    public function test_switching_failures_do_not_claim_success_and_keep_the_mirror(int $status, string $expected): void
    {
        Http::fake(['*' => Http::response(['code' => 'x'], $status)]);

        $response = $this->asUser(['must_change_password' => true])->patch('/organizations/org-a/password-check', ['enabled' => true, 'revision' => 1, 'idempotency_key' => 'pcheck-org-key-4']);

        $response->assertSessionHasErrors('password_check')->assertSessionMissing('success');
        $this->assertStringContainsString($expected, session('errors')->first('password_check'));
        $this->assertTrue(session('must_change_password'), 'sem sucesso confirmado, o espelho não é solto');
    }

    public static function organizationFailures(): array
    {
        return [
            '403 sem permissão' => [403, 'administrador global ou da organização'],
            '404 organização' => [404, 'não existe'],
            '409 chave' => [409, 'chave de operação'],
            '412 revisão velha' => [412, 'alterada por outra pessoa'],
            '502 incerto' => [502, 'pode ter aplicado'],
        ];
    }

    // ---- Troca obrigatória (espelho must_change_password) ----

    public function test_login_stores_the_mirror_and_the_next_page_goes_to_security(): void
    {
        Http::fake(['*auth/login' => Http::response(['token' => self::TOKEN, 'token_type' => 'Bearer', 'expires_in' => 28800, 'must_change_password' => true])]);

        $this->post('/login', ['username' => 'ana', 'password' => 'uma frase-senha bem longa', 'totp' => '123456'])->assertRedirect('/');
        $this->assertTrue(session('must_change_password'));
        $this->get('/')->assertRedirect('/settings/security')->assertSessionHas('password_change_required', true);
    }

    public function test_login_without_the_obligation_stores_false(): void
    {
        Http::fake(['*auth/login' => Http::response(['token' => self::TOKEN, 'must_change_password' => false])]);

        $this->post('/login', ['username' => 'ana', 'password' => 'uma frase-senha bem longa', 'totp' => '123456']);

        $this->assertFalse(session('must_change_password'));
    }

    #[DataProvider('blockedRequests')]
    public function test_every_page_and_mutation_goes_to_security_while_the_change_is_pending(string $method, string $uri): void
    {
        Http::fake();

        $this->asUser(['must_change_password' => true])->call($method, $uri, ['name' => 'x'])
            ->assertRedirect('/settings/security')->assertSessionHas('password_change_required', true);

        Http::assertNothingSent();
    }

    public static function blockedRequests(): array
    {
        $cases = [];
        foreach (['/', '/users', '/organizations', '/settings/general', '/organizations/org-1/assets', '/organizations/org-1/members',
            '/organizations/org-1/status-schedules', '/organizations/org-1/agent-enrollment-grants'] as $uri) {
            $cases["GET $uri"] = ['GET', $uri];
        }
        foreach ([['POST', '/organizations'], ['PATCH', '/organizations/org-1'], ['POST', '/users'], ['PATCH', '/settings/general'],
            ['POST', '/account/totp'], ['PATCH', '/settings/security/password-check'], ['POST', '/organizations/org-1/assets']] as [$method, $uri]) {
            $cases["$method $uri"] = [$method, $uri];
        }

        return $cases;
    }

    public function test_password_security_and_logout_stay_reachable_while_pending(): void
    {
        Http::fake(['*auth/me' => Http::response(['must_change_password' => true] + self::MEMBER), '*' => Http::response([], 204)]);

        $this->asUser(['must_change_password' => true])->get('/settings/security')->assertOk()
            ->assertInertia(fn (Assert $page) => $page->where('mustChangePassword', true)->where('passwordCheck', null));
        $this->asUser(['must_change_password' => true])->post('/account/password', ['current_password' => 'a'])->assertSessionHasErrors();
        $this->asUser(['must_change_password' => true])->post('/logout')->assertRedirect('/login');
        $this->assertFalse(session()->has('server_token'));
    }

    public function test_the_switch_endpoint_stays_reachable_while_pending(): void
    {
        Http::fake(['*' => Http::response(['organization_id' => 'org-a', 'enabled' => false, 'revision' => 2, 'updated_at_unix_seconds' => 1])]);

        $this->asUser(['must_change_password' => true])->patch('/organizations/org-a/password-check', ['enabled' => false, 'revision' => 1, 'idempotency_key' => 'pcheck-org-key-5'])
            ->assertRedirect()->assertSessionHas('success');

        Http::assertSentCount(1);
    }

    public function test_pending_global_administrator_gets_no_card_and_no_blocked_call(): void
    {
        Http::fake(['*auth/me' => Http::response(['must_change_password' => true] + self::GLOBAL_ADMIN)]);

        $this->asUser(['must_change_password' => true])->get('/settings/security')
            ->assertInertia(fn (Assert $page) => $page->where('passwordCheck.state', 'blocked'));
        Http::assertNotSent(fn ($request) => str_ends_with($request->url(), '/api/v1/password-check'));
    }

    public function test_security_page_trusts_the_server_over_a_stale_mirror(): void
    {
        Http::fake(['*auth/me' => Http::response(self::MEMBER)]);

        $this->asUser(['must_change_password' => true])->get('/settings/security')
            ->assertInertia(fn (Assert $page) => $page->where('mustChangePassword', false));
        $this->assertFalse(session('must_change_password'));

        Http::fake(['*' => Http::response(['data' => [], 'next_cursor' => null])]);
        $this->asUser(['must_change_password' => false])->get('/organizations')->assertOk();
    }

    public function test_security_page_without_the_server_falls_back_to_the_mirror(): void
    {
        Http::fake(['*' => fn () => throw new \RuntimeException('offline')]);

        $this->asUser(['must_change_password' => true])->get('/settings/security')
            ->assertInertia(fn (Assert $page) => $page->where('serverState', 'unavailable')->where('mustChangePassword', true));
    }

    #[DataProvider('anyPage')]
    public function test_a_403_password_change_required_from_any_controller_redirects_with_flash(string $method, string $uri): void
    {
        Http::fake(['*' => Http::response(self::PROBLEM_MUST_CHANGE, 403)]);

        $this->asUser()->call($method, $uri, ['name' => 'Org', 'idempotency_key' => 'any-key-00001', 'revision' => 1, 'status' => 'suspended', 'instance_name' => 'NOC'])
            ->assertRedirect('/settings/security')->assertSessionHas('password_change_required', true);
        $this->assertTrue(session('must_change_password'));
    }

    public static function anyPage(): array
    {
        return [
            'visão geral (chamadas em paralelo)' => ['GET', '/'],
            'usuários' => ['GET', '/users'],
            'organizações' => ['GET', '/organizations'],
            'geral' => ['GET', '/settings/general'],
            'dispositivos' => ['GET', '/organizations/org-1/assets'],
            'agendas' => ['GET', '/organizations/org-1/status-schedules'],
            'criar organização' => ['POST', '/organizations'],
            'suspender organização' => ['PATCH', '/organizations/org-1'],
            'salvar geral' => ['PATCH', '/settings/general'],
        ];
    }

    public function test_an_ordinary_403_neither_redirects_nor_sets_the_mirror(): void
    {
        Http::fake(['*' => Http::response(['code' => 'forbidden'], 403)]);

        $this->asUser()->post('/organizations', ['name' => 'Org'])->assertSessionHasErrors('organization');
        $this->assertFalse((bool) session('must_change_password'));
    }

    public function test_inertia_mutation_gets_a_303_to_security(): void
    {
        Http::fake(['*' => Http::response(self::PROBLEM_MUST_CHANGE, 403)]);

        $this->asUser()->json('PATCH', '/organizations/org-1', ['status' => 'suspended', 'revision' => 1, 'idempotency_key' => 'any-key-00002'], ['X-Inertia' => 'true'])
            ->assertStatus(303)->assertRedirect('/settings/security');
    }

    public function test_pending_switch_page_lists_the_organizations_from_auth_me(): void
    {
        Http::fake([
            '*auth/me' => Http::response(['must_change_password' => true, 'password_check_organizations' => [['id' => 'org-a', 'name' => 'Org A'], ['id' => 'org-b', 'name' => 'Org B']]] + self::MEMBER),
            '*org-a/password-check' => Http::response(['organization_id' => 'org-a', 'enabled' => true, 'revision' => 2, 'updated_at_unix_seconds' => 1, 'affected_accounts' => 0]),
            '*org-b/password-check' => Http::response(['code' => 'forbidden'], 403),
            '*' => Http::response(self::PROBLEM_MUST_CHANGE, 403),
        ]);

        $this->asUser(['must_change_password' => true])
            ->get('/settings/organizations')->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->where('restricted', true)
                ->where('organizations.0.name', 'Org A')
                ->where('organizations.1.name', 'Org B')
                ->where('passwordChecks.org-a.enabled', true)
                ->where('passwordChecks.org-a.affected_accounts', 0)
                ->where('passwordChecks.org-b.state', 'forbidden'));
        // Nada de /organizations (o SERVER recusa com a pendência).
        Http::assertNotSent(fn ($request) => str_ends_with((string) parse_url($request->url(), PHP_URL_PATH), '/api/v1/organizations'));
        $this->assertSame([['id' => 'org-a', 'name' => 'Org A'], ['id' => 'org-b', 'name' => 'Org B']], session('password_check_organizations'));
    }

    public function test_pending_switch_page_ignores_malformed_entries_from_the_server(): void
    {
        Http::fake(['*auth/me' => Http::response(['must_change_password' => true, 'password_check_organizations' => [['id' => '../x', 'name' => 'Ruim'], ['id' => 'org-a'], 'texto', ['id' => 'org-ok', 'name' => 'Boa']]] + self::MEMBER), '*' => Http::response(['code' => 'forbidden'], 403)]);

        $this->asUser(['must_change_password' => true])->get('/settings/organizations')
            ->assertInertia(fn (Assert $page) => $page->has('organizations', 1)->where('organizations.0.id', 'org-ok'));
    }

    public function test_pending_switch_page_without_the_server_list_says_so_instead_of_inventing(): void
    {
        Http::fake(['*auth/me' => Http::response(['must_change_password' => true] + self::MEMBER)]);

        $this->asUser(['must_change_password' => true])->get('/settings/organizations')
            ->assertInertia(fn (Assert $page) => $page->where('restricted', true)->where('organizations', [])->where('passwordChecks', []));
        Http::assertSentCount(1); // só o /auth/me
    }

    public function test_pending_switch_page_goes_back_to_the_full_screen_when_auth_me_releases_the_account(): void
    {
        Http::fake(['*auth/me' => Http::response(self::MEMBER), '*' => Http::response(['data' => [], 'next_cursor' => null])]);

        $this->asUser(['must_change_password' => true, 'password_check_organizations' => [['id' => 'org-a', 'name' => 'Org A']]])
            ->get('/settings/organizations')->assertRedirect('/settings/organizations');
        $this->assertFalse(session('must_change_password'));
        $this->assertFalse(session()->has('password_check_organizations'));
    }

    public function test_auth_me_keeps_the_pending_organizations_with_the_mirror(): void
    {
        Http::fake(['*auth/me' => Http::response(['must_change_password' => true, 'password_check_organizations' => [['id' => 'org-a', 'name' => 'Org A']]] + self::MEMBER)]);
        $this->asUser()->get('/settings/security')->assertOk();
        $this->assertTrue(session('must_change_password'));
        $this->assertSame([['id' => 'org-a', 'name' => 'Org A']], session('password_check_organizations'));
    }

    public function test_auth_me_drops_the_pending_organizations_when_released(): void
    {
        Http::fake(['*auth/me' => Http::response(self::MEMBER)]);
        $this->asUser(['must_change_password' => true, 'password_check_organizations' => [['id' => 'org-a', 'name' => 'Org A']]])->get('/settings/security')->assertOk();
        $this->assertFalse(session('must_change_password'));
        $this->assertFalse(session()->has('password_check_organizations'));
    }

    public function test_login_keeps_the_pending_organizations_when_the_server_sends_them(): void
    {
        Http::fake(['*auth/login' => Http::response(['token' => self::TOKEN, 'must_change_password' => true, 'password_check_organizations' => [['id' => 'org-a', 'name' => 'Org A']]])]);

        $this->post('/login', ['username' => 'ana', 'password' => 'uma frase-senha bem longa', 'totp' => '123456']);

        $this->assertSame([['id' => 'org-a', 'name' => 'Org A']], session('password_check_organizations'));
    }

    #[DataProvider('affectedAccounts')]
    public function test_affected_accounts_reach_the_screen_only_as_a_non_negative_integer(mixed $sent, ?int $expected): void
    {
        $body = ['organization_id' => 'org-a', 'enabled' => false, 'revision' => 1, 'updated_at_unix_seconds' => 1];
        Http::fake([
            '*auth/me' => Http::response(self::GLOBAL_ADMIN),
            '*org-a/password-check' => Http::response($sent === 'ausente' ? $body : $body + ['affected_accounts' => $sent]),
            '*api/v1/organizations?*' => Http::response(['data' => [['id' => 'org-a', 'name' => 'A', 'status' => 'active', 'revision' => 1]], 'next_cursor' => null]),
        ]);

        $this->asUser()->get('/settings/organizations')
            ->assertInertia(fn (Assert $page) => $page->where('passwordChecks.org-a.state', 'ready')->where('passwordChecks.org-a.affected_accounts', $expected));
    }

    public static function affectedAccounts(): array
    {
        return [
            'N contas' => [12, 12],
            'zero' => [0, 0],
            'ausente: não calculado' => ['ausente', null],
            'negativo é lixo' => [-3, null],
            'texto é lixo' => ['7', null],
        ];
    }

    public function test_installation_card_describes_port_443_and_public_ca_without_internal_mirror(): void
    {
        $card = (string) file_get_contents(resource_path('js/Components/PasswordCheckSettingsForm.vue'));
        $this->assertStringContainsString('porta 443', $card);
        $this->assertStringContainsString('certificado de CA pública', $card);
        $this->assertStringNotContainsStringIgnoringCase('espelho', $card);
        $this->assertStringNotContainsString('[:porta]', $card);

        Http::fake(['*' => Http::response(['code' => 'invalid_request', 'errors' => ['endpoint' => 'invalid_format']], 400)]);
        $this->asUser()->patch('/settings/security/password-check', ['revision' => 1, 'idempotency_key' => 'pcheck-key-0007', 'endpoint' => 'https://x.example:8443/'])
            ->assertSessionHasErrors('endpoint');
        $message = session('errors')->first('endpoint');
        $this->assertStringContainsString('porta 443', $message);
        $this->assertStringNotContainsString('[:porta]', $message);
    }

    public function test_a_mirror_turned_on_during_the_organizations_list_switches_to_the_restricted_view(): void
    {
        Http::fake(['*' => Http::response(self::PROBLEM_MUST_CHANGE, 403)]);

        $this->asUser()->get('/settings/organizations')->assertOk()
            ->assertInertia(fn (Assert $page) => $page->where('restricted', true));
    }

    // ---- Formulário de senha ----

    public function test_password_blocked_and_unavailable_check_have_distinct_messages(): void
    {
        $payload = ['current_password' => 'senha atual muito longa', 'new_password' => 'nova frase-senha bem longa', 'new_password_confirmation' => 'nova frase-senha bem longa', 'totp' => '123456'];

        Http::fake(['*' => Http::response(['code' => 'password_blocked'], 422)]);
        $this->asUser()->post('/account/password', $payload)->assertSessionHasErrors('new_password');
        $blocked = session('errors')->first('new_password');
        $this->assertStringContainsString('vazamentos conhecidos', $blocked);

    }

    public function test_unavailable_remote_check_is_reported_apart_from_a_blocked_password(): void
    {
        $payload = ['current_password' => 'senha atual muito longa', 'new_password' => 'nova frase-senha bem longa', 'new_password_confirmation' => 'nova frase-senha bem longa', 'totp' => '123456'];
        $blocked = 'Esta senha foi encontrada em vazamentos conhecidos. Escolha outra frase-senha.';
        Http::fake(['*' => Http::response(['code' => 'remote_password_check_unavailable', 'status' => 503], 503)]);
        $this->asUser()->post('/account/password', $payload)->assertSessionHasErrors('password_check');
        $unavailable = session('errors')->first('password_check');
        $this->assertStringContainsString('tente de novo', $unavailable);
        $this->assertStringContainsString('desativar a consulta', $unavailable);
        $this->assertStringContainsString('não foi alterada', $unavailable);
        $this->assertNotSame($blocked, $unavailable);
        $this->assertNotNull(session('server_token'), 'a falha da consulta não encerra a sessão');
        // Não revela mais do que isso: nem hash, nem prefixo, nem endereço do serviço.
        $this->assertDoesNotMatchRegularExpression('/sha-?1|[0-9a-f]{5}|https?:/i', $unavailable.$blocked);
    }

    public function test_any_other_503_on_the_password_form_stays_the_generic_uncertain_message(): void
    {
        Http::fake(['*' => Http::response(['code' => 'unavailable'], 503)]);

        $this->asUser()->post('/account/password', ['current_password' => 'senha atual muito longa', 'new_password' => 'nova frase-senha bem longa', 'new_password_confirmation' => 'nova frase-senha bem longa', 'totp' => '123456'])
            ->assertSessionHasErrors('service')->assertSessionDoesntHaveErrors('password_check');
    }
}

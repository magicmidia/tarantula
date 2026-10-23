<?php

namespace Tests\Feature;

use App\Http\Middleware\HandleInertiaRequests;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/** Membros > Permissões de operação (01R-T11, DEC-074/075): listar, conceder, ajustar a validade e revogar. */
class OperatorGrantsTest extends TestCase
{
    private const TOKEN = 'grants-token-0123456789abcdef0123456789abcdef0123456789abcdef01234';

    private const GRANT = ['id' => 'g-1', 'organization_id' => 'org-1', 'user_id' => 'u-3', 'username' => 'op3', 'capability' => 'terminal.open',
        'scope' => ['kind' => 'tag', 'tag' => 'lab'], 'valid_from_unix_seconds' => 1_777_000_000, 'valid_until_unix_seconds' => 1_777_086_400,
        'reason' => 'Janela de manutenção', 'granted_by' => 'adm-1', 'state' => 'active', 'revoked_at_unix_seconds' => null, 'revoked_cause' => null, 'revision' => 2];

    private function authed(): array
    {
        return ['server_token' => self::TOKEN];
    }

    private function fakeRead(array $override = []): void
    {
        Http::fake($override + [
            '*/api/v1/auth/me' => Http::response(['id' => 'adm-1', 'username' => 'root', 'display_name' => 'Root', 'is_global_administrator' => true]),
            '*/organizations/org-1/memberships*' => Http::response(['data' => [['user_id' => 'u-3', 'username' => 'op3', 'display_name' => 'Operadora', 'role' => 'operator', 'status' => 'active', 'revision' => 1]], 'next_cursor' => null]),
            '*/organizations/org-1/operator-grants*' => Http::response(['data' => [self::GRANT], 'next_cursor' => 'gcur']),
            '*/organizations/org-1/operator-grant-limits' => Http::response(['data' => [
                ['capability' => 'terminal.open', 'installation_max_seconds' => 7776000, 'organization_max_seconds' => 3600, 'effective_max_seconds' => 3600, 'default_seconds' => 28800],
            ]]),
            '*/organizations/org-1/sites*' => Http::response(['data' => [['id' => 's-1', 'organization_id' => 'org-1', 'name' => 'Site Sentinela', 'description' => null, 'cidrs' => [], 'revision' => 1]], 'next_cursor' => null]),
            '*/organizations/org-1/assets*' => Http::response(['data' => [
                ['id' => 'a-1', 'hostname' => 'host-sentinela', 'display_name' => 'Nome Sentinela', 'status' => 'active'],
                ['id' => 'a-2', 'hostname' => 'so-hostname', 'display_name' => null, 'status' => 'active'],
            ], 'next_cursor' => 'more']),
            '*/api/v1/roles' => Http::response(['data' => [['id' => 'operator', 'name' => 'Operador', 'description' => 'd', 'scope' => 'organization', 'assignable' => true, 'permissions' => [['id' => 'terminal.open', 'label' => 'Abrir terminal remoto', 'access' => 'grant_required', 'audited' => false]]]]]),
        ]);
    }

    public function test_members_page_reads_grants_limits_sites_and_roles_from_the_server(): void
    {
        $this->fakeRead();

        $this->withSession($this->authed())->get('/organizations/org-1/members?grant_state=active&grants_cursor=g0')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Organizations/Members')
                ->where('serverState', 'ready')
                ->where('grants.state', 'ready')
                ->where('grants.data.0.capability', 'terminal.open')
                ->where('grants.data.0.scope.tag', 'lab')
                ->where('grants.nextCursor', 'gcur')
                ->where('grants.filter', 'active')
                ->where('grantLimits.state', 'ready')
                ->where('grantLimits.data.0.effective_max_seconds', 3600)
                ->where('sites.data', [['id' => 's-1', 'name' => 'Site Sentinela']])
                ->where('roles.data.0.permissions.0.label', 'Abrir terminal remoto')
                ->missing('assetOptions'));

        Http::assertSent(fn ($request) => str_contains($request->url(), '/operator-grants?') && str_contains($request->url(), 'state=active') && str_contains($request->url(), 'cursor=g0'));
        Http::assertNotSent(fn ($request) => str_contains($request->url(), '/assets'));
    }

    public function test_a_state_filter_the_server_does_not_know_is_not_forwarded(): void
    {
        $this->fakeRead();

        $this->withSession($this->authed())->get('/organizations/org-1/members?grant_state=qualquer-coisa')
            ->assertInertia(fn (Assert $page) => $page->where('grants.filter', ''));

        Http::assertNotSent(fn ($request) => str_contains($request->url(), 'qualquer-coisa'));
    }

    public function test_assets_for_the_asset_scope_load_only_on_demand_and_never_show_a_blank_name(): void
    {
        $this->fakeRead();

        $this->withSession($this->authed())->get('/organizations/org-1/members', ['X-Inertia' => 'true', 'X-Inertia-Version' => (string) app(HandleInertiaRequests::class)->version(request()), 'X-Inertia-Partial-Component' => 'Organizations/Members', 'X-Inertia-Partial-Data' => 'assetOptions'])
            ->assertOk()
            ->assertJsonPath('props.assetOptions.state', 'ready')
            ->assertJsonPath('props.assetOptions.more', true)
            ->assertJsonPath('props.assetOptions.data.0.name', 'Nome Sentinela')
            ->assertJsonPath('props.assetOptions.data.1.name', 'so-hostname');
    }

    public function test_each_section_fails_on_its_own_without_inventing_data(): void
    {
        $this->fakeRead([
            '*/organizations/org-1/operator-grants*' => Http::response(['code' => 'forbidden'], 403),
            '*/organizations/org-1/operator-grant-limits' => Http::response(['code' => 'unavailable'], 503),
            '*/organizations/org-1/sites*' => Http::response(['code' => 'unavailable'], 503),
            '*/api/v1/roles' => Http::response(['code' => 'unavailable'], 503),
        ]);

        $this->withSession($this->authed())->get('/organizations/org-1/members')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->where('serverState', 'ready')
                ->where('members.0.username', 'op3')
                ->where('grants.state', 'forbidden')->where('grants.data', [])
                ->where('grantLimits.state', 'unavailable')->where('grantLimits.data', [])
                ->where('sites.state', 'unavailable')
                ->where('roles.state', 'unavailable')->where('roles.data', []));
    }

    public function test_members_page_with_the_server_down_says_so(): void
    {
        Http::fake(['*' => fn () => throw new \RuntimeException('offline')]);

        $this->withSession($this->authed())->get('/organizations/org-1/members')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page->where('serverState', 'unavailable')->where('members', [])->where('grants.state', 'unavailable'));
    }

    public function test_grant_is_created_with_the_scope_the_server_expects(): void
    {
        Http::fake(['*' => Http::response(self::GRANT, 201)]);

        $this->withSession($this->authed())->from('/organizations/org-1/members')
            ->post('/organizations/org-1/operator-grants', [
                'user_id' => 'u-3', 'capability' => 'terminal.open', 'scope_kind' => 'site', 'scope_value' => 's-1',
                'valid_until_unix_seconds' => 1_777_086_400, 'reason' => 'Janela de manutenção', 'idempotency_key' => 'grant-create-001',
            ])
            ->assertRedirect('/organizations/org-1/members')
            ->assertSessionHas('success', 'Permissão concedida pelo SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'POST'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/operator-grants'
            && $request->hasHeader('Idempotency-Key', 'grant-create-001')
            && $request->data() === [
                'user_id' => 'u-3', 'capability' => 'terminal.open', 'scope' => ['kind' => 'site', 'site_id' => 's-1'],
                'valid_until_unix_seconds' => 1_777_086_400, 'reason' => 'Janela de manutenção',
            ]);
    }

    public static function scopes(): array
    {
        return [
            'organização ignora o valor' => ['organization', 'lixo', ['kind' => 'organization']],
            'tag' => ['tag', 'lab', ['kind' => 'tag', 'tag' => 'lab']],
            'ativo' => ['asset', 'a-1', ['kind' => 'asset', 'asset_id' => 'a-1']],
        ];
    }

    #[DataProvider('scopes')]
    public function test_each_scope_kind_is_mapped_to_its_own_member(string $kind, string $value, array $expected): void
    {
        Http::fake(['*' => Http::response(self::GRANT, 201)]);

        $this->withSession($this->authed())->post('/organizations/org-1/operator-grants', [
            'user_id' => 'u-3', 'capability' => 'collection.run', 'scope_kind' => $kind, 'scope_value' => $value,
            'valid_until_unix_seconds' => 1_777_086_400, 'reason' => 'r', 'idempotency_key' => 'grant-create-002',
        ])->assertSessionHasNoErrors();

        Http::assertSent(fn ($request) => $request->method() === 'POST' && $request['scope'] === $expected);
    }

    public static function badShapes(): array
    {
        $ok = ['user_id' => 'u-3', 'capability' => 'terminal.open', 'scope_kind' => 'organization', 'valid_until_unix_seconds' => 1_777_086_400, 'reason' => 'r', 'idempotency_key' => 'grant-create-003'];

        return [
            'sem motivo' => [['reason' => ''] + $ok, 'reason'],
            'motivo longo demais' => [['reason' => str_repeat('a', 501)] + $ok, 'reason'],
            'sem validade' => [array_diff_key($ok, ['valid_until_unix_seconds' => 1]), 'valid_until_unix_seconds'],
            'validade em texto' => [['valid_until_unix_seconds' => 'amanhã'] + $ok, 'valid_until_unix_seconds'],
            'escopo desconhecido' => [['scope_kind' => 'tudo'] + $ok, 'scope_kind'],
            'site sem id' => [['scope_kind' => 'site'] + $ok, 'scope_value'],
            'capacidade com caracteres de caminho' => [['capability' => '../x'] + $ok, 'capability'],
            'sem operador' => [array_diff_key($ok, ['user_id' => 1]), 'user_id'],
        ];
    }

    #[DataProvider('badShapes')]
    public function test_a_malformed_grant_never_reaches_the_server(array $payload, string $field): void
    {
        Http::fake();

        $this->withSession($this->authed())->from('/organizations/org-1/members')
            ->post('/organizations/org-1/operator-grants', $payload)
            ->assertSessionHasErrors($field);

        Http::assertNothingSent();
    }

    public function test_server_field_errors_for_the_grant_land_on_the_form_fields(): void
    {
        Http::fake(['*' => Http::response(['code' => 'invalid_request', 'errors' => ['valid_until' => 'exceeds_ceiling', 'user_id' => 'not_operator', 'scope' => 'unknown_site']], 400)]);

        $this->withSession($this->authed())->from('/organizations/org-1/members')
            ->post('/organizations/org-1/operator-grants', [
                'user_id' => 'u-9', 'capability' => 'terminal.open', 'scope_kind' => 'site', 'scope_value' => 's-9',
                'valid_until_unix_seconds' => 1_999_999_999, 'reason' => 'r', 'idempotency_key' => 'grant-create-004',
            ])
            ->assertSessionHasErrors([
                'valid_until' => 'A validade passa do teto permitido para esta permissão.',
                'user_id' => 'A conta escolhida não é um operador ativo desta organização.',
                'scope_value' => 'O site escolhido não existe nesta organização.',
            ]);
    }

    public function test_nobody_grants_to_themselves_and_the_server_says_so(): void
    {
        Http::fake(['*' => Http::response(['code' => 'forbidden'], 403)]);

        $this->withSession($this->authed())->from('/organizations/org-1/members')
            ->post('/organizations/org-1/operator-grants', [
                'user_id' => 'adm-1', 'capability' => 'terminal.open', 'scope_kind' => 'organization',
                'valid_until_unix_seconds' => 1_777_086_400, 'reason' => 'r', 'idempotency_key' => 'grant-create-005',
            ])
            ->assertSessionHasErrors(['grant' => 'Sua conta não pode conceder permissões nesta organização, nem a si mesma.']);
    }

    public function test_grant_creation_after_a_server_failure_is_uncertain_and_after_401_expired(): void
    {
        Http::fake(['*' => Http::response(['code' => 'unavailable'], 500)]);
        $this->withSession($this->authed())->from('/organizations/org-1/members')
            ->post('/organizations/org-1/operator-grants', [
                'user_id' => 'u-3', 'capability' => 'terminal.open', 'scope_kind' => 'organization',
                'valid_until_unix_seconds' => 1_777_086_400, 'reason' => 'r', 'idempotency_key' => 'grant-create-006',
            ])->assertSessionHasErrors('grant');
        $this->assertStringContainsString('pode ter aplicado', session('errors')->first('grant'));
    }

    public function test_grant_creation_with_an_expired_session_goes_to_login(): void
    {
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->withSession($this->authed())->post('/organizations/org-1/operator-grants', [
            'user_id' => 'u-3', 'capability' => 'terminal.open', 'scope_kind' => 'organization',
            'valid_until_unix_seconds' => 1_777_086_400, 'reason' => 'r', 'idempotency_key' => 'grant-create-007',
        ])->assertRedirect('/login');
    }

    public function test_validity_and_reason_are_adjusted_with_if_match_sending_only_what_changed(): void
    {
        Http::fake(['*' => Http::response([...self::GRANT, 'revision' => 3])]);

        $this->withSession($this->authed())->from('/organizations/org-1/members')
            ->patch('/organizations/org-1/operator-grants/g-1', ['valid_until_unix_seconds' => 1_777_090_000, 'revision' => 2, 'idempotency_key' => 'grant-patch-001'])
            ->assertRedirect('/organizations/org-1/members')
            ->assertSessionHas('success', 'Permissão atualizada pelo SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/operator-grants/g-1'
            && $request->hasHeader('If-Match', '"2"')
            && $request->data() === ['valid_until_unix_seconds' => 1_777_090_000]);
    }

    public function test_adjusting_nothing_is_not_sent(): void
    {
        Http::fake();

        $this->withSession($this->authed())->from('/organizations/org-1/members')
            ->patch('/organizations/org-1/operator-grants/g-1', ['revision' => 2, 'idempotency_key' => 'grant-patch-002'])
            ->assertSessionHasErrors('grant');

        Http::assertNothingSent();
    }

    public static function grantProblems(): array
    {
        return [
            'já revogada' => [409, 'grant_revoked', 'Esta permissão já foi revogada.'],
            'sem permissão' => [403, 'forbidden', 'Sua conta não pode alterar esta permissão: só administradores a alteram, e ninguém altera a que recebeu.'],
            'inexistente' => [404, 'not_found', 'A permissão não existe nesta organização.'],
            'revisão antiga' => [412, 'revision_conflict', 'A permissão mudou desde a leitura. Recarregue a página antes de tentar novamente.'],
            'revisão ausente' => [428, 'precondition_required', 'A permissão mudou desde a leitura. Recarregue a página antes de tentar novamente.'],
        ];
    }

    #[DataProvider('grantProblems')]
    public function test_adjust_and_revoke_explain_each_refusal(int $status, string $code, string $message): void
    {
        Http::fake(['*' => Http::response(['code' => $code], $status)]);

        $this->withSession($this->authed())->from('/organizations/org-1/members')
            ->patch('/organizations/org-1/operator-grants/g-1', ['reason' => 'novo motivo', 'revision' => 2, 'idempotency_key' => 'grant-patch-003'])
            ->assertSessionHasErrors(['grant' => $message]);
    }

    #[DataProvider('grantProblems')]
    public function test_revoke_explains_each_refusal(int $status, string $code, string $message): void
    {
        Http::fake(['*' => Http::response(['code' => $code], $status)]);

        $this->withSession($this->authed())->from('/organizations/org-1/members')
            ->delete('/organizations/org-1/operator-grants/g-1', ['revision' => 2, 'idempotency_key' => 'grant-del-001'])
            ->assertSessionHasErrors(['grant' => $message]);
    }

    public function test_revocation_sends_the_revision_and_reports_only_what_the_server_confirmed(): void
    {
        Http::fake(['*' => Http::response([...self::GRANT, 'state' => 'revoked', 'revoked_cause' => 'administrator'])]);

        $this->withSession($this->authed())->from('/organizations/org-1/members')
            ->delete('/organizations/org-1/operator-grants/g-1', ['revision' => 2, 'idempotency_key' => 'grant-del-002'])
            ->assertRedirect('/organizations/org-1/members')
            ->assertSessionHas('success', 'Permissão revogada pelo SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'DELETE'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/operator-grants/g-1'
            && $request->hasHeader('If-Match', '"2"') && $request->hasHeader('Idempotency-Key', 'grant-del-002'));
    }

    public function test_revocation_after_a_server_failure_is_uncertain(): void
    {
        Http::fake(['*' => fn () => throw new \RuntimeException('offline')]);

        $this->withSession($this->authed())->from('/organizations/org-1/members')
            ->delete('/organizations/org-1/operator-grants/g-1', ['revision' => 2, 'idempotency_key' => 'grant-del-003'])
            ->assertSessionHasErrors('grant');
        $this->assertStringContainsString('pode ter aplicado', session('errors')->first('grant'));
    }

    public function test_revocation_needs_the_revision_and_a_key(): void
    {
        Http::fake();

        $this->withSession($this->authed())->from('/organizations/org-1/members')
            ->delete('/organizations/org-1/operator-grants/g-1', [])
            ->assertSessionHasErrors(['revision', 'idempotency_key']);

        Http::assertNothingSent();
    }
}

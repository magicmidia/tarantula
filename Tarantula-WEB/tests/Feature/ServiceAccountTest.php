<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * 06-T10 (contas de serviço). O SERVER é falso e responde com valores SENTINELA (nada do mockup, nenhum número da tela é da WEB): o que a
 * tela mostra é o que ele devolve, e a WEB repassa `Idempotency-Key`, `If-Match` e o corpo sem reinterpretar `403`/`409`/`422`/`429`.
 * O ponto central é o token de uso único: cifrado na sessão, entregue como flash uma vez, e ausente de props, log, URL, `Location`,
 * HTML posterior e sessão em claro (varredura com o segredo plantado e controle positivo).
 */
class ServiceAccountTest extends TestCase
{
    private const SECRET = 'tsa_'.'a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4';

    private const TOTP = '482913';

    private const BASE = 'http://127.0.0.1:8080/api/v1/organizations/org-1/service-accounts';

    private function authed(): static
    {
        return $this->withSession(['server_token' => str_repeat('c', 64)]);
    }

    /** @return array<string,mixed> */
    private function account(array $over = []): array
    {
        return $over + [
            'id' => 'acc-417', 'name' => 'Sentinela-Δ-417', 'description' => 'Descrição-sentinela', 'role' => 'operator', 'scopes' => ['sentinel.one', 'sentinel.two'],
            'state' => 'active', 'owner' => ['id' => 'u-9', 'username' => 'dona-sentinela'], 'active_tokens' => 2, 'revision' => 73,
            'created_at_unix_seconds' => 1_800_000_000, 'updated_at_unix_seconds' => 1_800_000_100, 'revoked_at_unix_seconds' => null,
        ];
    }

    /** @return array<string,mixed> */
    private function roles(): array
    {
        $perm = fn (string $id, bool $eligible, string $access = 'allowed'): array => ['id' => $id, 'label' => "Rótulo $id", 'access' => $access, 'audited' => false, 'service_eligible' => $eligible];

        return ['data' => [
            ['id' => 'reader', 'name' => 'Papel-L', 'description' => 'd', 'scope' => 'organization', 'assignable' => true, 'permissions' => [$perm('sentinel.one', true), $perm('sentinel.admin', false)]],
            ['id' => 'operator', 'name' => 'Papel-O', 'description' => 'd', 'scope' => 'organization', 'assignable' => true, 'permissions' => [$perm('sentinel.one', true), $perm('sentinel.two', true, 'grant_required')]],
        ]];
    }

    /**
     * SERVER falso por "MÉTODO caminho" (caminho depois de /api/v1, sem query). Valor: resposta ou closure(Request).
     *
     * @param  array<string,mixed>  $routes
     */
    private function server(array $routes): void
    {
        $defaults = [
            'GET /auth/me' => Http::response(['id' => 'u-1', 'username' => 'admin', 'display_name' => 'Admin', 'is_global_administrator' => false]),
            'GET /roles' => Http::response($this->roles()),
        ];
        $table = $routes + $defaults;
        // Cada chamada começa de um SERVER novo (um segundo Http::fake() só acrescentaria regras depois das primeiras).
        app()->forgetInstance(Factory::class);
        Http::clearResolvedInstance(Factory::class);
        Http::fake(function (Request $request) use ($table) {
            $key = $request->method().' '.substr((string) parse_url($request->url(), PHP_URL_PATH), strlen('/api/v1'));
            $found = $table[$key] ?? null;

            return $found instanceof \Closure ? $found($request) : ($found ?? Http::response(['code' => 'not_stubbed'], 500));
        });
    }

    private const LIST = 'GET /organizations/org-1/service-accounts';

    private const ACC = '/organizations/org-1/service-accounts/acc-417';

    // ---- leitura: o que o SERVER devolve é o que a tela recebe ----

    public function test_the_list_renders_the_sentinels_from_the_server_and_forwards_the_filters(): void
    {
        $this->server([self::LIST => Http::response([
            'data' => [$this->account(['token' => self::SECRET, 'token_hash' => 'x'])], 'next_cursor' => 'cur-2',
        ])]);

        $this->authed()->get('/organizations/org-1/service-accounts?q=abc&state=dormant&cursor=cur-1&limit=999')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('ServiceAccounts/Index')
                ->where('serverState', 'ready')
                ->where('accounts.state', 'ready')
                ->where('accounts.nextCursor', 'cur-2')
                ->where('accounts.data.0.name', 'Sentinela-Δ-417')
                ->where('accounts.data.0.revision', 73)
                ->where('accounts.data.0.active_tokens', 2)
                ->missing('accounts.data.0.token')
                ->missing('accounts.data.0.token_hash')
                ->where('filters', ['q' => 'abc', 'state' => 'dormant'])
                ->where('selected', null));

        // Cursor, filtro e busca seguem ao SERVER; o limite é o da tela (50), não o da URL.
        Http::assertSent(fn (Request $r) => $r->method() === 'GET' && str_starts_with($r->url(), self::BASE.'?')
            && $r->hasHeader('Authorization', 'Bearer '.str_repeat('c', 64))
            && str_contains($r->url(), 'q=abc') && str_contains($r->url(), 'state=dormant') && str_contains($r->url(), 'cursor=cur-1') && str_contains($r->url(), 'limit=50'));
    }

    public function test_the_scope_choices_come_from_the_catalog_the_server_serves(): void
    {
        $this->server([self::LIST => Http::response(['data' => [], 'next_cursor' => null])]);

        $this->authed()->get('/organizations/org-1/service-accounts')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('roles.state', 'ready')
            ->where('roles.data.0.permissions.0.id', 'sentinel.one')
            ->where('roles.data.0.permissions.0.service_eligible', true)
            ->where('roles.data.0.permissions.1.service_eligible', false)
            ->where('roles.data.1.permissions.1.access', 'grant_required'));
    }

    public function test_the_detail_carries_the_tokens_without_any_value(): void
    {
        $token = ['id' => 'tok-1', 'service_account_id' => 'acc-417', 'hint' => 'ab12', 'label' => 'ci', 'state' => 'active', 'created_at_unix_seconds' => 1, 'expires_at_unix_seconds' => 2,
            'last_used_at_unix_seconds' => null, 'revoked_at_unix_seconds' => null];
        $this->server([
            self::LIST => Http::response(['data' => [$this->account()], 'next_cursor' => null]),
            'GET '.self::ACC => Http::response($this->account()),
            'GET '.self::ACC.'/tokens' => Http::response(['data' => [$token + ['token' => self::SECRET]], 'next_cursor' => null]),
        ]);

        $response = $this->authed()->get('/organizations/org-1/service-accounts?account=acc-417')->assertOk();
        $response->assertInertia(fn (Assert $page) => $page
            ->where('selected.state', 'ready')
            ->where('selected.account.revision', 73)
            ->where('selected.tokens.data.0.hint', 'ab12')
            ->missing('selected.tokens.data.0.token'));
        $this->assertStringNotContainsString(self::SECRET, (string) $response->getContent());
    }

    public function test_an_account_that_is_not_in_the_organization_is_missing_not_shown(): void
    {
        $this->server([
            self::LIST => Http::response(['data' => [], 'next_cursor' => null]),
            'GET '.self::ACC => Http::response(['code' => 'not_found'], 404),
            'GET '.self::ACC.'/tokens' => Http::response(['code' => 'not_found'], 404),
        ]);

        $this->authed()->get('/organizations/org-1/service-accounts?account=acc-417')->assertOk()
            ->assertInertia(fn (Assert $page) => $page->where('selected.state', 'missing')->where('selected.account', null));
    }

    public function test_the_server_refusal_reaches_the_screen_as_a_state_not_as_an_empty_list(): void
    {
        // Operador e Leitor: o SERVER responde 403 e a tela mostra "sem permissão" (nunca uma lista vazia).
        $this->server([self::LIST => Http::response(['code' => 'forbidden'], 403)]);
        $this->authed()->get('/organizations/org-1/service-accounts')->assertOk()
            ->assertInertia(fn (Assert $page) => $page->where('accounts.state', 'forbidden')->where('accounts.data', [])->where('serverState', 'ready'));

        $this->server([self::LIST => Http::response(['code' => 'database_unavailable'], 503)]);
        $this->authed()->get('/organizations/org-1/service-accounts')->assertOk()
            ->assertInertia(fn (Assert $page) => $page->where('accounts.state', 'unavailable')->where('serverState', 'unavailable'));

        $this->server([self::LIST => Http::response(['code' => 'not_found'], 404)]);
        $this->authed()->get('/organizations/org-1/service-accounts')->assertNotFound();

        $this->server([self::LIST => Http::response(['code' => 'unauthorized'], 401)]);
        $this->authed()->get('/organizations/org-1/service-accounts')->assertRedirect('/login');
    }

    // ---- criar, reduzir, adotar, revogar: repasse sem reinterpretar ----

    public function test_creating_forwards_the_body_and_the_idempotency_key_untouched(): void
    {
        $this->server(['POST /organizations/org-1/service-accounts' => Http::response($this->account(), 201)]);

        $this->authed()->post('/organizations/org-1/service-accounts', [
            'name' => 'Sentinela', 'description' => null, 'role' => 'reader', 'scopes' => ['sentinel.one'], 'idempotency_key' => 'create-key-0001',
        ])->assertRedirect('/organizations/org-1/service-accounts?account=acc-417')->assertSessionHas('success');

        Http::assertSent(fn (Request $r) => $r->method() === 'POST' && $r->url() === self::BASE && $r->hasHeader('Idempotency-Key', 'create-key-0001')
            && $r->data() === ['name' => 'Sentinela', 'description' => null, 'role' => 'reader', 'scopes' => ['sentinel.one']]);
    }

    public function test_server_refusals_of_a_creation_reach_the_form_without_reinterpretation(): void
    {
        $body = ['name' => 'Sentinela', 'description' => null, 'role' => 'operator', 'scopes' => ['sentinel.two'], 'idempotency_key' => 'create-key-0001'];
        $cases = [
            ['scope_exceeds_owner', 422, [], 'scopes', 'permissão de operação'],
            ['scope_exceeds_role', 422, [], 'scopes', 'papel da conta'],
            ['service_account_name_exists', 409, [], 'name', 'este nome'],
            ['service_account_limit_reached', 409, ['limit' => 77], 'account', '77'],
            ['membership_required', 403, [], 'account', 'vínculo de administrador'],
        ];
        foreach ($cases as [$code, $status, $extra, $field, $text]) {
            $this->server(['POST /organizations/org-1/service-accounts' => Http::response(['code' => $code] + $extra, $status)]);
            $this->authed()->post('/organizations/org-1/service-accounts', $body)->assertSessionHasErrors($field);
            $this->assertStringContainsString($text, session('errors')->first($field), $code);
        }

        $this->server(['POST /organizations/org-1/service-accounts' => Http::response(['code' => 'invalid_request', 'errors' => ['name' => 'too_long', 'scopes' => 'too_many']], 400)]);
        $this->authed()->post('/organizations/org-1/service-accounts', $body)->assertSessionHasErrors(['name', 'scopes']);
    }

    public function test_narrowing_adopting_and_revoking_forward_the_revision_as_if_match(): void
    {
        $this->server([
            'PATCH '.self::ACC => Http::response($this->account()),
            'DELETE '.self::ACC => Http::response($this->account(['state' => 'revoked'])),
            'POST '.self::ACC.'/adopt' => Http::response($this->account()),
            'DELETE '.self::ACC.'/tokens/tok-1' => Http::response(['id' => 'tok-1']),
        ]);

        $this->authed()->patch(self::ACC, ['revision' => 73, 'scopes' => ['sentinel.one'], 'idempotency_key' => 'narrow-key-0001'])->assertSessionHasNoErrors();
        $this->authed()->post(self::ACC.'/adopt', ['revision' => 73, 'totp_code' => self::TOTP, 'idempotency_key' => 'adopt-key-0001'])->assertSessionHasNoErrors();
        $this->authed()->delete(self::ACC, ['revision' => 73])->assertSessionHasNoErrors();
        $this->authed()->delete(self::ACC.'/tokens/tok-1')->assertSessionHasNoErrors();

        Http::assertSent(fn (Request $r) => $r->method() === 'PATCH' && $r->hasHeader('If-Match', '"73"') && $r->hasHeader('Idempotency-Key', 'narrow-key-0001') && $r->data() === ['scopes' => ['sentinel.one']]);
        Http::assertSent(fn (Request $r) => $r->method() === 'POST' && str_ends_with($r->url(), '/adopt') && $r->hasHeader('If-Match', '"73"') && $r->hasHeader('Idempotency-Key', 'adopt-key-0001') && $r->data() === ['totp_code' => self::TOTP]);
        Http::assertSent(fn (Request $r) => $r->method() === 'DELETE' && str_ends_with($r->url(), 'acc-417') && $r->hasHeader('If-Match', '"73"'));
        Http::assertSent(fn (Request $r) => $r->method() === 'DELETE' && str_ends_with($r->url(), '/tokens/tok-1'));
    }

    public function test_a_stale_revision_and_widening_are_shown_as_the_server_said(): void
    {
        $this->server(['PATCH '.self::ACC => Http::response(['code' => 'precondition_failed'], 412)]);
        $this->authed()->patch(self::ACC, ['revision' => 1, 'scopes' => ['sentinel.one'], 'idempotency_key' => 'narrow-key-0002'])->assertSessionHasErrors('account');
        $this->assertStringContainsString('mudou desde a leitura', session('errors')->first('account'));

        $this->server(['PATCH '.self::ACC => Http::response(['code' => 'scope_not_narrower'], 422)]);
        $this->authed()->patch(self::ACC, ['revision' => 73, 'scopes' => ['sentinel.one', 'sentinel.x'], 'idempotency_key' => 'narrow-key-0003'])->assertSessionHasErrors('scopes');
        $this->assertStringContainsString('só podem diminuir', session('errors')->first('scopes'));
    }

    // ---- o token de uso único ----

    private function issue(array $over = [])
    {
        return $this->authed()->post(self::ACC.'/tokens', $over + ['label' => 'ci', 'expires_in_seconds' => 86_400, 'totp_code' => self::TOTP, 'idempotency_key' => 'issue-key-0001']);
    }

    private function issued(?string $token = self::SECRET, int $status = 201): array
    {
        return ['POST '.self::ACC.'/tokens' => Http::response([
            'id' => 'tok-1', 'service_account_id' => 'acc-417', 'hint' => 'c3d4', 'label' => 'ci', 'state' => 'active', 'created_at_unix_seconds' => 1,
            'expires_at_unix_seconds' => 2, 'last_used_at_unix_seconds' => null, 'revoked_at_unix_seconds' => null, 'token' => $token,
        ], $status, ['Cache-Control' => 'no-store'])];
    }

    /** @return list<string> */
    private function capturedLogs(): array
    {
        return $this->logs;
    }

    /** @var list<string> */
    private array $logs = [];

    private function captureLogs(): void
    {
        $this->logs = [];
        Log::listen(function (MessageLogged $event): void {
            $this->logs[] = $event->message.json_encode($event->context);
        });
    }

    /** A varredura: o segredo aparece em algum destes textos? */
    private function leaks(string $secret, array $haystacks): bool
    {
        foreach ($haystacks as $text) {
            if (str_contains((string) $text, $secret)) {
                return true;
            }
        }

        return false;
    }

    public function test_the_issue_sends_the_code_once_and_keeps_only_the_encrypted_secret_in_the_session(): void
    {
        $this->server($this->issued());
        $this->captureLogs();

        $response = $this->issue()->assertRedirect('/organizations/org-1/service-accounts?account=acc-417');

        $encrypted = session('issuedServiceToken');
        $this->assertNotSame(self::SECRET, $encrypted);
        $this->assertSame(self::SECRET, Crypt::decryptString($encrypted));
        $this->assertStringNotContainsString(self::SECRET, (string) $response->headers->get('Location'));
        $this->assertFalse($this->leaks(self::SECRET, [serialize(session()->all()), $response->getContent(), ...$this->capturedLogs()]), 'o segredo vazou em claro');
        // O código TOTP e a chave seguem ao SERVER na requisição; nada disso fica na sessão.
        Http::assertSent(fn (Request $r) => $r->method() === 'POST' && $r->url() === self::BASE.'/acc-417/tokens' && $r->hasHeader('Idempotency-Key', 'issue-key-0001')
            && $r->data() === ['totp_code' => self::TOTP, 'label' => 'ci', 'expires_in_seconds' => 86_400]);
        $this->assertFalse($this->leaks(self::TOTP, [serialize(session()->all()), ...$this->capturedLogs()]), 'o código TOTP foi guardado');
    }

    public function test_the_value_is_shown_once_and_the_second_reading_does_not_bring_it_back(): void
    {
        $this->server($this->issued() + [
            self::LIST => Http::response(['data' => [$this->account()], 'next_cursor' => null]),
            'GET '.self::ACC => Http::response($this->account()),
            'GET '.self::ACC.'/tokens' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);
        $this->captureLogs();
        $this->issue();

        $first = $this->get('/organizations/org-1/service-accounts?account=acc-417');
        $first->assertOk()->assertInertia(fn (Assert $page) => $page->missing('issuedServiceToken')->hasFlash('issuedServiceToken', self::SECRET));
        // Controle positivo: no instante do flash a mesma varredura ACHA o segredo (senão as asserções abaixo passariam sem provar nada).
        $this->assertTrue($this->leaks(self::SECRET, [$first->getContent()]), 'controle positivo: a varredura deveria achar o segredo no flash');
        $this->assertStringContainsString('no-store', (string) $first->headers->get('Cache-Control'));

        $second = $this->get('/organizations/org-1/service-accounts?account=acc-417');
        $second->assertOk()->assertInertia(fn (Assert $page) => $page->missing('issuedServiceToken')->missingFlash('issuedServiceToken'));
        $this->assertFalse($this->leaks(self::SECRET, [$second->getContent(), serialize(session()->all()), ...$this->capturedLogs()]), 'o segredo reapareceu depois do flash');
        $this->assertNull(session('issuedServiceToken'));
        $this->assertStringContainsString('no-store', (string) $second->headers->get('Cache-Control'));
    }

    public function test_the_log_scan_finds_a_planted_secret_so_its_silence_means_something(): void
    {
        $this->captureLogs();
        Log::info('plantado '.self::SECRET);

        $this->assertTrue($this->leaks(self::SECRET, $this->capturedLogs()));
    }

    public function test_a_replay_of_the_same_request_does_not_bring_the_value_back(): void
    {
        // Replay da mesma chave: o SERVER devolve 200 com token nulo; a WEB não inventa nem reapresenta valor.
        $this->server($this->issued(null, 200));

        $this->issue()->assertRedirect('/organizations/org-1/service-accounts?account=acc-417')->assertSessionMissing('issuedServiceToken')->assertSessionHas('success');
        $this->assertStringContainsString('não pode ser exibido de novo', session('success'));
    }

    public function test_only_the_201_that_issues_may_carry_a_value_a_200_with_one_is_not_shown(): void
    {
        // Contrato: o replay é 200 com token nulo. Um 200 que traga valor foge do contrato e a WEB falha fechada: não o guarda nem o mostra.
        $this->server($this->issued(self::SECRET, 200));

        $response = $this->issue()->assertSessionMissing('issuedServiceToken');
        $this->assertFalse($this->leaks(self::SECRET, [serialize(session()->all()), $response->getContent(), (string) $response->headers->get('Location')]));
    }

    public function test_a_created_token_with_an_invalid_value_is_not_stored_or_echoed(): void
    {
        $broken = 'tsa_'.str_repeat('Z', 64);
        $this->server($this->issued($broken));

        $response = $this->issue()->assertSessionMissing('issuedServiceToken')->assertSessionHasErrors('token');
        $this->assertFalse($this->leaks($broken, [serialize(session()->all()), $response->getContent()]));
        $this->assertStringContainsString('Revogue o token', session('errors')->first('token'));
    }

    public function test_the_totp_failures_of_the_server_are_shown_and_the_wait_is_the_servers(): void
    {
        $this->server(['POST '.self::ACC.'/tokens' => Http::response(['code' => 'reauthentication_failed'], 403)]);
        $this->issue()->assertSessionHasErrors('totp_code');
        $this->assertStringContainsString('errado', session('errors')->first('totp_code'));

        $this->server(['POST '.self::ACC.'/tokens' => Http::response(['code' => 'reauthentication_locked'], 429, ['Retry-After' => '900'])]);
        $this->issue()->assertSessionHasErrors('totp_code');
        $this->assertStringContainsString('bloqueada', session('errors')->first('totp_code'));
        $this->assertStringContainsString('15 min', session('errors')->first('totp_code'));

        $this->server(['POST '.self::ACC.'/tokens' => Http::response(['code' => 'reauthentication_locked'], 429, ['Retry-After' => '45'])]);
        $this->issue()->assertSessionHasErrors('totp_code');
        $this->assertStringContainsString('45 s', session('errors')->first('totp_code'));
        $this->assertFalse($this->leaks(self::TOTP, [serialize(session()->all())]), 'o código digitado não pode ficar na sessão');
    }

    public function test_limits_and_ownership_of_the_server_are_shown_with_its_numbers(): void
    {
        $this->server(['POST '.self::ACC.'/tokens' => Http::response(['code' => 'token_limit_reached', 'limit' => 2], 409)]);
        $this->issue()->assertSessionHasErrors('token');
        $this->assertStringContainsString('2 tokens ativos', session('errors')->first('token'));

        $this->server(['POST '.self::ACC.'/tokens' => Http::response(['code' => 'service_account_owner_required'], 403)]);
        $this->issue()->assertSessionHasErrors('token');
        $this->assertStringContainsString('dona da conta', session('errors')->first('token'));

        $this->server(['POST '.self::ACC.'/tokens' => Http::response(['code' => 'issuance_rate_limited'], 429, ['Retry-After' => '3600'])]);
        $this->issue()->assertSessionHasErrors('token');
        $this->assertStringContainsString('60 min', session('errors')->first('token'));
    }

    public function test_a_timeout_after_sending_says_the_result_is_uncertain_and_stores_nothing(): void
    {
        Http::fake(['*' => fn () => throw new ConnectionException('cURL error 28: Operation timed out')]);

        $this->issue()->assertSessionHasErrors('token')->assertSessionMissing('issuedServiceToken');
        $this->assertStringContainsString('Não foi possível confirmar o resultado', session('errors')->first('token'));
    }

    public function test_invalid_input_never_reaches_the_server(): void
    {
        Http::fake();

        $this->issue(['totp_code' => '12ab56'])->assertSessionHasErrors('totp_code');
        $this->issue(['idempotency_key' => ''])->assertSessionHasErrors('idempotency_key');
        $this->authed()->post('/organizations/org-1/service-accounts', ['name' => 'x', 'role' => 'reader', 'scopes' => [], 'idempotency_key' => 'create-key-0001'])->assertSessionHasErrors('scopes');
        $this->authed()->post('/organizations/org-1/service-accounts', ['name' => 'x', 'role' => 'reader', 'scopes' => ['../x'], 'idempotency_key' => 'create-key-0001'])->assertSessionHasErrors('scopes.0');
        $this->authed()->delete('/organizations/org-1/service-accounts/..%2F..')->assertNotFound();

        Http::assertNothingSent();
    }

    public function test_a_session_that_the_server_no_longer_knows_ends_the_web_session(): void
    {
        $this->server(['POST '.self::ACC.'/tokens' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->issue()->assertRedirect('/login');
    }

    public function test_without_a_server_session_nothing_is_reachable(): void
    {
        Http::fake();

        $this->get('/organizations/org-1/service-accounts')->assertRedirect();
        $this->post(self::ACC.'/tokens', ['totp_code' => self::TOTP, 'idempotency_key' => 'issue-key-0001'])->assertRedirect();

        Http::assertNothingSent();
    }

    // ---- a WEB não decide ----

    public function test_no_capability_or_eligibility_rule_lives_in_php_or_vue(): void
    {
        $files = array_merge(
            [app_path('Http/Controllers/ServiceAccountController.php'), resource_path('js/lib/serviceAccounts.ts')],
            glob(resource_path('js/Pages/ServiceAccounts/*.vue')),
            glob(base_path('lang/*/*.php')) ?: [],
        );
        $capabilities = ['asset.read', 'asset.create', 'asset.update', 'asset.delete', 'site.read', 'agent.read', 'collection.run', 'change.apply', 'change.manage', 'alert.acknowledge',
            'terminal.open', 'discovery.run', 'artifact.read_raw', 'notification.read', 'automation.manage', 'service_account.read', 'service_account.manage', 'agent_log.read', 'topology.read'];
        foreach ($files as $file) {
            $source = (string) file_get_contents($file);
            foreach ($capabilities as $capability) {
                $this->assertStringNotContainsString($capability, $source, basename($file)." repete a capacidade `$capability`: a escolha vem de GET /roles (service_eligible)");
            }
        }
    }

    public function test_the_controller_never_logs_or_reports(): void
    {
        $source = (string) file_get_contents(app_path('Http/Controllers/ServiceAccountController.php'));
        foreach (['Log::', 'logger(', 'report(', 'error_log', 'dd(', 'dump(', 'var_dump', 'print_r', 'Storage::', 'DB::', 'cookie('] as $needle) {
            $this->assertStringNotContainsString($needle, $source, "o controlador não pode usar `$needle` perto do segredo");
        }
    }
}

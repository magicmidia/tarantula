<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Credenciais (03-T9) sobre a API REAL (admin.openapi.yaml): perfis, rotação do segredo e vínculos por dispositivo. ServerApi falso
 * por chamada. O que se prova aqui é o que a WEB envia, mostra e repassa, e sobretudo que o SEGREDO é somente-escrita: segue ao
 * SERVER no corpo, nunca volta em prop, sessão, flash nem entrada antiga do formulário.
 */
class V4CredentialsTest extends TestCase
{
    private const TOKEN = 'v4-credentials-token-0123456789abcdef0123456789abcdef0123456789abcdef01';

    private const BASE = 'http://127.0.0.1:8080/api/v1/organizations/org-1';

    private const SECRET = 'S3gredo-Muito-Unico-Ñ ';

    private function credential(array $override = []): array
    {
        return $override + ['id' => 'cred-a', 'organization_id' => 'org-1', 'name' => 'ssh-core', 'type' => 'ssh_password', 'description' => null, 'username' => 'netops',
            'expires_at_unix_seconds' => null, 'state' => 'active', 'revision' => 2, 'secret_revision' => 1, 'created_at_unix_seconds' => 1_777_000_000, 'updated_at_unix_seconds' => 1_777_000_100];
    }

    /** Troca o ServerApi falso (um teste pode simular mais de um cenário em sequência; o primeiro stub vence se não for trocado). */
    private function fake(array|callable $stubs): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake($stubs);
    }

    private function authed()
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN]);
    }

    private function inertia(string $method, string $uri, array $payload)
    {
        return $this->authed()->json($method, $uri, $payload, ['X-Inertia' => 'true', 'X-Requested-With' => 'XMLHttpRequest', 'Accept' => 'text/html, application/xhtml+xml']);
    }

    /** @return array<string,string> */
    private function errors(): array
    {
        $bag = session('errors');
        $messages = is_array($bag) ? $bag['default']['messages'] : $bag->getBag('default')->toArray();

        return array_map(fn (array $list): string => $list[0], $messages);
    }

    private function page(array $data, ?string $next = null)
    {
        return Http::response(['data' => $data, 'next_cursor' => $next]);
    }

    // ---------------------------------------------------------------- lista

    public function test_the_list_shows_metadata_only_and_no_member_that_could_hold_a_secret(): void
    {
        $this->fake(['*/organizations/org-1/credentials*' => $this->page([$this->credential(), $this->credential(['id' => 'cred-b', 'name' => 'snmp-ro', 'type' => 'snmp_v2c', 'username' => null, 'state' => 'expired', 'expires_at_unix_seconds' => 1_777_100_000])])]);

        $this->authed()->get('/organizations/org-1/credentials?q=ssh')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Credentials/Index')->where('state', 'ready')->where('credentials.0.name', 'ssh-core')->where('credentials.1.state', 'expired')
            ->where('truncated', false)->where('filters.q', 'ssh')->where('assetMatches.state', 'idle'));

        Http::assertSent(fn ($request) => $request->url() === self::BASE.'/credentials?limit=100&q=ssh');
        $html = $this->authed()->get('/organizations/org-1/credentials')->getContent();
        // `secret_revision` (um inteiro) é metadado; o que não pode existir é um membro que guarde o valor do segredo.
        $this->authed()->get('/organizations/org-1/credentials')->assertInertia(fn (Assert $page) => $page
            ->where('credentials.0.secret_revision', 1)->missing('credentials.0.secret')->missing('credentials.0.password')->missing('credentials.1.secret'));
        $this->assertStringNotContainsString(self::TOKEN, (string) $html);
    }

    public function test_a_reader_or_operator_gets_the_forbidden_state_and_no_names(): void
    {
        $this->fake(['*/organizations/org-1/credentials*' => Http::response(['code' => 'forbidden'], 403)]);

        $this->authed()->get('/organizations/org-1/credentials')->assertOk()->assertInertia(fn (Assert $page) => $page->where('state', 'forbidden')->where('credentials', []));
    }

    public function test_the_server_down_or_failing_is_unavailable_never_an_empty_list(): void
    {
        $this->fake(['*/organizations/org-1/credentials*' => Http::response(['code' => 'unavailable'], 503)]);
        $this->authed()->get('/organizations/org-1/credentials')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable')->where('credentials', []));

        $this->fake(fn () => throw new ConnectionException('down'));
        $this->authed()->get('/organizations/org-1/credentials')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable'));
    }

    public function test_an_unknown_organization_is_a_404_and_an_expired_session_goes_to_login(): void
    {
        $this->fake(['*/organizations/org-1/credentials*' => Http::response(['code' => 'not_found'], 404)]);
        $this->authed()->get('/organizations/org-1/credentials')->assertNotFound();

        $this->fake(['*/organizations/org-1/credentials*' => Http::response(['code' => 'unauthorized'], 401)]);
        $this->authed()->get('/organizations/org-1/credentials')->assertRedirect('/login');
    }

    public function test_pages_are_followed_up_to_the_declared_ceiling_and_truncation_is_announced(): void
    {
        $this->fake(['*/organizations/org-1/credentials*' => Http::response(['data' => [$this->credential()], 'next_cursor' => 'more'])]);

        $this->authed()->get('/organizations/org-1/credentials')->assertInertia(fn (Assert $page) => $page->has('credentials', 5)->where('truncated', true));
        Http::assertSentCount(5);
    }

    public function test_the_asset_search_lists_only_ids_and_labels(): void
    {
        $this->fake([
            '*/organizations/org-1/credentials*' => $this->page([]),
            '*/organizations/org-1/assets*' => $this->page([['id' => 'asset-1', 'hostname' => 'core-sw', 'display_name' => 'Core', 'management_ip' => '192.0.2.1', 'custom_fields' => ['senha' => 'x']]]),
        ]);

        $this->authed()->get('/organizations/org-1/credentials?asset_q=core')->assertInertia(fn (Assert $page) => $page
            ->where('assetMatches.state', 'ready')->where('assetMatches.data', [['id' => 'asset-1', 'hostname' => 'core-sw', 'display_name' => 'Core', 'management_ip' => '192.0.2.1']]));
        Http::assertSent(fn ($request) => $request->url() === self::BASE.'/assets?limit=10&q=core');
    }

    // ---------------------------------------------------------------- criar

    public function test_create_forwards_the_secret_as_typed_and_never_keeps_it_anywhere_on_the_web_side(): void
    {
        $this->fake(['*/organizations/org-1/credentials' => Http::response($this->credential(), 201)]);

        $response = $this->inertia('POST', '/organizations/org-1/credentials', [
            'name' => 'ssh-core', 'type' => 'ssh_password', 'description' => '', 'username' => 'netops', 'expires_at_unix_seconds' => 1_800_000_000,
            'secret' => ['password' => self::SECRET], 'idempotency_key' => 'cred-key-0001',
        ]);

        $response->assertRedirect()->assertSessionHas('success');
        Http::assertSent(fn ($request) => $request->method() === 'POST' && $request->url() === self::BASE.'/credentials' && $request->hasHeader('Idempotency-Key', 'cred-key-0001')
            && $request->data() === ['name' => 'ssh-core', 'type' => 'ssh_password', 'purpose' => 'asset', 'description' => null, 'username' => 'netops', 'expires_at_unix_seconds' => 1_800_000_000, 'secret' => ['password' => self::SECRET]]);
        $this->assertStringNotContainsString(self::SECRET, json_encode(session()->all(), JSON_THROW_ON_ERROR));
    }

    public function test_a_rejected_create_never_returns_the_secret_to_the_form_or_the_session(): void
    {
        Http::fake();

        // Falha de validação local (sem nome): o redirecionamento não pode levar a entrada antiga com o segredo.
        $this->inertia('POST', '/organizations/org-1/credentials', ['name' => '', 'type' => 'ssh_password', 'secret' => ['password' => self::SECRET], 'idempotency_key' => 'cred-key-0001'])
            ->assertSessionHasErrors('name');

        $this->assertSame([], array_filter(session()->getOldInput()));
        $this->assertStringNotContainsString(self::SECRET, json_encode(session()->all(), JSON_THROW_ON_ERROR));
        Http::assertNothingSent();
    }

    public function test_an_empty_secret_object_is_sent_as_an_object_not_a_list(): void
    {
        $this->fake(['*/organizations/org-1/credentials' => Http::response($this->credential(['type' => 'snmp_v3']), 201)]);

        $this->inertia('POST', '/organizations/org-1/credentials', ['name' => 'snmp3', 'type' => 'snmp_v3', 'username' => 'leitor', 'secret' => [], 'idempotency_key' => 'cred-key-0001'])->assertRedirect();

        Http::assertSent(fn ($request) => str_contains($request->body(), '"secret":{}'));
    }

    public function test_an_unknown_secret_member_never_reaches_the_server(): void
    {
        Http::fake();

        $this->inertia('POST', '/organizations/org-1/credentials', ['name' => 'x', 'type' => 'ssh_password', 'secret' => ['senha' => self::SECRET], 'idempotency_key' => 'cred-key-0001'])->assertSessionHasErrors('secret');

        Http::assertNothingSent();
        $this->assertStringNotContainsString(self::SECRET, json_encode(session()->all(), JSON_THROW_ON_ERROR));
    }

    public function test_field_errors_of_the_secret_members_land_on_the_matching_form_fields(): void
    {
        $this->fake(['*' => Http::response(['code' => 'invalid_request', 'errors' => ['secret.password' => 'required', 'username' => 'not_allowed', 'name' => 'too_long', 'secret.priv_password' => 'requires_auth_password', 'novo' => 'invalid_value']], 400)]);

        $this->inertia('POST', '/organizations/org-1/credentials', ['name' => 'x', 'type' => 'ssh_password', 'secret' => ['password' => 'a'], 'idempotency_key' => 'cred-key-0001'])->assertRedirect();

        $errors = $this->errors();
        $this->assertStringContainsString('obrigatório', $errors['secret_password']);
        $this->assertStringContainsString('não usa este campo', $errors['username']);
        $this->assertStringContainsString('longo demais', $errors['name']);
        $this->assertStringContainsString('autenticação', $errors['secret_priv_password']);
        $this->assertStringContainsString('O SERVER recusou: novo', $errors['credential']);
    }

    /** @return array<string,array{0:int,1:array,2:string,3:string}> */
    public static function createFailures(): array
    {
        return [
            'nome repetido' => [409, ['code' => 'credential_name_exists'], 'name', 'Já existe um perfil'],
            'chave reutilizada' => [409, ['code' => 'idempotency_conflict'], 'credential', 'chave de operação'],
            'sem permissão' => [403, ['code' => 'forbidden'], 'credential', 'Só administradores'],
            'organização inexistente' => [404, ['code' => 'not_found'], 'credential', 'não encontrado'],
            'grande demais' => [413, ['code' => 'payload_too_large'], 'credential', 'grande demais'],
            'sem chave de cifra (503 definitivo)' => [503, ['code' => 'credential_encryption_unavailable'], 'credential', 'nada foi gravado'],
            'falha do SERVER (503 incerto)' => [503, ['code' => 'unavailable'], 'credential', 'Não foi possível confirmar o resultado'],
        ];
    }

    #[DataProvider('createFailures')]
    public function test_create_failures_are_clear_and_a_5xx_is_uncertain_unless_the_server_names_a_definite_refusal(int $status, array $body, string $key, string $contains): void
    {
        $this->fake(['*' => Http::response($body, $status)]);

        $this->inertia('POST', '/organizations/org-1/credentials', ['name' => 'x', 'type' => 'ssh_password', 'secret' => ['password' => self::SECRET], 'idempotency_key' => 'cred-key-0001'])->assertRedirect();

        $this->assertStringContainsString($contains, $this->errors()[$key]);
        $this->assertStringNotContainsString(self::SECRET, json_encode(session()->all(), JSON_THROW_ON_ERROR));
    }

    public function test_a_transport_failure_on_create_is_an_uncertain_result(): void
    {
        $this->fake(fn () => throw new ConnectionException('down'));

        $this->inertia('POST', '/organizations/org-1/credentials', ['name' => 'x', 'type' => 'ssh_password', 'secret' => ['password' => 'a'], 'idempotency_key' => 'cred-key-0001'])->assertRedirect();

        $this->assertStringContainsString('Não foi possível confirmar o resultado', $this->errors()['credential']);
    }

    public function test_a_401_on_create_ends_the_web_session(): void
    {
        $this->fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->inertia('POST', '/organizations/org-1/credentials', ['name' => 'x', 'type' => 'ssh_password', 'secret' => ['password' => 'a'], 'idempotency_key' => 'cred-key-0001'])->assertRedirect('/login');
    }

    // ---------------------------------------------------------------- editar, rotacionar, excluir

    public function test_edit_sends_only_what_changed_with_if_match_and_clear_fields(): void
    {
        $this->fake(['*/credentials/cred-a' => Http::response($this->credential(['revision' => 3]))]);

        $this->inertia('PATCH', '/organizations/org-1/credentials/cred-a', ['name' => 'ssh-core2', 'clear_fields' => ['description', 'expires_at_unix_seconds'], 'revision' => 2, 'idempotency_key' => 'cred-key-0002'])->assertRedirect();

        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->url() === self::BASE.'/credentials/cred-a' && $request->hasHeader('If-Match', '"2"')
            && $request->hasHeader('Idempotency-Key', 'cred-key-0002') && $request->data() === ['name' => 'ssh-core2', 'clear_fields' => ['description', 'expires_at_unix_seconds']]);
    }

    public function test_edit_with_nothing_to_change_never_reaches_the_server(): void
    {
        Http::fake();

        $this->inertia('PATCH', '/organizations/org-1/credentials/cred-a', ['revision' => 2, 'idempotency_key' => 'cred-key-0002'])->assertRedirect();

        $this->assertStringContainsString('Nenhuma alteração', $this->errors()['credential']);
        Http::assertNothingSent();
    }

    public function test_edit_cannot_clear_a_field_outside_the_api_list(): void
    {
        Http::fake();

        $this->inertia('PATCH', '/organizations/org-1/credentials/cred-a', ['clear_fields' => ['secret'], 'revision' => 2, 'idempotency_key' => 'cred-key-0002'])->assertSessionHasErrors('clear_fields.0');

        Http::assertNothingSent();
    }

    public function test_a_stale_revision_on_edit_is_reported_under_revision_so_the_screen_reloads_the_record(): void
    {
        $this->fake(['*' => Http::response(['code' => 'revision_conflict'], 412)]);

        $this->inertia('PATCH', '/organizations/org-1/credentials/cred-a', ['name' => 'novo', 'revision' => 1, 'idempotency_key' => 'cred-key-0002'])->assertRedirect();

        $this->assertStringContainsString('mudou desde a leitura', $this->errors()['revision']);
    }

    public function test_rotation_replaces_the_secret_with_if_match_and_never_echoes_old_or_new_value(): void
    {
        $this->fake(['*/credentials/cred-a/secret' => Http::response($this->credential(['revision' => 3, 'secret_revision' => 2]))]);

        $this->inertia('PUT', '/organizations/org-1/credentials/cred-a/secret', ['secret' => ['password' => self::SECRET], 'revision' => 2, 'idempotency_key' => 'cred-key-0003'])
            ->assertRedirect()->assertSessionHas('success', fn (string $text): bool => str_contains($text, 'revisão 2 do segredo'));

        Http::assertSent(fn ($request) => $request->method() === 'PUT' && $request->url() === self::BASE.'/credentials/cred-a/secret' && $request->hasHeader('If-Match', '"2"')
            && $request->data() === ['secret' => ['password' => self::SECRET]]);
        $this->assertStringNotContainsString(self::SECRET, json_encode(session()->all(), JSON_THROW_ON_ERROR));
    }

    public function test_a_rejected_rotation_keeps_the_old_secret_message_and_leaks_nothing(): void
    {
        $this->fake(['*' => Http::response(['code' => 'credential_encryption_unavailable'], 503)]);

        $this->inertia('PUT', '/organizations/org-1/credentials/cred-a/secret', ['secret' => ['password' => self::SECRET], 'revision' => 2, 'idempotency_key' => 'cred-key-0003'])->assertRedirect();

        $this->assertStringContainsString('segredo antigo continua valendo', $this->errors()['credential']);
        $this->assertStringNotContainsString(self::SECRET, json_encode(session()->all(), JSON_THROW_ON_ERROR));
    }

    public function test_delete_sends_if_match_and_reports_the_impact_the_server_counted(): void
    {
        $this->fake(['*/credentials/cred-a' => Http::response(['code' => 'credential_in_use', 'linked_assets' => 3, 'deleted_linked_assets' => 1], 409)]);

        $this->inertia('DELETE', '/organizations/org-1/credentials/cred-a', ['revision' => 2, 'idempotency_key' => 'cred-key-0004'])->assertRedirect();

        $this->assertStringContainsString('vinculado a 3 dispositivos', $this->errors()['credential']);
        $this->assertStringContainsString('1 já excluído', $this->errors()['credential']);
        Http::assertSent(fn ($request) => $request->method() === 'DELETE' && $request->hasHeader('If-Match', '"2"'));
    }

    public function test_delete_succeeds_and_a_malformed_impact_never_invents_numbers(): void
    {
        $this->fake(['*/credentials/cred-a' => Http::response($this->credential())]);
        $this->inertia('DELETE', '/organizations/org-1/credentials/cred-a', ['revision' => 2, 'idempotency_key' => 'cred-key-0004'])->assertRedirect()->assertSessionHas('success');

        $this->fake(['*/credentials/cred-a' => Http::response(['code' => 'credential_in_use', 'linked_assets' => 'muitos'], 409)]);
        $this->inertia('DELETE', '/organizations/org-1/credentials/cred-a', ['revision' => 2, 'idempotency_key' => 'cred-key-0004'])->assertRedirect();
        $this->assertStringContainsString('ainda está vinculado a dispositivos', $this->errors()['credential']);
    }

    public function test_route_ids_that_could_rewrite_the_server_path_are_not_accepted(): void
    {
        Http::fake();

        $this->authed()->get('/organizations/org-1/credentials/../x')->assertNotFound();
        $this->inertia('DELETE', '/organizations/org-1/credentials/..', ['revision' => 2, 'idempotency_key' => 'cred-key-0004'])->assertStatus(404);
        Http::assertNothingSent();
    }

    // ---------------------------------------------------------------- vínculos por dispositivo

    private function link(array $override = []): array
    {
        return $override + ['asset_id' => 'asset-1', 'credential_id' => 'cred-a', 'priority' => 1, 'revision' => 1, 'name' => 'ssh-core', 'type' => 'ssh_password', 'state' => 'active', 'expires_at_unix_seconds' => null];
    }

    public function test_the_links_page_lists_the_order_of_attempts_and_the_profiles_that_can_still_be_linked(): void
    {
        $this->fake([
            '*/assets/asset-1/credentials' => Http::response(['data' => [$this->link()]]),
            '*/assets/asset-1' => Http::response(['id' => 'asset-1', 'hostname' => 'core-sw', 'display_name' => 'Core']),
            '*/organizations/org-1/credentials*' => $this->page([$this->credential(), $this->credential(['id' => 'cred-b', 'name' => 'outro'])]),
        ]);

        $this->authed()->get('/organizations/org-1/assets/asset-1/credentials')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Credentials/AssetLinks')->where('state', 'ready')->where('asset.hostname', 'core-sw')->where('asset.gone', false)
            ->where('links.0.priority', 1)->has('options', 2)->where('optionsState', 'ready'));
    }

    public function test_a_deleted_asset_still_lists_its_links_so_the_profiles_can_be_freed(): void
    {
        $this->fake([
            '*/assets/asset-1/credentials' => Http::response(['data' => [$this->link()]]),
            '*/assets/asset-1' => Http::response(['code' => 'not_found'], 404),
            '*/organizations/org-1/credentials*' => $this->page([]),
        ]);

        $this->authed()->get('/organizations/org-1/assets/asset-1/credentials')->assertInertia(fn (Assert $page) => $page
            ->where('state', 'ready')->where('asset.gone', true)->where('asset.hostname', null)->has('links', 1));
    }

    public function test_the_links_page_states_forbidden_unavailable_404_and_expired(): void
    {
        $this->fake(['*/assets/asset-1/credentials' => Http::response(['code' => 'forbidden'], 403), '*/assets/asset-1' => Http::response([], 200)]);
        $this->authed()->get('/organizations/org-1/assets/asset-1/credentials')->assertInertia(fn (Assert $page) => $page->where('state', 'forbidden')->where('links', []));

        $this->fake(['*/assets/asset-1/credentials' => Http::response(['code' => 'unavailable'], 503), '*/assets/asset-1' => Http::response([], 200)]);
        $this->authed()->get('/organizations/org-1/assets/asset-1/credentials')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable'));

        $this->fake(['*/assets/asset-1/credentials' => Http::response(['code' => 'not_found'], 404), '*/assets/asset-1' => Http::response([], 404)]);
        $this->authed()->get('/organizations/org-1/assets/asset-1/credentials')->assertNotFound();

        $this->fake(['*/assets/asset-1/credentials' => Http::response([], 401), '*/assets/asset-1' => Http::response([], 401)]);
        $this->authed()->get('/organizations/org-1/assets/asset-1/credentials')->assertRedirect('/login');
    }

    public function test_link_update_and_unlink_forward_priority_and_if_match(): void
    {
        $this->fake(['*' => Http::response($this->link(['priority' => 2, 'revision' => 2]), 201)]);

        $this->inertia('POST', '/organizations/org-1/assets/asset-1/credentials', ['credential_id' => 'cred-a', 'priority' => '3', 'idempotency_key' => 'link-key-0001'])->assertRedirect()->assertSessionHas('success');
        Http::assertSent(fn ($request) => $request->method() === 'POST' && $request->url() === self::BASE.'/assets/asset-1/credentials' && $request->data() === ['credential_id' => 'cred-a', 'priority' => 3]);

        $this->inertia('PATCH', '/organizations/org-1/assets/asset-1/credentials/cred-a', ['priority' => 2, 'revision' => 1, 'idempotency_key' => 'link-key-0002'])->assertRedirect();
        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->hasHeader('If-Match', '"1"') && $request->data() === ['priority' => 2]);

        $this->inertia('DELETE', '/organizations/org-1/assets/asset-1/credentials/cred-a', ['revision' => 2, 'idempotency_key' => 'link-key-0003'])->assertRedirect();
        Http::assertSent(fn ($request) => $request->method() === 'DELETE' && $request->url() === self::BASE.'/assets/asset-1/credentials/cred-a' && $request->hasHeader('If-Match', '"2"'));
    }

    /** @return array<string,array{0:array,1:int,2:string,3:string}> */
    public static function linkFailures(): array
    {
        return [
            'já vinculado' => [['code' => 'credential_already_linked'], 409, 'credential_id', 'já está vinculado'],
            'expirado' => [['code' => 'credential_expired'], 409, 'credential_id', 'expirado'],
            'oito vínculos' => [['code' => 'too_many_credentials'], 409, 'link', 'máximo de 8'],
            'perfil de outra organização' => [['code' => 'invalid_request', 'errors' => ['credential_id' => 'not_found']], 400, 'credential_id', 'Não encontrado'],
            'prioridade fora da faixa' => [['code' => 'invalid_request', 'errors' => ['priority' => 'out_of_range']], 400, 'priority', 'fora da faixa'],
            'sem permissão' => [['code' => 'forbidden'], 403, 'link', 'Só administradores'],
        ];
    }

    #[DataProvider('linkFailures')]
    public function test_link_failures_are_shown_on_the_field_or_as_a_clear_message(array $body, int $status, string $key, string $contains): void
    {
        $this->fake(['*' => Http::response($body, $status)]);

        $this->inertia('POST', '/organizations/org-1/assets/asset-1/credentials', ['credential_id' => 'cred-a', 'priority' => 1, 'idempotency_key' => 'link-key-0001'])->assertRedirect();

        $this->assertStringContainsString($contains, $this->errors()[$key]);
    }
}

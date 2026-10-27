<?php

namespace Tests\Feature;

use App\Http\Controllers\AssetCredentialController;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Operações do detalhe do dispositivo (03-T20/T21): Coleta e Segurança sobre a API REAL do SERVER (03-T5/T9/T13). ServerApi falso por
 * rota. Prova o que a WEB pede, o que repassa (Idempotency-Key, If-Match, corpo sem porta nem âncora TLS) e que uma leitura que falhou
 * nunca vira "vazio" nem sucesso. Quem decide permissão, limite e regra é o SERVER.
 */
class AssetOperationsTest extends TestCase
{
    private const TOKEN = 'ops-tabs-token-0123456789abcdef0123456789abcdef0123456789abcdef0123456';

    private const MODEL = 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc';

    private const OTHER_MODEL = 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd';

    private const FP = 'SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfG';

    private const CERT = 'abababababababababababababababababababababababababababababababab';

    private const KEY = 'op-key-0123456789';

    private function asset(): array
    {
        return ['id' => 'asset-1', 'organization_id' => 'org-1', 'hostname' => 'sw-01.example.net', 'display_name' => 'Switch 01',
            'management_ip' => '192.0.2.10', 'vendor' => 'Example', 'platform' => null, 'model' => 'S-1', 'serial_number' => null,
            'os_version' => null, 'site' => null, 'site_id' => null, 'rack' => null, 'tenant' => null, 'asset_role' => null,
            'environment' => null, 'criticality' => null, 'status' => 'active', 'observed_status' => 'unknown', 'tags' => [],
            'custom_fields' => (object) [], 'revision' => 1, 'deleted_at_unix_seconds' => null];
    }

    private function job(string $state = 'completed', array $override = [], string $asset = 'asset-1'): array
    {
        return $override + ['id' => 'job-1', 'asset_id' => $asset, 'state' => $state, 'attempt' => 1, 'progress' => $state === 'completed' ? 100 : 40,
            'cancel_requested' => false, 'result_code' => null, 'failure_code' => null, 'closed_reason' => null, 'waiting_reason' => null,
            'accepted_at_unix_seconds' => 1760000000, 'started_at_unix_seconds' => 1760000005, 'finished_at_unix_seconds' => null,
            'authorized_until_unix_seconds' => 1760003600, 'result' => null];
    }

    private function collection(string $id, array $jobs, array $override = []): array
    {
        return $override + ['id' => $id, 'mode' => 'asset', 'requested_by' => 'u1', 'model_sha256' => self::MODEL, 'flow' => 'collect', 'asset_count' => count($jobs),
            'created_at_unix_seconds' => 1760000000, 'counts' => ['accepted' => 0, 'dispatched' => 0, 'running' => 1, 'completed' => 0, 'failed' => 0, 'uncertain' => 0, 'cancelled' => 0],
            'jobs' => $jobs];
    }

    private function hostKey(string $id, string $state, string $algorithm = 'ssh-ed25519', int $revision = 1): array
    {
        return ['id' => $id, 'asset_id' => 'asset-1', 'algorithm' => $algorithm, 'fingerprint' => self::FP, 'state' => $state, 'approved_by' => null,
            'approved_at_unix_seconds' => null, 'revoked_by' => null, 'revoked_at_unix_seconds' => null, 'first_seen_at_unix_seconds' => 1760000000,
            'last_seen_at_unix_seconds' => 1760000100, 'seen_count' => 2, 'revision' => $revision];
    }

    private function trust(string $state = 'approved', int $revision = 3): array
    {
        return ['asset_id' => 'asset-1', 'certificate_sha256' => self::CERT, 'state' => $state, 'bound_ip' => '192.0.2.10', 'approved_by' => 'u1',
            'approved_at_unix_seconds' => 1760000000, 'revoked_reason' => $state === 'revoked' ? 'management_ip_changed' : null,
            'revoked_at_unix_seconds' => $state === 'revoked' ? 1760000500 : null, 'revision' => $revision];
    }

    private function link(string $id = 'cred-1', int $priority = 1): array
    {
        return ['asset_id' => 'asset-1', 'credential_id' => $id, 'priority' => $priority, 'revision' => 4, 'name' => 'Leitura SSH', 'type' => 'ssh_password',
            'state' => 'active', 'expires_at_unix_seconds' => null];
    }

    /** SERVER feliz; o teste troca o que importa (a primeira rota que casar vale). */
    private function fakeServer(array $first = [], bool $admin = true): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake($first + [
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => false]),
            '*/organizations/org-1/memberships*' => $admin ? Http::response(['data' => [], 'next_cursor' => null]) : Http::response(['code' => 'forbidden'], 403),
            '*/organizations/org-1/sites*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/api/v1/models?*' => Http::response(['data' => [
                ['model_sha256' => self::MODEL, 'model_id' => 'example-sw', 'version' => 2, 'title' => 'Switch de exemplo', 'vendor' => 'Example', 'platform' => 'os', 'family' => 'f', 'published_at_unix_seconds' => 1, 'maturity' => []],
                ['model_sha256' => self::OTHER_MODEL, 'model_id' => 'other', 'version' => 1, 'title' => null, 'vendor' => 'Other', 'platform' => 'os', 'family' => 'f', 'published_at_unix_seconds' => 1, 'maturity' => []],
            ], 'next_cursor' => null]),
            '*/organizations/org-1/assets/asset-1/versions?limit=1' => Http::response(['data' => [['id' => str_repeat('a', 32), 'device_model_sha256' => self::MODEL]], 'next_cursor' => null]),
            '*/organizations/org-1/collections/c-open' => Http::response($this->collection('c-open', [$this->job('running')])),
            '*/organizations/org-1/collections/c-done' => Http::response($this->collection('c-done', [$this->job('completed', ['id' => 'job-2', 'result' => ['outcome' => 'changed', 'version_id' => str_repeat('b', 32), 'error_code' => null, 'observed_skewed' => false]])])),
            '*/organizations/org-1/collections/c-other' => Http::response($this->collection('c-other', [$this->job('running', ['id' => 'job-3'], 'asset-9')])),
            '*/organizations/org-1/collections?*' => Http::response(['data' => [
                ['id' => 'c-open', 'mode' => 'asset', 'requested_by' => 'u1', 'asset_count' => 1, 'created_at_unix_seconds' => 1760000000, 'counts' => []],
                ['id' => 'c-other', 'mode' => 'asset', 'requested_by' => 'u2', 'asset_count' => 1, 'created_at_unix_seconds' => 1759999000, 'counts' => []],
                ['id' => 'c-done', 'mode' => 'asset', 'requested_by' => 'u1', 'asset_count' => 1, 'created_at_unix_seconds' => 1759998000, 'counts' => []],
            ], 'next_cursor' => 'next-1']),
            '*/organizations/org-1/transport-policy' => Http::response(['organization_id' => 'org-1', 'telnet_enabled' => false, 'revision' => 1]),
            '*/organizations/org-1/assets/asset-1/transport-policy' => Http::response(['organization_id' => 'org-1', 'asset_id' => 'asset-1', 'telnet_enabled' => true, 'organization_telnet_enabled' => false, 'telnet_allowed' => false, 'revision' => 2]),
            '*/organizations/org-1/assets/asset-1/host-keys' => Http::response(['data' => [$this->hostKey('hk-1', 'approved', revision: 2), $this->hostKey('hk-2', 'candidate')]]),
            '*/organizations/org-1/assets/asset-1/rest-trust' => Http::response($this->trust()),
            '*/organizations/org-1/assets/asset-1/credentials' => Http::response(['data' => [$this->link()]]),
            '*/organizations/org-1/credentials?*' => Http::response(['data' => [
                ['id' => 'cred-1', 'organization_id' => 'org-1', 'name' => 'Leitura SSH', 'type' => 'ssh_password', 'description' => 'privado', 'username' => 'monitor', 'expires_at_unix_seconds' => null, 'state' => 'active', 'revision' => 1, 'secret_revision' => 1, 'created_at_unix_seconds' => 1, 'updated_at_unix_seconds' => 1],
                ['id' => 'cred-2', 'organization_id' => 'org-1', 'name' => 'Backup SNMP', 'type' => 'snmp_v2c', 'description' => null, 'username' => null, 'expires_at_unix_seconds' => 1900000000, 'state' => 'active', 'revision' => 1, 'secret_revision' => 1, 'created_at_unix_seconds' => 1, 'updated_at_unix_seconds' => 1],
            ], 'next_cursor' => null]),
            '*/organizations/org-1/assets/asset-1' => Http::response($this->asset()),
            '*/api/v1/organizations?limit=50' => Http::response(['data' => [['id' => 'org-1', 'name' => 'org-um', 'status' => 'active']], 'next_cursor' => null]),
            '*/api/v1/instance' => Http::response(['instance_name' => 'inst', 'revision' => 1]),
        ]);
    }

    private function open(string $query = '')
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/assets/asset-1'.$query);
    }

    private function sent(string $method, string $contains): bool
    {
        return Http::recorded(fn (Request $request) => $request->method() === $method && str_contains($request->url(), $contains))->isNotEmpty();
    }

    private function lastRequest(string $method, string $suffix): Request
    {
        $found = Http::recorded(fn (Request $request) => $request->method() === $method && str_ends_with(strtok($request->url(), '?'), $suffix))->last();
        $this->assertNotNull($found, "$method $suffix não enviado");

        return $found[0];
    }

    /** Mensagem de erro da chave na sessão da última resposta (o que a tela mostra); a sessão a guarda como objeto ou, serializada, como lista. */
    private function errorOf(string $key): ?string
    {
        $bag = session('errors');

        return is_array($bag) ? ($bag['default']['messages'][$key][0] ?? null) : $bag?->getBag('default')->first($key);
    }

    private function act(string $method, string $path, array $data = [])
    {
        return $this->withSession(['server_token' => self::TOKEN])->{$method}('/organizations/org-1/assets/asset-1'.$path, $data + ['idempotency_key' => self::KEY]);
    }

    // ---------------------------------------------------------------- Coleta (leitura)

    public function test_collect_tab_reads_models_and_recent_collections_keeping_only_this_assets_job(): void
    {
        $this->fakeServer();

        $this->open('?tab=coleta')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Assets/Show')->where('tab', 'coleta')->where('operations.security', null)
            ->where('operations.collect.models.state', 'ready')->where('operations.collect.models.data.0.model_id', 'example-sw')
            ->where('operations.collect.preferredModel', self::MODEL)
            ->where('operations.collect.recent.state', 'ready')->where('operations.collect.recent.scanned', 3)->where('operations.collect.recent.nextCursor', 'next-1')
            ->has('operations.collect.recent.data', 2)
            ->where('operations.collect.recent.data.0.id', 'c-open')->where('operations.collect.recent.data.0.job.state', 'running')
            ->where('operations.collect.recent.data.1.id', 'c-done')
            ->where('operations.collect.recent.data.1.job.result.version_id', str_repeat('b', 32)));

        // Admin-only reads não são pedidas nesta aba, e o cadastro não paga nenhuma delas.
        $this->assertFalse($this->sent('GET', '/host-keys'));
        $this->assertFalse($this->sent('GET', '/rest-trust'));
    }

    public function test_a_collection_that_cannot_be_opened_makes_the_window_unavailable_instead_of_partial(): void
    {
        $this->fakeServer(['*/organizations/org-1/collections/c-done' => Http::response(['code' => 'storage'], 503)]);

        $this->open('?tab=coleta')->assertInertia(fn (Assert $page) => $page
            ->where('operations.collect.recent.state', 'unavailable')->where('operations.collect.recent.data', []));
    }

    public function test_a_collection_removed_by_retention_just_leaves_the_window(): void
    {
        $this->fakeServer(['*/organizations/org-1/collections/c-done' => Http::response(['code' => 'not_found'], 404)]);

        $this->open('?tab=coleta')->assertInertia(fn (Assert $page) => $page
            ->where('operations.collect.recent.state', 'ready')->has('operations.collect.recent.data', 1)->where('operations.collect.recent.data.0.id', 'c-open'));
    }

    public function test_failed_model_list_is_a_state_not_an_empty_picker(): void
    {
        $this->fakeServer(['*/api/v1/models?*' => Http::response(['code' => 'x'], 503)]);

        $this->open('?tab=coleta')->assertInertia(fn (Assert $page) => $page
            ->where('operations.collect.models.state', 'unavailable')->where('operations.collect.models.data', [])->where('operations.collect.preferredModel', self::MODEL));
    }

    public function test_the_list_of_collections_forbidden_is_a_state(): void
    {
        $this->fakeServer(['*/organizations/org-1/collections?*' => Http::response(['code' => 'forbidden'], 403)]);

        $this->open('?tab=coleta')->assertInertia(fn (Assert $page) => $page->where('operations.collect.recent.state', 'forbidden'));
    }

    public function test_a_401_while_reading_ends_the_web_session(): void
    {
        $this->fakeServer(['*/organizations/org-1/collections?*' => Http::response(['code' => 'unauthenticated'], 401)]);

        $this->open('?tab=coleta')->assertRedirect('/login');
    }

    // ---------------------------------------------------------------- JSON da janela

    public function test_refresh_reopens_only_the_asked_collections(): void
    {
        $this->fakeServer();

        $this->withSession(['server_token' => self::TOKEN])->getJson('/organizations/org-1/assets/asset-1/collections?ids=c-open,../x,c-done')
            ->assertOk()->assertHeader('Cache-Control')
            ->assertJsonPath('state', 'ready')->assertJsonCount(2, 'data')->assertJsonPath('data.0.job.state', 'running');

        $this->assertFalse($this->sent('GET', '/collections?'), 'a renovação não relê a lista');
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'x'));
    }

    public function test_refresh_paginates_with_the_cursor_and_fails_closed(): void
    {
        $this->fakeServer();
        $this->withSession(['server_token' => self::TOKEN])->getJson('/organizations/org-1/assets/asset-1/collections?cursor=abc')->assertOk()->assertJsonPath('scanned', 3);
        Http::assertSent(fn (Request $request) => str_contains($request->url(), '/collections?') && str_contains($request->url(), 'cursor=abc'));

        $this->fakeServer(['*/organizations/org-1/collections/c-open' => Http::response([], 500)]);
        $this->withSession(['server_token' => self::TOKEN])->getJson('/organizations/org-1/assets/asset-1/collections?ids=c-open')
            ->assertOk()->assertJsonPath('state', 'unavailable')->assertJsonPath('data', []);
    }

    public function test_refresh_with_an_expired_server_session_answers_401(): void
    {
        $this->fakeServer(['*/organizations/org-1/collections/c-open' => Http::response([], 401)]);

        $this->withSession(['server_token' => self::TOKEN])->getJson('/organizations/org-1/assets/asset-1/collections?ids=c-open')->assertStatus(401)->assertJsonPath('state', 'unauthorized');
    }

    public function test_refresh_requires_the_web_session(): void
    {
        $this->fakeServer();

        // Sem sessão da WEB a rota manda ao login (302); a tela trata o redirecionamento como fim de sessão.
        $this->getJson('/organizations/org-1/assets/asset-1/collections')->assertRedirect('/login');
    }

    // ---------------------------------------------------------------- Coleta (mutação)

    public function test_collect_now_sends_asset_and_model_only_with_the_idempotency_key(): void
    {
        $this->fakeServer(['*/organizations/org-1/collections' => Http::response(['id' => 'receipt-0123456789', 'mode' => 'asset', 'jobs' => []], 202)]);

        $this->act('post', '/collections', ['model_sha256' => self::MODEL])
            ->assertRedirect('/organizations/org-1/assets/asset-1?tab=coleta')->assertSessionHas('success');

        $request = $this->lastRequest('POST', '/organizations/org-1/collections');
        $this->assertTrue($request->hasHeader('Idempotency-Key', self::KEY));
        $this->assertSame(['model_sha256' => self::MODEL, 'asset_id' => 'asset-1'], $request->data(), 'sem porta nem âncora TLS no corpo (03-T13)');
        $this->assertStringContainsString('Ainda não foi executado', session('success'));
    }

    public static function collectRefusals(): array
    {
        return [
            '403 sem permissão de coleta' => [403, 'forbidden', 'Sem permissão de coleta neste ativo', 'administradores também precisam'],
            '404' => [404, 'not_found', 'não foi encontrado', 'Nada foi solicitado'],
            '409 em andamento' => [409, 'collection_in_progress', 'já tem uma coleta em andamento', 'Acompanhe'],
            '409 limite' => [409, 'too_many_open_jobs', 'limite de coletas abertas', 'tente de novo'],
            '422 telnet' => [422, 'telnet_not_enabled', 'Telnet não está habilitado', 'aba Segurança'],
            '422 sem endereço' => [422, 'asset_unavailable', 'descomissionado ou não tem IP', 'Corrija o cadastro'],
            '422 modelo' => [422, 'model_not_found', 'não existe mais', 'escolha outro'],
        ];
    }

    #[DataProvider('collectRefusals')]
    public function test_collect_refusals_get_a_specific_message_and_never_look_like_success(int $status, string $code, string $first, string $second): void
    {
        $this->fakeServer(['*/organizations/org-1/collections' => Http::response(['code' => $code], $status)]);

        $response = $this->act('post', '/collections', ['model_sha256' => self::MODEL]);

        $response->assertSessionMissing('success');
        $message = $this->errorOf(in_array($code, ['model_not_found'], true) ? 'model_sha256' : 'collect');
        $this->assertStringContainsString($first, $message);
        $this->assertStringContainsString($second, $message);
    }

    public function test_collect_with_a_server_failure_is_uncertain_not_failed_and_not_done(): void
    {
        $this->fakeServer(['*/organizations/org-1/collections' => Http::response([], 503)]);

        $response = $this->act('post', '/collections', ['model_sha256' => self::MODEL]);

        $response->assertSessionMissing('success');
        $this->assertStringContainsString('pode ter aplicado a operação', $this->errorOf('collect'));
    }

    public function test_collect_validates_the_model_and_the_key_before_calling_the_server(): void
    {
        $this->fakeServer();

        $this->act('post', '/collections', ['model_sha256' => 'nao-e-hash'])->assertSessionHasErrors('model_sha256');
        $this->act('post', '/collections', ['model_sha256' => self::MODEL, 'idempotency_key' => 'curta'])->assertSessionHasErrors('idempotency_key');
        $this->act('post', '/collections', [])->assertSessionHasErrors('model_sha256');
        $this->assertFalse($this->sent('POST', '/collections'));
    }

    public function test_collect_expired_session_ends_the_web_session(): void
    {
        $this->fakeServer(['*/organizations/org-1/collections' => Http::response([], 401)]);

        $this->act('post', '/collections', ['model_sha256' => self::MODEL])->assertRedirect('/login');
    }

    public function test_cancel_posts_without_a_body_and_reports_that_running_work_is_only_asked_to_stop(): void
    {
        $this->fakeServer(['*/organizations/org-1/collections/c-open/cancel' => Http::response($this->collection('c-open', [$this->job('running', ['cancel_requested' => true])]))]);

        $this->act('post', '/collections/c-open/cancel')->assertRedirect('/organizations/org-1/assets/asset-1?tab=coleta');

        $this->assertSame('POST', $this->lastRequest('POST', '/collections/c-open/cancel')->method());
        $this->assertStringContainsString('só para quando o AGENT confirmar', session('success'));
    }

    public function test_cancel_forbidden_explains_who_can_cancel(): void
    {
        $this->fakeServer(['*/organizations/org-1/collections/c-open/cancel' => Http::response(['code' => 'forbidden'], 403)]);

        $response = $this->act('post', '/collections/c-open/cancel');

        $response->assertSessionMissing('success');
        $this->assertStringContainsString('Só quem pediu a coleta', $this->errorOf('cancel'));
    }

    // ---------------------------------------------------------------- Segurança (leitura)

    public function test_security_tab_reads_everything_for_an_administrator_and_never_exposes_profile_details(): void
    {
        $this->fakeServer();

        $this->open('?tab=seguranca')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('tab', 'seguranca')->where('operations.collect', null)->where('operations.security.isAdministrator', true)
            ->where('operations.security.hostKeys.state', 'ready')->has('operations.security.hostKeys.data', 2)
            ->where('operations.security.restTrust.state', 'ready')->where('operations.security.restTrust.data.certificate_sha256', self::CERT)
            ->where('operations.security.credentials.links.data.0.name', 'Leitura SSH')
            ->where('operations.security.credentials.profiles.truncated', false)
            ->where('operations.security.credentials.profiles.data.0', ['id' => 'cred-1', 'name' => 'Leitura SSH', 'type' => 'ssh_password', 'state' => 'active', 'expires_at_unix_seconds' => null])
            ->where('operations.security.orgTransport.data.telnet_enabled', false)
            ->where('operations.security.assetTransport.data.telnet_allowed', false));
    }

    public function test_a_member_who_is_not_an_administrator_only_reads_the_transport_policy(): void
    {
        $this->fakeServer(admin: false);

        $this->open('?tab=seguranca')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('operations.security.isAdministrator', false)->where('operations.security.hostKeys', null)->where('operations.security.restTrust', null)
            ->where('operations.security.credentials', null)->where('operations.security.orgTransport.state', 'ready'));

        foreach (['/host-keys', '/rest-trust', '/credentials'] as $adminOnly) {
            $this->assertFalse($this->sent('GET', $adminOnly), "$adminOnly é só de administradores e não deve ser pedido");
        }
    }

    public function test_a_missing_rest_anchor_is_a_normal_state_but_a_failure_is_not(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1/rest-trust' => Http::response(['code' => 'not_found'], 404)]);
        $this->open('?tab=seguranca')->assertInertia(fn (Assert $page) => $page->where('operations.security.restTrust', ['state' => 'ready', 'data' => null, 'nextCursor' => null]));

        $this->fakeServer(['*/organizations/org-1/assets/asset-1/rest-trust' => Http::response([], 503)]);
        $this->open('?tab=seguranca')->assertInertia(fn (Assert $page) => $page->where('operations.security.restTrust.state', 'unavailable')->where('operations.security.restTrust.data', null));
    }

    public function test_a_malformed_list_is_unavailable_not_a_half_list(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1/host-keys' => Http::response(['data' => [['id' => 'hk-1']]])]);

        $this->open('?tab=seguranca')->assertInertia(fn (Assert $page) => $page->where('operations.security.hostKeys.state', 'unavailable')->where('operations.security.hostKeys.data', []));
    }

    public function test_the_default_tab_and_the_other_tabs_read_nothing_of_the_operations(): void
    {
        $this->fakeServer();

        $this->open()->assertInertia(fn (Assert $page) => $page->where('tab', 'cadastro')->where('operations.collect', null)->where('operations.security', null));
        $this->assertFalse($this->sent('GET', '/transport-policy'));
        $this->assertFalse($this->sent('GET', '/api/v1/models'));
    }

    // ---------------------------------------------------------------- Chaves de host (mutação)

    public function test_register_host_key_sends_algorithm_and_fingerprint_and_warns_on_a_change(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1/host-keys' => Http::response($this->hostKey('hk-9', 'candidate') + ['changed_from' => 'SHA256:old'], 201)]);

        $this->act('post', '/host-keys', ['algorithm' => 'ssh-ed25519', 'fingerprint' => self::FP])->assertRedirect('/organizations/org-1/assets/asset-1?tab=seguranca');

        $request = $this->lastRequest('POST', '/host-keys');
        $this->assertSame(['algorithm' => 'ssh-ed25519', 'fingerprint' => self::FP], $request->data());
        $this->assertTrue($request->hasHeader('Idempotency-Key', self::KEY));
        $this->assertStringContainsString('DIFERENTE da chave aprovada', session('success'));
    }

    public function test_register_host_key_rejects_a_bad_fingerprint_without_calling_the_server(): void
    {
        $this->fakeServer();

        $this->act('post', '/host-keys', ['algorithm' => 'ssh-ed25519', 'fingerprint' => 'MD5:aa:bb'])->assertSessionHasErrors('fingerprint');
        $this->act('post', '/host-keys', ['algorithm' => 'rsa-sha2-512', 'fingerprint' => self::FP])->assertSessionHasErrors('algorithm');
        $this->assertFalse($this->sent('POST', '/host-keys'));
    }

    public function test_too_many_candidates_has_its_own_message(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1/host-keys' => Http::response(['code' => 'too_many_host_keys'], 409)]);

        $response = $this->act('post', '/host-keys', ['algorithm' => 'ssh-ed25519', 'fingerprint' => self::FP]);

        $this->assertStringContainsString('8 chaves candidatas', $this->errorOf('host_key'));
    }

    public function test_approving_a_host_key_sends_the_state_if_match_and_key(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1/host-keys/hk-2' => Http::response($this->hostKey('hk-2', 'approved', revision: 2))]);

        $this->act('patch', '/host-keys/hk-2', ['state' => 'approved', 'revision' => 1])->assertRedirect('/organizations/org-1/assets/asset-1?tab=seguranca');

        $request = $this->lastRequest('PATCH', '/host-keys/hk-2');
        $this->assertSame(['state' => 'approved'], $request->data());
        $this->assertTrue($request->hasHeader('If-Match', '"1"'));
        $this->assertTrue($request->hasHeader('Idempotency-Key', self::KEY));
    }

    #[DataProvider('hostKeyRefusals')]
    public function test_host_key_decision_refusals_are_specific(int $status, string $code, string $expected): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1/host-keys/hk-2' => Http::response(['code' => $code], $status)]);

        $response = $this->act('patch', '/host-keys/hk-2', ['state' => 'revoked', 'revision' => 1]);

        $response->assertSessionMissing('success');
        $this->assertStringContainsString($expected, $this->errorOf('host_key'));
    }

    public static function hostKeyRefusals(): array
    {
        return [
            'transição inválida' => [409, 'host_key_invalid_transition', 'definitiva'],
            'revisão velha' => [412, 'precondition_failed', 'mudou desde a leitura'],
            'sem If-Match' => [428, 'precondition_required', 'mudou desde a leitura'],
            'não é administrador' => [403, 'forbidden', 'Só administradores'],
        ];
    }

    public function test_host_key_decision_validates_the_state_and_the_revision(): void
    {
        $this->fakeServer();

        $this->act('patch', '/host-keys/hk-2', ['state' => 'candidate', 'revision' => 1])->assertSessionHasErrors('state');
        $this->act('patch', '/host-keys/hk-2', ['state' => 'approved'])->assertSessionHasErrors('revision');
        $this->assertFalse($this->sent('PATCH', '/host-keys/hk-2'));
    }

    // ---------------------------------------------------------------- Âncora TLS (mutação)

    public function test_creating_the_anchor_has_no_if_match_and_replacing_it_has(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1/rest-trust' => Http::response($this->trust(), 201)]);

        $this->act('put', '/rest-trust', ['certificate_sha256' => self::CERT])->assertRedirect('/organizations/org-1/assets/asset-1?tab=seguranca');
        $created = $this->lastRequest('PUT', '/rest-trust');
        $this->assertFalse($created->hasHeader('If-Match'));
        $this->assertSame(['certificate_sha256' => self::CERT], $created->data());
        $this->assertTrue($created->hasHeader('Idempotency-Key', self::KEY));

        $this->act('put', '/rest-trust', ['certificate_sha256' => self::CERT, 'revision' => 3]);
        $this->assertTrue($this->lastRequest('PUT', '/rest-trust')->hasHeader('If-Match', '"3"'));
    }

    public function test_the_anchor_hash_must_be_64_lowercase_hex(): void
    {
        $this->fakeServer();

        foreach (['abc', strtoupper(self::CERT), self::CERT.'0', 'g'.substr(self::CERT, 1)] as $bad) {
            $this->act('put', '/rest-trust', ['certificate_sha256' => $bad])->assertSessionHasErrors('certificate_sha256');
        }
        $this->assertFalse($this->sent('PUT', '/rest-trust'));
    }

    public function test_the_anchor_needs_a_management_address_and_an_existing_anchor_needs_the_revision(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1/rest-trust' => Http::response(['code' => 'asset_without_address'], 422)]);
        $response = $this->act('put', '/rest-trust', ['certificate_sha256' => self::CERT]);
        $this->assertStringContainsString('não tem IP de gerenciamento', $this->errorOf('rest_trust'));

        $this->fakeServer(['*/organizations/org-1/assets/asset-1/rest-trust' => Http::response(['code' => 'precondition_required'], 428)]);
        $response = $this->act('put', '/rest-trust', ['certificate_sha256' => self::CERT]);
        $this->assertStringContainsString('já tem uma âncora', $this->errorOf('rest_trust'));
    }

    public function test_revoking_the_anchor_sends_if_match_and_a_stale_revision_is_not_success(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1/rest-trust' => Http::response($this->trust('revoked', 4))]);
        $this->act('delete', '/rest-trust', ['revision' => 3])->assertSessionHas('success');
        $request = $this->lastRequest('DELETE', '/rest-trust');
        $this->assertTrue($request->hasHeader('If-Match', '"3"'));
        $this->assertTrue($request->hasHeader('Idempotency-Key', self::KEY));

        $this->fakeServer(['*/organizations/org-1/assets/asset-1/rest-trust' => Http::response(['code' => 'precondition_failed'], 412)]);
        $this->act('delete', '/rest-trust', ['revision' => 3])->assertSessionMissing('success')->assertSessionHasErrors('rest_trust');
    }

    // ---------------------------------------------------------------- Telnet (mutação)

    public function test_organization_telnet_is_a_put_with_if_match_on_the_organization_route(): void
    {
        $this->fakeServer(['*/organizations/org-1/transport-policy' => Http::response(['organization_id' => 'org-1', 'telnet_enabled' => true, 'revision' => 2])]);

        $this->act('put', '/organization-transport-policy', ['telnet_enabled' => true, 'revision' => 1])->assertRedirect('/organizations/org-1/assets/asset-1?tab=seguranca');

        $request = $this->lastRequest('PUT', '/organizations/org-1/transport-policy');
        $this->assertSame(['telnet_enabled' => true], $request->data());
        $this->assertTrue($request->hasHeader('If-Match', '"1"'));
        $this->assertTrue($request->hasHeader('Idempotency-Key', self::KEY));
        $this->assertSame('Telnet na organização: habilitado pelo SERVER.', session('success'));
    }

    public function test_asset_telnet_off_is_a_patch_and_the_message_says_disabled(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1/transport-policy' => Http::response(['organization_id' => 'org-1', 'asset_id' => 'asset-1', 'telnet_enabled' => false, 'organization_telnet_enabled' => false, 'telnet_allowed' => false, 'revision' => 3])]);

        $this->act('patch', '/transport-policy', ['telnet_enabled' => false, 'revision' => 2])->assertSessionHas('success', 'Telnet neste dispositivo: desabilitado pelo SERVER.');

        $request = $this->lastRequest('PATCH', '/assets/asset-1/transport-policy');
        $this->assertSame(['telnet_enabled' => false], $request->data());
        $this->assertTrue($request->hasHeader('If-Match', '"2"'));
    }

    public function test_telnet_changes_by_a_non_administrator_or_on_a_stale_revision_are_refused_in_words(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1/transport-policy' => Http::response(['code' => 'forbidden'], 403)]);
        $response = $this->act('patch', '/transport-policy', ['telnet_enabled' => true, 'revision' => 1]);
        $response->assertSessionMissing('success');
        $this->assertStringContainsString('Operador com todas as permissões também não pode', $this->errorOf('asset_transport'));

        $this->fakeServer(['*/organizations/org-1/transport-policy' => Http::response(['code' => 'precondition_failed'], 412)]);
        $this->act('put', '/organization-transport-policy', ['telnet_enabled' => true, 'revision' => 1])->assertSessionHasErrors('org_transport');

        $this->act('put', '/organization-transport-policy', ['telnet_enabled' => 'talvez', 'revision' => 1])->assertSessionHasErrors('telnet_enabled');
    }

    // ---------------------------------------------------------------- Credenciais (mutação)
    // O vínculo tem UMA implementação (AssetCredentialController); a aba Segurança a usa com `return_tab=seguranca`.

    private const TAB = ['return_tab' => 'seguranca'];

    public function test_linking_a_credential_sends_id_and_priority_and_never_a_secret(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1/credentials' => Http::response($this->link('cred-2', 2), 201)]);

        $this->act('post', '/credentials', ['credential_id' => 'cred-2', 'priority' => 2] + self::TAB)->assertRedirect('/organizations/org-1/assets/asset-1?tab=seguranca');

        $request = $this->lastRequest('POST', '/assets/asset-1/credentials');
        $this->assertSame(['credential_id' => 'cred-2', 'priority' => 2], $request->data(), 'nem a aba de origem nem outro campo seguem ao SERVER');
        $this->assertTrue($request->hasHeader('Idempotency-Key', self::KEY));
        $this->assertStringContainsString('não habilita Telnet', session('success'));
    }

    public function test_link_validation_and_server_refusals(): void
    {
        $this->fakeServer();
        $this->act('post', '/credentials', ['credential_id' => 'cred-2', 'priority' => 0] + self::TAB)->assertSessionHasErrors('priority');
        $this->act('post', '/credentials', ['credential_id' => 'cred-2', 'priority' => 101] + self::TAB)->assertSessionHasErrors('priority');
        $this->act('post', '/credentials', ['credential_id' => '../x', 'priority' => 1] + self::TAB)->assertSessionHasErrors('credential_id');
        $this->assertFalse($this->sent('POST', '/credentials'));

        foreach (['credential_already_linked' => 'já está vinculado', 'credential_expired' => 'expirado', 'too_many_credentials' => 'máximo de 8'] as $code => $expected) {
            $this->fakeServer(['*/organizations/org-1/assets/asset-1/credentials' => Http::response(['code' => $code], 409)]);
            $response = $this->act('post', '/credentials', ['credential_id' => 'cred-2', 'priority' => 1] + self::TAB);
            $response->assertSessionMissing('success');
            $this->assertStringContainsString($expected, $this->errorOf($code === 'too_many_credentials' ? 'link' : 'credential_id'));
        }
    }

    public function test_the_return_tab_is_a_fixed_choice_never_a_caller_supplied_path(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1/credentials' => Http::response($this->link('cred-2', 2), 201)]);

        $this->act('post', '/credentials', ['credential_id' => 'cred-2', 'priority' => 2, 'return_tab' => '//evil.example'])->assertSessionHasErrors('return_tab');
        $this->assertFalse($this->sent('POST', '/credentials'));

        $this->act('post', '/credentials', ['credential_id' => 'cred-2', 'priority' => 2])->assertRedirect()->assertSessionHas('success');
        $this->assertStringNotContainsString('tab=seguranca', (string) $this->act('post', '/credentials', ['credential_id' => 'cred-2', 'priority' => 3])->headers->get('Location'));
    }

    public function test_unlinking_sends_if_match_and_the_profile_is_not_deleted(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1/credentials/cred-1' => Http::response($this->link())]);

        $this->act('delete', '/credentials/cred-1', ['revision' => 4] + self::TAB)->assertRedirect('/organizations/org-1/assets/asset-1?tab=seguranca')->assertSessionHas('success');

        $request = $this->lastRequest('DELETE', '/credentials/cred-1');
        $this->assertTrue($request->hasHeader('If-Match', '"4"'));
        $this->assertTrue($request->hasHeader('Idempotency-Key', self::KEY));
        Http::assertNotSent(fn (Request $request) => str_ends_with($request->url(), '/organizations/org-1/credentials/cred-1'));
    }

    public function test_a_stale_unlink_is_reported_as_a_revision_conflict_for_412_and_428(): void
    {
        foreach ([412, 428] as $status) {
            $this->fakeServer(['*/organizations/org-1/assets/asset-1/credentials/cred-1' => Http::response(['code' => 'precondition_failed'], $status)]);
            $this->act('delete', '/credentials/cred-1', ['revision' => 4] + self::TAB)->assertSessionMissing('success');
            $this->assertStringContainsString('mudou desde a leitura', $this->errorOf('revision'));
        }
    }

    public function test_the_credential_link_routes_exist_once_and_only_in_the_single_controller(): void
    {
        $routes = collect(app('router')->getRoutes()->getRoutes())->filter(fn ($route) => str_contains($route->uri(), 'assets/{assetId}/credentials'));
        $keys = $routes->flatMap(fn ($route) => array_map(fn ($method) => $method.' '.$route->uri(), array_diff($route->methods(), ['HEAD'])));

        $this->assertSame($keys->unique()->count(), $keys->count(), 'URI+método repetidos');
        $this->assertTrue($routes->every(fn ($route) => $route->getController() instanceof AssetCredentialController));
    }

    // ---------------------------------------------------------------- 5xx = incerto, para todas as operações

    public static function mutations(): array
    {
        return [
            'chave de host' => ['post', '/host-keys', ['algorithm' => 'ssh-ed25519', 'fingerprint' => self::FP], 'host_key'],
            'decidir chave' => ['patch', '/host-keys/hk-2', ['state' => 'approved', 'revision' => 1], 'host_key'],
            'âncora' => ['put', '/rest-trust', ['certificate_sha256' => self::CERT], 'rest_trust'],
            'revogar âncora' => ['delete', '/rest-trust', ['revision' => 3], 'rest_trust'],
            'telnet da organização' => ['put', '/organization-transport-policy', ['telnet_enabled' => true, 'revision' => 1], 'org_transport'],
            'telnet do dispositivo' => ['patch', '/transport-policy', ['telnet_enabled' => true, 'revision' => 1], 'asset_transport'],
            'vincular' => ['post', '/credentials', ['credential_id' => 'cred-2', 'priority' => 1, 'return_tab' => 'seguranca'], 'link'],
            'desvincular' => ['delete', '/credentials/cred-1', ['revision' => 4, 'return_tab' => 'seguranca'], 'link'],
        ];
    }

    #[DataProvider('mutations')]
    public function test_a_server_failure_after_sending_is_always_an_uncertain_result(string $verb, string $path, array $data, string $key): void
    {
        $this->fakeServer(['*/organizations/org-1/*' => Http::response([], 502)]);

        $response = $this->act($verb, $path, $data);

        $response->assertSessionMissing('success');
        $this->assertStringContainsString('pode ter aplicado a operação', $this->errorOf($key));
    }

    #[DataProvider('mutations')]
    public function test_every_mutation_requires_the_web_session_and_a_valid_idempotency_key(string $verb, string $path, array $data, string $key): void
    {
        $this->fakeServer();

        $this->{$verb}('/organizations/org-1/assets/asset-1'.$path, $data + ['idempotency_key' => self::KEY])->assertRedirect('/login');
        $this->act($verb, $path, $data + ['idempotency_key' => 'x'])->assertSessionHasErrors('idempotency_key');
        Http::assertNothingSent();
    }

    // ---------------------------------------------------------------- Contrato Vue -> PHP

    /**
     * Corpo que o componente REALMENTE envia em `run('verbo', url, {...})` (lição de A1/A2): as chaves do objeto literal têm de ser as
     * que o PHP valida. Devolve verbo => lista de conjuntos de chaves (um por chamada, ordenadas).
     */
    private function vueRunKeys(string $file): array
    {
        $source = (string) file_get_contents(resource_path('js/'.$file));
        preg_match_all('/\.run\(\'(post|put|patch|delete)\',\s*[^,]+,\s*\{([^}]*)\}/', $source, $calls, PREG_SET_ORDER);
        $found = [];
        foreach ($calls as [, $verb, $body]) {
            $keys = [];
            foreach (preg_split('/,(?![^(]*\))/', $body) as $part) {
                if (preg_match('/^\s*(?:\.\.\.\(.*)$/s', $part)) {
                    continue;
                }
                if (preg_match('/^\s*(\w+)\s*(?::|$)/', $part, $m)) {
                    $keys[] = $m[1];
                }
            }
            sort($keys);
            $found[$verb][] = $keys;
        }

        return $found;
    }

    public function test_what_the_components_send_is_what_the_controller_validates(): void
    {
        $collect = $this->vueRunKeys('Components/Assets/AssetCollectTab.vue');
        $this->assertContains(['model_sha256'], $collect['post']);
        $this->assertContains(['collection'], $collect['post'], 'o cancelamento envia só o alvo; o PHP ignora o resto');

        $keys = $this->vueRunKeys('Components/Assets/AssetHostKeysPanel.vue');
        $this->assertContains(['algorithm', 'fingerprint'], $keys['post']);
        $this->assertContains(['revision', 'state'], $keys['patch']);

        $trust = $this->vueRunKeys('Components/Assets/AssetRestTrustPanel.vue');
        $this->assertContains(['certificate_sha256'], $trust['put'], 'a revisão entra por espalhamento condicional (só com âncora existente)');
        $this->assertContains(['revision'], $trust['delete']);

        $transport = $this->vueRunKeys('Components/Assets/AssetTransportPanel.vue');
        $this->assertContains(['revision', 'telnet_enabled'], $transport['put']);
        $this->assertContains(['revision', 'telnet_enabled'], $transport['patch']);

        $credentials = $this->vueRunKeys('Components/Assets/AssetCredentialsPanel.vue');
        $this->assertContains(['credential_id', 'priority', 'return_tab'], $credentials['post']);
        $this->assertContains(['return_tab', 'revision'], $credentials['delete']);
    }

    public function test_no_component_of_the_new_tabs_can_show_a_secret(): void
    {
        foreach (['Collect', 'Security', 'Credentials', 'HostKeys', 'RestTrust', 'Transport'] as $name) {
            $source = (string) file_get_contents(resource_path("js/Components/Assets/Asset{$name}".($name === 'Collect' || $name === 'Security' ? 'Tab' : 'Panel').'.vue'));
            $this->assertDoesNotMatchRegularExpression('/v-html|innerHTML|password|passphrase|private_key|secret_revision|\.secret\b/i', $source, "Asset{$name}");
        }
    }
}

<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Administração do terminal pela WEB (05-T7/T9, WEB-T9b, DEC-022/024): interruptores da organização (`terminal-settings`) e declaração da
 * credencial SOMENTE-LEITURA de um ativo (`terminal-credentials`, TOTP). A WEB só adapta: não decide papel, TOTP, revisão nem disjunção; mostra o
 * que o SERVER respondeu e NUNCA deixa o TOTP (que só vai no corpo) em sessão, cache, log, URL ou resposta ao navegador. A tela (Vue) e o texto de
 * cada erro são provados em tests/js/terminal_admin.test.mjs e no navegador.
 */
class TerminalAdminTest extends TestCase
{
    private const TOKEN = 'admin-token-0123456789abcdef0123456789abcdef0123456789abcdef012345678';

    /** TOTP sentinela: se aparecer fora do corpo enviado ao SERVER, houve vazamento. */
    private const TOTP = '482915';

    private const KEY = 'admin-key-0123456789';

    private const SETTINGS = '/organizations/org-1/settings/terminal';

    private const CREDENTIALS = '/organizations/org-1/assets/asset-1/terminal-credentials';

    private function settings(array $override = []): array
    {
        return $override + ['telnet_enabled' => false, 'recording_enabled' => false, 'idle_seconds' => 600, 'max_seconds' => 14400, 'revision' => 3, 'recording_available' => true];
    }

    private function declared(): array
    {
        return ['credentials' => [
            ['credential_id' => 'cred-ro', 'name' => 'Leitura NOC', 'kind' => 'ssh_password', 'priority' => 1, 'declared_by' => 'u-admin', 'declared_at_unix_seconds' => 1760000000, 'label' => 'leitura declarada pelo administrador'],
        ], 'revision' => 5];
    }

    private function profile(string $id, string $type, array $override = []): array
    {
        return $override + ['id' => $id, 'organization_id' => 'org-1', 'name' => "perfil $id", 'type' => $type, 'purpose' => 'asset', 'description' => null, 'username' => 'svc', 'expires_at_unix_seconds' => null,
            'state' => 'active', 'revision' => 1, 'secret_revision' => 1, 'created_at_unix_seconds' => 1, 'updated_at_unix_seconds' => 1];
    }

    private function fake(array $first = []): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake($first + [
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => false]),
            '*/organizations/org-1/memberships*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/sites*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/terminal-settings' => Http::response($this->settings()),
            '*/organizations/org-1/assets/asset-1/terminal-availability' => Http::response(['agent_online' => true, 'read' => ['available' => true], 'telnet_available' => false]),
            '*/organizations/org-1/assets/asset-1/terminal-credentials' => Http::response($this->declared()),
            '*/organizations/org-1/terminal-sessions?*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/assets/asset-1' => Http::response(['id' => 'asset-1', 'organization_id' => 'org-1', 'hostname' => 'sw-01', 'display_name' => 'Switch', 'management_ip' => '192.0.2.10', 'vendor' => null,
                'platform' => null, 'model' => null, 'serial_number' => null, 'os_version' => null, 'site' => null, 'site_id' => null, 'rack' => null, 'tenant' => null, 'asset_role' => null,
                'environment' => null, 'criticality' => null, 'status' => 'active', 'observed_status' => 'unknown', 'tags' => [], 'custom_fields' => (object) [], 'revision' => 1, 'deleted_at_unix_seconds' => null]),
            '*/api/v1/organizations?limit=50' => Http::response(['data' => [['id' => 'org-1', 'name' => 'org-um', 'status' => 'active']], 'next_cursor' => null]),
            '*/api/v1/instance' => Http::response(['instance_name' => 'inst', 'revision' => 1]),
        ]);
    }

    private function sent(string $method, string $suffix): ?Request
    {
        $found = Http::recorded(fn (Request $request) => $request->method() === $method && str_ends_with(strtok($request->url(), '?'), $suffix))->last();

        return $found[0] ?? null;
    }

    private function sendPut(string $uri, array $data)
    {
        return $this->withSession(['server_token' => self::TOKEN])->putJson($uri, $data);
    }

    /** O TOTP só pode estar no corpo enviado ao SERVER: nunca na resposta ao navegador, na sessão, no cache nem nos logs. */
    private function assertTotpOnlyInTheServerBody(mixed $response): void
    {
        $this->assertStringNotContainsString(self::TOTP, (string) $response->getContent(), 'o TOTP voltou ao navegador');
        $this->assertStringNotContainsString(self::TOTP, json_encode(session()->all(), JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR), 'o TOTP ficou na sessão');
        $store = Cache::getStore();
        $property = new \ReflectionProperty($store, 'storage');
        $this->assertStringNotContainsString(self::TOTP, serialize($property->getValue($store)), 'o TOTP ficou no cache');
        foreach (glob(storage_path('logs/*')) ?: [] as $log) {
            $this->assertStringNotContainsString(self::TOTP, (string) file_get_contents($log), "o TOTP ficou no log $log");
        }
        foreach (Http::recorded() as [$request]) {
            $this->assertStringNotContainsString(self::TOTP, $request->url(), 'o TOTP foi para uma URL');
        }
    }

    // ---------------------------------------------------------------- Configurações > Terminal

    public function test_the_settings_screen_shows_what_the_server_says(): void
    {
        $this->fake(['*/organizations/org-1/terminal-settings' => Http::response($this->settings(['telnet_enabled' => true, 'revision' => 7, 'recording_available' => false]))]);

        $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get(self::SETTINGS)->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Settings/Terminal')->where('organizationId', 'org-1')->where('state', 'ready')->where('settings.telnet_enabled', true)->where('settings.recording_enabled', false)
            ->where('settings.idle_seconds', 600)->where('settings.max_seconds', 14400)->where('settings.revision', 7)->where('settings.recording_available', false));
    }

    #[DataProvider('settingsReads')]
    public function test_the_settings_screen_never_shows_a_guess(int $status, mixed $body, string $state): void
    {
        $this->fake(['*/organizations/org-1/terminal-settings' => Http::response($body, $status)]);

        $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get(self::SETTINGS)->assertOk()->assertInertia(fn (Assert $page) => $page->where('state', $state)->where('settings', null));
    }

    public static function settingsReads(): array
    {
        return [
            'sem permissão (a decisão é do SERVER)' => [403, ['code' => 'forbidden'], 'forbidden'],
            'SERVER fora' => [503, ['code' => 'database_unavailable'], 'unavailable'],
            'forma fora do contrato (prazo acima do teto)' => [200, ['telnet_enabled' => false, 'recording_enabled' => false, 'idle_seconds' => 9999, 'max_seconds' => 14400, 'revision' => 1, 'recording_available' => true], 'unavailable'],
            'forma fora do contrato (campo ausente)' => [200, ['telnet_enabled' => false], 'unavailable'],
        ];
    }

    public function test_the_settings_screen_is_not_found_for_an_unknown_organization_and_needs_a_web_session(): void
    {
        $this->fake(['*/organizations/org-1/terminal-settings' => Http::response(['code' => 'not_found'], 404)]);
        $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get(self::SETTINGS)->assertNotFound();
        $this->fake();
        $this->flushSession();
        $this->get(self::SETTINGS)->assertRedirect('/login');
        $this->assertNull($this->sent('GET', '/terminal-settings'), 'sem sessão nada chega ao SERVER');
    }

    public function test_turning_telnet_on_relays_the_changed_fields_the_revision_and_the_totp_only_in_the_body(): void
    {
        $this->fake(['*/organizations/org-1/terminal-settings' => Http::response($this->settings(['telnet_enabled' => true, 'revision' => 4]))]);

        $response = $this->sendPut(self::SETTINGS, ['telnet_enabled' => true, 'recording_enabled' => false, 'idle_seconds' => 300, 'max_seconds' => 7200, 'totp_code' => self::TOTP, 'revision' => 3, 'idempotency_key' => self::KEY]);

        $response->assertOk()->assertJson(['ok' => true, 'data' => ['telnet_enabled' => true, 'revision' => 4]]);
        $request = $this->sent('PUT', '/terminal-settings');
        $this->assertNotNull($request);
        $this->assertSame(['telnet_enabled' => true, 'recording_enabled' => false, 'idle_seconds' => 300, 'max_seconds' => 7200, 'totp_code' => self::TOTP], $request->data());
        $this->assertSame('"3"', $request->header('If-Match')[0]);
        $this->assertSame(self::KEY, $request->header('Idempotency-Key')[0]);
        $this->assertStringNotContainsString('totp', strtolower($request->url()));
        $this->assertTotpOnlyInTheServerBody($response);
        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
    }

    public function test_the_web_does_not_decide_whether_a_totp_is_needed(): void
    {
        // Ligar sem TOTP: a WEB repassa (sem código) e mostra o que o SERVER decidiu. Controle: o SERVER que aceitar também é mostrado.
        $this->fake(['*/organizations/org-1/terminal-settings' => Http::response(['code' => 'reauthentication_failed'], 403)]);
        $this->sendPut(self::SETTINGS, ['telnet_enabled' => true, 'revision' => 3, 'idempotency_key' => self::KEY])->assertStatus(403)->assertJson(['ok' => false, 'state' => 'refused', 'status' => 403, 'code' => 'reauthentication_failed']);
        $this->assertArrayNotHasKey('totp_code', $this->sent('PUT', '/terminal-settings')->data());

        $this->fake(['*/organizations/org-1/terminal-settings' => Http::response($this->settings(['recording_enabled' => false, 'revision' => 4]))]);
        $this->sendPut(self::SETTINGS, ['recording_enabled' => false, 'revision' => 3, 'idempotency_key' => self::KEY])->assertOk()->assertJson(['ok' => true]);
    }

    #[DataProvider('settingsRefusals')]
    public function test_the_refusals_of_the_server_reach_the_screen_with_their_code(int $status, array $body, array $expected): void
    {
        $this->fake(['*/organizations/org-1/terminal-settings' => Http::response($body, $status, $status === 429 ? ['Retry-After' => '30'] : [])]);

        $response = $this->sendPut(self::SETTINGS, ['telnet_enabled' => true, 'totp_code' => self::TOTP, 'revision' => 3, 'idempotency_key' => self::KEY]);

        $response->assertStatus($status)->assertJson($expected);
        $this->assertTotpOnlyInTheServerBody($response);
    }

    public static function settingsRefusals(): array
    {
        return [
            'TOTP errado' => [403, ['code' => 'reauthentication_failed'], ['ok' => false, 'state' => 'refused', 'code' => 'reauthentication_failed']],
            'TOTP bloqueado' => [429, ['code' => 'reauthentication_locked'], ['ok' => false, 'code' => 'reauthentication_locked', 'retry_after' => 30]],
            'sem chave de gravação: nada foi gravado (recusa definitiva, não "incerto")' => [503, ['code' => 'recording_unavailable'], ['ok' => false, 'state' => 'refused', 'status' => 503, 'code' => 'recording_unavailable']],
            'revisão antiga' => [412, ['code' => 'precondition_failed'], ['ok' => false, 'state' => 'refused', 'status' => 412]],
            'sem permissão' => [403, ['code' => 'forbidden'], ['ok' => false, 'status' => 403, 'code' => 'forbidden']],
            'campo inválido' => [400, ['code' => 'invalid_request', 'errors' => ['idle_seconds' => 'out_of_range']], ['ok' => false, 'errors' => ['idle_seconds' => 'out_of_range']]],
        ];
    }

    public function test_a_failure_after_sending_is_uncertain_never_a_not_done(): void
    {
        foreach ([fn () => throw new ConnectionException('fora'), fn () => Http::response(['code' => 'database_unavailable'], 503), fn () => Http::response(['telnet_enabled' => 'sim'], 200)] as $answer) {
            $this->fake(['*/organizations/org-1/terminal-settings' => $answer]);
            $this->sendPut(self::SETTINGS, ['telnet_enabled' => true, 'totp_code' => self::TOTP, 'revision' => 3, 'idempotency_key' => self::KEY])->assertOk()->assertJson(['ok' => false, 'state' => 'uncertain']);
        }
    }

    #[DataProvider('invalidSettingsInput')]
    public function test_an_invalid_request_never_reaches_the_server(array $input): void
    {
        $this->fake();

        $response = $this->sendPut(self::SETTINGS, $input + ['revision' => 3, 'idempotency_key' => self::KEY]);

        $response->assertStatus(400)->assertJson(['ok' => false, 'code' => 'invalid_request']);
        $this->assertNull($this->sent('PUT', '/terminal-settings'));
        $this->assertStringNotContainsString(self::TOTP, (string) $response->getContent());
    }

    public static function invalidSettingsInput(): array
    {
        return [
            'TOTP com letras' => [['telnet_enabled' => true, 'totp_code' => '12ab56']],
            'TOTP de 7 dígitos' => [['telnet_enabled' => true, 'totp_code' => '4829151']],
            'inatividade abaixo do piso' => [['idle_seconds' => 30]],
            'duração acima do teto' => [['max_seconds' => 99999]],
            'interruptor que não é booleano' => [['telnet_enabled' => 'talvez']],
        ];
    }

    public function test_the_settings_update_needs_a_revision_and_an_idempotency_key(): void
    {
        $this->fake();
        foreach ([['telnet_enabled' => true, 'idempotency_key' => self::KEY], ['telnet_enabled' => true, 'revision' => 3], ['telnet_enabled' => true, 'revision' => 0, 'idempotency_key' => self::KEY]] as $input) {
            $this->sendPut(self::SETTINGS, $input)->assertStatus(400);
        }
        $this->assertNull($this->sent('PUT', '/terminal-settings'));
    }

    // ---------------------------------------------------------------- credencial somente-leitura (aba Terminal do ativo)

    public function test_the_terminal_tab_carries_the_declared_read_credentials_with_author_and_instant(): void
    {
        $this->fake();

        $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/assets/asset-1?tab=terminal')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('terminal.readCredentials.state', 'ready')->where('terminal.readCredentials.revision', 5)->where('terminal.readCredentials.data.0.credential_id', 'cred-ro')
            ->where('terminal.readCredentials.data.0.declared_by', 'u-admin')->where('terminal.readCredentials.data.0.declared_at_unix_seconds', 1760000000)
            ->where('terminal.readCredentials.data.0.kind', 'ssh_password'));
    }

    #[DataProvider('credentialReads')]
    public function test_the_declared_credentials_panel_follows_the_server_and_never_guesses(int $status, mixed $body, string $state): void
    {
        $this->fake(['*/organizations/org-1/assets/asset-1/terminal-credentials' => Http::response($body, $status)]);

        $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/assets/asset-1?tab=terminal')->assertOk()
            ->assertInertia(fn (Assert $page) => $page->where('terminal.readCredentials.state', $state)->where('terminal.readCredentials.data', [])->where('terminal.readCredentials.revision', null)
                ->where('terminal.availability.state', 'ready'));
    }

    public static function credentialReads(): array
    {
        $row = ['credential_id' => 'c1', 'name' => 'n', 'kind' => 'ssh_password', 'priority' => 1, 'declared_by' => 'u', 'declared_at_unix_seconds' => 1, 'label' => 'x'];

        return [
            'operador: o SERVER nega (a tela esconde o painel)' => [403, ['code' => 'forbidden'], 'forbidden'],
            'ativo inexistente' => [404, ['code' => 'not_found'], 'not_found'],
            'SERVER fora' => [503, [], 'unavailable'],
            'tipo que o terminal não aceita (SNMP)' => [200, ['credentials' => [['kind' => 'snmp_v2c'] + $row], 'revision' => 1], 'unavailable'],
            'mais de duas' => [200, ['credentials' => [$row, $row, $row], 'revision' => 1], 'unavailable'],
        ];
    }

    public function test_the_candidates_are_only_the_profiles_a_read_credential_can_be_and_carry_no_secret(): void
    {
        $this->fake([
            '*/organizations/org-1/credentials*' => Http::response(['data' => [
                $this->profile('ok-ssh', 'ssh_password'), $this->profile('ok-key', 'ssh_key', ['username' => null]), $this->profile('ok-telnet', 'telnet_password', ['state' => 'expired']),
                $this->profile('snmp', 'snmp_v2c'), $this->profile('git', 'ssh_key', ['purpose' => 'git_export']), $this->profile('coleta', 'ssh_password'),
            ], 'next_cursor' => null]),
            '*/organizations/org-1/assets/asset-1/credentials' => Http::response(['data' => [['asset_id' => 'asset-1', 'credential_id' => 'coleta', 'priority' => 1, 'revision' => 1, 'name' => 'x', 'type' => 'ssh_password', 'state' => 'active', 'expires_at_unix_seconds' => null]]]),
        ]);

        $response = $this->withSession(['server_token' => self::TOKEN])->getJson(self::CREDENTIALS.'/candidates');

        $response->assertOk()->assertJsonPath('ok', true)->assertJsonPath('data.links_known', true)->assertJsonPath('data.truncated', false);
        $profiles = collect($response->json('data.profiles'))->keyBy('id');
        $this->assertSame(['ok-ssh', 'ok-key', 'ok-telnet', 'coleta'], $profiles->keys()->all(), 'SNMP e perfil de exportação Git nunca são oferecidos');
        $this->assertTrue($profiles['coleta']['in_collection'], 'já serve à coleta deste ativo: o SERVER recusaria (disjunção)');
        $this->assertFalse($profiles['ok-ssh']['in_collection']);
        $this->assertTrue($profiles['ok-telnet']['expired']);
        foreach ($profiles as $profile) {
            $this->assertEqualsCanonicalizing(['id', 'name', 'type', 'username', 'expired', 'in_collection'], array_keys($profile), 'só metadados da lista fechada');
        }
        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
    }

    public function test_the_candidates_degrade_to_unknown_collection_use_and_to_the_servers_refusal(): void
    {
        $this->fake([
            '*/organizations/org-1/credentials*' => Http::response(['data' => [$this->profile('ok-ssh', 'ssh_password')], 'next_cursor' => null]),
            '*/organizations/org-1/assets/asset-1/credentials' => Http::response([], 503),
        ]);
        $unknown = $this->withSession(['server_token' => self::TOKEN])->getJson(self::CREDENTIALS.'/candidates');
        $unknown->assertOk()->assertJsonPath('data.links_known', false)->assertJsonPath('data.profiles.0.in_collection', null);

        $this->fake(['*/organizations/org-1/credentials*' => Http::response(['code' => 'forbidden'], 403)]);
        $this->withSession(['server_token' => self::TOKEN])->getJson(self::CREDENTIALS.'/candidates')->assertOk()->assertJson(['ok' => false, 'state' => 'refused', 'status' => 403]);

        $this->fake(['*/organizations/org-1/credentials*' => Http::response([], 503)]);
        $this->withSession(['server_token' => self::TOKEN])->getJson(self::CREDENTIALS.'/candidates')->assertOk()->assertJson(['ok' => false, 'state' => 'unavailable']);
    }

    public function test_declaring_relays_the_profiles_the_declaration_the_revision_and_the_totp_only_in_the_body(): void
    {
        $shaped = $this->declared();
        $this->fake([self::CREDENTIALS_FAKE => Http::response($shaped)]);

        $response = $this->sendPut(self::CREDENTIALS, ['credential_ids' => ['cred-ro'], 'declaration' => true, 'totp_code' => self::TOTP, 'revision' => 5, 'idempotency_key' => self::KEY]);

        $response->assertOk()->assertJson(['ok' => true, 'data' => ['revision' => 5, 'credentials' => [['credential_id' => 'cred-ro', 'declared_by' => 'u-admin']]]]);
        $request = $this->sent('PUT', '/terminal-credentials');
        $this->assertNotNull($request);
        $this->assertSame(['credential_ids' => ['cred-ro'], 'declaration' => true, 'totp_code' => self::TOTP], $request->data());
        $this->assertSame('"5"', $request->header('If-Match')[0]);
        $this->assertSame(self::KEY, $request->header('Idempotency-Key')[0]);
        $this->assertTotpOnlyInTheServerBody($response);
    }

    private const CREDENTIALS_FAKE = '*/organizations/org-1/assets/asset-1/terminal-credentials';

    #[DataProvider('credentialRefusals')]
    public function test_the_refusals_of_the_declaration_reach_the_screen_with_their_code(int $status, array $body, array $expected): void
    {
        $this->fake([self::CREDENTIALS_FAKE => Http::response($body, $status)]);

        $response = $this->sendPut(self::CREDENTIALS, ['credential_ids' => ['cred-ro'], 'declaration' => true, 'totp_code' => self::TOTP, 'revision' => 5, 'idempotency_key' => self::KEY]);

        $response->assertStatus($status)->assertJson($expected);
        $this->assertTotpOnlyInTheServerBody($response);
    }

    public static function credentialRefusals(): array
    {
        return [
            'perfil já é da coleta (disjunção)' => [409, ['code' => 'credential_not_disjoint'], ['ok' => false, 'state' => 'refused', 'status' => 409, 'code' => 'credential_not_disjoint']],
            'TOTP errado' => [403, ['code' => 'reauthentication_failed'], ['ok' => false, 'code' => 'reauthentication_failed']],
            'TOTP bloqueado' => [429, ['code' => 'reauthentication_locked'], ['ok' => false, 'status' => 429, 'code' => 'reauthentication_locked']],
            'perfil mudou: redeclarar (revisão antiga)' => [412, ['code' => 'precondition_failed'], ['ok' => false, 'status' => 412]],
            'sem permissão' => [403, ['code' => 'forbidden'], ['ok' => false, 'status' => 403, 'code' => 'forbidden']],
            'perfil inválido para leitura' => [400, ['code' => 'invalid_request', 'errors' => ['credential_ids' => 'not_allowed']], ['ok' => false, 'errors' => ['credential_ids' => 'not_allowed']]],
        ];
    }

    #[DataProvider('invalidDeclarations')]
    public function test_an_invalid_declaration_never_reaches_the_server(array $input): void
    {
        $this->fake();

        $response = $this->sendPut(self::CREDENTIALS, $input + ['revision' => 5, 'idempotency_key' => self::KEY]);

        $response->assertStatus(400)->assertJson(['ok' => false, 'code' => 'invalid_request']);
        $this->assertNull($this->sent('PUT', '/terminal-credentials'));
    }

    public static function invalidDeclarations(): array
    {
        return [
            'mais de duas credenciais' => [['credential_ids' => ['a', 'b', 'c'], 'declaration' => true, 'totp_code' => '123456']],
            'a mesma duas vezes' => [['credential_ids' => ['a', 'a'], 'declaration' => true, 'totp_code' => '123456']],
            'identificador com caractere perigoso' => [['credential_ids' => ['../x'], 'declaration' => true, 'totp_code' => '123456']],
            'lista ausente' => [['declaration' => true, 'totp_code' => '123456']],
            'declaração ausente' => [['credential_ids' => ['a'], 'totp_code' => '123456']],
            'TOTP malformado' => [['credential_ids' => ['a'], 'declaration' => true, 'totp_code' => 'abcdef']],
        ];
    }

    public function test_an_empty_list_is_a_valid_unlink_and_a_malformed_answer_is_uncertain(): void
    {
        $this->fake([self::CREDENTIALS_FAKE => Http::response(['credentials' => [], 'revision' => 6])]);
        $this->sendPut(self::CREDENTIALS, ['credential_ids' => [], 'declaration' => true, 'totp_code' => self::TOTP, 'revision' => 5, 'idempotency_key' => self::KEY])
            ->assertOk()->assertJson(['ok' => true, 'data' => ['credentials' => [], 'revision' => 6]]);
        $this->assertSame([], $this->sent('PUT', '/terminal-credentials')->data()['credential_ids']);

        $this->fake([self::CREDENTIALS_FAKE => Http::response(['credentials' => [['kind' => 'snmp_v2c']], 'revision' => 6])]);
        $this->sendPut(self::CREDENTIALS, ['credential_ids' => ['x'], 'declaration' => true, 'totp_code' => self::TOTP, 'revision' => 5, 'idempotency_key' => self::KEY])->assertOk()->assertJson(['ok' => false, 'state' => 'uncertain']);
    }

    public function test_the_admin_routes_need_a_web_session_and_no_role_is_decided_locally(): void
    {
        $this->fake();
        $this->putJson(self::SETTINGS, ['telnet_enabled' => true, 'revision' => 1, 'idempotency_key' => self::KEY])->assertRedirect('/login');
        $this->putJson(self::CREDENTIALS, ['credential_ids' => [], 'declaration' => true, 'revision' => 1, 'idempotency_key' => self::KEY])->assertRedirect('/login');
        $this->getJson(self::CREDENTIALS.'/candidates')->assertRedirect('/login');
        $this->assertNull($this->sent('PUT', '/terminal-settings'));
        $this->assertNull($this->sent('PUT', '/terminal-credentials'));
    }
}

<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\Process\Process;
use Tests\Concerns\ReadsVueForms;
use Tests\TestCase;

/**
 * Exportação Git (03-T17, 03-T20) sobre a API REAL (admin.openapi.yaml). ServerApi falso por chamada. A WEB só adapta: quem decide
 * lista de hosts, divergência, o que sai e quem pode é o SERVER. Aqui se prova o que a tela lê, envia e repassa, que uma falha nunca
 * vira "vazio" nem "sucesso", que o estado de indisponibilidade aparece (lista de hosts ausente = fechado) e que o segredo da
 * credencial não passa por esta tela.
 */
class GitExportScreenTest extends TestCase
{
    use ReadsVueForms;

    private const TOKEN = 'git-export-token-0123456789abcdef0123456789abcdef0123456789abcdef012';

    private const BASE = 'http://127.0.0.1:8080/api/v1/organizations/org-1';

    private const COMMIT = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678';

    private const VERSION = 'a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5';

    private function destination(array $override = []): array
    {
        $status = ($override['status'] ?? []) + ['state' => 'ok', 'consecutive_failures' => 0, 'next_attempt_at_unix_seconds' => null, 'last_attempt_at_unix_seconds' => 1_777_000_100,
            'last_success_at_unix_seconds' => 1_777_000_100, 'last_error_code' => null, 'last_exported_commit' => self::COMMIT, 'diverged_at_unix_seconds' => null,
            'pending' => 2, 'exported' => 7, 'unchanged' => 1, 'refused' => 0, 'gone' => 0, 'lag_seconds' => null, 'stalled' => false];
        unset($override['status']);

        return $override + ['id' => 'dest-1', 'organization_id' => 'org-1', 'name' => 'configs', 'enabled' => true, 'url' => 'ssh://git@git.example.net/netops/configs.git',
            'branch' => 'main', 'base_dir' => '', 'author_name' => 'Tarântula', 'author_email' => 'tarantula@example.net', 'credential_id' => 'cred-g',
            'ssh_host_key' => 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample', 'ssh_host_key_fingerprint' => 'SHA256:abcDEF123', 'export_since_unix_seconds' => 1_776_000_000,
            'revision' => 3, 'created_at_unix_seconds' => 1_776_000_000, 'updated_at_unix_seconds' => 1_777_000_000, 'status' => $status];
    }

    private function listing(array $destinations = [], array $override = []): array
    {
        return $override + ['data' => $destinations, 'git_available' => true, 'export_configured' => true, 'host_allowlist_configured' => true, 'export_available' => true, 'protocols' => ['ssh', 'https']];
    }

    private function item(array $override = []): array
    {
        return $override + ['sequence' => 9, 'version_id' => self::VERSION, 'state' => 'exported', 'attempts' => 1, 'error_code' => null, 'commit' => self::COMMIT,
            'queued_at_unix_seconds' => 1_777_000_000, 'finished_at_unix_seconds' => 1_777_000_050];
    }

    private function profile(array $override = []): array
    {
        return $override + ['id' => 'cred-g', 'organization_id' => 'org-1', 'name' => 'repo-key', 'type' => 'ssh_key', 'purpose' => 'git_export', 'description' => 'privado', 'username' => 'git',
            'expires_at_unix_seconds' => null, 'state' => 'active', 'revision' => 1, 'secret_revision' => 1, 'created_at_unix_seconds' => 1, 'updated_at_unix_seconds' => 1];
    }

    /** SERVER feliz; o teste troca o que importa (a primeira rota que casar vale). */
    private function fake(array|callable $first = []): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake(is_callable($first) ? $first : $first + [
            '*/organizations/org-1/git-destinations' => Http::response($this->listing([$this->destination(), $this->destination(['id' => 'dest-2', 'name' => 'outro', 'enabled' => false])])),
            '*/organizations/org-1/git-destinations/dest-1/exports*' => Http::response(['data' => [$this->item()], 'next_cursor' => null]),
            '*/organizations/org-1/git-destinations/dest-2/exports*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/credentials*' => Http::response(['data' => [$this->profile()], 'next_cursor' => null]),
        ]);
    }

    private function authed()
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN]);
    }

    private function inertia(string $method, string $uri, array $payload = [])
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

    private function sent(string $method, string $contains): bool
    {
        return Http::recorded(fn (Request $request) => $request->method() === $method && str_contains($request->url(), $contains))->isNotEmpty();
    }

    private function last(string $method, string $suffix): Request
    {
        $found = Http::recorded(fn (Request $request) => $request->method() === $method && str_ends_with(strtok($request->url(), '?'), $suffix))->last();
        $this->assertNotNull($found, "$method $suffix não enviado");

        return $found[0];
    }

    // ---------------------------------------------------------------- leitura

    public function test_an_administrator_sees_the_destinations_their_state_the_profiles_and_the_recent_exports(): void
    {
        $this->fake();

        $this->authed()->get('/organizations/org-1/git-export')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Settings/GitExport')->where('state', 'ready')->has('destinations', 2)
            ->where('destinations.0.name', 'configs')->where('destinations.0.enabled', true)->where('destinations.0.revision', 3)->where('destinations.0.ssh_host_key_fingerprint', 'SHA256:abcDEF123')
            ->where('destinations.0.status.state', 'ok')->where('destinations.0.status.pending', 2)->where('destinations.0.status.last_exported_commit', self::COMMIT)
            ->where('gitAvailable', true)->where('exportConfigured', true)->where('hostAllowlistConfigured', true)->where('exportAvailable', true)
            ->where('selected', 'dest-1')->where('exports.state', 'ready')->where('exports.data.0.version_id', self::VERSION)->where('exports.data.0.state', 'exported')
            ->where('profiles.state', 'ready')->where('profiles.data.0.id', 'cred-g'));

        Http::assertSent(fn (Request $request) => str_ends_with($request->url(), '/git-destinations/dest-1/exports?limit=20'));
    }

    public function test_a_missing_or_false_allowlist_flag_means_the_export_is_unavailable_even_if_the_server_says_otherwise(): void
    {
        // Falha fechada: indicador ausente ou falso nunca vira "configurada"; `export_available: true` sozinho não basta.
        $without = $this->listing([$this->destination()]);
        unset($without['host_allowlist_configured']);
        $this->fake(['*/organizations/org-1/git-destinations' => Http::response($without)]);
        $this->authed()->get('/organizations/org-1/git-export')->assertInertia(fn (Assert $page) => $page
            ->where('state', 'ready')->where('hostAllowlistConfigured', false)->where('exportAvailable', false)->where('gitAvailable', true));

        $this->fake(['*/organizations/org-1/git-destinations' => Http::response($this->listing([], ['host_allowlist_configured' => false, 'export_available' => false]))]);
        $this->authed()->get('/organizations/org-1/git-export')->assertInertia(fn (Assert $page) => $page
            ->where('hostAllowlistConfigured', false)->where('exportAvailable', false)->where('destinations', [])->where('selected', null));
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), '/exports'));

        // Controle positivo: com a lista configurada e o git presente, o export fica disponível.
        $this->fake();
        $this->authed()->get('/organizations/org-1/git-export')->assertInertia(fn (Assert $page) => $page->where('hostAllowlistConfigured', true)->where('exportAvailable', true));

        $this->fake(['*/organizations/org-1/git-destinations' => Http::response($this->listing([], ['git_available' => false, 'export_available' => false]))]);
        $this->authed()->get('/organizations/org-1/git-export')->assertInertia(fn (Assert $page) => $page->where('gitAvailable', false)->where('exportAvailable', false)->where('hostAllowlistConfigured', true));
    }

    public function test_only_git_export_profiles_reach_the_screen_and_with_no_secret_bearing_metadata(): void
    {
        $this->fake(['*/organizations/org-1/credentials*' => Http::response(['data' => [
            $this->profile(), $this->profile(['id' => 'cred-a', 'name' => 'dispositivo', 'type' => 'ssh_password', 'purpose' => 'asset']),
            $this->profile(['id' => 'cred-x', 'name' => 'vencido', 'state' => 'expired']),
        ], 'next_cursor' => null])]);

        $this->authed()->get('/organizations/org-1/git-export')->assertInertia(fn (Assert $page) => $page
            ->has('profiles.data', 2)->where('profiles.data.0', ['id' => 'cred-g', 'name' => 'repo-key', 'type' => 'ssh_key', 'purpose' => 'git_export', 'state' => 'active'])
            ->where('profiles.data.1.state', 'expired'));
    }

    public function test_status_pass_through_keeps_stalled_diverged_and_fixed_codes_only(): void
    {
        $this->fake(['*/organizations/org-1/git-destinations' => Http::response($this->listing([
            $this->destination(['status' => ['state' => 'diverged', 'stalled' => true, 'last_error_code' => 'diverged', 'lag_seconds' => 4000, 'diverged_at_unix_seconds' => 1_777_000_200]]),
            $this->destination(['id' => 'dest-2', 'status' => ['state' => 'retrying', 'last_error_code' => "remote said: ssh://u:senha@x/\n", 'last_exported_commit' => 'texto qualquer']]),
        ]))]);

        $this->authed()->get('/organizations/org-1/git-export')->assertInertia(fn (Assert $page) => $page
            ->where('destinations.0.status.state', 'diverged')->where('destinations.0.status.stalled', true)->where('destinations.0.status.last_error_code', 'diverged')
            ->where('destinations.0.status.lag_seconds', 4000)
            // O que não é código fixo (texto do remoto) nunca chega à tela.
            ->where('destinations.1.status.last_error_code', null)->where('destinations.1.status.last_exported_commit', null));
    }

    public function test_a_member_who_is_not_an_administrator_gets_the_forbidden_state_and_no_names_or_calls(): void
    {
        $this->fake(['*/organizations/org-1/git-destinations' => Http::response(['code' => 'forbidden'], 403)]);

        $this->authed()->get('/organizations/org-1/git-export')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('state', 'forbidden')->where('destinations', [])->where('profiles.data', [])->where('exports.data', []));
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), '/exports') || str_contains($request->url(), '/credentials'));
    }

    public function test_states_unavailable_malformed_404_expired_and_connection_down(): void
    {
        $this->fake(['*/organizations/org-1/git-destinations' => Http::response(['code' => 'x'], 503)]);
        $this->authed()->get('/organizations/org-1/git-export')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable')->where('destinations', []));

        // Forma inesperada (destino sem estado, indicador que não é lista) nunca vira "sem destinos".
        foreach ([['data' => 'x'], ['data' => [['id' => 'd', 'name' => 'n']]], $this->listing([$this->destination(['status' => ['state' => 'qualquer']])])] as $body) {
            $this->fake(['*/organizations/org-1/git-destinations' => Http::response($body)]);
            $this->authed()->get('/organizations/org-1/git-export')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable')->where('destinations', []));
        }

        $this->fake(['*/organizations/org-1/git-destinations' => Http::response([], 404)]);
        $this->authed()->get('/organizations/org-1/git-export')->assertNotFound();

        $this->fake(['*/organizations/org-1/git-destinations' => Http::response([], 401)]);
        $this->authed()->get('/organizations/org-1/git-export')->assertRedirect('/login');

        $this->fake(fn () => throw new ConnectionException('down'));
        $this->authed()->get('/organizations/org-1/git-export')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable'));
    }

    public function test_a_failing_export_history_never_hides_the_destinations_nor_looks_empty(): void
    {
        foreach ([[503, 'unavailable'], [403, 'forbidden']] as [$status, $state]) {
            $this->fake(['*/git-destinations/dest-1/exports*' => Http::response(['code' => 'x'], $status)]);
            $this->authed()->get('/organizations/org-1/git-export')->assertInertia(fn (Assert $page) => $page
                ->where('state', 'ready')->has('destinations', 2)->where('exports.state', $state)->where('exports.data', []));
        }

        // Item fora da forma = histórico indisponível (nunca meia lista).
        $this->fake(['*/git-destinations/dest-1/exports*' => Http::response(['data' => [$this->item(), ['sequence' => 'x']], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/git-export')->assertInertia(fn (Assert $page) => $page->where('exports.state', 'unavailable')->where('exports.data', []));

        $this->fake(['*/git-destinations/dest-1/exports*' => Http::response([], 401)]);
        $this->authed()->get('/organizations/org-1/git-export')->assertRedirect('/login');
    }

    public function test_the_selected_destination_filter_and_cursor_are_whitelisted_before_calling_the_server(): void
    {
        $this->fake();
        $this->authed()->get('/organizations/org-1/git-export?destination=dest-2&state=refused&cursor=abc')->assertInertia(fn (Assert $page) => $page
            ->where('selected', 'dest-2')->where('exportFilter', 'refused'));
        Http::assertSent(fn (Request $request) => str_ends_with($request->url(), '/git-destinations/dest-2/exports?limit=20&state=refused&cursor=abc'));

        // Destino que não está na lista e filtro fora do vocabulário voltam ao padrão; nada vai ao SERVER com o valor do navegador.
        $this->fake();
        $this->authed()->get('/organizations/org-1/git-export?destination=dest-9&state=drop%20table')->assertInertia(fn (Assert $page) => $page->where('selected', 'dest-1')->where('exportFilter', null));
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'dest-9') || str_contains($request->url(), 'drop'));
    }

    // ---------------------------------------------------------------- criar

    private function createPayload(array $override = []): array
    {
        return $override + ['name' => 'novo', 'url' => 'https://git.example.net/netops/configs.git', 'branch' => 'main', 'base_dir' => 'cfg', 'author_name' => 'Tarântula',
            'author_email' => 'tarantula@example.net', 'credential_id' => 'cred-h', 'idempotency_key' => 'git-key-00001'];
    }

    public function test_create_forwards_the_fields_with_the_idempotency_key_and_no_ssh_host_key_for_https(): void
    {
        $this->fake(['*/organizations/org-1/git-destinations' => Http::response($this->destination(['enabled' => false]), 201)]);

        $this->inertia('POST', '/organizations/org-1/git-export/destinations', $this->createPayload(['ssh_host_key' => '', 'base_dir' => '']))->assertRedirect()->assertSessionHas('success');

        $request = $this->last('POST', '/git-destinations');
        $this->assertTrue($request->hasHeader('Idempotency-Key', 'git-key-00001'));
        $this->assertSame(['name' => 'novo', 'url' => 'https://git.example.net/netops/configs.git', 'branch' => 'main', 'base_dir' => '', 'author_name' => 'Tarântula',
            'author_email' => 'tarantula@example.net', 'credential_id' => 'cred-h'], $request->data());
    }

    public function test_create_sends_the_ssh_host_key_when_given(): void
    {
        $this->fake(['*/organizations/org-1/git-destinations' => Http::response($this->destination(), 201)]);

        $this->inertia('POST', '/organizations/org-1/git-export/destinations', $this->createPayload(['url' => 'ssh://git@git.example.net/r.git', 'ssh_host_key' => 'ssh-ed25519 AAAAexample']))->assertRedirect()->assertSessionHas('success');

        $this->assertSame('ssh-ed25519 AAAAexample', $this->last('POST', '/git-destinations')->data()['ssh_host_key']);
    }

    public static function invalidCreates(): array
    {
        return [
            'sem nome' => [['name' => ''], 'name'],
            'sem url' => [['url' => ''], 'url'],
            'sem ramo' => [['branch' => ''], 'branch'],
            'sem credencial' => [['credential_id' => ''], 'credential_id'],
            'credencial que reescreve o caminho' => [['credential_id' => '../x'], 'credential_id'],
            'sem autor' => [['author_name' => ''], 'author_name'],
            'sem e-mail' => [['author_email' => ''], 'author_email'],
            'url longa demais' => [['url' => 'https://h.example/'.str_repeat('a', 300)], 'url'],
            'chave sem idempotência' => [['idempotency_key' => ''], 'idempotency_key'],
        ];
    }

    #[DataProvider('invalidCreates')]
    public function test_an_invalid_create_never_reaches_the_server(array $override, string $field): void
    {
        $this->fake();

        $this->inertia('POST', '/organizations/org-1/git-export/destinations', $this->createPayload($override))->assertRedirect()->assertSessionHasErrors($field);
        $this->assertFalse($this->sent('POST', '/git-destinations'));
    }

    public static function createFailures(): array
    {
        return [
            'lista de hosts ausente' => [400, ['code' => 'invalid', 'errors' => ['url' => 'host_allowlist_required']], 'url', 'lista de hosts permitidos'],
            'host fora da lista' => [400, ['code' => 'invalid', 'errors' => ['url' => 'host_not_allowed']], 'url', 'lista de hosts permitidos'],
            'perfil de dispositivo no destino' => [400, ['code' => 'invalid', 'errors' => ['credential_id' => 'purpose_not_allowed']], 'credential_id', 'finalidade'],
            'tipo que não serve' => [400, ['code' => 'invalid', 'errors' => ['credential_id' => 'type_not_supported']], 'credential_id', 'não serve ao endereço'],
            'chave de host ausente' => [400, ['code' => 'invalid', 'errors' => ['ssh_host_key' => 'required']], 'ssh_host_key', 'obrigatório'],
            'chave de host inválida' => [400, ['code' => 'invalid', 'errors' => ['ssh_host_key' => 'invalid_host_key']], 'ssh_host_key', 'known_hosts'],
            'nome repetido' => [409, ['code' => 'git_destination_name_exists'], 'name', 'Já existe um destino'],
            'quinto destino' => [409, ['code' => 'too_many_git_destinations'], 'git', '4 destinos'],
            'sem permissão' => [403, ['code' => 'forbidden'], 'git', 'Só administradores'],
            'organização inexistente' => [404, ['code' => 'not_found'], 'git', 'não encontrado'],
        ];
    }

    #[DataProvider('createFailures')]
    public function test_create_failures_are_clear_and_on_the_right_field(int $status, array $body, string $field, string $contains): void
    {
        $this->fake(['*/organizations/org-1/git-destinations' => Http::response($body, $status)]);

        $this->inertia('POST', '/organizations/org-1/git-export/destinations', $this->createPayload())->assertRedirect()->assertSessionHasErrors($field);
        $this->assertStringContainsString($contains, $this->errors()[$field]);
    }

    public function test_a_5xx_or_a_dropped_connection_on_create_is_an_uncertain_result(): void
    {
        $this->fake(['*/organizations/org-1/git-destinations' => Http::response(['code' => 'internal'], 500)]);
        $this->inertia('POST', '/organizations/org-1/git-export/destinations', $this->createPayload())->assertRedirect();
        $this->assertStringContainsString('Não foi possível confirmar o resultado', $this->errors()['git']);

        $this->fake(fn () => throw new ConnectionException('down'));
        $this->inertia('POST', '/organizations/org-1/git-export/destinations', $this->createPayload())->assertRedirect();
        $this->assertStringContainsString('Não foi possível confirmar o resultado', $this->errors()['git']);
    }

    public function test_a_401_on_a_mutation_ends_the_web_session(): void
    {
        $this->fake(['*/organizations/org-1/git-destinations' => Http::response([], 401)]);

        $this->inertia('POST', '/organizations/org-1/git-export/destinations', $this->createPayload())->assertRedirect('/login');
    }

    // ---------------------------------------------------------------- editar, ligar, apagar

    public function test_update_sends_only_the_changed_fields_with_if_match_and_the_key(): void
    {
        $this->fake(['*/git-destinations/dest-1' => Http::response($this->destination(['branch' => 'release', 'revision' => 4]))]);

        $this->inertia('PATCH', '/organizations/org-1/git-export/destinations/dest-1', ['branch' => 'release', 'revision' => 3, 'idempotency_key' => 'git-key-00002'])->assertRedirect()->assertSessionHas('success');

        $request = $this->last('PATCH', '/git-destinations/dest-1');
        $this->assertSame(['branch' => 'release'], $request->data());
        $this->assertTrue($request->hasHeader('If-Match', '"3"'));
        $this->assertTrue($request->hasHeader('Idempotency-Key', 'git-key-00002'));
    }

    public function test_update_turns_a_destination_on_with_a_real_boolean_and_clears_the_directory_with_an_empty_string(): void
    {
        $this->fake(['*/git-destinations/dest-1' => Http::response($this->destination())]);

        $this->inertia('PATCH', '/organizations/org-1/git-export/destinations/dest-1', ['enabled' => true, 'base_dir' => '', 'ssh_host_key' => '', 'revision' => 3, 'idempotency_key' => 'git-key-00003'])->assertRedirect();

        // `base_dir` vazio = raiz do repositório (não null); a chave do host em branco não é enviada (o SERVER a descarta ao sair de ssh).
        $this->assertSame(['enabled' => true, 'base_dir' => ''], $this->last('PATCH', '/git-destinations/dest-1')->data());
    }

    public function test_update_with_nothing_to_change_or_a_bad_body_never_reaches_the_server(): void
    {
        $this->fake();

        $this->inertia('PATCH', '/organizations/org-1/git-export/destinations/dest-1', ['revision' => 3, 'idempotency_key' => 'git-key-00004'])->assertRedirect();
        $this->assertSame('Nenhuma alteração para salvar.', $this->errors()['git']);
        $this->inertia('PATCH', '/organizations/org-1/git-export/destinations/dest-1', ['enabled' => 'talvez', 'revision' => 3, 'idempotency_key' => 'git-key-00004'])->assertSessionHasErrors('enabled');
        $this->inertia('PATCH', '/organizations/org-1/git-export/destinations/dest-1', ['branch' => 'x', 'idempotency_key' => 'git-key-00004'])->assertSessionHasErrors('revision');
        $this->assertFalse($this->sent('PATCH', '/git-destinations'));
    }

    public function test_changing_the_base_directory_flashes_the_warning_the_server_returned_and_only_that_one(): void
    {
        $this->fake(['*/git-destinations/dest-1' => Http::response($this->destination(['warnings' => ['base_dir_changed_previous_files_remain']]))]);
        $this->inertia('PATCH', '/organizations/org-1/git-export/destinations/dest-1', ['base_dir' => 'novo', 'revision' => 3, 'idempotency_key' => 'git-key-00005'])
            ->assertRedirect()->assertSessionHas('gitWarning', 'base_dir_changed_previous_files_remain');

        $this->fake(['*/git-destinations/dest-1' => Http::response($this->destination(['warnings' => ['<script>']]))]);
        $this->inertia('PATCH', '/organizations/org-1/git-export/destinations/dest-1', ['base_dir' => 'novo', 'revision' => 3, 'idempotency_key' => 'git-key-00006'])->assertRedirect()->assertSessionMissing('gitWarning');
    }

    public function test_the_warning_flash_reaches_the_screen(): void
    {
        $this->fake();

        $this->authed()->withSession(['gitWarning' => 'base_dir_changed_previous_files_remain'])->get('/organizations/org-1/git-export')
            ->assertInertia(fn (Assert $page) => $page->where('warning', 'base_dir_changed_previous_files_remain'));
    }

    public static function updateFailures(): array
    {
        return [
            'revisão velha' => [412, ['code' => 'precondition_failed'], 'revision', 'mudou desde a leitura'],
            'sem If-Match' => [428, ['code' => 'precondition_required'], 'revision', 'mudou desde a leitura'],
            'nome repetido' => [409, ['code' => 'git_destination_name_exists'], 'name', 'Já existe um destino'],
            'tipo de credencial' => [400, ['code' => 'invalid', 'errors' => ['credential_id' => 'type_not_supported']], 'credential_id', 'não serve ao endereço'],
            'sem permissão' => [403, ['code' => 'forbidden'], 'git', 'Só administradores'],
        ];
    }

    #[DataProvider('updateFailures')]
    public function test_update_failures_are_clear(int $status, array $body, string $field, string $contains): void
    {
        $this->fake(['*/git-destinations/dest-1' => Http::response($body, $status)]);

        $this->inertia('PATCH', '/organizations/org-1/git-export/destinations/dest-1', ['branch' => 'x', 'revision' => 3, 'idempotency_key' => 'git-key-00007'])->assertRedirect()->assertSessionHasErrors($field);
        $this->assertStringContainsString($contains, $this->errors()[$field]);
    }

    public function test_delete_needs_the_confirmation_and_sends_if_match(): void
    {
        $this->fake(['*/git-destinations/dest-1' => Http::response('', 204)]);

        $this->inertia('DELETE', '/organizations/org-1/git-export/destinations/dest-1', ['revision' => 3, 'idempotency_key' => 'git-key-00008'])->assertSessionHasErrors('confirm');
        $this->assertFalse($this->sent('DELETE', '/git-destinations'));

        $this->inertia('DELETE', '/organizations/org-1/git-export/destinations/dest-1', ['revision' => 3, 'confirm' => true, 'idempotency_key' => 'git-key-00008'])->assertRedirect()->assertSessionHas('success');
        $request = $this->last('DELETE', '/git-destinations/dest-1');
        $this->assertTrue($request->hasHeader('If-Match', '"3"'));

        $this->fake(['*/git-destinations/dest-1' => Http::response(['code' => 'precondition_failed'], 412)]);
        $this->inertia('DELETE', '/organizations/org-1/git-export/destinations/dest-1', ['revision' => 3, 'confirm' => true, 'idempotency_key' => 'git-key-00009'])->assertSessionHasErrors('revision');
    }

    // ---------------------------------------------------------------- testar, executar, reconhecer

    public function test_testing_a_destination_flashes_the_result_and_changes_nothing(): void
    {
        $this->fake(['*/git-destinations/dest-1/test' => Http::response(['destination_id' => 'dest-1', 'ok' => true, 'error_code' => null, 'branch_exists' => false])]);

        $this->inertia('POST', '/organizations/org-1/git-export/destinations/dest-1/test')->assertRedirect()
            ->assertSessionHas('gitTest', ['destination_id' => 'dest-1', 'ok' => true, 'error_code' => null, 'branch_exists' => false]);

        $this->fake(['*/git-destinations/dest-1/test' => Http::response(['destination_id' => 'dest-1', 'ok' => false, 'error_code' => 'remote_unreachable', 'branch_exists' => null])]);
        $this->inertia('POST', '/organizations/org-1/git-export/destinations/dest-1/test')->assertSessionHas('gitTest.ok', false)->assertSessionHas('gitTest.error_code', 'remote_unreachable');
    }

    public function test_a_test_answer_with_an_unexpected_shape_is_uncertain_not_ok(): void
    {
        $this->fake(['*/git-destinations/dest-1/test' => Http::response(['ok' => 'sim'])]);

        $this->inertia('POST', '/organizations/org-1/git-export/destinations/dest-1/test')->assertRedirect()->assertSessionMissing('gitTest')->assertSessionHasErrors('git');
    }

    public static function operationFailures(): array
    {
        return [
            'teste limitado' => ['test', 429, ['code' => 'git_export_test_rate_limited'], 'Testes demais'],
            'vagas ocupadas' => ['test', 503, ['code' => 'git_export_busy'], 'vagas de trabalho Git ocupadas'],
            'sem exportador' => ['run', 503, ['code' => 'git_export_unavailable'], 'sem o exportador Git'],
            'execução em andamento' => ['run', 409, ['code' => 'git_export_run_in_progress'], 'execução deste destino em andamento'],
            'destino desligado' => ['run', 409, ['code' => 'git_destination_disabled'], 'desligado'],
            'não divergente' => ['acknowledge-divergence', 409, ['code' => 'not_diverged'], 'não está parado por divergência'],
            'sem permissão' => ['run', 403, ['code' => 'forbidden'], 'Só administradores'],
            'destino apagado' => ['test', 404, ['code' => 'not_found'], 'não encontrado'],
        ];
    }

    #[DataProvider('operationFailures')]
    public function test_operation_failures_are_definite_and_clear(string $action, int $status, array $body, string $contains): void
    {
        $this->fake(['*/git-destinations/dest-1/'.$action => Http::response($body, $status)]);

        $this->inertia('POST', '/organizations/org-1/git-export/destinations/dest-1/'.$action, ['confirm' => true])->assertRedirect()->assertSessionHasErrors('git');
        $this->assertStringContainsString($contains, $this->errors()['git']);
    }

    public function test_a_generic_5xx_or_a_dropped_connection_on_run_is_uncertain(): void
    {
        $this->fake(['*/git-destinations/dest-1/run' => Http::response(['code' => 'internal'], 500)]);
        $this->inertia('POST', '/organizations/org-1/git-export/destinations/dest-1/run', ['confirm' => true])->assertRedirect();
        $this->assertStringContainsString('Não foi possível confirmar o resultado', $this->errors()['git']);

        $this->fake(fn () => throw new ConnectionException('down'));
        $this->inertia('POST', '/organizations/org-1/git-export/destinations/dest-1/run', ['confirm' => true])->assertRedirect();
        $this->assertStringContainsString('Não foi possível confirmar o resultado', $this->errors()['git']);
    }

    public function test_running_now_needs_the_specific_confirmation_before_anything_is_sent(): void
    {
        $this->fake(['*/git-destinations/dest-1/run' => Http::response(['destination_id' => 'dest-1', 'result' => 'done', 'queued' => 2, 'exported' => 2, 'unchanged' => 0, 'refused' => 0, 'error_code' => null, 'diverged' => false])]);

        $this->inertia('POST', '/organizations/org-1/git-export/destinations/dest-1/run')->assertSessionHasErrors('confirm');
        $this->inertia('POST', '/organizations/org-1/git-export/destinations/dest-1/run', ['confirm' => false])->assertSessionHasErrors('confirm');
        $this->assertFalse($this->sent('POST', '/run'));

        $this->inertia('POST', '/organizations/org-1/git-export/destinations/dest-1/run', ['confirm' => true])->assertRedirect()
            ->assertSessionHas('gitRun', ['destination_id' => 'dest-1', 'result' => 'done', 'error_code' => null, 'diverged' => false, 'queued' => 2, 'exported' => 2, 'unchanged' => 0, 'refused' => 0]);
    }

    public function test_a_run_that_failed_at_the_destination_is_flashed_as_failed_never_as_success(): void
    {
        $this->fake(['*/git-destinations/dest-1/run' => Http::response(['destination_id' => 'dest-1', 'result' => 'failed', 'queued' => 1, 'exported' => 0, 'unchanged' => 0, 'refused' => 0, 'error_code' => 'diverged', 'diverged' => true])]);

        $this->inertia('POST', '/organizations/org-1/git-export/destinations/dest-1/run', ['confirm' => true])->assertRedirect()
            ->assertSessionHas('gitRun.result', 'failed')->assertSessionHas('gitRun.error_code', 'diverged')->assertSessionHas('gitRun.diverged', true)->assertSessionMissing('success');
    }

    public function test_a_run_answer_with_an_unexpected_shape_is_uncertain(): void
    {
        foreach ([['result' => 'done'], ['destination_id' => 'dest-1', 'result' => 'sucesso', 'queued' => 0, 'exported' => 0, 'unchanged' => 0, 'refused' => 0, 'diverged' => false], ['result' => 'done', 'queued' => -1, 'exported' => 0, 'unchanged' => 0, 'refused' => 0, 'diverged' => false]] as $body) {
            $this->fake(['*/git-destinations/dest-1/run' => Http::response($body)]);
            $this->inertia('POST', '/organizations/org-1/git-export/destinations/dest-1/run', ['confirm' => true])->assertRedirect()->assertSessionMissing('gitRun')->assertSessionHasErrors('git');
        }
    }

    public function test_acknowledging_a_divergence_needs_the_confirmation_and_the_flash_reaches_the_screen(): void
    {
        $this->fake(['*/git-destinations/dest-1/acknowledge-divergence' => Http::response($this->destination(['status' => ['state' => 'idle']]))]);

        $this->inertia('POST', '/organizations/org-1/git-export/destinations/dest-1/acknowledge-divergence')->assertSessionHasErrors('confirm');
        $this->assertFalse($this->sent('POST', '/acknowledge-divergence'));
        $this->inertia('POST', '/organizations/org-1/git-export/destinations/dest-1/acknowledge-divergence', ['confirm' => true])->assertRedirect()->assertSessionHas('success');

        $this->fake();
        $run = ['destination_id' => 'dest-1', 'result' => 'failed', 'error_code' => 'diverged', 'diverged' => true, 'queued' => 1, 'exported' => 0, 'unchanged' => 0, 'refused' => 0];
        $this->authed()->withSession(['gitRun' => $run, 'gitTest' => ['destination_id' => 'dest-1', 'ok' => true, 'error_code' => null, 'branch_exists' => true]])->get('/organizations/org-1/git-export')
            ->assertInertia(fn (Assert $page) => $page->where('lastRun.result', 'failed')->where('lastTest.ok', true));
    }

    public function test_route_ids_that_could_rewrite_the_server_path_never_reach_it(): void
    {
        $this->fake();

        foreach (['..', '.', '%2e%2e', 'a%2Fb', '.hidden'] as $id) {
            $this->inertia('POST', "/organizations/org-1/git-export/destinations/$id/run", ['confirm' => true])->assertNotFound();
            $this->inertia('DELETE', "/organizations/org-1/git-export/destinations/$id", ['revision' => 1, 'confirm' => true, 'idempotency_key' => 'git-key-00010'])->assertNotFound();
        }
        $this->assertFalse($this->sent('POST', '/run'));
        $this->assertFalse($this->sent('DELETE', '/git-destinations'));
    }

    // ---------------------------------------------------------------- Vue -> PHP

    /** O que `createBody` (Node) monta é o que o PHP valida; o diálogo tem os campos que ele usa. */
    public function test_the_create_body_built_by_the_lib_is_accepted_by_the_controller_and_matches_the_dialog_form(): void
    {
        $url = 'file:///'.ltrim(str_replace('\\', '/', resource_path('js/lib/gitExport.ts')), '/');
        $script = "import * as m from '$url'; const d = { name: ' repo ', url: ' ssh://git@git.example.net/r.git ', branch: 'main', base_dir: '', author_name: 'Tarântula', author_email: 'a@example.net', credential_id: 'cred-g', ssh_host_key: ' ssh-ed25519 AAAA ' }; process.stdout.write(JSON.stringify(m.createBody(d)));";
        $process = new Process(['node', '--input-type=module', '-e', $script]);
        $process->run();
        $this->assertTrue($process->isSuccessful(), $process->getErrorOutput());
        $body = json_decode($process->getOutput(), true);

        $this->assertSame(['author_email', 'author_name', 'base_dir', 'branch', 'credential_id', 'name', 'ssh_host_key', 'url'], collect(array_keys($body))->sort()->values()->all());
        $form = $this->vueFormKeys('Components/GitDestinationDialog.vue');
        foreach (array_keys($body) as $key) {
            $this->assertContains($key, $form, "O formulário do diálogo não tem `$key`");
        }

        $this->fake(['*/organizations/org-1/git-destinations' => Http::response($this->destination(), 201)]);
        $this->inertia('POST', '/organizations/org-1/git-export/destinations', $body + ['idempotency_key' => 'git-key-00011'])->assertRedirect()->assertSessionHasNoErrors();
        $sent = $this->last('POST', '/git-destinations')->data();
        $this->assertSame('repo', $sent['name']);
        $this->assertSame('ssh://git@git.example.net/r.git', $sent['url']);
        $this->assertSame('ssh-ed25519 AAAA', $sent['ssh_host_key']);
    }

    public function test_the_dialog_never_puts_a_secret_field_in_its_form(): void
    {
        foreach (['password', 'secret', 'token', 'private_key', 'passphrase'] as $name) {
            $this->assertNotContains($name, $this->vueFormKeys('Components/GitDestinationDialog.vue'), "O diálogo não pode ter `$name`: a credencial é um perfil somente-escrita.");
        }
    }
}

<?php

namespace Tests\Feature;

use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Response as Psr7Response;
use GuzzleHttp\Psr7\Utils;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\AssertionFailedError;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Message\StreamInterface;
use Tests\TestCase;

/**
 * WEB do terminal remoto (05-T9), v1 somente leitura, sobre a API REAL do SERVER (05-T7). ServerApi falso por rota. Prova o que a WEB lê (aba),
 * o que repassa (pedido do ticket, encerramento, gravação em fluxo) e o que NUNCA faz: decidir permissão, guardar o ticket (sessão, cache, log) ou
 * acumular a gravação decifrada. O cliente do navegador (protocolo, sequências hostis, colagem) é provado em tests/js/terminal_*.test.mjs.
 */
class TerminalSessionTest extends TestCase
{
    private const TOKEN = 'terminal-token-0123456789abcdef0123456789abcdef0123456789abcdef0123456';

    /** Ticket sentinela (64 hexadecimais, como o do SERVER): se aparecer fora da resposta ao navegador, houve vazamento. */
    private const TICKET = 'feedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedface';

    private const SESSION = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    private const KEY = 'terminal-key-0123456789';

    private const POST = '/organizations/org-1/assets/asset-1/terminal-sessions';

    private function asset(): array
    {
        return ['id' => 'asset-1', 'organization_id' => 'org-1', 'hostname' => 'sw-01.example.net', 'display_name' => 'Switch 01', 'management_ip' => '192.0.2.10',
            'vendor' => 'Example', 'platform' => null, 'model' => 'S-1', 'serial_number' => null, 'os_version' => null, 'site' => null, 'site_id' => null, 'rack' => null,
            'tenant' => null, 'asset_role' => null, 'environment' => null, 'criticality' => null, 'status' => 'active', 'observed_status' => 'unknown', 'tags' => [],
            'custom_fields' => (object) [], 'revision' => 1, 'deleted_at_unix_seconds' => null];
    }

    private function row(array $override = []): array
    {
        return $override + ['id' => self::SESSION, 'asset_id' => 'asset-1', 'user_id' => 'u1', 'mode' => 'read', 'transport' => 'ssh', 'reason' => 'Conferir a VLAN 100 do uplink',
            'state' => 'closed', 'close_reason' => 'user_closed', 'idle_seconds' => 600, 'max_seconds' => 14400, 'recording' => true, 'bytes_in' => 10, 'bytes_out' => 2048,
            'created_at_unix_seconds' => 1760000000, 'opened_at_unix_seconds' => 1760000005, 'ended_at_unix_seconds' => 1760000100];
    }

    private function availability(array $read = ['available' => true], bool $online = true, bool $telnet = false): array
    {
        return ['agent_online' => $online, 'read' => $read, 'telnet_available' => $telnet];
    }

    private function created(array $override = []): array
    {
        return $override + ['id' => self::SESSION, 'asset_id' => 'asset-1', 'state' => 'pending', 'mode' => 'read', 'transport' => 'ssh', 'ticket' => self::TICKET,
            'ticket_expires_at_unix_seconds' => 1760000060, 'ws_path' => '/api/v1/terminal/ws', 'subprotocol' => 'tarantula.terminal.v1', 'idle_seconds' => 600,
            'max_seconds' => 14400, 'recording' => false];
    }

    /** SERVER feliz para a página do dispositivo; o teste troca o que importa (a primeira rota que casar vale). */
    private function fake(array $first = [], bool $admin = true): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake($first + [
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => false]),
            '*/organizations/org-1/memberships*' => $admin ? Http::response(['data' => [], 'next_cursor' => null]) : Http::response(['code' => 'forbidden'], 403),
            '*/organizations/org-1/sites*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/assets/asset-1/terminal-availability' => Http::response($this->availability()),
            '*/organizations/org-1/assets/asset-1/terminal-credentials' => $admin ? Http::response(['credentials' => [], 'revision' => 1]) : Http::response(['code' => 'forbidden'], 403),
            '*/organizations/org-1/terminal-sessions?*' => Http::response(['data' => [$this->row()], 'next_cursor' => null]),
            '*/organizations/org-1/assets/asset-1' => Http::response($this->asset()),
            '*/api/v1/organizations?limit=50' => Http::response(['data' => [['id' => 'org-1', 'name' => 'org-um', 'status' => 'active']], 'next_cursor' => null]),
            '*/api/v1/instance' => Http::response(['instance_name' => 'inst', 'revision' => 1]),
        ]);
    }

    private function open(string $query = '?tab=terminal')
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/assets/asset-1'.$query);
    }

    private function ask(string $uri, array $data = [])
    {
        return $this->withSession(['server_token' => self::TOKEN])->postJson($uri, $data);
    }

    private function sent(string $method, string $suffix): ?Request
    {
        $found = Http::recorded(fn (Request $request) => $request->method() === $method && str_ends_with(strtok($request->url(), '?'), $suffix))->last();

        return $found[0] ?? null;
    }

    /** Nada do `needle` pode estar na sessão, no cache nem nos logs do processo (o ticket e a saída decifrada só passam pela resposta). */
    private function assertNoTraceOf(string $needle): void
    {
        $this->assertStringNotContainsString($needle, json_encode(session()->all(), JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR), 'vazou na sessão');
        $store = Cache::getStore();
        $property = new \ReflectionProperty($store, 'storage');
        $this->assertStringNotContainsString($needle, serialize($property->getValue($store)), 'vazou no cache');
        foreach (glob(storage_path('logs/*')) ?: [] as $log) {
            $this->assertStringNotContainsString($needle, (string) file_get_contents($log), "vazou no log $log");
        }
    }

    // ---------------------------------------------------------------- a aba

    public function test_terminal_tab_reads_availability_and_the_recent_sessions_of_this_asset(): void
    {
        $this->fake();

        $this->open()->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Assets/Show')->where('tab', 'terminal')->where('isAdministrator', true)
            ->where('terminal.availability.state', 'ready')->where('terminal.availability.data.readAvailable', true)->where('terminal.availability.data.agentOnline', true)
            ->where('terminal.availability.data.telnetAvailable', false)->where('terminal.availability.data.readReason', null)
            ->where('terminal.sessions.state', 'ready')->where('terminal.sessions.data.0.id', self::SESSION)->where('terminal.sessions.data.0.close_reason', 'user_closed')
            ->where('terminal.sessions.data.0.recording', true)->where('terminal.sessions.nextCursor', null));
        $query = $this->sent('GET', '/organizations/org-1/terminal-sessions');
        $this->assertNotNull($query);
        parse_str((string) parse_url($query->url(), PHP_URL_QUERY), $params);
        $this->assertSame('asset-1', $params['asset'], 'só as sessões deste dispositivo');
        $this->assertArrayNotHasKey('user', $params, 'a WEB nunca pede as sessões de outra pessoa: o SERVER filtra por papel');
    }

    public function test_other_tabs_do_not_read_terminal_data(): void
    {
        $this->fake();

        $this->open('')->assertInertia(fn (Assert $page) => $page->where('tab', 'cadastro')->where('terminal', null));
        $this->assertNull($this->sent('GET', '/terminal-availability'));
    }

    #[DataProvider('reasons')]
    public function test_availability_reason_reaches_the_screen_as_the_server_said_it(string $reason): void
    {
        $this->fake(['*/terminal-availability' => Http::response($this->availability(['available' => false, 'reason' => $reason], $reason !== 'agent_offline'))]);

        $this->open()->assertInertia(fn (Assert $page) => $page->where('terminal.availability.data.readAvailable', false)->where('terminal.availability.data.readReason', $reason));
    }

    public static function reasons(): array
    {
        return array_map(fn (string $reason): array => [$reason], ['no_permission', 'not_eligible', 'asset_not_served', 'agent_offline', 'agent_outdated', 'telnet_not_allowed', 'no_read_credential', 'host_key_unapproved']);
    }

    public function test_unknown_reason_never_reaches_the_screen_as_text(): void
    {
        $this->fake(['*/terminal-availability' => Http::response($this->availability(['available' => false, 'reason' => '<b>texto novo</b>']))]);

        $this->open()->assertInertia(fn (Assert $page) => $page->where('terminal.availability.data.readReason', null)->where('terminal.availability.data.readAvailable', false));
    }

    public function test_availability_failures_are_states_never_available(): void
    {
        foreach ([[403, 'forbidden'], [404, 'not_found'], [503, 'unavailable'], [500, 'unavailable']] as [$status, $state]) {
            $this->fake(['*/terminal-availability' => Http::response(['code' => 'x'], $status)]);
            $this->open()->assertInertia(fn (Assert $page) => $page->where('terminal.availability.state', $state)->where('terminal.availability.data', null));
        }
        $this->fake(['*/terminal-availability' => Http::response(['agent_online' => 'sim'])]);
        $this->open()->assertInertia(fn (Assert $page) => $page->where('terminal.availability.state', 'unavailable'));
    }

    public function test_a_session_row_outside_the_contract_invalidates_the_whole_list(): void
    {
        $this->fake(['*/terminal-sessions?*' => Http::response(['data' => [$this->row(), ['id' => 'nao-e-um-id', 'state' => 'closed']], 'next_cursor' => null])]);

        $this->open()->assertInertia(fn (Assert $page) => $page->where('terminal.sessions.state', 'unavailable')->where('terminal.sessions.data', []));
    }

    public function test_sessions_page_by_cursor_and_the_reason_text_is_data(): void
    {
        $this->fake(['*/terminal-sessions?*' => Http::response(['data' => [$this->row(['reason' => '<script>alert(1)</script> motivo'])], 'next_cursor' => 'c2'])]);

        $this->open('?tab=terminal&cursor=c1')->assertInertia(fn (Assert $page) => $page->where('terminal.sessions.nextCursor', 'c2')->where('terminal.sessions.data.0.reason', '<script>alert(1)</script> motivo'));
        parse_str((string) parse_url($this->sent('GET', '/organizations/org-1/terminal-sessions')->url(), PHP_URL_QUERY), $params);
        $this->assertSame('c1', $params['cursor']);
    }

    public function test_session_list_forbidden_or_down_is_a_state_of_the_list_not_an_empty_list(): void
    {
        $this->fake(['*/terminal-sessions?*' => Http::response(['code' => 'forbidden'], 403)]);
        $this->open()->assertInertia(fn (Assert $page) => $page->where('terminal.sessions.state', 'forbidden')->where('terminal.availability.state', 'ready'));
        $this->fake(['*/terminal-sessions?*' => Http::response([], 503)]);
        $this->open()->assertInertia(fn (Assert $page) => $page->where('terminal.sessions.state', 'unavailable'));
    }

    public function test_expired_session_on_the_tab_ends_the_web_session(): void
    {
        $this->fake(['*/terminal-availability' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->open()->assertRedirect('/login');
        $this->assertNull(session('server_token'));
    }

    // ---------------------------------------------------------------- pedido do ticket

    public function test_open_forwards_reason_transport_and_idempotency_key_and_never_a_mode(): void
    {
        $this->fake(['*/terminal-sessions' => Http::response($this->created(), 201)]);

        $this->ask(self::POST, ['reason' => 'Conferir a VLAN 100 do uplink', 'transport' => 'ssh', 'cols' => 120, 'rows' => 40, 'mode' => 'write', 'idempotency_key' => self::KEY])->assertOk();

        $request = $this->sent('POST', '/assets/asset-1/terminal-sessions');
        $this->assertNotNull($request);
        $this->assertSame(['reason' => 'Conferir a VLAN 100 do uplink', 'transport' => 'ssh', 'cols' => 120, 'rows' => 40], $request->data(), 'a v1 é leitura: `mode` nunca sai da WEB');
        $this->assertSame(self::KEY, $request->header('Idempotency-Key')[0]);
        $this->assertStringContainsString('Bearer '.self::TOKEN, $request->header('Authorization')[0]);
    }

    public function test_the_ticket_reaches_the_browser_only_in_a_no_store_response(): void
    {
        $this->fake(['*/terminal-sessions' => Http::response($this->created(), 201)]);

        $response = $this->ask(self::POST, ['reason' => 'Conferir a VLAN 100 do uplink', 'idempotency_key' => self::KEY]);

        $response->assertOk()->assertJson(['ok' => true, 'data' => ['id' => self::SESSION, 'ticket' => self::TICKET, 'mode' => 'read', 'ws_path' => '/api/v1/terminal/ws', 'subprotocol' => 'tarantula.terminal.v1']]);
        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        $this->assertStringNotContainsString(self::TICKET, (string) $response->headers->get('Location'));
        $this->assertSame(1, substr_count($response->getContent(), self::TICKET));
    }

    public function test_the_ticket_is_in_no_session_cache_or_log_after_the_request(): void
    {
        $this->fake(['*/terminal-sessions' => Http::response($this->created(), 201)]);

        $response = $this->ask(self::POST, ['reason' => 'Conferir a VLAN 100 do uplink', 'idempotency_key' => self::KEY]);

        $this->assertStringContainsString(self::TICKET, $response->getContent(), 'controle: o sentinela está na resposta e é procurado nos outros lugares');
        $this->assertNoTraceOf(self::TICKET);
        $this->assertSame(0, Http::recorded(fn (Request $request) => str_contains($request->url(), self::TICKET) || str_contains((string) json_encode($request->data()), self::TICKET))->count(), 'o ticket não volta ao SERVER');
        // E a prova de que o detector funciona: plantar o sentinela na sessão o faz achar.
        session()->put('plantado', self::TICKET);
        $this->expectException(AssertionFailedError::class);
        $this->assertNoTraceOf(self::TICKET);
    }

    public function test_a_replay_of_the_same_key_returns_the_session_without_a_ticket(): void
    {
        $this->fake(['*/terminal-sessions' => Http::response($this->created(['ticket' => null]), 200)]);

        $this->ask(self::POST, ['reason' => 'Conferir a VLAN 100 do uplink', 'idempotency_key' => self::KEY])->assertOk()->assertJson(['ok' => true, 'data' => ['ticket' => null]]);
    }

    public function test_a_response_outside_the_contract_is_never_handed_to_the_browser(): void
    {
        foreach ([
            $this->created(['ws_path' => 'wss://evil.example/ws']), $this->created(['subprotocol' => 'outro']), $this->created(['mode' => 'write']), $this->created(['ticket' => 'curto']),
            $this->created(['id' => 'nao-hex']), $this->created(['recording' => 'sim']),
        ] as $body) {
            $this->fake(['*/terminal-sessions' => Http::response($body, 201)]);
            $this->ask(self::POST, ['reason' => 'Conferir a VLAN 100 do uplink', 'idempotency_key' => self::KEY])->assertJson(['ok' => false, 'state' => 'uncertain']);
        }
    }

    #[DataProvider('refusals')]
    public function test_server_refusals_reach_the_screen_with_their_code_and_nothing_is_decided_locally(int $status, array $problem, array $expected): void
    {
        $this->fake(['*/terminal-sessions' => Http::response($problem, $status, ['Retry-After' => '9'])]);

        $response = $this->ask(self::POST, ['reason' => 'Conferir a VLAN 100 do uplink', 'idempotency_key' => self::KEY]);

        $response->assertStatus($status)->assertJson(['ok' => false] + $expected);
        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
    }

    public static function refusals(): array
    {
        return [
            'AGENT offline' => [409, ['code' => 'terminal_agent_offline'], ['state' => 'refused', 'code' => 'terminal_agent_offline']],
            'AGENT desatualizado' => [409, ['code' => 'terminal_agent_outdated'], ['state' => 'refused', 'code' => 'terminal_agent_outdated']],
            'sem credencial de leitura' => [409, ['code' => 'terminal_no_read_credential'], ['state' => 'refused', 'code' => 'terminal_no_read_credential']],
            'Telnet não permitido' => [409, ['code' => 'terminal_telnet_not_allowed'], ['state' => 'refused', 'code' => 'terminal_telnet_not_allowed']],
            'chave de host' => [409, ['code' => 'terminal_host_key_unapproved'], ['state' => 'refused', 'code' => 'terminal_host_key_unapproved']],
            'ativo não atendido' => [409, ['code' => 'asset_not_served'], ['state' => 'refused', 'code' => 'asset_not_served']],
            'modo de escrita' => [422, ['code' => 'terminal_mode_unsupported'], ['state' => 'refused', 'code' => 'terminal_mode_unsupported']],
            'limite' => [429, ['code' => 'terminal_limit_reached', 'scope' => 'user'], ['state' => 'refused', 'code' => 'terminal_limit_reached', 'retry_after' => 9]],
            'sem permissão' => [403, ['code' => 'forbidden'], ['state' => 'refused', 'status' => 403]],
            'ativo inexistente' => [404, ['code' => 'not_found'], ['state' => 'refused', 'status' => 404]],
            'terminal indisponível (WebSocket desligado)' => [503, ['code' => 'terminal_unavailable'], ['state' => 'refused', 'status' => 503, 'code' => 'terminal_unavailable']],
            'transporte indisponível' => [503, ['code' => 'terminal_transport_unavailable'], ['state' => 'refused', 'code' => 'terminal_transport_unavailable']],
            'sem chave de gravação' => [503, ['code' => 'recording_unavailable'], ['state' => 'refused', 'code' => 'recording_unavailable']],
        ];
    }

    public function test_a_5xx_or_a_dead_server_after_sending_is_uncertain_never_not_opened(): void
    {
        $this->fake(['*/terminal-sessions' => Http::response(['code' => 'database_unavailable'], 503)]);
        $this->ask(self::POST, ['reason' => 'Conferir a VLAN 100 do uplink', 'idempotency_key' => self::KEY])->assertJson(['ok' => false, 'state' => 'uncertain']);
        $this->fake(['*/terminal-sessions' => fn () => throw new ConnectionException('fora')]);
        $this->ask(self::POST, ['reason' => 'Conferir a VLAN 100 do uplink', 'idempotency_key' => self::KEY])->assertJson(['ok' => false, 'state' => 'uncertain']);
    }

    public function test_expired_server_session_on_open_ends_the_web_session(): void
    {
        $this->fake(['*/terminal-sessions' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->ask(self::POST, ['reason' => 'Conferir a VLAN 100 do uplink', 'idempotency_key' => self::KEY])->assertStatus(401)->assertJson(['ok' => false, 'state' => 'unauthorized']);
        $this->assertNull(session('server_token'));
    }

    #[DataProvider('invalidOpenings')]
    public function test_the_form_is_checked_here_but_only_its_shape_and_nothing_reaches_the_server_when_wrong(array $data, string $field): void
    {
        $this->fake();

        $this->ask(self::POST, $data + ['idempotency_key' => self::KEY])->assertStatus(400)->assertJson(['ok' => false, 'state' => 'refused', 'code' => 'invalid_request', 'errors' => [$field => 'invalid_value']]);
        $this->assertNull($this->sent('POST', '/terminal-sessions'));
    }

    public static function invalidOpenings(): array
    {
        return [
            'motivo curto' => [['reason' => 'curto'], 'reason'],
            'motivo longo' => [['reason' => str_repeat('a', 501)], 'reason'],
            'sem motivo' => [[], 'reason'],
            'transporte desconhecido' => [['reason' => 'Conferir a VLAN 100 do uplink', 'transport' => 'rsh'], 'transport'],
            'colunas fora da faixa' => [['reason' => 'Conferir a VLAN 100 do uplink', 'cols' => 5], 'cols'],
        ];
    }

    public function test_the_idempotency_key_is_mandatory(): void
    {
        $this->fake();

        $this->ask(self::POST, ['reason' => 'Conferir a VLAN 100 do uplink'])->assertStatus(400)->assertJson(['errors' => ['idempotency_key' => 'invalid_value']]);
        $this->assertNull($this->sent('POST', '/terminal-sessions'));
    }

    public function test_without_a_web_session_there_is_no_call_to_the_server(): void
    {
        $this->fake();

        $this->postJson(self::POST, ['reason' => 'Conferir a VLAN 100 do uplink', 'idempotency_key' => self::KEY])->assertRedirect('/login');
        $this->assertNull($this->sent('POST', '/terminal-sessions'));
    }

    /** Papel, grant e interruptor são do SERVER: o mesmo pedido responde o que ele disser, qualquer que seja o usuário da WEB. */
    public function test_the_web_decides_nothing_it_repasses_for_every_role_and_shows_what_the_server_said(): void
    {
        foreach ([['reader', false, 201], ['reader_without_grant', false, 403], ['operator', false, 201], ['org_admin', true, 201], ['global_admin', true, 403]] as [$role, $global, $status]) {
            $this->fake([
                '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => $role, 'display_name' => $role, 'is_global_administrator' => $global]),
                '*/terminal-sessions' => Http::response($status === 201 ? $this->created() : ['code' => 'forbidden'], $status),
            ]);
            $response = $this->ask(self::POST, ['reason' => 'Conferir a VLAN 100 do uplink', 'idempotency_key' => self::KEY]);
            $response->assertStatus($status === 201 ? 200 : 403);
            $this->assertNotNull($this->sent('POST', '/terminal-sessions'), "$role: o pedido sempre chega ao SERVER, que decide");
        }
    }

    public function test_forced_url_without_permission_is_a_plain_403_without_text(): void
    {
        $this->fake(['*/terminal-sessions' => Http::response(['code' => 'forbidden', 'detail' => 'Papel Leitor não tem terminal.open'], 403)]);

        $response = $this->ask(self::POST, ['reason' => 'Conferir a VLAN 100 do uplink', 'idempotency_key' => self::KEY]);

        $response->assertStatus(403)->assertJsonMissingPath('detail');
        $this->assertStringNotContainsString('terminal.open', $response->getContent());
    }

    // ---------------------------------------------------------------- encerrar

    public function test_close_forwards_with_the_idempotency_key_and_returns_only_the_state(): void
    {
        $this->fake(['*/terminal-sessions/'.self::SESSION.'/close' => Http::response(['id' => self::SESSION, 'state' => 'closing'], 202)]);

        $this->ask('/organizations/org-1/terminal-sessions/'.self::SESSION.'/close', ['idempotency_key' => self::KEY])->assertOk()->assertJson(['ok' => true, 'data' => ['state' => 'closing']]);

        $request = $this->sent('POST', '/terminal-sessions/'.self::SESSION.'/close');
        $this->assertNotNull($request);
        $this->assertSame(self::KEY, $request->header('Idempotency-Key')[0]);
    }

    public function test_close_shows_the_server_refusal_and_a_non_hex_session_id_never_matches_a_route(): void
    {
        $this->fake(['*/terminal-sessions/'.self::SESSION.'/close' => Http::response(['code' => 'forbidden'], 403)]);
        $this->ask('/organizations/org-1/terminal-sessions/'.self::SESSION.'/close', ['idempotency_key' => self::KEY])->assertStatus(403)->assertJson(['ok' => false, 'status' => 403]);
        $this->ask('/organizations/org-1/terminal-sessions/..%2Fx/close', ['idempotency_key' => self::KEY])->assertNotFound();
    }

    // ---------------------------------------------------------------- gravação em fluxo (M12)

    private function recordingStream(int $bytes, string $first): StreamInterface
    {
        $generator = (function () use ($bytes, $first) {
            yield $first."\n";
            $sent = strlen($first) + 1;
            $line = str_repeat('0', 65535)."\n";
            while ($sent < $bytes) {
                yield $line;
                $sent += strlen($line);
            }
        })();

        return Utils::streamFor($generator);
    }

    /** Roda o fluxo da resposta SEM acumular: cada pedaço passa por um callback que só conta e procura o sentinela. */
    private function drain($response, string $needle): array
    {
        $seen = ['bytes' => 0, 'found' => false];
        ob_start(function (string $chunk) use (&$seen, $needle): string {
            $seen['bytes'] += strlen($chunk);
            $seen['found'] = $seen['found'] || str_contains($chunk, $needle);

            return '';
        }, 1);
        try {
            $response->baseResponse->sendContent();
        } finally {
            ob_end_clean();
        }

        return $seen;
    }

    public function test_the_recording_is_streamed_with_download_headers_and_the_server_stream_is_requested(): void
    {
        $this->fake(['*/recording' => fn () => Create::promiseFor(new Psr7Response(200, ['Content-Type' => 'application/x-ndjson'], Utils::streamFor("{\"format\":\"v1\"}\n{\"output_hex\":\"00\"}\n")))]);

        $response = $this->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/terminal-sessions/'.self::SESSION.'/recording');

        $response->assertOk();
        $this->assertSame('application/x-ndjson', $response->headers->get('Content-Type'));
        $this->assertSame('attachment; filename="terminal-'.self::SESSION.'.ndjson"', $response->headers->get('Content-Disposition'));
        $this->assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));
        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        $this->assertSame("{\"format\":\"v1\"}\n{\"output_hex\":\"00\"}\n", $response->streamedContent());
        $this->assertNotNull($this->sent('GET', '/terminal-sessions/'.self::SESSION.'/recording'));
    }

    public function test_the_recording_has_no_total_deadline_only_an_idle_timeout_per_read_and_the_proxy_does_not_buffer_it(): void
    {
        // B1/M3 (revisão do Sênior): o `timeout` do Guzzle é prazo de relógio da resposta inteira e cortaria em silêncio um download longo; o que
        // vale é o silêncio do SERVER (`read_timeout`). E o nginx não pode guardar a gravação (X-Accel-Buffering).
        $options = null;
        $this->fake(['*/recording' => function ($request, array $given) use (&$options) {
            $options = $given;

            return Create::promiseFor(new Psr7Response(200, ['Content-Type' => 'application/x-ndjson'], Utils::streamFor("{\"format\":\"v1\"}\n")));
        }]);

        $response = $this->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/terminal-sessions/'.self::SESSION.'/recording');

        $this->assertNotNull($options, 'o pedido ao SERVER foi feito');
        $this->assertTrue($options['stream']);
        $this->assertEquals(0, $options['timeout'], 'sem prazo total: uma gravação de 64 MiB pode levar minutos');
        $this->assertEquals(30, $options['read_timeout'], 'só o silêncio do SERVER derruba o repasse');
        $this->assertSame('no', $response->headers->get('X-Accel-Buffering'));
        // Controle: as respostas comuns da WEB (ServerApi) seguem com o prazo curto; só a rota da gravação o desliga.
        $this->assertNotSame('no', $this->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/assets/asset-1?tab=terminal')->headers->get('X-Accel-Buffering'));
    }

    public function test_a_recording_of_64_mib_flows_through_without_piling_up_in_memory_files_logs_or_sessions(): void
    {
        $needle = 'SENTINELA-DECIFRADA-7f3a';
        $size = 64 * 1024 * 1024;
        $this->fake(['*/recording' => fn () => Create::promiseFor(new Psr7Response(200, ['Content-Type' => 'application/x-ndjson'], $this->recordingStream($size, '{"output":"'.$needle.'"}')))]);
        $started = time();
        $response = $this->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/terminal-sessions/'.self::SESSION.'/recording');

        memory_reset_peak_usage();
        $before = memory_get_usage();
        $seen = $this->drain($response, $needle);
        $peak = memory_get_peak_usage() - $before;

        $this->assertGreaterThanOrEqual($size, $seen['bytes']);
        $this->assertTrue($seen['found'], 'controle: o sentinela decifrado chegou ao navegador');
        // Pico medido no repasse de 64 MiB: um pedaço de leitura (64 KiB) mais o trabalho do PHP; nunca perto do tamanho da gravação.
        fwrite(STDERR, sprintf("\n[05-T9 M12] repasse de %d MiB: pico de memoria acima da linha de base = %.2f MiB\n", $size / 1048576, $peak / 1048576));
        $this->assertLessThan(8 * 1024 * 1024, $peak, 'o repasse acumulou a gravação em memória');
        $this->assertNoTraceOf($needle);
        // Arquivo temporário: nenhum criado durante o repasse pode ser grande (o repasse não passa por disco). Outros processos/testes podem
        // escrever na pasta ao mesmo tempo, por isso só os arquivos NOVOS e grandes contam.
        $big = array_filter(glob(sys_get_temp_dir().'/*') ?: [], fn (string $file): bool => is_file($file) && (int) @filemtime($file) >= $started && (int) @filesize($file) >= 1024 * 1024);
        $this->assertSame([], array_values($big), 'um arquivo temporário grande apareceu durante o repasse');
        $this->assertSame(0, Http::recorded(fn (Request $request) => str_contains((string) json_encode($request->data()), $needle))->count());
    }

    #[DataProvider('recordingFailures')]
    public function test_recording_refusals_are_plain_statuses_without_body_text(int $server, int $web): void
    {
        $this->fake(['*/recording' => Http::response(['code' => 'x', 'detail' => 'Sessão não gravada'], $server)]);

        $response = $this->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/terminal-sessions/'.self::SESSION.'/recording');

        $response->assertStatus($web);
        $this->assertStringNotContainsString('Sessão não gravada', $response->getContent());
        $this->assertNull($response->headers->get('Content-Disposition'));
    }

    public static function recordingFailures(): array
    {
        return ['sem permissão' => [403, 403], 'não gravada' => [404, 404], 'SERVER falhou' => [500, 503], 'SERVER indisponível' => [503, 503]];
    }

    public function test_recording_with_an_expired_session_goes_to_login_and_a_dead_server_is_503(): void
    {
        $this->fake(['*/recording' => Http::response(['code' => 'unauthorized'], 401)]);
        $this->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/terminal-sessions/'.self::SESSION.'/recording')->assertRedirect('/login');

        $this->fake(['*/recording' => fn () => throw new ConnectionException('fora')]);
        $this->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/terminal-sessions/'.self::SESSION.'/recording')->assertStatus(503);
    }

    public function test_recording_without_a_web_session_never_reaches_the_server(): void
    {
        $this->fake();

        $this->get('/organizations/org-1/terminal-sessions/'.self::SESSION.'/recording')->assertRedirect('/login');
        $this->assertNull($this->sent('GET', '/recording'));
    }
}

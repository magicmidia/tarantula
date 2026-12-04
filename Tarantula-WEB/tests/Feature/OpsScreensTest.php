<?php

namespace Tests\Feature;

use App\Services\ServerApi;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Concerns\ReadsVueForms;
use Tests\TestCase;

/**
 * 04-T14: Alertas, Notificações, Agendas e janelas, Logs do AGENT e Relatório de problema, sobre a API REAL (admin.openapi.yaml), com o SERVER
 * simulado por chamada. A WEB só adapta: quem decide estado, silêncio, teto, destino, autorização e papel é o SERVER. Aqui se prova o que a tela
 * lê, o que envia (corpo, `Idempotency-Key`, `If-Match`), que uma falha nunca vira "vazio" nem "sucesso" e que o segredo nunca chega ao navegador.
 */
class OpsScreensTest extends TestCase
{
    use ReadsVueForms;

    private const TOKEN = 'ops-token-0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab';

    private const ORG = 'http://127.0.0.1:8080/api/v1/organizations/org-1';

    private const SLACK_PATH = '/services/T000/B000/xoxb-SEGREDO-DO-SLACK';

    private const HMAC = 'chave-hmac-plantada-0123456789abcdef0123456789';

    private function alert(array $override = []): array
    {
        return $override + ['id' => 'al-1', 'type' => 'agent_offline', 'severity' => 'critical', 'state' => 'open', 'subject' => ['kind' => 'agent', 'id' => 'a1b2', 'hostname' => null],
            'detail' => ['minutes' => 15], 'first_seen_at_unix_seconds' => 1_777_000_000, 'last_seen_at_unix_seconds' => 1_777_000_900, 'occurrences' => 3,
            'acknowledged_by' => null, 'acknowledged_at_unix_seconds' => null, 'silenced_until_unix_seconds' => null, 'silenced_by' => null, 'resolved_at_unix_seconds' => null,
            'resolution' => null, 'resolved_by' => null, 'recurrence_of' => null, 'resolution_mode' => 'auto', 'revision' => 4];
    }

    private function counts(): array
    {
        $one = fn (int $c, int $m, int $l) => ['critical' => $c, 'medium' => $m, 'low' => $l, 'total' => $c + $m + $l];

        return ['open' => $one(2, 1, 0), 'acknowledged' => $one(0, 1, 0), 'resolved' => $one(5, 0, 0), 'silenced' => 1];
    }

    private function channel(array $override = []): array
    {
        return $override + ['schema' => 'tarantula.channel/v1', 'id' => 'ch-1', 'name' => 'plantão', 'enabled' => true, 'kind' => 'webhook', 'revision' => 2,
            'created_at_unix_seconds' => 1, 'updated_at_unix_seconds' => 2, 'webhook' => ['url' => 'https://hooks.example.net'.self::SLACK_PATH, 'format' => 'slack_text', 'credential_profile_id' => 'cred-n'],
            // Plantados: o SERVER NÃO os manda, mas se mandasse a tela não pode repassá-los.
            'secret' => self::HMAC, 'token' => self::HMAC];
    }

    /** SERVER feliz para um administrador; o teste troca o que importa (a primeira rota que casar vale). */
    private function fake(array|callable $first = []): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake(is_callable($first) ? $first : $first + [
            '*/organizations/org-1/memberships*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/problem-reports*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/alerts?*' => Http::response(['data' => [$this->alert(), $this->alert(['id' => 'al-2', 'state' => 'acknowledged', 'severity' => 'medium', 'resolution_mode' => 'manual'])], 'next_cursor' => 'c2', 'counts' => $this->counts()]),
            '*/organizations/org-1/alert-settings' => Http::response(['revision' => 3, 'settings' => [
                ['type' => 'agent_offline', 'severity' => 'critical', 'resolution' => 'auto', 'never_disabled' => false, 'enabled' => true, 'unit' => 'minutes', 'threshold' => 15, 'default_threshold' => 15, 'min_threshold' => 5, 'max_threshold' => 1440, 'availability' => 'available', 'unavailable_reason' => null],
                ['type' => 'host_key_changed', 'severity' => 'critical', 'resolution' => 'auto', 'never_disabled' => true, 'enabled' => true, 'unit' => null, 'threshold' => null, 'default_threshold' => null, 'min_threshold' => null, 'max_threshold' => null, 'availability' => 'available', 'unavailable_reason' => null],
                ['type' => 'agent_disk_full', 'severity' => 'critical', 'resolution' => 'auto', 'never_disabled' => false, 'enabled' => true, 'unit' => null, 'threshold' => null, 'default_threshold' => null, 'min_threshold' => null, 'max_threshold' => null, 'availability' => 'unavailable', 'unavailable_reason' => 'agent_does_not_report_storage'],
            ]]),
            '*/organizations/org-1/notification-channels*' => Http::response(['data' => [$this->channel(), $this->channel(['id' => 'ch-2', 'name' => 'e-mail', 'kind' => 'email', 'webhook' => null, 'email' => ['to' => ['ops@example.net'], 'subject_prefix' => '[T]']])], 'next_cursor' => null]),
            '*/organizations/org-1/notification-rules*' => Http::response(['data' => [['id' => 'r-1', 'name' => 'críticos', 'channel_ids' => ['ch-1'], 'alert_types' => 'all', 'min_severity' => 'critical', 'mode' => 'immediate', 'enabled' => true, 'revision' => 1]], 'next_cursor' => null]),
            '*/organizations/org-1/notification-deliveries*' => Http::response(['data' => [['id' => 'd-1', 'channel_id' => 'ch-1', 'alert_id' => 'al-1', 'event' => 'opened', 'state' => 'dead', 'attempts' => 8, 'last_error' => 'remote_unreachable', 'manual_of' => null,
                'created_at_unix_seconds' => 1_777_000_000, 'delivered_at_unix_seconds' => null, 'next_attempt_at_unix_seconds' => 1_777_000_100]], 'next_cursor' => null]),
            '*/organizations/org-1/credentials*' => Http::response(['data' => [
                ['id' => 'cred-n', 'name' => 'hook', 'type' => 'https_token', 'purpose' => 'notification', 'state' => 'active', 'revision' => 1],
                ['id' => 'cred-a', 'name' => 'ssh', 'type' => 'ssh_password', 'purpose' => 'asset', 'state' => 'active', 'revision' => 1],
            ], 'next_cursor' => null]),
            '*/notification-destinations' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/schedules?*' => Http::response(['data' => [$this->schedule(), $this->schedule(['id' => 'sp', 'kind' => 'policy_evaluation', 'name' => 'avaliação', 'managed_by' => 'policy', 'target' => ['policy_id' => 'pol-1']])], 'next_cursor' => null]),
            '*/organizations/org-1/change-windows*' => Http::response(['data' => [['id' => 'w-1', 'name' => 'noite', 'state' => 'active', 'enabled' => true, 'revision' => 2, 'scope' => ['kind' => 'all'], 'cron' => '0 2 * * *', 'time_zone' => 'UTC', 'duration_minutes' => 120]], 'next_cursor' => null]),
        ]);
    }

    private function schedule(array $override = []): array
    {
        return $override + ['id' => 's-1', 'kind' => 'config', 'name' => 'noturna', 'state' => 'active', 'effective_state' => 'running', 'revision' => 5, 'model_sha256' => str_repeat('a', 64), 'flow' => null,
            'target' => ['asset_id' => 'as-1'], 'cadence' => ['type' => 'cron', 'expression' => '0 2 * * *', 'time_zone' => 'UTC', 'seconds' => null], 'next_run_at_unix_seconds' => 1_777_100_000,
            'authorization' => ['authorized_by' => 'u9', 'authorized_until_unix_seconds' => 1_790_000_000, 'in_force' => true], 'managed_by' => 'schedules'];
    }

    /** Papel: `admin` (vínculos 200), `operator` (relatório 200, vínculos 403) ou `reader` (os dois 403). */
    private function role(string $role): array
    {
        return match ($role) {
            'operator' => ['*/organizations/org-1/memberships*' => Http::response([], 403)],
            'reader' => ['*/organizations/org-1/memberships*' => Http::response([], 403), '*/organizations/org-1/problem-reports*' => Http::response([], 403)],
            default => [],
        };
    }

    private function authed(bool $global = false)
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN, 'server_user' => ['id' => 'u1', 'username' => 'ana', 'display_name' => 'Ana', 'is_global_administrator' => $global]]);
    }

    private function inertia(string $method, string $uri, array $payload = [], bool $global = false)
    {
        return $this->authed($global)->json($method, $uri, $payload, ['X-Inertia' => 'true', 'X-Requested-With' => 'XMLHttpRequest', 'Accept' => 'text/html, application/xhtml+xml']);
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

    // ================================================================ Alertas: leitura

    public function test_alerts_list_defaults_to_open_passes_filters_and_keeps_counts_of_the_whole_organization(): void
    {
        $this->fake();
        $this->authed()->get('/organizations/org-1/alerts?severity=critical&type=agent_offline&silenced=1&cursor=abc123')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Alerts/Index')->where('page.state', 'ready')->has('page.data', 2)->where('page.nextCursor', 'c2')->where('filters.state', 'open')
            ->where('page.counts.open.total', 3)->where('page.counts.resolved.total', 5)->where('page.counts.silenced', 1)->where('page.data.0.subject.kind', 'agent'));
        $query = $this->last('GET', '/organizations/org-1/alerts')->url();
        foreach (['state=open', 'severity=critical', 'type=agent_offline', 'silenced=true', 'cursor=abc123', 'limit=25'] as $expected) {
            $this->assertStringContainsString($expected, $query);
        }
    }

    public function test_hostile_filters_are_dropped_and_never_reach_the_server(): void
    {
        $this->fake();
        $this->authed()->get('/organizations/org-1/alerts?state=drop&severity=x&type=a%20b%26state%3Dresolved&cursor=ev%0Ail')->assertOk();
        $url = $this->last('GET', '/organizations/org-1/alerts')->url();
        $this->assertStringContainsString('state=open', $url);
        $this->assertStringNotContainsString('resolved', $url);
        $this->assertStringNotContainsString('evil', $url);
        $this->assertStringNotContainsString('severity', $url);
    }

    public function test_alert_failures_never_look_like_an_empty_list(): void
    {
        foreach ([[500, 'unavailable'], [403, 'forbidden'], [429, 'busy']] as [$status, $state]) {
            $this->fake(['*/organizations/org-1/alerts?*' => Http::response(['code' => 'x'], $status)]);
            $this->authed()->get('/organizations/org-1/alerts')->assertInertia(fn (Assert $page) => $page->where('page.state', $state)->where('page.data', [])->where('page.counts', null));
        }
        // Forma inesperada (contadores ausentes, alerta sem estado) é indisponível, nunca "sem alertas".
        foreach ([['data' => [], 'next_cursor' => null], ['data' => [['id' => 'x']], 'next_cursor' => null, 'counts' => $this->counts()]] as $body) {
            $this->fake(['*/organizations/org-1/alerts?*' => Http::response($body)]);
            $this->authed()->get('/organizations/org-1/alerts')->assertInertia(fn (Assert $page) => $page->where('page.state', 'unavailable'));
        }
        $this->fake(fn () => throw new ConnectionException('down'));
        $this->authed()->get('/organizations/org-1/alerts')->assertInertia(fn (Assert $page) => $page->where('page.state', 'unavailable'));
        $this->fake(['*/organizations/org-1/alerts?*' => Http::response([], 401)]);
        $this->authed()->get('/organizations/org-1/alerts')->assertRedirect('/login');
        $this->fake(['*/organizations/org-1/alerts?*' => Http::response([], 404)]);
        $this->authed()->get('/organizations/org-1/alerts')->assertNotFound();
    }

    public function test_the_screen_gets_only_known_alert_fields_and_scalar_detail(): void
    {
        $this->fake(['*/organizations/org-1/alerts?*' => Http::response(['data' => [$this->alert(['detail' => ['minutes' => 15, 'nested' => ['x' => 1], 'texto' => '<script>alert(1)</script>'], 'segredo' => self::HMAC])], 'next_cursor' => null, 'counts' => $this->counts()])]);
        $response = $this->authed()->get('/organizations/org-1/alerts');
        $this->assertStringNotContainsString(self::HMAC, $response->getContent());
        $response->assertInertia(fn (Assert $page) => $page->missing('page.data.0.segredo')->missing('page.data.0.detail.nested')->where('page.data.0.detail.texto', '<script>alert(1)</script>'));
    }

    #[DataProvider('roles')]
    public function test_buttons_follow_the_capability_hint_per_role(string $role, bool $admin, bool $operate): void
    {
        $this->fake($this->role($role));
        $this->authed()->get('/organizations/org-1/alerts')->assertInertia(fn (Assert $page) => $page->where('caps.admin', $admin)->where('caps.operate', $operate));
    }

    public static function roles(): array
    {
        return ['administrador' => ['admin', true, true], 'operador' => ['operator', false, true], 'leitor' => ['reader', false, false]];
    }

    public function test_the_global_administrator_gets_every_hint_even_without_a_membership(): void
    {
        $this->fake($this->role('reader'));
        $this->authed(global: true)->get('/organizations/org-1/alerts')->assertInertia(fn (Assert $page) => $page->where('caps.admin', true)->where('caps.operate', true)->where('caps.global', true));
    }

    public function test_alert_detail_has_the_immutable_trail_and_maps_not_found(): void
    {
        $this->fake(['*/organizations/org-1/alerts/al-1' => Http::response($this->alert() + ['events' => [['id' => 1, 'event' => 'opened', 'actor_user_id' => null, 'detail' => ['minutes' => 15], 'at_unix_seconds' => 1_777_000_000]]])]);
        $this->authed()->get('/organizations/org-1/alerts/al-1')->assertInertia(fn (Assert $page) => $page->component('Alerts/Show')->where('state', 'ready')->where('alert.events.0.event', 'opened')->where('alert.revision', 4));
        $this->fake(['*/organizations/org-1/alerts/nope' => Http::response([], 404)]);
        $this->authed()->get('/organizations/org-1/alerts/nope')->assertInertia(fn (Assert $page) => $page->where('state', 'not_found')->where('alert', null));
        // "settings" não é um id de alerta: a rota própria vem antes.
        $this->fake();
        $this->authed()->get('/organizations/org-1/alerts/settings')->assertInertia(fn (Assert $page) => $page->component('Alerts/Settings'));
    }

    // ================================================================ Alertas: mutações

    public function test_acknowledge_sends_if_match_idempotency_key_and_no_body_and_needs_both(): void
    {
        $this->fake(['*/alerts/al-1/acknowledge' => Http::response($this->alert(['state' => 'acknowledged', 'revision' => 5]))]);
        $this->inertia('POST', '/organizations/org-1/alerts/al-1/acknowledge', ['revision' => 4, 'idempotency_key' => 'key-ack-0001'])->assertRedirect();
        $request = $this->last('POST', '/alerts/al-1/acknowledge');
        $this->assertSame('"4"', $request->header('If-Match')[0]);
        $this->assertSame('key-ack-0001', $request->header('Idempotency-Key')[0]);
        $this->assertSame('Bearer '.self::TOKEN, $request->header('Authorization')[0]);

        Http::swap(new Factory);
        Http::fake();
        $this->inertia('POST', '/organizations/org-1/alerts/al-1/acknowledge', ['revision' => 4])->assertRedirect()->assertSessionHasErrors();
        $this->inertia('POST', '/organizations/org-1/alerts/al-1/acknowledge', ['idempotency_key' => 'key-ack-0001'])->assertRedirect()->assertSessionHasErrors();
        Http::assertNothingSent();
    }

    public function test_silence_computes_now_plus_the_chosen_hours_and_only_accepts_the_offered_choices(): void
    {
        $this->fake(['*/alerts/al-1/silence' => Http::response($this->alert(['silenced_until_unix_seconds' => time() + 86400]))]);
        $before = time();
        $this->inertia('POST', '/organizations/org-1/alerts/al-1/silence', ['revision' => 4, 'hours' => 24, 'idempotency_key' => 'key-sil-0001'])->assertRedirect();
        $body = $this->last('POST', '/alerts/al-1/silence')->data();
        $this->assertEqualsWithDelta($before + 86400, $body['until_unix_seconds'], 5);
        $this->assertSame(['until_unix_seconds'], array_keys($body));

        Http::swap(new Factory);
        Http::fake();
        foreach ([0, 5, 9999, -1] as $hours) {
            $this->inertia('POST', '/organizations/org-1/alerts/al-1/silence', ['revision' => 4, 'hours' => $hours, 'idempotency_key' => 'key-sil-0002'])->assertRedirect()->assertSessionHasErrors();
        }
        Http::assertNothingSent();
    }

    public function test_retrying_a_silence_after_an_uncertain_result_sends_the_identical_body_with_the_same_key(): void
    {
        $url = '/organizations/org-1/alerts/al-1/silence';
        $same = ['revision' => 4, 'hours' => 24, 'idempotency_key' => 'key-sil-0010'];
        $this->fake(['*/alerts/al-1/silence' => Http::response([], 500)]);
        $this->inertia('POST', $url, $same)->assertRedirect()->assertSessionHasErrors();
        $first = $this->last('POST', '/alerts/al-1/silence');
        // O retry sai tempo depois, com a mesma chave: o corpo precisa ser o mesmo (senão o SERVER responde 409 "chave reutilizada").
        $this->travel(45)->seconds();
        $this->fake(['*/alerts/al-1/silence' => Http::response($this->alert(['silenced_until_unix_seconds' => 1]))]);
        $this->inertia('POST', $url, $same)->assertRedirect();
        $retry = $this->last('POST', '/alerts/al-1/silence');
        $this->assertSame($first->data(), $retry->data());
        $this->assertSame($first->header('Idempotency-Key'), $retry->header('Idempotency-Key'));
        // Controle positivo: outra chave (outro conteúdo) ou outra duração com a mesma chave calcula um fim novo, a partir de agora.
        $this->travel(45)->seconds();
        $this->inertia('POST', $url, ['idempotency_key' => 'key-sil-0011'] + $same)->assertRedirect();
        $this->assertEqualsWithDelta(now()->getTimestamp() + 86400, $this->last('POST', '/alerts/al-1/silence')->data()['until_unix_seconds'], 5);
        $this->inertia('POST', $url, ['hours' => 72] + $same)->assertRedirect();
        $this->assertEqualsWithDelta(now()->getTimestamp() + 72 * 3600, $this->last('POST', '/alerts/al-1/silence')->data()['until_unix_seconds'], 5);
    }

    public function test_the_server_ceiling_of_the_silence_comes_back_as_a_field_error_and_is_never_overridden(): void
    {
        $this->fake(['*/alerts/al-1/silence' => Http::response(['code' => 'validation_failed', 'errors' => ['until_unix_seconds' => 'out_of_range']], 400)]);
        $this->inertia('POST', '/organizations/org-1/alerts/al-1/silence', ['revision' => 4, 'hours' => 720, 'idempotency_key' => 'key-sil-0003'])->assertRedirect();
        $this->assertSame('Valor fora da faixa permitida.', $this->errors()['hours']);
    }

    public function test_resolve_needs_the_confirmation_and_the_server_refusals_are_explained(): void
    {
        $this->fake(['*/alerts/al-1/resolve' => Http::response(['code' => 'resolution_automatic'], 409)]);
        $this->inertia('POST', '/organizations/org-1/alerts/al-1/resolve', ['revision' => 4, 'idempotency_key' => 'key-res-0001'])->assertRedirect()->assertSessionHasErrors();
        $this->assertFalse($this->sent('POST', '/resolve'));

        $this->inertia('POST', '/organizations/org-1/alerts/al-1/resolve', ['revision' => 4, 'confirm' => true, 'idempotency_key' => 'key-res-0001'])->assertRedirect();
        $this->assertStringContainsString('se resolve sozinho', $this->errors()['alert']);

        foreach ([[403, 'leitor só consulta'], [412, 'mudou desde a leitura'], [428, 'mudou desde a leitura'], [404, 'não encontrado']] as [$status, $text]) {
            $this->fake(['*/alerts/al-1/resolve' => Http::response([], $status)]);
            $this->inertia('POST', '/organizations/org-1/alerts/al-1/resolve', ['revision' => 4, 'confirm' => true, 'idempotency_key' => 'key-res-0002'])->assertRedirect();
            $this->assertStringContainsString($text, $this->errors()['alert']);
        }
    }

    public function test_an_alert_mutation_after_the_send_with_a_5xx_or_dropped_connection_is_uncertain(): void
    {
        foreach ([fn () => Http::response([], 503), fn () => throw new ConnectionException('timeout')] as $answer) {
            $this->fake(['*/alerts/al-1/acknowledge' => $answer]);
            $this->inertia('POST', '/organizations/org-1/alerts/al-1/acknowledge', ['revision' => 4, 'idempotency_key' => 'key-ack-0009'])->assertRedirect();
            $this->assertStringContainsString('Não foi possível confirmar o resultado', $this->errors()['alert']);
        }
    }

    public function test_alert_settings_send_only_the_changes_with_the_document_revision(): void
    {
        $this->fake(['*/organizations/org-1/alert-settings' => fn (Request $r) => $r->method() === 'PUT' ? Http::response(['revision' => 4, 'settings' => []]) : Http::response(['revision' => 3, 'settings' => []])]);
        $payload = ['revision' => 3, 'idempotency_key' => 'key-set-0001', 'changes' => [['type' => 'agent_offline', 'threshold' => 30], ['type' => 'agent_disk_full', 'enabled' => false]]];
        $this->inertia('PUT', '/organizations/org-1/alerts/settings', $payload)->assertRedirect();
        $request = $this->last('PUT', '/alert-settings');
        $this->assertSame('"3"', $request->header('If-Match')[0]);
        $this->assertSame(['settings' => [['type' => 'agent_offline', 'threshold' => 30], ['type' => 'agent_disk_full', 'enabled' => false]]], $request->data());

        $this->fake(['*/organizations/org-1/alert-settings' => Http::response(['code' => 'alert_type_required'], 403)]);
        $this->inertia('PUT', '/organizations/org-1/alerts/settings', ['revision' => 3, 'idempotency_key' => 'key-set-0002', 'changes' => [['type' => 'host_key_changed', 'enabled' => false]]])->assertRedirect();
        $this->assertStringContainsString('nunca se desligam', $this->errors()['settings']);

        Http::swap(new Factory);
        Http::fake();
        $this->inertia('PUT', '/organizations/org-1/alerts/settings', ['revision' => 3, 'idempotency_key' => 'key-set-0003', 'changes' => []])->assertRedirect()->assertSessionHasErrors();
        Http::assertNothingSent();
    }

    public function test_alert_settings_show_types_without_a_source_as_unavailable_with_the_reason_and_only_admins_read_them(): void
    {
        $this->fake();
        $this->authed()->get('/organizations/org-1/alerts/settings')->assertInertia(fn (Assert $page) => $page->where('state', 'ready')->where('revision', 3)
            ->where('settings.2.availability', 'unavailable')->where('settings.2.unavailable_reason', 'agent_does_not_report_storage')->where('settings.1.never_disabled', true));
        $this->fake(['*/organizations/org-1/alert-settings' => Http::response([], 403)]);
        $this->authed()->get('/organizations/org-1/alerts/settings')->assertInertia(fn (Assert $page) => $page->where('state', 'forbidden')->where('settings', []));
    }

    // ================================================================ Sino

    public function test_the_bell_only_relays_the_session_and_never_sends_a_user_id(): void
    {
        $this->fake(['*/notifications/unread-count' => Http::response(['unread' => ['critical' => 1, 'medium' => 0, 'low' => 2, 'total' => 3], 'overflow' => 4]),
            '*/notifications?*' => Http::response(['data' => [['id' => 'n1', 'kind' => 'alert.opened', 'code' => 'agent_offline', 'severity' => 'critical', 'alert_id' => 'al-1', 'subject' => ['kind' => 'agent', 'id' => 'a', 'label' => 'ag-01'], 'codes' => ['minutes' => 15, 'x' => ['y']], 'created_at_unix_seconds' => 1, 'read' => false, 'user_id' => 'outra-pessoa']], 'next_cursor' => null])]);
        $this->authed()->getJson('/organizations/org-1/bell/count?user_id=u2')->assertOk()->assertJson(['state' => 'ready', 'unread' => ['total' => 3], 'overflow' => 4]);
        $response = $this->authed()->getJson('/organizations/org-1/bell/items?unread=1&user_id=u2');
        $response->assertOk()->assertJsonPath('data.0.id', 'n1')->assertJsonMissingPath('data.0.user_id');
        $this->assertSame(['minutes' => 15], (array) $response->json('data.0.codes'));
        Http::assertSent(fn (Request $r) => str_contains($r->url(), '/notifications?') && ! str_contains($r->url(), 'user') && str_contains($r->url(), 'unread=true'));
        Http::assertNotSent(fn (Request $r) => str_contains($r->url(), 'user_id'));
    }

    public function test_a_bell_failure_is_unavailable_never_zero_and_an_expired_session_is_401(): void
    {
        $this->fake(['*/notifications/unread-count' => Http::response([], 503)]);
        $this->authed()->getJson('/organizations/org-1/bell/count')->assertOk()->assertJson(['state' => 'unavailable', 'unread' => null]);
        $this->fake(['*/notifications/unread-count' => Http::response(['unread' => ['total' => 'x'], 'overflow' => 0])]);
        $this->authed()->getJson('/organizations/org-1/bell/count')->assertJson(['state' => 'unavailable', 'unread' => null]);
        $this->fake(['*/notifications/unread-count' => Http::response([], 401)]);
        $this->authed()->getJson('/organizations/org-1/bell/count')->assertStatus(401);
        // Leitor: lista vazia é 200 (nunca recebe), diferente de falha.
        $this->fake(['*/notifications?*' => Http::response(['data' => [], 'next_cursor' => null])]);
        $this->authed()->getJson('/organizations/org-1/bell/items')->assertJson(['state' => 'ready', 'data' => []]);
    }

    public function test_marking_read_posts_without_a_user_and_a_notification_of_another_person_is_the_servers_404(): void
    {
        $this->fake(['*/notifications/n1/read' => Http::response(['id' => 'n1']), '*/notifications/read-all' => Http::response(['marked' => 2])]);
        $this->authed()->postJson('/organizations/org-1/bell/n1/read', ['user_id' => 'u2'])->assertOk()->assertJson(['state' => 'ready']);
        $this->authed()->postJson('/organizations/org-1/bell/read-all')->assertOk();
        $this->assertSame([], $this->last('POST', '/notifications/n1/read')->data());
        $this->assertSame([], $this->last('POST', '/notifications/read-all')->data());
        $this->fake(['*/notifications/n9/read' => Http::response([], 404)]);
        $this->authed()->postJson('/organizations/org-1/bell/n9/read')->assertJson(['state' => 'not_found']);
    }

    // ================================================================ Notificações

    public function test_the_channel_secret_slack_path_and_hmac_key_never_reach_the_browser(): void
    {
        $this->fake();
        $response = $this->authed()->get('/organizations/org-1/settings/notifications');
        $response->assertOk();
        foreach ([self::HMAC, self::SLACK_PATH, 'xoxb-SEGREDO', 'T000/B000'] as $secret) {
            $this->assertStringNotContainsString($secret, $response->getContent());
            $this->assertStringNotContainsString($secret, json_encode($response->headers->all()));
        }
        $response->assertInertia(fn (Assert $page) => $page->component('Settings/Notifications')->where('channels.data.0.webhook', ['host' => 'hooks.example.net', 'format' => 'slack_text', 'credential_profile_id' => 'cred-n'])
            ->missing('channels.data.0.secret')->missing('channels.data.0.token')->where('channels.data.1.email.to', ['ops@example.net'])
            // só perfis de finalidade `notification`
            ->has('profiles.data', 1)->where('profiles.data.0', ['id' => 'cred-n', 'name' => 'hook', 'state' => 'active'])
            ->where('deliveries.data.0.state', 'dead')->where('destinations', ['global' => false, 'empty' => false]));
    }

    public function test_the_empty_installation_destination_list_is_only_told_to_the_global_administrator(): void
    {
        $this->fake();
        $this->authed(global: true)->get('/organizations/org-1/settings/notifications')->assertInertia(fn (Assert $page) => $page->where('destinations', ['global' => true, 'empty' => true]));
        Http::assertSent(fn (Request $r) => str_ends_with($r->url(), '/api/v1/notification-destinations'));
        $this->fake();
        $this->authed()->get('/organizations/org-1/settings/notifications');
        Http::assertNotSent(fn (Request $r) => str_ends_with($r->url(), '/api/v1/notification-destinations'));
        $this->fake(['*/notification-destinations' => Http::response(['data' => [['id' => 'x', 'kind' => 'webhook', 'host' => 'a.example.net', 'port' => 443, 'allow_private' => false, 'note' => '', 'revision' => 1, 'created_at_unix_seconds' => 1]], 'next_cursor' => null])]);
        $this->authed(global: true)->get('/organizations/org-1/settings/notifications')->assertInertia(fn (Assert $page) => $page->where('destinations', ['global' => true, 'empty' => false]));
    }

    public function test_notification_settings_states_forbidden_unavailable_and_partial_failures_are_never_empty(): void
    {
        $this->fake(['*/organizations/org-1/notification-channels*' => Http::response([], 403)]);
        $this->authed()->get('/organizations/org-1/settings/notifications')->assertInertia(fn (Assert $page) => $page->where('channels.state', 'forbidden')->where('rules.state', 'forbidden')->where('deliveries.state', 'forbidden')->where('channels.data', []));
        Http::assertNotSent(fn (Request $r) => str_contains($r->url(), 'notification-rules') || str_contains($r->url(), 'credentials'));
        $this->fake(['*/organizations/org-1/notification-channels*' => Http::response([], 503)]);
        $this->authed()->get('/organizations/org-1/settings/notifications')->assertInertia(fn (Assert $page) => $page->where('channels.state', 'unavailable'));
        $this->fake(['*/organizations/org-1/notification-deliveries*' => Http::response([], 503)]);
        $this->authed()->get('/organizations/org-1/settings/notifications')->assertInertia(fn (Assert $page) => $page->where('channels.state', 'ready')->where('deliveries.state', 'unavailable')->where('deliveries.data', []));
        $this->fake(['*/organizations/org-1/notification-channels*' => Http::response(['data' => [['id' => 'c']], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/settings/notifications')->assertInertia(fn (Assert $page) => $page->where('channels.state', 'unavailable'));
    }

    public function test_creating_a_webhook_channel_sends_the_document_with_a_profile_reference_and_no_secret(): void
    {
        $this->fake(['*/notification-channels' => Http::response($this->channel(), 201)]);
        $payload = ['name' => 'plantão', 'enabled' => true, 'kind' => 'webhook', 'url' => 'https://hooks.example.net', 'format' => 'slack_text', 'credential_profile_id' => 'cred-n', 'idempotency_key' => 'key-chn-0001'];
        $this->inertia('POST', '/organizations/org-1/notification-channels', $payload + ['secret' => self::HMAC, 'token' => self::HMAC])->assertRedirect();
        $request = $this->last('POST', '/notification-channels');
        $this->assertSame('key-chn-0001', $request->header('Idempotency-Key')[0]);
        $this->assertSame(['schema' => 'tarantula.channel/v1', 'name' => 'plantão', 'enabled' => true, 'kind' => 'webhook', 'webhook' => ['url' => 'https://hooks.example.net', 'format' => 'slack_text', 'credential_profile_id' => 'cred-n']], $request->data());
        $this->assertStringNotContainsString(self::HMAC, json_encode($request->data()));
    }

    public function test_creating_an_email_channel_splits_recipients_and_the_servers_field_errors_come_back(): void
    {
        $this->fake(['*/notification-channels' => Http::response($this->channel(), 201)]);
        $this->inertia('POST', '/organizations/org-1/notification-channels', ['name' => 'mail', 'enabled' => true, 'kind' => 'email', 'to' => "a@example.net, b@example.net\nc@example.net", 'subject_prefix' => '[T]', 'idempotency_key' => 'key-chn-0002'])->assertRedirect();
        $this->assertSame(['a@example.net', 'b@example.net', 'c@example.net'], $this->last('POST', '/notification-channels')->data()['email']['to']);

        $this->fake(['*/notification-channels' => Http::response(['code' => 'validation_failed', 'errors' => ['webhook.url' => 'invalid_format', 'webhook.credential_profile_id' => 'purpose_not_allowed']], 400)]);
        $this->inertia('POST', '/organizations/org-1/notification-channels', ['name' => 'x', 'enabled' => true, 'kind' => 'webhook', 'url' => 'http://x', 'format' => 'generic', 'credential_profile_id' => 'cred-a', 'idempotency_key' => 'key-chn-0003'])->assertRedirect();
        $this->assertSame('Formato inválido.', $this->errors()['url']);
        $this->assertStringContainsString('finalidade', $this->errors()['credential_profile_id']);
        foreach ([['channel_name_exists', 409, 'name'], ['channel_limit_reached', 409, 'channel']] as [$code, $status, $field]) {
            $this->fake(['*/notification-channels' => Http::response(['code' => $code], $status)]);
            $this->inertia('POST', '/organizations/org-1/notification-channels', ['name' => 'x', 'enabled' => true, 'kind' => 'email', 'to' => 'a@example.net', 'idempotency_key' => 'key-chn-0004'])->assertRedirect();
            $this->assertArrayHasKey($field, $this->errors());
        }
        Http::swap(new Factory);
        Http::fake();
        $this->inertia('POST', '/organizations/org-1/notification-channels', ['name' => 'x', 'enabled' => true, 'kind' => 'webhook', 'idempotency_key' => 'key-chn-0005'])->assertRedirect()->assertSessionHasErrors();
        Http::assertNothingSent();
    }

    public function test_editing_a_webhook_without_a_new_url_reuses_the_servers_full_url_without_sending_it_to_the_browser(): void
    {
        $full = 'https://hooks.example.net'.self::SLACK_PATH;
        $edit = ['name' => 'plantão', 'enabled' => false, 'kind' => 'webhook', 'format' => 'slack_text', 'credential_profile_id' => 'cred-n', 'revision' => 2, 'idempotency_key' => 'key-chn-0020'];
        // URL omitida: a WEB relê o canal no SERVER e reaproveita o endereço inteiro (com o caminho); a resposta ao navegador não o leva.
        $this->fake(['*/notification-channels/ch-1' => fn (Request $r) => $r->method() === 'GET' ? Http::response($this->channel(), 200, ['ETag' => '"2"']) : Http::response($this->channel(['revision' => 3]))]);
        $response = $this->inertia('PUT', '/organizations/org-1/notification-channels/ch-1', $edit);
        $response->assertRedirect();
        $this->assertSame($full, $this->last('PUT', '/notification-channels/ch-1')->data()['webhook']['url']);
        $this->assertStringNotContainsString(self::SLACK_PATH, json_encode(session()->all()).$response->getContent());
        // Controle positivo: com URL nova a WEB a usa e não consulta o canal.
        $this->fake(['*/notification-channels/ch-1' => Http::response($this->channel(['revision' => 3]))]);
        $this->inertia('PUT', '/organizations/org-1/notification-channels/ch-1', $edit + ['url' => 'https://novo.example.net'])->assertRedirect();
        $this->assertSame('https://novo.example.net', $this->last('PUT', '/notification-channels/ch-1')->data()['webhook']['url']);
        Http::assertNotSent(fn (Request $r) => $r->method() === 'GET');
        // Se o SERVER não devolve o endereço (falha ou canal de e-mail), a WEB exige o endereço com texto claro e NÃO envia o PUT.
        foreach ([Http::response([], 503), Http::response($this->channel(['kind' => 'email', 'webhook' => null, 'email' => ['to' => ['a@example.net']]]))] as $answer) {
            $this->fake(['*/notification-channels/ch-1' => fn (Request $r) => $r->method() === 'GET' ? $answer : Http::response($this->channel())]);
            $this->inertia('PUT', '/organizations/org-1/notification-channels/ch-1', $edit)->assertRedirect()->assertSessionHasErrors('url');
            $this->assertStringContainsString('informe o endereço completo', $this->errors()['url']);
            Http::assertNotSent(fn (Request $r) => $r->method() === 'PUT');
        }
        // Criar continua exigindo o endereço.
        Http::swap(new Factory);
        Http::fake();
        $this->inertia('POST', '/organizations/org-1/notification-channels', ['name' => 'x', 'enabled' => true, 'kind' => 'webhook', 'format' => 'generic', 'credential_profile_id' => 'cred-n', 'idempotency_key' => 'key-chn-0021'])->assertRedirect()->assertSessionHasErrors('url');
        Http::assertNothingSent();
    }

    public function test_replacing_and_deleting_a_channel_use_if_match_and_deleting_needs_the_confirmation(): void
    {
        $this->fake(['*/notification-channels/ch-1' => Http::response($this->channel(['revision' => 3]))]);
        $this->inertia('PUT', '/organizations/org-1/notification-channels/ch-1', ['name' => 'plantão', 'enabled' => false, 'kind' => 'webhook', 'url' => 'https://hooks.example.net', 'format' => 'generic', 'credential_profile_id' => 'cred-n', 'revision' => 2, 'idempotency_key' => 'key-chn-0006'])->assertRedirect();
        $this->assertSame('"2"', $this->last('PUT', '/notification-channels/ch-1')->header('If-Match')[0]);
        $this->inertia('PUT', '/organizations/org-1/notification-channels/ch-1', ['name' => 'plantão', 'enabled' => false, 'kind' => 'email', 'to' => 'a@example.net', 'idempotency_key' => 'key-chn-0007'])->assertRedirect()->assertSessionHasErrors(); // sem revisão

        $this->fake(['*/notification-channels/ch-1' => Http::response([], 204)]);
        $this->inertia('DELETE', '/organizations/org-1/notification-channels/ch-1', ['revision' => 2, 'idempotency_key' => 'key-chn-0008'])->assertRedirect()->assertSessionHasErrors();
        $this->assertFalse($this->sent('DELETE', 'notification-channels'));
        $this->inertia('DELETE', '/organizations/org-1/notification-channels/ch-1', ['revision' => 2, 'confirm' => true, 'idempotency_key' => 'key-chn-0008'])->assertRedirect();
        $this->assertSame('"2"', $this->last('DELETE', '/notification-channels/ch-1')->header('If-Match')[0]);
        $this->fake(['*/notification-channels/ch-1' => Http::response(['code' => 'channel_in_use'], 409)]);
        $this->inertia('DELETE', '/organizations/org-1/notification-channels/ch-1', ['revision' => 2, 'confirm' => true, 'idempotency_key' => 'key-chn-0009'])->assertRedirect();
        $this->assertStringContainsString('regra', $this->errors()['channel']);
    }

    public function test_a_channel_test_is_ok_or_a_fixed_code_never_network_detail(): void
    {
        $this->fake(['*/notification-channels/ch-1/test' => Http::response(['result' => 'ok'])]);
        $this->inertia('POST', '/organizations/org-1/notification-channels/ch-1/test', ['channel' => 'ch-1', 'idempotency_key' => 'key-tst-0001'])->assertRedirect();
        $this->assertSame(['channel_id' => 'ch-1', 'ok' => true], session('channelTest'));

        foreach ([[502, 'remote_unreachable', 'inalcançável'], [422, 'destination_not_allowed', 'lista de destinos'], [422, 'credential_unavailable', 'credencial'], [503, 'smtp_not_configured', 'SMTP'], [429, 'notification_test_rate_limited', 'Testes demais']] as [$status, $code, $text]) {
            $this->fake(['*/notification-channels/ch-1/test' => Http::response(['code' => $code, 'detail' => 'connect to 10.0.0.5:443 refused'], $status)]);
            $this->inertia('POST', '/organizations/org-1/notification-channels/ch-1/test', ['channel' => 'ch-1', 'idempotency_key' => 'key-tst-0002'])->assertRedirect();
            $this->assertStringContainsStringIgnoringCase($text, $this->errors()['test']);
            $this->assertStringNotContainsString('10.0.0.5', $this->errors()['test']);
        }
        $this->fake(['*/notification-channels/ch-1/test' => Http::response(['result' => 'maybe'])]);
        $this->inertia('POST', '/organizations/org-1/notification-channels/ch-1/test', ['channel' => 'ch-1', 'idempotency_key' => 'key-tst-0003'])->assertRedirect();
        $this->assertStringContainsString('Não foi possível confirmar', $this->errors()['test']);
    }

    public function test_rules_are_sent_whole_with_all_types_or_a_list_and_need_at_least_one_type(): void
    {
        $this->fake(['*/notification-rules' => Http::response(['id' => 'r-2'], 201), '*/notification-rules/r-1' => Http::response(['id' => 'r-1'])]);
        $this->inertia('POST', '/organizations/org-1/notification-rules', ['name' => 'todos', 'enabled' => true, 'channel_ids' => ['ch-1', 'ch-2'], 'all_types' => true, 'alert_types' => [], 'min_severity' => 'medium', 'mode' => 'daily_digest', 'idempotency_key' => 'key-rul-0001'])->assertRedirect();
        $this->assertSame(['name' => 'todos', 'channel_ids' => ['ch-1', 'ch-2'], 'alert_types' => 'all', 'min_severity' => 'medium', 'mode' => 'daily_digest', 'enabled' => true], $this->last('POST', '/notification-rules')->data());
        $this->inertia('PUT', '/organizations/org-1/notification-rules/r-1', ['name' => 'só agentes', 'enabled' => true, 'channel_ids' => ['ch-1'], 'all_types' => false, 'alert_types' => ['agent_offline', 'agent_offline'], 'min_severity' => 'low', 'mode' => 'immediate', 'revision' => 1, 'idempotency_key' => 'key-rul-0002'])->assertRedirect();
        $put = $this->last('PUT', '/notification-rules/r-1');
        $this->assertSame(['agent_offline'], $put->data()['alert_types']);
        $this->assertSame('"1"', $put->header('If-Match')[0]);

        Http::swap(new Factory);
        Http::fake();
        $this->inertia('POST', '/organizations/org-1/notification-rules', ['name' => 'x', 'enabled' => true, 'channel_ids' => ['ch-1'], 'all_types' => false, 'alert_types' => [], 'min_severity' => 'low', 'mode' => 'immediate', 'idempotency_key' => 'key-rul-0003'])->assertRedirect()->assertSessionHasErrors();
        $this->inertia('POST', '/organizations/org-1/notification-rules', ['name' => 'x', 'enabled' => true, 'channel_ids' => [], 'all_types' => true, 'alert_types' => [], 'min_severity' => 'low', 'mode' => 'immediate', 'idempotency_key' => 'key-rul-0004'])->assertRedirect()->assertSessionHasErrors();
        $this->inertia('POST', '/organizations/org-1/notification-rules', ['name' => 'x', 'enabled' => true, 'channel_ids' => ['a', 'b', 'c', 'd', 'e', 'f'], 'all_types' => true, 'alert_types' => [], 'min_severity' => 'low', 'mode' => 'immediate', 'idempotency_key' => 'key-rul-0005'])->assertRedirect()->assertSessionHasErrors();
        Http::assertNothingSent();
    }

    public function test_resending_a_dead_delivery_needs_the_confirmation_and_the_server_answers_for_the_state(): void
    {
        $this->fake(['*/notification-deliveries/d-1/retry' => Http::response(['id' => 'd-2'], 201)]);
        $this->inertia('POST', '/organizations/org-1/notification-deliveries/d-1/retry', ['idempotency_key' => 'key-rty-0001'])->assertRedirect()->assertSessionHasErrors();
        $this->assertFalse($this->sent('POST', '/retry'));
        $this->inertia('POST', '/organizations/org-1/notification-deliveries/d-1/retry', ['confirm' => true, 'idempotency_key' => 'key-rty-0001'])->assertRedirect();
        $this->assertSame('key-rty-0001', $this->last('POST', '/notification-deliveries/d-1/retry')->header('Idempotency-Key')[0]);
        $this->fake(['*/notification-deliveries/d-1/retry' => Http::response(['code' => 'delivery_not_dead'], 409)]);
        $this->inertia('POST', '/organizations/org-1/notification-deliveries/d-1/retry', ['confirm' => true, 'idempotency_key' => 'key-rty-0002'])->assertRedirect();
        $this->assertStringContainsString('morta', $this->errors()['delivery']);
    }

    public function test_the_installation_destinations_are_the_global_administrators_and_forbidden_for_the_others(): void
    {
        $this->fake(['*/notification-destinations' => Http::response(['data' => [['id' => 'x', 'kind' => 'webhook', 'host' => '*.example.net', 'port' => 443, 'allow_private' => false, 'note' => 'n', 'revision' => 2, 'created_at_unix_seconds' => 1]], 'next_cursor' => null])]);
        $this->authed(global: true)->get('/settings/notification-destinations')->assertInertia(fn (Assert $page) => $page->component('Settings/NotificationDestinations')->where('state', 'ready')->where('destinations.0.host', '*.example.net'));
        $this->fake(['*/notification-destinations' => Http::response([], 403)]);
        $this->authed()->get('/settings/notification-destinations')->assertInertia(fn (Assert $page) => $page->where('state', 'forbidden')->where('destinations', []));

        $this->fake(['*/notification-destinations' => Http::response(['id' => 'y'], 201), '*/notification-destinations/x' => Http::response(['id' => 'x'])]);
        $this->inertia('POST', '/settings/notification-destinations', ['host' => 'hooks.example.net', 'port' => '8443', 'allow_private' => false, 'note' => 'x'], global: true)->assertRedirect();
        $this->assertSame(['kind' => 'webhook', 'host' => 'hooks.example.net', 'port' => 8443, 'allow_private' => false, 'note' => 'x'], $this->last('POST', '/notification-destinations')->data());
        $this->inertia('PUT', '/settings/notification-destinations/x', ['host' => 'hooks.example.net', 'port' => 443, 'allow_private' => true, 'note' => '', 'revision' => 2], global: true)->assertRedirect();
        $this->assertSame('"2"', $this->last('PUT', '/notification-destinations/x')->header('If-Match')[0]);
        $this->inertia('DELETE', '/settings/notification-destinations/x', ['revision' => 2], global: true)->assertRedirect()->assertSessionHasErrors();
        $this->inertia('DELETE', '/settings/notification-destinations/x', ['revision' => 2, 'confirm' => true], global: true)->assertRedirect();
        $this->fake(['*/notification-destinations' => Http::response(['code' => 'destination_exists'], 409)]);
        $this->inertia('POST', '/settings/notification-destinations', ['host' => 'a.example.net', 'port' => 443, 'allow_private' => false, 'note' => ''])->assertRedirect();
        $this->assertSame('Este host e porta já estão na lista.', $this->errors()['host']);
    }

    // ================================================================ Agendas e janelas

    public function test_schedules_list_every_kind_with_the_policy_managed_marker_and_states_never_empty(): void
    {
        $this->fake();
        $this->authed()->get('/organizations/org-1/schedules?kind=policy_evaluation&state=paused&cursor=zz')->assertInertia(fn (Assert $page) => $page->component('Schedules/Index')->where('tab', 'agendas')->where('list.state', 'ready')
            ->where('list.data.1.managed_by', 'policy')->where('list.data.1.target.policy_id', 'pol-1')->where('caps.admin', true));
        $url = $this->last('GET', '/organizations/org-1/schedules')->url();
        foreach (['kind=policy_evaluation', 'state=paused', 'cursor=zz'] as $expected) {
            $this->assertStringContainsString($expected, $url);
        }
        foreach ([[403, 'forbidden'], [500, 'unavailable']] as [$status, $state]) {
            $this->fake(['*/organizations/org-1/schedules?*' => Http::response([], $status)]);
            $this->authed()->get('/organizations/org-1/schedules')->assertInertia(fn (Assert $page) => $page->where('list.state', $state)->where('list.data', []));
        }
        $this->fake(['*/organizations/org-1/schedules?*' => Http::response(['data' => [['id' => 'x']], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/schedules')->assertInertia(fn (Assert $page) => $page->where('list.state', 'unavailable'));
    }

    public function test_the_history_of_a_schedule_and_the_server_runs_and_windows_tabs(): void
    {
        $this->fake(['*/schedules/s-1/executions*' => Http::response(['data' => [['id' => 'e1', 'job_id' => 'j', 'asset_id' => 'as-1', 'revision' => 5, 'source' => 'manual', 'state' => 'running', 'result' => null]], 'next_cursor' => null]),
            '*/organizations/org-1/server-runs*' => Http::response(['data' => [['id' => 'r1', 'kind' => 'retention_purge', 'internal' => true, 'schedule_id' => null, 'revision' => null, 'source' => 'scheduled', 'state' => 'completed', 'planned' => 10, 'done' => 10, 'failed' => 0, 'absorbed_slots' => 0]], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/schedules?schedule=s-1')->assertInertia(fn (Assert $page) => $page->where('executions.state', 'ready')->where('executions.data.0.id', 'e1'));
        $this->authed()->get('/organizations/org-1/schedules?tab=execucoes')->assertInertia(fn (Assert $page) => $page->where('tab', 'execucoes')->where('list.data.0.internal', true)->where('list.data.0.kind', 'retention_purge'));
        $this->authed()->get('/organizations/org-1/schedules?tab=janelas')->assertInertia(fn (Assert $page) => $page->where('tab', 'janelas')->where('list.data.0.name', 'noite'));
        $this->assertTrue($this->sent('GET', 'change-windows?'));
    }

    public function test_creating_a_policy_evaluation_schedule_names_no_model_flow_or_target(): void
    {
        $this->fake(['*/organizations/org-1/schedules' => Http::response($this->schedule(['kind' => 'policy_evaluation']), 201)]);
        $this->inertia('POST', '/organizations/org-1/schedules', ['name' => 'avaliar', 'kind' => 'policy_evaluation', 'policy_id' => '', 'cadence_type' => 'interval', 'seconds' => 3600, 'valid_days' => 30,
            'model_sha256' => str_repeat('b', 64), 'asset_id' => 'as-1', 'target_kind' => 'asset', 'idempotency_key' => 'key-sch-0001'])->assertRedirect();
        $body = $this->last('POST', '/organizations/org-1/schedules')->data();
        $this->assertSame(['name' => 'avaliar', 'kind' => 'policy_evaluation', 'valid_for_seconds' => 30 * 86400, 'cadence' => ['type' => 'interval', 'seconds' => 3600]], $body);
    }

    public function test_creating_a_collection_schedule_sends_model_exactly_one_target_cron_and_an_explicit_validity(): void
    {
        $this->fake(['*/organizations/org-1/schedules' => Http::response($this->schedule(), 201)]);
        $base = ['name' => 'noturna', 'kind' => 'config', 'model_sha256' => str_repeat('c', 64), 'cadence_type' => 'cron', 'expression' => '0 2 * * *', 'time_zone' => 'America/Sao_Paulo', 'valid_days' => 7, 'idempotency_key' => 'key-sch-0002'];
        $this->inertia('POST', '/organizations/org-1/schedules', $base + ['target_kind' => 'asset', 'asset_id' => 'as-1', 'tag' => 'ignorada'])->assertRedirect();
        $body = $this->last('POST', '/organizations/org-1/schedules')->data();
        $this->assertSame(['name' => 'noturna', 'kind' => 'config', 'valid_for_seconds' => 7 * 86400, 'cadence' => ['type' => 'cron', 'expression' => '0 2 * * *', 'time_zone' => 'America/Sao_Paulo'], 'model_sha256' => str_repeat('c', 64), 'asset_id' => 'as-1'], $body);
        $this->inertia('POST', '/organizations/org-1/schedules', $base + ['target_kind' => 'filter', 'site_id' => 'site-1', 'tag' => 'core', 'idempotency_key' => 'key-sch-0003'])->assertRedirect();
        $this->assertSame(['site_id' => 'site-1', 'tag' => 'core'], $this->last('POST', '/organizations/org-1/schedules')->data()['filter']);
        $this->assertArrayNotHasKey('asset_id', $this->last('POST', '/organizations/org-1/schedules')->data());

        // Sem alvo, sem modelo ou com validade fora da faixa: nada é enviado.
        Http::swap(new Factory);
        Http::fake();
        $this->inertia('POST', '/organizations/org-1/schedules', $base + ['target_kind' => 'asset', 'asset_id' => ''])->assertRedirect();
        $this->inertia('POST', '/organizations/org-1/schedules', $base + ['target_kind' => 'filter'])->assertRedirect();
        $this->inertia('POST', '/organizations/org-1/schedules', ['model_sha256' => ''] + $base + ['target_kind' => 'asset', 'asset_id' => 'as-1'])->assertRedirect()->assertSessionHasErrors();
        $this->inertia('POST', '/organizations/org-1/schedules', ['valid_days' => 0] + $base + ['target_kind' => 'asset', 'asset_id' => 'as-1'])->assertRedirect()->assertSessionHasErrors();
        $this->inertia('POST', '/organizations/org-1/schedules', ['kind' => 'write'] + $base + ['target_kind' => 'asset', 'asset_id' => 'as-1'])->assertRedirect()->assertSessionHasErrors(); // agenda de escrita nunca é oferecida
        Http::assertNothingSent();
    }

    public function test_editing_a_schedule_replaces_the_whole_definition_with_the_revision_the_key_and_a_new_validity(): void
    {
        $this->fake(['*/organizations/org-1/schedules/s-1' => Http::response($this->schedule(['revision' => 6]))]);
        $edit = ['name' => 'noturna 2', 'kind' => 'config', 'model_sha256' => str_repeat('c', 64), 'target_kind' => 'filter', 'site_id' => 'site-1', 'cadence_type' => 'interval', 'seconds' => 7200, 'valid_days' => 7, 'revision' => 5, 'idempotency_key' => 'key-edt-0001'];
        $this->inertia('PUT', '/organizations/org-1/schedules/s-1', $edit)->assertRedirect();
        $request = $this->last('PUT', '/schedules/s-1');
        $this->assertSame('"5"', $request->header('If-Match')[0]);
        $this->assertSame('key-edt-0001', $request->header('Idempotency-Key')[0]);
        $this->assertSame(['name' => 'noturna 2', 'kind' => 'config', 'valid_for_seconds' => 7 * 86400, 'cadence' => ['type' => 'interval', 'seconds' => 7200], 'model_sha256' => str_repeat('c', 64), 'filter' => ['site_id' => 'site-1']], $request->data());
        $this->assertStringContainsString('nova revisão', session('success'));

        // Sem a revisão nada é enviado (a troca às cegas sobrescreveria a mudança de outra pessoa); o 412 do SERVER vira o aviso de "mudou desde a leitura".
        Http::swap(new Factory);
        Http::fake();
        $this->inertia('PUT', '/organizations/org-1/schedules/s-1', array_diff_key($edit, ['revision' => 1]))->assertRedirect()->assertSessionHasErrors('revision');
        Http::assertNothingSent();
        $this->fake(['*/organizations/org-1/schedules/s-1' => Http::response(['code' => 'precondition_failed'], 412)]);
        $this->inertia('PUT', '/organizations/org-1/schedules/s-1', $edit)->assertRedirect();
        $this->assertStringContainsString('mudou desde a leitura', $this->errors()['schedule']);
        $this->fake(['*/organizations/org-1/schedules/s-1' => Http::response(['code' => 'managed_by_policy'], 409)]);
        $this->inertia('PUT', '/organizations/org-1/schedules/s-1', $edit)->assertRedirect();
        $this->assertStringContainsString('gerida pela política', $this->errors()['schedule']);
    }

    public function test_schedule_refusals_of_the_server_are_explained_in_the_dialog_fields(): void
    {
        $post = ['name' => 'n', 'kind' => 'config', 'model_sha256' => str_repeat('c', 64), 'target_kind' => 'asset', 'asset_id' => 'as-1', 'cadence_type' => 'cron', 'expression' => '* * * * *', 'time_zone' => 'UTC', 'valid_days' => 365, 'idempotency_key' => 'key-sch-0004'];
        $this->fake(['*/organizations/org-1/schedules' => Http::response(['code' => 'authorization_too_long', 'max_authorization_seconds' => 90 * 86400], 422)]);
        $this->inertia('POST', '/organizations/org-1/schedules', $post)->assertRedirect();
        $this->assertStringContainsString('90 dias', $this->errors()['valid_days']);
        $this->fake(['*/organizations/org-1/schedules' => Http::response(['code' => 'forbidden'], 403)]);
        $this->inertia('POST', '/organizations/org-1/schedules', $post)->assertRedirect();
        $this->assertStringContainsString('permissão de coleta', $this->errors()['schedule']);
        $this->fake(['*/organizations/org-1/schedules' => Http::response(['code' => 'validation_failed', 'errors' => ['cadence.expression' => 'cron_invalid', 'cadence.time_zone' => 'time_zone_unknown']], 400)]);
        $this->inertia('POST', '/organizations/org-1/schedules', $post)->assertRedirect();
        $this->assertStringContainsString('cron inválida', $this->errors()['expression']);
        $this->assertSame('Fuso horário desconhecido.', $this->errors()['time_zone']);
    }

    public function test_pause_resume_run_remove_and_cancel_use_the_contract_headers_and_confirmations(): void
    {
        $this->fake(['*/schedules/s-1/pause' => Http::response($this->schedule(['state' => 'paused'])), '*/schedules/s-1/resume' => Http::response($this->schedule()), '*/schedules/s-1/run' => Http::response(['id' => 'x'], 202),
            '*/organizations/org-1/schedules/s-1' => Http::response($this->schedule(['state' => 'removed'])), '*/schedules/s-1/executions/e1/cancel' => Http::response(['id' => 'e1', 'schedule_id' => 's-1', 'state' => 'cancel_requested'])]);

        $this->inertia('POST', '/organizations/org-1/schedules/s-1/pause', ['revision' => 5, 'idempotency_key' => 'key-pau-0001'])->assertRedirect();
        $this->assertSame('"5"', $this->last('POST', '/schedules/s-1/pause')->header('If-Match')[0]);

        $this->inertia('POST', '/organizations/org-1/schedules/s-1/resume', ['revision' => 5, 'valid_days' => 30, 'idempotency_key' => 'key-res-0001'])->assertRedirect();
        $resume = $this->last('POST', '/schedules/s-1/resume');
        $this->assertSame(['valid_for_seconds' => 30 * 86400], $resume->data());
        $this->inertia('POST', '/organizations/org-1/schedules/s-1/resume', ['revision' => 5, 'idempotency_key' => 'key-res-0002'])->assertRedirect();
        $this->assertSame([], $this->last('POST', '/schedules/s-1/resume')->data());

        // "Executar agora" e remover só com a confirmação específica.
        $this->inertia('POST', '/organizations/org-1/schedules/s-1/run', ['idempotency_key' => 'key-run-0001'])->assertRedirect()->assertSessionHasErrors();
        $this->assertFalse($this->sent('POST', '/run'));
        $this->inertia('POST', '/organizations/org-1/schedules/s-1/run', ['confirm' => true, 'idempotency_key' => 'key-run-0001'])->assertRedirect();
        $this->assertSame('key-run-0001', $this->last('POST', '/schedules/s-1/run')->header('Idempotency-Key')[0]);
        $this->inertia('DELETE', '/organizations/org-1/schedules/s-1', ['revision' => 5, 'idempotency_key' => 'key-del-0001'])->assertRedirect()->assertSessionHasErrors();
        $this->assertFalse($this->sent('DELETE', '/schedules/s-1'));
        $this->inertia('DELETE', '/organizations/org-1/schedules/s-1', ['revision' => 5, 'confirm' => true, 'idempotency_key' => 'key-del-0001'])->assertRedirect();
        $this->assertSame('"5"', $this->last('DELETE', '/schedules/s-1')->header('If-Match')[0]);

        $this->inertia('POST', '/organizations/org-1/schedules/s-1/executions/e1/cancel', ['idempotency_key' => 'key-can-0001'])->assertRedirect()->assertSessionHasErrors();
        $this->inertia('POST', '/organizations/org-1/schedules/s-1/executions/e1/cancel', ['confirm' => true, 'idempotency_key' => 'key-can-0001'])->assertRedirect();
        $this->assertStringContainsString('pedido', session('success'));
    }

    public function test_schedule_conflicts_of_the_server_are_shown_and_a_policy_managed_schedule_cannot_be_edited(): void
    {
        foreach ([['managed_by_policy', 409, 'gerida pela política'], ['schedule_paused', 409, 'pausada'], ['authorization_expired', 422, 'venceu'], ['execution_open', 409, 'em aberto'], ['nothing_to_collect', 409, 'coleta em aberto']] as [$code, $status, $text]) {
            $this->fake(['*/schedules/sp/run' => Http::response(['code' => $code], $status)]);
            $this->inertia('POST', '/organizations/org-1/schedules/sp/run', ['confirm' => true, 'idempotency_key' => 'key-run-0009'])->assertRedirect();
            $this->assertStringContainsStringIgnoringCase($text, $this->errors()['schedule']);
        }
        $this->fake(['*/organizations/org-1/schedules/sp' => Http::response(['code' => 'managed_by_policy'], 409)]);
        $this->inertia('DELETE', '/organizations/org-1/schedules/sp', ['revision' => 1, 'confirm' => true, 'idempotency_key' => 'key-del-0009'])->assertRedirect();
        $this->assertStringContainsString('gerida pela política', $this->errors()['schedule']);
        $this->fake(['*/schedules/s-1/executions/e1/cancel' => Http::response(['code' => 'execution_finished'], 409)]);
        $this->inertia('POST', '/organizations/org-1/schedules/s-1/executions/e1/cancel', ['confirm' => true, 'idempotency_key' => 'key-can-0009'])->assertRedirect();
        $this->assertStringContainsString('já terminou', $this->errors()['schedule']);
    }

    public function test_change_windows_are_created_replaced_and_removed_with_the_contract_and_only_signal(): void
    {
        $this->fake(['*/change-windows' => Http::response(['id' => 'w-2'], 201), '*/change-windows/w-1' => Http::response(['id' => 'w-1'])]);
        $window = ['name' => 'noite', 'enabled' => true, 'scope_kind' => 'sites', 'scope_values' => "site-1, site-2\nsite-1", 'cron' => '0 2 * * *', 'time_zone' => 'UTC', 'duration_minutes' => 120, 'idempotency_key' => 'key-win-0001'];
        $this->inertia('POST', '/organizations/org-1/change-windows', $window)->assertRedirect();
        $this->assertSame(['name' => 'noite', 'scope' => ['kind' => 'sites', 'values' => ['site-1', 'site-2']], 'cron' => '0 2 * * *', 'time_zone' => 'UTC', 'duration_minutes' => 120, 'enabled' => true], $this->last('POST', '/change-windows')->data());
        $this->inertia('POST', '/organizations/org-1/change-windows', ['scope_kind' => 'all', 'scope_values' => 'ignorado', 'idempotency_key' => 'key-win-0002'] + $window)->assertRedirect();
        $this->assertSame(['kind' => 'all'], $this->last('POST', '/change-windows')->data()['scope']);

        $this->inertia('PUT', '/organizations/org-1/change-windows/w-1', $window + ['revision' => 2])->assertRedirect();
        $this->assertSame('"2"', $this->last('PUT', '/change-windows/w-1')->header('If-Match')[0]);
        $this->inertia('DELETE', '/organizations/org-1/change-windows/w-1', ['revision' => 2, 'idempotency_key' => 'key-win-0003'])->assertRedirect()->assertSessionHasErrors();
        $this->inertia('DELETE', '/organizations/org-1/change-windows/w-1', ['revision' => 2, 'confirm' => true, 'idempotency_key' => 'key-win-0003'])->assertRedirect();
        $this->assertSame('"2"', $this->last('DELETE', '/change-windows/w-1')->header('If-Match')[0]);

        Http::swap(new Factory);
        Http::fake();
        $this->inertia('POST', '/organizations/org-1/change-windows', ['scope_values' => ''] + $window)->assertRedirect(); // escopo sem valores
        $this->inertia('POST', '/organizations/org-1/change-windows', ['duration_minutes' => 20000] + $window)->assertRedirect()->assertSessionHasErrors();
        Http::assertNothingSent();
    }

    // ================================================================ forma inesperada nunca vira confiança (revisão do Sênior, achado 8)

    public function test_an_unexpected_alert_or_bell_subject_makes_the_list_unavailable_never_the_organization(): void
    {
        $bad = ['kind' => ['agent'], 'id' => 'x'];
        $this->fake(['*/organizations/org-1/alerts?*' => Http::response(['data' => [$this->alert(['subject' => $bad])], 'next_cursor' => null, 'counts' => $this->counts()])]);
        $this->authed()->get('/organizations/org-1/alerts')->assertInertia(fn (Assert $page) => $page->where('page.state', 'unavailable')->where('page.data', []));
        $this->fake(['*/organizations/org-1/alerts/al-1' => Http::response($this->alert(['subject' => $bad, 'events' => []]))]);
        $this->authed()->get('/organizations/org-1/alerts/al-1')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable')->where('alert', null));
        $item = ['id' => 'n1', 'kind' => 'alert.opened', 'code' => 'agent_offline', 'severity' => 'critical', 'alert_id' => 'al-1', 'subject' => 'texto', 'codes' => [], 'created_at_unix_seconds' => 1, 'read' => false];
        $this->fake(['*/notifications?*' => Http::response(['data' => [$item], 'next_cursor' => null])]);
        $this->authed()->getJson('/organizations/org-1/bell/items')->assertOk()->assertJson(['state' => 'unavailable', 'data' => []]);
        // Controle positivo: o mesmo item com o `subject` na forma conhecida passa.
        $this->fake(['*/notifications?*' => Http::response(['data' => [['subject' => ['kind' => 'agent', 'id' => 'a', 'label' => null]] + $item], 'next_cursor' => null])]);
        $this->authed()->getJson('/organizations/org-1/bell/items')->assertOk()->assertJson(['state' => 'ready', 'data' => [['subject' => ['kind' => 'agent', 'id' => 'a']]]]);
    }

    public function test_nested_lists_of_rules_and_windows_are_reduced_or_the_list_is_unavailable(): void
    {
        $rule = ['id' => 'r-1', 'name' => 'críticos', 'channel_ids' => ['ch-1'], 'alert_types' => 'all', 'min_severity' => 'critical', 'mode' => 'immediate', 'enabled' => true, 'revision' => 1];
        $window = ['id' => 'w-1', 'name' => 'noite', 'state' => 'active', 'enabled' => true, 'revision' => 2, 'scope' => ['kind' => 'sites', 'values' => ['site-1']], 'cron' => '0 2 * * *', 'time_zone' => 'UTC', 'duration_minutes' => 120];
        // Controle positivo: formas conhecidas passam, e o que sobra no objeto do escopo é descartado.
        $this->fake(['*/organizations/org-1/notification-rules*' => Http::response(['data' => [['alert_types' => ['agent_offline']] + $rule], 'next_cursor' => null]),
            '*/organizations/org-1/change-windows*' => Http::response(['data' => [['scope' => ['kind' => 'sites', 'values' => ['site-1'], 'extra' => ['<b>x</b>']]] + $window], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/settings/notifications')->assertInertia(fn (Assert $page) => $page->where('rules.state', 'ready')->where('rules.data.0.alert_types', ['agent_offline'])->where('rules.data.0.channel_ids', ['ch-1']));
        $this->authed()->get('/organizations/org-1/schedules?tab=janelas')->assertInertia(fn (Assert $page) => $page->where('list.state', 'ready')->where('list.data.0.scope', ['kind' => 'sites', 'values' => ['site-1']]));
        foreach ([
            ['channel_ids' => [['ch-1']]], ['channel_ids' => 'ch-1'], ['alert_types' => 'qualquer'], ['alert_types' => [['x']]], ['alert_types' => [7]],
        ] as $bad) {
            $this->fake(['*/organizations/org-1/notification-rules*' => Http::response(['data' => [$bad + $rule], 'next_cursor' => null])]);
            $this->authed()->get('/organizations/org-1/settings/notifications')->assertInertia(fn (Assert $page) => $page->where('rules.state', 'unavailable')->where('rules.data', []));
        }
        foreach ([['scope' => ['kind' => 'sites', 'values' => [['x']]]], ['scope' => ['kind' => 'sites', 'values' => 'site-1']], ['scope' => ['kind' => ['all']]], ['scope' => ['kind' => 'desconhecido']]] as $bad) {
            $this->fake(['*/organizations/org-1/change-windows*' => Http::response(['data' => [$bad + $window], 'next_cursor' => null])]);
            $this->authed()->get('/organizations/org-1/schedules?tab=janelas')->assertInertia(fn (Assert $page) => $page->where('list.state', 'unavailable')->where('list.data', []));
        }
    }

    // ================================================================ Logs do AGENT e relatório

    private const AGENT = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    private function agentsAnswer(): array
    {
        return ['*/organizations/org-1/agents?limit=100' => Http::response(['data' => [['id' => self::AGENT, 'label' => 'worker-01', 'binding_status' => 'active', 'presence' => ['state' => 'online', 'last_seen_at_unix_seconds' => 1]]], 'next_cursor' => null])];
    }

    private function logPage(array $override = []): array
    {
        return $override + ['data' => [['id' => 'l1', 'received_at_unix_seconds' => 1_777_000_000, 'observed_at_unix_seconds' => null, 'level' => 'error', 'component' => 'collector', 'code' => 'collect_failed', 'fields' => ['asset' => 'as-1', 'x' => ['n']]]],
            'next_cursor' => null, 'cursor' => 'cur-1', 'counters' => ['stored' => 1, 'dropped' => 4, 'rejected_batches' => 0, 'evicted' => 2, 'last_batch_at_unix_seconds' => 1_777_000_000]];
    }

    public function test_the_logs_screen_lists_agents_filters_and_shows_what_was_not_kept(): void
    {
        $this->fake($this->agentsAnswer() + ['*/agents/'.self::AGENT.'/logs?*' => Http::response($this->logPage())]);
        $this->authed()->get('/organizations/org-1/agent-logs?agent='.self::AGENT.'&level=error&component=collector&period=24h&code=collect_failed')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Alerts/Logs')->where('selected', self::AGENT)->where('agents.data.0.label', 'worker-01')->where('logs.state', 'ready')->where('logs.cursor', 'cur-1')
            ->where('logs.counters.dropped', 4)->where('logs.counters.evicted', 2)->where('logs.data.0.fields', ['asset' => 'as-1']));
        $url = $this->last('GET', '/logs')->url();
        foreach (['level=error', 'component=collector', 'code=collect_failed', 'limit=100', 'since='] as $expected) {
            $this->assertStringContainsString($expected, $url);
        }
    }

    public function test_a_reader_is_denied_the_logs_and_a_failure_is_never_an_empty_log(): void
    {
        $this->fake($this->agentsAnswer() + ['*/agents/'.self::AGENT.'/logs?*' => Http::response([], 403)]);
        $this->authed()->get('/organizations/org-1/agent-logs?agent='.self::AGENT)->assertInertia(fn (Assert $page) => $page->where('logs.state', 'forbidden')->where('logs.data', []));
        $this->fake($this->agentsAnswer() + ['*/agents/'.self::AGENT.'/logs?*' => Http::response([], 503)]);
        $this->authed()->get('/organizations/org-1/agent-logs?agent='.self::AGENT)->assertInertia(fn (Assert $page) => $page->where('logs.state', 'unavailable'));
        $this->fake(['*/organizations/org-1/agents?limit=100' => Http::response([], 403)]);
        $this->authed()->get('/organizations/org-1/agent-logs')->assertInertia(fn (Assert $page) => $page->where('agents.state', 'forbidden')->where('selected', null));
    }

    public function test_opening_the_logs_page_reads_no_log_until_an_agent_is_chosen_and_never_swaps_the_chosen_one(): void
    {
        $other = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $this->fake($this->agentsAnswer() + ['*/agents/'.self::AGENT.'/logs?*' => Http::response($this->logPage()), '*/agents/'.$other.'/logs?*' => Http::response([], 404)]);
        // Sem `agent`: a lista de AGENTs aparece, nenhum log é lido (a leitura é auditada pelo SERVER) e nenhum AGENT é escolhido por conta própria.
        $this->authed()->get('/organizations/org-1/agent-logs')->assertInertia(fn (Assert $page) => $page->where('selected', null)->where('logs.state', 'idle')->where('logs.data', [])->where('agents.data.0.id', self::AGENT));
        Http::assertNotSent(fn (Request $r) => str_contains($r->url(), '/logs'));
        // Controle positivo: escolhido explicitamente, o log é lido.
        $this->authed()->get('/organizations/org-1/agent-logs?agent='.self::AGENT)->assertInertia(fn (Assert $page) => $page->where('selected', self::AGENT)->where('logs.state', 'ready'));
        $this->assertStringContainsString('/agents/'.self::AGENT.'/logs?', $this->last('GET', '/logs')->url());
        // Um id hex fora da lista (limite de 100 por página) vale como foi pedido: o SERVER responde (aqui 404), e o log do primeiro AGENT nunca aparece no lugar.
        $this->authed()->get('/organizations/org-1/agent-logs?agent='.$other)->assertInertia(fn (Assert $page) => $page->where('selected', $other)->where('logs.state', 'not_found')->where('logs.data', []));
        $this->assertStringContainsString('/agents/'.$other.'/logs?', $this->last('GET', '/logs')->url());
        // Id que não é hexadecimal de 32 caracteres não chega ao SERVER nem escolhe AGENT.
        $this->authed()->get('/organizations/org-1/agent-logs?agent=../x')->assertInertia(fn (Assert $page) => $page->where('selected', null));
    }

    public function test_the_live_poll_continues_from_the_cursor_and_starts_from_now_only_without_one(): void
    {
        $this->fake(['*/agents/'.self::AGENT.'/logs?*' => Http::response($this->logPage(['cursor' => 'cur-2']))]);
        $this->authed()->getJson('/organizations/org-1/agents/'.self::AGENT.'/logs/poll?after=cur-1&since=1&level=warn')->assertOk()->assertJson(['state' => 'ready', 'cursor' => 'cur-2']);
        $url = $this->last('GET', '/logs')->url();
        $this->assertStringContainsString('after=cur-1', $url);
        $this->assertStringContainsString('level=warn', $url);
        $this->assertStringNotContainsString('since', $url); // com posição, o começo do log nunca é pedido de novo
        $this->authed()->getJson('/organizations/org-1/agents/'.self::AGENT.'/logs/poll?since=1777000000')->assertOk();
        $this->assertStringContainsString('since=1777000000', $this->last('GET', '/logs')->url());
        $this->assertStringNotContainsString('after', $this->last('GET', '/logs')->url());
        $this->authed()->getJson('/organizations/org-1/agents/'.self::AGENT.'/logs/poll?after=ev%0Ail&since=abc')->assertOk();
        $this->assertStringNotContainsString('evil', $this->last('GET', '/logs')->url());
    }

    public function test_the_live_poll_reports_busy_with_retry_after_and_an_expired_session_as_401(): void
    {
        $this->fake(['*/agents/'.self::AGENT.'/logs?*' => Http::response(['code' => 'rate_limited'], 429, ['Retry-After' => '1'])]);
        $this->authed()->getJson('/organizations/org-1/agents/'.self::AGENT.'/logs/poll?after=c')->assertOk()->assertJson(['state' => 'busy', 'retryAfter' => 1, 'data' => []]);
        $this->fake(['*/agents/'.self::AGENT.'/logs?*' => Http::response([], 401)]);
        $this->authed()->getJson('/organizations/org-1/agents/'.self::AGENT.'/logs/poll')->assertStatus(401);
        $this->fake(['*/agents/'.self::AGENT.'/logs?*' => Http::response(['data' => 'x'])]);
        $this->authed()->getJson('/organizations/org-1/agents/'.self::AGENT.'/logs/poll')->assertJson(['state' => 'unavailable']);
        $this->authed()->getJson('/organizations/org-1/agents/not-an-agent/logs/poll')->assertNotFound();
    }

    public function test_the_log_download_is_an_attachment_and_the_servers_limit_is_told_not_hidden(): void
    {
        $this->fake(['*/agents/'.self::AGENT.'/logs/download*' => Http::response("{\"id\":\"l1\"}\n", 200, ['Content-Type' => 'application/x-ndjson'])]);
        $response = $this->authed()->get('/organizations/org-1/agents/'.self::AGENT.'/logs/download?period=7d&level=error');
        $response->assertOk()->assertHeader('Content-Type', 'application/x-ndjson');
        $this->assertStringContainsString('attachment', $response->headers->get('Content-Disposition'));
        $this->assertStringContainsString('level=error', $this->last('GET', '/logs/download')->url());
        $this->fake(['*/agents/'.self::AGENT.'/logs/download*' => Http::response(['code' => 'range_too_large'], 413)]);
        $this->authed()->get('/organizations/org-1/agents/'.self::AGENT.'/logs/download')->assertRedirect();
        $this->assertStringContainsString('nada foi cortado', session('logDownloadError'));
    }

    public function test_a_problem_report_sends_screen_description_and_agent_and_flashes_the_result_for_download(): void
    {
        $this->fake(['*/organizations/org-1/problem-reports' => Http::response(['id' => 'pr-1', 'state' => 'ready', 'created_at_unix_seconds' => 1, 'expires_at_unix_seconds' => 90000, 'size_bytes' => 2048, 'agent_id' => self::AGENT, 'mine' => true], 202)]);
        $this->inertia('POST', '/organizations/org-1/problem-reports', ['screen' => '/o/alerts', 'description' => 'a lista não carrega', 'agent_id' => self::AGENT, 'report' => '', 'idempotency_key' => 'key-rep-0001'])->assertRedirect();
        $request = $this->last('POST', '/problem-reports');
        $this->assertSame(['screen' => '/o/alerts', 'description' => 'a lista não carrega', 'agent_id' => self::AGENT], $request->data());
        $this->assertSame('key-rep-0001', $request->header('Idempotency-Key')[0]);
        $this->assertSame(['id' => 'pr-1', 'organization_id' => 'org-1', 'size_bytes' => 2048, 'expires_at_unix_seconds' => 90000], session('problemReport'));
        $this->inertia('POST', '/organizations/org-1/problem-reports', ['screen' => '/o/alerts', 'description' => '', 'agent_id' => '', 'idempotency_key' => 'key-rep-0002'])->assertRedirect();
        $this->assertSame(['screen' => '/o/alerts'], $this->last('POST', '/problem-reports')->data());
    }

    public function test_a_description_with_a_suspected_secret_is_a_field_error_and_screen_and_agent_are_validated(): void
    {
        $this->fake(['*/organizations/org-1/problem-reports' => Http::response(['code' => 'validation_failed', 'errors' => ['description' => 'secret_suspected']], 400)]);
        $this->inertia('POST', '/organizations/org-1/problem-reports', ['screen' => '/o/alerts', 'description' => 'senha=hunter2', 'idempotency_key' => 'key-rep-0003'])->assertRedirect();
        $this->assertStringContainsString('segredo', $this->errors()['description']);
        $this->assertArrayNotHasKey('report', $this->errors());

        Http::swap(new Factory);
        Http::fake();
        foreach ([['screen' => 'bad screen!'], ['screen' => str_repeat('a', 65)], ['agent_id' => 'xyz'], ['description' => str_repeat('a', 2001)], ['idempotency_key' => 'x']] as $bad) {
            $this->inertia('POST', '/organizations/org-1/problem-reports', $bad + ['screen' => '/o/alerts', 'idempotency_key' => 'key-rep-0004'])->assertRedirect()->assertSessionHasErrors();
        }
        Http::assertNothingSent();
        $this->fake(['*/organizations/org-1/problem-reports' => Http::response([], 403)]);
        $this->inertia('POST', '/organizations/org-1/problem-reports', ['screen' => '/o/alerts', 'idempotency_key' => 'key-rep-0005'])->assertRedirect();
        $this->assertStringContainsString('administradores e operadores', $this->errors()['report']);
    }

    public function test_the_problem_report_download_is_an_attachment_and_an_expired_report_is_told(): void
    {
        $this->fake(['*/problem-reports/pr-1/download' => Http::response('{"schema":"tarantula.problem-report/v1"}', 200)]);
        $response = $this->authed()->get('/organizations/org-1/problem-reports/pr-1/download');
        $response->assertOk()->assertHeader('Content-Type', 'application/json');
        $this->assertStringContainsString('attachment', $response->headers->get('Content-Disposition'));
        $this->fake(['*/problem-reports/pr-1/download' => Http::response([], 404)]);
        $this->authed()->get('/organizations/org-1/problem-reports/pr-1/download')->assertRedirect();
        $this->assertStringContainsString('24 horas', session('logDownloadError'));
    }

    public function test_the_downloads_use_the_long_timeout_and_a_server_failure_is_not_told_as_an_expired_report(): void
    {
        // Espião: registra o `slow` de cada chamada (o log baixa até 10 MiB; o timeout curto de 5 s cortaria o arquivo).
        $spy = new class extends ServerApi
        {
            /** @var list<array{string,bool}> */
            public array $calls = [];

            public function request(?string $token = null, bool $slow = false): PendingRequest
            {
                $this->calls[] = [$token ?? '', $slow];

                return parent::request($token, $slow);
            }
        };
        $this->app->scoped(ServerApi::class, fn () => $spy);
        $this->fake(['*/agents/'.self::AGENT.'/logs/download*' => Http::response("{\"id\":\"l1\"}\n", 200), '*/problem-reports/pr-1/download' => Http::response('{"schema":"tarantula.problem-report/v1"}', 200)]);
        $this->authed()->get('/organizations/org-1/agents/'.self::AGENT.'/logs/download')->assertOk();
        $this->authed()->get('/organizations/org-1/problem-reports/pr-1/download')->assertOk();
        $downloads = array_values(array_filter($spy->calls, fn (array $call): bool => $call[1]));
        $this->assertCount(2, $downloads, 'os dois downloads pedem o timeout longo');
        // O 404 do relatório é "expirou ou não é seu"; 503 e 5xx não (o relatório pode estar válido), nem 403.
        $this->fake(['*/problem-reports/pr-1/download' => Http::response([], 503)]);
        $this->authed()->get('/organizations/org-1/problem-reports/pr-1/download')->assertRedirect();
        $this->assertStringNotContainsString('não está mais disponível', session('logDownloadError'));
        $this->assertStringContainsString('Tente de novo', session('logDownloadError'));
        $this->fake(['*/problem-reports/pr-1/download' => Http::response([], 403)]);
        $this->authed()->get('/organizations/org-1/problem-reports/pr-1/download')->assertRedirect();
        $this->assertStringContainsString('não pode', session('logDownloadError'));
        $this->fake(['*/agents/'.self::AGENT.'/logs/download*' => Http::response([], 503)]);
        $this->authed()->get('/organizations/org-1/agents/'.self::AGENT.'/logs/download')->assertRedirect();
        $this->assertStringContainsString('Tente de novo', session('logDownloadError'));
    }

    #[DataProvider('roles')]
    public function test_the_agent_list_for_the_report_dialog_is_a_json_relay_with_the_capability_hint(string $role, bool $admin, bool $operate): void
    {
        $this->fake($this->agentsAnswer() + $this->role($role));
        $this->authed()->getJson('/organizations/org-1/agents/list')->assertOk()->assertJson(['state' => 'ready', 'canReport' => $operate, 'data' => [['id' => self::AGENT, 'label' => 'worker-01', 'binding_status' => 'active']]]);
    }

    // ================================================================ rotas e contrato Vue -> PHP

    #[DataProvider('hostileIds')]
    public function test_route_ids_that_could_rewrite_the_server_path_never_reach_it(string $method, string $uri): void
    {
        $this->fake();
        $this->authed()->call($method, $uri);
        Http::assertNothingSent();
    }

    public static function hostileIds(): array
    {
        return [
            'alerta ..' => ['GET', '/organizations/org-1/alerts/..'], 'ack ..' => ['POST', '/organizations/org-1/alerts/../acknowledge'], 'canal ..' => ['DELETE', '/organizations/org-1/notification-channels/..'],
            'agente curto' => ['GET', '/organizations/org-1/agents/abc/logs/poll'], 'agente com /' => ['GET', '/organizations/org-1/agents/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa%2F..%2Fx/logs/download'],
            'relatório ..' => ['GET', '/organizations/org-1/problem-reports/../download'], 'janela ponto' => ['DELETE', '/organizations/org-1/change-windows/.hidden'],
        ];
    }

    public function test_the_dialogs_post_only_the_fields_the_controllers_accept_and_never_a_secret_field(): void
    {
        foreach (['Components/NotificationChannelDialog.vue', 'Components/NotificationRuleDialog.vue', 'Components/ScheduleDialog.vue', 'Components/ChangeWindowDialog.vue', 'Components/ProblemReportDialog.vue'] as $file) {
            $source = (string) file_get_contents(resource_path('js/'.$file));
            $this->assertDoesNotMatchRegularExpression('/type="password"|v-model="form\.(secret|token|password|hmac)/i', $source, "$file tem campo de segredo");
        }
        $this->assertSame(['agent_id', 'description', 'report', 'screen'], $this->vueFormKeys('Components/ProblemReportDialog.vue'));
    }

    public function test_no_new_screen_renders_server_or_equipment_text_as_html(): void
    {
        $files = array_merge(glob(resource_path('js/Pages/Alerts/*.vue')), glob(resource_path('js/Pages/Schedules/*.vue')), glob(resource_path('js/Pages/Settings/Notification*.vue')),
            glob(resource_path('js/Components/{AlertActions,AlertsLayout,NotificationBell,NotificationChannelDialog,NotificationRuleDialog,ProblemReportDialog,ScheduleDialog,ChangeWindowDialog}.vue'), GLOB_BRACE));
        $this->assertGreaterThanOrEqual(15, count($files));
        foreach ($files as $file) {
            $this->assertStringNotContainsString('v-html', (string) file_get_contents($file), basename($file).' usa v-html');
            $this->assertStringNotContainsString('innerHTML', (string) file_get_contents($file), basename($file).' usa innerHTML');
        }
    }
}

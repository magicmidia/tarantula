<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Testing\TestResponse;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Configurações > Manutenção (07-T17, DEC-138): estado do modo manutenção e da cerca de restauração, e a liberação da cerca. A decisão
 * (só administrador global, TOTP, mudança pendente, repetição) é do SERVER (07-T16); aqui se prova o que a WEB lê, envia e repassa, que
 * o código TOTP nunca volta ao navegador e que cada recusa do SERVER vira o texto certo (nunca "feito" quando o SERVER recusou, nunca
 * "recusado" quando o resultado é incerto).
 */
class MaintenanceScreenTest extends TestCase
{
    private const TOKEN = 'maintenance-token-0123456789abcdef0123456789abcdef0123456789abcdef01234';

    private const CODE = '824913';

    private const KEY = 'liberar-cerca-idem-0001';

    private const ADMIN = ['id' => 'a-1', 'username' => 'root', 'display_name' => 'Root', 'is_global_administrator' => true];

    private const MEMBER = ['id' => 'u-2', 'username' => 'ana', 'display_name' => 'Ana', 'is_global_administrator' => false];

    private const MAINTENANCE = ['enabled' => false, 'retry_after_seconds' => 30, 'min_agent_protocol_minor' => 0, 'server_protocol_minor' => 3,
        'revision' => 2, 'updated_at_unix_seconds' => 1790000000, 'updated_by' => 'root'];

    private function held(array $override = []): array
    {
        return $override + ['state' => 'held', 'backup_id' => str_repeat('a', 32), 'held_at_unix_seconds' => 1790000100, 'released_at_unix_seconds' => null,
            'released_by' => null, 'restart_required' => false, 'summary' => ['jobs' => ['completed' => 4, 'failed' => 1], 'changes_to_cancel' => 0, 'outbox_pending' => 2,
                'last_receipt_at' => 1789999000, 'last_audit_at' => null]];
    }

    /** Caso normal: a restauração já revogou as sessões e credenciais; o resumo da liberação não tem os membros `*_revoked`. */
    private function live(array $override = []): array
    {
        return $override + ['state' => 'live', 'backup_id' => str_repeat('a', 32), 'held_at_unix_seconds' => 1790000100, 'released_at_unix_seconds' => 1790000900,
            'released_by' => 'a-1', 'restart_required' => true, 'summary' => ['jobs' => ['completed' => 4], 'changes_to_cancel' => 0, 'outbox_pending' => 2,
                'last_receipt_at' => 1789999000, 'last_audit_at' => 1789999500]];
    }

    /** Tabela da cerca vazia: a liberação revogou TUDO, a sessão de quem liberou inclusive (SERVER: 0512). */
    private function liveEmptied(): array
    {
        $live = $this->live();
        $live['summary'] += ['sessions_revoked' => 3, 'service_tokens_revoked' => 0, 'write_authorizations_revoked' => 1, 'change_grants_revoked' => 0, 'terminal_grants_revoked' => 2];

        return $live;
    }

    private function fake(array $stubs): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake($stubs);
    }

    private function readers(array $user, mixed $maintenance, mixed $hold): void
    {
        $this->fake(['*/api/v1/auth/me' => Http::response($user), '*/api/v1/maintenance' => $maintenance, '*/api/v1/restore-hold' => $hold]);
    }

    private function authed()
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN]);
    }

    private function release(array $body = []): TestResponse
    {
        return $this->authed()->from('/settings/maintenance')->post('/settings/maintenance/restore-hold/release', $body + [
            'confirmation' => 'LIBERAR', 'note' => 'Conferi o checklist e cancelei as mudanças.', 'totp_code' => self::CODE, 'idempotency_key' => self::KEY]);
    }

    /** @return array<string,string> */
    private function errors(): array
    {
        $bag = session('errors');
        $messages = is_array($bag) ? $bag['default']['messages'] : $bag->getBag('default')->toArray();

        return array_map(fn (array $list): string => $list[0], $messages);
    }

    private function releaseSent(): ?Request
    {
        $found = null;
        Http::assertSent(function (Request $request) use (&$found) {
            if ($request->method() === 'POST' && str_ends_with($request->url(), '/api/v1/restore-hold/release')) {
                $found = $request;
            }

            return $found !== null;
        });

        return $found;
    }

    // ---------------------------------------------------------------- leitura

    public function test_a_global_administrator_sees_the_maintenance_state_and_the_held_fence(): void
    {
        $this->readers(self::ADMIN, Http::response(self::MAINTENANCE), Http::response($this->held()));

        $this->authed()->get('/settings/maintenance')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Settings/Maintenance')
            ->where('maintenance.state', 'ready')->where('maintenance.data.enabled', false)->where('maintenance.data.revision', 2)->where('maintenance.data.server_protocol_minor', 3)
            ->where('hold.state', 'ready')->where('hold.data.state', 'held')->where('hold.data.backup_id', str_repeat('a', 32))
            ->where('hold.data.summary.changes_to_cancel', 0)->where('hold.data.summary.jobs.failed', 1)->where('hold.data.restart_required', false)
            ->where('user.is_global_administrator', true));
    }

    public function test_a_released_fence_carries_restart_required_and_what_the_release_revoked(): void
    {
        $this->readers(self::ADMIN, Http::response(['enabled' => true] + self::MAINTENANCE), Http::response($this->liveEmptied()));

        $this->authed()->get('/settings/maintenance')->assertInertia(fn (Assert $page) => $page
            ->where('maintenance.data.enabled', true)->where('hold.data.state', 'live')->where('hold.data.restart_required', true)
            ->where('hold.data.released_by', 'a-1')->where('hold.data.summary.sessions_revoked', 3)->where('hold.data.summary.terminal_grants_revoked', 2));
    }

    public function test_a_database_never_restored_reads_as_live_without_a_package(): void
    {
        $this->readers(self::ADMIN, Http::response(self::MAINTENANCE), Http::response(['state' => 'live', 'backup_id' => null, 'held_at_unix_seconds' => null,
            'released_at_unix_seconds' => null, 'released_by' => null, 'restart_required' => false, 'summary' => null]));

        $this->authed()->get('/settings/maintenance')->assertInertia(fn (Assert $page) => $page
            ->where('hold.state', 'ready')->where('hold.data.state', 'live')->where('hold.data.backup_id', null)->where('hold.data.summary', null));
    }

    public function test_an_account_that_is_not_a_global_administrator_gets_the_servers_403_and_no_data(): void
    {
        $this->readers(self::MEMBER, Http::response(['code' => 'forbidden'], 403), Http::response(['code' => 'forbidden'], 403));

        $this->authed()->get('/settings/maintenance')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('maintenance.state', 'forbidden')->where('maintenance.data', null)->where('hold.state', 'forbidden')->where('hold.data', null)
            ->where('user.is_global_administrator', false));
    }

    public function test_each_panel_fails_on_its_own_when_the_server_does_not_answer_or_answers_out_of_shape(): void
    {
        $this->readers(self::ADMIN, Http::response(['data' => [], 'next_cursor' => null]), Http::response(['state' => 'maybe']));

        $this->authed()->get('/settings/maintenance')->assertInertia(fn (Assert $page) => $page
            ->where('maintenance.state', 'unavailable')->where('maintenance.data', null)->where('hold.state', 'unavailable')->where('hold.data', null));

        $this->fake(['*/api/v1/auth/me' => Http::response(self::ADMIN), '*/api/v1/maintenance' => fn () => throw new ConnectionException('offline'), '*/api/v1/restore-hold' => Http::response($this->held())]);
        $this->authed()->get('/settings/maintenance')->assertInertia(fn (Assert $page) => $page
            ->where('maintenance.state', 'unavailable')->where('hold.state', 'ready'));
    }

    public function test_an_expired_session_returns_to_login_and_the_page_needs_a_session(): void
    {
        $this->readers(self::ADMIN, Http::response(['code' => 'unauthorized'], 401), Http::response($this->held()));
        $this->authed()->get('/settings/maintenance')->assertRedirect('/login');

        $this->get('/settings/maintenance')->assertRedirect('/login');
        $this->post('/settings/maintenance/restore-hold/release', [])->assertRedirect('/login');
    }

    // ---------------------------------------------------------------- liberação

    public function test_the_release_calls_the_server_with_the_contract_and_never_echoes_the_code(): void
    {
        $this->fake(['*/api/v1/restore-hold/release' => Http::response($this->live())]);

        $this->release()->assertRedirect('/settings/maintenance')->assertSessionHas('success')->assertSessionHasNoErrors();

        $sent = $this->releaseSent();
        $this->assertSame(['confirmation' => 'LIBERAR', 'note' => 'Conferi o checklist e cancelei as mudanças.', 'totp_code' => self::CODE], $sent->data());
        $this->assertSame([self::KEY], $sent->header('Idempotency-Key'));
        $this->assertSame(['Bearer '.self::TOKEN], $sent->header('Authorization'));
        $this->assertStringContainsString('Reinicie o SERVER', (string) session('success'), 'liberada mas este processo ainda roda retido: a mensagem manda reiniciar');
        $this->assertStringNotContainsString(self::CODE, json_encode(session()->all()), 'o código TOTP não pode ficar na sessão');
    }

    public function test_a_release_on_a_process_that_already_runs_live_does_not_ask_for_a_restart(): void
    {
        $this->fake(['*/api/v1/restore-hold/release' => Http::response($this->live(['restart_required' => false]))]);

        $this->release()->assertSessionHas('success');
        $this->assertStringNotContainsString('Reinicie', (string) session('success'));
    }

    public function test_the_same_key_is_forwarded_untouched_so_a_retry_replays_instead_of_releasing_twice(): void
    {
        $this->fake(['*/api/v1/restore-hold/release' => Http::response($this->live())]);

        $this->release(['totp_code' => '111111'])->assertSessionHas('success');
        $this->release(['totp_code' => '222222'])->assertSessionHas('success');

        $keys = [];
        Http::assertSentCount(2);
        Http::assertSent(function (Request $request) use (&$keys) {
            $keys[] = $request->header('Idempotency-Key')[0] ?? null;

            return true;
        });
        $this->assertSame([self::KEY, self::KEY], $keys);
    }

    public static function malformed(): array
    {
        return [
            'sem confirmação' => [['confirmation' => ''], 'confirmation'],
            'confirmação em minúsculas' => [['confirmation' => 'liberar'], 'confirmation'],
            'outra palavra' => [['confirmation' => 'SIM'], 'confirmation'],
            'observação vazia' => [['note' => '   '], 'note'],
            'observação longa demais' => [['note' => str_repeat('a', 501)], 'note'],
            'observação com controle' => [['note' => "linha\x07com sino"], 'note'],
            'código curto' => [['totp_code' => '12345'], 'totp_code'],
            'código com letra' => [['totp_code' => '12a456'], 'totp_code'],
            'código com espaço' => [['totp_code' => '123 456'], 'totp_code'],
            'chave curta' => [['idempotency_key' => 'curta'], 'idempotency_key'],
        ];
    }

    #[DataProvider('malformed')]
    public function test_a_malformed_form_never_reaches_the_server_and_names_the_field(array $override, string $field): void
    {
        $this->fake(['*' => Http::response([], 200)]);

        $this->release($override)->assertRedirect('/settings/maintenance');

        $this->assertArrayHasKey($field, $this->errors());
        $this->assertStringNotContainsString(self::CODE, json_encode(session()->all()), 'o código TOTP não pode ficar na sessão nem quando a forma é recusada');
        Http::assertNothingSent();
    }

    public function test_a_release_that_emptied_the_fence_table_revoked_the_callers_session_so_the_web_ends_it_and_says_why(): void
    {
        $this->fake(['*/api/v1/restore-hold/release' => Http::response($this->liveEmptied())]);

        $this->release()->assertRedirect('/login')->assertSessionMissing('server_token');

        $status = (string) session('status');
        $this->assertStringContainsString('revogou todas as sessões, inclusive a sua', $status);
        $this->assertStringContainsString('entre novamente', $status);
        $this->assertStringContainsString('Reinicie o SERVER', $status);
        $this->assertStringNotContainsString(self::CODE, json_encode(session()->all()));
    }

    public function test_the_normal_release_keeps_the_callers_session(): void
    {
        $this->fake(['*/api/v1/restore-hold/release' => Http::response($this->live())]);

        $this->release()->assertRedirect('/settings/maintenance')->assertSessionHas('server_token')->assertSessionHas('success');
    }

    public function test_a_held_fence_without_a_package_is_read_as_unknown_not_as_a_restored_package(): void
    {
        $this->readers(self::ADMIN, Http::response(self::MAINTENANCE), Http::response($this->held(['backup_id' => null, 'held_at_unix_seconds' => null])));

        $this->authed()->get('/settings/maintenance')->assertInertia(fn (Assert $page) => $page
            ->where('hold.state', 'ready')->where('hold.data.state', 'held')->where('hold.data.backup_id', null));
        $source = (string) file_get_contents(resource_path('js/Pages/Settings/Maintenance.vue'));
        $this->assertStringContainsString('A tabela da cerca está vazia ou a restauração ficou incompleta; o pacote é desconhecido.', $source);
    }

    public function test_the_page_does_not_claim_the_release_revokes_the_callers_session_in_the_normal_case(): void
    {
        $source = (string) file_get_contents(resource_path('js/Pages/Settings/Maintenance.vue')).(string) file_get_contents(resource_path('js/lib/maintenance.ts'));

        $this->assertStringContainsString('A restauração já revogou as sessões e as credenciais do backup; a liberação mantém a sua. Só se a tabela da cerca estava vazia ela revoga todas as sessões, inclusive a sua.', $source);
        $this->assertStringNotContainsString('revoga as sessões abertas, inclusive a sua', $source);
    }

    public function test_the_idempotency_keys_follow_the_content_that_the_server_fingerprints(): void
    {
        $source = (string) file_get_contents(resource_path('js/Pages/Settings/Maintenance.vue'));

        // A prova (código de uso único) fora da impressão digital: o mesmo conteúdo repete a chave; conteúdo novo, chave nova.
        $this->assertStringContainsString("idempotencyKey('restore-release', { note: form.note.trim() })", $source);
        $this->assertStringContainsString("idempotencyKey('maintenance-toggle', { enabled: target.value, revision })", $source);
    }

    public function test_a_note_of_exactly_500_characters_goes_through(): void
    {
        $this->fake(['*/api/v1/restore-hold/release' => Http::response($this->live())]);

        $this->release(['note' => str_repeat('ç', 500)])->assertSessionHas('success');
    }

    public function test_a_wrong_or_used_code_is_a_refusal_that_says_nothing_was_released_and_keeps_no_code(): void
    {
        $this->fake(['*/api/v1/restore-hold/release' => Http::response(['code' => 'reauthentication_failed'], 403)]);

        $this->release()->assertRedirect('/settings/maintenance')->assertSessionMissing('success');

        $this->assertStringContainsString('incorreto ou já foi usado', $this->errors()['totp_code']);
        $this->assertStringContainsString('continua retida', $this->errors()['totp_code']);
        $this->assertStringNotContainsString(self::CODE, json_encode(session()->all()), 'o código TOTP não pode ficar na sessão nem no erro');
    }

    public function test_an_account_without_the_role_is_refused_by_the_server_and_told_who_may_release(): void
    {
        $this->fake(['*/api/v1/restore-hold/release' => Http::response(['code' => 'forbidden'], 403)]);

        $this->release()->assertSessionMissing('success');

        $this->assertStringContainsString('administrador global', $this->errors()['release']);
        $this->assertArrayNotHasKey('totp_code', $this->errors(), 'um 403 de papel não é código errado');
    }

    public static function refusals(): array
    {
        return [
            'cerca já liberada' => [409, ['code' => 'restore_not_held'], 'não está retida'],
            'mudança pendente' => [409, ['code' => 'restore_changes_pending', 'changes_to_cancel' => 2], '2 mudanças'],
            'chave com outra observação' => [409, ['code' => 'idempotency_conflict'], 'outra observação'],
            'bloqueio por códigos errados' => [429, ['code' => 'authentication_throttled'], 'bloqueado'],
            'modo manutenção ligado' => [503, ['code' => 'maintenance'], 'modo manutenção'],
        ];
    }

    #[DataProvider('refusals')]
    public function test_each_definitive_refusal_of_the_server_gets_its_own_text_and_releases_nothing(int $status, array $problem, string $expected): void
    {
        $this->fake(['*/api/v1/restore-hold/release' => Http::response($problem, $status, ['Retry-After' => '60'])]);

        $this->release()->assertSessionMissing('success');

        $this->assertStringContainsString($expected, $this->errors()['release']);
        $this->assertStringNotContainsString('pode ter liberado', $this->errors()['release'], 'recusa definitiva nunca vira "incerto"');
    }

    public function test_a_server_failure_or_a_dropped_connection_is_uncertain_never_a_plain_refusal(): void
    {
        $this->fake(['*/api/v1/restore-hold/release' => Http::response(['code' => 'database_unavailable'], 503)]);
        $this->release()->assertSessionMissing('success');
        $this->assertStringContainsString('pode ter liberado', $this->errors()['release']);

        $this->fake(['*/api/v1/restore-hold/release' => fn () => throw new ConnectionException('timeout')]);
        $this->release()->assertSessionMissing('success');
        $this->assertStringContainsString('pode ter liberado', $this->errors()['release']);
    }

    public function test_a_bad_request_names_the_field_the_server_refused(): void
    {
        $this->fake(['*/api/v1/restore-hold/release' => Http::response(['code' => 'invalid_request', 'errors' => ['note' => 'too_long']], 400)]);

        $this->release()->assertSessionMissing('success');

        $this->assertArrayHasKey('note', $this->errors());
    }

    public function test_an_expired_session_on_the_release_returns_to_login(): void
    {
        $this->fake(['*/api/v1/restore-hold/release' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->release()->assertRedirect('/login');
    }

    // ---------------------------------------------------------------- ligar e desligar (07-T18)

    private function toggle(array $body = []): TestResponse
    {
        return $this->authed()->from('/settings/maintenance')->post('/settings/maintenance/toggle', $body + [
            'enabled' => true, 'revision' => 2, 'confirmation' => 'LIGAR', 'totp_code' => self::CODE, 'idempotency_key' => self::KEY]);
    }

    private function toggleSent(): ?Request
    {
        $found = null;
        Http::assertSent(function (Request $request) use (&$found) {
            if ($request->method() === 'PATCH' && str_ends_with($request->url(), '/api/v1/maintenance')) {
                $found = $request;
            }

            return $found !== null;
        });

        return $found;
    }

    public function test_turning_it_on_calls_the_server_with_the_contract_and_keeps_no_proof(): void
    {
        $this->fake(['*/api/v1/maintenance' => Http::response(['enabled' => true, 'revision' => 3] + self::MAINTENANCE)]);

        $this->toggle()->assertRedirect('/settings/maintenance')->assertSessionHas('success')->assertSessionHasNoErrors();

        $sent = $this->toggleSent();
        $this->assertSame(['enabled' => true, 'confirmation' => 'LIGAR', 'totp_code' => self::CODE], $sent->data());
        $this->assertSame([self::KEY], $sent->header('Idempotency-Key'));
        $this->assertSame(['"2"'], $sent->header('If-Match'), 'a revisão lida na tela vai como If-Match');
        $this->assertSame(['Bearer '.self::TOKEN], $sent->header('Authorization'));
        $this->assertStringContainsString('ligado', (string) session('success'));
        $this->assertStringNotContainsString(self::CODE, json_encode(session()->all()), 'o código TOTP não pode ficar na sessão');
    }

    public function test_an_account_without_the_second_factor_sends_the_password_and_never_a_code(): void
    {
        $this->fake(['*/api/v1/maintenance' => Http::response(['enabled' => false, 'revision' => 3] + self::MAINTENANCE)]);

        $this->toggle(['enabled' => false, 'confirmation' => 'DESLIGAR', 'totp_code' => null, 'current_password' => 'senha-atual-planted'])->assertSessionHas('success');

        $this->assertSame(['enabled' => false, 'confirmation' => 'DESLIGAR', 'current_password' => 'senha-atual-planted'], $this->toggleSent()->data());
        $this->assertStringContainsString('desligado', (string) session('success'));
        $this->assertStringNotContainsString('senha-atual-planted', json_encode(session()->all()), 'a senha não pode ficar na sessão');
    }

    public static function malformedToggles(): array
    {
        return [
            'sem palavra' => [['confirmation' => ''], 'confirmation'],
            'palavra em minúsculas' => [['confirmation' => 'ligar'], 'confirmation'],
            'palavra da outra direção' => [['confirmation' => 'DESLIGAR'], 'confirmation'],
            'desligar com a palavra de ligar' => [['enabled' => false, 'confirmation' => 'LIGAR'], 'confirmation'],
            'sem prova' => [['totp_code' => null], 'totp_code'],
            'código curto' => [['totp_code' => '12345'], 'totp_code'],
            'código com letra' => [['totp_code' => '12a456'], 'totp_code'],
            'revisão ausente' => [['revision' => null], 'revision'],
            'chave curta' => [['idempotency_key' => 'curta'], 'idempotency_key'],
        ];
    }

    #[DataProvider('malformedToggles')]
    public function test_a_malformed_toggle_never_reaches_the_server_and_names_the_field(array $override, string $field): void
    {
        $this->fake(['*' => Http::response([], 200)]);

        $this->toggle($override)->assertRedirect('/settings/maintenance');

        $this->assertArrayHasKey($field, $this->errors());
        $this->assertStringNotContainsString(self::CODE, json_encode(session()->all()));
        Http::assertNothingSent();
    }

    public static function toggleRefusals(): array
    {
        return [
            'papel' => [403, ['code' => 'forbidden'], 'administrador global'],
            'estado mudou' => [412, ['code' => 'revision_conflict'], 'estado mudou'],
            'chave com outra mudança' => [409, ['code' => 'idempotency_conflict'], 'outra mudança'],
            'bloqueio por provas erradas' => [429, ['code' => 'authentication_throttled'], 'bloqueado'],
        ];
    }

    #[DataProvider('toggleRefusals')]
    public function test_each_definitive_refusal_gets_its_own_text_and_changes_nothing(int $status, array $problem, string $expected): void
    {
        $this->fake(['*/api/v1/maintenance' => Http::response($problem, $status, ['Retry-After' => '60'])]);

        $this->toggle()->assertSessionMissing('success');

        $this->assertStringContainsString($expected, $this->errors()['toggle']);
        $this->assertStringContainsString('Nada foi alterado', $this->errors()['toggle']);
        $this->assertStringNotContainsString('pode ter alterado', $this->errors()['toggle'], 'recusa definitiva nunca vira "incerto"');
    }

    public function test_a_wrong_proof_is_reported_on_the_field_that_was_sent(): void
    {
        $this->fake(['*/api/v1/maintenance' => Http::response(['code' => 'reauthentication_failed'], 403)]);

        $this->toggle()->assertSessionMissing('success');
        $this->assertStringContainsString('incorreto ou já foi usado', $this->errors()['totp_code']);
        $this->assertArrayNotHasKey('toggle', $this->errors());

        $this->toggle(['totp_code' => null, 'current_password' => 'senha-atual-planted'])->assertSessionMissing('success');
        $this->assertStringContainsString('senha atual está incorreta', $this->errors()['current_password']);
        $this->assertStringNotContainsString('senha-atual-planted', json_encode(session()->all()), 'a senha não pode ficar na sessão nem no erro');
    }

    public function test_a_server_failure_or_a_dropped_connection_on_the_toggle_is_uncertain_never_a_plain_refusal(): void
    {
        $this->fake(['*/api/v1/maintenance' => Http::response(['code' => 'database_unavailable'], 503)]);
        $this->toggle()->assertSessionMissing('success');
        $this->assertStringContainsString('pode ter alterado', $this->errors()['toggle']);

        $this->fake(['*/api/v1/maintenance' => fn () => throw new ConnectionException('timeout')]);
        $this->toggle()->assertSessionMissing('success');
        $this->assertStringContainsString('pode ter alterado', $this->errors()['toggle']);
    }

    public function test_a_bad_request_on_the_toggle_names_the_field_and_an_expired_session_returns_to_login(): void
    {
        $this->fake(['*/api/v1/maintenance' => Http::response(['code' => 'invalid_request', 'errors' => ['confirmation' => 'invalid_value']], 400)]);
        $this->toggle()->assertSessionMissing('success');
        $this->assertArrayHasKey('confirmation', $this->errors());

        $this->fake(['*/api/v1/maintenance' => Http::response(['code' => 'unauthorized'], 401)]);
        $this->toggle()->assertRedirect('/login');
        $this->post('/settings/maintenance/toggle', [])->assertRedirect('/login');
    }

    // ---------------------------------------------------------------- menu e orientação

    public function test_the_settings_menu_offers_maintenance_only_to_a_global_administrator(): void
    {
        $source = (string) file_get_contents(resource_path('js/Components/SettingsLayout.vue'));

        $this->assertMatchesRegularExpression("/\\.\\.\\.\\(props\\.user\\?\\.is_global_administrator \\? \\[\\{ key: 'maintenance', label: 'Manutenção', href: '\\/settings\\/maintenance' \\}\\] : \\[\\]\\)/", $source);
        $this->assertSame('/settings/maintenance', route('settings.maintenance', [], false));
        $this->assertSame('/settings/maintenance/restore-hold/release', route('settings.maintenance.release', [], false));
    }

    public function test_the_page_points_backup_and_restore_to_the_console_and_offers_no_button_for_them(): void
    {
        $source = (string) file_get_contents(resource_path('js/Pages/Settings/Maintenance.vue'));

        $this->assertStringContainsString('tarantula-server backup', $source);
        $this->assertStringContainsString('console do host do SERVER', $source);
        // Botões da tela: atualizar, abrir e confirmar a liberação, cancelar. Nenhum de criar ou restaurar pacote.
        preg_match_all('/<button\b[^>]*>([^<]*)/', $source, $buttons);
        foreach ($buttons[1] as $text) {
            $this->assertDoesNotMatchRegularExpression('/backup|restaur(ar|e)|criar pacote/i', $text, "botão falso: $text");
        }
    }
}

<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Retenção do histórico (03-T16), proteção de versões e política de entrega de credenciais (DEC-021) sobre a API REAL. ServerApi
 * falso por chamada. A decisão do que sai, a carência de 24 h e a autorização são do SERVER; aqui se prova o que a WEB lê, envia e
 * repassa, e que a execução só parte com a confirmação específica.
 */
class V4RetentionTest extends TestCase
{
    private const TOKEN = 'v4-retention-token-0123456789abcdef0123456789abcdef0123456789abcdef012';

    private const BASE = 'http://127.0.0.1:8080/api/v1/organizations/org-1';

    private const VERSION = 'a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5';

    private function policy(array $override = []): array
    {
        return $override + ['organization_id' => 'org-1', 'enabled' => false, 'max_age_days' => null, 'keep_versions' => null, 'revision' => 1];
    }

    private function estimate(array $override = []): array
    {
        return $override + ['organization_id' => 'org-1', 'enabled' => true, 'policy_revision' => 2, 'versions' => 12, 'logical_bytes' => 4096, 'assets' => 3, 'pending_files' => 1];
    }

    private function runResult(array $override = []): array
    {
        return $override + ['organization_id' => 'org-1', 'versions' => 5, 'logical_bytes' => 2048, 'collections' => 4, 'artifacts' => 3, 'artifact_bytes' => 1024, 'assets' => 2, 'files_removed' => 3, 'files_failed' => 0, 'tombstones_removed' => 3, 'complete' => true];
    }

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

    // ---------------------------------------------------------------- leitura

    public function test_an_administrator_sees_the_policy_and_the_estimate(): void
    {
        $this->fake(['*/retention-policy' => Http::response($this->policy(['enabled' => true, 'max_age_days' => 90, 'keep_versions' => 20, 'revision' => 2])), '*/retention/estimate' => Http::response($this->estimate())]);

        $this->authed()->get('/organizations/org-1/retention')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Settings/Retention')->where('state', 'ready')->where('policy.enabled', true)->where('policy.max_age_days', 90)->where('policy.keep_versions', 20)
            ->where('canManage', true)->where('estimate.versions', 12)->where('estimate.logical_bytes', 4096)->where('estimateState', 'ready')->where('lastRun', null));
    }

    public function test_a_member_who_is_not_an_administrator_reads_the_policy_but_gets_no_estimate_and_no_actions(): void
    {
        $this->fake(['*/retention-policy' => Http::response($this->policy()), '*/retention/estimate' => Http::response(['code' => 'forbidden'], 403)]);

        $this->authed()->get('/organizations/org-1/retention')->assertInertia(fn (Assert $page) => $page
            ->where('state', 'ready')->where('policy.enabled', false)->where('canManage', false)->where('estimate', null)->where('estimateState', 'forbidden'));
    }

    public function test_states_forbidden_unavailable_malformed_404_and_expired(): void
    {
        $this->fake(['*/retention-policy' => Http::response(['code' => 'forbidden'], 403), '*/retention/estimate' => Http::response([], 403)]);
        $this->authed()->get('/organizations/org-1/retention')->assertInertia(fn (Assert $page) => $page->where('state', 'forbidden')->where('policy', null));

        $this->fake(['*/retention-policy' => Http::response(['code' => 'unavailable'], 503), '*/retention/estimate' => Http::response([], 503)]);
        $this->authed()->get('/organizations/org-1/retention')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable')->where('policy', null));

        // Forma inesperada nunca vira "desligada": é indisponível.
        $this->fake(['*/retention-policy' => Http::response(['enabled' => 'sim', 'revision' => 1]), '*/retention/estimate' => Http::response([], 403)]);
        $this->authed()->get('/organizations/org-1/retention')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable'));

        $this->fake(['*/retention-policy' => Http::response([], 404), '*/retention/estimate' => Http::response([], 404)]);
        $this->authed()->get('/organizations/org-1/retention')->assertNotFound();

        $this->fake(['*/retention-policy' => Http::response([], 401), '*/retention/estimate' => Http::response([], 401)]);
        $this->authed()->get('/organizations/org-1/retention')->assertRedirect('/login');

        $this->fake(fn () => throw new ConnectionException('down'));
        $this->authed()->get('/organizations/org-1/retention')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable'));
    }

    public function test_an_estimate_with_an_unexpected_shape_is_unavailable_not_zero(): void
    {
        $this->fake(['*/retention-policy' => Http::response($this->policy()), '*/retention/estimate' => Http::response($this->estimate(['versions' => 'doze']))]);

        $this->authed()->get('/organizations/org-1/retention')->assertInertia(fn (Assert $page) => $page->where('estimate', null)->where('estimateState', 'unavailable')->where('canManage', true));
    }

    // ---------------------------------------------------------------- gravar a política

    public function test_saving_sends_all_three_members_with_if_match_and_the_idempotency_key(): void
    {
        $this->fake(['*/retention-policy' => Http::response($this->policy(['enabled' => true, 'max_age_days' => 30, 'keep_versions' => null, 'revision' => 2]))]);

        $this->inertia('PUT', '/organizations/org-1/retention', ['enabled' => true, 'max_age_days' => 30, 'keep_versions' => null, 'revision' => 1, 'idempotency_key' => 'ret-key-0001'])
            ->assertRedirect()->assertSessionHas('success', fn (string $text): bool => str_contains($text, 'carência de 24 horas'));

        Http::assertSent(fn ($request) => $request->method() === 'PUT' && $request->url() === self::BASE.'/retention-policy' && $request->hasHeader('If-Match', '"1"') && $request->hasHeader('Idempotency-Key', 'ret-key-0001')
            && $request->data() === ['enabled' => true, 'max_age_days' => 30, 'keep_versions' => null]);
    }

    public function test_turning_it_off_says_nothing_is_removed(): void
    {
        $this->fake(['*/retention-policy' => Http::response($this->policy(['revision' => 3]))]);

        $this->inertia('PUT', '/organizations/org-1/retention', ['enabled' => false, 'max_age_days' => null, 'keep_versions' => null, 'revision' => 2, 'idempotency_key' => 'ret-key-0002'])
            ->assertRedirect()->assertSessionHas('success', fn (string $text): bool => str_contains($text, 'nenhuma versão é removida'));
    }

    public function test_a_non_numeric_criterion_never_reaches_the_server(): void
    {
        $this->fake([]);

        $this->inertia('PUT', '/organizations/org-1/retention', ['enabled' => true, 'max_age_days' => 'abc', 'keep_versions' => null, 'revision' => 1, 'idempotency_key' => 'ret-key-0001'])->assertSessionHasErrors('max_age_days');

        Http::assertNothingSent();
    }

    /** @return array<string,array{0:int,1:array,2:string,3:string}> */
    public static function saveFailures(): array
    {
        return [
            'ligar sem critério' => [400, ['code' => 'invalid_request', 'errors' => ['enabled' => 'criterion_required']], 'enabled', 'idade máxima'],
            'idade fora da faixa' => [400, ['code' => 'invalid_request', 'errors' => ['max_age_days' => 'out_of_range']], 'max_age_days', 'fora da faixa'],
            'quantidade fora da faixa' => [400, ['code' => 'invalid_request', 'errors' => ['keep_versions' => 'out_of_range']], 'keep_versions', 'fora da faixa'],
            'sem permissão' => [403, ['code' => 'forbidden'], 'retention', 'Só administradores'],
            'revisão velha' => [412, ['code' => 'revision_conflict'], 'revision', 'mudou desde a leitura'],
            'chave reutilizada' => [409, ['code' => 'idempotency_conflict'], 'retention', 'chave de operação'],
            'falha do SERVER (incerto)' => [503, ['code' => 'unavailable'], 'retention', 'Não foi possível confirmar o resultado'],
        ];
    }

    #[DataProvider('saveFailures')]
    public function test_save_failures_are_shown_on_the_field_or_as_a_clear_message(int $status, array $body, string $key, string $contains): void
    {
        $this->fake(['*' => Http::response($body, $status)]);

        $this->inertia('PUT', '/organizations/org-1/retention', ['enabled' => true, 'max_age_days' => 30, 'keep_versions' => null, 'revision' => 1, 'idempotency_key' => 'ret-key-0001'])->assertRedirect();

        $this->assertStringContainsString($contains, $this->errors()[$key]);
    }

    // ---------------------------------------------------------------- executar agora

    public function test_running_without_the_specific_confirmation_never_reaches_the_server(): void
    {
        $this->fake([]);

        $this->inertia('POST', '/organizations/org-1/retention/runs', [])->assertSessionHasErrors('confirm');
        $this->inertia('POST', '/organizations/org-1/retention/runs', ['confirm' => false])->assertSessionHasErrors('confirm');

        Http::assertNothingSent();
    }

    public function test_a_confirmed_run_posts_without_a_body_and_shows_what_the_server_did(): void
    {
        $this->fake(['*/retention/runs' => Http::response($this->runResult(['complete' => false, 'files_failed' => 2]))]);

        $this->inertia('POST', '/organizations/org-1/retention/runs', ['confirm' => true])->assertRedirect()
            ->assertSessionHas('retentionRun.versions', 5)->assertSessionHas('retentionRun.files_failed', 2)->assertSessionHas('retentionRun.complete', false)
            ->assertSessionHas('success', fn (string $text): bool => str_contains($text, 'ainda resta trabalho'));

        Http::assertSent(fn ($request) => $request->method() === 'POST' && $request->url() === self::BASE.'/retention/runs' && $request->body() === '');
    }

    public function test_the_last_run_comes_back_once_as_a_prop(): void
    {
        $this->fake(['*/retention-policy' => Http::response($this->policy(['enabled' => true, 'max_age_days' => 5, 'revision' => 2])), '*/retention/estimate' => Http::response($this->estimate())]);

        $this->withoutVite()->withSession(['server_token' => self::TOKEN, 'retentionRun' => $this->runResult()])->get('/organizations/org-1/retention')
            ->assertInertia(fn (Assert $page) => $page->where('lastRun.versions', 5)->where('lastRun.complete', true));
    }

    /** @return array<string,array{0:int,1:array,2:string}> */
    public static function runFailures(): array
    {
        return [
            'já em execução' => [409, ['code' => 'retention_run_in_progress'], 'Já há uma execução'],
            'sem armazenamento (503 definitivo)' => [503, ['code' => 'artifact_storage_unavailable'], 'nada foi removido'],
            'sem permissão ou suspensa' => [403, ['code' => 'forbidden'], 'Só administradores'],
            'organização inexistente' => [404, ['code' => 'not_found'], 'não encontrada'],
            'falha do SERVER (incerto)' => [500, ['code' => 'internal'], 'Não foi possível confirmar o resultado'],
        ];
    }

    #[DataProvider('runFailures')]
    public function test_run_failures_are_clear_and_never_look_like_success(int $status, array $body, string $contains): void
    {
        $this->fake(['*' => Http::response($body, $status)]);

        $this->inertia('POST', '/organizations/org-1/retention/runs', ['confirm' => true])->assertRedirect()->assertSessionMissing('success')->assertSessionMissing('retentionRun');

        $this->assertStringContainsString($contains, $this->errors()['retention']);
    }

    public function test_a_run_answer_with_an_unexpected_shape_is_not_presented_as_a_result(): void
    {
        $this->fake(['*' => Http::response(['versions' => 'cinco', 'complete' => true])]);

        $this->inertia('POST', '/organizations/org-1/retention/runs', ['confirm' => true])->assertRedirect()->assertSessionMissing('retentionRun');

        $this->assertStringContainsString('Não foi possível confirmar', $this->errors()['retention']);
    }

    // ---------------------------------------------------------------- proteção de versões

    public function test_protecting_and_unprotecting_a_version_calls_the_protection_route(): void
    {
        $this->fake(['*' => Http::response(['version_id' => self::VERSION, 'protected' => true])]);
        $this->inertia('PUT', '/organizations/org-1/assets/asset-1/versions/'.self::VERSION.'/protection')->assertRedirect()->assertSessionHas('success');
        Http::assertSent(fn ($request) => $request->method() === 'PUT' && $request->url() === self::BASE.'/assets/asset-1/versions/'.self::VERSION.'/protection');

        $this->fake(['*' => Http::response('', 204)]);
        $this->inertia('DELETE', '/organizations/org-1/assets/asset-1/versions/'.self::VERSION.'/protection')->assertRedirect()->assertSessionHas('success');
        Http::assertSent(fn ($request) => $request->method() === 'DELETE' && $request->url() === self::BASE.'/assets/asset-1/versions/'.self::VERSION.'/protection');
    }

    public function test_protection_refusals_are_clear_and_a_malformed_version_id_never_reaches_the_server(): void
    {
        $this->fake(['*' => Http::response(['code' => 'forbidden'], 403)]);
        $this->inertia('PUT', '/organizations/org-1/assets/asset-1/versions/'.self::VERSION.'/protection')->assertRedirect();
        $this->assertStringContainsString('Só administradores', $this->errors()['retention']);

        $this->fake(['*' => Http::response(['code' => 'not_found'], 404)]);
        $this->inertia('PUT', '/organizations/org-1/assets/asset-1/versions/'.self::VERSION.'/protection')->assertRedirect();
        $this->assertStringContainsString('Versão não encontrada', $this->errors()['retention']);

        $this->fake([]);
        $this->inertia('PUT', '/organizations/org-1/assets/asset-1/versions/..%2Fx/protection')->assertNotFound();
        $this->inertia('PUT', '/organizations/org-1/assets/asset-1/versions/NAO-HEX/protection')->assertNotFound();
        Http::assertNothingSent();
    }

    // ---------------------------------------------------------------- entrega de credenciais

    public function test_the_delivery_policy_is_read_with_the_default_off(): void
    {
        $this->fake(['*/credential-policy' => Http::response(['organization_id' => 'org-1', 'local_copy_allowed' => false, 'revision' => 1])]);

        $this->authed()->get('/organizations/org-1/credential-policy')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Settings/CredentialPolicy')->where('state', 'ready')->where('policy', ['local_copy_allowed' => false, 'revision' => 1]));
    }

    public function test_the_delivery_policy_states(): void
    {
        $this->fake(['*/credential-policy' => Http::response(['code' => 'forbidden'], 403)]);
        $this->authed()->get('/organizations/org-1/credential-policy')->assertInertia(fn (Assert $page) => $page->where('state', 'forbidden')->where('policy', null));

        $this->fake(['*/credential-policy' => Http::response(['local_copy_allowed' => 'sim', 'revision' => 1])]);
        $this->authed()->get('/organizations/org-1/credential-policy')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable'));

        $this->fake(['*/credential-policy' => Http::response([], 404)]);
        $this->authed()->get('/organizations/org-1/credential-policy')->assertNotFound();

        $this->fake(['*/credential-policy' => Http::response([], 401)]);
        $this->authed()->get('/organizations/org-1/credential-policy')->assertRedirect('/login');

        $this->fake(fn () => throw new ConnectionException('down'));
        $this->authed()->get('/organizations/org-1/credential-policy')->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable'));
    }

    public function test_saving_the_delivery_policy_sends_the_boolean_with_if_match(): void
    {
        $this->fake(['*/credential-policy' => Http::response(['organization_id' => 'org-1', 'local_copy_allowed' => true, 'revision' => 2])]);

        $this->inertia('PUT', '/organizations/org-1/credential-policy', ['local_copy_allowed' => true, 'revision' => 1, 'idempotency_key' => 'pol-key-0001'])
            ->assertRedirect()->assertSessionHas('success', fn (string $text): bool => str_contains($text, 'autorizada'));

        Http::assertSent(fn ($request) => $request->method() === 'PUT' && $request->url() === self::BASE.'/credential-policy' && $request->hasHeader('If-Match', '"1"')
            && $request->hasHeader('Idempotency-Key', 'pol-key-0001') && $request->data() === ['local_copy_allowed' => true]);

        $this->fake(['*/credential-policy' => Http::response(['organization_id' => 'org-1', 'local_copy_allowed' => false, 'revision' => 3])]);
        $this->inertia('PUT', '/organizations/org-1/credential-policy', ['local_copy_allowed' => false, 'revision' => 2, 'idempotency_key' => 'pol-key-0002'])
            ->assertRedirect()->assertSessionHas('success', fn (string $text): bool => str_contains($text, 'proibida') && str_contains($text, 'descartam'));
    }

    /** @return array<string,array{0:int,1:array,2:string,3:string}> */
    public static function policyFailures(): array
    {
        return [
            'sem permissão' => [403, ['code' => 'forbidden'], 'policy', 'Só administradores'],
            'revisão velha' => [412, ['code' => 'revision_conflict'], 'revision', 'mudou desde a leitura'],
            'chave reutilizada' => [409, ['code' => 'idempotency_conflict'], 'policy', 'chave de operação'],
            'falha do SERVER (incerto)' => [503, ['code' => 'unavailable'], 'policy', 'Não foi possível confirmar o resultado'],
        ];
    }

    #[DataProvider('policyFailures')]
    public function test_delivery_policy_failures_are_clear(int $status, array $body, string $key, string $contains): void
    {
        $this->fake(['*' => Http::response($body, $status)]);

        $this->inertia('PUT', '/organizations/org-1/credential-policy', ['local_copy_allowed' => true, 'revision' => 1, 'idempotency_key' => 'pol-key-0001'])->assertRedirect();

        $this->assertStringContainsString($contains, $this->errors()[$key]);
    }

    public function test_a_non_boolean_delivery_value_never_reaches_the_server(): void
    {
        $this->fake([]);

        $this->inertia('PUT', '/organizations/org-1/credential-policy', ['local_copy_allowed' => 'talvez', 'revision' => 1, 'idempotency_key' => 'pol-key-0001'])->assertSessionHasErrors('local_copy_allowed');

        Http::assertNothingSent();
    }
}

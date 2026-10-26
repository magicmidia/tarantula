<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Exportar e importar CSV de dispositivos (01R-T8/T11) sobre a API REAL (admin.openapi.yaml: GET .../assets/export e
 * POST .../assets/import?mode=dry-run|commit). ServerApi falso por ação: sucesso, 400 por arquivo/cabeçalho, 403, 404, 409,
 * 413, 415, 422 import_rejected, 503 export_busy, SERVER fora e resultado incerto. O formato, os limites e a decisão de cada
 * linha são do SERVER; aqui se prova o que a WEB envia (bytes intactos, chave, filtros), mostra e nunca inventa.
 */
class AssetCsvTest extends TestCase
{
    private const TOKEN = 'asset-csv-token-0123456789abcdef0123456789abcdef0123456789abcdef0123';

    private const BASE = 'http://127.0.0.1:8080/api/v1/organizations/org-1';

    private const KEY = '6f1c1c5e-0000-4000-8000-0000000000d1';

    private const REFERER = 'http://localhost/organizations/org-1/assets?status=active';

    private function authed()
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN]);
    }

    /** O que o Inertia envia da caixa de diálogo: multipart com as chaves do `useForm` do componente. */
    private function postImport(string $content, string $mode = 'dry-run', array $override = [])
    {
        return $this->authed()->withHeaders(['X-Inertia' => 'true', 'X-Requested-With' => 'XMLHttpRequest', 'Referer' => self::REFERER, 'Accept' => 'text/html, application/xhtml+xml'])
            ->post('/organizations/org-1/assets/import', $override + [
                'file' => UploadedFile::fake()->createWithContent('assets.csv', $content), 'mode' => $mode, 'idempotency_key' => self::KEY,
            ]);
    }

    /** Troca as respostas falsas: as de Http::fake acumulam e a primeira que casar vale. */
    private function fake(array $stubs): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake($stubs);
    }

    private function errors(): array
    {
        $bag = session('errors');
        $messages = is_array($bag) ? $bag['default']['messages'] : $bag->getBag('default')->toArray();

        return array_map(fn (array $list): string => $list[0], $messages);
    }

    // ---------------------------------------------------------------- exportar

    public function test_export_streams_the_servers_file_with_the_active_filters_only(): void
    {
        $csv = "\xEF\xBB\xBFhostname,site\r\n".str_repeat("sw-01.example.net,Matriz\r\n", 5000); // > 100 KB: vários blocos
        Http::fake(['*/assets/export*' => Http::response($csv, 200, ['Content-Type' => 'text/csv', 'Content-Disposition' => 'attachment; filename="assets.csv"'])]);

        $response = $this->authed()->get('/organizations/org-1/assets/export?q=%20sw%20&status=active&sort=-hostname&deleted=only&foo=bar&vendor=');

        $response->assertOk()
            ->assertHeader('Content-Disposition', 'attachment; filename="assets.csv"')
            ->assertHeader('X-Content-Type-Options', 'nosniff');
        $this->assertStringContainsString('text/csv', (string) $response->headers->get('Content-Type'));
        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        $this->assertSame($csv, $response->streamedContent());

        // `sort`, `deleted` e o que a lista não conhece nem chegam ao SERVER (ele os recusaria com 400).
        Http::assertSent(fn ($request) => $request->method() === 'GET' && $request->url() === self::BASE.'/assets/export?q=sw&status=active'
            && $request->hasHeader('Authorization', 'Bearer '.self::TOKEN) && $request->hasHeader('Accept', 'text/csv'));
    }

    public function test_export_without_filters_asks_for_the_plain_endpoint_and_the_route_is_not_the_asset_detail(): void
    {
        Http::fake(['*' => Http::response("hostname\r\n", 200, ['Content-Type' => 'text/csv'])]);

        $this->authed()->get('/organizations/org-1/assets/export')->assertOk();

        Http::assertSentCount(1);
        Http::assertSent(fn ($request) => $request->url() === self::BASE.'/assets/export');
    }

    public static function exportFailures(): array
    {
        return [
            'ocupado com espera' => [503, ['code' => 'export_busy'], ['Retry-After' => '12'], 'Tente de novo em cerca de 12 s.'],
            'ocupado sem espera' => [503, ['code' => 'export_busy'], [], 'Tente de novo em instantes.'],
            'filtro inválido' => [400, ['code' => 'invalid_request'], [], 'Um dos filtros não é válido'],
            'sem permissão' => [403, ['code' => 'forbidden'], [], 'não permitiu a exportação'],
            'organização invisível' => [404, ['code' => 'not_found'], [], 'não foi encontrada'],
            'erro do SERVER' => [500, ['code' => 'internal'], [], 'Nenhum arquivo foi baixado'],
        ];
    }

    #[DataProvider('exportFailures')]
    public function test_export_that_fails_before_the_first_byte_returns_to_the_list_with_the_reason(int $status, array $body, array $headers, string $expected): void
    {
        Http::fake(['*/assets/export*' => Http::response($body, $status, $headers)]);

        $this->authed()->get('/organizations/org-1/assets/export?status=active&q=sw')
            ->assertRedirect('/organizations/org-1/assets?q=sw&status=active')
            ->assertSessionHas('export_error', fn ($message) => str_contains((string) $message, $expected));
    }

    public function test_export_with_the_server_down_returns_to_the_list_and_an_expired_session_goes_to_login(): void
    {
        Http::fake(fn () => throw new ConnectionException('down'));
        $this->authed()->get('/organizations/org-1/assets/export')
            ->assertRedirect('/organizations/org-1/assets')->assertSessionHas('export_error', fn ($m) => str_contains((string) $m, 'Nenhum arquivo foi gerado'));

        $this->fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);
        $this->authed()->get('/organizations/org-1/assets/export')->assertRedirect('/login');
    }

    public function test_export_needs_a_server_session(): void
    {
        $this->get('/organizations/org-1/assets/export')->assertRedirect('/login');
    }

    public function test_the_list_shows_the_export_failure_once(): void
    {
        Http::fake([
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => true]),
            '*/organizations/org-1/sites*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/assets*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);

        $this->withoutVite()->withSession(['server_token' => self::TOKEN, 'export_error' => 'Falha de teste'])->get('/organizations/org-1/assets')
            ->assertInertia(fn (Assert $page) => $page->where('exportError', 'Falha de teste')->where('importResult', null));
    }

    // ---------------------------------------------------------------- importar: simulação

    private function dryRunReport(?array $rows = null): array
    {
        return ['mode' => 'dry-run', 'total' => 3, 'create' => 1, 'update' => 1, 'unchanged' => 0, 'reject' => 1, 'rows' => $rows ?? [
            ['line' => 2, 'hostname' => 'sw-01', 'action' => 'create', 'errors' => (object) []],
            ['line' => 3, 'hostname' => 'sw-02', 'action' => 'update', 'errors' => (object) []],
            ['line' => 4, 'hostname' => 'sw-03', 'action' => 'reject', 'errors' => ['tags' => 'reclassify_forbidden', 'site' => 'unknown_site']],
        ]];
    }

    public function test_dry_run_forwards_the_original_bytes_with_the_key_and_shows_the_report_per_line(): void
    {
        Http::fake(['*/assets/import*' => Http::response($this->dryRunReport())]);
        $latin1 = "hostname,site\r\nsw-S\xE3o,Matriz\r\n"; // não é UTF-8: os bytes seguem intactos e o SERVER é quem diz `invalid_encoding`

        $this->postImport($latin1)->assertRedirect('/organizations/org-1/assets?status=active')->assertSessionHasNoErrors()
            ->assertSessionHas('import_result.kind', 'dry-run')
            ->assertSessionHas('import_result.reject', 1)
            ->assertSessionHas('import_result.rows.2.errors', ['tags' => 'reclassify_forbidden', 'site' => 'unknown_site'])
            ->assertSessionHas('import_result.rows.0.action', 'create');

        Http::assertSent(fn ($request) => $request->method() === 'POST' && $request->url() === self::BASE.'/assets/import?mode=dry-run'
            && $request->hasHeader('Idempotency-Key', self::KEY) && $request->hasHeader('Content-Type', 'text/csv; charset=utf-8')
            && $request->hasHeader('Authorization', 'Bearer '.self::TOKEN) && $request->body() === $latin1);
    }

    public function test_the_report_reaches_the_list_page_once_as_data(): void
    {
        Http::fake(['*/assets/import*' => Http::response($this->dryRunReport())]);
        $this->postImport("hostname\r\nx\r\n");
        $this->flushHeaders(); // o envio levou X-Inertia; a página seguinte é um GET comum

        $this->fake([
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => true]),
            '*/organizations/org-1/sites*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);
        $this->authed()->get('/organizations/org-1/assets')->assertInertia(fn (Assert $page) => $page
            ->where('importResult.kind', 'dry-run')->where('importResult.rows.2.hostname', 'sw-03'));
        $this->authed()->get('/organizations/org-1/assets')->assertInertia(fn (Assert $page) => $page->where('importResult', null));
    }

    public function test_a_long_report_keeps_every_rejected_line_first_and_says_it_was_cut(): void
    {
        $rows = [];
        for ($i = 0; $i < 400; $i++) {
            $reject = $i >= 390; // as rejeitadas estão no fim do arquivo
            $rows[] = ['line' => $i + 2, 'hostname' => "h-$i", 'action' => $reject ? 'reject' : 'create', 'errors' => $reject ? ['hostname' => 'duplicate_in_file'] : (object) []];
        }
        Http::fake(['*/assets/import*' => Http::response(['mode' => 'dry-run', 'total' => 400, 'create' => 390, 'update' => 0, 'unchanged' => 0, 'reject' => 10, 'rows' => $rows])]);

        $this->postImport("hostname\r\nx\r\n");

        $result = session('import_result');
        $this->assertCount(200, $result['rows']);
        $this->assertTrue($result['rowsTruncated']);
        $this->assertCount(10, array_filter($result['rows'], fn ($row) => $row['action'] === 'reject'));
        $this->assertSame(array_column($result['rows'], 'line'), collect($result['rows'])->sortBy('line')->pluck('line')->values()->all());
    }

    public function test_rows_with_a_wrong_shape_or_hostile_error_keys_are_dropped_not_forwarded(): void
    {
        Http::fake(['*/assets/import*' => Http::response($this->dryRunReport([
            ['line' => 2, 'hostname' => 'ok', 'action' => 'reject', 'errors' => ['tags' => 'too_many', '<script>' => 'x', 'site' => 'Not Allowed!']],
            ['line' => 'dois', 'hostname' => 'x', 'action' => 'create', 'errors' => []],
            ['line' => 4, 'hostname' => 'x', 'action' => 'apagar', 'errors' => []],
        ]))]);

        $this->postImport("hostname\r\nx\r\n");

        $this->assertSame([['line' => 2, 'hostname' => 'ok', 'action' => 'reject', 'errors' => ['tags' => 'too_many']]], session('import_result.rows'));
    }

    public function test_a_report_in_an_unexpected_shape_is_an_error_not_a_made_up_simulation(): void
    {
        foreach ([['mode' => 'commit', 'total' => 1], ['mode' => 'dry-run', 'total' => 'x', 'rows' => []], ['mode' => 'dry-run', 'total' => 1, 'create' => 1, 'update' => 0, 'unchanged' => 0, 'reject' => 0]] as $body) {
            $this->fake(['*/assets/import*' => Http::response($body)]);
            $this->postImport("hostname\r\nx\r\n")->assertSessionHasErrors('import');
            $this->assertStringContainsString('Nada foi gravado', $this->errors()['import']);
        }
    }

    // ---------------------------------------------------------------- importar: confirmação

    public function test_commit_sends_the_same_key_and_shows_the_receipt_and_a_success_message(): void
    {
        Http::fake(['*/assets/import*' => Http::response(['mode' => 'commit', 'total' => 3, 'created' => 1, 'updated' => 1, 'unchanged' => 1])]);

        $this->postImport("hostname\r\nx\r\n", 'commit')->assertRedirect('/organizations/org-1/assets?status=active')
            ->assertSessionHas('import_result', ['kind' => 'commit', 'total' => 3, 'created' => 1, 'updated' => 1, 'unchanged' => 1])
            ->assertSessionHas('success', fn ($m) => str_contains((string) $m, '1 criados, 1 atualizados, 1 sem mudança'));

        Http::assertSent(fn ($request) => $request->url() === self::BASE.'/assets/import?mode=commit' && $request->hasHeader('Idempotency-Key', self::KEY));
    }

    public function test_a_rejected_commit_shows_the_first_lines_and_nothing_is_reported_as_written(): void
    {
        Http::fake(['*/assets/import*' => Http::response([
            'type' => 'about:blank', 'title' => 'Import rejected', 'status' => 422, 'code' => 'import_rejected', 'detail' => 'x',
            'total' => 5000, 'reject' => 250, 'rows' => [['line' => 7, 'hostname' => 'sw-07', 'action' => 'reject', 'errors' => ['management_ip' => 'invalid_ip']]], 'rows_truncated' => true,
        ], 422)]);

        $this->postImport("hostname\r\nx\r\n", 'commit')->assertSessionHas('import_result.kind', 'rejected')
            ->assertSessionHas('import_result.reject', 250)->assertSessionHas('import_result.rowsTruncated', true)
            ->assertSessionHas('import_result.rows.0.errors', ['management_ip' => 'invalid_ip'])->assertSessionMissing('success');
    }

    public function test_a_commit_whose_answer_is_not_a_receipt_is_an_uncertain_result(): void
    {
        Http::fake(['*/assets/import*' => Http::response(['ok' => true])]);

        $this->postImport("hostname\r\nx\r\n", 'commit')->assertSessionHasErrors('import');
        $this->assertStringContainsString('Não foi possível confirmar o resultado', $this->errors()['import']);
        $this->assertStringContainsString('mesma chave', $this->errors()['import']);
    }

    // ---------------------------------------------------------------- importar: recusas e falhas

    public static function fileRefusals(): array
    {
        return [
            ['file', 'empty', 'O arquivo está vazio'], ['file', 'no_rows', 'só o cabeçalho'], ['file', 'too_many_rows', '5.000 linhas'],
            ['file', 'too_many_columns', '16 colunas'], ['file', 'invalid_encoding', 'UTF-8'], ['file', 'contains_nul', 'nulos'],
            ['file', 'malformed_csv', 'aspas'], ['header', 'unknown_column', 'não conhece'], ['header', 'duplicate_column', 'repete'],
            ['header', 'missing_column', 'Falta uma coluna'],
        ];
    }

    #[DataProvider('fileRefusals')]
    public function test_the_whole_file_refusals_of_the_server_become_a_message_on_the_file_field(string $field, string $code, string $expected): void
    {
        Http::fake(['*/assets/import*' => Http::response(['code' => 'invalid_request', 'errors' => [$field => $code]], 400)]);

        foreach (['dry-run', 'commit'] as $mode) {
            $this->postImport("hostname\r\nx\r\n", $mode)->assertSessionHasErrors('file');
            $this->assertStringContainsString($expected, $this->errors()['file']);
        }
    }

    public static function importFailures(): array
    {
        return [
            '400 sem campo' => [400, ['code' => 'invalid_request'], 'recusou o arquivo'],
            '403 leitor' => [403, ['code' => 'forbidden'], 'não permite importar'],
            '404' => [404, ['code' => 'not_found'], 'não foi encontrada'],
            '409 hostname criado por outra pessoa' => [409, ['code' => 'hostname_in_use'], 'depois da simulação'],
            '409 tente de novo' => [409, ['code' => 'try_again'], 'conflito momentâneo'],
            '409 chave reutilizada' => [409, ['code' => 'idempotency_conflict'], 'chave de operação'],
            '413' => [413, ['code' => 'payload_too_large'], '2 MiB'],
            '415' => [415, ['code' => 'unsupported_media_type'], 'UTF-8'],
            '422 sem ser import_rejected' => [422, ['code' => 'other'], 'recusou a importação'],
        ];
    }

    #[DataProvider('importFailures')]
    public function test_other_refusals_of_the_server_keep_their_own_message(int $status, array $body, string $expected): void
    {
        Http::fake(['*/assets/import*' => Http::response($body, $status)]);

        $this->postImport("hostname\r\nx\r\n")->assertSessionHasErrors('import')->assertSessionMissing('import_result');
        $this->assertStringContainsString($expected, $this->errors()['import']);
    }

    public function test_a_server_failure_or_connection_loss_is_uncertain_for_a_commit_and_harmless_for_a_simulation(): void
    {
        foreach ([fn () => throw new ConnectionException('down'), Http::response(['code' => 'unavailable'], 503)] as $answer) {
            $this->fake(['*/assets/import*' => $answer]);

            $this->postImport("hostname\r\nx\r\n", 'commit')->assertSessionHasErrors('import');
            $this->assertStringContainsString('o SERVER pode ter aplicado', $this->errors()['import']);

            $this->postImport("hostname\r\nx\r\n", 'dry-run')->assertSessionHasErrors('import');
            $this->assertStringContainsString('Nada foi gravado', $this->errors()['import']);
            $this->assertStringNotContainsString('pode ter aplicado', $this->errors()['import']);
        }
    }

    public function test_an_expired_session_goes_to_login_from_the_import_too(): void
    {
        Http::fake(['*/assets/import*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->postImport("hostname\r\nx\r\n")->assertRedirect('/login');
    }

    // ---------------------------------------------------------------- importar: forma do envio (a validação de domínio é do SERVER)

    public function test_the_shape_of_the_upload_is_checked_before_anything_is_sent(): void
    {
        Http::fake(['*' => Http::response($this->dryRunReport())]);

        $this->postImport('x', 'dry-run', ['file' => null])->assertSessionHasErrors(['file']);
        $this->postImport('x', 'apagar')->assertSessionHasErrors(['mode']);
        $this->postImport('x', 'commit', ['idempotency_key' => 'curta'])->assertSessionHasErrors(['idempotency_key']);
        $this->postImport('x', 'commit', ['idempotency_key' => "com espaço e\nquebra de linha"])->assertSessionHasErrors(['idempotency_key']);
        $this->postImport('x', 'dry-run', ['file' => UploadedFile::fake()->create('grande.csv', 2049)])->assertSessionHasErrors(['file']);
        $this->assertStringContainsString('2 MiB', $this->errors()['file']);

        Http::assertNothingSent();
    }

    public function test_a_file_exactly_at_the_limit_is_sent_and_the_server_decides_the_rest(): void
    {
        Http::fake(['*/assets/import*' => Http::response($this->dryRunReport())]);

        $this->postImport('x', 'dry-run', ['file' => UploadedFile::fake()->create('limite.csv', 2048)])->assertSessionHasNoErrors();

        Http::assertSentCount(1);
    }

    public function test_the_import_needs_a_server_session(): void
    {
        $this->post('/organizations/org-1/assets/import', ['mode' => 'dry-run'])->assertRedirect('/login');
    }
}

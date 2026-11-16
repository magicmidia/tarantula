<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Dispositivos (01R-T11, parte 2): filtros/ordenação/exclusão lógica/restauração/detalhe sobre a API REAL do SERVER
 * (admin.openapi.yaml). ServerApi falso por ação: sucesso, erro por campo, 403, 404, 409, 412 e indisponibilidade.
 * O SERVER decide; aqui só se prova o que a WEB envia, mostra e repassa.
 */
class AssetsScreenTest extends TestCase
{
    private const TOKEN = 'assets-screen-token-0123456789abcdef0123456789abcdef0123456789abcdef';

    private const BASE = 'http://127.0.0.1:8080/api/v1/organizations/org-1';

    private function user(bool $global = false): array
    {
        return ['id' => 'u1', 'username' => 'qa-op', 'display_name' => 'QA Op', 'is_global_administrator' => $global];
    }

    private function asset(array $override = []): array
    {
        return $override + [
            'id' => 'asset-1', 'organization_id' => 'org-1', 'hostname' => 'sw-01.example.net', 'display_name' => 'Switch 01',
            'management_ip' => '192.0.2.10', 'vendor' => 'Example', 'platform' => null, 'model' => 'S-1', 'serial_number' => null,
            'os_version' => null, 'site' => 'lab-a', 'site_id' => 'site-a', 'rack' => null, 'tenant' => null, 'asset_role' => null,
            'environment' => null, 'criticality' => null, 'status' => 'active', 'observed_status' => 'unknown', 'tags' => ['core'],
            'custom_fields' => (object) [], 'revision' => 3, 'deleted_at_unix_seconds' => null,
        ];
    }

    private function sitePage(?string $next = null): array
    {
        return ['data' => [
            ['id' => 'site-a', 'organization_id' => 'org-1', 'name' => 'lab-a', 'description' => null, 'cidrs' => [], 'revision' => 1],
            ['id' => 'site-b', 'organization_id' => 'org-1', 'name' => 'lab-b', 'description' => 'Segundo', 'cidrs' => ['192.0.2.0/24'], 'revision' => 2],
        ], 'next_cursor' => $next];
    }

    /** SERVER feliz para as telas de leitura; cada teste troca o que importa (a primeira rota que casar vale). */
    private function fakeServer(array $first = [], bool $global = false, bool $admin = true): void
    {
        Http::fake($first + [
            '*/api/v1/auth/me' => Http::response($this->user($global)),
            '*/organizations/org-1/memberships*' => $admin ? Http::response(['data' => [], 'next_cursor' => null]) : Http::response(['code' => 'forbidden'], 403),
            '*/organizations/org-1/sites*' => Http::response($this->sitePage()),
            '*/organizations/org-1/assets/asset-1' => Http::response($this->asset()),
            '*/organizations/org-1/assets*' => Http::response(['data' => [$this->asset()], 'next_cursor' => null]),
            // Casca (HandleInertiaRequests): seletor de organizações e nome da instância.
            '*/api/v1/organizations?limit=50' => Http::response(['data' => [['id' => 'org-1', 'name' => 'org-um', 'status' => 'active']], 'next_cursor' => null]),
            '*/api/v1/instance' => Http::response(['instance_name' => 'inst', 'revision' => 1]),
        ]);
    }

    private function authed(array $headers = [])
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN])->withHeaders($headers);
    }

    private function inertia(string $method, string $uri, array $payload, array $headers = [])
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN])
            ->json($method, $uri, $payload, ['X-Inertia' => 'true', 'X-Requested-With' => 'XMLHttpRequest', 'Accept' => 'text/html, application/xhtml+xml'] + $headers);
    }

    /** Erros de validação flasheados na sessão: campo => primeira mensagem. */
    private function errors(): array
    {
        $bag = session('errors');
        $messages = is_array($bag) ? $bag['default']['messages'] : $bag->getBag('default')->toArray();

        return array_map(fn (array $list): string => $list[0], $messages);
    }

    // ---------------------------------------------------------------- lista

    public function test_index_forwards_every_filter_and_the_cursor_to_the_server_in_a_fixed_order(): void
    {
        $this->fakeServer();

        $this->authed()->get('/organizations/org-1/assets?cursor=abcd&q=edge&status=active&observed_status=unknown&tag=core&site_id=site-a&vendor=Example&sort=-hostname')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Assets/Index')
                ->where('filters', ['q' => 'edge', 'status' => 'active', 'observed_status' => 'unknown', 'tag' => 'core', 'site_id' => 'site-a', 'vendor' => 'Example', 'sort' => '-hostname', 'deleted' => ''])
                ->where('serverState', 'ready'));

        Http::assertSent(fn ($request) => $request->method() === 'GET'
            && $request->url() === self::BASE.'/assets?limit=50&cursor=abcd&q=edge&status=active&observed_status=unknown&tag=core&site_id=site-a&vendor=Example&sort=-hostname');
    }

    public function test_array_or_unknown_query_values_are_never_forwarded(): void
    {
        $this->fakeServer();

        $this->authed()->get('/organizations/org-1/assets?tag[]=a&deleted=all&sort[x]=1')->assertOk();

        Http::assertSent(fn ($request) => $request->url() === self::BASE.'/assets?limit=50');
    }

    public function test_index_exposes_the_real_sites_for_the_selector_and_the_filter(): void
    {
        $this->fakeServer();

        $this->authed()->get('/organizations/org-1/assets')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('sites', [['id' => 'site-a', 'name' => 'lab-a'], ['id' => 'site-b', 'name' => 'lab-b']])
            ->where('sitesTruncated', false)
            ->where('assets.0.site_id', 'site-a'));
    }

    public function test_sites_beyond_the_page_cap_are_flagged_instead_of_silently_dropped(): void
    {
        $this->fakeServer(['*/organizations/org-1/sites*' => Http::response($this->sitePage('more'))]);

        $this->authed()->get('/organizations/org-1/assets')->assertOk()->assertInertia(fn (Assert $page) => $page->where('sitesTruncated', true));

        Http::assertSentCount(15); // /auth/me + ativos + 10 páginas de sites + vínculos (dica de administrador) + organizações e instância (casca)
        $this->assertCount(10, Http::recorded(fn ($request): bool => str_contains($request->url(), '/sites?')));
    }

    public function test_no_sites_yields_an_empty_list_so_the_screen_can_guide_the_user_to_create_one(): void
    {
        $this->fakeServer(['*/organizations/org-1/sites*' => Http::response(['data' => [], 'next_cursor' => null])]);

        $this->authed()->get('/organizations/org-1/assets')->assertOk()->assertInertia(fn (Assert $page) => $page->where('sites', []));
    }

    // Um cenário por teste: Http::fake acumula respostas e ServerApi::getOnce memoriza por aplicação (aqui, por teste).
    public function test_the_deleted_view_is_offered_to_an_organization_administrator(): void
    {
        $this->fakeServer(admin: true);

        $this->authed()->get('/organizations/org-1/assets')->assertInertia(fn (Assert $page) => $page->where('canViewDeleted', true));
    }

    public function test_the_deleted_view_is_not_offered_when_the_server_refuses_the_administrator_probe(): void
    {
        $this->fakeServer(admin: false);

        $this->authed()->get('/organizations/org-1/assets')->assertInertia(fn (Assert $page) => $page->where('canViewDeleted', false));
    }

    public function test_the_global_administrator_is_offered_the_deleted_view_without_any_probe(): void
    {
        $this->fakeServer(global: true, admin: false);

        $this->authed()->get('/organizations/org-1/assets')->assertInertia(fn (Assert $page) => $page->where('canViewDeleted', true));

        Http::assertNotSent(fn ($request) => str_contains($request->url(), '/memberships'));
    }

    public function test_deleted_view_lists_deleted_assets_with_their_revision_and_deletion_time(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets*' => Http::response(['data' => [$this->asset(['deleted_at_unix_seconds' => 1_800_000_000, 'revision' => 5])], 'next_cursor' => null])], admin: false);

        $this->authed()->get('/organizations/org-1/assets?deleted=only')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('filters.deleted', 'only')
            ->where('canViewDeleted', true)
            ->where('assets.0.deleted_at_unix_seconds', 1_800_000_000)
            ->where('assets.0.revision', 5));

        Http::assertSent(fn ($request) => str_ends_with($request->url(), '/assets?limit=50&deleted=only'));
    }

    public function test_deleted_view_refused_by_the_server_becomes_a_clear_state_not_an_error_page(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets*' => Http::response(['code' => 'forbidden'], 403)], admin: false);

        $this->authed()->get('/organizations/org-1/assets?deleted=only')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('deletedForbidden', true)
            ->where('assets', [])
            ->where('canViewDeleted', false));
    }

    public function test_the_active_list_refused_by_the_server_is_still_a_403_page(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets*' => Http::response(['code' => 'forbidden'], 403)]);

        $this->authed()->get('/organizations/org-1/assets')->assertForbidden();
    }

    public function test_a_server_filter_rejection_is_reported_as_a_filter_error(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets*' => Http::response(['code' => 'invalid_request', 'errors' => ['sort' => 'invalid_value']], 400)]);

        $this->authed()->get('/organizations/org-1/assets?sort=nome')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('serverState', 'ready')
            ->where('filterError', fn ($message) => str_contains($message, 'filtros')));
    }

    public function test_when_the_sites_cannot_be_read_the_screen_is_unavailable_instead_of_offering_a_form_that_would_clear_sites(): void
    {
        $this->fakeServer(['*/organizations/org-1/sites*' => Http::response(['code' => 'unavailable'], 503)]);

        $this->authed()->get('/organizations/org-1/assets')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('serverState', 'unavailable')->where('assets', []));
    }

    public function test_server_unreachable_renders_the_unavailable_state(): void
    {
        Http::fake(fn () => throw new ConnectionException('down'));

        $this->authed()->get('/organizations/org-1/assets')->assertOk()->assertInertia(fn (Assert $page) => $page->where('serverState', 'unavailable'));
    }

    public function test_an_expired_server_session_sends_the_user_to_login(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->authed()->get('/organizations/org-1/assets')->assertRedirect('/login');
    }

    // --------------------------------------------------------------- detalhe

    public function test_detail_reads_one_asset_by_id_and_keeps_custom_fields_an_object(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1' => Http::response('{"id":"asset-1","hostname":"sw-01","display_name":"sw-01","status":"active","observed_status":"unknown","tags":[],"custom_fields":{"sala":"A1","vazio":{}},"revision":3,"site_id":null,"site":null,"deleted_at_unix_seconds":null}', 200, ['Content-Type' => 'application/json'])]);

        $html = html_entity_decode((string) $this->authed()->get('/organizations/org-1/assets/asset-1')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Assets/Show')->where('asset.hostname', 'sw-01')->where('sites.0.id', 'site-a'))->getContent());

        $this->assertStringContainsString('"custom_fields":{"sala":"A1","vazio":{}}', $html);
        Http::assertSent(fn ($request) => $request->method() === 'GET' && $request->url() === self::BASE.'/assets/asset-1');
    }

    public function test_detail_of_a_missing_or_deleted_asset_is_a_404(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1' => Http::response(['code' => 'not_found'], 404)]);

        $this->authed()->get('/organizations/org-1/assets/asset-1')->assertNotFound();
    }

    public function test_detail_refused_by_the_server_is_a_403(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1' => Http::response(['code' => 'forbidden'], 403)]);

        $this->authed()->get('/organizations/org-1/assets/asset-1')->assertForbidden();
    }

    public function test_detail_when_the_server_is_down_is_unavailable_without_inventing_an_asset(): void
    {
        $this->fakeServer(['*/organizations/org-1/assets/asset-1' => Http::response(['code' => 'unavailable'], 503)]);

        $this->authed()->get('/organizations/org-1/assets/asset-1')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Assets/Show')->where('serverState', 'unavailable')->where('asset', null));
    }

    // ------------------------------------------------------- criar / editar

    private function form(array $override = []): array
    {
        return $override + [
            'hostname' => 'sw-02.example.net', 'display_name' => '', 'management_ip' => '', 'vendor' => '', 'platform' => '', 'model' => '',
            'serial_number' => '', 'os_version' => '', 'site_id' => 'site-a', 'rack' => '', 'tenant' => '', 'asset_role' => '', 'environment' => '',
            'criticality' => '', 'status' => 'planned', 'tags' => ['lab'], 'custom_fields' => (object) [], 'revision' => 1, 'idempotency_key' => 'asset-key-0001',
        ];
    }

    public function test_create_sends_the_site_id_never_the_free_text_site_and_no_clear_fields(): void
    {
        Http::fake(['*/assets' => Http::response($this->asset(['id' => 'asset-2']), 201)]);

        $this->inertia('POST', '/organizations/org-1/assets', $this->form(['site' => 'texto livre antigo']))->assertRedirect('/organizations/org-1/assets');

        Http::assertSent(fn ($request) => $request->method() === 'POST'
            && $request['site_id'] === 'site-a'
            && ! array_key_exists('site', $request->data())
            && ! array_key_exists('clear_fields', $request->data())
            && $request->hasHeader('Idempotency-Key', 'asset-key-0001'));
    }

    public function test_the_management_port_goes_to_the_server_as_an_integer_and_empty_on_edit_clears_it(): void
    {
        Http::fake(['*/assets*' => Http::response($this->asset(['revision' => 4]), 201)]);

        // O formulário envia texto; o SERVER recebe inteiro. Fora de 1..65535 nem sai da WEB.
        $this->inertia('POST', '/organizations/org-1/assets', $this->form(['management_port' => '2222']))->assertRedirect();
        Http::assertSent(fn ($request) => $request->method() === 'POST' && $request['management_port'] === 2222);

        $this->inertia('POST', '/organizations/org-1/assets', $this->form(['management_port' => '70000']))->assertSessionHasErrors('management_port');

        $this->inertia('PATCH', '/organizations/org-1/assets/asset-1', $this->form(['management_port' => '', 'display_name' => 'Switch', 'revision' => 3]))->assertRedirect();
        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && in_array('management_port', $request['clear_fields'], true));
    }

    public function test_create_without_a_site_sends_null_site_id(): void
    {
        Http::fake(['*/assets' => Http::response($this->asset(), 201)]);

        $this->inertia('POST', '/organizations/org-1/assets', $this->form(['site_id' => '']))->assertRedirect();

        Http::assertSent(fn ($request) => array_key_exists('site_id', $request->data()) && $request['site_id'] === null);
    }

    public function test_edit_clearing_the_site_asks_the_server_to_clear_site_id_and_keeps_the_revision_precondition(): void
    {
        Http::fake(['*/assets/asset-1' => Http::response($this->asset(['revision' => 4]))]);

        $this->inertia('PATCH', '/organizations/org-1/assets/asset-1', $this->form(['site_id' => '', 'display_name' => 'Switch', 'revision' => 3]))
            ->assertRedirect('/organizations/org-1/assets');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH'
            && $request->hasHeader('If-Match', '"3"')
            && in_array('site_id', $request['clear_fields'], true)
            && ! in_array('site', $request['clear_fields'], true)
            && ! array_key_exists('site', $request->data()));
    }

    public function test_edit_keeping_the_same_tags_and_site_sends_them_whole_so_an_operator_is_not_refused(): void
    {
        Http::fake(['*/assets/asset-1' => Http::response($this->asset())]);

        $this->inertia('PATCH', '/organizations/org-1/assets/asset-1', $this->form(['tags' => ['edge', 'core'], 'display_name' => 'Switch', 'revision' => 3]))->assertRedirect();

        Http::assertSent(fn ($request) => $request['tags'] === ['edge', 'core'] && $request['site_id'] === 'site-a');
    }

    /** @return array<string,array{0:int,1:array,2:string,3:string}> */
    public static function updateFailures(): array
    {
        return [
            'operador altera classificação (403)' => [403, ['code' => 'forbidden'], 'asset', 'Operadores não mudam as tags nem o site'],
            'não encontrado (404)' => [404, ['code' => 'not_found'], 'asset', 'não foi encontrado'],
            'hostname repetido (409)' => [409, ['code' => 'idempotency_conflict'], 'asset', 'hostname já existe'],
            'revisão velha (412)' => [412, ['code' => 'revision_conflict'], 'revision', 'mudou desde a leitura'],
            'campos adicionais grandes (413)' => [413, ['code' => 'payload_too_large'], 'asset', 'excedem o limite'],
            'site removido (400)' => [400, ['code' => 'invalid_request', 'errors' => ['site_id' => 'unknown_site']], 'site_id', 'não existe mais'],
            'site e site_id divergem (400)' => [400, ['code' => 'invalid_request', 'errors' => ['site' => 'conflicts_with_site_id']], 'asset', 'site: '],
            'campo inválido (400)' => [400, ['code' => 'invalid_request', 'errors' => ['management_ip' => 'invalid_ip']], 'management_ip', 'Endereço IP inválido.'],
        ];
    }

    #[DataProvider('updateFailures')]
    public function test_edit_failures_become_messages_that_say_what_to_do(int $status, array $body, string $key, string $contains): void
    {
        Http::fake(['*/assets/asset-1' => Http::response($body, $status)]);

        $this->inertia('PATCH', '/organizations/org-1/assets/asset-1', $this->form(['display_name' => 'Switch', 'revision' => 3]))->assertRedirect();

        $this->assertStringContainsString($contains, $this->errors()[$key]);
    }

    public function test_edit_with_an_uncertain_result_never_claims_it_was_not_saved(): void
    {
        Http::fake(['*/assets/asset-1' => Http::response(['code' => 'unavailable'], 503)]);

        $this->inertia('PATCH', '/organizations/org-1/assets/asset-1', $this->form(['display_name' => 'Switch', 'revision' => 3]))->assertRedirect();

        $this->assertStringContainsString('pode ter aplicado', $this->errors()['asset']);
    }

    // ----------------------------------------------------------------- excluir

    public function test_delete_sends_if_match_and_a_stable_idempotency_key_and_returns_to_the_filtered_list(): void
    {
        Http::fake(['*/assets/asset-1' => Http::response($this->asset(['deleted_at_unix_seconds' => 1_800_000_000, 'revision' => 4, 'status' => 'decommissioned']))]);

        $this->inertia('DELETE', '/organizations/org-1/assets/asset-1', ['revision' => 3, 'idempotency_key' => 'delete-key-0001'], ['Referer' => 'http://localhost/organizations/org-1/assets?q=edge&cursor=ab'])
            ->assertRedirect('/organizations/org-1/assets?q=edge&cursor=ab')
            ->assertSessionHas('success');

        Http::assertSent(fn ($request) => $request->method() === 'DELETE' && $request->url() === self::BASE.'/assets/asset-1'
            && $request->hasHeader('If-Match', '"3"') && $request->hasHeader('Idempotency-Key', 'delete-key-0001'));
    }

    public function test_delete_from_the_detail_page_goes_to_the_list_because_the_detail_no_longer_exists(): void
    {
        Http::fake(['*/assets/asset-1' => Http::response($this->asset())]);

        $this->inertia('DELETE', '/organizations/org-1/assets/asset-1', ['revision' => 3, 'idempotency_key' => 'delete-key-0001'], ['Referer' => 'http://localhost/organizations/org-1/assets/asset-1'])
            ->assertRedirect('/organizations/org-1/assets');
    }

    public function test_a_foreign_referer_is_never_followed(): void
    {
        Http::fake(['*/assets/asset-1' => Http::response($this->asset())]);

        $this->inertia('DELETE', '/organizations/org-1/assets/asset-1', ['revision' => 3, 'idempotency_key' => 'delete-key-0001'], ['Referer' => 'http://evil.example/organizations/org-1/assets?x=1'])
            ->assertRedirect('/organizations/org-1/assets');
    }

    public function test_edit_from_the_detail_page_stays_on_the_detail(): void
    {
        Http::fake(['*/assets/asset-1' => Http::response($this->asset())]);

        $this->inertia('PATCH', '/organizations/org-1/assets/asset-1', $this->form(['display_name' => 'Switch', 'revision' => 3]), ['Referer' => 'http://localhost/organizations/org-1/assets/asset-1'])
            ->assertRedirect('/organizations/org-1/assets/asset-1');
    }

    /** @return array<string,array{0:int,1:array,2:string}> */
    public static function deleteFailures(): array
    {
        return [
            'não está descomissionado (409)' => [409, ['code' => 'asset_not_decommissioned'], 'Descomissionado'],
            'sem permissão (403)' => [403, ['code' => 'forbidden'], 'não permite excluir'],
            'inexistente ou sem permissão (404)' => [404, ['code' => 'not_found'], 'já foi excluído'],
            'revisão velha (412)' => [412, ['code' => 'revision_conflict'], 'mudou desde a leitura'],
            'chave reutilizada (409)' => [409, ['code' => 'idempotency_conflict'], 'chave de operação'],
            'sem If-Match (428)' => [428, ['code' => 'precondition_required'], 'não confirmou'],
        ];
    }

    #[DataProvider('deleteFailures')]
    public function test_delete_failures_are_explained(int $status, array $body, string $contains): void
    {
        Http::fake(['*/assets/asset-1' => Http::response($body, $status)]);

        $this->inertia('DELETE', '/organizations/org-1/assets/asset-1', ['revision' => 3, 'idempotency_key' => 'delete-key-0001'])->assertRedirect();

        $this->assertStringContainsString($contains, $this->errors()['asset']);
    }

    public function test_delete_with_an_uncertain_result_says_to_check_before_repeating(): void
    {
        Http::fake(fn () => throw new ConnectionException('down'));

        $this->inertia('DELETE', '/organizations/org-1/assets/asset-1', ['revision' => 3, 'idempotency_key' => 'delete-key-0001'])->assertRedirect();

        $this->assertStringContainsString('pode ter aplicado', $this->errors()['asset']);
    }

    public function test_delete_without_revision_or_key_never_reaches_the_server(): void
    {
        Http::fake();

        $this->inertia('DELETE', '/organizations/org-1/assets/asset-1', [])->assertSessionHasErrors(['revision', 'idempotency_key']);

        Http::assertNothingSent();
    }

    public function test_delete_with_an_expired_session_goes_to_login(): void
    {
        Http::fake(['*/assets/asset-1' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->inertia('DELETE', '/organizations/org-1/assets/asset-1', ['revision' => 3, 'idempotency_key' => 'delete-key-0001'])->assertRedirect('/login');
    }

    // --------------------------------------------------------------- restaurar

    public function test_restore_posts_with_if_match_and_idempotency_key(): void
    {
        Http::fake(['*/assets/asset-1/restore' => Http::response($this->asset(['status' => 'decommissioned', 'revision' => 6]))]);

        $this->inertia('POST', '/organizations/org-1/assets/asset-1/restore', ['revision' => 5, 'idempotency_key' => 'restore-key-0001'], ['Referer' => 'http://localhost/organizations/org-1/assets?deleted=only'])
            ->assertRedirect('/organizations/org-1/assets?deleted=only')
            ->assertSessionHas('success');

        Http::assertSent(fn ($request) => $request->method() === 'POST' && $request->url() === self::BASE.'/assets/asset-1/restore'
            && $request->hasHeader('If-Match', '"5"') && $request->hasHeader('Idempotency-Key', 'restore-key-0001'));
    }

    /** @return array<string,array{0:int,1:array,2:string}> */
    public static function restoreFailures(): array
    {
        return [
            'hostname tomado por outro (409)' => [409, ['code' => 'hostname_in_use'], 'Renomeie o outro dispositivo'],
            'não está excluído (409)' => [409, ['code' => 'asset_not_deleted'], 'não está excluído'],
            'sem permissão (403)' => [403, ['code' => 'forbidden'], 'não permite restaurar'],
            'inexistente ou sem permissão (404)' => [404, ['code' => 'not_found'], 'não foi encontrado'],
            'revisão velha (412)' => [412, ['code' => 'revision_conflict'], 'mudou desde a leitura'],
        ];
    }

    #[DataProvider('restoreFailures')]
    public function test_restore_failures_are_explained(int $status, array $body, string $contains): void
    {
        Http::fake(['*/assets/asset-1/restore' => Http::response($body, $status)]);

        $this->inertia('POST', '/organizations/org-1/assets/asset-1/restore', ['revision' => 5, 'idempotency_key' => 'restore-key-0001'])->assertRedirect();

        $this->assertStringContainsString($contains, $this->errors()['asset']);
    }

    public function test_restore_with_an_uncertain_result_says_to_check_before_repeating(): void
    {
        Http::fake(['*/assets/asset-1/restore' => Http::response([], 500)]);

        $this->inertia('POST', '/organizations/org-1/assets/asset-1/restore', ['revision' => 5, 'idempotency_key' => 'restore-key-0001'])->assertRedirect();

        $this->assertStringContainsString('pode ter aplicado', $this->errors()['asset']);
    }
}

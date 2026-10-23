<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Sites da organização (01R-T6/T11): CRUD completo sobre a API REAL (admin.openapi.yaml, /organizations/{o}/sites).
 * ServerApi falso por ação. O nome único, os CIDRs canônicos e o 409 `site_in_use` são do SERVER; aqui se prova o que a
 * WEB envia, mostra e repassa (nada de regra de rede em PHP).
 */
class SitesScreenTest extends TestCase
{
    private const TOKEN = 'sites-screen-token-0123456789abcdef0123456789abcdef0123456789abcdef01';

    private const BASE = 'http://127.0.0.1:8080/api/v1/organizations/org-1';

    private function site(array $override = []): array
    {
        return $override + ['id' => 'site-a', 'organization_id' => 'org-1', 'name' => 'lab-a', 'description' => 'Primeiro', 'cidrs' => ['192.0.2.0/24'], 'revision' => 2];
    }

    private function fakeServer(array $first = [], bool $admin = true, bool $global = false): void
    {
        Http::fake($first + [
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => $global]),
            '*/organizations/org-1/memberships*' => $admin ? Http::response(['data' => [], 'next_cursor' => null]) : Http::response(['code' => 'forbidden'], 403),
            '*/organizations/org-1/sites*' => Http::response(['data' => [$this->site()], 'next_cursor' => 'ab12']),
            '*/api/v1/organizations?limit=50' => Http::response(['data' => [['id' => 'org-1', 'name' => 'org-um', 'status' => 'active']], 'next_cursor' => null]),
            '*/api/v1/instance' => Http::response(['instance_name' => 'inst', 'revision' => 1]),
        ]);
    }

    private function authed()
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN]);
    }

    private function inertia(string $method, string $uri, array $payload, array $headers = [])
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN])
            ->json($method, $uri, $payload, ['X-Inertia' => 'true', 'X-Requested-With' => 'XMLHttpRequest', 'Accept' => 'text/html, application/xhtml+xml'] + $headers);
    }

    private function errors(): array
    {
        $bag = session('errors');
        $messages = is_array($bag) ? $bag['default']['messages'] : $bag->getBag('default')->toArray();

        return array_map(fn (array $list): string => $list[0], $messages);
    }

    // ---------------------------------------------------------------- lista

    public function test_index_lists_the_sites_of_the_organization_with_search_and_cursor(): void
    {
        $this->fakeServer();

        $this->authed()->get('/organizations/org-1/sites?q=lab&cursor=ff00')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Sites/Index')
            ->where('serverState', 'ready')
            ->where('sites.0.name', 'lab-a')
            ->where('sites.0.cidrs', ['192.0.2.0/24'])
            ->where('nextCursor', 'ab12')
            ->where('filters.q', 'lab')
            ->where('canManage', true));

        Http::assertSent(fn ($request) => $request->url() === self::BASE.'/sites?limit=50&cursor=ff00&q=lab');
    }

    public function test_management_buttons_are_a_hint_only_for_administrators(): void
    {
        $this->fakeServer(admin: false);

        $this->authed()->get('/organizations/org-1/sites')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('canManage', false)->where('sites.0.name', 'lab-a'));
    }

    public function test_an_empty_organization_shows_an_empty_list_not_invented_sites(): void
    {
        $this->fakeServer(['*/organizations/org-1/sites*' => Http::response(['data' => [], 'next_cursor' => null])]);

        $this->authed()->get('/organizations/org-1/sites')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('sites', [])->where('nextCursor', null)->where('serverState', 'ready'));
    }

    public function test_index_forbidden_is_a_403_page(): void
    {
        $this->fakeServer(['*/organizations/org-1/sites*' => Http::response(['code' => 'forbidden'], 403)]);
        $this->authed()->get('/organizations/org-1/sites')->assertForbidden();
    }

    public function test_index_of_an_unknown_organization_is_a_404(): void
    {
        $this->fakeServer(['*/organizations/org-1/sites*' => Http::response(['code' => 'not_found'], 404)]);

        $this->authed()->get('/organizations/org-1/sites')->assertNotFound();
    }

    public function test_index_with_the_server_down_does_not_invent_data(): void
    {
        Http::fake(fn () => throw new ConnectionException('down'));

        $this->authed()->get('/organizations/org-1/sites')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('serverState', 'unavailable')->where('sites', [])->where('canManage', false));
    }

    public function test_index_with_a_server_error_is_unavailable(): void
    {
        $this->fakeServer(['*/organizations/org-1/sites*' => Http::response(['code' => 'unavailable'], 503)]);

        $this->authed()->get('/organizations/org-1/sites')->assertOk()->assertInertia(fn (Assert $page) => $page->where('serverState', 'unavailable'));
    }

    public function test_index_with_an_expired_session_goes_to_login(): void
    {
        $this->fakeServer(['*/organizations/org-1/sites*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->authed()->get('/organizations/org-1/sites')->assertRedirect('/login');
    }

    public function test_index_search_rejected_by_the_server_is_a_filter_error(): void
    {
        $this->fakeServer(['*/organizations/org-1/sites*' => Http::response(['code' => 'invalid_request', 'errors' => ['q' => 'too_long']], 400)]);

        $this->authed()->get('/organizations/org-1/sites?q=x')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('serverState', 'ready')->where('filterError', fn ($message) => str_contains($message, 'busca')));
    }

    // ------------------------------------------------------ criar / editar

    public function test_create_sends_name_description_and_cidrs_with_the_idempotency_key(): void
    {
        Http::fake(['*/sites' => Http::response($this->site(), 201)]);

        $this->inertia('POST', '/organizations/org-1/sites', ['name' => 'lab-b', 'description' => 'Segundo', 'cidrs' => ['198.51.100.0/24'], 'idempotency_key' => 'site-key-0001'])
            ->assertRedirect('/organizations/org-1/sites')->assertSessionHas('success');

        Http::assertSent(fn ($request) => $request->method() === 'POST' && $request->url() === self::BASE.'/sites'
            && $request->hasHeader('Idempotency-Key', 'site-key-0001')
            && $request->data() === ['name' => 'lab-b', 'description' => 'Segundo', 'cidrs' => ['198.51.100.0/24']]);
    }

    public function test_create_without_description_or_networks_sends_null_and_an_empty_list(): void
    {
        Http::fake(['*/sites' => Http::response($this->site(), 201)]);

        $this->inertia('POST', '/organizations/org-1/sites', ['name' => 'lab-b', 'description' => '', 'cidrs' => [], 'idempotency_key' => 'site-key-0001'])->assertRedirect();

        Http::assertSent(fn ($request) => $request->data() === ['name' => 'lab-b', 'description' => null, 'cidrs' => []]);
    }

    public function test_create_without_a_name_never_reaches_the_server(): void
    {
        Http::fake();

        $this->inertia('POST', '/organizations/org-1/sites', ['name' => '', 'description' => '', 'cidrs' => [], 'idempotency_key' => 'site-key-0001'])
            ->assertSessionHasErrors('name');

        Http::assertNothingSent();
    }

    public function test_edit_sends_if_match_the_whole_list_of_networks_and_replaces_the_description(): void
    {
        Http::fake(['*/sites/site-a' => Http::response($this->site(['revision' => 3]))]);

        $this->inertia('PATCH', '/organizations/org-1/sites/site-a', ['name' => 'lab-a2', 'description' => 'Novo texto', 'cidrs' => ['192.0.2.0/24', '198.51.100.0/24'], 'revision' => 2, 'idempotency_key' => 'site-key-0002'])
            ->assertRedirect('/organizations/org-1/sites');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->url() === self::BASE.'/sites/site-a'
            && $request->hasHeader('If-Match', '"2"') && $request->hasHeader('Idempotency-Key', 'site-key-0002')
            && $request->data() === ['name' => 'lab-a2', 'description' => 'Novo texto', 'cidrs' => ['192.0.2.0/24', '198.51.100.0/24']]);
    }

    public function test_edit_with_an_empty_description_clears_it_through_clear_fields_and_empty_networks_clear_the_list(): void
    {
        Http::fake(['*/sites/site-a' => Http::response($this->site(['revision' => 3]))]);

        $this->inertia('PATCH', '/organizations/org-1/sites/site-a', ['name' => 'lab-a', 'description' => '', 'cidrs' => [], 'revision' => 2, 'idempotency_key' => 'site-key-0002'])->assertRedirect();

        Http::assertSent(fn ($request) => $request->data() === ['name' => 'lab-a', 'cidrs' => [], 'clear_fields' => ['description']]);
    }

    /** @return array<string,array{0:string,1:int,2:array,3:string,4:string}> */
    public static function writeFailures(): array
    {
        $cidr = ['code' => 'invalid_request', 'errors' => ['cidrs' => 'invalid_format']];

        return [
            'nome repetido (409)' => ['POST', 409, ['code' => 'site_name_exists'], 'name', 'Já existe um site com este nome'],
            'chave reutilizada (409)' => ['POST', 409, ['code' => 'idempotency_conflict'], 'site', 'chave de operação'],
            'sem permissão (403)' => ['POST', 403, ['code' => 'forbidden'], 'site', 'Só administradores'],
            'organização inexistente (404)' => ['POST', 404, ['code' => 'not_found'], 'site', 'não encontrado'],
            'cidr inválido (400)' => ['POST', 400, $cidr, 'cidrs', 'sem bits de host'],
            'cidr repetido (400)' => ['POST', 400, ['code' => 'invalid_request', 'errors' => ['cidrs' => 'duplicate']], 'cidrs', 'repetidas'],
            'redes demais (400)' => ['POST', 400, ['code' => 'invalid_request', 'errors' => ['cidrs' => 'too_many']], 'cidrs', 'No máximo 32'],
            'nome inválido (400)' => ['POST', 400, ['code' => 'invalid_request', 'errors' => ['name' => 'too_long']], 'name', 'longo demais'],
            'descrição inválida (400)' => ['POST', 400, ['code' => 'invalid_request', 'errors' => ['description' => 'too_long']], 'description', 'longo demais'],
            'campo desconhecido (400)' => ['POST', 400, ['code' => 'invalid_request', 'errors' => ['outro' => 'invalid_value']], 'site', 'O SERVER recusou: outro'],
            'sem detalhe (400)' => ['POST', 400, ['code' => 'invalid_request'], 'site', 'recusou os dados'],
            'grande demais (413)' => ['POST', 413, ['code' => 'payload_too_large'], 'site', 'recusou os dados'],
            'edição: revisão velha (412)' => ['PATCH', 412, ['code' => 'revision_conflict'], 'revision', 'mudou desde a leitura'],
            'edição: nome repetido (409)' => ['PATCH', 409, ['code' => 'site_name_exists'], 'name', 'Já existe um site com este nome'],
            'edição: site apagado (404)' => ['PATCH', 404, ['code' => 'not_found'], 'site', 'não encontrado'],
        ];
    }

    #[DataProvider('writeFailures')]
    public function test_write_failures_are_shown_on_the_field_or_as_a_clear_message(string $method, int $status, array $body, string $key, string $contains): void
    {
        Http::fake(['*' => Http::response($body, $status)]);
        $payload = ['name' => 'lab-b', 'description' => '', 'cidrs' => [], 'idempotency_key' => 'site-key-0001'];

        $this->inertia($method, '/organizations/org-1/sites'.($method === 'PATCH' ? '/site-a' : ''), $method === 'PATCH' ? $payload + ['revision' => 2] : $payload)->assertRedirect();

        $this->assertStringContainsString($contains, $this->errors()[$key]);
    }

    public function test_write_with_an_uncertain_result_never_claims_it_was_not_saved(): void
    {
        Http::fake(['*' => Http::response([], 502)]);

        $this->inertia('POST', '/organizations/org-1/sites', ['name' => 'lab-b', 'description' => '', 'cidrs' => [], 'idempotency_key' => 'site-key-0001'])->assertRedirect();

        $this->assertStringContainsString('pode ter aplicado', $this->errors()['site']);
    }

    public function test_write_with_an_expired_session_goes_to_login(): void
    {
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->inertia('POST', '/organizations/org-1/sites', ['name' => 'lab-b', 'description' => '', 'cidrs' => [], 'idempotency_key' => 'site-key-0001'])->assertRedirect('/login');
    }

    // ----------------------------------------------------------------- excluir

    public function test_delete_sends_if_match_and_idempotency_key(): void
    {
        Http::fake(['*/sites/site-a' => Http::response($this->site())]);

        $this->inertia('DELETE', '/organizations/org-1/sites/site-a', ['revision' => 2, 'idempotency_key' => 'site-del-0001'], ['Referer' => 'http://localhost/organizations/org-1/sites?q=lab'])
            ->assertRedirect('/organizations/org-1/sites?q=lab')->assertSessionHas('success');

        Http::assertSent(fn ($request) => $request->method() === 'DELETE' && $request->url() === self::BASE.'/sites/site-a'
            && $request->hasHeader('If-Match', '"2"') && $request->hasHeader('Idempotency-Key', 'site-del-0001'));
    }

    public function test_deleting_a_site_in_use_shows_a_clear_error_and_keeps_the_site(): void
    {
        Http::fake(['*/sites/site-a' => Http::response(['code' => 'site_in_use', 'detail' => 'Assets or operator grants still reference this site'], 409)]);

        $this->inertia('DELETE', '/organizations/org-1/sites/site-a', ['revision' => 2, 'idempotency_key' => 'site-del-0001'])->assertRedirect();

        $this->assertStringContainsString('ainda está em uso', $this->errors()['site']);
        $this->assertStringContainsString('dispositivos', $this->errors()['site']);
    }

    /** @return array<string,array{0:int,1:array,2:string,3:string}> */
    public static function deleteFailures(): array
    {
        return [
            'sem permissão (403)' => [403, ['code' => 'forbidden'], 'site', 'Só administradores'],
            'já não existe (404)' => [404, ['code' => 'not_found'], 'site', 'não encontrado'],
            'revisão velha (412)' => [412, ['code' => 'revision_conflict'], 'revision', 'mudou desde a leitura'],
            'chave reutilizada (409)' => [409, ['code' => 'idempotency_conflict'], 'site', 'chave de operação'],
            'sem If-Match (428)' => [428, ['code' => 'precondition_required'], 'site', 'não confirmou'],
        ];
    }

    #[DataProvider('deleteFailures')]
    public function test_delete_failures_are_explained(int $status, array $body, string $key, string $contains): void
    {
        Http::fake(['*/sites/site-a' => Http::response($body, $status)]);

        $this->inertia('DELETE', '/organizations/org-1/sites/site-a', ['revision' => 2, 'idempotency_key' => 'site-del-0001'])->assertRedirect();

        $this->assertStringContainsString($contains, $this->errors()[$key]);
    }

    public function test_delete_with_an_uncertain_result_says_to_check_before_repeating(): void
    {
        Http::fake(fn () => throw new ConnectionException('down'));

        $this->inertia('DELETE', '/organizations/org-1/sites/site-a', ['revision' => 2, 'idempotency_key' => 'site-del-0001'])->assertRedirect();

        $this->assertStringContainsString('pode ter aplicado', $this->errors()['site']);
    }

    public function test_delete_without_revision_never_reaches_the_server(): void
    {
        Http::fake();

        $this->inertia('DELETE', '/organizations/org-1/sites/site-a', ['idempotency_key' => 'site-del-0001'])->assertSessionHasErrors('revision');

        Http::assertNothingSent();
    }

    public function test_a_site_id_that_could_rewrite_the_path_is_not_routed(): void
    {
        Http::fake();

        $this->inertia('DELETE', '/organizations/org-1/sites/..', ['revision' => 2, 'idempotency_key' => 'site-del-0001'])->assertNotFound();

        Http::assertNothingSent();
    }
}

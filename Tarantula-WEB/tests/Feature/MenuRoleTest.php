<?php

namespace Tests\Feature;

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * ROLE: o SERVER informa, em cada organização de `GET /organizations`, o que o papel da pessoa permite nela (`capabilities`, a mesma
 * matriz que decide cada requisição). A WEB só repassa a lista da organização ATIVA ao menu (`shell.capabilities`) e nunca decide: a
 * rota digitada continua com o `403` do SERVER, haja ou não item de menu. As listas abaixo são SENTINELAS por papel (não a matriz).
 */
class MenuRoleTest extends TestCase
{
    /** @var array<string,list<string>> */
    private const BY_ROLE = [
        'global' => ['asset.read', 'credential.read', 'service_account.read', 'service_account.manage', 'audit.read'],
        'organization_administrator' => ['asset.read', 'credential.read', 'service_account.read', 'service_account.manage'],
        'operator' => ['asset.read', 'asset.create'],
        'reader' => ['asset.read'],
    ];

    /** `$who` muda o token: `ServerApi::getOnce` guarda a resposta por token enquanto a aplicação vive. */
    private function authed(string $who = 'b'): static
    {
        return $this->withSession(['server_token' => str_repeat($who, 64)]);
    }

    /** @var array<int,array<string,mixed>> */
    private array $organizations = [];

    /** @var array<string,mixed> */
    private array $extra = [];

    /**
     * SERVER falso: a lista de organizações e as respostas extras podem mudar entre as requisições do mesmo teste (um segundo
     * `Http::fake()` só acrescentaria regras depois das primeiras); o `fake` é registrado uma vez, lendo o estado atual.
     *
     * @param  array<int,array<string,mixed>>  $organizations
     */
    private function fakeServer(array $organizations, array $extra = []): void
    {
        $this->organizations = $organizations;
        $this->extra = $extra;
        if ($this->registered) {
            return;
        }
        $this->registered = true;
        Http::fake(function (Request $request) {
            $url = $request->url();
            foreach ($this->extra as $pattern => $response) {
                if (fnmatch($pattern, $url)) {
                    return $response;
                }
            }

            return match (true) {
                str_ends_with($url, '/auth/me') => Http::response(['id' => 'user-1', 'username' => 'u', 'display_name' => 'U', 'is_global_administrator' => false]),
                str_ends_with($url, '/organizations?limit=50') => Http::response(['data' => $this->organizations, 'next_cursor' => null]),
                (bool) preg_match('#/organizations/[^/]+/assets#', $url) => Http::response(['data' => [], 'next_cursor' => null]),
                default => Http::response(['code' => 'not_stubbed'], 500),
            };
        });
    }

    private ?bool $registered = null;

    private function org(string $id, ?array $capabilities): array
    {
        return ['id' => $id, 'name' => "Org $id", 'status' => 'active', 'revision' => 1] + ($capabilities === null ? [] : ['capabilities' => $capabilities]);
    }

    public function test_each_role_gets_the_capabilities_the_server_told_for_the_active_organization(): void
    {
        foreach (array_keys(self::BY_ROLE) as $index => $role) {
            $capabilities = self::BY_ROLE[$role];
            $this->fakeServer([$this->org('org-1', $capabilities), $this->org('org-2', ['sentinel.other'])]);

            $this->authed(chr(ord('a') + $index))->get('/organizations/org-1/assets')
                ->assertInertia(fn (Assert $page) => $page->where('shell.activeOrganizationId', 'org-1')->where('shell.capabilities', $capabilities), "papel $role");
        }
    }

    public function test_switching_the_organization_switches_the_capabilities(): void
    {
        $this->fakeServer([$this->org('org-1', self::BY_ROLE['organization_administrator']), $this->org('org-2', self::BY_ROLE['reader'])]);

        $this->authed()->get('/organizations/org-1/assets')
            ->assertInertia(fn (Assert $page) => $page->where('shell.capabilities', self::BY_ROLE['organization_administrator']));
        $this->get('/organizations/org-2/assets')
            ->assertInertia(fn (Assert $page) => $page->where('shell.activeOrganizationId', 'org-2')->where('shell.capabilities', self::BY_ROLE['reader']));
        // "Todas": sem organização ativa não há capacidade a dizer.
        $this->get('/settings/general?active_organization=all')
            ->assertInertia(fn (Assert $page) => $page->where('shell.activeOrganizationId', null)->where('shell.capabilities', null));
    }

    public function test_an_organization_without_the_field_or_with_a_malformed_one_hides_nothing(): void
    {
        $this->fakeServer([$this->org('org-1', null), ['id' => 'org-2', 'name' => 'Org org-2', 'status' => 'active', 'capabilities' => 'asset.read'], $this->org('org-3', [])]);

        $this->authed()->get('/organizations/org-1/assets')->assertInertia(fn (Assert $page) => $page->where('shell.capabilities', null));
        $this->get('/organizations/org-2/assets')->assertInertia(fn (Assert $page) => $page->where('shell.capabilities', null));
        // Lista vazia é resposta do SERVER (organização suspensa, por exemplo): vale como dada.
        $this->get('/organizations/org-3/assets')->assertInertia(fn (Assert $page) => $page->where('shell.capabilities', []));
    }

    public function test_only_text_names_reach_the_menu(): void
    {
        $this->fakeServer([$this->org('org-1', ['asset.read', 7, null, ['x'], 'audit.read'])]);

        $this->authed()->get('/organizations/org-1/assets')
            ->assertInertia(fn (Assert $page) => $page->where('shell.capabilities', ['asset.read', 'audit.read']));
    }

    public function test_the_server_still_refuses_the_direct_url_whatever_the_menu_says(): void
    {
        // O SERVER diz que o papel NÃO alcança contas de serviço E recusa a rota (403): a tela mostra o estado sem permissão.
        $this->fakeServer([$this->org('org-1', self::BY_ROLE['reader'])], [
            '*organizations/org-1/service-accounts*' => Http::response(['code' => 'forbidden'], 403),
            '*roles' => Http::response(['data' => []]),
        ]);
        $this->authed()->get('/organizations/org-1/service-accounts')->assertOk()
            ->assertInertia(fn (Assert $page) => $page->component('ServiceAccounts/Index')->where('accounts.state', 'forbidden'));

        // A WEB não usa a lista para negar nem para liberar: lista que (por engano) alcança a conta não faz o 403 do SERVER virar 200.
        $this->fakeServer([$this->org('org-1', self::BY_ROLE['organization_administrator'])], [
            '*organizations/org-1/service-accounts*' => Http::response(['code' => 'forbidden'], 403),
            '*roles' => Http::response(['data' => []]),
        ]);
        $this->authed()->get('/organizations/org-1/service-accounts')
            ->assertInertia(fn (Assert $page) => $page->where('accounts.state', 'forbidden'));

        // E o contrário: o menu sem o item não impede a resposta do SERVER (aqui ele a daria).
        $this->fakeServer([$this->org('org-1', self::BY_ROLE['reader'])], [
            '*organizations/org-1/service-accounts*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*roles' => Http::response(['data' => []]),
        ]);
        $this->authed()->get('/organizations/org-1/service-accounts')
            ->assertInertia(fn (Assert $page) => $page->where('accounts.state', 'ready'));
    }

    public function test_the_menu_is_wired_to_the_list_and_php_holds_no_capability_name(): void
    {
        $lib = (string) file_get_contents(resource_path('js/lib/menuAccess.ts'));
        preg_match_all("/^\s*'?([a-z-]+)'?:\s*'([a-z_]+\.[a-z_]+)',?$/m", $lib, $pairs, PREG_SET_ORDER);
        $this->assertGreaterThanOrEqual(7, count($pairs), 'a tabela de itens do menu não foi lida');
        $menus = (string) file_get_contents(resource_path('js/Components/AppLayout.vue')).(string) file_get_contents(resource_path('js/Components/SettingsLayout.vue'));
        foreach ($pairs as [, $key]) {
            $this->assertStringContainsString("key: '$key'", $menus, "o item `$key` da tabela não existe no menu");
        }
        foreach (['AppLayout.vue', 'SettingsLayout.vue'] as $layout) {
            $this->assertStringContainsString('menuAllows(shell.value?.capabilities', (string) file_get_contents(resource_path("js/Components/$layout")), "$layout não consulta shell.capabilities");
        }
        // A decisão é do SERVER: nenhum nome de capacidade em PHP (o middleware só repassa a lista).
        $php = (string) file_get_contents(app_path('Http/Middleware/HandleInertiaRequests.php'));
        foreach ($pairs as [, , $capability]) {
            $this->assertStringNotContainsString($capability, $php, "o middleware repete a capacidade `$capability`");
        }
    }
}

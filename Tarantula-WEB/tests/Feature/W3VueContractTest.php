<?php

namespace Tests\Feature;

use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Symfony\Component\Process\Process;
use Tests\Concerns\ReadsVueForms;
use Tests\TestCase;

/**
 * Contrato Vue -> PHP da trilha W3 com o corpo REAL (lição de A1/A2): as chaves do `useForm` do diálogo de importação e a
 * consulta que `filterQuery` (Node) monta são o que o PHP recebe. Mais as guardas de texto fixo que não pode voltar
 * (papel no shell, dados do mockup, quebra do botão de página).
 */
class W3VueContractTest extends TestCase
{
    use ReadsVueForms;

    private const TOKEN = 'w3-contract-token-0123456789abcdef0123456789abcdef0123456789abcdef0123';

    private function vueResult(string $module, string $expression): string
    {
        $url = 'file:///'.ltrim(str_replace('\\', '/', resource_path('js/lib/'.$module)), '/');
        $process = new Process(['node', '--input-type=module', '-e', "import * as m from '$url'; process.stdout.write(JSON.stringify(($expression)(m)));"]);
        $process->run();
        $this->assertTrue($process->isSuccessful(), 'node falhou ao executar '.$module.': '.$process->getErrorOutput());

        return $process->getOutput();
    }

    public function test_the_import_dialog_form_has_the_keys_the_php_validates_and_sends_the_file_as_multipart(): void
    {
        $file = 'Components/W3AssetImportDialog.vue';
        $keys = $this->vueFormKeys($file);
        $this->assertSame(['file', 'idempotency_key', 'mode'], $keys);

        $submit = $this->vueFunction($file, 'submit');
        foreach (['forceFormData: true', 'preserveState: true', 'form.post(url.value', 'idempotencyKey(scope, { fingerprint: sent })', 'form.mode = mode', '`asset-import:${mode}:${props.organizationId}`', 'forgetIdempotencyKey(scope)'] as $needle) {
            $this->assertStringContainsString($needle, $submit, "submit() não monta mais `$needle`");
        }
        $this->assertStringContainsString('/assets/import`', (string) file_get_contents(resource_path('js/'.$file)));
        $this->assertSame('/organizations/org-1/assets/import', route('organizations.assets.import', 'org-1', absolute: false));

        // O envio REAL do diálogo: as mesmas chaves, o arquivo como upload e a chave de idempotência do formulário.
        $payload = ['file' => UploadedFile::fake()->createWithContent('assets.csv', "hostname\r\nsw-01\r\n"), 'mode' => 'commit', 'idempotency_key' => '6f1c1c5e-0000-4000-8000-0000000000e1'];
        $this->assertSameKeysAsVue($payload, $file);
        Http::fake(['*' => Http::response(['mode' => 'commit', 'total' => 1, 'created' => 1, 'updated' => 0, 'unchanged' => 0])]);
        $this->withoutVite()->withSession(['server_token' => self::TOKEN])->withHeaders(['X-Inertia' => 'true'])
            ->post('/organizations/org-1/assets/import', $payload)->assertRedirect()->assertSessionHasNoErrors();

        Http::assertSent(fn ($request) => $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/assets/import?mode=commit'
            && $request->hasHeader('Idempotency-Key', '6f1c1c5e-0000-4000-8000-0000000000e1') && $request->body() === "hostname\r\nsw-01\r\n");
    }

    public function test_the_export_link_carries_the_same_filters_the_php_forwards(): void
    {
        $index = (string) file_get_contents(resource_path('js/Pages/Assets/Index.vue'));

        $this->assertStringContainsString("['q', 'status', 'observed_status', 'tag', 'site_id', 'vendor'] as const", $index);
        $this->assertStringContainsString("`\${base.value}/export\${text ? `?\${text}` : ''}`", $index);
        $this->assertSame('/organizations/org-1/assets/export', route('organizations.assets.export', 'org-1', absolute: false));
        // `sort` e `deleted` ficam de fora da exportação (o SERVER os recusa): nenhum deles entra na lista de chaves do link.
        preg_match("/for \(const key of \[([^\]]*)\] as const\)/", $index, $match);
        $this->assertStringNotContainsString('sort', $match[1]);
        $this->assertStringNotContainsString('deleted', $match[1]);
    }

    public function test_the_activity_filter_query_built_by_the_screen_is_accepted_and_forwarded_untouched(): void
    {
        $query = json_decode($this->vueResult('activity.ts', "(m) => m.filterQuery({ actor_id: ' u-1 ', action: 'site.', outcome: 'denied', from: '2026-10-01', to: '2026-10-02' })"), true);
        $this->assertSame(['actor_id', 'action', 'outcome', 'from_unix_seconds', 'to_unix_seconds'], array_keys($query));

        Http::fake([
            '*/auth/me' => Http::response(['id' => 'u', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => true]),
            '*/audit-events*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);
        $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/activity?'.http_build_query($query + ['cursor' => 'c1']))->assertOk();

        Http::assertSent(fn ($request) => str_contains($request->url(), '/organizations/org-1/audit-events?')
            && $request['actor_id'] === 'u-1' && $request['action'] === 'site.' && $request['outcome'] === 'denied'
            && $request['from_unix_seconds'] == $query['from_unix_seconds'] && $request['to_unix_seconds'] == $query['to_unix_seconds'] && $request['cursor'] === 'c1');
    }

    public function test_the_activity_page_paginates_with_the_filters_it_was_given(): void
    {
        $page = (string) file_get_contents(resource_path('js/Pages/Activity/Index.vue'));

        $this->assertStringContainsString('for (const [key, value] of Object.entries(props.filters)) if (value) query.set(key, value);', $page);
        $this->assertStringContainsString("if (cursor) query.set('cursor', cursor);", $page);
        $this->assertSame('/activity', route('activity.index', absolute: false));
        $this->assertSame('/organizations/org-1/activity', route('organizations.activity.index', 'org-1', absolute: false));
        $this->assertSame('/changelog', route('changelog.index', absolute: false));
    }

    public function test_the_shell_names_the_role_from_the_server_catalog_and_never_from_a_fixed_text(): void
    {
        $layout = (string) file_get_contents(resource_path('js/Components/AppLayout.vue'));
        $code = preg_replace('~//.*$~m', '', $layout);

        foreach (["'Administrador global'", '>Administrador global<', "'Administrador da organização'", "'Operador'", "'Leitor'"] as $literal) {
            $this->assertStringNotContainsString($literal, $code, "AppLayout repete o papel `$literal`; use o catálogo (GET /roles)");
        }
        $this->assertStringContainsString("shell.value?.roles?.find((role) => role.id === 'global_administrator')?.name", $layout);

        Http::fake([
            '*/auth/me' => Http::response(['id' => 'u', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => true]),
            '*/api/v1/roles' => Http::response(['data' => [
                ['id' => 'global_administrator', 'name' => 'Nome vindo do SERVER', 'description' => 'd', 'scope' => 'installation', 'assignable' => false, 'permissions' => []],
                ['id' => 'estranho', 'description' => 'sem nome'],
            ]]),
            '*/organizations?limit=50' => Http::response(['data' => [['id' => 'o1', 'name' => 'Org', 'status' => 'active']], 'next_cursor' => null]),
            '*' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);
        $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get('/changelog')->assertInertia(fn (Assert $page) => $page
            ->where('shell.roles', [['id' => 'global_administrator', 'name' => 'Nome vindo do SERVER']]));
    }

    public function test_without_the_role_catalog_the_shell_has_no_roles_and_says_nothing_about_the_account(): void
    {
        Http::fake([
            '*/auth/me' => Http::response(['id' => 'u', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => true]),
            '*/api/v1/roles' => Http::response(['code' => 'unavailable'], 503),
            '*/organizations?limit=50' => Http::response(['data' => [['id' => 'o1', 'name' => 'Org', 'status' => 'active']], 'next_cursor' => null]),
            '*' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);

        $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get('/changelog')->assertInertia(fn (Assert $page) => $page->where('shell.roles', []));
    }

    public function test_the_new_screens_carry_no_mockup_data_and_no_coming_soon_marker(): void
    {
        $blocked = ['core-sw-01', 'acc-sw-17', 'Ana Souza', 'worker-01', 'v0.0.8', 'netops', 'HashiCorp Vault', 'Em breve'];
        $files = array_merge(
            glob(resource_path('js/Pages/Activity/*.vue')), glob(resource_path('js/Pages/Changelog/*.vue')),
            [resource_path('js/Components/W3AssetImportDialog.vue'), resource_path('js/lib/activity.ts'), resource_path('js/lib/assetImport.ts'), app_path('Http/Controllers/AuditController.php'),
                app_path('Http/Controllers/ChangelogController.php')],
        );
        foreach ($files as $file) {
            foreach ($blocked as $literal) {
                $this->assertStringNotContainsString($literal, (string) file_get_contents($file), basename($file));
            }
        }
    }

    public function test_page_buttons_keep_the_chevron_and_the_label_in_one_text_node(): void
    {
        // `.page-btn` é inline-grid: um <span> irmão do texto vira outra célula da grade e quebra o rótulo em duas linhas.
        foreach (array_merge(glob(resource_path('js/Pages/*/*.vue')), glob(resource_path('js/Components/*.vue'))) as $file) {
            $this->assertDoesNotMatchRegularExpression('~class="page-btn"[^>]*>\s*<(span|svg)~', (string) file_get_contents($file), basename($file).': o botão de página não pode ter elemento filho antes do texto');
        }
        $this->assertStringContainsString('>‹ Contas</Link>', (string) file_get_contents(resource_path('js/Pages/Users/Show.vue')));
    }

    public function test_the_devices_toolbar_keeps_36px_and_the_chips_stay_on_one_line_on_mobile(): void
    {
        $css = (string) file_get_contents(resource_path('css/app.css'));

        // Seletor de ordem com o tamanho dos botões vizinhos (senão a barra passa dos 36 px do mockup) e chips rolando em uma linha.
        $this->assertStringContainsString('.toolbar .w2-sort .ui-input { padding: 7px 30px 7px 10px; font-size: 12px; font-weight: 600; }', $css);
        $this->assertMatchesRegularExpression('~@media \(max-width: 767\.98px\) \{[^}]*\.w2-sort \{ flex: 1 1 140px; min-width: 0; \}\s*\.chips \{ flex-wrap: nowrap; overflow-x: auto;~', $css);
    }

    public function test_the_403_page_is_neutral_about_who_can_grant_access(): void
    {
        $view = (string) file_get_contents(resource_path('views/errors/403.blade.php'));

        $this->assertStringNotContainsString('administrador da organização', $view);
        $this->assertStringContainsString('peça a um administrador', $view);
    }
}

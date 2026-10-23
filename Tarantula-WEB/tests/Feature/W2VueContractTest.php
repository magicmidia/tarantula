<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Http;
use Symfony\Component\Process\Process;
use Tests\TestCase;

/**
 * Contrato Vue -> PHP de Dispositivos e Sites com o corpo REAL (lição dos achados A1/A2). As funções que montam o corpo
 * (resources/js/lib/assetForm.ts e siteForm.ts) são executadas no Node, com um formulário construído a partir das chaves
 * do `useForm` do componente de verdade; o JSON que sai é enviado ao PHP byte a byte (sem passar por array PHP, que
 * perderia `{}` e `[]`). Exige `node` (o mesmo do build). Se o formulário ganhar ou perder um campo, este teste quebra.
 */
class W2VueContractTest extends TestCase
{
    private const TOKEN = 'w2-contract-token-0123456789abcdef0123456789abcdef0123456789abcdef012';

    /** @param  string  $expression  função JS `(m) => corpo` aplicada ao módulo de resources/js/lib/$module */
    private function vueBody(string $module, string $expression): string
    {
        $url = 'file:///'.ltrim(str_replace('\\', '/', resource_path('js/lib/'.$module)), '/');
        $process = new Process(['node', '--input-type=module', '-e', "import * as m from '$url'; process.stdout.write(JSON.stringify(($expression)(m)));"]);
        $process->run();
        $this->assertTrue($process->isSuccessful(), 'node falhou ao executar '.$module.': '.$process->getErrorOutput());

        return $process->getOutput();
    }

    /** O formulário do componente com valores de teste: as chaves vêm do `useForm` real. */
    private function formFor(string $component, array $values, int $nth = 0): array
    {
        $keys = $this->vueFormKeys($component, $nth);
        $form = array_fill_keys($keys, '');
        foreach ($values as $key => $value) {
            $this->assertArrayHasKey($key, $form, "O useForm de $component não tem mais `$key`");
            $form[$key] = $value;
        }

        return $form;
    }

    private function vueFormKeys(string $file, int $nth = 0): array
    {
        $source = (string) file_get_contents(resource_path('js/'.$file));
        $offset = 0;
        for ($i = 0; $i <= $nth; $i++) {
            $start = strpos($source, 'useForm({', $offset);
            $this->assertNotFalse($start, "useForm #$nth ausente em $file");
            $offset = $start + 9;
        }
        $depth = 1;
        $body = '';
        for ($i = $offset; $i < strlen($source) && $depth > 0; $i++) {
            $depth += match ($source[$i]) {
                '{', '(', '[' => 1, '}', ')', ']' => -1, default => 0
            };
            if ($depth > 0) {
                $body .= $source[$i];
            }
        }
        $keys = [];
        $level = 0;
        $piece = '';
        foreach (str_split($body.',') as $char) {
            $level += match ($char) {
                '{', '(', '[' => 1, '}', ')', ']' => -1, default => 0
            };
            if ($char === ',' && $level === 0) {
                if (preg_match('/^\s*(\w+)\s*:/', $piece, $match)) {
                    $keys[] = $match[1];
                }
                $piece = '';
            } else {
                $piece .= $char;
            }
        }

        return $keys;
    }

    private function sendRaw(string $method, string $uri, string $json)
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN])->call($method, $uri, [], [], [], [
            'CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'text/html, application/xhtml+xml',
            'HTTP_X_INERTIA' => 'true', 'HTTP_X_REQUESTED_WITH' => 'XMLHttpRequest',
        ], $json);
    }

    private function assetForm(array $override = []): string
    {
        $form = $this->formFor('Components/W2AssetFormDialog.vue', $override + [
            'hostname' => 'qa-sw-01.example.net', 'display_name' => 'QA Switch', 'site_id' => 'site-lab', 'status' => 'planned',
            'tags' => 'lab, qa, ,', 'revision' => 3, 'idempotency_key' => 'asset-key-0001',
        ]);

        return json_encode($form, JSON_THROW_ON_ERROR);
    }

    private function assetBody(string $customFieldsText = '{"sala":"A1","extra":{}}', array $override = []): string
    {
        return $this->vueBody('assetForm.ts', "(m) => m.assetPayload({$this->assetForm($override)}, m.parseCustomFields(".json_encode($customFieldsText).').value)');
    }

    public function test_the_real_create_body_is_accepted_and_forwarded_with_site_id_tags_list_and_nested_empty_object(): void
    {
        Http::fake(['*/assets' => Http::response(['id' => 'a1'], 201)]);

        $this->sendRaw('POST', '/organizations/org-1/assets', $this->assetBody())->assertRedirect('/organizations/org-1/assets')->assertSessionHasNoErrors();

        Http::assertSent(fn ($request) => $request->method() === 'POST'
            && $request['tags'] === ['lab', 'qa']
            && $request['site_id'] === 'site-lab'
            && str_contains($request->body(), '"custom_fields":{"sala":"A1","extra":{}}')
            && ! array_key_exists('site', $request->data())
            && ! array_key_exists('clear_fields', $request->data()));
    }

    public function test_the_real_edit_body_clears_the_site_and_empty_optional_fields_and_keeps_if_match(): void
    {
        Http::fake(['*/assets/asset-1' => Http::response(['id' => 'asset-1', 'revision' => 4])]);

        $this->sendRaw('PATCH', '/organizations/org-1/assets/asset-1', $this->assetBody('{}', ['site_id' => '']))->assertRedirect()->assertSessionHasNoErrors();

        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->hasHeader('If-Match', '"3"')
            && in_array('site_id', $request['clear_fields'], true) && in_array('vendor', $request['clear_fields'], true)
            && str_contains($request->body(), '"custom_fields":{}'));
    }

    public function test_custom_fields_that_are_not_an_object_never_leave_the_browser(): void
    {
        foreach (['[1,2]', '"texto"', 'null', '{quebrado'] as $text) {
            $result = json_decode($this->vueBody('assetForm.ts', '(m) => m.parseCustomFields('.json_encode($text).')'), true);
            $this->assertArrayHasKey('error', $result, "custom_fields `$text` deveria ser recusado pelo Vue");
        }
    }

    public function test_the_real_delete_and_restore_bodies_are_the_ones_the_php_validates(): void
    {
        Http::fake(['*' => Http::response(['id' => 'asset-1', 'revision' => 5])]);
        $this->assertSame(['revision', 'idempotency_key'], $this->vueFormKeys('Components/W2AssetDeleteDialog.vue'));
        $restore = $this->vueFunction('Pages/Assets/Index.vue', 'restore');
        $this->assertStringContainsString('revision: asset.revision', $restore);
        $this->assertStringContainsString('idempotency_key: await idempotencyKey(', $restore);
        $this->assertStringContainsString('/restore`', $restore);
        $this->assertStringContainsString('form.delete(`/organizations/${encodeURIComponent(props.organizationId)}/assets/', (string) file_get_contents(resource_path('js/Components/W2AssetDeleteDialog.vue')));

        $body = json_encode(['revision' => 4, 'idempotency_key' => 'k-delete-0001']);
        $this->sendRaw('DELETE', '/organizations/org-1/assets/asset-1', $body)->assertRedirect()->assertSessionHasNoErrors();
        $this->sendRaw('POST', '/organizations/org-1/assets/asset-1/restore', $body)->assertRedirect()->assertSessionHasNoErrors();
        Http::assertSent(fn ($request) => $request->method() === 'DELETE' && $request->hasHeader('If-Match', '"4"'));
        Http::assertSent(fn ($request) => $request->method() === 'POST' && str_ends_with($request->url(), '/restore') && $request->hasHeader('If-Match', '"4"'));
    }

    private function siteForm(array $override = []): string
    {
        return json_encode($this->formFor('Pages/Sites/Index.vue', $override + [
            'name' => 'lab-b', 'description' => 'Segundo', 'cidrs' => "192.0.2.0/24\n198.51.100.0/24, 203.0.113.0/24", 'revision' => 2, 'idempotency_key' => 'site-key-0001',
        ]), JSON_THROW_ON_ERROR);
    }

    public function test_the_real_site_create_body_splits_the_networks_into_a_list(): void
    {
        Http::fake(['*/sites' => Http::response(['id' => 's1'], 201)]);

        $body = $this->vueBody('siteForm.ts', "(m) => m.sitePayload({$this->siteForm()})");
        $this->sendRaw('POST', '/organizations/org-1/sites', $body)->assertRedirect('/organizations/org-1/sites')->assertSessionHasNoErrors();

        Http::assertSent(fn ($request) => $request->data() === ['name' => 'lab-b', 'description' => 'Segundo', 'cidrs' => ['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24']]);
    }

    public function test_the_real_site_edit_body_with_no_networks_and_no_description_clears_both(): void
    {
        Http::fake(['*/sites/s1' => Http::response(['id' => 's1', 'revision' => 3])]);

        $body = $this->vueBody('siteForm.ts', "(m) => m.sitePayload({$this->siteForm(['cidrs' => '  ', 'description' => ''])})");
        $this->sendRaw('PATCH', '/organizations/org-1/sites/s1', $body)->assertRedirect()->assertSessionHasNoErrors();

        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->hasHeader('If-Match', '"2"')
            && $request->data() === ['name' => 'lab-b', 'cidrs' => [], 'clear_fields' => ['description']]);
    }

    public function test_the_server_token_never_reaches_the_new_pages(): void
    {
        $page = ['data' => [], 'next_cursor' => null];
        Http::fake([
            '*auth/me' => Http::response(['id' => 'u', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => true]),
            '*assets/asset-1' => Http::response(['id' => 'asset-1', 'hostname' => 'h', 'display_name' => 'h', 'status' => 'active', 'observed_status' => 'unknown', 'tags' => [], 'custom_fields' => (object) [], 'revision' => 1]),
            '*' => Http::response($page),
        ]);

        foreach (['/organizations/org-1/assets/asset-1', '/organizations/org-1/sites', '/organizations/org-1/assets?deleted=only'] as $uri) {
            $html = $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get($uri);
            $html->assertSuccessful();
            $this->assertStringNotContainsString(self::TOKEN, (string) $html->getContent(), $uri);
        }
    }

    public function test_the_site_delete_form_has_the_keys_the_php_validates(): void
    {
        $this->assertSame(['revision', 'idempotency_key'], $this->vueFormKeys('Pages/Sites/Index.vue', 1));
    }
}

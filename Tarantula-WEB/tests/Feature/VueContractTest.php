<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Contrato Vue -> PHP (M10). Cada caso envia o payload EXATAMENTE como o componente Vue o monta, como o Inertia o
 * envia (JSON, cabeçalho X-Inertia), e exige que o PHP o aceite e o repasse ao SERVER. Os campos foram extraídos
 * de resources/js; `vueFormKeys` compara as chaves com o `useForm` real do componente, então mudar o formulário sem
 * mudar o teste (ou o contrato com o PHP) quebra aqui, não só no navegador.
 */
class VueContractTest extends TestCase
{
    private const TOKEN = 'vue-contract-token-0123456789abcdef0123456789abcdef0123456789abcdef01';

    private function inertia(string $method, string $uri, array $payload)
    {
        return $this->withSession(['server_token' => self::TOKEN])
            ->json($method, $uri, $payload, ['X-Inertia' => 'true', 'X-Requested-With' => 'XMLHttpRequest', 'Accept' => 'text/html, application/xhtml+xml']);
    }

    /** Chaves do N-ésimo `useForm({...})` do componente (primeiro nível). */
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
            $char = $source[$i];
            $depth += match ($char) {
                '{', '(', '[' => 1, '}', ')', ']' => -1, default => 0
            };
            if ($depth > 0) {
                $body .= $char;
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
        sort($keys);

        return $keys;
    }

    private function assertSameKeysAsVue(array $payload, string $file, int $nth = 0): void
    {
        $expected = $this->vueFormKeys($file, $nth);
        $actual = array_keys($payload);
        sort($actual);
        $this->assertSame($expected, $actual, "O payload do teste diverge do useForm de $file");
    }

    public function test_new_account_sends_password_confirmation_and_is_accepted(): void
    {
        Http::fake(['*/api/v1/users' => Http::response(['id' => 'u1'], 201)]);
        // Users/Index.vue: useForm + post('/users') sem transform (A1).
        $payload = [
            'username' => 'qa-operador', 'email' => '', 'display_name' => 'QA Operador',
            'password' => 'uma frase-senha bem longa', 'password_confirmation' => 'uma frase-senha bem longa',
            'totp_secret_base32' => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 'totp_code' => '123456',
            'is_global_administrator' => false, 'idempotency_key' => '6f1c1c5e-0000-4000-8000-000000000001',
        ];
        $this->assertSameKeysAsVue($payload, 'Pages/Users/Index.vue');
        // O PHP exige `confirmed`: nenhum transform pode tirar password_confirmation do que createUser() envia.
        preg_match('/function createUser\(\).*?\R}/s', (string) file_get_contents(resource_path('js/Pages/Users/Index.vue')), $createUser);
        $this->assertNotEmpty($createUser);
        $this->assertStringNotContainsString('transform(', $createUser[0]);

        $this->inertia('POST', '/users', $payload)->assertRedirect('/users')->assertSessionHas('success');

        Http::assertSent(fn ($request) => $request->url() === 'http://127.0.0.1:8080/api/v1/users'
            && $request->hasHeader('Idempotency-Key', $payload['idempotency_key'])
            && $request['username'] === 'qa-operador'
            && $request['email'] === null
            && ! isset($request['password_confirmation']));
    }

    public function test_new_account_without_matching_confirmation_is_rejected_before_reaching_the_server(): void
    {
        Http::fake();

        $this->inertia('POST', '/users', [
            'username' => 'qa-operador', 'email' => '', 'display_name' => 'QA', 'password' => 'uma frase-senha bem longa',
            'password_confirmation' => 'outra frase', 'totp_secret_base32' => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567',
            'totp_code' => '123456', 'is_global_administrator' => false, 'idempotency_key' => 'k-1-idem-001',
        ])->assertSessionHasErrors('password');

        Http::assertNothingSent();
    }

    public function test_create_asset_accepts_tags_list_and_custom_fields_object_as_the_vue_sends_them(): void
    {
        Http::fake(['*/assets' => Http::response(['id' => 'a1'], 201)]);
        // W2AssetFormDialog.vue: submit() troca tags por array e custom_fields por objeto (A2); revision vai junto, mesmo na criação.
        // O corpo exato produzido pelo Vue é exercitado em W2VueContractTest; aqui, o formato que o PHP aceita.
        $payload = [
            'hostname' => 'qa-sw-01.example.net', 'display_name' => 'QA Switch', 'management_ip' => '192.0.2.10', 'management_port' => '',
            'vendor' => 'Example', 'platform' => '', 'model' => 'S-1', 'serial_number' => '', 'os_version' => '',
            'site_id' => 'site-lab', 'rack' => '', 'tenant' => '', 'asset_role' => '', 'environment' => 'test', 'criticality' => '',
            'status' => 'planned', 'tags' => ['lab', 'qa'], 'custom_fields' => (object) ['sala' => 'A1', 'extra' => (object) []],
            'revision' => 1, 'idempotency_key' => '6f1c1c5e-0000-4000-8000-000000000002',
        ];
        $this->assertSameKeysAsVue($payload, 'Components/W2AssetFormDialog.vue');

        $this->inertia('POST', '/organizations/org-1/assets', $payload)->assertRedirect('/organizations/org-1/assets');

        Http::assertSent(function ($request) {
            // O objeto vazio aninhado continua objeto no JSON enviado ao SERVER.
            return $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1/assets'
                && $request['tags'] === ['lab', 'qa']
                && str_contains($request->body(), '"custom_fields":{"sala":"A1","extra":{}}')
                && $request['site_id'] === 'site-lab'
                && ! array_key_exists('clear_fields', $request->data()); // AssetInput não tem clear_fields; só o PATCH
        });
    }

    public function test_create_asset_with_no_custom_fields_sends_an_empty_object_not_a_list(): void
    {
        Http::fake(['*/assets' => Http::response(['id' => 'a1'], 201)]);

        $this->inertia('POST', '/organizations/org-1/assets', [
            'hostname' => 'qa-sw-02', 'display_name' => '', 'management_ip' => '', 'vendor' => '', 'platform' => '', 'model' => '',
            'serial_number' => '', 'os_version' => '', 'site_id' => '', 'rack' => '', 'tenant' => '', 'asset_role' => '',
            'environment' => '', 'criticality' => '', 'status' => 'planned', 'tags' => [], 'custom_fields' => (object) [],
            'revision' => 1, 'idempotency_key' => 'k-asset-2',
        ])->assertRedirect();

        Http::assertSent(fn ($request) => str_contains($request->body(), '"custom_fields":{}') && str_contains($request->body(), '"tags":[]'));
    }

    public function test_custom_fields_that_are_a_list_are_rejected_with_a_field_error(): void
    {
        Http::fake();

        $this->inertia('POST', '/organizations/org-1/assets', [
            'hostname' => 'qa-sw-03', 'status' => 'planned', 'tags' => [], 'custom_fields' => [1, 2], 'idempotency_key' => 'k-asset-3',
        ])->assertSessionHasErrors('custom_fields');

        Http::assertNothingSent();
    }

    public function test_edit_asset_sends_revision_as_if_match(): void
    {
        Http::fake(['*/assets/asset-1' => Http::response(['id' => 'asset-1', 'revision' => 3])]);

        $this->inertia('PATCH', '/organizations/org-1/assets/asset-1', [
            'hostname' => 'qa-sw-01', 'display_name' => 'QA', 'management_ip' => '192.0.2.10', 'vendor' => '', 'platform' => '',
            'model' => '', 'serial_number' => '', 'os_version' => '', 'site_id' => '', 'rack' => '', 'tenant' => '', 'asset_role' => '',
            'environment' => '', 'criticality' => '', 'status' => 'active', 'tags' => ['a'], 'custom_fields' => (object) ['k-idem-001' => 'v'],
            'revision' => 2, 'idempotency_key' => 'k-asset-edit',
        ])->assertRedirect('/organizations/org-1/assets');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->hasHeader('If-Match', '"2"'));
    }

    /** Achado no navegador: {} aninhado em custom_fields voltava como [] e salvar a edição trocava objeto por lista. */
    public function test_nested_empty_objects_in_custom_fields_reach_the_screen_as_objects(): void
    {
        $this->withoutVite();
        Http::fake([
            '*auth/me' => Http::response(['id' => 'u', 'username' => 'op', 'display_name' => 'Op', 'is_global_administrator' => false]),
            '*organizations/org-1/sites*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*assets*' => Http::response('{"data":[{"id":"a1","hostname":"h","status":"active","observed_status":"unknown","revision":1,"tags":[],"custom_fields":{"sala":"A1","vazio":{}}},{"id":"a2","hostname":"h2","status":"active","observed_status":"unknown","revision":1,"tags":[],"custom_fields":{}}],"next_cursor":null}', 200, ['Content-Type' => 'application/json']),
        ]);

        $html = html_entity_decode((string) $this->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/assets')->getContent());

        $this->assertStringContainsString('"custom_fields":{"sala":"A1","vazio":{}}', $html);
        $this->assertStringContainsString('"custom_fields":{}', $html);
    }

    public function test_stale_asset_revision_is_reported_under_the_revision_key_so_the_screen_reloads_the_record(): void
    {
        Http::fake(['*/assets/asset-1' => Http::response(['code' => 'revision_conflict'], 412)]);

        $this->inertia('PATCH', '/organizations/org-1/assets/asset-1', [
            'hostname' => 'qa-sw-01', 'status' => 'active', 'tags' => [], 'custom_fields' => (object) [], 'revision' => 1, 'idempotency_key' => 'k-idem-001',
        ])->assertSessionHasErrors('revision');
    }

    public function test_status_schedule_create_edit_and_revoke_payloads(): void
    {
        Http::fake(['*status-schedules*' => Http::response(['schedule_id' => 's1', 'revision' => 1], 201)]);
        // StatusSchedules/Index.vue: submit() monta este payload explícito (datas em segundos Unix).
        $payload = [
            'agent_instance_id' => str_repeat('a', 32), 'asset_id' => 'asset-1', 'port' => 22, 'interval_seconds' => 300,
            'next_due_at_unix_seconds' => 1_800_000_100, 'expires_at_unix_seconds' => 1_800_003_700, 'timeout_millis' => 1500,
            'revision' => 1, 'idempotency_key' => '6f1c1c5e-0000-4000-8000-000000000003',
        ];
        // Só o corpo de submit() vale: o tipo `Schedule` e outros trechos do arquivo também têm `revision:`.
        $submit = $this->vueFunction('Pages/StatusSchedules/Index.vue', 'submit');
        foreach (array_keys($payload) as $key) {
            // A chave de idempotência entra no payload por atribuição (`payload.idempotency_key = await idempotencyKey(...)`);
            // "idempotency_key:" aparece também na desestruturação, então só o `:` não prova nada.
            $needle = $key === 'idempotency_key' ? 'payload.idempotency_key = await idempotencyKey(' : $key.':';
            $this->assertStringContainsString($needle, $submit, "StatusSchedules/Index.vue submit() não monta mais `$key`");
        }

        $this->inertia('POST', '/organizations/org-1/status-schedules', $payload)->assertRedirect('/organizations/org-1/status-schedules');
        $this->inertia('PATCH', '/organizations/org-1/status-schedules/s1', ['revision' => 4] + $payload)->assertRedirect();
        $this->inertia('DELETE', '/organizations/org-1/status-schedules/s1', ['revision' => 4, 'idempotency_key' => 'k-revoke'])->assertRedirect();

        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->hasHeader('If-Match', '"4"') && $request['port'] === 22);
        Http::assertSent(fn ($request) => $request->method() === 'DELETE' && $request->hasHeader('If-Match', '"4"'));
    }

    public function test_organization_create_and_suspend_payloads(): void
    {
        Http::fake(['*/api/v1/organizations*' => Http::response(['id' => 'o1', 'name' => 'qa-org', 'status' => 'active', 'revision' => 1], 201)]);
        $create = ['name' => 'qa-org', 'idempotency_key' => '6f1c1c5e-0000-4000-8000-000000000004'];
        $this->assertSameKeysAsVue($create, 'Components/OrganizationsPanel.vue');

        $this->inertia('POST', '/organizations', $create)->assertRedirect()->assertSessionHas('success');
        // OrganizationsPanel.vue: changeStatus() -> router.patch({ status, revision, idempotency_key })
        $this->inertia('PATCH', '/organizations/o1', ['status' => 'suspended', 'revision' => 1, 'idempotency_key' => 'k-susp-idem-001'])
            ->assertRedirect()->assertSessionHas('success');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->hasHeader('If-Match', '"1"') && $request['status'] === 'suspended');
    }

    public function test_user_status_change_payload(): void
    {
        Http::fake(['*/api/v1/users/u1' => Http::response(['id' => 'u1', 'status' => 'suspended', 'revision' => 2])]);

        // Users/Index.vue: changeStatus() -> router.patch(`/users/${id}`, { status, revision, idempotency_key })
        $this->inertia('PATCH', '/users/u1', ['status' => 'suspended', 'revision' => 1, 'idempotency_key' => 'k-user-idem-001'])->assertRedirect('/users');
    }

    public function test_member_create_and_role_change_payloads(): void
    {
        Http::fake(['*/memberships*' => Http::response(['user_id' => 'u2', 'role' => 'reader', 'status' => 'active', 'revision' => 1], 201)]);
        $create = ['username' => 'qa-leitor', 'role' => 'reader', 'idempotency_key' => '6f1c1c5e-0000-4000-8000-000000000005'];
        $this->assertSameKeysAsVue($create, 'Pages/Organizations/Members.vue', 0);
        $update = ['role' => 'operator', 'status' => 'active', 'revision' => 1, 'idempotency_key' => '6f1c1c5e-0000-4000-8000-000000000006'];
        $this->assertSameKeysAsVue($update, 'Pages/Organizations/Members.vue', 1);

        $this->inertia('POST', '/organizations/org-1/members', $create)->assertRedirect('/organizations/org-1/members');
        $this->inertia('PATCH', '/organizations/org-1/members/u2', $update)->assertRedirect('/organizations/org-1/members');
    }

    public function test_agent_enrollment_grant_payload(): void
    {
        Http::fake(['*/agent-enrollment-grants' => Http::response(['grant_id' => str_repeat('a', 32), 'enrollment_token' => 'TARENR_'.str_repeat('b', 64)], 201)]);
        $payload = ['expires_in_seconds' => 1800, 'idempotency_key' => '6f1c1c5e-0000-4000-8000-000000000007'];
        $this->assertSameKeysAsVue($payload, 'Pages/AgentEnrollment/Index.vue');

        $this->inertia('POST', '/organizations/org-1/agent-enrollment-grants', $payload)
            ->assertRedirect('/organizations/org-1/agent-enrollment-grants');
    }

    public function test_password_change_and_totp_rotation_payloads(): void
    {
        Http::fake(['*' => Http::response([], 204)]);
        $password = ['current_password' => 'senha atual muito longa', 'new_password' => 'nova frase-senha bem longa', 'new_password_confirmation' => 'nova frase-senha bem longa', 'totp' => '123456'];
        $this->assertSameKeysAsVue($password, 'Pages/Settings/Security.vue', 0);
        $rotation = ['current_password' => 'senha atual muito longa', 'current_totp' => '123456', 'new_secret_base32' => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 'new_totp' => '654321'];
        $this->assertSameKeysAsVue($rotation, 'Pages/Settings/Security.vue', 1);

        $this->inertia('POST', '/account/password', $password)->assertRedirect('/login');
        $this->inertia('POST', '/account/totp', $rotation)->assertRedirect('/login');
    }

    public function test_general_settings_payload_with_clearing_the_public_url(): void
    {
        Http::fake(['*/api/v1/instance' => Http::response(['instance_name' => 'NOC', 'revision' => 4, 'timezone' => 'UTC', 'locale' => 'pt-BR', 'updated_at_unix_seconds' => 1])]);
        // General.vue envia só o que mudou (+ revision e idempotency_key): aqui, o nome e a limpeza da URL pública.
        $payload = ['revision' => 3, 'idempotency_key' => '6f1c1c5e-0000-4000-8000-000000000008', 'instance_name' => 'NOC', 'public_url' => ''];
        // submit() monta revision e idempotency_key; os campos de dados saem da lista `changes` (só o que mudou).
        $submit = $this->vueFunction('Pages/Settings/General.vue', 'submit');
        foreach (['revision', 'idempotency_key'] as $key) {
            $this->assertStringContainsString($key.':', $submit, "General.vue submit() não monta mais `$key`");
        }
        $source = (string) file_get_contents(resource_path('js/Pages/Settings/General.vue'));
        foreach (['instance_name', 'public_url'] as $key) {
            $this->assertStringContainsString("'$key'", $source, "General.vue não oferece mais `$key`");
        }

        $this->inertia('PATCH', '/settings/general', $payload)->assertRedirect('/settings/general');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->hasHeader('If-Match', '"3"')
            && $request['instance_name'] === 'NOC' && $request['clear_fields'] === ['public_url'] && ! isset($request['public_url']));
    }

    public function test_public_url_hint_says_it_is_the_origin_the_terminal_websocket_accepts(): void
    {
        // A URL pública NÃO é informativa: o SERVER compara o `Origin` do WebSocket do terminal com ela (07-T17). Em branco ou diferente
        // do endereço que o navegador usa, o terminal responde 403 origin_not_allowed; o texto de ajuda tem de dizer isso.
        $source = (string) file_get_contents(resource_path('js/Pages/Settings/General.vue'));
        preg_match('/<p id="instance-url-hint"[^>]*>(.*?)<\/p>/s', $source, $hint);
        $this->assertNotEmpty($hint, 'General.vue perdeu a dica da URL pública (instance-url-hint)');

        $this->assertStringNotContainsString('Informativa', $hint[1]);
        foreach (['endereço que o navegador usa', 'terminal remoto', 'origin_not_allowed'] as $needle) {
            $this->assertStringContainsStringIgnoringCase($needle, $hint[1], "a dica da URL pública não menciona `$needle`");
        }
    }

    public function test_password_check_installation_and_organization_payloads(): void
    {
        Http::fake(['*' => Http::response(['organization_id' => 'org-1', 'enabled' => true, 'revision' => 2, 'updated_at_unix_seconds' => 1])]);
        // PasswordCheckSettingsForm.vue: os campos (endpoint, timeout_ms) entram no useForm por `...initial()`; submit() envia só o que mudou.
        $this->assertSame(['idempotency_key', 'revision'], $this->vueFormKeys('Components/PasswordCheckSettingsForm.vue'));
        $initial = (string) file_get_contents(resource_path('js/Components/PasswordCheckSettingsForm.vue'));
        $this->assertStringContainsString('endpoint: settings?.endpoint', $initial);
        $this->assertStringContainsString('timeout_ms: settings?.timeout_ms', $initial);
        $this->inertia('PATCH', '/settings/security/password-check', ['revision' => 1, 'idempotency_key' => '6f1c1c5e-0000-4000-8000-000000000009', 'endpoint' => null, 'timeout_ms' => 2500])
            ->assertRedirect('/settings/security')->assertSessionHasNoErrors();
        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && str_ends_with($request->url(), '/api/v1/password-check')
            && $request->hasHeader('If-Match', '"1"') && $request->data() === ['endpoint' => null, 'timeout_ms' => 2500]);

        // PasswordCheckPanel.vue: router.patch com enabled, revision e idempotency_key (ver VueConversionsTest).
        $this->inertia('PATCH', '/organizations/org-1/password-check', ['enabled' => true, 'revision' => 1, 'idempotency_key' => '6f1c1c5e-0000-4000-8000-00000000000a'])
            ->assertRedirect('/settings/organizations')->assertSessionHasNoErrors();
        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && str_ends_with($request->url(), '/api/v1/organizations/org-1/password-check')
            && $request->hasHeader('If-Match', '"1"') && $request->data() === ['enabled' => true]);
    }

    public function test_login_payload(): void
    {
        Http::fake(['*/auth/login' => Http::response(['token' => self::TOKEN])]);
        $payload = ['username' => 'qa-admin', 'password' => 'uma frase-senha bem longa', 'totp' => '123456'];
        $this->assertSameKeysAsVue($payload, 'Pages/Auth/Login.vue');

        $this->json('POST', '/login', $payload, ['X-Inertia' => 'true', 'Accept' => 'text/html, application/xhtml+xml'])
            ->assertRedirect('/')->assertSessionHas('server_token', self::TOKEN);
    }

    /** O token Bearer do SERVER vive só na sessão do servidor PHP: nunca em props, HTML, JSON do Inertia ou flash. */
    #[DataProvider('pages')]
    public function test_server_token_never_reaches_props_html_or_flash(string $uri): void
    {
        $user = ['id' => 'u1', 'username' => 'qa-admin', 'display_name' => 'QA Admin', 'is_global_administrator' => true];
        $page = ['data' => [['id' => 'org-1', 'name' => 'Org', 'status' => 'active', 'revision' => 1]], 'next_cursor' => null];
        Http::fake([
            '*auth/me' => Http::response($user),
            '*api/v1/instance' => Http::response(['instance_name' => 'NOC', 'timezone' => 'UTC', 'locale' => 'pt-BR', 'revision' => 1, 'updated_at_unix_seconds' => 1]),
            '*' => Http::response($page),
        ]);
        $this->withoutVite();

        $html = $this->withSession(['server_token' => self::TOKEN, 'server_user' => $user, 'success' => 'ok'])->get($uri);
        $html->assertSuccessful();
        $this->assertStringNotContainsString(self::TOKEN, (string) $html->getContent());

        $json = $this->withSession(['server_token' => self::TOKEN])->get($uri, ['X-Inertia' => 'true', 'X-Inertia-Version' => '']);
        $this->assertStringNotContainsString(self::TOKEN, (string) $json->getContent());

        foreach (session()->all() as $key => $value) {
            if (! in_array($key, ['server_token', '_token'], true)) {
                $this->assertStringNotContainsString(self::TOKEN, json_encode($value), "A sessão `$key` carrega o token");
            }
        }
    }

    public static function pages(): array
    {
        return array_map(fn (string $uri) => [$uri], [
            '/', '/users', '/organizations', '/settings/general', '/settings/security', '/settings/organizations',
            '/organizations/org-1/assets', '/organizations/org-1/members', '/organizations/org-1/status-schedules',
            '/organizations/org-1/agent-enrollment-grants',
        ]);
    }
}

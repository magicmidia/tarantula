<?php

namespace Tests\Feature;

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Tests\Concerns\ReadsVueForms;
use Tests\TestCase;

/**
 * Contrato Vue -> PHP das contas de serviço (06-T10; técnica de AccessVueContractTest): o corpo que cada diálogo REALMENTE envia é aceito pelo
 * PHP e chega ao SERVER como o SERVER espera, e o código Vue do segredo cumpre o que o contrato promete (o valor só vem do flash, vive no
 * componente e é descartado ao fechar; nenhum storage, histórico, URL ou prop o guarda).
 */
class ServiceAccountVueContractTest extends TestCase
{
    use ReadsVueForms;

    private const TOKEN = 'service-contract-token-0123456789abcdef0123456789abcdef0123456789';

    private const DIR = 'Pages/ServiceAccounts/';

    private function send(string $method, string $uri, array $payload)
    {
        return $this->inertiaRequest($method, $uri, $payload, self::TOKEN);
    }

    /** @return list<string> */
    private function files(): array
    {
        return array_merge(glob(resource_path('js/'.self::DIR.'*.vue')), [resource_path('js/lib/serviceAccounts.ts')]);
    }

    public function test_the_create_dialog_sends_the_body_the_php_validates_and_the_server_expects(): void
    {
        $file = self::DIR.'CreateDialog.vue';
        $this->assertSame(['description', 'idempotency_key', 'name', 'role', 'scopes'], $this->vueFormKeys($file));
        $submit = $this->vueFunction($file, 'submit');
        foreach (['name: form.name.trim()', 'description: form.description.trim()', 'role: form.role', 'scopes: [...form.scopes].sort()', 'form.transform(() => ({ ...content, idempotency_key: key }))',
            '/service-accounts`', 'await idempotencyKey(\'service-account:new\', content)', 'forgetIdempotencyKey(\'service-account:new\')'] as $needle) {
            $this->assertStringContainsString($needle, $submit, "CreateDialog submit() não monta mais `$needle`");
        }

        Http::fake(['*' => Http::response(['id' => 'acc-1'], 201)]);
        // Descrição vazia: o Laravel a transforma em null, que o SERVER aceita (ServiceAccountInput.description é nullable).
        $this->send('POST', '/organizations/org-1/service-accounts', ['name' => 'Sentinela', 'description' => '', 'role' => 'reader', 'scopes' => ['sentinel.a', 'sentinel.b'], 'idempotency_key' => '6f1c1c5e-0000-4000-8000-0000000000d1'])
            ->assertRedirect('/organizations/org-1/service-accounts?account=acc-1')->assertSessionHasNoErrors();

        Http::assertSent(fn (Request $r) => $r->method() === 'POST' && str_ends_with($r->url(), '/service-accounts') && $r->data() === ['name' => 'Sentinela', 'description' => null, 'role' => 'reader', 'scopes' => ['sentinel.a', 'sentinel.b']]
            && $r->hasHeader('Idempotency-Key', '6f1c1c5e-0000-4000-8000-0000000000d1'));
    }

    public function test_the_action_dialog_sends_each_action_to_the_route_and_body_the_php_accepts(): void
    {
        $file = self::DIR.'ActionDialog.vue';
        $this->assertSame(['days', 'idempotency_key', 'label', 'scopes', 'totp_code'], $this->vueFormKeys($file));
        $submit = $this->vueFunction($file, 'submit');
        foreach ([
            'url = `${base}/tokens`', 'content = { label: form.label.trim() || null, expires_in_seconds: seconds }', 'url = `${base}/adopt`', 'content = { revision }',
            "method = 'patch'", 'content = { revision, scopes: [...form.scopes].sort() }', "method = 'delete'", 'url = `${base}/tokens/${encodeURIComponent(props.token.id)}`',
            '...(needsTotp.value ? { totp_code: form.totp_code } : {})', '...(key ? { idempotency_key: key } : {})', "onFinish: () => form.reset('totp_code')", 'forgetIdempotencyKey(scope)',
        ] as $needle) {
            $this->assertStringContainsString($needle, $submit, "ActionDialog submit() não monta mais `$needle`");
        }
        // O código TOTP nunca entra no conteúdo que deriva a chave de idempotência (o SERVER não o conta no fingerprint).
        $this->assertStringNotContainsString('totp_code', substr($submit, 0, (int) strpos($submit, 'const scope =')));

        Http::fake(['*' => Http::response(['id' => 'acc-1'])]);
        $acc = '/organizations/org-1/service-accounts/acc-1';
        // Emitir com os campos vazios: label e validade ausentes (o SERVER aplica o padrão dele).
        $this->send('POST', "$acc/tokens", ['label' => null, 'expires_in_seconds' => null, 'totp_code' => '123456', 'idempotency_key' => '6f1c1c5e-0000-4000-8000-0000000000d2'])->assertSessionHasNoErrors();
        $this->send('POST', "$acc/adopt", ['revision' => 5, 'totp_code' => '123456', 'idempotency_key' => '6f1c1c5e-0000-4000-8000-0000000000d3'])->assertSessionHasNoErrors();
        $this->send('PATCH', $acc, ['revision' => 5, 'scopes' => ['sentinel.a'], 'idempotency_key' => '6f1c1c5e-0000-4000-8000-0000000000d4'])->assertSessionHasNoErrors();
        $this->send('DELETE', $acc, ['revision' => 5])->assertSessionHasNoErrors();
        $this->send('DELETE', "$acc/tokens/tok-1", [])->assertSessionHasNoErrors();

        Http::assertSent(fn (Request $r) => $r->method() === 'POST' && str_ends_with($r->url(), '/tokens') && $r->data() === ['totp_code' => '123456']);
        Http::assertSent(fn (Request $r) => $r->method() === 'POST' && str_ends_with($r->url(), '/adopt') && $r->data() === ['totp_code' => '123456'] && $r->hasHeader('If-Match', '"5"'));
        Http::assertSent(fn (Request $r) => $r->method() === 'PATCH' && $r->data() === ['scopes' => ['sentinel.a']] && $r->hasHeader('If-Match', '"5"'));
        Http::assertSent(fn (Request $r) => $r->method() === 'DELETE' && str_ends_with($r->url(), 'acc-1') && $r->hasHeader('If-Match', '"5"'));
        Http::assertSent(fn (Request $r) => $r->method() === 'DELETE' && str_ends_with($r->url(), '/tokens/tok-1'));
    }

    public function test_the_routes_the_screens_call_exist(): void
    {
        $this->assertSame('/organizations/org-1/service-accounts', route('organizations.service-accounts.index', 'org-1', absolute: false));
        $this->assertSame('/organizations/org-1/service-accounts', route('organizations.service-accounts.store', 'org-1', absolute: false));
        $this->assertSame('/organizations/org-1/service-accounts/a1/tokens/t1', route('organizations.service-accounts.tokens.destroy', ['org-1', 'a1', 't1'], absolute: false));
        $index = (string) file_get_contents(resource_path('js/'.self::DIR.'Index.vue'));
        $this->assertStringContainsString('`/organizations/${encodeURIComponent(props.organizationId)}/service-accounts`', $index);
        // A navegação de Configurações leva à tela.
        $layout = (string) file_get_contents(resource_path('js/Components/SettingsLayout.vue'));
        $this->assertStringContainsString("key: 'service-accounts'", $layout);
        $this->assertStringContainsString('/service-accounts`', $layout);
    }

    public function test_the_secret_lives_only_in_the_dialog_and_is_dropped_on_close(): void
    {
        $index = (string) file_get_contents(resource_path('js/'.self::DIR.'Index.vue'));
        $secretDialog = (string) file_get_contents(resource_path('js/'.self::DIR.'SecretDialog.vue'));

        // Origem única: o flash desta visita; nunca uma prop da página.
        $this->assertStringContainsString('page.flash.issuedServiceToken', $index);
        $this->assertDoesNotMatchRegularExpression('/defineProps<\{[^}]*issuedServiceToken/s', $index);
        // Ao fechar, o valor some do componente e do flash em memória.
        $close = $this->vueFunction(self::DIR.'Index.vue', 'closeSecret');
        $this->assertStringContainsString('secret.value = null', $close);
        $this->assertStringContainsString("router.flash('issuedServiceToken', null)", $close);
        // O diálogo recebe o valor só por prop e não o repassa a ninguém; fechar sem copiar pede confirmação.
        $this->assertStringContainsString('defineProps<{ token: string }>', $secretDialog);
        $this->assertStringContainsString('window.confirm(', $secretDialog);
        $this->assertSame(1, substr_count($index, 'issuedServiceToken') - substr_count($index, "'issuedServiceToken', null"), 'o valor do flash só é lido num lugar');
    }

    public function test_no_screen_file_keeps_a_secret_in_browser_storage_history_or_the_url(): void
    {
        foreach ($this->files() as $file) {
            $source = (string) file_get_contents($file);
            foreach (['localStorage', 'sessionStorage', 'indexedDB', 'history.', 'pushState', 'replaceState', 'document.cookie', 'console.', 'location.href', 'location.search', 'URLSearchParams(window'] as $needle) {
                $this->assertStringNotContainsString($needle, $source, basename($file)." usa `$needle`: o segredo não pode sair da memória do componente");
            }
        }
    }

    public function test_no_mockup_data_in_the_screens_of_this_track(): void
    {
        foreach ($this->files() as $file) {
            foreach (['core-sw-01', 'acc-sw-17', 'Ana Souza', 'worker-01', 'v0.0.8', 'netops', 'HashiCorp Vault', 'Backup noturno'] as $literal) {
                $this->assertStringNotContainsString($literal, (string) file_get_contents($file), basename($file));
            }
        }
    }
}

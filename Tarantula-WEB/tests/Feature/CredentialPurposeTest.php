<?php

namespace Tests\Feature;

use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * Finalidade do perfil de credencial (03-T17 A2, 03-T20): `asset` (padrão) ou `git_export`, fixa na criação. A WEB envia a finalidade
 * escolhida, nunca a muda numa edição e nunca oferece um perfil de exportação Git para vincular a dispositivo (o SERVER também recusa,
 * `purpose_not_allowed`: aqui se prova que a tela nem o oferece). ServerApi falso por chamada.
 */
class CredentialPurposeTest extends TestCase
{
    private const TOKEN = 'purpose-token-0123456789abcdef0123456789abcdef0123456789abcdef0123456';

    private const BASE = 'http://127.0.0.1:8080/api/v1/organizations/org-1';

    private function credential(array $override = []): array
    {
        return $override + ['id' => 'cred-a', 'organization_id' => 'org-1', 'name' => 'ssh-core', 'type' => 'ssh_password', 'purpose' => 'asset', 'description' => null, 'username' => 'netops',
            'expires_at_unix_seconds' => null, 'state' => 'active', 'revision' => 2, 'secret_revision' => 1, 'created_at_unix_seconds' => 1_777_000_000, 'updated_at_unix_seconds' => 1_777_000_100];
    }

    private function fake(array $stubs): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake($stubs);
    }

    private function inertia(string $method, string $uri, array $payload)
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN])->json($method, $uri, $payload, ['X-Inertia' => 'true', 'X-Requested-With' => 'XMLHttpRequest', 'Accept' => 'text/html, application/xhtml+xml']);
    }

    private function sentBody(string $method, string $suffix): array
    {
        $found = Http::recorded(fn (Request $request) => $request->method() === $method && str_ends_with($request->url(), $suffix))->last();
        $this->assertNotNull($found, "$method $suffix não enviado");

        return $found[0]->data();
    }

    private function page(array $data)
    {
        return Http::response(['data' => $data, 'next_cursor' => null]);
    }

    public function test_the_list_carries_the_purpose_of_each_profile(): void
    {
        $this->fake(['*/organizations/org-1/credentials*' => $this->page([$this->credential(), $this->credential(['id' => 'cred-g', 'name' => 'repo-key', 'type' => 'ssh_key', 'purpose' => 'git_export'])])]);

        $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/credentials')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('credentials.0.purpose', 'asset')->where('credentials.1.purpose', 'git_export'));
    }

    public function test_create_sends_the_chosen_purpose_and_defaults_to_asset(): void
    {
        $this->fake(['*/organizations/org-1/credentials' => Http::response($this->credential(['purpose' => 'git_export', 'type' => 'https_token']), 201)]);
        $secret = ['token' => 'tok-123'];

        $this->inertia('POST', '/organizations/org-1/credentials', ['name' => 'repo', 'type' => 'https_token', 'purpose' => 'git_export', 'secret' => $secret, 'idempotency_key' => 'purpose-key-0001'])->assertRedirect();
        $this->assertSame('git_export', $this->sentBody('POST', '/organizations/org-1/credentials')['purpose']);

        $this->inertia('POST', '/organizations/org-1/credentials', ['name' => 'ssh', 'type' => 'ssh_password', 'secret' => ['password' => 'x'], 'idempotency_key' => 'purpose-key-0002'])->assertRedirect();
        $this->assertSame('asset', $this->sentBody('POST', '/organizations/org-1/credentials')['purpose']);
    }

    public function test_a_purpose_outside_the_api_list_never_reaches_the_server(): void
    {
        $this->fake(['*' => Http::response([], 201)]);

        $this->inertia('POST', '/organizations/org-1/credentials', ['name' => 'x', 'type' => 'ssh_key', 'purpose' => 'qualquer', 'secret' => ['private_key' => 'k'], 'idempotency_key' => 'purpose-key-0003'])
            ->assertRedirect()->assertSessionHasErrors('purpose');
        Http::assertNothingSent();
    }

    public function test_the_server_refusing_a_purpose_is_shown_on_the_purpose_field(): void
    {
        $this->fake(['*/organizations/org-1/credentials' => Http::response(['code' => 'invalid', 'errors' => ['purpose' => 'invalid_value']], 400)]);

        $this->inertia('POST', '/organizations/org-1/credentials', ['name' => 'x', 'type' => 'ssh_key', 'purpose' => 'git_export', 'secret' => ['private_key' => 'k'], 'idempotency_key' => 'purpose-key-0004'])
            ->assertSessionHasErrors(['purpose' => 'Valor inválido.']);
    }

    public function test_editing_never_sends_the_purpose_even_if_the_client_does(): void
    {
        $this->fake(['*/organizations/org-1/credentials/cred-a' => Http::response($this->credential(['name' => 'novo']))]);

        $this->inertia('PATCH', '/organizations/org-1/credentials/cred-a', ['name' => 'novo', 'purpose' => 'git_export', 'revision' => 2, 'idempotency_key' => 'purpose-key-0005'])->assertRedirect();

        $body = $this->sentBody('PATCH', '/credentials/cred-a');
        $this->assertSame(['name' => 'novo'], $body);
    }

    private function assetLinksStubs(): array
    {
        return [
            '*/organizations/org-1/assets/asset-1/credentials' => Http::response(['data' => []]),
            '*/organizations/org-1/assets/asset-1' => Http::response(['id' => 'asset-1', 'hostname' => 'sw-01', 'display_name' => 'Switch']),
            '*/organizations/org-1/credentials*' => $this->page([
                $this->credential(['id' => 'cred-a', 'name' => 'dispositivo']),
                $this->credential(['id' => 'cred-g', 'name' => 'repo-key', 'type' => 'ssh_key', 'purpose' => 'git_export']),
                // SERVER sem `purpose` (anterior à 0191): vale como de dispositivo (controle positivo).
                array_diff_key($this->credential(['id' => 'cred-old', 'name' => 'antigo']), ['purpose' => 1]),
            ]),
        ];
    }

    public function test_the_asset_links_page_never_offers_a_git_export_profile(): void
    {
        $this->fake($this->assetLinksStubs());

        $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/assets/asset-1/credentials')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('state', 'ready')->has('options', 2)->where('options.0.id', 'cred-a')->where('options.1.id', 'cred-old'));
    }

    public function test_the_device_security_tab_never_offers_a_git_export_profile(): void
    {
        $stubs = $this->assetLinksStubs() + [
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => false]),
            '*/organizations/org-1/memberships*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/sites*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/transport-policy' => Http::response(['organization_id' => 'org-1', 'telnet_enabled' => false, 'revision' => 1]),
            '*/organizations/org-1/assets/asset-1/transport-policy' => Http::response(['organization_id' => 'org-1', 'asset_id' => 'asset-1', 'telnet_enabled' => false, 'organization_telnet_enabled' => false, 'telnet_allowed' => false, 'revision' => 1]),
            '*/organizations/org-1/assets/asset-1/host-keys' => Http::response(['data' => []]),
            '*/organizations/org-1/assets/asset-1/rest-trust' => Http::response([], 404),
        ];
        // O vínculo do ativo e o detalhe vêm antes do curinga do dispositivo nas rotas acima; o detalhe completo é o do ativo.
        $stubs['*/organizations/org-1/assets/asset-1'] = Http::response(['id' => 'asset-1', 'organization_id' => 'org-1', 'hostname' => 'sw-01', 'display_name' => 'Switch', 'management_ip' => null, 'vendor' => null, 'platform' => null, 'model' => null,
            'serial_number' => null, 'os_version' => null, 'site' => null, 'site_id' => null, 'rack' => null, 'tenant' => null, 'asset_role' => null, 'environment' => null, 'criticality' => null,
            'status' => 'active', 'observed_status' => 'unknown', 'tags' => [], 'custom_fields' => (object) [], 'revision' => 1, 'deleted_at_unix_seconds' => null]);
        $this->fake($stubs + ['*/api/v1/*' => Http::response(['data' => [], 'next_cursor' => null])]);

        $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/assets/asset-1?tab=seguranca')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('operations.security.credentials.profiles.state', 'ready')->has('operations.security.credentials.profiles.data', 2)
            ->where('operations.security.credentials.profiles.data.0.id', 'cred-a')->where('operations.security.credentials.profiles.data.1.id', 'cred-old'));
    }
}

<?php

namespace Tests\Feature;

use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * Estado "retido" das versões de configuração (07-T16/07-T17, DEC-027/138): o SERVER informa `protected` em cada versão (lista e detalhe) e
 * a tela mostra o rótulo "Retida" nas duas. A retenção em si não muda aqui. Provas: o valor do SERVER chega às telas sem a WEB inventar
 * nem apagar, e cada tela liga o rótulo a esse valor (e a nada mais).
 */
class RetainedVersionLabelTest extends TestCase
{
    private const TOKEN = 'retained-label-token-0123456789abcdef0123456789abcdef0123456789abcdef';

    private const A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    private const B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

    private function version(string $id, int $sequence, bool $protected, bool $current = false): array
    {
        return ['id' => $id, 'asset_id' => 'asset-1', 'sequence_number' => $sequence, 'observed_at_unix_seconds' => 1760000000 + $sequence, 'created_at_unix_seconds' => 1760000100 + $sequence,
            'previous_version_id' => null, 'current' => $current, 'device_model_sha256' => str_repeat('c', 64), 'sanitized_sha256' => str_repeat('d', 64), 'protected' => $protected];
    }

    private function fakeServer(): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake([
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => false]),
            '*/organizations/org-1/memberships*' => Http::response(['code' => 'forbidden'], 403),
            '*/organizations/org-1/sites*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/assets/asset-1/configuration' => Http::response(['asset_id' => 'asset-1', 'current_version' => ['id' => self::B, 'sequence_number' => 2, 'observed_at_unix_seconds' => 1760000002],
                'versions_count' => 2, 'last_collected_at_unix_seconds' => 1760000002, 'last_attempt' => null, 'last_collection' => null]),
            '*/organizations/org-1/assets/asset-1/versions/'.self::A.'/content*' => Http::response(['version_id' => self::A, 'representation' => 'sanitized', 'sha256' => str_repeat('e', 64), 'size_bytes' => 3, 'text' => "a\n"]),
            '*/organizations/org-1/assets/asset-1/versions/'.self::A => Http::response($this->version(self::A, 1, true)),
            '*/organizations/org-1/assets/asset-1/versions*' => Http::response(['data' => [$this->version(self::B, 2, false, true), $this->version(self::A, 1, true)], 'next_cursor' => null]),
            '*/organizations/org-1/assets/asset-1' => Http::response(['id' => 'asset-1', 'organization_id' => 'org-1', 'hostname' => 'sw-01', 'display_name' => 'Switch', 'management_ip' => null, 'vendor' => null, 'platform' => null,
                'model' => null, 'serial_number' => null, 'os_version' => null, 'site' => null, 'site_id' => null, 'rack' => null, 'tenant' => null, 'asset_role' => null, 'environment' => null, 'criticality' => null,
                'status' => 'active', 'observed_status' => 'unknown', 'tags' => [], 'custom_fields' => (object) [], 'revision' => 1, 'deleted_at_unix_seconds' => null]),
        ]);
    }

    private function open(string $query)
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/assets/asset-1'.$query);
    }

    public function test_the_list_carries_the_servers_protected_flag_per_version(): void
    {
        $this->fakeServer();

        $this->open('?tab=historico')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('versions.data.0.id', self::B)->where('versions.data.0.protected', false)
            ->where('versions.data.1.id', self::A)->where('versions.data.1.protected', true));
    }

    public function test_the_detail_of_a_version_carries_the_servers_protected_flag(): void
    {
        $this->fakeServer();

        $this->open('?tab=configuracao&version='.self::A)->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('content.version.id', self::A)->where('content.version.protected', true));
    }

    public function test_the_history_shows_retained_from_the_servers_value_before_any_local_guess(): void
    {
        $source = (string) file_get_contents(resource_path('js/Components/Assets/AssetHistoryTab.vue'));

        $this->assertStringContainsString('<StatusPill v-if="stateOf(v) === true" tone="info" label="Retida" />', $source);
        // O valor do SERVER vale antes da lembrança local da última ação (que só cobre um SERVER sem o campo).
        $this->assertStringContainsString('v.protected ?? known.value[v.id] ?? null', $source);
        $this->assertStringNotContainsString('label="Protegida"', $source);
    }

    public function test_the_version_detail_shows_retained_only_when_the_server_says_so(): void
    {
        $source = (string) file_get_contents(resource_path('js/Components/Assets/AssetConfigTab.vue'));

        $this->assertStringContainsString('<StatusPill v-if="content.version?.protected === true" tone="info" label="Retida" />', $source);
    }
}

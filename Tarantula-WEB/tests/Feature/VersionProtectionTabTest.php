<?php

namespace Tests\Feature;

use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * Proteger/desproteger versão na aba Histórico do dispositivo (03-T16, 03-T20). O SERVER decide quem pode (`retention.manage`, só
 * administradores); a tela só oferece os botões a quem a sonda de administração aponta e chama a rota de proteção que o controlador
 * já adapta (V4RetentionTest prova a chamada ao SERVER). Aqui: o papel que chega à aba, o contrato Vue -> rota e que nenhum botão
 * existe fora do bloco do administrador.
 */
class VersionProtectionTabTest extends TestCase
{
    private const TOKEN = 'protection-tab-token-0123456789abcdef0123456789abcdef0123456789abcdef';

    private const A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    private function fakeServer(bool $admin): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake([
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => false]),
            '*/organizations/org-1/memberships*' => $admin ? Http::response(['data' => [], 'next_cursor' => null]) : Http::response(['code' => 'forbidden'], 403),
            '*/organizations/org-1/sites*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/assets/asset-1/configuration' => Http::response(['asset_id' => 'asset-1', 'current_version' => null, 'versions_count' => 1, 'last_collected_at_unix_seconds' => 1760000002, 'last_attempt' => null, 'last_collection' => null]),
            '*/organizations/org-1/assets/asset-1/versions*' => Http::response(['data' => [['id' => self::A, 'asset_id' => 'asset-1', 'sequence_number' => 1, 'observed_at_unix_seconds' => 1760000001,
                'created_at_unix_seconds' => 1760000100, 'previous_version_id' => null, 'current' => true, 'device_model_sha256' => str_repeat('c', 64), 'sanitized_sha256' => str_repeat('d', 64)]], 'next_cursor' => null]),
            '*/organizations/org-1/assets/asset-1' => Http::response(['id' => 'asset-1', 'organization_id' => 'org-1', 'hostname' => 'sw-01', 'display_name' => 'Switch', 'management_ip' => null, 'vendor' => null, 'platform' => null,
                'model' => null, 'serial_number' => null, 'os_version' => null, 'site' => null, 'site_id' => null, 'rack' => null, 'tenant' => null, 'asset_role' => null, 'environment' => null, 'criticality' => null,
                'status' => 'active', 'observed_status' => 'unknown', 'tags' => [], 'custom_fields' => (object) [], 'revision' => 1, 'deleted_at_unix_seconds' => null]),
        ]);
    }

    private function history()
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/assets/asset-1?tab=historico');
    }

    public function test_the_history_tab_tells_the_screen_who_may_protect_versions(): void
    {
        $this->fakeServer(admin: true);
        $this->history()->assertOk()->assertInertia(fn (Assert $page) => $page->where('isAdministrator', true)->where('versions.state', 'ready')->where('versions.data.0.id', self::A));

    }

    public function test_an_operator_or_reader_does_not_receive_the_administrator_role_on_the_history_tab(): void
    {
        // A sonda de administração (lista de vínculos) é recusada pelo SERVER, e a tela não recebe o papel.
        $this->fakeServer(admin: false);
        $this->history()->assertOk()->assertInertia(fn (Assert $page) => $page->where('isAdministrator', false)->where('versions.state', 'ready'));
    }

    public function test_the_protection_buttons_exist_only_inside_the_administrator_block_and_call_the_real_routes(): void
    {
        $source = (string) file_get_contents(resource_path('js/Components/Assets/AssetHistoryTab.vue'));

        $block = strpos($source, '<template v-if="isAdministrator">');
        $this->assertNotFalse($block, 'O bloco do administrador sumiu da aba Histórico.');
        $end = strpos($source, '</template>', $block);
        foreach (['@click="protect(v)"', 'unprotecting = v'] as $needle) {
            $at = strpos($source, $needle);
            $this->assertNotFalse($at, "Botão `$needle` ausente.");
            $this->assertGreaterThan($block, $at, "`$needle` está fora do bloco do administrador.");
            $this->assertLessThan($end, $at, "`$needle` está fora do bloco do administrador.");
            $this->assertSame(1, substr_count($source, $needle), "`$needle` aparece em mais de um lugar");
        }

        // A URL montada e o verbo são os das rotas V4 (RetentionController::protect/unprotect).
        $this->assertStringContainsString('`${base.value}/versions/${encodeURIComponent(v.id)}/protection`', $source);
        $this->assertStringContainsString("protection.run('put', protectionUrl(v)", $source);
        $this->assertStringContainsString("protection.run('delete', protectionUrl(v)", $source);
        $this->assertSame('/organizations/org-1/assets/asset-1/versions/'.self::A.'/protection', route('retention.protect', ['org-1', 'asset-1', self::A], false));
        $this->assertSame('/organizations/org-1/assets/asset-1/versions/'.self::A.'/protection', route('retention.unprotect', ['org-1', 'asset-1', self::A], false));
    }

    public function test_the_unprotect_confirmation_says_the_version_can_be_removed_for_good(): void
    {
        $source = (string) file_get_contents(resource_path('js/Components/Assets/AssetHistoryTab.vue'));

        $this->assertStringContainsString('de forma definitiva', $source);
        $this->assertStringContainsString('@confirm="unprotect(unprotecting)"', $source);
    }
}

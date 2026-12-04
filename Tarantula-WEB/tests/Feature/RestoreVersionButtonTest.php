<?php

namespace Tests\Feature;

use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * "Restaurar esta versão" na aba Histórico (A2, DEC-019). É só a entrada do fluxo de mudança que já existe: o SERVER deriva os passos, decide
 * a autorização na prévia e na confirmação. Aqui: a dica de interface (`restoreAccess`) só sai com um grant `change.apply` ATIVO e só na aba
 * Histórico (falha de leitura esconde o botão, nunca o mostra), e o botão só existe para versão que não é a atual e abre o fluxo com a versão.
 */
class RestoreVersionButtonTest extends TestCase
{
    private const TOKEN = 'restore-tab-token-0123456789abcdef0123456789abcdef0123456789abcdef01';

    private const A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    private function fakeServer(mixed $grants): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake([
            '*/api/v1/auth/me/grants*' => $grants,
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => false]),
            '*/organizations/org-1/memberships*' => Http::response(['code' => 'forbidden'], 403),
            '*/organizations/org-1/sites*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/assets/asset-1/configuration' => Http::response(['asset_id' => 'asset-1', 'current_version' => null, 'versions_count' => 1, 'last_collected_at_unix_seconds' => 1760000002, 'last_attempt' => null, 'last_collection' => null]),
            '*/organizations/org-1/assets/asset-1/versions*' => Http::response(['data' => [['id' => self::A, 'asset_id' => 'asset-1', 'sequence_number' => 1, 'observed_at_unix_seconds' => 1760000001,
                'created_at_unix_seconds' => 1760000100, 'previous_version_id' => null, 'current' => false, 'device_model_sha256' => str_repeat('c', 64), 'sanitized_sha256' => str_repeat('d', 64)]], 'next_cursor' => null]),
            '*/organizations/org-1/assets/asset-1' => Http::response(['id' => 'asset-1', 'organization_id' => 'org-1', 'hostname' => 'sw-01', 'display_name' => 'Switch', 'management_ip' => null, 'vendor' => null, 'platform' => null,
                'model' => null, 'serial_number' => null, 'os_version' => null, 'site' => null, 'site_id' => null, 'rack' => null, 'tenant' => null, 'asset_role' => null, 'environment' => null, 'criticality' => null,
                'status' => 'active', 'observed_status' => 'unknown', 'tags' => [], 'custom_fields' => (object) [], 'revision' => 1, 'deleted_at_unix_seconds' => null]),
        ]);
    }

    private function open(string $tab)
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN])->get('/organizations/org-1/assets/asset-1?tab='.$tab);
    }

    private function grant(array $o = []): array
    {
        return $o + ['capability' => 'change.apply', 'organization_id' => 'org-1', 'state' => 'active'];
    }

    public function test_the_hint_needs_an_active_change_apply_grant_and_exists_only_on_the_history_tab(): void
    {
        $this->fakeServer(Http::response(['data' => [$this->grant()], 'next_cursor' => null]));
        $this->open('historico')->assertOk()->assertInertia(fn (Assert $page) => $page->where('restoreAccess.apply', true));
        $this->fakeServer(Http::response(['data' => [$this->grant()], 'next_cursor' => null]));
        $this->open('configuracao')->assertOk()->assertInertia(fn (Assert $page) => $page->where('restoreAccess', null));

        // Sem grant ativo desta capacidade nesta organização, ou sem conseguir ler os grants: o botão não é oferecido.
        foreach ([
            Http::response(['data' => [$this->grant(['state' => 'expired']), $this->grant(['capability' => 'collect.run']), $this->grant(['organization_id' => 'org-2'])], 'next_cursor' => null]),
            Http::response(['code' => 'forbidden'], 403),
            Http::response([], 503),
        ] as $grants) {
            $this->fakeServer($grants);
            $this->open('historico')->assertOk()->assertInertia(fn (Assert $page) => $page->where('restoreAccess.apply', false));
        }
    }

    public function test_the_button_is_for_a_version_that_is_not_current_and_opens_the_change_flow_with_that_version(): void
    {
        $history = (string) file_get_contents(resource_path('js/Components/Assets/AssetHistoryTab.vue'));
        $this->assertSame(1, substr_count($history, 'v-if="canRestore && !v.current"'), 'O botão só existe com a dica de interface e fora da versão atual.');
        $this->assertStringContainsString('@click="restoring = v.id"', $history);
        $this->assertStringContainsString(':restore-version="restoring"', $history);

        // O fluxo chama a rota que só repassa ao SERVER; a versão vai no caminho, nunca no corpo.
        $flow = (string) file_get_contents(resource_path('js/Components/Compliance/ChangeFlow.vue'));
        $this->assertStringContainsString('/versions/${encodeURIComponent(props.restoreVersion)}/restore', $flow);
        $this->assertSame('/organizations/org-1/compliance/api/assets/asset-1/versions/'.self::A.'/restore', route('compliance.api.versions.restore', ['org-1', 'asset-1', self::A], false));
    }
}

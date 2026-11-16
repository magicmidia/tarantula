<?php

namespace Tests\Feature;

use Tests\TestCase;

/**
 * Contrato do código Vue da Conformidade (04-T13). Os componentes não rodam em teste (sem @vue/test-utils/jsdom no projeto, como em 03-T20);
 * o que dá para provar é a forma do código que carrega as regras de segurança da tela: conteúdo de equipamento só por interpolação, TOTP fora de
 * storage e de URL, botões ligados à dica de capacidade, polling que respeita o estado e o corpo que a tela envia casando com o que o PHP aceita.
 * Cada asserção quebra se a proteção for removida (mutação) e tem um controle positivo no mesmo arquivo.
 */
class ComplianceVueContractTest extends TestCase
{
    /** @return array<string,string> caminho => conteúdo dos arquivos Vue/TS da Conformidade */
    private function sources(): array
    {
        $files = [
            ...glob(resource_path('js/Components/Compliance/*.vue')), ...glob(resource_path('js/Pages/Compliance/*.vue')),
            resource_path('js/Components/Assets/AssetComplianceTab.vue'), resource_path('js/lib/compliance.ts'), resource_path('js/lib/changePreview.ts'),
            resource_path('js/lib/policyDocument.ts'), resource_path('js/lib/json.ts'), resource_path('js/lib/automation.ts'),
        ];
        $this->assertGreaterThan(10, count($files));
        $out = [];
        foreach ($files as $file) {
            // Comentários de linha ficam de fora: eles citam justamente o que o código proíbe ("nunca v-html").
            $out[basename(dirname($file)).'/'.basename($file)] = (string) preg_replace('~(^|[\s;{}])//[^
]*~', '$1', (string) file_get_contents($file));
        }

        return $out;
    }

    private function source(string $name): string
    {
        foreach ($this->sources() as $key => $code) {
            if (str_ends_with($key, '/'.$name)) {
                return $code;
            }
        }
        $this->fail("$name não encontrado");
    }

    public function test_equipment_content_is_never_rendered_as_html(): void
    {
        foreach ($this->sources() as $name => $code) {
            $this->assertStringNotContainsString('v-html', $code, "$name renderiza HTML: conteúdo de equipamento é dado");
            $this->assertStringNotContainsString('innerHTML', $code, $name);
        }
        // Controle positivo: a evidência é desenhada por interpolação.
        $this->assertStringContainsString('{{ line.text }}', $this->source('EvidenceView.vue'));
    }

    public function test_the_totp_never_touches_storage_urls_or_the_page_state(): void
    {
        foreach ($this->sources() as $name => $code) {
            $this->assertDoesNotMatchRegularExpression('/(localStorage|sessionStorage|indexedDB)/', $code, "$name guarda estado no navegador");
            $this->assertDoesNotMatchRegularExpression('/totp[^\n]{0,60}(location\.|history\.|router\.(get|visit)|URLSearchParams|query\()/i', $code, "$name põe o TOTP em URL");
            $this->assertDoesNotMatchRegularExpression('/useForm\([^)]*totp/', $code, $name);
            $this->assertDoesNotMatchRegularExpression('/console\.(log|info|debug)\([^)]*totp/i', $code, $name);
        }
        // Controle positivo: ele vai no corpo do `confirm`, é limpo depois do envio e nunca vai na criação.
        $flow = $this->source('ChangeFlow.vue');
        $this->assertMatchesRegularExpression('/changes\/\$\{encodeURIComponent\(created\.data\.id\)\}\/confirm`,\s*\{[^}]*reauthBody\(factorOn\.value, code\)/s', $flow);
        $this->assertMatchesRegularExpression("/totp\.value = '';/", $flow);
        $this->assertDoesNotMatchRegularExpression('/\/changes`,\s*\{[^}]*totp/', $flow);
    }

    public function test_the_confirm_never_runs_without_a_preview_and_never_resends_after_a_stale_state(): void
    {
        $flow = $this->source('ChangeFlow.vue');
        $this->assertStringContainsString('if (!p?.preview || sending.value || issues.value.length)', $flow); // sem prévia confirmável não envia
        $this->assertStringContainsString('v-if="canConfirm"', $flow);
        $this->assertStringContainsString('allow_offline: false', $flow); // nunca liga a escrita offline por conta própria
        // `preview_stale`: a tela pede nova prévia; não existe reenvio automático.
        $this->assertStringNotContainsString('setTimeout', $flow);
        $this->assertStringContainsString('Gerar nova prévia', $flow);
        // Passo de criação e de confirmação são chamadas distintas, nesta ordem.
        $this->assertLessThan(strpos($flow, '/confirm`'), strpos($flow, '${base}/changes`') ?: strpos($flow, 'base.value}/changes`'));
    }

    public function test_the_polling_respects_the_state_and_the_visibility_and_stops_on_a_failed_read(): void
    {
        $tracker = $this->source('ChangeTracker.vue');
        $this->assertStringContainsString('shouldPoll(state, document.visibilityState === \'visible\')', $tracker);
        $this->assertStringContainsString('visibilitychange', $tracker);
        $this->assertStringContainsString('removeEventListener(\'visibilitychange\'', $tracker);
        $this->assertStringContainsString('clearTimeout(timer)', $tracker);
        $this->assertStringContainsString('POLL_MS', $tracker);
        $this->assertStringContainsString('if (state && !gone && shouldPoll(', $tracker);
        $this->assertStringNotContainsString('setInterval', $tracker); // nada de intervalo cego
        // Só a resolução de `uncertain` e o cancelamento têm botão, ligados ao estado e à dica de capacidade.
        $this->assertStringContainsString('v-if="isUncertain(change) && canResolve"', $tracker);
        $this->assertStringContainsString('v-if="canCancel && cancellable(change)"', $tracker);
        $this->assertStringNotContainsStringIgnoringCase('retry', $tracker); // incerto nunca oferece reexecução
        $this->assertStringNotContainsString('/run', $tracker);
    }

    public function test_buttons_are_tied_to_the_capability_hint_and_never_shown_to_everyone(): void
    {
        $policy = $this->source('PolicyDetail.vue');
        // As ações de administração ficam dentro do bloco `access.manage`; fora dele só existe "Duplicar" (também de administrador).
        $start = strpos($policy, '<div v-if="access.manage && !retired" class="cmp-actions">');
        $this->assertNotFalse($start);
        $block = substr($policy, $start, (int) strpos($policy, 'v-else-if="access.manage"', $start) - $start);
        foreach (['Simular', 'Publicar v', 'Retirar', 'Descartar rascunho'] as $label) {
            $this->assertStringContainsString($label, $block, "“{$label}” fora do bloco de administradores");
        }
        $this->assertMatchesRegularExpression('/v-if="access\.manage && !retired && policy\.current"[^>]*@click="openException">Nova exceção/', $policy);
        $this->assertMatchesRegularExpression('/v-if="access\.manage && !retired"[^>]*:disabled="!!policy\.draft \|\| busy"[^>]*>\{\{ restoring/', $policy);
        $index = (string) file_get_contents(resource_path('js/Pages/Compliance/Index.vue'));
        $this->assertMatchesRegularExpression('/<button v-if="access\.manage" class="cmp-new"[^>]*>\+ Nova<\/button>/', $index);
        $tab = $this->source('AssetComplianceTab.vue');
        $this->assertStringContainsString('v-if="canApply && row.fix"', $tab);
        $this->assertStringContainsString('v-if="canApply && fixAll.steps.length"', $tab);
        $changes = (string) file_get_contents(resource_path('js/Pages/Compliance/Changes.vue'));
        $this->assertStringContainsString('v-if="access.manage" class="panel"', $changes);
        $this->assertStringContainsString(':can-resolve="access.manage"', $changes);
        // Bloqueios de ciclo: a área só existe para administradores (liberar é `automation.manage`; o SERVER decide).
        $this->assertStringContainsString('<CycleBlocks v-if="access.manage"', $changes);
        $this->assertStringContainsString('/release`', $this->source('CycleBlocks.vue'));
        $this->assertStringContainsString('reason: text', $this->source('CycleBlocks.vue'));
    }

    public function test_the_wizard_bodies_match_what_the_controller_accepts(): void
    {
        $wizard = $this->source('PolicyWizard.vue');
        // Criação: `document`; rascunho: `document` + `row_version`; o nome não muda e a idempotência é derivada do conteúdo (mutate).
        $this->assertMatchesRegularExpression("/'POST', `\\$\\{base\\.value\\}\\/policies`, \\{ document: body \\}/", $wizard);
        $this->assertMatchesRegularExpression('/\/draft`, \{ document: body, row_version: rowVersion\.value \?\? 0 \}/', $wizard);
        $this->assertStringContainsString('mutate<', $wizard);
        // O assistente não publica: `publish` só existe na página da política, com confirmação.
        $this->assertStringNotContainsString('/publish', $wizard);
        $this->assertStringContainsString('/publish', (string) file_get_contents(resource_path('js/Components/Compliance/PolicyDetail.vue')));
        // Candidatos entram só na lista local: nenhuma chamada de gravação em CandidatePicker.
        $picker = $this->source('CandidatePicker.vue');
        $this->assertStringNotContainsString("'PUT'", $picker);
        $this->assertStringNotContainsString('/draft', $picker);
        $this->assertStringContainsString('chosen.size === 0', $picker);
    }
}

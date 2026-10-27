<script setup lang="ts">
import DiffView from './DiffView.vue';
import PanelState from './Assets/PanelState.vue';
import { computed, nextTick, ref, watch } from 'vue';
import { router } from '@inertiajs/vue3';
import { tabQuery, versionLabel, when, type ConfigVersion, type Panel, type PanelState as State, type View } from '../lib/configView';
import type { DiffProp } from '../lib/diffView';

// Diff (03-T20): duas versões do MESMO dispositivo (sanitizadas). A WEB manda só os ids; o conteúdo é lido e comparado no SERVER
// (`POST /diff`), que também devolve o patch. Limite, orçamento de tempo e ocupação viram mensagens de degradação: nunca um diff parcial.
const props = defineProps<{
  organizationId: string; assetId: string; hostname: string; versions: Panel<ConfigVersion[]>; diff: DiffProp; view: View;
}>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/assets/${encodeURIComponent(props.assetId)}`);
const left = ref(props.view.left ?? '');
const right = ref(props.view.right ?? '');
const context = ref(props.view.context);
const volatile = ref(props.view.volatile);
const patterns = ref(props.view.patterns);
const busy = ref(false);

type Option = { id: string; label: string };
const options = computed<Option[]>(() => {
  const list = props.versions.data.map((v) => ({ id: v.id, label: `${versionLabel(v)} · ${when(v.observed_at_unix_seconds)}${v.current ? ' · atual' : ''}` }));
  for (const [id, version] of [[props.view.left, props.diff?.left], [props.view.right, props.diff?.right]] as const) {
    if (id && !list.some((o) => o.id === id)) list.push({ id, label: version ? `${versionLabel(version)} · ${when(version.observed_at_unix_seconds)}` : `Versão ${id.slice(0, 7)} (fora desta lista)` });
  }
  return list;
});
const same = computed(() => !!left.value && left.value === right.value);
const ready = computed(() => !!left.value && !!right.value && !same.value);
const contextValid = computed(() => Number.isInteger(context.value) && context.value >= 0 && context.value <= 100);

const result = ref<HTMLElement | null>(null);
function submit() {
  if (!ready.value || !contextValid.value) return;
  busy.value = true;
  router.get(base.value, tabQuery('diff', {
    left: left.value, right: right.value, context: context.value === 3 ? '' : context.value, volatile: volatile.value, p: patterns.value.trim(),
  }), {
    preserveScroll: true, preserveState: true,
    onFinish: () => { busy.value = false; nextTick(() => result.value?.focus()); },
  });
}
function swap() {
  [left.value, right.value] = [right.value, left.value];
}
watch(() => [props.view.left, props.view.right], ([l, r]) => { left.value = l ?? ''; right.value = r ?? ''; });

const side = computed(() => (props.diff?.side === 'left' ? 'da esquerda' : props.diff?.side === 'right' ? 'da direita' : ''));
const moreVersions = computed(() => props.versions.nextCursor !== null);
</script>

<template>
  <div class="w4-panel">
    <div class="w4-card">
      <PanelState v-if="versions.state !== 'ready'" :state="versions.state" what="as versões" />
      <div v-else-if="versions.data.length < 2 && !view.left" class="state">
        <strong>{{ versions.data.length === 0 ? 'Aguardando a primeira coleta' : 'Só há uma versão' }}</strong>
        <span>{{ versions.data.length === 0 ? 'Nenhuma configuração foi coletada ainda; não há o que comparar.' : 'O diff compara duas versões do mesmo dispositivo. Ele fica disponível quando a configuração mudar.' }}</span>
      </div>
      <form v-else novalidate @submit.prevent="submit">
        <div class="w4-pick">
          <div class="field">
            <label for="diff-left">Versão de origem (esquerda)</label>
            <div class="ui-select"><select id="diff-left" v-model="left" class="ui-input"><option value="" disabled>Escolha uma versão</option><option v-for="o in options" :key="o.id" :value="o.id">{{ o.label }}</option></select></div>
          </div>
          <div class="field">
            <label for="diff-right">Versão de destino (direita)</label>
            <div class="ui-select"><select id="diff-right" v-model="right" class="ui-input"><option value="" disabled>Escolha uma versão</option><option v-for="o in options" :key="o.id" :value="o.id">{{ o.label }}</option></select></div>
          </div>
          <div class="field">
            <label for="diff-context">Linhas de contexto (0 a 100)</label>
            <input id="diff-context" v-model.number="context" class="ui-input" type="number" min="0" max="100" step="1" :aria-invalid="!contextValid" aria-describedby="diff-context-hint">
            <p id="diff-context-hint" class="field-hint" :class="{ 'field-error': !contextValid }">{{ contextValid ? 'Linhas iguais mostradas em volta de cada mudança.' : 'Informe um número inteiro de 0 a 100.' }}</p>
          </div>
          <label class="check"><input v-model="volatile" type="checkbox"> Ignorar linhas voláteis do modelo (timestamps, contadores)</label>
          <details :open="patterns.length > 0">
            <summary>Padrões extras de linhas voláteis</summary>
            <label class="sr-only" for="diff-patterns">Expressões regulares, uma por linha</label>
            <textarea id="diff-patterns" v-model="patterns" class="ui-input" rows="3" spellcheck="false" autocomplete="off" aria-describedby="diff-patterns-hint" />
            <p id="diff-patterns-hint" class="field-hint">Uma expressão regular por linha (até 64, de 512 caracteres). Linhas que casarem saem dos dois textos antes da comparação.</p>
          </details>
        </div>
        <div class="w4-pick-actions">
          <button class="ui-btn ui-btn-primary" type="submit" :disabled="!ready || !contextValid || busy">{{ busy ? 'Comparando…' : 'Comparar' }}</button>
          <button class="ui-btn ui-btn-outline" type="button" :disabled="!left && !right" @click="swap">Inverter</button>
          <span class="w4-note" role="status">{{ same ? 'Escolha duas versões diferentes.' : 'Compara a representação sanitizada (sem segredos). A bruta nunca é comparada.' }}</span>
          <span v-if="moreVersions" class="w4-note">A lista mostra as 50 versões mais novas; use o Histórico para as mais antigas.</span>
        </div>
      </form>
    </div>

    <div ref="result" tabindex="-1" class="w4-panel" :aria-busy="busy">
      <template v-if="diff">
        <PanelState v-if="diff.state !== 'ready'" :state="diff.state as State" :what="side ? `a versão ${side}` : 'a comparação'" :retry-after="diff.retryAfter" />
        <DiffView v-else-if="diff.result && diff.left && diff.right" :diff="diff.result" :left-label="versionLabel(diff.left)" :right-label="versionLabel(diff.right)" :hostname="hostname" :pattern-count="diff.patterns.length" />
        <PanelState v-else state="unavailable" what="a comparação" />
      </template>
      <p v-else-if="versions.state === 'ready' && versions.data.length >= 2" class="w4-note">Escolha duas versões e use Comparar. O resultado traz o patch para copiar ou baixar.</p>
    </div>
  </div>
</template>

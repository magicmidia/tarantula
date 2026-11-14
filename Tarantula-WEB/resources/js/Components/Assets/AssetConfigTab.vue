<script setup lang="ts">
import PanelState from './PanelState.vue';
import StatusPill from '../StatusPill.vue';
import { computed, nextTick, onMounted, ref, watch } from 'vue';
import { Link, router } from '@inertiajs/vue3';
import {
  ago, collectionHealth, errorText, lineKind, matchingLines, MAX_MATCHES, panelMessage, segments, splitLines, tabQuery, versionLabel, when,
  type ConfigState, type Content, type Panel, type View,
} from '../../lib/configView';

// Configuração (03-T20): versão atual SANITIZADA com o estado e o frescor da coleta, destaque simples e busca. A bruta/normalizada
// só é oferecida a administradores e cada leitura delas é auditada pelo SERVER (por isso a explicação antes do botão).
const props = defineProps<{
  organizationId: string; assetId: string; hostname: string; configuration: Panel<ConfigState | null>; content: Content; view: View; isAdministrator: boolean;
}>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/assets/${encodeURIComponent(props.assetId)}`);
const now = ref(Math.floor(Date.now() / 1000));
onMounted(() => { now.value = Math.floor(Date.now() / 1000); });

const REPRESENTATIONS = [
  { key: 'sanitized', label: 'Sanitizada' }, { key: 'normalized', label: 'Normalizada' }, { key: 'raw', label: 'Bruta' },
] as const;

const state = computed(() => props.configuration.data);
const health = computed(() => collectionHealth(props.configuration.state === 'ready' ? state.value : null));
const lines = computed(() => (props.content.text === null ? [] : splitLines(props.content.text)));
const hasText = computed(() => props.content.state === 'ready' && props.content.text !== null);
const emptyText = computed(() => hasText.value && lines.value.length === 0);
const sizeText = computed(() => (props.content.sizeBytes >= 1024 ? `${(props.content.sizeBytes / 1024).toFixed(1).replace('.', ',')} KiB` : `${props.content.sizeBytes} B`));

// Linhas desenhadas: a configuração pode ter dezenas de milhares; o resto aparece sob demanda (a busca também as abre).
const PAGE = 1500;
const shown = ref(PAGE);
watch(() => props.content.versionId, () => { shown.value = PAGE; query.value = ''; });
const visible = computed(() => lines.value.slice(0, shown.value));

const query = ref('');
const matches = computed(() => matchingLines(lines.value, query.value));
const current = ref(-1);
const currentLine = computed(() => (current.value >= 0 ? matches.value[current.value] : undefined));
watch(matches, (list) => { current.value = list.length ? 0 : -1; reveal(); });
const countText = computed(() => {
  if (!query.value) return '';
  if (!matches.value.length) return 'Nenhuma ocorrência';
  return `${current.value + 1} de ${matches.value.length}${matches.value.length >= MAX_MATCHES ? '+' : ''}`;
});

async function reveal() {
  const line = currentLine.value;
  if (line === undefined) return;
  if (line >= shown.value) shown.value = Math.ceil((line + 1) / PAGE) * PAGE;
  await nextTick();
  document.getElementById(`cfg-line-${line}`)?.scrollIntoView({ block: 'nearest' });
}
function step(direction: 1 | -1) {
  const total = matches.value.length;
  if (!total) return;
  current.value = (current.value + direction + total) % total;
  reveal();
}

function show(representation: string) {
  router.get(base.value, tabQuery('configuracao', { version: props.view.version, representation: representation === 'sanitized' ? '' : representation }), { preserveScroll: true, preserveState: true });
}
const label = computed(() => REPRESENTATIONS.find((r) => r.key === props.content.representation)?.label ?? '');
</script>

<template>
  <div class="w4-card">
    <div class="w4-bar">
      <div class="w4-bar-group">
        <span v-if="content.version" class="w4-ver" data-on="true"><span class="mono">{{ versionLabel(content.version) }}</span><span>{{ content.version.current ? 'atual' : 'versão anterior' }}</span></span>
        <StatusPill v-if="content.version?.protected === true" tone="info" label="Retida" />
        <Link v-if="content.version && !content.version.current" class="page-btn" :href="base" :data="tabQuery('configuracao')" preserve-scroll>Ver a versão atual</Link>
        <div v-if="isAdministrator" class="w4-seg" role="group" aria-label="Representação do conteúdo">
          <button v-for="r in REPRESENTATIONS" :key="r.key" type="button" :aria-pressed="content.representation === r.key" @click="show(r.key)">{{ r.label }}</button>
        </div>
      </div>
      <div v-if="hasText && !emptyText" class="w4-search" role="search">
        <label class="sr-only" for="cfg-search">Buscar na configuração</label>
        <input id="cfg-search" v-model="query" class="ui-input" type="search" placeholder="Buscar na configuração" autocomplete="off" aria-describedby="cfg-count" @keydown.enter.prevent="step($event.shiftKey ? -1 : 1)">
        <button class="page-btn" type="button" aria-label="Ocorrência anterior" :disabled="!matches.length" @click="step(-1)">‹</button>
        <button class="page-btn" type="button" aria-label="Próxima ocorrência" :disabled="!matches.length" @click="step(1)">›</button>
        <span id="cfg-count" class="w4-count" role="status" aria-live="polite">{{ countText }}</span>
      </div>
    </div>

    <div class="w4-foot">
      <span v-if="configuration.state === 'ready' && state" class="w4-bar-group">
        <StatusPill :tone="health.tone" :label="health.label" />
        <span v-if="state.last_collected_at_unix_seconds">Última coleta bem-sucedida {{ ago(state.last_collected_at_unix_seconds, now) }} ({{ when(state.last_collected_at_unix_seconds) }}) · {{ state.versions_count }} {{ state.versions_count === 1 ? 'versão' : 'versões' }}</span>
        <span v-else>Nenhuma coleta bem-sucedida até agora.</span>
      </span>
      <span v-else>{{ panelMessage(configuration.state === 'ready' ? 'unavailable' : configuration.state, 'o estado da coleta').title }}: o frescor da coleta não pôde ser confirmado.</span>
    </div>
    <p v-if="configuration.state === 'ready' && state?.last_attempt && !state.last_attempt.ok" class="notice" data-tone="err" role="alert">
      A última tentativa de coleta ({{ when(state.last_attempt.observed_at_unix_seconds) }}) falhou. Motivo: {{ errorText(state.last_attempt.error_code) }}
      <span v-if="state.last_attempt.error_code" class="mono">[{{ state.last_attempt.error_code }}]</span>
      A configuração abaixo é a da última coleta que deu certo, não a do equipamento agora.
    </p>
    <p v-if="hasText && content.representation !== 'sanitized'" class="notice" data-tone="warn" role="status">
      Você está lendo a representação {{ label.toLowerCase() }}: ela pode conter segredos e esta leitura foi registrada na auditoria do SERVER. A sanitizada não tem esse risco.
    </p>
    <p v-else-if="isAdministrator" class="w4-note">
      Somente administradores veem a representação bruta ou normalizada; cada leitura delas é registrada na auditoria. A sanitizada (esta) não contém segredos.
    </p>

    <div v-if="content.state === 'no_version'" class="state">
      <strong>Aguardando a primeira coleta</strong>
      <span>Nenhuma configuração foi coletada para este dispositivo ainda. Quando um AGENT coletar, a versão atual aparece aqui.</span>
    </div>
    <PanelState v-else-if="content.state !== 'ready'" :state="content.state" what="a configuração" />
    <div v-else-if="emptyText" class="state"><strong>Versão sem conteúdo</strong><span>A coleta guardou esta versão com 0 linhas.</span></div>
    <template v-else-if="hasText">
      <div class="w4-code" role="region" tabindex="0" :aria-label="`Configuração de ${hostname}, ${lines.length} linhas`">
        <div v-for="(line, i) in visible" :id="`cfg-line-${i}`" :key="i" class="w4-line" :data-kind="lineKind(line)" :data-current="currentLine === i ? 'true' : undefined"><span class="n" aria-hidden="true">{{ i + 1 }}</span><span class="t"><template v-for="(part, k) in segments(line, query)" :key="k"><mark v-if="part.mark">{{ part.text }}</mark><span v-else-if="part.redacted" class="red">{{ part.text }}</span><template v-else>{{ part.text }}</template></template></span></div>
        <div v-if="lines.length > shown" class="w4-more"><button class="ui-btn ui-btn-outline" type="button" @click="shown += PAGE">Mostrar mais {{ Math.min(PAGE, lines.length - shown).toLocaleString('pt-BR') }} linhas ({{ shown.toLocaleString('pt-BR') }} de {{ lines.length.toLocaleString('pt-BR') }})</button></div>
      </div>
      <div class="w4-foot">
        <span>{{ lines.length.toLocaleString('pt-BR') }} linhas · {{ sizeText }} · {{ label }} · SHA-256 <span class="mono">{{ content.sha256?.slice(0, 12) }}</span></span>
        <span v-if="content.version">Observada em {{ when(content.version.observed_at_unix_seconds) }} · confirmada no SERVER em {{ when(content.version.created_at_unix_seconds) }}</span>
      </div>
    </template>
  </div>
</template>

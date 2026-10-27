<script setup lang="ts">
import PanelState from './PanelState.vue';
import StatusPill from '../StatusPill.vue';
import { computed, onMounted, ref } from 'vue';
import {
  ago, collectionHealth, errorText, factLabel, factText, generalFacts, OUTCOMES, when, type AssetFact, type ConfigState, type Panel,
} from '../../lib/configView';
import { ASSET_OBSERVED_STATUS, statusLabel } from '../../lib/labels';

// Informações (03-T20): estado observado, o resultado da última coleta (com o motivo quando falhou) e os fatos que as coletas
// observaram. Fatos observados NÃO são copiados para o cadastro (03-T12): aqui aparecem como "observado", com o instante.
const props = defineProps<{ observedStatus: string; configuration: Panel<ConfigState | null>; facts: Panel<AssetFact[]> }>();

const now = ref(Math.floor(Date.now() / 1000));
onMounted(() => { now.value = Math.floor(Date.now() / 1000); });
const state = computed(() => (props.configuration.state === 'ready' ? props.configuration.data : null));
const health = computed(() => collectionHealth(state.value));
const last = computed(() => state.value?.last_collection ?? null);
const rows = computed(() => generalFacts(props.facts.data));
const failed = computed(() => !!state.value?.last_attempt && !state.value.last_attempt.ok);
const observedFailure = computed(() => ['collection_failed', 'auth_failed', 'unreachable'].includes(props.observedStatus));
</script>

<template>
  <div class="w4-info-grid">
    <section class="panel" aria-labelledby="w4-collect-title">
      <h3 id="w4-collect-title" class="section-title">Estado da coleta</h3>
      <PanelState v-if="configuration.state !== 'ready' || !state" :state="configuration.state === 'ready' ? 'unavailable' : configuration.state" what="o estado da coleta" />
      <template v-else>
        <p v-if="failed" class="notice" data-tone="err" role="alert">
          A última tentativa de coleta falhou. Motivo: {{ errorText(state.last_attempt?.error_code) }}
          <span v-if="state.last_attempt?.error_code" class="mono">[{{ state.last_attempt.error_code }}]</span>
          Não é uma coleta bem-sucedida: confira as credenciais e a conexão antes de confiar nos dados abaixo.
        </p>
        <p v-else-if="observedFailure" class="notice" data-tone="warn" role="status">
          O estado observado do dispositivo indica falha, mas a última coleta de configuração não registrou erro. O estado vem de outra fonte (sondas e coletas) e pode estar desatualizado.
        </p>
        <dl class="w4-kv">
          <div><dt>Estado observado</dt><dd class="plain"><StatusPill v-bind="statusLabel(ASSET_OBSERVED_STATUS, observedStatus)" /></dd></div>
          <div><dt>Última tentativa</dt><dd class="plain">
            <template v-if="state.last_attempt"><StatusPill :tone="state.last_attempt.ok ? 'ok' : 'err'" :label="state.last_attempt.ok ? 'Concluída' : 'Falhou'" /> {{ when(state.last_attempt.observed_at_unix_seconds) }}</template>
            <template v-else>—</template>
          </dd></div>
          <div v-if="failed"><dt>Motivo</dt><dd class="plain">{{ errorText(state.last_attempt?.error_code) }}</dd></div>
          <div><dt>Última coleta bem-sucedida</dt><dd class="plain">{{ state.last_collected_at_unix_seconds ? `${when(state.last_collected_at_unix_seconds)} (${ago(state.last_collected_at_unix_seconds, now)})` : 'nunca' }}</dd></div>
          <div v-if="last"><dt>Último registro</dt><dd class="plain"><StatusPill :tone="(OUTCOMES[last.outcome] ?? OUTCOMES.failed).tone" :label="(OUTCOMES[last.outcome] ?? { label: last.outcome }).label" /> <template v-if="last.late">chegou atrasado</template></dd></div>
          <div v-if="last"><dt>Observado em</dt><dd class="plain">{{ when(last.observed_at_unix_seconds) }}</dd></div>
          <div v-if="last"><dt>Confirmado no SERVER</dt><dd class="plain">{{ when(last.received_at_unix_seconds) }}</dd></div>
          <div v-if="last?.duration_ms !== null && last?.duration_ms !== undefined"><dt>Duração</dt><dd>{{ last.duration_ms }} ms</dd></div>
          <div><dt>Versões guardadas</dt><dd>{{ state.versions_count }}</dd></div>
          <div v-if="state.current_version"><dt>Versão atual</dt><dd>v{{ state.current_version.sequence_number }}</dd></div>
        </dl>
        <p v-if="!state.last_attempt" class="w4-note" role="status">{{ health.label }}. {{ health.detail }}</p>
      </template>
    </section>

    <section class="panel" aria-labelledby="w4-facts-title">
      <h3 id="w4-facts-title" class="section-title">Hardware e software observados</h3>
      <PanelState v-if="facts.state !== 'ready'" :state="facts.state" what="os fatos observados" />
      <div v-else-if="rows.length === 0" class="state">
        <strong>{{ state && state.versions_count > 0 ? 'Nenhum fato reportado' : 'Aguardando a primeira coleta' }}</strong>
        <span>{{ state && state.versions_count > 0 ? 'As coletas deste dispositivo não reportaram fatos (modelo, firmware, série). O modelo de equipamento pode não declarar essa coleta.' : 'Os fatos (modelo, firmware, série…) aparecem depois da primeira coleta.' }}</span>
      </div>
      <template v-else>
        <dl class="w4-kv">
          <div v-for="fact in rows" :key="fact.name">
            <dt>{{ factLabel(fact.name) }}<span class="sr-only">, observado em {{ when(fact.observed_at_unix_seconds) }}</span></dt>
            <dd :title="`Observado em ${when(fact.observed_at_unix_seconds)}`">{{ factText(fact.value) }}</dd>
          </div>
        </dl>
        <p class="w4-note">Valores observados pelas coletas; o cadastro do dispositivo não é alterado por eles.</p>
      </template>
    </section>
  </div>
</template>

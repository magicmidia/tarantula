<script setup lang="ts">
import PanelState from './PanelState.vue';
import StatusPill from '../StatusPill.vue';
import { computed, ref } from 'vue';
import { COLUMN_LABELS, factTable, factText, linkTone, when, type AssetFact, type ConfigState, type FactTable, type Panel } from '../../lib/configView';

// Interfaces (03-T20): os fatos `interfaces` e `neighbors` das coletas, em tabela. O contrato por modelo ainda não fixa o formato,
// então a tabela segue as chaves que vieram; sem fato, a tela explica a ausência em vez de inventar linhas.
const props = defineProps<{ configuration: Panel<ConfigState | null>; facts: Panel<AssetFact[]> }>();

const PAGE = 300;
const shown = ref({ interfaces: PAGE, neighbors: PAGE });
const fact = (name: string) => props.facts.data.find((f) => f.name === name) ?? null;
const interfaces = computed(() => fact('interfaces'));
const neighbors = computed(() => fact('neighbors'));
const collected = computed(() => (props.configuration.state === 'ready' ? (props.configuration.data?.versions_count ?? 0) > 0 : false));

function table(f: AssetFact | null): FactTable | null {
  return f ? factTable(f.value) : null;
}
const ifaceTable = computed(() => table(interfaces.value));
const neighborTable = computed(() => table(neighbors.value));
const label = (column: string) => COLUMN_LABELS[column] ?? column;

/** "44 up · 4 down": contagem por texto de estado, quando a tabela tem coluna de estado. */
const stateCounts = computed(() => {
  const t = ifaceTable.value;
  if (!t || t.statusColumn === null) return '';
  const counts = new Map<string, number>();
  for (const row of t.rows) counts.set(row[t.statusColumn], (counts.get(row[t.statusColumn]) ?? 0) + 1);
  return [...counts].map(([name, n]) => `${n} ${name}`).join(' · ');
});
</script>

<template>
  <div class="w4-panel">
    <PanelState v-if="facts.state !== 'ready'" :state="facts.state" what="as interfaces" />
    <template v-else>
      <section class="w4-card" aria-labelledby="w4-if-title">
        <div class="w4-bar">
          <h3 id="w4-if-title" class="section-title">Interfaces <span class="section-count">· {{ ifaceTable ? ifaceTable.rows.length : 0 }}</span></h3>
          <span v-if="stateCounts" class="w4-note">{{ stateCounts }}</span>
          <span v-else-if="interfaces" class="w4-note">Observado em {{ when(interfaces.observed_at_unix_seconds) }}</span>
        </div>
        <div v-if="!interfaces" class="state">
          <strong>{{ collected ? 'Nenhuma coleta reportou interfaces' : 'Aguardando a primeira coleta' }}</strong>
          <span>{{ collected ? 'As coletas deste dispositivo não trouxeram o fato “interfaces”. O modelo do equipamento pode não declarar a coleta de interfaces.' : 'As interfaces aparecem depois da primeira coleta deste dispositivo. Nada é inventado enquanto isso.' }}</span>
        </div>
        <div v-else-if="!ifaceTable" class="w4-bar"><p class="w4-note">Formato não reconhecido como tabela: <span class="mono">{{ factText(interfaces.value) }}</span></p></div>
        <div v-else-if="ifaceTable.rows.length === 0" class="state"><strong>Lista de interfaces vazia</strong><span>A coleta reportou o fato, mas sem nenhuma interface.</span></div>
        <div v-else class="w4-table-wrap">
          <table class="w4-table">
            <caption class="sr-only">Interfaces do dispositivo</caption>
            <thead><tr><th v-for="c in ifaceTable.columns" :key="c" scope="col">{{ label(c) }}</th></tr></thead>
            <tbody>
              <tr v-for="(row, i) in ifaceTable.rows.slice(0, shown.interfaces)" :key="i">
                <td v-for="(cell, k) in row" :key="k" :class="{ mono: k === 0 }"><StatusPill v-if="k === ifaceTable.statusColumn" :tone="linkTone(cell)" :label="cell" /><template v-else>{{ cell }}</template></td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-if="ifaceTable && ifaceTable.rows.length > shown.interfaces" class="w4-foot"><button class="ui-btn ui-btn-outline" type="button" @click="shown.interfaces += PAGE">Mostrar mais {{ PAGE }} ({{ shown.interfaces }} de {{ ifaceTable.rows.length }})</button></div>
      </section>

      <section v-if="neighbors" class="w4-card" aria-labelledby="w4-nb-title">
        <div class="w4-bar"><h3 id="w4-nb-title" class="section-title">Vizinhos <span class="section-count">· {{ neighborTable ? neighborTable.rows.length : 0 }}</span></h3><span class="w4-note">Observado em {{ when(neighbors.observed_at_unix_seconds) }}</span></div>
        <p v-if="!neighborTable" class="w4-note w4-pad">Formato não reconhecido como tabela: <span class="mono">{{ factText(neighbors.value) }}</span></p>
        <div v-else-if="neighborTable.rows.length === 0" class="state"><strong>Nenhum vizinho reportado</strong><span>A coleta reportou o fato, mas sem vizinhos.</span></div>
        <div v-else class="w4-table-wrap">
          <table class="w4-table">
            <caption class="sr-only">Vizinhos do dispositivo</caption>
            <thead><tr><th v-for="c in neighborTable.columns" :key="c" scope="col">{{ label(c) }}</th></tr></thead>
            <tbody>
              <tr v-for="(row, i) in neighborTable.rows.slice(0, shown.neighbors)" :key="i"><td v-for="(cell, k) in row" :key="k" :class="{ mono: k === 0 }">{{ cell }}</td></tr>
            </tbody>
          </table>
        </div>
        <div v-if="neighborTable && neighborTable.rows.length > shown.neighbors" class="w4-foot"><button class="ui-btn ui-btn-outline" type="button" @click="shown.neighbors += PAGE">Mostrar mais {{ PAGE }} ({{ shown.neighbors }} de {{ neighborTable.rows.length }})</button></div>
      </section>
    </template>
  </div>
</template>

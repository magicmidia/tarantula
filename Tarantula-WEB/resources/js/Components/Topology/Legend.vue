<script setup lang="ts">
import LinkKind from './LinkKind.vue';

// Legenda sempre disponível (mockup: legenda no topo da tela, só no desktop; aqui também numa lista recolhível no móvel). Utilização de enlace não existe (P-52).
const SAMPLES = [
  { state: 'active', stale: false, source: 'lldp', confidence: 'high' },
  { state: 'active', stale: false, source: 'manual', confidence: 'asserted' },
  { state: 'active', stale: true, source: 'lldp', confidence: 'medium' },
  { state: 'conflict', stale: false, source: 'lldp', confidence: 'medium' },
] as const;
</script>

<template>
  <details class="topo-legend">
    <summary>Legenda</summary>
    <ul>
      <li v-for="s in SAMPLES" :key="`${s.state}${s.stale}${s.source}`"><LinkKind :link="s" /></li>
      <li class="topo-legend-note">Espessura: confiança alta (mais grossa), média/declarada, baixa (mais fina). Pontas tracejadas e rótulo "vizinho" marcam equipamento não gerenciado.</li>
    </ul>
  </details>
</template>

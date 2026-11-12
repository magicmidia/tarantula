<script setup lang="ts">
import { computed } from 'vue';
import { linkStyle, type TopoLink } from '../../lib/topology/model';

// Selo de proveniência do enlace: amostra do traço + TEXTO. O estado nunca depende só da cor (DEC-100): observado = contínua, manual = tracejada longa,
// obsoleto = pontilhada, conflito = traço duplo. A amostra é decoração (aria-hidden); quem lê o selo lê o texto.
const props = defineProps<{ link: Pick<TopoLink, 'state' | 'stale' | 'source' | 'confidence'> }>();
const style = computed(() => linkStyle(props.link));
</script>

<template>
  <span class="topo-kind" :data-kind="style.kind">
    <svg width="26" height="10" viewBox="0 0 26 10" aria-hidden="true">
      <template v-if="style.double"><line x1="1" y1="2.5" x2="25" y2="2.5" /><line x1="1" y1="7.5" x2="25" y2="7.5" /></template>
      <line v-else x1="1" y1="5" x2="25" y2="5" :stroke-dasharray="style.dash || undefined" :stroke-width="Math.min(style.width, 3)" />
    </svg>
    {{ style.label }}
  </span>
</template>

<script setup lang="ts">
// Marca do mockup aprovado (Tarantula App.dc.html), inline para herdar as cores do tema.
// Um <img> não herda --fg/--pri; por isso as variantes da barra lateral e do cabeçalho móvel são SVG inline.
defineProps<{ variant?: 'app' | 'mobile' | 'login' }>();
const innerNodes: [number, number][] = [[68, 34], [74, 46], [72, 60], [64, 70], [32, 34], [26, 46], [28, 60], [36, 70]];
const legs = ['M50 50 L68 34 L82 18', 'M50 50 L74 46 L92 40', 'M50 50 L72 60 L90 68', 'M50 50 L64 70 L76 88', 'M50 50 L32 34 L18 18', 'M50 50 L26 46 L8 40', 'M50 50 L28 60 L10 68', 'M50 50 L36 70 L24 88'];
const nodes: [number, number][] = [[82, 18], [92, 40], [90, 68], [76, 88], [18, 18], [8, 40], [10, 68], [24, 88]];
</script>

<template>
  <!-- login: painel escuro fixo do mockup (cores literais, independentes do tema) -->
  <svg v-if="variant === 'login'" width="56" height="56" viewBox="0 0 100 100" aria-hidden="true" focusable="false" style="flex: none">
    <polygon points="94,50 81.1,81.1 50,94 18.9,81.1 6,50 18.9,18.9 50,6 81.1,18.9" fill="none" stroke="#33463E" stroke-width="2" stroke-linejoin="round" />
    <polygon points="80,50 71.2,71.2 50,80 28.8,71.2 20,50 28.8,28.8 50,20 71.2,28.8" fill="none" stroke="#33463E" stroke-width="2" stroke-linejoin="round" />
    <g fill="none" stroke="#EEF3F0" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"><path v-for="leg in legs" :key="leg" :d="leg" /></g>
    <g fill="#EEF3F0"><circle v-for="[x, y] in innerNodes" :key="`${x}-${y}`" :cx="x" :cy="y" r="3" /></g>
    <g fill="#2DC5B2"><circle v-for="[x, y] in nodes" :key="`${x}-${y}`" :cx="x" :cy="y" r="5" /><circle cx="50" cy="50" r="11" /></g>
  </svg>
  <svg v-else-if="variant === 'mobile'" width="26" height="26" viewBox="0 0 100 100" aria-hidden="true" focusable="false" style="flex: none">
    <g fill="none" stroke="var(--fg)" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"><path v-for="leg in legs" :key="leg" :d="leg" /></g>
    <g fill="var(--pri)"><circle v-for="[x, y] in nodes" :key="`${x}-${y}`" :cx="x" :cy="y" r="6" /><circle cx="50" cy="50" r="12" /></g>
  </svg>
  <svg v-else width="30" height="30" viewBox="0 0 100 100" aria-hidden="true" focusable="false" style="flex: none">
    <polygon points="94,50 81.1,81.1 50,94 18.9,81.1 6,50 18.9,18.9 50,6 81.1,18.9" fill="none" stroke="var(--web)" stroke-width="2" stroke-linejoin="round" />
    <polygon points="80,50 71.2,71.2 50,80 28.8,71.2 20,50 28.8,28.8 50,20 71.2,28.8" fill="none" stroke="var(--web)" stroke-width="2" stroke-linejoin="round" />
    <g fill="none" stroke="var(--fg)" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"><path v-for="leg in legs" :key="leg" :d="leg" /></g>
    <g fill="var(--pri)"><circle v-for="[x, y] in nodes" :key="`${x}-${y}`" :cx="x" :cy="y" r="5" /><circle cx="50" cy="50" r="11" /></g>
  </svg>
</template>

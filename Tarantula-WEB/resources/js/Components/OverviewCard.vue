<script setup lang="ts">
// Cartão da Visão geral (mockup: fundo --card, raio 14, sombra, título 14/700). `flush` = lista com cabeçalho separado por linha.
// Sem valores do mockup nem números inventados (DEC-093): o estado vazio é do corpo (slot) de cada cartão.
defineProps<{ title: string; flush?: boolean }>();
</script>

<template>
  <section class="ov-card" :data-flush="flush || undefined">
    <div class="ov-head">
      <h2 class="ov-title">{{ title }}</h2>
      <slot name="aside" />
    </div>
    <slot />
  </section>
</template>

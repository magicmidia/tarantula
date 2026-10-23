<script setup lang="ts">
// Cartão da Visão geral (mockup: fundo --card, raio 14, sombra, título 14/700). `flush` = lista com cabeçalho separado por linha.
// `empty` troca o corpo por um estado vazio rotulado (DEC-093): sem valores do mockup, sem números inventados.
defineProps<{ title: string; flush?: boolean; empty?: string }>();
</script>

<template>
  <section class="ov-card" :data-flush="flush || undefined">
    <div class="ov-head">
      <h2 class="ov-title">{{ title }}</h2>
      <slot name="aside" />
    </div>
    <p v-if="empty" class="ov-empty"><span class="pill">Em breve</span><span>{{ empty }}</span></p>
    <slot v-else />
  </section>
</template>

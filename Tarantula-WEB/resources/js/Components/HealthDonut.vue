<script setup lang="ts">
import { Link } from '@inertiajs/vue3';
import { computed } from 'vue';

// Rosca da "Saúde da frota" em SVG próprio. Cada estado leva texto, contagem e percentual na legenda: a cor sozinha nunca basta.
export type HealthRow = { key: string; label: string; color: string; hatched?: boolean; count: number; href: string | null };
const props = defineProps<{ rows: HealthRow[]; total: number }>();

const SIZE = 124;
const STROKE = 16;
const RADIUS = (SIZE - STROKE) / 2;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;
const GAP = 2; // vão de 2 px na cor da superfície entre segmentos adjacentes

const segments = computed(() => {
  const visible = props.rows.filter((row) => row.count > 0);
  let offset = 0;
  return visible.map((row) => {
    const length = (row.count / props.total) * CIRCUMFERENCE;
    const drawn = visible.length > 1 ? Math.max(length - GAP, 0.5) : length;
    const segment = { key: row.key, color: row.hatched ? 'url(#ov-hatch)' : row.color, dash: `${drawn} ${CIRCUMFERENCE - drawn}`, offset: -offset };
    offset += length;
    return segment;
  });
});
const percent = (count: number) => {
  const value = (count / props.total) * 100;
  return count > 0 && value < 1 ? '<1' : String(Math.round(value));
};
</script>

<template>
  <div class="ov-health">
    <div class="ov-donut">
      <svg :width="SIZE" :height="SIZE" :viewBox="`0 0 ${SIZE} ${SIZE}`" aria-hidden="true">
        <defs><pattern id="ov-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="6" height="6" fill="var(--card)" /><rect width="3" height="6" fill="var(--err)" /></pattern></defs>
        <circle :cx="SIZE / 2" :cy="SIZE / 2" :r="RADIUS" fill="none" stroke="var(--sec)" :stroke-width="STROKE" />
        <circle v-for="segment in segments" :key="segment.key" :cx="SIZE / 2" :cy="SIZE / 2" :r="RADIUS" fill="none" :stroke="segment.color" :stroke-width="STROKE"
          :stroke-dasharray="segment.dash" :stroke-dashoffset="segment.offset" :transform="`rotate(-90 ${SIZE / 2} ${SIZE / 2})`" />
      </svg>
      <div class="ov-donut-center"><div><div class="ov-donut-total">{{ total }}</div><div class="ov-donut-unit">{{ total === 1 ? 'dispositivo' : 'dispositivos' }}</div></div></div>
    </div>
    <ul class="ov-legend" aria-label="Estados observados dos dispositivos">
      <li v-for="row in rows" :key="row.key">
        <component :is="row.href ? Link : 'div'" v-bind="row.href ? { href: row.href } : {}" class="ov-legend-row">
          <span class="ov-swatch" :data-hatched="row.hatched || undefined" :style="row.hatched ? undefined : { background: row.color }" aria-hidden="true"></span>
          <span class="ov-legend-label">{{ row.label }}</span>
          <span class="ov-legend-n mono">{{ row.count }}</span>
          <span class="ov-legend-pct">{{ percent(row.count) }}%</span>
        </component>
      </li>
    </ul>
  </div>
</template>

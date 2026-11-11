<script setup lang="ts">
import { Link } from '@inertiajs/vue3';
import { computed } from 'vue';
import AppLayout from './AppLayout.vue';
import type { Caps } from '../lib/alerts';

// Moldura das telas "Alertas e logs" (mockup): título do menu e as três seções. A tela esconde a seção que a capacidade já negaria (leitor
// não vê logs nem configuração; operador não vê a configuração); a barreira é o SERVER.
const props = defineProps<{
  active: 'alerts' | 'logs' | 'settings'; organizationId: string; caps: Caps;
  user: { username: string; display_name: string; is_global_administrator: boolean } | null; serverState?: 'ready' | 'unavailable';
}>();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}`);
const sections = computed(() => [
  { key: 'alerts', label: 'Alertas', href: `${base.value}/alerts`, show: true },
  { key: 'logs', label: 'Logs do AGENT', href: `${base.value}/agent-logs`, show: props.caps.operate },
  { key: 'settings', label: 'Tipos e limiares', href: `${base.value}/alerts/settings`, show: props.caps.admin },
].filter((section) => section.show));
</script>

<template>
  <AppLayout title="Alertas e logs" :user="user" :server-state="serverState">
    <div class="alerts-screen" data-screen-label="Alertas e logs">
      <nav v-if="sections.length > 1" class="chips" aria-label="Seções de alertas e logs">
        <Link v-for="section in sections" :key="section.key" class="chip" :href="section.href" :aria-current="section.key === active ? 'page' : undefined">{{ section.label }}</Link>
      </nav>
      <slot />
    </div>
  </AppLayout>
</template>

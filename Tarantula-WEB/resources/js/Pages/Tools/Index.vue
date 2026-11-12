<script setup lang="ts">
import { onMounted, ref } from 'vue';
import AppLayout from '../../Components/AppLayout.vue';
import { callJson, query } from '../../lib/json';
import { toolsBase } from '../../lib/tools/api';
import PortCheck from './PortCheck.vue';
import Scanner from './Scanner.vue';
import Subnets from './Subnets.vue';

// Ferramentas (05-T10): Scanner de rede (descoberta), Verificador de portas e Editor de sub-redes, em abas como o mockup. O Operador e o Administrador iniciam operações (o SERVER confere o
// grant por escopo/ativo); o Leitor vê "sem permissão". O editor de sub-redes não precisa do SERVER. A aba vai na URL (`?tab=`), sem recarregar.
type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
const props = defineProps<{ user: User | null; organizationId: string; serverState: 'ready' | 'unavailable'; tab: 'scanner' | 'portas' | 'subredes'; caps: { admin: boolean; operate: boolean; global: boolean } }>();
const TABS = [
  { key: 'scanner', label: 'Scanner de rede', icon: 'M12 3a9 9 0 100 18 9 9 0 000-18zM12 7a5 5 0 100 10 5 5 0 000-10zM12 11a1 1 0 100 2 1 1 0 000-2zM12 12l6-5' },
  { key: 'portas', label: 'Verificador de portas', icon: 'M4 8h16M4 16h16M8 4v16M16 4v16' },
  { key: 'subredes', label: 'Editor de sub-redes', icon: 'M12 3v18M3 12h18M5 5h14v14H5z' },
] as const;
const current = ref(props.tab);
const siteNames = ref<Record<string, string>>({});
function open(key: typeof current.value) {
  current.value = key;
  try { window.history.replaceState(window.history.state, '', `${window.location.pathname}?tab=${key}`); } catch { /* só a barra de endereço */ }
}
function onKey(event: KeyboardEvent) {
  const i = TABS.findIndex((t) => t.key === current.value);
  const next = event.key === 'ArrowRight' ? i + 1 : event.key === 'ArrowLeft' ? i - 1 : event.key === 'Home' ? 0 : event.key === 'End' ? TABS.length - 1 : null;
  if (next === null) return;
  event.preventDefault();
  open(TABS[(next + TABS.length) % TABS.length].key);
  document.getElementById(`tool-tab-${current.value}`)?.focus();
}
onMounted(async () => {
  const reply = await callJson<{ sites: { id: string; name: string }[] }>('GET', `${toolsBase(props.organizationId)}/pickers${query({ part: 'sites' })}`);
  if (reply.ok) siteNames.value = Object.fromEntries(reply.data.sites.map((s) => [s.id, s.name]));
});
</script>

<template>
  <AppLayout title="Ferramentas" subtitle="Scanner, portas e sub-redes" :user="user" :server-state="serverState">
    <div class="screen" data-screen-label="Ferramentas">
      <div class="w4-tabs" role="tablist" aria-label="Ferramentas" @keydown="onKey">
        <button v-for="t in TABS" :id="`tool-tab-${t.key}`" :key="t.key" class="w4-tab" type="button" role="tab" :aria-selected="current === t.key" aria-controls="tool-panel" :tabindex="current === t.key ? 0 : -1" @click="open(t.key)">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="t.icon" /></svg>{{ t.label }}
        </button>
      </div>
      <div id="tool-panel" role="tabpanel" :aria-labelledby="`tool-tab-${current}`">
        <Scanner v-if="current === 'scanner'" :organization-id="organizationId" :caps="caps" :site-names="siteNames" />
        <PortCheck v-else-if="current === 'portas'" :organization-id="organizationId" :caps="caps" />
        <Subnets v-else :organization-id="organizationId" :can-manage="caps.admin" />
      </div>
    </div>
  </AppLayout>
</template>

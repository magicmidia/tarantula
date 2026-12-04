<script setup lang="ts">
import { Link, usePage } from '@inertiajs/vue3';
import { computed, onMounted, ref } from 'vue';
import AppLayout from './AppLayout.vue';
import { menuAllows } from '../lib/menuAccess';

// Navegação de seções do mockup (Geral, Retenção, Notificações, Segurança; "Integrações" virou "Exportação Git") + Organizações e Agentes.
// Seção por organização sem organização ativa fica desabilitada com o selo "Selecione" e a dica do que fazer; seção sem tela não existe.
type Section = 'general' | 'security' | 'organizations' | 'agents' | 'sites' | 'activity' | 'retention' | 'credential-policy' | 'git-export' | 'notifications' | 'notification-destinations' | 'terminal' | 'write' | 'service-accounts' | 'maintenance'; // 07-T17: 'maintenance'; 06-T10: 'service-accounts'; W2: 'sites'; W3: 'activity', 'git-export'; V4: 'retention', 'credential-policy'
const props = defineProps<{
  active: Section;
  subtitle?: string;
  user: { username: string; display_name: string; is_global_administrator: boolean } | null;
  serverState?: 'ready' | 'unavailable';
}>();

const nav = ref<HTMLElement | null>(null);
// Em telas estreitas as seções rolam na horizontal: mantém a seção atual à vista.
onMounted(() => nav.value?.querySelector('[aria-current="page"]')?.scrollIntoView({ inline: 'center', block: 'nearest' }));
const shell = computed(() => usePage<{ shell?: { activeOrganizationId: string | null; organizations?: { id: string }[] | null; capabilities?: string[] | null } }>().props.shell ?? null);
const agentsHref = computed(() => navOrgId.value
  ? `/organizations/${encodeURIComponent(navOrgId.value)}/agent-enrollment-grants` : null);

// Em "Todas" (administrador global) os itens por organização usam a primeira organização, em vez de ficarem desabilitados.
const navOrgId = computed(() => shell.value?.activeOrganizationId ?? shell.value?.organizations?.[0]?.id ?? null);
const allItems = computed<{ key: string; label: string; href: string | null; hint?: string }[]>(() => [
  { key: 'general', label: 'Geral', href: '/settings/general' },
  { key: 'retention', label: 'Retenção', href: navOrgId.value ? `/organizations/${encodeURIComponent(navOrgId.value)}/retention` : null, hint: 'Selecione uma organização para ver a retenção' }, // V4
  // --- W3-T20: exportação Git (por organização, como Retenção) ---
  { key: 'git-export', label: 'Exportação Git', href: navOrgId.value ? `/organizations/${encodeURIComponent(navOrgId.value)}/git-export` : null, hint: 'Selecione uma organização para ver a exportação Git' },
  // --- 04-T14: canais, regras e entregas (por organização) e, só para o administrador global, os destinos de webhook da instalação ---
  { key: 'notifications', label: 'Notificações', href: navOrgId.value ? `/organizations/${encodeURIComponent(navOrgId.value)}/settings/notifications` : null, hint: 'Selecione uma organização para ver as notificações' },
  ...(props.user?.is_global_administrator ? [{ key: 'notification-destinations', label: 'Destinos de webhook', href: '/settings/notification-destinations' }] : []),
  // --- WEB-T9b: terminal remoto (Telnet, gravação e prazos; por organização) ---
  { key: 'terminal', label: 'Terminal', href: navOrgId.value ? `/organizations/${encodeURIComponent(navOrgId.value)}/settings/terminal` : null, hint: 'Selecione uma organização para ver o terminal' },
  // --- A7: escrita offline (política e autorizações de escrita; por organização, todo membro lê as autorizações) ---
  { key: 'write', label: 'Escrita', href: navOrgId.value ? `/organizations/${encodeURIComponent(navOrgId.value)}/settings/write` : null, hint: 'Selecione uma organização para ver a escrita offline' },
  // --- 07-T17: manutenção e cerca de restauração, só do administrador global (o SERVER recusa os demais com 403; o item some para eles) ---
  ...(props.user?.is_global_administrator ? [{ key: 'maintenance', label: 'Manutenção', href: '/settings/maintenance' }] : []),
  { key: 'security', label: 'Segurança', href: '/settings/security' },
  // --- V4: entrega de credenciais aos AGENTs (por organização, como Sites e Retenção) ---
  { key: 'credential-policy', label: 'Entrega de credenciais', href: navOrgId.value ? `/organizations/${encodeURIComponent(navOrgId.value)}/credential-policy` : null, hint: 'Selecione uma organização para ver a entrega de credenciais' },
  { key: 'organizations', label: 'Organizações', href: '/settings/organizations' },
  { key: 'agents', label: 'Agentes', href: agentsHref.value, hint: 'Selecione uma organização para ver a inscrição de AGENTs' },
  // --- 06-T10: contas de serviço (por organização). Quem não administra não a vê no menu (ROLE); a rota digitada continua recusada pelo SERVER ---
  { key: 'service-accounts', label: 'Contas de serviço', href: navOrgId.value ? `/organizations/${encodeURIComponent(navOrgId.value)}/service-accounts` : null, hint: 'Selecione uma organização para ver as contas de serviço' },
  // --- W2: Sites (por organização, como Agentes) ---
  { key: 'sites', label: 'Sites', href: navOrgId.value ? `/organizations/${encodeURIComponent(navOrgId.value)}/sites` : null, hint: 'Selecione uma organização para ver os sites' },
  // --- W3: Atividade (auditoria). Com organização ativa, a dela; sem ela, a da instalação (o SERVER só a mostra ao administrador global) ---
  { key: 'activity', label: 'Atividade', href: navOrgId.value ? `/organizations/${encodeURIComponent(navOrgId.value)}/activity` : (props.user?.is_global_administrator ? '/activity' : null), hint: 'Selecione uma organização para ver a atividade' },
]);
// ROLE: seção que o papel não alcança some (o SERVER informa em `shell.capabilities`; a rota digitada continua recusada por ele).
const items = computed(() => allItems.value.filter((item) => menuAllows(shell.value?.capabilities, item.key)));
</script>

<template>
  <AppLayout title="Configurações" :subtitle="props.subtitle" :user="user" :server-state="serverState">
    <div class="settings" data-screen-label="Configurações">
      <nav ref="nav" class="settings-nav" aria-label="Seções de configurações">
        <template v-for="item in items" :key="item.key">
          <Link v-if="item.href" class="settings-link" :href="item.href" :aria-current="item.key === active ? 'page' : undefined">{{ item.label }}</Link>
          <span v-else class="settings-link" aria-disabled="true" role="link" :title="item.hint">
            {{ item.label }}<span class="nav-badge">Selecione</span>
          </span>
        </template>
      </nav>
      <div class="settings-body"><slot /></div>
    </div>
  </AppLayout>
</template>

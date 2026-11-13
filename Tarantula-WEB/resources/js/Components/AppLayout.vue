<script setup lang="ts">
import { Head, Link, router, usePage } from '@inertiajs/vue3';
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue';
import BrandMark from './BrandMark.vue';
import NotificationBell from './NotificationBell.vue';
import ProblemReportDialog from './ProblemReportDialog.vue';
import { applyDensity, applyTheme, currentDensity, currentTheme } from '../theme';
import { initials as initialsOf } from '../lib/labels';

type Shell = { organizations: { id: string; name: string; status: string }[] | null; activeOrganizationId: string | null; instanceName: string | null; version: string; roles?: { id: string; name: string }[] };
type NavKey = 'overview' | 'devices' | 'topology' | 'compliance' | 'credentials' | 'schedules' | 'tools' | 'alerts' | 'users' | 'settings';

const props = defineProps<{
  title: string;
  subtitle?: string;
  user: { username: string; display_name: string; is_global_administrator: boolean } | null;
  serverState?: 'ready' | 'unavailable';
}>();

const page = usePage<{ shell?: Shell }>();
const shell = computed(() => page.props.shell ?? null);
const path = computed(() => page.url.split('?')[0]);
const copyright = `${new Date().getFullYear()} — Tarantula — MagicMidia — Todos os direitos reservados`;

// Ícones de traço e rótulos do menu: mockup "Tarantula App.dc.html" (const NAV), mesma ordem.
const NAV: { key: NavKey; label: string; icon: string }[] = [
  { key: 'overview', label: 'Visão geral', icon: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z' },
  { key: 'devices', label: 'Dispositivos', icon: 'M3 4h18v7H3zM3 13h18v7H3z' },
  { key: 'topology', label: 'Topologia', icon: 'M12 12a3 3 0 100-6 3 3 0 000 6zM5 21a2 2 0 100-4 2 2 0 000 4zM19 21a2 2 0 100-4 2 2 0 000 4zM12 12v3M12 15l-6 3M12 15l6 3' },
  { key: 'compliance', label: 'Conformidade', icon: 'M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z' },
  { key: 'credentials', label: 'Credenciais', icon: 'M4 10h16v11H4zM8 10V7a4 4 0 018 0v3' },
  { key: 'schedules', label: 'Agendamentos', icon: 'M12 3a9 9 0 100 18 9 9 0 000-18zM12 7v5l3 2' },
  { key: 'tools', label: 'Ferramentas', icon: 'M14.7 6.3a1 1 0 000 1.4l1.6 1.6a1 1 0 001.4 0l3.77-3.77a6 6 0 01-7.94 7.94l-6.91 6.91a2.12 2.12 0 01-3-3l6.91-6.91a6 6 0 017.94-7.94l-3.76 3.76z' },
  { key: 'alerts', label: 'Alertas', icon: 'M6 16V11a6 6 0 0112 0v5l2 2H4zM10 21h4' },
  { key: 'users', label: 'Usuários', icon: 'M12 12a4 4 0 100-8 4 4 0 000 8zM4 21a8 8 0 0116 0' },
  { key: 'settings', label: 'Configurações', icon: 'M4 6h16M4 12h16M4 18h16M8 4v4M16 10v4M10 16v4' },
];
// DEC-103 (desvio declarado do mockup, que tem Topologia, Conformidade e Alertas desabilitados): a barra móvel só leva itens
// habilitados. 'users' só existe para o administrador global (ver `items`); para os demais são 4 itens, em colunas iguais.
const MOBILE_KEYS: NavKey[] = ['overview', 'devices', 'schedules', 'users', 'settings'];

// Organização ativa: a da sessão (validada contra a lista do SERVER); quem não é administrador global
// não tem "Todas", então cai na primeira organização a que tem acesso.
const organizations = computed(() => shell.value?.organizations ?? null);
const activeId = computed(() => {
  const list = organizations.value;
  if (!list) return null;
  if (shell.value?.activeOrganizationId) return shell.value.activeOrganizationId;
  return props.user?.is_global_administrator ? null : (list[0]?.id ?? null);
});
const activeOrganization = computed(() => organizations.value?.find((o) => o.id === activeId.value) ?? null);

const orgBase = computed(() => (activeId.value ? `/organizations/${encodeURIComponent(activeId.value)}` : null));
const hrefs = computed<Partial<Record<NavKey, string>>>(() => ({
  overview: '/',
  devices: orgBase.value ? `${orgBase.value}/assets` : '/',
  schedules: orgBase.value ? `${orgBase.value}/schedules` : '/', // 04-T14: lista unificada (a de status legada tem link na própria tela)
  compliance: orgBase.value ? `${orgBase.value}/compliance` : '/', // 04-T13
  alerts: orgBase.value ? `${orgBase.value}/alerts` : '/', // 04-T14
  credentials: orgBase.value ? `${orgBase.value}/credentials` : '/', // V4
  topology: orgBase.value ? `${orgBase.value}/topology` : '/', // 05-T6
  tools: orgBase.value ? `${orgBase.value}/tools` : '/', // 05-T10
  users: '/users',
  settings: '/settings/general',
}));
const items = computed(() => NAV
  .filter((item) => item.key !== 'users' || props.user?.is_global_administrator) // /users é só do administrador global
  .map((item) => ({ ...item, href: hrefs.value[item.key] ?? null })));
const mobileItems = computed(() => items.value.filter((item) => MOBILE_KEYS.includes(item.key)).sort((a, b) => MOBILE_KEYS.indexOf(a.key) - MOBILE_KEYS.indexOf(b.key)));

const activeKey = computed<NavKey | null>(() => {
  const p = path.value;
  if (p === '/') return 'overview';
  if (/^\/organizations\/[^/]+\/credentials(\/|$)/.test(p) || /^\/organizations\/[^/]+\/assets\/[^/]+\/credentials(\/|$)/.test(p)) return 'credentials'; // V4: antes de Dispositivos
  if (/^\/organizations\/[^/]+\/(retention|credential-policy|service-accounts)(\/|$)/.test(p)) return 'settings'; // V4; 06-T10: seções de Configurações
  if (/^\/organizations\/[^/]+\/assets(\/|$)/.test(p)) return 'devices';
  if (/^\/organizations\/[^/]+\/(status-schedules|schedules)(\/|$)/.test(p)) return 'schedules';
  if (/^\/organizations\/[^/]+\/compliance(\/|$)/.test(p)) return 'compliance'; // 04-T13
  if (/^\/organizations\/[^/]+\/topology(\/|$)/.test(p)) return 'topology'; // 05-T6
  if (/^\/organizations\/[^/]+\/tools(\/|$)/.test(p)) return 'tools'; // 05-T10
  if (/^\/organizations\/[^/]+\/(alerts|agent-logs)(\/|$)/.test(p)) return 'alerts'; // 04-T14
  if (/^\/organizations\/[^/]+\/settings\/notifications(\/|$)/.test(p)) return 'settings'; // 04-T14
  if (p.startsWith('/users') || /^\/organizations\/[^/]+\/members(\/|$)/.test(p)) return 'users';
  if (p.startsWith('/settings') || p === '/organizations' || p.startsWith('/account') || /^\/organizations\/[^/]+\/agent-enrollment-grants(\/|$)/.test(p)) return 'settings';
  if (/^\/organizations\/[^/]+\/sites(\/|$)/.test(p)) return 'settings'; // W2
  if (p === '/activity' || /^\/organizations\/[^/]+\/activity(\/|$)/.test(p)) return 'settings'; // W3: Atividade é uma seção de Configurações
  return null;
});

function switchOrganization(event: Event) {
  const value = (event.target as HTMLSelectElement).value;
  const section = path.value.match(/^\/organizations\/[^/]+\/(assets|status-schedules|compliance|topology|tools|members|agent-enrollment-grants|sites|activity|credentials|retention|credential-policy|service-accounts|alerts|agent-logs|schedules|settings\/notifications)(\/|$)/)?.[1]; // W2: sites; W3: activity; V4: credentials, retention, credential-policy
  const query = `active_organization=${encodeURIComponent(value)}`;
  if (section && value !== 'all') router.visit(`/organizations/${encodeURIComponent(value)}/${section}`);
  else router.visit(section ? `/?${query}` : `${path.value}?${query}`);
}

const subtitleText = computed(() => props.subtitle
  ?? (activeOrganization.value ? `Organização ativa: ${activeOrganization.value.name}` : 'Administração central do ambiente Tarantula'));

const serverStatus = computed(() => props.serverState === 'unavailable'
  ? { state: 'unavailable', text: 'indisponível' }
  : props.serverState === 'ready' ? { state: 'ready', text: 'conectado' } : { state: 'unknown', text: 'não verificado' });

const accountLabel = computed(() => activeOrganization.value ? `Conta e organização (ativa: ${activeOrganization.value.name})` : 'Conta e organização');
const displayName = computed(() => props.user?.display_name || props.user?.username || 'Conta Tarantula');
const initials = computed(() => initialsOf(props.user?.display_name || props.user?.username || ''));
// /auth/me só informa o papel global (o papel por organização ainda não chega à WEB); o NOME do papel é o do catálogo do SERVER
// (GET /roles, no shell), nunca um texto fixo daqui. Sem catálogo, o rodapé do perfil não afirma papel nenhum.
const roleText = computed(() => (props.user?.is_global_administrator
  ? shell.value?.roles?.find((role) => role.id === 'global_administrator')?.name
  : undefined) ?? 'Conta Tarantula');

const theme = ref(currentTheme());
const density = ref(currentDensity());
function toggleTheme() { theme.value = theme.value === 'dark' ? 'light' : 'dark'; applyTheme(theme.value); }
function toggleDensity() { density.value = density.value === 'compact' ? 'confortavel' : 'compact'; applyDensity(density.value); }
const THEME_ICON = { dark: 'M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6l1.4 1.4M17 17l1.4 1.4M5.6 18.4L7 17M17 7l1.4-1.4M12 8a4 4 0 100 8 4 4 0 000-8z', light: 'M21 13A8.5 8.5 0 0111 3a8 8 0 1010 10z' };
const densityIcon = computed(() => density.value === 'compact' ? 'M4 7h16M4 12h16M4 17h16' : 'M4 6h16M4 18h16');

const notifOpen = ref(false);
function closeNotifications() { notifOpen.value = false; }

// 04-T14: relatório de problema (o SERVER monta o pacote sanitizado; sem Bugtracker nem envio a terceiros). `screen` = rota sem ids de dispositivo.
const reportOpen = ref(false);
const reportScreen = computed(() => {
  const screen = path.value.replace(/^\/organizations\/[^/]+/, '/o').replace(/\/(assets|users|alerts|schedules)\/[^/]+/, '/$1/_').replace(/[^A-Za-z0-9_./-]/g, '').slice(0, 64);
  return screen === '' ? '/' : screen;
});

// Móvel (< 768 px): o seletor de organização e a conta ficam no painel do avatar, fora do fluxo do topo (a altura do topo é a do mockup).
// No desktop o painel não existe como painel: só o seletor aparece, na barra (CSS: display: contents).
const accountOpen = ref(false);
const accountButton = ref<HTMLButtonElement | null>(null);
const accountPanel = ref<HTMLElement | null>(null);
function toggleAccount() {
  accountOpen.value = !accountOpen.value;
  if (accountOpen.value) { notifOpen.value = false; nextTick(() => accountPanel.value?.querySelector<HTMLElement>('select:not(:disabled), a, button')?.focus()); }
}
function closeAccount(restoreFocus = true) { accountOpen.value = false; if (restoreFocus) accountButton.value?.focus(); }
function onKeydown(event: KeyboardEvent) {
  if (event.key !== 'Escape') return;
  if (notifOpen.value) closeNotifications();
  else if (accountOpen.value) closeAccount();
}
onMounted(() => window.addEventListener('keydown', onKeydown));
onBeforeUnmount(() => window.removeEventListener('keydown', onKeydown));
</script>

<template>
  <Head :title="`${title} — ${shell?.instanceName ?? 'Tarantula'}`" />
  <a class="skip-link" href="#conteudo">Ir para o conteúdo</a>
  <div class="app-shell">
    <aside class="sidebar" aria-label="Barra lateral">
      <Link class="brand" href="/" aria-label="Tarantula — Visão geral">
        <BrandMark />
        <span class="brand-copy"><span class="brand-name">Tarantula</span><span class="brand-sub">Network Config Manager</span></span>
      </Link>

      <label class="sidebar-search" title="A busca global ainda não está disponível">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg>
        <input type="search" placeholder="Buscar…" aria-label="Buscar (em breve)" disabled>
        <kbd aria-hidden="true">⌘K</kbd>
      </label>

      <nav class="primary-nav" aria-label="Principal">
        <template v-for="item in items" :key="item.key">
          <Link v-if="item.href" class="nav-item" :href="item.href" :aria-current="activeKey === item.key ? 'page' : undefined">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="item.icon" /></svg>
            <span class="nav-label">{{ item.label }}</span>
          </Link>
          <a v-else class="nav-item" role="link" aria-disabled="true">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="item.icon" /></svg>
            <span class="nav-label">{{ item.label }}</span>
            <span class="nav-badge">Em breve</span>
          </a>
        </template>
      </nav>

      <div class="sidebar-bottom">
        <div class="server-state" :data-state="serverStatus.state"><i aria-hidden="true"></i><span><span class="mono">SERVER</span> {{ serverStatus.text }}</span></div>
        <div class="profile">
          <span class="avatar" aria-hidden="true">{{ initials }}</span>
          <div class="profile-copy"><span class="profile-name">{{ displayName }}</span><span class="profile-role">{{ roleText }}</span></div>
          <button class="logout-button" type="button" title="Sair" aria-label="Encerrar sessão" @click="router.post('/logout')">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 4H5v16h5M14 8l4 4-4 4M18 12H9" /></svg>
          </button>
        </div>
      </div>
    </aside>

    <div class="app-main">
      <header class="topbar">
        <BrandMark class="topbar-mark" variant="mobile" />
        <div class="topbar-title"><h1>{{ title }}</h1><p class="topbar-sub">{{ subtitleText }}</p></div>

        <button class="icon-button" type="button" title="Densidade compacta" aria-label="Densidade compacta" :aria-pressed="density === 'compact'" @click="toggleDensity">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><path :d="densityIcon" /></svg>
        </button>
        <button class="icon-button theme-button" type="button" :title="theme === 'dark' ? 'Mudar para modo claro' : 'Mudar para modo escuro'" :aria-label="theme === 'dark' ? 'Mudar para modo claro' : 'Mudar para modo escuro'" @click="toggleTheme">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="THEME_ICON[theme]" /></svg>
        </button>
        <NotificationBell v-model:open="notifOpen" :organization-id="activeId" @toggled="accountOpen = false" />
        <button ref="accountButton" class="avatar header-avatar" type="button" :title="accountLabel" :aria-label="accountLabel" aria-haspopup="true" aria-controls="painel-conta" :aria-expanded="accountOpen" @click="toggleAccount">{{ initials }}</button>

        <div v-if="accountOpen" class="account-backdrop" @click="closeAccount(false)"></div>
        <div id="painel-conta" ref="accountPanel" class="account-panel" role="region" aria-label="Conta e organização" :data-open="accountOpen || undefined">
          <div class="account-head">
            <span class="avatar" aria-hidden="true">{{ initials }}</span>
            <div class="profile-copy"><span class="profile-name">{{ displayName }}</span><span class="profile-role">{{ roleText }}</span></div>
          </div>
          <div class="org-picker">
            <label class="org-label" for="organizacao-ativa">Organização ativa</label>
            <div class="org-select">
              <select v-if="organizations && organizations.length > 0" id="organizacao-ativa" :value="activeId ?? 'all'" title="Organização ativa" @change="switchOrganization">
                <option v-if="user?.is_global_administrator" value="all">Todas as organizações</option>
                <option v-for="organization in organizations" :key="organization.id" :value="organization.id">{{ organization.name }}{{ organization.status === 'active' ? '' : ' (suspensa)' }}</option>
              </select>
              <select v-else id="organizacao-ativa" disabled title="Organização ativa">
                <option>{{ organizations ? 'Nenhuma organização' : 'Organizações indisponíveis' }}</option>
              </select>
            </div>
          </div>
          <div class="account-actions">
            <Link class="menu-item" href="/settings/security" @click="closeAccount(false)">Minha conta e segurança</Link>
            <button class="menu-item" type="button" @click="router.post('/logout')">Encerrar sessão</button>
          </div>
        </div>
      </header>

      <main id="conteudo" class="page-content" tabindex="-1"><slot /></main>

      <footer class="app-footer">
        <span :title="copyright">{{ copyright }}</span>
        <span class="footer-actions">
          <button class="footer-bug" type="button" :disabled="!activeId" :title="activeId ? 'Reportar problema' : 'Selecione uma organização para reportar um problema'" aria-label="Reportar problema" @click="reportOpen = true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 2l1.9 1.9M16 2l-1.9 1.9M12 5a5 5 0 015 5v5a5 5 0 01-10 0v-5a5 5 0 015-5zM3 13h4M17 13h4M4 7l3.5 2M20 7l-3.5 2M4 20l3.5-2M20 20l-3.5-2M12 10v10" /></svg>
          </button>
        <Link v-if="shell?.version" class="footer-version" href="/changelog" title="Versão do build. Abre as notas da versão" :aria-label="`v${shell.version}, abrir as notas da versão`">v{{ shell.version }}</Link>
        </span>
      </footer>

      <ProblemReportDialog v-if="reportOpen && activeId" :organization-id="activeId" :screen="reportScreen" @close="reportOpen = false" />

      <nav class="mobile-nav" aria-label="Principal (móvel)">
        <template v-for="item in mobileItems" :key="item.key">
          <Link v-if="item.href" class="nav-item" :href="item.href" :aria-current="activeKey === item.key ? 'page' : undefined">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="item.icon" /></svg>
            {{ item.label }}
          </Link>
          <a v-else class="nav-item" role="link" aria-disabled="true">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="item.icon" /></svg>
            {{ item.label }}<span class="sr-only"> (em breve)</span>
          </a>
        </template>
      </nav>
    </div>
  </div>
</template>

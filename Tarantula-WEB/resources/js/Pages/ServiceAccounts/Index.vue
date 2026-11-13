<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { Link, router, usePage } from '@inertiajs/vue3';
import SettingsLayout from '../../Components/SettingsLayout.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { permissionLabel, roleName, type RoleCatalog } from '../../lib/accessCatalog';
import { useNavigating } from '../../lib/navigating';
import { ACCOUNT_STATE, type Account, type Page, type Selected, type ServiceToken } from '../../lib/serviceAccounts';
import ActionDialog from './ActionDialog.vue';
import CreateDialog from './CreateDialog.vue';
import Detail from './Detail.vue';
import SecretDialog from './SecretDialog.vue';

type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
const props = defineProps<{
  user: User | null; organizationId: string; serverState: 'ready' | 'unavailable'; success?: string | null; tokenError?: string | null;
  accounts: Page<Account>; filters: { q: string; state: string }; roles: RoleCatalog; selected: Selected | null;
}>();

const page = usePage<{ shell?: { organizations: { id: string; status: string }[] | null } }>();
const loading = useNavigating();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/service-accounts`);
const suspended = computed(() => page.props.shell?.organizations?.find((organization) => organization.id === props.organizationId)?.status === 'suspended');

// O valor do token chega como flash desta visita, vive só aqui enquanto o diálogo está aberto e é descartado ao fechar (nunca em prop,
// URL, storage ou histórico do navegador).
const secret = ref<string | null>(null);
watch(() => page.flash.issuedServiceToken, (value) => { if (typeof value === 'string' && value !== '') secret.value = value; }, { immediate: true });
function closeSecret() {
  secret.value = null;
  router.flash('issuedServiceToken', null);
}

const search = ref(props.filters.q);
watch(() => props.filters.q, (value) => { search.value = value; });
const query = (extra: Record<string, string | undefined> = {}) => {
  const entries = Object.entries({ q: props.filters.q || undefined, state: props.filters.state || undefined, ...extra }).filter((entry): entry is [string, string] => Boolean(entry[1]));
  return entries.length ? `?${new URLSearchParams(entries).toString()}` : '';
};
function runSearch() {
  const q = search.value.trim();
  router.get(base.value, { ...(q ? { q } : {}), ...(props.filters.state ? { state: props.filters.state } : {}) }, { preserveState: true, preserveScroll: true, replace: true });
}
const STATES: { value: string; label: string }[] = [{ value: '', label: 'Todas' }, { value: 'active', label: 'Ativas' }, { value: 'dormant', label: 'Sem dono ativo' }, { value: 'revoked', label: 'Revogadas' }];
const filtered = computed(() => props.filters.q !== '' || props.filters.state !== '');

type Dialog = { kind: 'create' } | { kind: 'issue' | 'adopt' | 'narrow' | 'revoke-account' | 'revoke-token'; token?: ServiceToken };
const dialog = ref<Dialog | null>(null);
</script>

<template>
  <SettingsLayout active="service-accounts" subtitle="Contas de serviço" :user="user" :server-state="serverState">
    <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
    <p v-if="tokenError" class="notice" data-tone="err" role="alert">{{ tokenError }}</p>
    <p v-if="suspended" class="notice" data-tone="warn" role="status">Esta organização está suspensa: o SERVER permite a leitura onde puder e nega as ações até ela voltar.</p>

    <SecretDialog v-if="secret" :token="secret" @close="closeSecret" />
    <CreateDialog v-if="dialog?.kind === 'create'" :organization-id="organizationId" :roles="roles" @close="dialog = null" />
    <ActionDialog v-else-if="dialog && selected?.account" :kind="dialog.kind" :organization-id="organizationId" :account="selected.account" :token="dialog.token" :roles="roles" @close="dialog = null" />

    <div v-if="accounts.state === 'forbidden'" class="panel">
      <div class="state">
        <strong>Sem permissão para ver as contas de serviço</strong>
        <span>Só administradores da organização e administradores globais veem e gerenciam contas de serviço: credenciais de automação com escopo e validade próprios. Operadores e leitores usam a sessão da própria conta.</span>
      </div>
    </div>

    <div v-else-if="accounts.state === 'unavailable'" class="panel">
      <div class="state state-error" role="alert">
        <strong>Não foi possível consultar as contas de serviço</strong>
        <span>O SERVER não respondeu. Nenhuma lista é exibida sem a confirmação dele e nada foi alterado.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
      </div>
    </div>

    <template v-else>
      <div class="panel">
        <div class="panel-actions">
          <div>
            <h2 class="panel-title">Contas de serviço</h2>
            <p class="panel-desc">Credenciais nomeadas para automação (a CLI sem terminal, por exemplo). Cada conta age como a pessoa que a criou, restrita ao papel e aos escopos escolhidos, nunca com mais poder que ela. Os tokens têm prazo curto e o valor aparece uma única vez.</p>
          </div>
          <button class="ui-btn ui-btn-primary" type="button" @click="dialog = { kind: 'create' }">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Nova conta de serviço
          </button>
        </div>
      </div>

      <form class="toolbar" role="search" @submit.prevent="runSearch">
        <label class="search">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg>
          <span class="sr-only">Buscar conta pelo nome</span>
          <input v-model="search" type="search" maxlength="120" placeholder="Buscar conta pelo nome">
        </label>
        <nav class="chips" aria-label="Filtrar por estado">
          <Link v-for="state in STATES" :key="state.value" class="chip" :href="`${base}${query({ state: state.value || undefined })}`" :aria-current="filters.state === state.value ? 'page' : undefined" preserve-scroll>{{ state.label }}</Link>
        </nav>
        <button class="sr-only" type="submit">Buscar</button>
      </form>

      <div class="list-card" :aria-busy="loading">
        <div v-if="accounts.data.length === 0" class="state">
          <strong>{{ filtered ? 'Nenhuma conta corresponde ao filtro' : 'Nenhuma conta de serviço' }}</strong>
          <span>{{ filtered ? 'Ajuste a busca ou o estado.' : 'Crie uma para automação, como a CLI sem terminal.' }}</span>
          <Link v-if="filtered" class="ui-btn ui-btn-outline" :href="base">Limpar filtros</Link>
          <button v-else class="ui-btn ui-btn-primary" type="button" @click="dialog = { kind: 'create' }">Nova conta de serviço</button>
        </div>
        <template v-else>
          <div class="grid-table grant-grid" role="table" aria-label="Contas de serviço">
            <div class="row row-head" role="row">
              <span role="columnheader">Conta</span><span role="columnheader">Papel e escopos</span><span role="columnheader">Estado</span><span role="columnheader">Dono</span><span role="columnheader">Tokens ativos</span>
            </div>
            <div v-for="account in accounts.data" :key="account.id" class="row" role="row">
              <span class="person-copy" role="cell"><Link class="person-name" :href="`${base}${query({ account: account.id })}`" :aria-current="selected?.account?.id === account.id ? 'true' : undefined">{{ account.name }}</Link><span v-if="account.description" class="person-sub" :title="account.description">{{ account.description }}</span></span>
              <span role="cell">{{ roleName(roles.data, account.role) }}<span class="field-hint" :title="account.scopes.map((scope) => permissionLabel(roles.data, scope)).join(', ')"> · {{ account.scopes.length }} {{ account.scopes.length === 1 ? 'escopo' : 'escopos' }}</span></span>
              <span role="cell"><StatusPill v-bind="ACCOUNT_STATE[account.state]" /></span>
              <span role="cell"><span class="only-mobile">Dono </span>{{ account.owner.username ?? account.owner.id }}</span>
              <span role="cell"><span class="only-mobile">Tokens ativos </span>{{ account.active_tokens }}</span>
            </div>
          </div>
          <div v-if="accounts.nextCursor" class="list-foot">
            <span>Há mais contas</span>
            <nav class="foot-actions" aria-label="Paginação de contas"><Link class="page-btn" :href="`${base}${query({ cursor: accounts.nextCursor })}`">Próxima página ›</Link></nav>
          </div>
        </template>
      </div>

      <template v-if="selected">
        <Detail v-if="selected.state === 'ready' && selected.account" :account="selected.account" :tokens="selected.tokens" :roles="roles" @action="(kind, token) => (dialog = { kind, token })" />
        <div v-else class="panel">
          <div class="state" :class="{ 'state-error': selected.state === 'unavailable' }" role="status">
            <strong>{{ selected.state === 'missing' ? 'Conta não encontrada nesta organização' : selected.state === 'forbidden' ? 'Sem permissão para ver esta conta' : 'Não foi possível consultar a conta' }}</strong>
            <span>{{ selected.state === 'unavailable' ? 'O SERVER não respondeu. Nada foi alterado.' : 'Escolha outra conta na lista.' }}</span>
          </div>
        </div>
      </template>
    </template>
  </SettingsLayout>
</template>

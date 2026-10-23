<script setup lang="ts">
import { Link, router } from '@inertiajs/vue3';
import { computed, ref } from 'vue';
import AccessProfileForm from '../../Components/AccessProfileForm.vue';
import AccessSessionList from '../../Components/AccessSessionList.vue';
import AppLayout from '../../Components/AppLayout.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { roleName, type RoleCatalog } from '../../lib/accessCatalog';
import { formatUnix } from '../../lib/accessTime';
import { initials } from '../../lib/labels';
import { useNavigating } from '../../lib/navigating';

type Account = { id: string; username: string; email: string | null; display_name: string; is_global_administrator: boolean; status: 'active' | 'suspended'; revision: number; last_login_at_unix_seconds: number | null };
type Membership = { organization_id: string; organization_name: string; organization_status: 'active' | 'suspended'; role: string; status: 'active' | 'revoked'; revision: number };
type Session = { id: string; created_at_unix_seconds: number; last_activity_at_unix_seconds: number; expires_at_unix_seconds: number; origin: string | null };
type Page<T> = { state: 'ready' | 'forbidden' | 'unavailable'; data: T[]; nextCursor: string | null };
const props = defineProps<{
  user: { id?: string; username: string; display_name: string; is_global_administrator: boolean } | null;
  account: Account | null;
  serverState: 'ready' | 'unavailable';
  memberships: Page<Membership>;
  sessions: Page<Session>;
  roles: RoleCatalog;
  success?: string | null;
}>();

const loading = useNavigating();
const editOpen = ref(false);
const statusError = ref('');
const base = computed(() => `/users/${encodeURIComponent(props.account?.id ?? '')}`);
const isSelf = computed(() => props.account !== null && props.user?.id === props.account.id);

function changeStatus(): void {
  const account = props.account;
  if (!account) return;
  const status = account.status === 'active' ? 'suspended' : 'active';
  const verb = status === 'suspended' ? 'suspender' : 'reativar';
  if (!window.confirm(`Deseja ${verb} a conta ${account.username}?${status === 'suspended' ? ' Todas as sessões dela serão encerradas.' : ''}`)) return;
  statusError.value = '';
  router.patch(`/users/${encodeURIComponent(account.id)}`, {
    status, revision: account.revision, idempotency_key: window.crypto.randomUUID(),
  }, { preserveScroll: true, onError: (problems) => { statusError.value = String(problems.user || 'A alteração não foi aplicada.'); } });
}
</script>

<template>
  <AppLayout title="Conta" :subtitle="account?.username" :user="user" :server-state="serverState">
    <div class="screen" data-screen-label="Conta" :aria-busy="loading">
      <div class="section-head">
        <Link class="page-btn" href="/users"><span aria-hidden="true">‹&nbsp;</span>Contas</Link>
      </div>

      <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
      <p v-if="statusError" class="notice" data-tone="err" role="alert">{{ statusError }}</p>

      <div v-if="!account" class="panel">
        <div class="state state-error" role="alert">
          <strong>Não foi possível consultar a conta.</strong>
          <span>Os dados não estão atualizados e nenhuma alteração foi declarada como concluída.</span>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
        </div>
      </div>

      <template v-else>
        <section class="panel" aria-labelledby="account-title">
          <div class="panel-head">
            <div class="person">
              <span class="person-avatar" aria-hidden="true">{{ initials(account.display_name) }}</span>
              <span class="person-copy">
                <h2 id="account-title" class="panel-title">{{ account.display_name }}</h2>
                <span class="person-sub mono">{{ account.username }}<template v-if="account.email"> · {{ account.email }}</template></span>
              </span>
            </div>
            <div class="foot-actions">
              <button class="ui-btn ui-btn-outline" type="button" @click="editOpen = true">Editar perfil</button>
              <button class="ui-btn ui-btn-outline" :class="{ 'ui-btn-danger': account.status === 'active' }" type="button" @click="changeStatus">{{ account.status === 'active' ? 'Suspender conta' : 'Reativar conta' }}</button>
            </div>
          </div>
          <div class="sub-list">
            <div class="sub-row"><span class="sub-copy"><span class="sub-name">Estado</span></span><StatusPill :tone="account.status === 'active' ? 'ok' : 'warn'" :label="account.status === 'active' ? 'Ativa' : 'Suspensa'" /></div>
            <div class="sub-row"><span class="sub-copy"><span class="sub-name">Acesso global</span></span><span v-if="account.is_global_administrator" class="pill-role">{{ roleName(roles.data, 'global_administrator') }}</span><span v-else class="pill-role muted">Sem acesso global</span></div>
            <div class="sub-row"><span class="sub-copy"><span class="sub-name">Último acesso</span></span><span>{{ formatUnix(account.last_login_at_unix_seconds, 'Nunca acessou') }}</span></div>
          </div>
        </section>

        <section class="panel" aria-labelledby="memberships-title">
          <div><h2 id="memberships-title" class="panel-title">Vínculos com organizações</h2><p class="panel-desc">Cada vínculo dá à conta um papel local em uma organização. Vínculos revogados e organizações suspensas aparecem com o estado.</p></div>
          <div v-if="memberships.state === 'unavailable'" class="state state-error" role="alert">
            <strong>Não foi possível consultar os vínculos.</strong>
            <span>A lista não está atualizada. Nenhum vínculo foi alterado.</span>
            <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
          </div>
          <div v-else-if="memberships.state === 'forbidden'" class="state" role="status"><strong>Sem permissão para ver os vínculos</strong><span>O SERVER não liberou esta lista para a sua conta.</span></div>
          <div v-else-if="memberships.data.length === 0" class="state">
            <strong>Nenhum vínculo com organizações</strong>
            <span>{{ account.is_global_administrator ? 'Administradores globais acessam qualquer organização, com auditoria, mesmo sem vínculo.' : 'Adicione a conta como membro na tela Membros de uma organização.' }}</span>
          </div>
          <ul v-else class="sub-list" aria-label="Vínculos">
            <li v-for="membership in memberships.data" :key="membership.organization_id" class="sub-row">
              <span class="ini" aria-hidden="true">{{ initials(membership.organization_name) }}</span>
              <div class="sub-copy">
                <div class="sub-name"><Link :href="`/organizations/${encodeURIComponent(membership.organization_id)}/members`">{{ membership.organization_name }}</Link></div>
                <p class="panel-desc">Papel: {{ roleName(roles.data, membership.role) }}</p>
              </div>
              <StatusPill :tone="membership.status === 'active' ? 'ok' : 'neutral'" :label="membership.status === 'active' ? 'Vínculo ativo' : 'Vínculo revogado'" />
              <StatusPill v-if="membership.organization_status === 'suspended'" tone="warn" label="Organização suspensa" />
            </li>
          </ul>
          <nav v-if="memberships.nextCursor" class="panel-foot" aria-label="Paginação de vínculos"><Link class="page-btn" :href="`${base}?memberships_cursor=${encodeURIComponent(memberships.nextCursor)}`">Mais vínculos ›</Link></nav>
        </section>

        <section class="panel" aria-labelledby="sessions-title">
          <div><h2 id="sessions-title" class="panel-title">Sessões ativas</h2><p class="panel-desc">Sessões abertas por esta conta. Encerrar uma obriga quem a usa a entrar de novo.</p></div>
          <AccessSessionList
            :sessions="sessions"
            :item-url="(id) => `${base}/sessions/${encodeURIComponent(id)}`"
            :bulk="{ label: 'Encerrar todas as sessões', url: `${base}/sessions`, method: 'delete', confirm: `Encerrar todas as sessões de ${account.username}?${isSelf ? ' Isso inclui a sessão que você está usando agora.' : ''}` }"
            :next-href="(cursor) => `${base}?sessions_cursor=${encodeURIComponent(cursor)}`"
            empty-text="Nenhuma sessão ativa nesta conta"
          />
        </section>
      </template>
    </div>

    <ModalDialog v-if="editOpen && account" title="Editar perfil" :subtitle="`Conta ${account.username}`" @close="editOpen = false">
      <AccessProfileForm :account="account" :endpoint="`${base}/profile`" :scope="`user-profile:${account.id}`" dialog @done="editOpen = false" @cancel="editOpen = false" />
    </ModalDialog>
  </AppLayout>
</template>

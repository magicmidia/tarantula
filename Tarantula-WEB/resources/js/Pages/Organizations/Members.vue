<script setup lang="ts">
import { Link, router, useForm } from '@inertiajs/vue3';
import { computed, ref } from 'vue';
import AccessGrantsPanel from '../../Components/AccessGrantsPanel.vue';
import AccessRoleCards from '../../Components/AccessRoleCards.vue';
import AppLayout from '../../Components/AppLayout.vue';
import Dropdown from '../../Components/Dropdown.vue';
import FieldError from '../../Components/FieldError.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { assignableRoles, roleName, type RoleCatalog } from '../../lib/accessCatalog';
import type { Grant, GrantLimit, Named } from '../../lib/accessGrants';
import { initials } from '../../lib/labels';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { useNavigating } from '../../lib/navigating';

type User = { id?: string; username: string; display_name: string; is_global_administrator: boolean };
// O papel é o id do catálogo de papéis (GET /roles); a WEB não guarda a lista.
type LocalRole = string;
type Member = {
  user_id: string;
  username: string;
  display_name: string;
  role: LocalRole;
  status: 'active' | 'revoked';
  revision: number;
};
const props = defineProps<{
  user: User | null;
  organizationId: string;
  members: Member[];
  nextCursor?: string | null;
  listComplete?: boolean;
  serverState: 'ready' | 'unavailable';
  success?: string | null;
  roles: RoleCatalog;
  grants: { state: 'ready' | 'forbidden' | 'unavailable'; data: Grant[]; nextCursor: string | null; filter: string };
  grantLimits: { state: 'ready' | 'unavailable'; data: GrantLimit[] };
  sites: { state: 'ready' | 'forbidden' | 'unavailable'; data: Named[] };
  assetOptions?: { state: string; data: Named[]; more: boolean };
}>();

const addOpen = ref(false);
const editing = ref<Member | null>(null);
const grantsPanel = ref<InstanceType<typeof AccessGrantsPanel> | null>(null);
// Sem o catálogo não há o que escolher: criar vínculo espera por ele (o SERVER é a fonte dos papéis).
const roleOptions = computed(() => assignableRoles(props.roles.data));
const operators = computed(() => props.members.filter((member) => member.status === 'active' && member.role === 'operator' && member.user_id !== props.user?.id));
const loading = useNavigating();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/members`);
const createForm = useForm({ username: '', role: 'reader' as LocalRole, idempotency_key: window.crypto.randomUUID() as string });
const updateForm = useForm({ role: 'reader' as LocalRole, status: 'active' as Member['status'], revision: 1, idempotency_key: '' });
const errors = computed(() => createForm.errors as Record<string, string>);
const updateErrors = computed(() => updateForm.errors as Record<string, string>);
// Contagem só de vínculos ativos e só quando a página cobre todos os membros; senão, sem número.
const counts = computed(() => {
  if (!props.listComplete) return {};
  const active = props.members.filter((member) => member.status === 'active');
  return Object.fromEntries(roleOptions.value.map(({ id }) => [id, active.filter((member) => member.role === id).length]));
});
// A mesma alteração repetida (ex.: resposta perdida) reaproveita a Idempotency-Key.
const keys = new Map<string, string>();

function closeAdd() { addOpen.value = false; createForm.clearErrors(); }
async function addMember() {
  const scope = `member-create:${props.organizationId}`;
  createForm.idempotency_key = await idempotencyKey(scope, { username: createForm.username, role: createForm.role });
  createForm.post(base.value, {
    onSuccess: () => { forgetIdempotencyKey(scope); addOpen.value = false; createForm.reset(); createForm.idempotency_key = window.crypto.randomUUID(); },
  });
}
function startEdit(member: Member) {
  editing.value = member;
  updateForm.clearErrors();
  updateForm.role = member.role;
  updateForm.status = member.status;
}
function closeEdit() { editing.value = null; updateForm.clearErrors(); }
function saveMember() {
  const member = editing.value;
  if (!member || (updateForm.role === member.role && updateForm.status === member.status)) return;
  const fingerprint = `${member.user_id}:${member.revision}:${updateForm.role}:${updateForm.status}`;
  if (!keys.has(fingerprint)) keys.set(fingerprint, window.crypto.randomUUID());
  updateForm.revision = member.revision;
  updateForm.idempotency_key = keys.get(fingerprint)!;
  updateForm.patch(`${base.value}/${encodeURIComponent(member.user_id)}`, {
    preserveScroll: true,
    onSuccess: () => { keys.delete(fingerprint); editing.value = null; },
  });
}
const unchanged = computed(() => !editing.value || (updateForm.role === editing.value.role && updateForm.status === editing.value.status));
</script>

<template>
  <AppLayout title="Membros e permissões" :user="user" :server-state="serverState">
    <div class="screen" data-screen-label="Usuários e permissões">
      <AccessRoleCards :roles="roles" :counts="counts" count-hint="Vínculos ativos nesta organização" />

      <div class="section-head">
        <h2 class="section-title">Membros <span v-if="listComplete" class="section-count">· {{ members.length }}</span></h2>
        <button v-if="serverState === 'ready'" class="ui-btn ui-btn-primary" type="button" :disabled="roleOptions.length === 0" :title="roleOptions.length === 0 ? 'Os papéis não carregaram; recarregue a página.' : undefined" @click="addOpen = true">Adicionar membro</button>
      </div>

      <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>

      <div class="list-card" :aria-busy="loading">
        <div v-if="serverState === 'unavailable'" class="state state-error" role="alert">
          <strong>Não foi possível consultar o SERVER.</strong>
          <span>Os vínculos não estão atualizados. Nenhuma alteração foi declarada como concluída.</span>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
        </div>
        <div v-else-if="members.length === 0" class="state">
          <strong>Nenhum membro vinculado</strong>
          <span>Adicione uma conta existente para conceder acesso a esta organização.</span>
        </div>
        <template v-else>
          <div class="grid-table user-grid" role="table" aria-label="Membros da organização">
            <div class="row row-head" role="row">
              <span role="columnheader">Conta</span><span role="columnheader">Papel</span><span role="columnheader">Vínculo</span><span role="columnheader"><span class="sr-only">Ações</span></span>
            </div>
            <div v-for="member in members" :key="member.user_id" class="row" role="row">
              <span class="person" role="cell">
                <span class="person-avatar" aria-hidden="true">{{ initials(member.display_name) }}</span>
                <span class="person-copy"><span class="person-name">{{ member.display_name }}</span><span class="person-sub">{{ member.username }}</span></span>
              </span>
              <span class="c-role" role="cell"><span class="pill-role">{{ roleName(roles.data, member.role) }}</span></span>
              <span class="c-state" role="cell"><StatusPill :tone="member.status === 'active' ? 'ok' : 'neutral'" :label="member.status === 'active' ? 'Ativo' : 'Revogado'" /></span>
              <span class="c-menu" role="cell">
                <Dropdown :label="`Ações de ${member.username}`" menu>
                  <template #default="{ close }">
                    <button class="menu-item" type="button" role="menuitem" @click="close(); startEdit(member)">Editar vínculo</button>
                    <button v-if="member.role === 'operator' && member.status === 'active' && member.user_id !== user?.id && grants.state === 'ready'" class="menu-item" type="button" role="menuitem" @click="close(); grantsPanel?.openCreate(member.user_id)">Conceder permissão de operação</button>
                  </template>
                </Dropdown>
              </span>
            </div>
          </div>
          <div v-if="nextCursor" class="list-foot">
            <span>Há mais membros</span>
            <nav class="foot-actions" aria-label="Paginação de membros"><Link class="page-btn" :href="`${base}?cursor=${encodeURIComponent(nextCursor)}`">Próxima página ›</Link></nav>
          </div>
        </template>
      </div>

      <AccessGrantsPanel
        v-if="serverState === 'ready'" ref="grantsPanel" :organization-id="organizationId" :viewer-id="user?.id" :grants="grants" :limits="grantLimits"
        :sites="sites" :asset-options="assetOptions" :roles="roles" :operators="operators"
      />
    </div>

    <ModalDialog v-if="addOpen" title="Adicionar membro" subtitle="Vincule uma identidade já provisionada a esta organização." @close="closeAdd">
      <form @submit.prevent="addMember">
        <div class="dlg-body">
          <div class="field"><label for="member-username">Usuário existente <span class="req" aria-hidden="true">*</span></label><input id="member-username" v-model="createForm.username" class="ui-input" maxlength="64" autocomplete="off" autocapitalize="none" spellcheck="false" required autofocus :aria-invalid="Boolean(errors.username)" :aria-describedby="errors.username ? 'member-username-error' : undefined"><FieldError id="member-username-error" :message="errors.username" /></div>
          <div class="field"><label for="member-role">Papel inicial</label><span class="ui-select"><select id="member-role" v-model="createForm.role" class="ui-input"><option v-for="role in roleOptions" :key="role.id" :value="role.id">{{ role.name }}</option></select></span></div>
          <p class="field-hint wide">A identidade global precisa estar provisionada antes de ser vinculada.</p>
          <p v-if="errors.membership" class="notice wide" data-tone="err" role="alert">{{ errors.membership }}</p>
          <p v-if="errors.role" class="notice wide" data-tone="err" role="alert">{{ errors.role }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="closeAdd">Cancelar</button>
            <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="createForm.processing">{{ createForm.processing ? 'Salvando…' : 'Criar vínculo' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>

    <ModalDialog v-if="editing" title="Editar vínculo" :subtitle="`${editing.display_name} · ${editing.username}`" @close="closeEdit">
      <form @submit.prevent="saveMember">
        <div class="dlg-body">
          <div class="field"><label for="edit-role">Papel</label><span class="ui-select"><select id="edit-role" v-model="updateForm.role" class="ui-input"><option v-for="role in roleOptions" :key="role.id" :value="role.id">{{ role.name }}</option><option v-if="!roleOptions.some((role) => role.id === editing?.role)" :value="editing?.role">{{ editing ? roleName(roles.data, editing.role) : '' }}</option></select></span></div>
          <div class="field"><label for="edit-status">Vínculo</label><span class="ui-select"><select id="edit-status" v-model="updateForm.status" class="ui-input"><option value="active">Ativo</option><option value="revoked">Revogado</option></select></span></div>
          <p v-if="updateErrors.membership" class="notice wide" data-tone="err" role="alert">{{ updateErrors.membership }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="closeEdit">Cancelar</button>
            <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="updateForm.processing || unchanged">{{ updateForm.processing ? 'Salvando…' : 'Salvar alterações' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>
  </AppLayout>
</template>

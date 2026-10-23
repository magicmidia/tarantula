<script setup lang="ts">
import { Link, router, useForm } from '@inertiajs/vue3';
import { computed, ref } from 'vue';
import { initials } from '../lib/labels';
import { forgetIdempotencyKey, idempotencyKey } from '../lib/idempotency';
import { useNavigating } from '../lib/navigating';
import Dropdown from './Dropdown.vue';
import FieldError from './FieldError.vue';
import ModalDialog from './ModalDialog.vue';
import StatusPill from './StatusPill.vue';

type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
type Organization = { id: string; name: string; status: 'active' | 'suspended'; revision: number };
const props = defineProps<{
  user: User | null; organizations: Organization[]; nextCursor?: string | null;
  serverState: 'ready' | 'unavailable'; success?: string | null; basePath: string;
}>();

const createOpen = ref(false);
const statusError = ref('');
const loading = useNavigating();
const form = useForm({ name: '', idempotency_key: window.crypto.randomUUID() as string });
const errors = computed(() => form.errors as Record<string, string>);
// W1: renomear (PATCH com If-Match). O nome duplicado volta do SERVER como erro do campo.
const renaming = ref<Organization | null>(null);
const rename = useForm({ name: '', revision: 1, idempotency_key: '' });
const renameErrors = computed(() => rename.errors as Record<string, string>);
const canManage = computed(() => props.user?.is_global_administrator === true);

function closeCreate() { createOpen.value = false; form.clearErrors(); }
async function createOrganization() {
  form.idempotency_key = await idempotencyKey('organization-create', { name: form.name });
  form.post('/organizations', { onSuccess: () => { forgetIdempotencyKey('organization-create'); createOpen.value = false; form.reset(); form.idempotency_key = window.crypto.randomUUID(); } });
}
function startRename(organization: Organization) {
  rename.clearErrors();
  rename.name = organization.name;
  renaming.value = organization;
}
async function renameOrganization() {
  const organization = renaming.value;
  if (!organization || rename.name === organization.name) return;
  const scope = `organization-rename:${organization.id}`;
  const sent = { name: rename.name, revision: organization.revision };
  const key = await idempotencyKey(scope, sent);
  rename.transform(() => ({ ...sent, idempotency_key: key })).patch(`/organizations/${encodeURIComponent(organization.id)}/name`, {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); renaming.value = null; },
  });
}
function changeStatus(organization: Organization) {
  const status = organization.status === 'active' ? 'suspended' : 'active';
  const verb = status === 'suspended' ? 'suspender' : 'reativar';
  if (!window.confirm(`Deseja ${verb} a organização ${organization.name}?`)) return;
  statusError.value = '';
  router.patch(`/organizations/${encodeURIComponent(organization.id)}`, {
    status, revision: organization.revision, idempotency_key: window.crypto.randomUUID(),
  }, { preserveScroll: true, onError: (problems) => { statusError.value = String(problems.organization || 'A alteração não foi aplicada.'); } });
}
</script>

<template>
  <section class="panel" aria-labelledby="organizations-title" :aria-busy="loading">
    <div class="panel-head">
      <div><h2 id="organizations-title" class="panel-title">Organizações</h2><p class="panel-desc">Espaços isolados para equipes e ativos de rede. A lista vem diretamente do SERVER.</p></div>
      <button v-if="canManage && serverState === 'ready'" class="ui-btn ui-btn-primary" type="button" @click="createOpen = true">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Nova organização
      </button>
    </div>

    <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
    <p v-if="statusError" class="notice" data-tone="err" role="alert">{{ statusError }}</p>

    <div v-if="serverState === 'unavailable'" class="state state-error" role="alert">
      <strong>Não foi possível consultar o SERVER.</strong>
      <span>As informações não estão atualizadas. Nenhuma alteração foi declarada como concluída.</span>
      <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
    </div>
    <div v-else-if="organizations.length === 0" class="state">
      <strong>Nenhuma organização disponível</strong>
      <span>{{ canManage ? 'Crie a primeira organização para começar a cadastrar ativos.' : 'Sua conta ainda não tem vínculo com nenhuma organização. Peça a um administrador.' }}</span>
    </div>
    <ul v-else class="sub-list">
      <li v-for="organization in organizations" :key="organization.id" class="sub-row">
        <span class="ini" aria-hidden="true">{{ initials(organization.name) }}</span>
        <div class="sub-copy"><div class="sub-name">{{ organization.name }}</div><div class="sub-meta mono">{{ organization.id }}</div></div>
        <StatusPill :tone="organization.status === 'active' ? 'ok' : 'warn'" :label="organization.status === 'active' ? 'Ativa' : 'Suspensa'" />
        <Link class="ui-btn ui-btn-outline" :href="`/organizations/${encodeURIComponent(organization.id)}/assets`">Dispositivos</Link>
        <Link class="ui-btn ui-btn-outline" :href="`/organizations/${encodeURIComponent(organization.id)}/members`">Membros</Link>
        <Dropdown v-if="canManage" :label="`Ações de ${organization.name}`" menu>
          <template #default="{ close }">
            <button class="menu-item" type="button" role="menuitem" @click="close(); startRename(organization)">Renomear organização</button>
            <button class="menu-item" type="button" role="menuitem" :data-danger="organization.status === 'active' || undefined" @click="close(); changeStatus(organization)">{{ organization.status === 'active' ? 'Suspender organização' : 'Reativar organização' }}</button>
          </template>
        </Dropdown>
      </li>
    </ul>
    <nav v-if="nextCursor" class="panel-foot" aria-label="Paginação de organizações">
      <Link class="page-btn" :href="`${basePath}?cursor=${encodeURIComponent(nextCursor)}`">Próxima página ›</Link>
    </nav>

    <ModalDialog v-if="createOpen" title="Nova organização" subtitle="Cria um espaço isolado para equipes e ativos de rede." @close="closeCreate">
      <form @submit.prevent="createOrganization">
        <div class="dlg-body">
          <div class="field wide">
            <label for="organization-name">Nome da organização <span class="req" aria-hidden="true">*</span></label>
            <input id="organization-name" v-model="form.name" class="ui-input" maxlength="160" required autofocus :aria-invalid="Boolean(errors.name || errors.organization)" :aria-describedby="errors.name ? 'organization-name-error' : errors.organization ? 'organization-error' : undefined">
            <FieldError id="organization-name-error" :message="errors.name" />
            <FieldError id="organization-error" :message="errors.organization" />
          </div>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="closeCreate">Cancelar</button>
            <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Salvando…' : 'Criar organização' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>

    <ModalDialog v-if="renaming" title="Renomear organização" subtitle="O nome é único na instalação, sem diferenciar maiúsculas de minúsculas." @close="renaming = null">
      <form @submit.prevent="renameOrganization">
        <div class="dlg-body">
          <div class="field wide">
            <label for="organization-rename">Novo nome <span class="req" aria-hidden="true">*</span></label>
            <input id="organization-rename" v-model="rename.name" class="ui-input" maxlength="160" required autofocus :aria-invalid="Boolean(renameErrors.name || renameErrors.organization)" :aria-describedby="renameErrors.name ? 'organization-rename-error' : renameErrors.organization ? 'organization-rename-general' : undefined">
            <FieldError id="organization-rename-error" :message="renameErrors.name" />
            <FieldError id="organization-rename-general" :message="renameErrors.organization" />
          </div>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="renaming = null">Cancelar</button>
            <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="rename.processing || rename.name === renaming.name">{{ rename.processing ? 'Salvando…' : 'Renomear' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>
  </section>
</template>

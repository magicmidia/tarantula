<script setup lang="ts">
import AppLayout from '../../Components/AppLayout.vue';
import FieldError from '../../Components/FieldError.vue';
import Dropdown from '../../Components/Dropdown.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import AccessRoleCards from '../../Components/AccessRoleCards.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { computed, ref } from 'vue';
import { Link, router, useForm } from '@inertiajs/vue3';
import { roleName, type RoleCatalog } from '../../lib/accessCatalog';
import { initials } from '../../lib/labels';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { useNavigating } from '../../lib/navigating';
import { generateTotpSecret, totpProvisioningUri } from '../../lib/totp';

type User = { id: string; username: string; email: string | null; display_name: string; is_global_administrator: boolean; status: 'active' | 'suspended'; revision: number };
const props = defineProps<{
  user: { username: string; display_name: string; is_global_administrator: boolean } | null; roles: RoleCatalog; users: User[];
  nextCursor?: string | null; listComplete?: boolean; serverState: 'ready' | 'unavailable'; success?: string | null;
}>();
const createOpen = ref(false);
const statusError = ref('');
const loading = useNavigating();
const form = useForm({ username: '', email: '', display_name: '', password: '', password_confirmation: '', totp_secret_base32: generateTotpSecret(), totp_code: '', is_global_administrator: false, idempotency_key: window.crypto.randomUUID() as string });
const errors = computed(() => form.errors as Record<string, string>);
const provisioningUri = computed(() => totpProvisioningUri(form.username || 'novo-usuario', form.totp_secret_base32));
// Só há número quando o dado existe: a lista é paginada, então a contagem de administradores globais
// só aparece quando a página cobre todas as contas. Papéis locais dependem de cada organização e não são contados aqui.
const counts = computed(() => {
  const result: Record<string, number> = {};
  if (props.listComplete) result.global_administrator = props.users.filter((account) => account.is_global_administrator).length;
  return result;
});

function newEnrollment(): void {
  form.reset('username', 'email', 'display_name', 'password', 'password_confirmation', 'totp_code');
  form.totp_secret_base32 = generateTotpSecret();
  form.is_global_administrator = false;
  form.idempotency_key = window.crypto.randomUUID();
}
function closeCreate(): void { createOpen.value = false; form.clearErrors(); }
// O PHP exige `password_confirmation` (confirmed) e não a repassa ao SERVER: o payload vai inteiro.
// A chave nasce do conteúdo: repetir depois de um resultado incerto reaproveita a chave; editar um campo gera outra.
// O código TOTP fica de fora (o SERVER confere o replay antes do código, e ele muda a cada 30 s).
async function createUser(): Promise<void> {
  const { idempotency_key: _key, totp_code: _code, ...content } = form.data();
  form.idempotency_key = await idempotencyKey('user-create', content);
  form.post('/users', {
    onSuccess: () => { forgetIdempotencyKey('user-create'); createOpen.value = false; newEnrollment(); },
  });
}
/** Campos do formulário apontam para o erro correspondente (aria-describedby) quando ele existe. */
const described = (field: string, extra = '') => [errors.value[field] ? `account-${field}-error` : '', extra].filter(Boolean).join(' ') || undefined;
function changeStatus(account: User): void {
  const status = account.status === 'active' ? 'suspended' : 'active';
  const verb = status === 'suspended' ? 'suspender' : 'reativar';
  if (!window.confirm(`Deseja ${verb} a conta ${account.username}?`)) return;
  statusError.value = '';
  router.patch(`/users/${encodeURIComponent(account.id)}`, {
    status, revision: account.revision, idempotency_key: window.crypto.randomUUID(),
  }, { preserveScroll: true, onError: (problems) => { statusError.value = String(problems.user || 'A alteração não foi aplicada.'); } });
}
</script>

<template>
  <AppLayout title="Usuários e permissões" subtitle="Contas da instalação e papéis fixos" :user="user" :server-state="serverState">
    <div class="screen" data-screen-label="Usuários e permissões">
      <AccessRoleCards :roles="roles" :counts="counts" count-hint="Administradores globais na instalação" />

      <div class="section-head">
        <h2 class="section-title">Contas <span v-if="listComplete" class="section-count">· {{ users.length }}</span></h2>
        <button v-if="serverState === 'ready'" class="ui-btn ui-btn-primary" type="button" @click="createOpen = true">Nova conta</button>
      </div>

      <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
      <p v-if="statusError" class="notice" data-tone="err" role="alert">{{ statusError }}</p>

      <div class="list-card" :aria-busy="loading">
        <div v-if="serverState === 'unavailable'" class="state state-error" role="alert">
          <strong>Não foi possível consultar o SERVER.</strong>
          <span>A lista de contas não está atualizada. Nenhuma alteração pendente foi declarada como concluída.</span>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
        </div>
        <div v-else-if="users.length === 0" class="state">
          <strong>Nenhuma conta cadastrada além da atual</strong>
          <span>Crie uma conta com senha e segundo fator verificados antes do commit.</span>
        </div>
        <template v-else>
          <div class="grid-table user-grid" role="table" aria-label="Contas">
            <div class="row row-head" role="row">
              <span role="columnheader">Conta</span><span role="columnheader">Acesso global</span><span role="columnheader">Estado</span><span role="columnheader"><span class="sr-only">Ações</span></span>
            </div>
            <div v-for="account in users" :key="account.id" class="row" role="row">
              <span class="person" role="cell">
                <span class="person-avatar" aria-hidden="true">{{ initials(account.display_name) }}</span>
                <span class="person-copy"><Link class="person-name" :href="`/users/${encodeURIComponent(account.id)}`">{{ account.display_name }}</Link><span class="person-sub">{{ account.username }}<template v-if="account.email"> · {{ account.email }}</template></span></span>
              </span>
              <span class="c-role" role="cell"><span v-if="account.is_global_administrator" class="pill-role">{{ roleName(roles.data, 'global_administrator') }}</span><span v-else class="pill-role muted">Sem acesso global</span></span>
              <span class="c-state" role="cell"><StatusPill :tone="account.status === 'active' ? 'ok' : 'warn'" :label="account.status === 'active' ? 'Ativa' : 'Suspensa'" /></span>
              <span class="c-menu" role="cell">
                <Dropdown :label="`Ações de ${account.username}`" menu>
                  <template #default="{ close }">
                    <Link class="menu-item" role="menuitem" :href="`/users/${encodeURIComponent(account.id)}`" @click="close()">Ver detalhes e sessões</Link>
                    <button class="menu-item" type="button" role="menuitem" :data-danger="account.status === 'active' || undefined" @click="close(); changeStatus(account)">{{ account.status === 'active' ? 'Suspender conta' : 'Reativar conta' }}</button></template>
                </Dropdown>
              </span>
            </div>
          </div>
          <div v-if="nextCursor" class="list-foot">
            <span>Há mais contas</span>
            <nav class="foot-actions" aria-label="Paginação de contas"><Link class="page-btn" :href="`/users?cursor=${encodeURIComponent(nextCursor)}`">Próxima página ›</Link></nav>
          </div>
        </template>
      </div>
    </div>

    <ModalDialog v-if="createOpen" title="Nova conta" subtitle="A conta só é criada depois que o SERVER validar a senha e o código do autenticador." @close="closeCreate">
      <form autocomplete="off" @submit.prevent="createUser">
        <div class="dlg-body">
          <div class="field"><label for="account-username">Nome de usuário <span class="req" aria-hidden="true">*</span></label><input id="account-username" v-model="form.username" class="ui-input" maxlength="64" autocomplete="off" autocapitalize="none" spellcheck="false" required autofocus :aria-invalid="Boolean(errors.username)" :aria-describedby="described('username')"><FieldError id="account-username-error" :message="errors.username" /></div>
          <div class="field"><label for="account-name">Nome de exibição <span class="req" aria-hidden="true">*</span></label><input id="account-name" v-model="form.display_name" class="ui-input" maxlength="120" autocomplete="off" required :aria-invalid="Boolean(errors.display_name)" :aria-describedby="described('display_name')"><FieldError id="account-display_name-error" :message="errors.display_name" /></div>
          <div class="field wide"><label for="account-email">E-mail (opcional)</label><input id="account-email" v-model="form.email" class="ui-input" type="email" maxlength="254" autocomplete="off" :aria-invalid="Boolean(errors.email)" :aria-describedby="described('email')"><FieldError id="account-email-error" :message="errors.email" /></div>
          <div class="field"><label for="account-password">Senha inicial <span class="req" aria-hidden="true">*</span></label><input id="account-password" v-model="form.password" class="ui-input" type="password" maxlength="1024" autocomplete="new-password" required :aria-invalid="Boolean(errors.password)" :aria-describedby="described('password', 'account-password-hint')"><small id="account-password-hint" class="field-hint">Use uma frase-senha longa; o SERVER confere a política.</small><FieldError id="account-password-error" :message="errors.password" /></div>
          <div class="field"><label for="account-password-confirm">Confirme a senha <span class="req" aria-hidden="true">*</span></label><input id="account-password-confirm" v-model="form.password_confirmation" class="ui-input" type="password" maxlength="1024" autocomplete="new-password" required></div>
          <section class="enrollment-panel wide" aria-labelledby="enrollment-title">
            <h3 id="enrollment-title">Configure o autenticador antes de salvar</h3>
            <p>Cadastre esta chave no aplicativo autenticador. Ela é exibida somente neste formulário; não a compartilhe por canais inseguros.</p>
            <label id="account-totp-secret-label">Chave manual Base32</label>
            <code id="account-totp-secret" class="enrollment-secret" role="textbox" aria-readonly="true" tabindex="0" aria-labelledby="account-totp-secret-label">{{ form.totp_secret_base32 }}</code>
            <label for="account-totp-code">Código atual do autenticador <span class="req" aria-hidden="true">*</span></label>
            <input id="account-totp-code" v-model="form.totp_code" class="ui-input otp-input" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required :aria-invalid="Boolean(errors.totp_code)" :aria-describedby="described('totp_code')">
            <FieldError id="account-totp_code-error" :message="errors.totp_code" />
            <details><summary>URI de configuração manual</summary><code class="enrollment-uri">{{ provisioningUri }}</code></details>
          </section>
          <label class="check wide"><input v-model="form.is_global_administrator" type="checkbox"> {{ roleName(roles.data, 'global_administrator') }} (acesso auditado a todas as organizações)</label>
          <p class="field-hint wide">A senha e o segredo TOTP são enviados somente ao SERVER para validação e persistência cifrada. O formulário nunca os recupera do servidor.</p>
          <p v-if="errors.user" class="notice wide" data-tone="err" role="alert">{{ errors.user }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="closeCreate">Cancelar</button>
            <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Validando e salvando…' : 'Validar TOTP e criar conta' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>
  </AppLayout>
</template>

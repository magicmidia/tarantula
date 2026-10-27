<script setup lang="ts">
import PanelState from './PanelState.vue';
import OperationConfirm from './OperationConfirm.vue';
import StatusPill from '../StatusPill.vue';
import FieldError from '../FieldError.vue';
import { computed, ref } from 'vue';
import { when, type Panel } from '../../lib/configView';
import { credentialTypeLabel, nextPriority, type CredentialProfile, type LinkedCredential } from '../../lib/operations';
import { useAction } from '../../lib/useAction';

// Credenciais vinculadas (03-T9): só metadados (nome, tipo, validade). O SERVER guarda o segredo cifrado e NUNCA o devolve; esta tela
// não tem onde mostrá-lo. Vincular não habilita Telnet nem dá permissão de operar. Só administradores leem e mudam os vínculos.
const props = defineProps<{
  organizationId: string; assetId: string; hostname: string; isAdministrator: boolean;
  credentials: { links: Panel<LinkedCredential[]>; profiles: Panel<CredentialProfile[]> & { truncated: boolean } } | null;
}>();

const LIMIT = 8;
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/assets/${encodeURIComponent(props.assetId)}/credentials`);
const links = computed(() => props.credentials?.links.data ?? []);
const free = computed(() => (props.credentials?.profiles.data ?? []).filter((profile) => !links.value.some((link) => link.credential_id === profile.id)));
const full = computed(() => links.value.length >= LIMIT);

const profile = ref('');
const priority = ref(nextPriority(links.value));
const missing = ref(false);
const link = useAction(`credential-link:${props.assetId}`);
const linkErrors = link.errors;
function submitLink() {
  missing.value = profile.value === '';
  if (missing.value) return;
  link.run('post', base.value, { credential_id: profile.value, priority: Number(priority.value), return_tab: 'seguranca' }, () => { profile.value = ''; priority.value = nextPriority(links.value) + 1; });
}

const unlinking = ref<LinkedCredential | null>(null);
const unlink = useAction(`credential-unlink:${props.assetId}`);
function confirmUnlink() {
  if (unlinking.value) unlink.run('delete', `${base.value}/${encodeURIComponent(unlinking.value.credential_id)}`, { revision: unlinking.value.revision, return_tab: 'seguranca' }, () => { unlinking.value = null; });
}
</script>

<template>
  <section class="panel" aria-labelledby="v3-creds-title">
    <div class="panel-head">
      <div>
        <h3 id="v3-creds-title" class="section-title">Credenciais vinculadas</h3>
        <p class="panel-desc">Os perfis que o AGENT tenta neste dispositivo, na ordem da prioridade (1 primeiro). A tela mostra só o nome, o tipo e a validade: o segredo fica cifrado no SERVER e nunca é exibido.</p>
      </div>
    </div>

    <p v-if="!isAdministrator" class="notice" role="status">Os vínculos de credencial só são visíveis e alterados por administradores da organização; o SERVER recusa a leitura aos demais papéis.</p>
    <PanelState v-else-if="!credentials || credentials.links.state !== 'ready'" :state="credentials?.links.state ?? 'unavailable'" what="as credenciais vinculadas" />
    <template v-else>
      <div v-if="links.length === 0" class="state">
        <strong>Nenhuma credencial vinculada</strong>
        <span>Sem perfil vinculado, as coletas deste dispositivo falham por falta de credencial. Vincule um perfil abaixo.</span>
      </div>
      <ul v-else class="v3-list" aria-label="Credenciais vinculadas">
        <li v-for="item in links" :key="item.credential_id" class="v3-item">
          <div class="v3-item-head">
            <div class="v3-item-title">
              <strong>{{ item.name }}</strong>
              <span class="w4-note">{{ credentialTypeLabel(item.type) }} · prioridade {{ item.priority }}</span>
            </div>
            <StatusPill :tone="item.state === 'active' ? 'ok' : 'err'" :label="item.state === 'active' ? 'Ativa' : 'Expirada'" />
          </div>
          <p class="w4-note">{{ item.expires_at_unix_seconds ? `${item.state === 'expired' ? 'Expirou' : 'Expira'} em ${when(item.expires_at_unix_seconds)}` : 'Sem data de expiração' }}.<template v-if="item.state === 'expired'"> Um perfil expirado não é usado: renove-o ou troque o vínculo.</template></p>
          <div class="v3-actions"><button class="ui-btn ui-btn-outline ui-btn-danger w4-link-btn" type="button" :aria-label="`Desvincular o perfil ${item.name}`" @click="unlink.form.clearErrors(); unlinking = item">Desvincular</button></div>
        </li>
      </ul>
      <p v-if="(unlink.errors.value.link ?? unlink.errors.value.revision) && !unlinking" class="notice" data-tone="err" role="alert">{{ unlink.errors.value.link ?? unlink.errors.value.revision }}</p>

      <PanelState v-if="credentials.profiles.state !== 'ready'" :state="credentials.profiles.state" what="os perfis de credencial" />
      <form v-else-if="!full" class="v3-form" @submit.prevent="submitLink">
        <div class="field v3-grow">
          <label for="v3-cred-profile">Vincular um perfil</label>
          <span class="ui-select">
            <select id="v3-cred-profile" v-model="profile" class="ui-input" :disabled="free.length === 0" :aria-invalid="missing || Boolean(linkErrors.credential_id)" aria-describedby="v3-cred-profile-hint v3-cred-profile-error">
              <option value="" disabled>{{ free.length === 0 ? 'Nenhum perfil disponível' : 'Escolha o perfil' }}</option>
              <option v-for="p in free" :key="p.id" :value="p.id" :disabled="p.state === 'expired'">{{ p.name }} · {{ credentialTypeLabel(p.type) }}{{ p.state === 'expired' ? ' (expirado)' : '' }}</option>
            </select>
          </span>
          <p id="v3-cred-profile-hint" class="field-hint">{{ free.length === 0 ? 'Todos os perfis da organização já estão vinculados, ou ainda não há perfil cadastrado.' : 'Vincular não habilita o Telnet nem dá permissão de operar o equipamento.' }}<template v-if="credentials.profiles.truncated"> A lista está incompleta: há mais perfis do que a tela carrega.</template></p>
          <FieldError id="v3-cred-profile-error" :message="missing ? 'Escolha o perfil de credencial.' : linkErrors.credential_id" />
        </div>
        <div class="field">
          <label for="v3-cred-priority">Prioridade</label>
          <input id="v3-cred-priority" v-model="priority" class="ui-input v3-narrow" type="number" min="1" max="100" step="1" inputmode="numeric" required :aria-invalid="Boolean(linkErrors.priority)" aria-describedby="v3-cred-priority-error">
          <FieldError id="v3-cred-priority-error" :message="linkErrors.priority" />
        </div>
        <button class="ui-btn ui-btn-outline ui-btn-lg" type="submit" :disabled="link.form.processing || free.length === 0">{{ link.form.processing ? 'Vinculando…' : 'Vincular' }}</button>
      </form>
      <p v-else class="w4-note">O dispositivo já tem {{ LIMIT }} credenciais vinculadas, o limite do SERVER. Desvincule uma para adicionar outra.</p>
      <p v-if="linkErrors.link" class="notice" data-tone="err" role="alert">{{ linkErrors.link }}</p>
    </template>

    <OperationConfirm v-if="unlinking" title="Desvincular a credencial" :subtitle="hostname" confirm-label="Desvincular" busy-label="Desvinculando…" :busy="unlink.form.processing" danger
      :error="unlink.errors.value.link ?? unlink.errors.value.revision" @confirm="confirmUnlink" @close="unlinking = null">
      <p class="wide">O AGENT deixa de usar o perfil <strong>{{ unlinking.name }}</strong> neste dispositivo. Se ele era o único vínculo, as coletas passam a falhar por falta de credencial.</p>
      <p class="wide">O perfil não é apagado e continua vinculado aos outros dispositivos.</p>
    </OperationConfirm>
  </section>
</template>

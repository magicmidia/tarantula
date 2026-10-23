<script setup lang="ts">
import { computed, ref } from 'vue';
import { Link, router, useForm, usePage } from '@inertiajs/vue3';
import FieldError from '../../Components/FieldError.vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { useNavigating } from '../../lib/navigating';
import type { Tone } from '../../lib/labels';

type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
type Grant = {
  grant_id: string; status: 'issued' | 'consumed' | 'revoked' | 'expired';
  issued_at_unix_seconds: number; expires_at_unix_seconds: number;
  consumed_at_unix_seconds: number | null; revoked_at_unix_seconds: number | null;
};
const props = defineProps<{
  user: User | null; organizationId: string; grants: Grant[]; nextCursor?: string | null;
  serverState: 'ready' | 'unavailable'; success?: string | null; grantTokenError?: string | null;
}>();

const page = usePage();
const issuedGrantToken = computed(() => page.flash.issuedGrantToken as string | undefined);
const copied = ref(false);
const loading = useNavigating();
const idempotencyStorageKey = `tarantula:agent-grant:${props.organizationId}:idempotency`;
// A chave sobrevive a um recarregamento para que repetir a emissão não duplique o grant. O sessionStorage pode
// faltar ou lançar (janela privada, bloqueio de dados do site): a tela funciona sem ele, só sem essa proteção.
function storedKey(): string | null { try { return sessionStorage.getItem(idempotencyStorageKey); } catch { return null; } }
function storeKey(key: string | null): void { try { if (key) sessionStorage.setItem(idempotencyStorageKey, key); else sessionStorage.removeItem(idempotencyStorageKey); } catch { /* sem storage */ } }
const form = useForm({ expires_in_seconds: 1800, idempotency_key: storedKey() ?? window.crypto.randomUUID() });
storeKey(form.idempotency_key);
const errors = computed(() => form.errors as Record<string, string>);

function issueGrant() {
  form.post(`/organizations/${encodeURIComponent(props.organizationId)}/agent-enrollment-grants`, {
    preserveScroll: true,
    onSuccess: () => {
      form.clearErrors();
      form.idempotency_key = window.crypto.randomUUID();
      storeKey(form.idempotency_key);
    },
    // 409: a chave guardada já foi usada com outros dados e nunca mais servirá; a próxima tentativa usa uma nova.
    onError: (problems: Record<string, string>) => {
      if (problems.idempotency_key) { form.idempotency_key = window.crypto.randomUUID(); storeKey(form.idempotency_key); }
    },
  });
}

function revoke(grant: Grant) {
  if (grant.status !== 'issued') return;
  if (!window.confirm(`Revogar o grant ${grant.grant_id}? Um token revogado não poderá inscrever um AGENT.`)) return;
  router.delete(`/organizations/${encodeURIComponent(props.organizationId)}/agent-enrollment-grants/${encodeURIComponent(grant.grant_id)}`, {
    preserveScroll: true,
  });
}

async function copyToken() {
  if (!issuedGrantToken.value) return;
  try {
    await navigator.clipboard.writeText(issuedGrantToken.value);
    copied.value = true;
  } catch {
    copied.value = false;
  }
}

function formatTime(unixSeconds: number): string {
  return new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' }).format(new Date(unixSeconds * 1000));
}

const STATUS: Record<Grant['status'], { label: string; tone: Tone }> = {
  issued: { label: 'Disponível', tone: 'ok' },
  consumed: { label: 'Consumido', tone: 'acc' },
  revoked: { label: 'Revogado', tone: 'neutral' },
  expired: { label: 'Expirado', tone: 'warn' },
};
</script>

<template>
  <SettingsLayout active="agents" subtitle="Inscrição de AGENTs" :user="user" :server-state="serverState">
    <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
    <p v-if="grantTokenError" class="notice" data-tone="err" role="alert">{{ grantTokenError }}</p>

    <section v-if="issuedGrantToken" class="panel grant-secret" aria-labelledby="grant-secret-title">
      <div><h2 id="grant-secret-title" class="panel-title">Token de inscrição — exibição única</h2><p class="panel-desc">Copie e entregue este token ao procedimento de enrollment protegido. Depois de sair desta página, o SERVER não o mostrará outra vez.</p></div>
      <div class="grant-token-row">
        <textarea id="issued-grant-token" class="enrollment-secret" rows="2" readonly :value="issuedGrantToken" aria-label="Token de inscrição emitido"></textarea>
        <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="copyToken">{{ copied ? 'Copiado' : 'Copiar token' }}</button>
      </div>
      <p class="field-hint">O segredo não aparece na listagem nem na auditoria. Se a resposta original se perder, revogue este grant e emita outro.</p>
      <span v-if="copied" class="sr-only" role="status">Token copiado para a área de transferência.</span>
    </section>

    <form v-if="serverState === 'ready'" class="panel" aria-labelledby="grant-form-title" @submit.prevent="issueGrant">
      <div><h2 id="grant-form-title" class="panel-title">Novo grant de inscrição</h2><p class="panel-desc">Emita um token temporário de uso único para preparar a inscrição autenticada de um AGENT nesta organização. O SERVER guarda somente o hash do token e valida o papel e a organização.</p></div>
      <div class="form-grid">
        <div class="field">
          <label for="grant-ttl">Validade (segundos)</label>
          <input id="grant-ttl" v-model.number="form.expires_in_seconds" class="ui-input mono" type="number" step="1" required :aria-describedby="errors.expires_in_seconds ? 'grant-ttl-hint grant-ttl-error' : 'grant-ttl-hint'" :aria-invalid="Boolean(errors.expires_in_seconds)">
          <p id="grant-ttl-hint" class="field-hint">Padrão de 30 minutos; o SERVER define o mínimo e o máximo aceitos.</p>
          <FieldError id="grant-ttl-error" :message="errors.expires_in_seconds" />
        </div>
      </div>
      <p v-if="errors.grant" class="notice" data-tone="err" role="alert">{{ errors.grant }}</p>
      <div class="panel-actions">
        <p class="field-hint">Esta tela administra o grant; ela ainda não conclui a emissão de certificado nem o vínculo do AGENT.</p>
        <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Aguardando confirmação do SERVER…' : 'Emitir grant' }}</button>
      </div>
    </form>

    <div class="list-card" :aria-busy="loading">
      <div v-if="serverState === 'unavailable'" class="state state-error" role="alert">
        <strong>Não foi possível consultar o SERVER.</strong>
        <span>O estado dos grants pode estar desatualizado. Nenhuma emissão ou revogação será declarada como concluída sem confirmação central.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
      </div>
      <div v-else-if="grants.length === 0" class="state">
        <strong>Nenhum grant emitido</strong>
        <span>Os grants têm prazo limitado e podem ser revogados antes do consumo.</span>
      </div>
      <template v-else>
        <div class="grid-table grant-grid" role="table" aria-label="Grants de inscrição">
          <div class="row row-head" role="row">
            <span role="columnheader">Grant</span><span role="columnheader">Emitido</span><span role="columnheader">Expira</span><span role="columnheader">Estado</span><span role="columnheader"><span class="sr-only">Ações</span></span>
          </div>
          <div v-for="grant in grants" :key="grant.grant_id" class="row" role="row">
            <span class="mono grant-id" role="cell">{{ grant.grant_id }}</span>
            <span role="cell"><span class="only-mobile">Emitido </span>{{ formatTime(grant.issued_at_unix_seconds) }}</span>
            <span role="cell"><span class="only-mobile">Expira </span>{{ formatTime(grant.expires_at_unix_seconds) }}</span>
            <span role="cell"><StatusPill v-bind="STATUS[grant.status]" /></span>
            <span class="c-action" role="cell"><button v-if="grant.status === 'issued'" class="ui-btn ui-btn-outline ui-btn-danger" type="button" @click="revoke(grant)">Revogar</button></span>
          </div>
        </div>
        <div v-if="nextCursor" class="list-foot">
          <span>Há mais grants</span>
          <nav class="foot-actions" aria-label="Paginação de grants"><Link class="page-btn" :href="`/organizations/${encodeURIComponent(organizationId)}/agent-enrollment-grants?cursor=${encodeURIComponent(nextCursor)}&limit=50`">Próxima página ›</Link></nav>
        </div>
      </template>
    </div>
  </SettingsLayout>
</template>

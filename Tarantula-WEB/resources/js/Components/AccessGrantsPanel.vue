<script setup lang="ts">
import { Link, router, useForm } from '@inertiajs/vue3';
import { computed, ref, useId, watch } from 'vue';
import { grantableCapabilities, permissionLabel, type RoleCatalog } from '../lib/accessCatalog';
import {
  GRANT_STATES, REVOKED_CAUSES, SCOPE_KINDS, isChangeable, proposedValidUntil, scopeLabel,
  type Grant, type GrantLimit, type Named,
} from '../lib/accessGrants';
import { formatDuration, formatUnix, fromLocalInput, toLocalInput } from '../lib/accessTime';
import { forgetIdempotencyKey, idempotencyKey } from '../lib/idempotency';
import { useNavigating } from '../lib/navigating';
import FieldError from './FieldError.vue';
import ModalDialog from './ModalDialog.vue';
import StatusPill from './StatusPill.vue';

// Permissões de operação de uma organização (DEC-074/075, P-10): capacidade + escopo + validade obrigatória + motivo.
// O PHP só repassa; teto, validade, "ninguém concede a si" e o vínculo de operador são decididos pelo SERVER. A tela
// esconde o que o SERVER vai recusar (por exemplo as ações sobre a permissão do próprio usuário), mas não decide.
type Operator = { user_id: string; username: string; display_name: string };
type Page<T> = { state: 'ready' | 'forbidden' | 'unavailable'; data: T[]; nextCursor: string | null };
const props = defineProps<{
  organizationId: string;
  viewerId: string | undefined;
  grants: Page<Grant> & { filter: string };
  limits: { state: 'ready' | 'unavailable'; data: GrantLimit[] };
  sites: { state: 'ready' | 'forbidden' | 'unavailable'; data: Named[] };
  assetOptions?: { state: string; data: Named[]; more: boolean };
  roles: RoleCatalog;
  operators: Operator[];
}>();

const id = useId();
const loading = useNavigating();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}`);
const createOpen = ref(false);
const editing = ref<Grant | null>(null);
const actionError = ref('');
const FILTERS = [{ value: '', label: 'Todas' }, { value: 'active', label: 'Ativas' }, { value: 'scheduled', label: 'Agendadas' }, { value: 'expired', label: 'Expiradas' }, { value: 'revoked', label: 'Revogadas' }];

const capabilities = computed(() => grantableCapabilities(props.roles.data));
const limitFor = (capability: string) => props.limits.data.find((limit) => limit.capability === capability);
const sites = computed(() => props.sites.data);
const assets = computed(() => props.assetOptions?.data ?? []);

const form = useForm({ user_id: '', capability: '', scope_kind: 'organization', scope_value: '', valid_until: '', reason: '', idempotency_key: '' });
const errors = computed(() => form.errors as Record<string, string>);
const edit = useForm({ valid_until: '', reason: '', revision: 1, idempotency_key: '' });
const editErrors = computed(() => edit.errors as Record<string, string>);

const limit = computed(() => limitFor(form.capability));
// A validade proposta acompanha a capacidade escolhida: padrão do SERVER, nunca acima do teto efetivo.
watch(() => form.capability, (capability) => {
  const until = proposedValidUntil(limitFor(capability), Math.floor(Date.now() / 1000));
  form.valid_until = until === null ? '' : toLocalInput(until);
});
// O escopo "um ativo" precisa da lista de ativos, que só é pedida quando alguém o escolhe.
watch(() => form.scope_kind, (kind) => {
  form.scope_value = '';
  if (kind === 'asset' && !props.assetOptions) router.reload({ only: ['assetOptions'] });
});

function openCreate(userId = ''): void {
  form.reset();
  form.clearErrors();
  form.user_id = userId;
  createOpen.value = true;
}
defineExpose({ openCreate });
function closeCreate(): void { createOpen.value = false; form.clearErrors(); }

async function createGrant(): Promise<void> {
  const until = fromLocalInput(form.valid_until);
  if (until === null) { form.setError('valid_until', 'Informe a data e a hora em que a permissão termina.'); return; }
  const payload = {
    user_id: form.user_id, capability: form.capability, scope_kind: form.scope_kind,
    scope_value: form.scope_kind === 'organization' ? null : form.scope_value,
    valid_until_unix_seconds: until, reason: form.reason,
  };
  const scope = `grant-create:${props.organizationId}`;
  const key = await idempotencyKey(scope, payload);
  form.transform(() => ({ ...payload, idempotency_key: key })).post(`${base.value}/operator-grants`, {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); closeCreate(); },
  });
}

function startEdit(grant: Grant): void {
  edit.clearErrors();
  edit.valid_until = toLocalInput(grant.valid_until_unix_seconds);
  edit.reason = grant.reason;
  editing.value = grant;
}
const editChanges = computed(() => {
  const grant = editing.value;
  if (!grant) return {};
  const changes: Record<string, string | number> = {};
  const until = fromLocalInput(edit.valid_until);
  if (until !== null && until !== grant.valid_until_unix_seconds - (grant.valid_until_unix_seconds % 60)) changes.valid_until_unix_seconds = until;
  if (edit.reason !== grant.reason) changes.reason = edit.reason;
  return changes;
});
async function saveEdit(): Promise<void> {
  const grant = editing.value;
  if (!grant || Object.keys(editChanges.value).length === 0) return;
  const sent = { ...editChanges.value, revision: grant.revision };
  const scope = `grant-edit:${grant.id}`;
  const key = await idempotencyKey(scope, sent);
  edit.transform(() => ({ ...sent, idempotency_key: key })).patch(`${base.value}/operator-grants/${encodeURIComponent(grant.id)}`, {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); editing.value = null; },
  });
}

async function revoke(grant: Grant): Promise<void> {
  if (!window.confirm(`Revogar agora a permissão "${permissionLabel(props.roles.data, grant.capability)}" de ${grant.username}? A revogação é imediata e definitiva.`)) return;
  actionError.value = '';
  const scope = `grant-revoke:${grant.id}`;
  const key = await idempotencyKey(scope, { revision: grant.revision });
  router.delete(`${base.value}/operator-grants/${encodeURIComponent(grant.id)}`, {
    data: { revision: grant.revision, idempotency_key: key },
    preserveScroll: true,
    onSuccess: () => forgetIdempotencyKey(scope),
    onError: (problems) => { actionError.value = String(problems.grant || 'A alteração não foi aplicada.'); },
  });
}

function filterBy(value: string): void {
  router.get(`${base.value}/members`, value ? { grant_state: value } : {}, { preserveScroll: true, preserveState: true });
}
const moreHref = (cursor: string) => `${base.value}/members?${new URLSearchParams({ ...(props.grants.filter ? { grant_state: props.grants.filter } : {}), grants_cursor: cursor })}`;
const validity = (grant: Grant) => grant.state === 'scheduled'
  ? `a partir de ${formatUnix(grant.valid_from_unix_seconds)} até ${formatUnix(grant.valid_until_unix_seconds)}`
  : `até ${formatUnix(grant.valid_until_unix_seconds)}`;
</script>

<template>
  <section class="panel" :aria-labelledby="`${id}-title`" :aria-busy="loading">
    <div class="panel-head">
      <div>
        <h2 :id="`${id}-title`" class="panel-title">Permissões de operação</h2>
        <p class="panel-desc">Coleta, descoberta, terminal e mudanças só valem para o operador com permissão explícita: capacidade, escopo e validade com teto. A revogação é imediata.</p>
      </div>
      <button v-if="grants.state === 'ready'" class="ui-btn ui-btn-primary" type="button" @click="openCreate()">Conceder permissão</button>
    </div>

    <p v-if="actionError" class="notice" data-tone="err" role="alert">{{ actionError }}</p>

    <div v-if="grants.state === 'unavailable'" class="state state-error" role="alert">
      <strong>Não foi possível consultar as permissões.</strong>
      <span>A lista não está atualizada. Nenhuma permissão foi concedida, alterada ou revogada.</span>
      <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
    </div>
    <div v-else-if="grants.state === 'forbidden'" class="state" role="status">
      <strong>Sem permissão para ver as permissões de operação</strong>
      <span>Somente administradores da organização e administradores globais as consultam e concedem.</span>
    </div>
    <template v-else>
      <div class="chips" role="group" aria-label="Filtrar por estado">
        <button v-for="item in FILTERS" :key="item.value" class="chip" type="button" :aria-pressed="grants.filter === item.value" @click="filterBy(item.value)">{{ item.label }}</button>
      </div>
      <div v-if="grants.data.length === 0" class="state">
        <strong>{{ grants.filter ? 'Nenhuma permissão neste estado' : 'Nenhuma permissão de operação concedida' }}</strong>
        <span>{{ grants.filter ? 'Escolha outro estado para ver as demais.' : 'Conceda uma permissão a um operador para que ele possa executar coletas, descoberta, terminal ou mudanças no escopo escolhido.' }}</span>
      </div>
      <ul v-else class="sub-list" aria-label="Permissões de operação">
        <li v-for="grant in grants.data" :key="grant.id" class="sub-row">
          <div class="sub-copy">
            <div class="sub-name">{{ permissionLabel(roles.data, grant.capability) }} <span class="mono">· {{ grant.username }}</span></div>
            <p class="panel-desc">{{ scopeLabel(grant.scope, sites, assets) }} · {{ validity(grant) }}</p>
            <p class="panel-desc">Motivo: {{ grant.reason }}<template v-if="grant.revoked_cause"> · {{ REVOKED_CAUSES[grant.revoked_cause] ?? grant.revoked_cause }}</template></p>
          </div>
          <StatusPill :tone="GRANT_STATES[grant.state].tone" :label="GRANT_STATES[grant.state].label" />
          <template v-if="isChangeable(grant) && grant.user_id !== viewerId">
            <button class="ui-btn ui-btn-outline" type="button" @click="startEdit(grant)">Ajustar<span class="sr-only"> a permissão {{ permissionLabel(roles.data, grant.capability) }} de {{ grant.username }}</span></button>
            <button class="ui-btn ui-btn-outline ui-btn-danger" type="button" @click="revoke(grant)">Revogar<span class="sr-only"> a permissão {{ permissionLabel(roles.data, grant.capability) }} de {{ grant.username }}</span></button>
          </template>
        </li>
      </ul>
      <nav v-if="grants.nextCursor" class="panel-foot" aria-label="Paginação de permissões"><Link class="page-btn" :href="moreHref(grants.nextCursor)">Mais permissões ›</Link></nav>
    </template>

    <ModalDialog v-if="createOpen" title="Conceder permissão" subtitle="Vale somente no escopo e até a data escolhidos; o SERVER confere o teto." @close="closeCreate">
      <form autocomplete="off" @submit.prevent="createGrant">
        <div class="dlg-body">
          <div class="field">
            <label :for="`${id}-user`">Conta de operador <span class="req" aria-hidden="true">*</span></label>
            <span class="ui-select"><select :id="`${id}-user`" v-model="form.user_id" class="ui-input" required :aria-invalid="Boolean(errors.user_id)" :aria-describedby="errors.user_id ? `${id}-user-error` : undefined">
              <option value="" disabled>Escolha um operador</option>
              <option v-for="operator in operators" :key="operator.user_id" :value="operator.user_id">{{ operator.display_name }} ({{ operator.username }})</option>
            </select></span>
            <FieldError :id="`${id}-user-error`" :message="errors.user_id" />
            <small v-if="operators.length === 0" class="field-hint">Não há operadores ativos nesta página de membros. Só quem tem o papel de operador recebe permissões.</small>
          </div>
          <div class="field">
            <label :for="`${id}-capability`">Permissão <span class="req" aria-hidden="true">*</span></label>
            <span class="ui-select"><select :id="`${id}-capability`" v-model="form.capability" class="ui-input" required :aria-invalid="Boolean(errors.capability)" :aria-describedby="errors.capability ? `${id}-capability-error` : undefined">
              <option value="" disabled>Escolha a permissão</option>
              <option v-for="capability in capabilities" :key="capability.id" :value="capability.id">{{ capability.label }}</option>
            </select></span>
            <FieldError :id="`${id}-capability-error`" :message="errors.capability" />
            <small v-if="roles.state === 'unavailable'" class="field-hint">O catálogo de permissões não carregou. Recarregue a página.</small>
          </div>
          <div class="field">
            <label :for="`${id}-scope`">Escopo <span class="req" aria-hidden="true">*</span></label>
            <span class="ui-select"><select :id="`${id}-scope`" v-model="form.scope_kind" class="ui-input"><option v-for="kind in SCOPE_KINDS" :key="kind.value" :value="kind.value">{{ kind.label }}</option></select></span>
          </div>
          <div v-if="form.scope_kind !== 'organization'" class="field">
            <label :for="`${id}-scope-value`">{{ form.scope_kind === 'site' ? 'Site' : form.scope_kind === 'tag' ? 'Tag' : 'Ativo' }} <span class="req" aria-hidden="true">*</span></label>
            <span v-if="form.scope_kind === 'site'" class="ui-select"><select :id="`${id}-scope-value`" v-model="form.scope_value" class="ui-input" required :aria-invalid="Boolean(errors.scope_value)" :aria-describedby="errors.scope_value ? `${id}-scope-error` : undefined">
              <option value="" disabled>Escolha o site</option>
              <option v-for="site in sites" :key="site.id" :value="site.id">{{ site.name }}</option>
            </select></span>
            <span v-else-if="form.scope_kind === 'asset'" class="ui-select"><select :id="`${id}-scope-value`" v-model="form.scope_value" class="ui-input" required :disabled="!assetOptions || assetOptions.state !== 'ready'" :aria-invalid="Boolean(errors.scope_value)" :aria-describedby="errors.scope_value ? `${id}-scope-error` : undefined">
              <option value="" disabled>{{ !assetOptions ? 'Carregando ativos…' : 'Escolha o ativo' }}</option>
              <option v-for="asset in assets" :key="asset.id" :value="asset.id">{{ asset.name }}</option>
            </select></span>
            <input v-else :id="`${id}-scope-value`" v-model="form.scope_value" class="ui-input" maxlength="64" required autocomplete="off" :aria-invalid="Boolean(errors.scope_value)" :aria-describedby="errors.scope_value ? `${id}-scope-error` : undefined">
            <FieldError :id="`${id}-scope-error`" :message="errors.scope_value" />
            <small v-if="form.scope_kind === 'site' && sites.length === 0" class="field-hint">{{ props.sites.state === 'ready' ? 'Esta organização ainda não tem sites.' : 'Não foi possível carregar os sites.' }}</small>
            <small v-if="form.scope_kind === 'asset' && assetOptions?.state === 'unavailable'" class="field-hint">Não foi possível carregar os ativos.</small>
            <small v-else-if="form.scope_kind === 'asset' && assetOptions?.more" class="field-hint">Mostrando os primeiros {{ assets.length }} ativos. Para um ativo fora da lista, use o escopo por tag ou por site.</small>
          </div>
          <div class="field">
            <label :for="`${id}-until`">Válida até <span class="req" aria-hidden="true">*</span></label>
            <input :id="`${id}-until`" v-model="form.valid_until" class="ui-input" type="datetime-local" required :aria-invalid="Boolean(errors.valid_until)" :aria-describedby="`${id}-until-hint${errors.valid_until ? ` ${id}-until-error` : ''}`">
            <small :id="`${id}-until-hint`" class="field-hint">
              <template v-if="limit">Teto para esta permissão: {{ formatDuration(limit.effective_max_seconds) }} · padrão proposto: {{ formatDuration(Math.min(limit.default_seconds, limit.effective_max_seconds)) }}. O SERVER confere o relógio e o teto.</template>
              <template v-else-if="limits.state === 'unavailable'">Os tetos não puderam ser lidos; o SERVER confere a validade ao salvar.</template>
              <template v-else>A validade é obrigatória; o SERVER confere o teto.</template>
            </small>
            <FieldError :id="`${id}-until-error`" :message="errors.valid_until" />
          </div>
          <div class="field wide">
            <label :for="`${id}-reason`">Motivo <span class="req" aria-hidden="true">*</span></label>
            <textarea :id="`${id}-reason`" v-model="form.reason" class="ui-input" rows="3" maxlength="500" required :aria-invalid="Boolean(errors.reason)" :aria-describedby="errors.reason ? `${id}-reason-error` : undefined"></textarea>
            <FieldError :id="`${id}-reason-error`" :message="errors.reason" />
          </div>
          <p v-if="errors.grant" class="notice wide" data-tone="err" role="alert">{{ errors.grant }}</p>
          <p v-if="errors.idempotency_key" class="notice wide" data-tone="err" role="alert">Recarregue a página e tente novamente.</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="closeCreate">Cancelar</button>
            <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Salvando…' : 'Conceder permissão' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>

    <ModalDialog v-if="editing" title="Ajustar permissão" :subtitle="`${permissionLabel(roles.data, editing.capability)} · ${editing.username}`" @close="editing = null">
      <form autocomplete="off" @submit.prevent="saveEdit">
        <div class="dlg-body">
          <div class="field wide">
            <label :for="`${id}-edit-until`">Válida até</label>
            <input :id="`${id}-edit-until`" v-model="edit.valid_until" class="ui-input" type="datetime-local" required :aria-invalid="Boolean(editErrors.valid_until)" :aria-describedby="editErrors.valid_until ? `${id}-edit-until-error` : undefined">
            <small class="field-hint">Capacidade, escopo e titular não mudam: para isso, conceda uma nova permissão. O teto conta a partir do início original.</small>
            <FieldError :id="`${id}-edit-until-error`" :message="editErrors.valid_until" />
          </div>
          <div class="field wide">
            <label :for="`${id}-edit-reason`">Motivo</label>
            <textarea :id="`${id}-edit-reason`" v-model="edit.reason" class="ui-input" rows="3" maxlength="500" required :aria-invalid="Boolean(editErrors.reason)" :aria-describedby="editErrors.reason ? `${id}-edit-reason-error` : undefined"></textarea>
            <FieldError :id="`${id}-edit-reason-error`" :message="editErrors.reason" />
          </div>
          <p v-if="editErrors.grant" class="notice wide" data-tone="err" role="alert">{{ editErrors.grant }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="editing = null">Cancelar</button>
            <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="edit.processing || Object.keys(editChanges).length === 0">{{ edit.processing ? 'Salvando…' : 'Salvar alterações' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>
  </section>
</template>

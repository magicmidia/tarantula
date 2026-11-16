<script setup lang="ts">
import { computed, onMounted, ref, useId } from 'vue';
import { Link, router } from '@inertiajs/vue3';
import AppLayout from '../../Components/AppLayout.vue';
import ReauthInput from '../../Components/ReauthInput.vue';
import StatusPill from '../../Components/StatusPill.vue';
import ChangeTracker from '../../Components/Compliance/ChangeTracker.vue';
import CycleBlocks from '../../Components/Compliance/CycleBlocks.vue';
import { formatUnix } from '../../lib/activity';
import { problemText, type Failure } from '../../lib/compliance';
import { CHANGE_STATES, ORIGINS, stateLabel, stateTone } from '../../lib/changePreview';
import { callJson, mutate } from '../../lib/json';
import { reauthBody, reauthLabel, reauthValid, useFactorOn } from '../../lib/reauth';
import { useNavigating } from '../../lib/navigating';

// Mudanças em equipamento (04-T5/T13). Em produção nada é gravável hoje: o SERVER falha fechado, e esta tela diz isso em vez de esconder.
// Lista de todo membro; ajustes de escrita e resolução de `uncertain` só para administradores (o SERVER decide; aqui só se esconde o que ele negaria).
type Row = { id: string; asset_id: string; origin: string; state: string; row_version: number; steps_count: number; requested_by: string | null; code: string | null; closed_code: string | null; partial_effect: boolean | null; cancel_requested_at_unix_seconds: number | null; created_at_unix_seconds: number | null };
const props = defineProps<{
  user: { id: string; username: string; display_name: string; is_global_administrator: boolean } | null; organizationId: string; state: string;
  changes: { state: string; data: Row[]; nextCursor: string | null; retryAfter: number | null }; access: { manage: boolean; apply: boolean };
  filters: { state: string | null; asset: string | null }; open: string | null; success?: string | null;
}>();

const id = useId();
const loading = useNavigating();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/compliance`);
const selected = ref<string | null>(props.open);
function visit(extra: Record<string, string | null>) {
  const merged = { ...props.filters, ...extra };
  router.get(`${base.value}/changes`, Object.fromEntries(Object.entries(merged).filter(([, v]) => v)) as Record<string, string>, { preserveScroll: true, replace: true });
}
const when = (s: number | null) => (s ? formatUnix(s) : '—');

// Ajuste de escrita (só administradores): a confirmação por TOTP vem ligada por padrão; desligar exige um código novo.
type Settings = { totp_required: boolean; row_version: number; updated_by: string | null };
const settings = ref<Settings | null>(null);
const settingsFailure = ref<Failure | null>(null);
const settingsNotice = ref<string | null>(null);
const factorOn = useFactorOn();
const totp = ref('');
const savingSettings = ref(false);
onMounted(async () => {
  if (!props.access.manage) return;
  const reply = await callJson<Settings>('GET', `${base.value}/api/change-settings`);
  if (reply.ok) settings.value = reply.data; else settingsFailure.value = reply;
});
async function setTotp(required: boolean) {
  if (!settings.value || savingSettings.value) return;
  if (!required && !reauthValid(factorOn.value, totp.value)) { settingsFailure.value = { ok: false, state: 'refused', status: 422, code: 'reauthentication_failed' }; return; }
  savingSettings.value = true; settingsFailure.value = null; settingsNotice.value = null;
  const reply = await mutate<Settings>('change-settings', 'PUT', `${base.value}/api/change-settings`, { row_version: settings.value.row_version, totp_required: required, ...(required ? {} : reauthBody(factorOn.value, totp.value)) });
  savingSettings.value = false;
  totp.value = '';
  if (reply.ok) { settings.value = reply.data; settingsNotice.value = required ? 'Confirmação por TOTP ligada.' : 'Confirmação por TOTP desligada: a alteração foi auditada com o valor anterior.'; } else settingsFailure.value = reply;
}
</script>

<template>
  <AppLayout title="Mudanças" subtitle="Conformidade" :user="user" :server-state="state === 'unavailable' ? 'unavailable' : 'ready'">
    <div class="screen" data-screen-label="Mudanças">
      <p><Link class="cmp-back" :href="base">← Padrões e conformidade</Link></p>
      <p class="notice" data-tone="warn" role="note"><strong>Escrita em equipamentos.</strong> O SERVER só libera escrita para ações que o modelo do equipamento marca como graváveis e, em produção, nenhum modelo marca ainda: a prévia de uma mudança volta <em>bloqueada</em> (por exemplo <span class="mono">action_not_writable</span>) e nada é escrito. Esta tela acompanha o que o SERVER registra; só o estado “Concluída” é sucesso.</p>
      <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>

      <div v-if="state === 'forbidden'" class="panel"><div class="state"><strong>Sem permissão para ver as mudanças</strong><span>O SERVER não permitiu a leitura para a sua conta nesta organização.</span></div></div>
      <div v-else-if="state !== 'ready'" class="panel"><div class="state state-error" role="alert"><strong>Não foi possível consultar as mudanças</strong><span>Nenhuma lista é mostrada sem a confirmação do SERVER e nada foi alterado.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div></div>

      <template v-else>
        <div class="chips" role="group" aria-label="Estado da mudança">
          <button class="chip" type="button" :aria-pressed="!filters.state" @click="visit({ state: null, cursor: null })">Todas</button>
          <button v-for="(item, key) in CHANGE_STATES" :key="key" class="chip" type="button" :aria-pressed="filters.state === key" @click="visit({ state: String(key), cursor: null })">{{ item.label }}</button>
        </div>
        <div v-if="filters.asset" class="notice">Filtrando pelo ativo <span class="mono">{{ filters.asset }}</span>. <button class="cmp-link" type="button" @click="visit({ asset: null })">Remover filtro</button></div>

        <div class="list-card" :aria-busy="loading">
          <div v-if="changes.data.length === 0" class="state"><strong>Nenhuma mudança{{ filters.state || filters.asset ? ' neste filtro' : '' }}</strong><span>{{ filters.state || filters.asset ? 'Ajuste o filtro.' : 'Mudanças em equipamento aparecem aqui quando alguém solicita uma correção a partir de uma violação (aba Conformidade do dispositivo).' }}</span></div>
          <div v-else class="grid-table cmp-chg-grid" role="table" aria-label="Mudanças">
            <div class="row row-head" role="row"><span role="columnheader">Mudança</span><span role="columnheader">Estado</span><span role="columnheader">Origem</span><span role="columnheader">Solicitada</span><span role="columnheader"><span class="sr-only">Ações</span></span></div>
            <div v-for="row in changes.data" :key="row.id" class="row" role="row" :data-selected="selected === row.id || undefined">
              <span role="cell" class="cmp-cell-main"><span class="mono strong">{{ row.id }}</span><span class="v4-sub">ativo <Link class="mono" :href="`/organizations/${encodeURIComponent(organizationId)}/assets/${encodeURIComponent(row.asset_id)}?tab=conformidade`">{{ row.asset_id }}</Link> · {{ row.steps_count }} passo{{ row.steps_count === 1 ? '' : 's' }}</span></span>
              <span role="cell"><StatusPill :tone="stateTone(row.state)" :label="row.cancel_requested_at_unix_seconds && row.state === 'prepared' ? 'Preparada · cancelamento solicitado' : stateLabel(row.state)" /><StatusPill v-if="row.partial_effect" tone="warn" label="Efeito parcial" /></span>
              <span role="cell">{{ ORIGINS[row.origin] ?? row.origin }}</span>
              <span role="cell">{{ when(row.created_at_unix_seconds) }}</span>
              <span role="cell"><button class="ui-btn ui-btn-outline" type="button" :aria-pressed="selected === row.id" @click="selected = selected === row.id ? null : row.id">{{ selected === row.id ? 'Ocultar' : 'Abrir' }}<span class="sr-only"> {{ row.id }}</span></button></span>
            </div>
          </div>
          <div v-if="changes.nextCursor" class="list-foot"><button class="ui-btn ui-btn-outline" type="button" @click="visit({ cursor: changes.nextCursor })">Próxima página</button></div>
        </div>

        <div v-if="selected" class="panel"><ChangeTracker :key="selected" :organization-id="organizationId" :change-id="selected" :can-cancel="access.apply || access.manage" :can-resolve="access.manage" :totp-known-required="settings?.totp_required ?? null" @changed="router.reload({ only: ['changes'] })" /></div>

        <section v-if="access.manage" class="panel" :aria-labelledby="`${id}-set`">
          <h2 :id="`${id}-set`" class="panel-title">Configurações de escrita</h2>
          <p class="panel-desc">A confirmação de uma mudança que escreve exige um código TOTP novo. Vem ligada por padrão; desligá-la exige um código e fica registrada na auditoria.</p>
          <p v-if="settingsFailure" class="notice" data-tone="err" role="alert">{{ problemText(settingsFailure) }}</p>
          <p v-if="settingsNotice" class="notice" data-tone="ok" role="status">{{ settingsNotice }}</p>
          <div v-if="settings" class="cmp-settings">
            <StatusPill :tone="settings.totp_required ? 'ok' : 'warn'" :label="settings.totp_required ? 'Confirmação por TOTP: ligada' : 'Confirmação por TOTP: desligada'" />
            <button v-if="!settings.totp_required" class="ui-btn ui-btn-primary" type="button" :disabled="savingSettings" @click="setTotp(true)">Ligar a confirmação por TOTP</button>
            <form v-else class="toolbar" @submit.prevent="setTotp(false)"><label class="sr-only" :for="`${id}-totp`">{{ reauthLabel(factorOn) }}</label><ReauthInput :id="`${id}-totp`" v-model="totp" :factor-on="factorOn" :placeholder="factorOn ? 'Código de 6 dígitos' : 'Senha atual'" /><button class="ui-btn ui-btn-outline ui-btn-danger" type="submit" :disabled="savingSettings">Desligar a confirmação por TOTP</button></form>
          </div>
          <p v-else-if="!settingsFailure" class="field-hint" role="status">Carregando…</p>
        </section>
        <CycleBlocks v-if="access.manage" :organization-id="organizationId" />
      </template>
    </div>
  </AppLayout>
</template>

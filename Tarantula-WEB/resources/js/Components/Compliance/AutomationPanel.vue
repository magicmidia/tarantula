<script setup lang="ts">
import { computed, onMounted, ref, useId } from 'vue';
import ModalDialog from '../ModalDialog.vue';
import ReauthInput from '../ReauthInput.vue';
import StatusPill from '../StatusPill.vue';
import { formatUnix } from '../../lib/activity';
import { STATES, SCOPE_KINDS, authorizationBody, cancelledText, durationLabel, durationOptions, formIssues, inactiveOwnerText, offlineOffered, problemOf, remainingText, renewalText, runText, scopeText, shownState, type Authorization, type Form, type Settings } from '../../lib/automation';
import type { Failure } from '../../lib/compliance';
import { callJson, mutate, query } from '../../lib/json';
import { reauthBody, reauthIssue, reauthLabel, reauthValid, useFactorOn } from '../../lib/reauth';
import type { Rule } from '../../lib/policyDocument';

// Correção automática da política (07-T18, P-47). A WEB só adapta: quem pode ver e operar, o teto de validade, o código do autenticador e cada recusa
// são do SERVER (403 vira o estado "sem permissão", nunca uma lista vazia). Esta área só chama o SERVER para administradores; as demais pessoas recebem só a dica.
// Nada aqui renova sozinho, liga sozinho nem guarda o código do autenticador (ele vai só no corpo do pedido que liga a chave e é apagado antes da resposta).
type Page = { data: Authorization[]; next_cursor: string | null };
type Load<T> = { kind: 'loading' } | { kind: 'ready'; value: T } | { kind: 'forbidden' } | { kind: 'error'; failure: Failure };
const props = defineProps<{ organizationId: string; policyId: string; policyName: string; canManage: boolean; eligible: Rule[]; titles: Record<string, string>; active: boolean }>();

const id = useId();
const api = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/compliance/api`);
const switchState = ref<Load<Settings>>({ kind: 'loading' });
const listState = ref<Load<Authorization[]>>({ kind: 'loading' });
const next = ref<string | null>(null);
const stateFilter = ref('');
const notice = ref<string | null>(null);
const loadingMore = ref(false);

const settings = computed(() => (switchState.value.kind === 'ready' ? switchState.value.value : null));
const when = (s: number) => formatUnix(s);
const now = ref(Math.floor(Date.now() / 1000));

function outcome<T>(reply: { ok: true; data: T } | Failure): Load<T> {
  if (reply.ok) return { kind: 'ready', value: reply.data };
  return reply.state === 'refused' && reply.status === 403 ? { kind: 'forbidden' } : { kind: 'error', failure: reply };
}
async function loadSwitch() {
  switchState.value = { kind: 'loading' };
  switchState.value = outcome(await callJson<Settings>('GET', `${api.value}/automation-settings`));
}
async function loadList() {
  listState.value = { kind: 'loading' };
  next.value = null;
  const reply = await callJson<Page>('GET', `${api.value}/automation-authorizations${query({ policy: props.policyId, state: stateFilter.value, limit: 25 })}`);
  now.value = Math.floor(Date.now() / 1000);
  if (reply.ok) next.value = reply.data.next_cursor;
  listState.value = outcome(reply.ok ? { ok: true, data: reply.data.data } : reply);
}
async function loadMore() {
  if (!next.value || loadingMore.value || listState.value.kind !== 'ready') return;
  loadingMore.value = true;
  const reply = await callJson<Page>('GET', `${api.value}/automation-authorizations${query({ policy: props.policyId, state: stateFilter.value, limit: 25, cursor: next.value })}`);
  loadingMore.value = false;
  if (!reply.ok) { problem.value = problemOf(reply); return; }
  listState.value = { kind: 'ready', value: [...listState.value.value, ...reply.data.data] };
  next.value = reply.data.next_cursor;
}
onMounted(() => { if (props.canManage) { void loadSwitch(); void loadList(); } });
function filter(value: string) { stateFilter.value = value; void loadList(); }

// ---- chave da organização
type Dialog = null | 'on' | 'off' | 'create' | 'renew' | 'revoke';
const dialog = ref<Dialog>(null);
const busy = ref(false);
const problem = ref<string | null>(null);
const factorOn = useFactorOn();
const totp = ref('');
const target = ref<Authorization | null>(null);
function close() { dialog.value = null; target.value = null; problem.value = null; totp.value = ''; }
function openSwitch(kind: 'on' | 'off') { notice.value = null; problem.value = null; totp.value = ''; dialog.value = kind; }
async function setSwitch(enabled: boolean) {
  const current = settings.value;
  if (!current || busy.value) return;
  const code = totp.value;
  if (enabled) {
    const issue = reauthValid(factorOn.value, code) ? null : reauthIssue(factorOn.value);
    if (issue) { problem.value = issue; return; }
  }
  totp.value = '';
  busy.value = true; problem.value = null;
  const reply = await mutate<Settings>('automation-settings', 'PUT', `${api.value}/automation-settings`, { row_version: current.row_version, enabled, ...(enabled ? reauthBody(factorOn.value, code) : {}) });
  busy.value = false;
  if (!reply.ok) { problem.value = problemOf(reply); if (reply.status === 412 || reply.status === 409) void loadSwitch(); return; }
  switchState.value = { kind: 'ready', value: reply.data };
  dialog.value = null;
  notice.value = enabled
    ? 'Correção automática ligada para a organização. Ela só age onde há uma regra com autorização em vigor.'
    : 'Correção automática desligada. As mudanças automáticas ainda não entregues ao AGENT foram canceladas pelo SERVER; o que o AGENT já recebeu só é limitado pela validade.';
}

// ---- autorizações: criar, renovar, revogar
const blank = (): Form => ({ rule_id: props.eligible[0]?.id ?? '', kind: 'organization', site_id: '', tag: '', asset_id: '', allow_offline: false, valid_for_seconds: 0 });
const form = ref<Form>(blank());
const options = computed(() => durationOptions(settings.value?.max_valid_for_seconds ?? 0));
const defaultSeconds = () => (options.value.find((o) => o.seconds === 86_400) ?? options.value.at(-1))?.seconds ?? 0;
const issues = computed(() => (settings.value ? formIssues(form.value, settings.value) : ['Aguarde a leitura da chave da organização.']));
const ruleChoices = computed(() => {
  const own = target.value?.rule_id;
  return own && !props.eligible.some((rule) => rule.id === own) ? [...props.eligible, { id: own, title: `${own} (sem correção automática vigente)` } as Rule] : props.eligible;
});
function openCreate() { notice.value = null; problem.value = null; form.value = { ...blank(), valid_for_seconds: defaultSeconds() }; target.value = null; dialog.value = 'create'; }
function openRenew(auth: Authorization) {
  notice.value = null; problem.value = null; target.value = auth;
  form.value = { rule_id: auth.rule_id, kind: auth.scope.kind, site_id: auth.scope.site_id ?? '', tag: auth.scope.tag ?? '', asset_id: auth.scope.asset_id ?? '', allow_offline: auth.allow_offline && offlineOffered(settings.value), valid_for_seconds: defaultSeconds() };
  dialog.value = 'renew';
}
function openRevoke(auth: Authorization) { notice.value = null; problem.value = null; target.value = auth; dialog.value = 'revoke'; }
async function submitAuthorization() {
  const current = settings.value;
  if (!current || busy.value || issues.value.length) return;
  const renewing = dialog.value === 'renew' ? target.value : null;
  const body = authorizationBody(props.policyId, form.value, current);
  busy.value = true; problem.value = null;
  const reply = renewing
    ? await mutate<Authorization>(`automation:${renewing.id}`, 'PUT', `${api.value}/automation-authorizations/${encodeURIComponent(renewing.id)}`, { ...body, row_version: renewing.revision })
    : await mutate<Authorization>(`automation:new:${props.policyId}`, 'POST', `${api.value}/automation-authorizations`, body);
  busy.value = false;
  if (!reply.ok) { problem.value = problemOf(reply); if (reply.status === 412 || reply.status === 409) void loadList(); return; }
  dialog.value = null; target.value = null;
  notice.value = `${renewing ? 'Autorização renovada' : 'Autorização criada'}, válida até ${when(reply.data.valid_until_unix_seconds)}. Ela não se renova sozinha.${renewing && (reply.data.cancelled_changes ?? 0) > 0 ? ` ${cancelledText(reply.data.cancelled_changes ?? 0)}` : ''}`;
  await loadList();
}
async function revoke() {
  const auth = target.value;
  if (!auth || busy.value) return;
  busy.value = true; problem.value = null;
  const reply = await mutate<Authorization>(`automation-revoke:${auth.id}`, 'DELETE', `${api.value}/automation-authorizations/${encodeURIComponent(auth.id)}`, { row_version: auth.revision });
  busy.value = false;
  if (!reply.ok) { problem.value = problemOf(reply); if (reply.status === 412 || reply.status === 409) void loadList(); return; }
  dialog.value = null; target.value = null;
  notice.value = `Autorização revogada. ${cancelledText(reply.data.cancelled_changes ?? 0)}`;
  await loadList();
}
const pill = (auth: Authorization) => { const key = shownState(auth, now.value); return { key, ...(STATES[key] ?? { label: key, tone: 'neutral' as const }) }; };
</script>

<template>
  <!-- Dois irmãos, como "Escopo" e "Regras" já são na política: o painel da chave e o cartão da lista. -->
  <section class="panel" :aria-labelledby="`${id}-t`">
    <div class="panel-head">
      <div><h3 :id="`${id}-t`" class="panel-title">Correção automática</h3>
        <p class="panel-desc">A política corrige sozinha só onde três coisas valem ao mesmo tempo: a organização ligou a chave, a regra tem correção automática e há uma autorização em vigor para ela. Em produção nada é gravável enquanto nenhum modelo de equipamento marcar a ação como gravável.</p></div>
    </div>

    <p v-if="!canManage" class="notice" role="note">Autorizar a correção automática desta política exige o Administrador da organização. O SERVER confere cada pedido.</p>

    <template v-else>
      <p class="notice" data-tone="warn" role="note"><strong>A autorização não se renova sozinha.</strong> Ela vale até o horário informado, no máximo {{ settings ? durationLabel(settings.max_valid_for_seconds) : 'o teto da organização' }}; depois disso nada dispara até um administrador renová-la. Revogar uma autorização, ou desligar a chave, cancela só o que ainda não foi entregue ao AGENT: o que ele já recebeu só é limitado pela validade.</p>
      <p v-if="notice" class="notice" data-tone="ok" role="status">{{ notice }}</p>
      <p v-if="problem && !dialog" class="notice" data-tone="err" role="alert">{{ problem }}</p>
      <p v-if="active && !eligible.length" class="field-hint">Nenhuma regra desta política tem correção automática: marque “automática” e declare a correção na regra (edite a política) para poder autorizá-la.</p>

      <p v-if="switchState.kind === 'loading'" class="field-hint" role="status">Carregando a chave da organização…</p>
      <div v-else-if="switchState.kind === 'forbidden'" class="state"><strong>Sem permissão para a chave da organização</strong><span>O SERVER não permitiu esta leitura para a sua conta nesta organização.</span></div>
      <div v-else-if="switchState.kind === 'error'" class="state state-error" role="alert"><strong>Não foi possível consultar a chave da organização</strong><span>{{ problemOf(switchState.failure) }}</span><button class="ui-btn ui-btn-outline" type="button" @click="loadSwitch">Tentar novamente</button></div>
      <template v-else-if="settings">
        <dl class="cmp-facts cmp-facts-top">
          <div><dt>Chave da organização</dt><dd><StatusPill :tone="settings.enabled ? 'warn' : 'neutral'" :label="settings.enabled ? 'Ligada' : 'Desligada'" /><span class="v4-sub">{{ settings.enabled ? 'Aceita correções automáticas.' : 'Desligada por padrão: nada é corrigido sozinho.' }}</span></dd></div>
          <div><dt>Validade máxima</dt><dd>{{ durationLabel(settings.max_valid_for_seconds) }}</dd></div>
          <div><dt>Escrita offline</dt><dd>{{ settings.offline_write_enabled ? 'Habilitada pela organização' : 'Não habilitada: só com o SERVER ao alcance' }}</dd></div>
        </dl>
        <div class="cmp-actions">
          <button v-if="!settings.enabled" class="ui-btn ui-btn-primary" type="button" @click="openSwitch('on')">Ligar a correção automática</button>
          <button v-else class="ui-btn ui-btn-outline ui-btn-danger" type="button" @click="openSwitch('off')">Desligar a correção automática</button>
        </div>
      </template>
    </template>
  </section>

  <section v-if="canManage" class="list-card" :aria-labelledby="`${id}-a`" :aria-busy="listState.kind === 'loading'">
    <div class="cmp-list-head"><h3 :id="`${id}-a`" class="panel-title">Autorizações desta política</h3>
      <span class="cmp-inline"><span class="chips" role="group" aria-label="Situação da autorização">
        <button class="chip" type="button" :aria-pressed="stateFilter === ''" @click="filter('')">Todas</button>
        <button v-for="s in ['active', 'expired', 'removed']" :key="s" class="chip" type="button" :aria-pressed="stateFilter === s" @click="filter(s)">{{ { active: 'Em vigor', expired: 'Vencidas', removed: 'Revogadas' }[s] }}</button></span>
        <button v-if="active && eligible.length && settings" class="ui-btn ui-btn-primary" type="button" @click="openCreate">Autorizar uma regra</button></span></div>
    <div v-if="listState.kind === 'loading'" class="state"><span role="status">Carregando as autorizações…</span></div>
    <div v-else-if="listState.kind === 'forbidden'" class="state"><strong>Sem permissão para as autorizações</strong><span>Só o Administrador da organização as vê e as altera; o Administrador global sem vínculo com esta organização também recebe a recusa do SERVER.</span></div>
    <div v-else-if="listState.kind === 'error'" class="state state-error" role="alert"><strong>Não foi possível consultar as autorizações</strong><span>{{ problemOf(listState.failure) }} Nenhuma lista é mostrada sem a confirmação do SERVER.</span><button class="ui-btn ui-btn-outline" type="button" @click="loadList">Tentar novamente</button></div>
    <div v-else-if="listState.value.length === 0" class="state"><strong>{{ stateFilter ? 'Nenhuma autorização neste filtro' : 'Nenhuma autorização' }}</strong><span>{{ stateFilter ? 'Mude o filtro para ver as demais.' : 'Sem autorização em vigor, nada é corrigido automaticamente, mesmo com a chave ligada.' }}</span></div>
    <ul v-else class="cmp-results" aria-label="Autorizações de correção automática">
      <li v-for="auth in listState.value" :key="auth.id">
        <div class="cmp-res-head">
          <span class="cmp-res-main">
            <span class="strong">{{ titles[auth.rule_id] ?? auth.rule_id }} <span class="v4-sub mono">{{ auth.rule_id }} · {{ auth.action }}</span></span>
            <span class="v4-sub">{{ scopeText(auth.scope) }} · autorizada por <span class="mono">{{ auth.authorized_by }}</span> em {{ when(auth.authorized_at_unix_seconds) }} · válida até {{ when(auth.valid_until_unix_seconds) }}<template v-if="pill(auth).key !== 'removed'"> ({{ remainingText(auth.valid_until_unix_seconds, now) }})</template></span>
            <span class="v4-sub">{{ auth.last_run ? `${runText(auth.last_run)} · ${when(auth.last_run.at_unix_seconds)}` : 'O motor ainda não decidiu nada sobre esta autorização.' }}</span>
            <span v-if="auth.inactive_owner && pill(auth).key !== 'removed'" class="v4-sub"><strong>Autorizador inativo.</strong> {{ inactiveOwnerText() }}</span>
            <span v-if="auth.renewal_reason && pill(auth).key === 'active'" class="v4-sub"><strong>Precisa renovar.</strong> {{ renewalText(auth.renewal_reason) }}</span>
          </span>
          <StatusPill :tone="pill(auth).tone" :label="pill(auth).label" />
          <StatusPill v-if="auth.inactive_owner && pill(auth).key !== 'removed'" tone="warn" label="Autorizador inativo" />
          <StatusPill v-if="auth.renewal_reason && pill(auth).key === 'active'" tone="warn" label="Precisa renovar" />
          <StatusPill v-if="auth.allow_offline" tone="info" label="Offline permitido" />
          <span v-if="pill(auth).key !== 'removed'" class="cmp-inline">
            <button class="ui-btn ui-btn-outline" type="button" @click="openRenew(auth)">Renovar<span class="sr-only"> a autorização de {{ auth.rule_id }} ({{ scopeText(auth.scope) }})</span></button>
            <button class="ui-btn ui-btn-outline ui-btn-danger" type="button" @click="openRevoke(auth)">Revogar<span class="sr-only"> a autorização de {{ auth.rule_id }} ({{ scopeText(auth.scope) }})</span></button>
          </span>
        </div>
      </li>
    </ul>
    <div v-if="next && listState.kind === 'ready'" class="list-foot"><button class="ui-btn ui-btn-outline" type="button" :disabled="loadingMore" @click="loadMore">{{ loadingMore ? 'Carregando…' : 'Mais autorizações' }}</button></div>
  </section>

  <ModalDialog v-if="dialog === 'on'" title="Ligar a correção automática" :subtitle="policyName" @close="close">
    <form @submit.prevent="setSwitch(true)">
      <div class="dlg-body">
        <p class="notice wide" data-tone="warn">Ligar permite que o SERVER crie mudanças automáticas em equipamentos <strong>de toda a organização</strong>, mas só onde uma regra com correção automática tem uma autorização em vigor. Ligar não autoriza nenhuma regra sozinho. O ato fica na auditoria.</p>
        <div class="field wide"><label :for="`${id}-code`">{{ reauthLabel(factorOn) }} <span class="req" aria-hidden="true">*</span></label>
          <ReauthInput :id="`${id}-code`" v-model="totp" :factor-on="factorOn" required autofocus :aria-describedby="`${id}-code-h`" />
          <p :id="`${id}-code-h`" class="field-hint">{{ factorOn ? 'Seis dígitos, um código novo.' : 'O segundo fator da sua conta está desligado: confirme com a sua senha atual.' }} Vai só nesta confirmação e não é guardado.</p></div>
        <p v-if="problem" class="notice wide" data-tone="err" role="alert">{{ problem }}</p>
      </div>
      <div class="dlg-foot"><span></span><div class="dlg-actions"><button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="close">Cancelar</button><button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="busy">{{ busy ? 'Ligando…' : 'Ligar a correção automática' }}</button></div></div>
    </form>
  </ModalDialog>

  <ModalDialog v-if="dialog === 'off'" title="Desligar a correção automática" :subtitle="policyName" @close="close">
    <div class="dlg-body">
      <p class="wide">Desligar impede novas correções automáticas em toda a organização e cancela as mudanças automáticas que ainda não foram entregues ao AGENT. O que o AGENT já recebeu não é cancelado: só a validade o limita. As autorizações continuam cadastradas e voltam a valer se a chave for religada (enquanto a validade durar).</p>
      <p v-if="problem" class="notice wide" data-tone="err" role="alert">{{ problem }}</p>
    </div>
    <div class="dlg-foot"><span></span><div class="dlg-actions"><button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="close">Manter ligada</button><button class="ui-btn ui-btn-outline ui-btn-danger ui-btn-lg" type="button" :disabled="busy" @click="setSwitch(false)">{{ busy ? 'Desligando…' : 'Desligar' }}</button></div></div>
  </ModalDialog>

  <ModalDialog v-if="(dialog === 'create' || dialog === 'renew') && settings" :title="dialog === 'renew' ? 'Renovar autorização' : 'Autorizar correção automática'" :subtitle="policyName" @close="close">
    <form @submit.prevent="submitAuthorization">
      <div class="dlg-body">
        <div class="field wide"><label :for="`${id}-rule`">Regra <span class="req" aria-hidden="true">*</span></label>
          <span class="ui-select"><select :id="`${id}-rule`" v-model="form.rule_id" class="ui-input" :disabled="dialog === 'renew'" required autofocus><option v-for="rule in ruleChoices" :key="rule.id" :value="rule.id">{{ rule.title || rule.id }}</option></select></span>
          <p class="field-hint">Só regras com correção automática aparecem. A ação da correção é a que a regra declara agora; se ela mudar, a autorização deixa de cobrir e precisa ser renovada.</p></div>
        <div class="field"><label :for="`${id}-kind`">Onde vale <span class="req" aria-hidden="true">*</span></label>
          <span class="ui-select"><select :id="`${id}-kind`" v-model="form.kind" class="ui-input"><option v-for="s in SCOPE_KINDS" :key="s.kind" :value="s.kind">{{ s.label }}</option></select></span></div>
        <div v-if="form.kind === 'site'" class="field"><label :for="`${id}-site`">Identificador do site <span class="req" aria-hidden="true">*</span></label><input :id="`${id}-site`" v-model="form.site_id" class="ui-input mono" maxlength="64" autocomplete="off" required></div>
        <div v-else-if="form.kind === 'tag'" class="field"><label :for="`${id}-tag`">Tag <span class="req" aria-hidden="true">*</span></label><input :id="`${id}-tag`" v-model="form.tag" class="ui-input" maxlength="64" autocomplete="off" required></div>
        <div v-else-if="form.kind === 'asset'" class="field"><label :for="`${id}-asset`">Identificador do dispositivo <span class="req" aria-hidden="true">*</span></label><input :id="`${id}-asset`" v-model="form.asset_id" class="ui-input mono" maxlength="64" autocomplete="off" required></div>
        <p class="field-hint wide">O escopo é sempre mais um filtro sobre o escopo da própria política: nunca amplia o que ela cobre. Site, tag ou dispositivo de outra organização o SERVER recusa como não encontrado.</p>
        <div class="field"><label :for="`${id}-dur`">Validade <span class="req" aria-hidden="true">*</span></label>
          <span class="ui-select"><select :id="`${id}-dur`" v-model.number="form.valid_for_seconds" class="ui-input" required><option v-for="o in options" :key="o.seconds" :value="o.seconds">{{ o.label }}</option></select></span>
          <p class="field-hint">Conta de agora, até o teto de {{ durationLabel(settings.max_valid_for_seconds) }}. Não se renova sozinha: depois disso, outro ato do administrador.</p></div>
        <label v-if="offlineOffered(settings)" class="cmp-radio wide"><input v-model="form.allow_offline" type="checkbox"> Permitir executar enquanto o AGENT estiver sem contato com o SERVER (escrita offline, dentro desta validade).</label>
        <p v-else class="field-hint wide">A organização não habilitou a escrita offline: a correção só acontece com o SERVER ao alcance.</p>
        <p v-if="problem" class="notice wide" data-tone="err" role="alert">{{ problem }}</p>
        <ul v-if="issues.length" class="field-hint wide" aria-label="Pendências do formulário"><li v-for="issue in issues" :key="issue">{{ issue }}</li></ul>
      </div>
      <div class="dlg-foot"><span></span><div class="dlg-actions"><button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="close">Cancelar</button><button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="busy || issues.length > 0">{{ busy ? 'Enviando…' : dialog === 'renew' ? 'Renovar autorização' : 'Autorizar' }}</button></div></div>
    </form>
  </ModalDialog>

  <ModalDialog v-if="dialog === 'revoke' && target" title="Revogar autorização" :subtitle="`${target.rule_id} · ${scopeText(target.scope)}`" @close="close">
    <div class="dlg-body">
      <p class="wide"><strong>Revogar é definitivo.</strong> A regra deixa de ser corrigida automaticamente neste escopo e as mudanças automáticas desta autorização que ainda não foram entregues ao AGENT são canceladas. O que o AGENT já recebeu não é cancelado: só a validade o limita. Para voltar a corrigir, crie outra autorização.</p>
      <p v-if="problem" class="notice wide" data-tone="err" role="alert">{{ problem }}</p>
    </div>
    <div class="dlg-foot"><span></span><div class="dlg-actions"><button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="close">Manter</button><button class="ui-btn ui-btn-outline ui-btn-danger ui-btn-lg" type="button" :disabled="busy" @click="revoke">{{ busy ? 'Revogando…' : 'Revogar em definitivo' }}</button></div></div>
  </ModalDialog>
</template>

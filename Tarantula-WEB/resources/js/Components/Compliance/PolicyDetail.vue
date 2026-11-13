<script setup lang="ts">
import { computed, nextTick, ref, useId } from 'vue';
import { Link, router } from '@inertiajs/vue3';
import DiffView from '../DiffView.vue';
import ModalDialog from '../ModalDialog.vue';
import StatusPill from '../StatusPill.vue';
import AutomationPanel from './AutomationPanel.vue';
import EvidenceView from './EvidenceView.vue';
import PolicyWizard from './PolicyWizard.vue';
import SimulationPanel from './SimulationPanel.vue';
import { formatUnix } from '../../lib/activity';
import { eligibleRules } from '../../lib/automation';
import { MODES, OUTCOMES, OUTCOME_ORDER, RULE_KINDS, SEVERITIES, ago, label, percentText, percentTone, problemText, sideCounts, tone, type Counts, type Evidence, type Failure } from '../../lib/compliance';
import { callJson, mutate, query } from '../../lib/json';
import { useNavigating } from '../../lib/navigating';
import { ruleSummary, scopeText, type PolicyDoc } from '../../lib/policyDocument';
import type { TextDiff } from '../../lib/diffView';

// Detalhe da política (04-T13). Abas: Regras, Resultados, Exceções, Versões, Escopo. A WEB não avalia nem decide: o que a capacidade (SERVER) já negaria
// fica escondido, e a decisão final de cada operação continua sendo do SERVER (403/409/412/422 viram mensagem aqui, nunca sucesso).
type Revision = { revision: number; status: string; row_version: number | null; mode: string; rule_count: number; author_id: string | null; updated_at_unix_seconds: number | null; published_by: string | null; published_at_unix_seconds: number | null; document: PolicyDoc | null };
type Policy = { id: string; name: string; status: string; mode: string; rule_count: number; current_revision: number | null; current: Revision | null; draft: Revision | null; created_by: string | null; created_at_unix_seconds: number | null; retired_at_unix_seconds: number | null; retired_by: string | null };
type Page<T> = { state: string; data: T[]; nextCursor: string | null; retryAfter: number | null };
type Result = { asset_id: string; hostname: string | null; rule_id: string; outcome: string; severity: string; reason: string | null; policy_revision: number; since_unix_seconds: number | null; evidence: Evidence };
type Exception = { id: string; rule_id: string | null; asset_id: string; reason: string; valid_until_unix_seconds: number; state: string; created_by: string | null; revoked_by: string | null };
type Summary = { totals: Counts; trend: (Counts & { day: string })[] | null };
const props = defineProps<{
  organizationId: string; tab: string; state: string; policy: Policy | null;
  summary: { state: string; data: Summary | null }; results: Page<Result> | null; exceptions: Page<Exception> | null; revisions: Page<Revision> | null;
  filters: Record<string, string | null>; access: { manage: boolean; apply: boolean };
}>();

const id = useId();
const loading = useNavigating();
const org = computed(() => encodeURIComponent(props.organizationId));
const base = computed(() => `/organizations/${org.value}/compliance`);
// Tela única (mestre-detalhe): escolher aba, filtro ou página é uma recarga PARCIAL que só relê o detalhe.
const DETAIL_ONLY = ['selected', 'tab', 'detail'];
function go(query: Record<string, string | null | undefined>) {
  const clean = Object.fromEntries(Object.entries({ policy: props.policy?.id, ...query }).filter(([, v]) => v)) as Record<string, string>;
  router.get(base.value, clean, { only: DETAIL_ONLY, preserveScroll: true, preserveState: true, replace: true });
}
const api = computed(() => `${base.value}/api/policies/${encodeURIComponent(props.policy?.id ?? '')}`);
const TABS = [['regras', 'Regras'], ['resultados', 'Dispositivos'], ['versoes', 'Versões'], ['excecoes', 'Exceções'], ['escopo', 'Escopo']] as const;
const retired = computed(() => props.policy?.status === 'retired');
const doc = computed<PolicyDoc | null>(() => props.policy?.draft?.document ?? props.policy?.current?.document ?? null);
const nextRevision = computed(() => (props.policy?.current_revision ?? 0) + 1);
// O modo vale pelo DOCUMENTO da revisão vigente (a coluna `mode` é só cache); rascunho não conta: só o publicado é avaliado.
const automatic = computed(() => props.policy?.current?.document?.mode === 'fix_automatically');
const summary = computed(() => props.summary.data);

function openTab(key: string) { if (key !== props.tab && !loading.value) go({ tab: key === 'regras' ? null : key }); }
function onTabKey(event: KeyboardEvent) {
  if (!['ArrowRight', 'ArrowLeft', 'Home', 'End'].includes(event.key)) return;
  const tabs = [...(event.currentTarget as HTMLElement).querySelectorAll<HTMLButtonElement>('[role="tab"]')];
  const at = tabs.indexOf(document.activeElement as HTMLButtonElement);
  const next = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : (at + (event.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length;
  event.preventDefault();
  tabs[next]?.focus();
}
function filterVisit(extra: Record<string, string | null>) {
  go({ tab: props.tab, ...Object.fromEntries(Object.entries({ ...props.filters, ...extra })) });
}

// ---- ações (todas JSON; depois de aceitas a página recarrega do SERVER)
type Dialog = null | 'publish' | 'retire' | 'discard' | 'duplicate' | 'exception';
const dialog = ref<Dialog>(null);
const wizard = ref(false);
const simulate = ref(false);
const busy = ref(false);
const failure = ref<Failure | null>(null);
const notice = ref<string | null>(null);
const dupName = ref('');
const closeDialog = () => { dialog.value = null; failure.value = null; };
async function run(scope: string, method: 'POST' | 'PUT' | 'DELETE', path: string, body: Record<string, unknown>, done: string, after?: (data: { id?: string }) => void) {
  if (busy.value) return;
  busy.value = true; failure.value = null;
  const reply = await mutate<{ id?: string }>(scope, method, path, body);
  busy.value = false;
  if (!reply.ok) { failure.value = reply; return; }
  notice.value = done; dialog.value = null;
  if (after) after(reply.data); else router.reload();
}
const publish = () => run(`publish:${props.policy!.id}`, 'POST', `${api.value}/publish`, { row_version: props.policy!.draft!.row_version ?? 0 }, `Revisão v${nextRevision.value} publicada. As avaliações recomeçam sobre ela: a lista de resultados enche conforme os dispositivos são avaliados de novo.`);
const retire = () => run(`retire:${props.policy!.id}`, 'POST', `${api.value}/retire`, {}, 'Política retirada. Resultados e histórico continuam legíveis.');
const discard = () => run(`discard:${props.policy!.id}`, 'DELETE', `${api.value}/draft`, props.policy!.draft?.row_version ? { row_version: props.policy!.draft.row_version } : {}, 'Rascunho descartado.');
const duplicate = () => run(`duplicate:${props.policy!.id}`, 'POST', `${api.value}/duplicate`, { name: dupName.value.trim() }, 'Política copiada como rascunho.', (data) => { if (data.id) router.get(base.value, { policy: data.id }, { preserveScroll: true }); });
/** "Editar rascunho": sem rascunho, cria um a partir da revisão vigente (não publica) e só então abre o assistente. */
const wizardStart = ref<{ step: 1 | 3; picker: boolean }>({ step: 1, picker: false });
async function editDraft(step: 1 | 3 = 1, picker = false) {
  wizardStart.value = { step, picker };
  if (props.policy?.draft) { wizard.value = true; return; }
  const from = props.policy?.current_revision;
  if (!from) return;
  await run(`restore:${props.policy!.id}:${from}`, 'POST', `${api.value}/draft`, { from_revision: from }, `Rascunho criado a partir da v${from}. Ele não vale até ser publicado.`,
    () => router.reload({ onSuccess: () => nextTick(() => { wizard.value = true; }) }));
}
const restoring = ref<number | null>(null);
function restore(revision: number) {
  restoring.value = revision;
  void run(`restore:${props.policy!.id}:${revision}`, 'POST', `${api.value}/draft`, { from_revision: revision }, `Rascunho criado a partir da v${revision}: ele não vale até ser publicado.`).finally(() => { restoring.value = null; });
}
function closeWizard(savedId: string | null) { wizard.value = false; if (savedId) router.reload(); }

// ---- exceções
const exc = ref({ asset: '', assetQuery: '', rule: '', reason: '', until: '' });
const excAssets = ref<{ id: string; hostname: string }[] | null>(null);
const excPicked = ref<{ id: string; hostname: string } | null>(null);
async function findAsset() { const reply = await callJson<{ assets: { id: string; hostname: string }[] }>('GET', `${base.value}/api/assets${query({ q: exc.value.assetQuery.trim() })}`); if (reply.ok) excAssets.value = reply.data.assets; else failure.value = reply; }
function createException() {
  const until = Math.floor(new Date(exc.value.until).getTime() / 1000);
  if (!excPicked.value || !Number.isFinite(until) || exc.value.reason.trim() === '') { failure.value = { ok: false, state: 'refused', status: 422, code: 'invalid_request' }; return; }
  void run(`exception:${props.policy!.id}`, 'POST', `${api.value}/exceptions`, { asset_id: excPicked.value.id, ...(exc.value.rule ? { rule_id: exc.value.rule } : {}), reason: exc.value.reason.trim(), valid_until_unix_seconds: until }, 'Exceção criada. Enquanto vale, a regra fica “não se aplica” para o dispositivo, nunca “conforme”.');
}
const revokeTarget = ref<string | null>(null);
const revoke = (exceptionId: string) => run(`revoke:${exceptionId}`, 'DELETE', `${api.value}/exceptions/${encodeURIComponent(exceptionId)}`, {}, 'Exceção revogada.');
const ruleIds = computed(() => (props.policy?.current?.document?.rules ?? []).map((rule) => ({ id: rule.id, title: rule.title })));

// ---- versões: diff entre duas revisões
const diff = ref<{ left: string; right: string; value: TextDiff } | null>(null);
const diffFailure = ref<Failure | null>(null);
const nameOf = (v: string) => (v === 'draft' ? 'Rascunho' : `v${v}`);
async function diffWith(from: string, to: string) {
  diff.value = null; diffFailure.value = null;
  const reply = await callJson<{ diff: TextDiff }>('GET', `${api.value}/revisions-diff${query({ from, to })}`);
  if (reply.ok) diff.value = { left: nameOf(from), right: nameOf(to), value: reply.data.diff }; else diffFailure.value = reply;
}

const titles = computed(() => Object.fromEntries((doc.value?.rules ?? []).map((rule) => [rule.id, rule.title])));
const when = (s: number | null) => (s ? formatUnix(s) : '—');
const expiresDefault = () => new Date(Date.now() + 7 * 86400_000 - new Date().getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
function openException() { exc.value = { asset: '', assetQuery: '', rule: '', reason: '', until: expiresDefault() }; excAssets.value = null; excPicked.value = null; failure.value = null; dialog.value = 'exception'; }
const trendBars = computed(() => (summary.value?.trend ?? []).slice(-30));
</script>

<template>
    <div class="cmp-detail" data-screen-label="Política">
      <div v-if="state === 'forbidden' || !policy" class="panel">
        <div v-if="state === 'forbidden'" class="state"><strong>Sem permissão para ver esta política</strong><span>O SERVER não permitiu a leitura para a sua conta nesta organização.</span></div>
        <div v-else class="state state-error" role="alert"><strong>Não foi possível consultar a política</strong><span>O SERVER não respondeu como esperado. Nada foi alterado.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div>
      </div>

      <template v-else>
        <section class="panel cmp-head" :aria-labelledby="`${id}-title`">
          <div class="panel-head">
            <div>
              <div class="cmp-title-row"><h2 :id="`${id}-title`" class="panel-title cmp-title">{{ policy.name }}</h2>
                <span class="cmp-ver mono">{{ retired ? 'retirada' : policy.current_revision ? `v${policy.current_revision} · publicada` : 'nunca publicada' }}</span>
                <StatusPill v-if="policy.draft" tone="info" label="Rascunho em edição" /></div>
              <p class="panel-desc">{{ doc?.description || 'Sem descrição.' }}</p>
            </div>
            <div v-if="access.manage && !retired" class="cmp-actions">
              <button class="ui-btn ui-btn-outline" type="button" @click="simulate = !simulate">Simular</button>
              <button class="ui-btn ui-btn-outline" type="button" @click="editDraft()">{{ policy.draft ? 'Editar rascunho' : 'Criar rascunho' }}</button>
              <button class="ui-btn ui-btn-outline" type="button" @click="dupName = `${policy.name} (cópia)`.slice(0, 80); failure = null; dialog = 'duplicate'">Duplicar</button>
              <button v-if="policy.draft && policy.current" class="ui-btn ui-btn-outline" type="button" @click="failure = null; dialog = 'discard'">Descartar rascunho</button>
              <button v-if="policy.draft" class="ui-btn ui-btn-primary" type="button" @click="failure = null; dialog = 'publish'">Publicar v{{ nextRevision }}</button>
              <button class="ui-btn ui-btn-outline ui-btn-danger" type="button" @click="failure = null; dialog = 'retire'">Retirar</button>
            </div>
            <div v-else-if="access.manage" class="cmp-actions"><button class="ui-btn ui-btn-outline" type="button" @click="dupName = `${policy.name} (cópia)`.slice(0, 80); failure = null; dialog = 'duplicate'">Duplicar</button></div>
          </div>
          <dl class="cmp-facts cmp-facts-top">
            <div><dt>Aderência</dt><dd><span v-if="summary" class="cmp-pct-big" :data-tone="percentTone(summary.totals)">{{ percentText(summary.totals) }}</span><span v-else>indisponível</span><span v-if="summary" class="v4-sub">{{ sideCounts(summary.totals) }}</span></dd></div>
            <div><dt>Escopo</dt><dd>{{ scopeText(doc?.scope) }}</dd></div>
            <div><dt>Modo</dt><dd>{{ label(MODES, doc?.mode ?? policy.mode) }}</dd></div>
            <div><dt>Frequência</dt><dd>{{ doc ? `a cada ${Math.round(doc.frequency_seconds / 60)} min` : '—' }}</dd></div>
            <div><dt>Criada por</dt><dd>{{ policy.created_by ?? '—' }} <span class="v4-sub">{{ ago(policy.created_at_unix_seconds) }}</span></dd></div>
          </dl>
          <p v-if="retired" class="notice" data-tone="warn" role="status">Política retirada, em definitivo: não é mais avaliada, não aceita nova revisão nem exceção. Resultados e histórico seguem legíveis.</p>
          <p v-if="!policy.current && policy.draft" class="notice" role="status">Esta política nunca foi publicada: não é avaliada. Simule o rascunho e publique para ela valer.</p>
        </section>
        <p v-if="notice" class="notice" data-tone="ok" role="status">{{ notice }}</p>
        <p v-if="failure && !dialog" class="notice" data-tone="err" role="alert">{{ problemText(failure) }}</p>

        <SimulationPanel v-if="simulate && access.manage" :organization-id="organizationId" :policy-id="policy.id" :has-draft="!!policy.draft" :current-revision="policy.current_revision" :titles="titles" />

        <div class="w4-tabs" role="tablist" aria-label="Seções da política" @keydown="onTabKey">
          <button v-for="[key, text] in TABS" :id="`${id}-tab-${key}`" :key="key" class="w4-tab" type="button" role="tab" :aria-selected="tab === key" :aria-controls="`${id}-panel`" :tabindex="tab === key ? 0 : -1" @click="openTab(key)">{{ text }}</button>
        </div>
        <span class="sr-only" role="status">{{ loading ? 'Carregando a seção…' : '' }}</span>
        <div :id="`${id}-panel`" class="w4-panel" role="tabpanel" :aria-labelledby="`${id}-tab-${tab}`" :aria-busy="loading" tabindex="0">

          <!-- Regras -->
          <template v-if="tab === 'regras'">
          <section class="list-card" aria-label="Regras">
            <div class="cmp-list-head"><span class="strong">Regras <span class="cmp-muted">· {{ doc?.rules.length ?? 0 }}</span></span>
              <span v-if="access.manage && !retired" class="cmp-inline"><button class="ui-btn ui-btn-outline" type="button" @click="editDraft(3, true)">Importar de referência</button><button class="ui-btn ui-btn-dashed" type="button" @click="editDraft(3)">+ Regra</button></span>
              <span v-else-if="policy.draft && policy.current" class="v4-sub">Mostrando o rascunho (a revisão vigente é a v{{ policy.current_revision }}).</span></div>
            <p v-if="!doc || doc.rules.length === 0" class="state">Nenhuma regra.</p>
            <ol v-else class="cmp-rules-ro">
              <li v-for="rule in doc.rules" :key="rule.id">
                <span class="mono cmp-rid">{{ rule.id }}</span>
                <span class="cmp-rule-main"><span class="cmp-rule-title"><span class="strong">{{ rule.title }}</span><span class="cmp-sev" :data-tone="tone(SEVERITIES, rule.severity ?? doc.default_severity)"><span class="sr-only">Severidade </span>{{ label(SEVERITIES, rule.severity ?? doc.default_severity) }}</span><span class="pill-role muted">{{ RULE_KINDS[rule.kind] ?? rule.kind }}</span><span v-if="rule.remediation" class="pill-role muted">Corrige: {{ rule.remediation.action }}{{ rule.auto ? ' (automática)' : '' }}</span></span>
                  <code class="cmp-code mono">{{ ruleSummary(rule) }}</code></span>
              </li>
            </ol>
          </section>
          <!-- 07-T18: só uma política cuja revisão vigente é automática; quem não é administrador vê só a dica (o SERVER nega o resto). -->
          <AutomationPanel v-if="automatic" :key="policy.id" :organization-id="organizationId" :policy-id="policy.id" :policy-name="policy.name" :can-manage="access.manage" :eligible="eligibleRules(policy.current?.document, policy.status)" :titles="titles" :active="!retired" />
          </template>

          <!-- Resultados -->
          <template v-else-if="tab === 'resultados'">
            <section v-if="summary && trendBars.length" class="panel" aria-label="Tendência diária">
              <h3 class="panel-title">Tendência diária <span class="field-hint">(últimos {{ trendBars.length }} dias fechados, UTC)</span></h3>
              <ol class="cmp-trend"><li v-for="day in trendBars" :key="day.day" :title="`${day.day}: ${percentText(day)} · ${sideCounts(day)}`"><span class="cmp-trend-bar" :data-tone="percentTone(day)" :style="{ height: `${Math.max(day.percent_compliant ?? 0, 4)}%` }"></span><span class="sr-only">{{ day.day }}: {{ percentText(day) }}, {{ sideCounts(day) }}</span></li></ol>
            </section>
            <p v-else-if="summary && summary.trend !== null" class="field-hint">Ainda não há dias fechados para a tendência.</p>
            <div class="toolbar">
              <span class="ui-select v4-type-filter"><select class="ui-input" aria-label="Filtrar por desfecho" :value="filters.outcome ?? ''" @change="filterVisit({ outcome: ($event.target as HTMLSelectElement).value || null, cursor: null })"><option value="">Todos os desfechos</option><option v-for="o in OUTCOME_ORDER" :key="o" :value="o">{{ OUTCOMES[o].label }}</option></select></span>
              <span class="ui-select v4-type-filter"><select class="ui-input" aria-label="Filtrar por severidade" :value="filters.severity ?? ''" @change="filterVisit({ severity: ($event.target as HTMLSelectElement).value || null, cursor: null })"><option value="">Todas as severidades</option><option v-for="(s, k) in SEVERITIES" :key="k" :value="k">{{ s.label }}</option></select></span>
              <span class="ui-select v4-type-filter"><select class="ui-input" aria-label="Filtrar por regra" :value="filters.rule ?? ''" @change="filterVisit({ rule: ($event.target as HTMLSelectElement).value || null, cursor: null })"><option value="">Todas as regras</option><option v-for="r in ruleIds" :key="r.id" :value="r.id">{{ r.title || r.id }}</option></select></span>
            </div>
            <div v-if="!results || results.state !== 'ready'" class="panel"><div class="state" :class="{ 'state-error': results?.state !== 'forbidden' }" role="alert"><strong>{{ results?.state === 'forbidden' ? 'Sem permissão para ver os resultados' : 'Não foi possível consultar os resultados' }}</strong><span>Nenhuma lista é mostrada sem a confirmação do SERVER{{ results?.retryAfter ? `; tente de novo em cerca de ${results.retryAfter} s` : '' }}.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div></div>
            <div v-else class="list-card" :aria-busy="loading">
              <div v-if="results.data.length === 0" class="state"><strong>Nenhum resultado{{ Object.values(filters).some(Boolean) ? ' neste filtro' : ' ainda' }}</strong><span>{{ Object.values(filters).some(Boolean) ? 'Ajuste os filtros.' : policy.current ? 'Aguardando a primeira avaliação: a lista enche conforme os dispositivos do escopo são avaliados de novo (a política pode também não ter dispositivos no escopo; a simulação mostra a contagem). Nada aqui significa “conforme”.' : 'A política ainda não foi publicada: não é avaliada.' }}</span></div>
              <ul v-else class="cmp-results">
                <li v-for="(row, index) in results.data" :key="`${row.asset_id}-${row.rule_id}-${index}`">
                  <div class="cmp-res-head">
                    <Link class="mono strong" :href="`/organizations/${org}/assets/${encodeURIComponent(row.asset_id)}?tab=conformidade`">{{ row.hostname ?? row.asset_id }}</Link>
                    <span class="v4-sub">{{ titles[row.rule_id] ?? row.rule_id }} · <span class="mono">v{{ row.policy_revision }}</span> · desde {{ when(row.since_unix_seconds) }}</span>
                    <StatusPill :tone="tone(OUTCOMES, row.outcome)" :label="label(OUTCOMES, row.outcome)" /><StatusPill :tone="tone(SEVERITIES, row.severity)" :label="`Severidade ${label(SEVERITIES, row.severity).toLowerCase()}`" />
                  </div>
                  <details v-if="row.outcome !== 'compliant'" class="cmp-details"><summary>Evidência</summary><EvidenceView :evidence="row.evidence" :reason="row.reason" /></details>
                </li>
              </ul>
              <div v-if="results.nextCursor" class="list-foot"><button class="ui-btn ui-btn-outline" type="button" @click="filterVisit({ cursor: results.nextCursor })">Próxima página</button></div>
            </div>
          </template>

          <!-- Exceções -->
          <template v-else-if="tab === 'excecoes'">
            <div class="v4-head"><p class="v4-lead">Uma exceção isenta um dispositivo de uma regra (ou da política) até uma data explícita, de no máximo 180 dias. Enquanto vale, a regra fica “não se aplica”, nunca “conforme”.</p>
              <button v-if="access.manage && !retired && policy.current" class="ui-btn ui-btn-primary" type="button" @click="openException">Nova exceção</button></div>
            <div class="chips" role="group" aria-label="Situação da exceção"><button class="chip" type="button" :aria-pressed="!filters.state" @click="filterVisit({ state: null, cursor: null })">Todas</button><button v-for="s in ['active', 'expired', 'revoked']" :key="s" class="chip" type="button" :aria-pressed="filters.state === s" @click="filterVisit({ state: s, cursor: null })">{{ { active: 'Em vigor', expired: 'Expiradas', revoked: 'Revogadas' }[s] }}</button></div>
            <div v-if="!exceptions || exceptions.state !== 'ready'" class="panel"><div class="state state-error" role="alert"><strong>Não foi possível consultar as exceções</strong><span>Nenhuma lista é mostrada sem a confirmação do SERVER.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div></div>
            <div v-else class="list-card" :aria-busy="loading">
              <p v-if="exceptions.data.length === 0" class="state"><strong>Nenhuma exceção</strong></p>
              <ul v-else class="cmp-results"><li v-for="e in exceptions.data" :key="e.id">
                <div class="cmp-res-head"><span class="mono strong">{{ e.asset_id }}</span><span class="v4-sub">{{ e.rule_id ? (titles[e.rule_id] ?? e.rule_id) : 'Todas as regras' }} · até {{ when(e.valid_until_unix_seconds) }}</span>
                  <StatusPill :tone="e.state === 'active' ? 'ok' : 'neutral'" :label="{ active: 'Em vigor', expired: 'Expirada', revoked: 'Revogada' }[e.state] ?? e.state" />
                  <span v-if="access.manage && e.state === 'active'" class="cmp-inline"><button v-if="revokeTarget !== e.id" class="ui-btn ui-btn-outline" type="button" @click="revokeTarget = e.id">Revogar</button><template v-else><button class="ui-btn ui-btn-outline ui-btn-danger" type="button" :disabled="busy" @click="revoke(e.id); revokeTarget = null">Confirmar revogação</button><button class="ui-btn ui-btn-outline" type="button" @click="revokeTarget = null">Manter</button></template></span></div>
                <p class="field-hint">Motivo: {{ e.reason }}</p></li></ul>
              <div v-if="exceptions.nextCursor" class="list-foot"><button class="ui-btn ui-btn-outline" type="button" @click="filterVisit({ cursor: exceptions.nextCursor })">Próxima página</button></div>
            </div>
          </template>

          <!-- Versões -->
          <template v-else-if="tab === 'versoes'">
            <div v-if="!revisions || revisions.state !== 'ready'" class="panel"><div class="state state-error" role="alert"><strong>Não foi possível consultar as versões</strong><span>Nenhuma lista é mostrada sem a confirmação do SERVER.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div></div>
            <template v-else>
              <div class="list-card"><p v-if="revisions.data.length === 0 && !policy.draft" class="state"><strong>Nenhuma revisão publicada</strong></p>
                <ul v-else class="cmp-versions">
                  <li v-if="policy.draft"><span class="cmp-vbadge" data-draft>rascunho</span><span class="cmp-vmain"><span class="strong">Rascunho em edição</span><span class="v4-sub">{{ policy.draft.rule_count }} regras · atualizado {{ when(policy.draft.updated_at_unix_seconds) }}</span></span>
                    <span class="cmp-inline"><button v-if="policy.current_revision" class="ui-btn ui-btn-outline" type="button" @click="diffWith(String(policy.current_revision), 'draft')">Diff</button></span></li>
                  <li v-for="r in revisions.data" :key="r.revision"><span class="cmp-vbadge" :data-current="r.revision === policy.current_revision || undefined">v{{ r.revision }}</span>
                    <span class="cmp-vmain"><span class="strong">{{ r.revision === policy.current_revision ? 'Vigente' : 'Revisão publicada' }} · {{ r.rule_count }} regras · {{ label(MODES, r.mode) }}</span><span class="v4-sub">{{ r.published_by ?? '—' }} · {{ when(r.published_at_unix_seconds) }}</span></span>
                    <span class="cmp-inline"><button v-if="r.revision > 1" class="ui-btn ui-btn-outline" type="button" @click="diffWith(String(r.revision - 1), String(r.revision))">Diff</button>
                    <button v-if="access.manage && !retired" class="cmp-ghost" type="button" :disabled="!!policy.draft || busy" :title="policy.draft ? 'A política já tem um rascunho: edite ou descarte o existente.' : 'Cria um rascunho com o documento desta versão; não publica.'" @click="restore(r.revision)">{{ restoring === r.revision ? 'Criando…' : 'Restaurar' }}</button></span></li>
                </ul>
                <div v-if="revisions.nextCursor" class="list-foot"><button class="ui-btn ui-btn-outline" type="button" @click="filterVisit({ cursor: revisions.nextCursor })">Próxima página</button></div>
              </div>
              <p v-if="access.manage" class="field-hint">“Restaurar” cria um rascunho com o documento dessa versão; não publica e não mexe na revisão antiga. “Diff” compara com a versão anterior.</p>
              <p v-if="diffFailure" class="notice" data-tone="err" role="alert">{{ problemText(diffFailure) }}</p>
              <section v-if="diff" class="panel" aria-label="Diff entre versões"><h3 class="panel-title">Diff {{ diff.left }} → {{ diff.right }}</h3>
                <DiffView :diff="diff.value" :left-label="diff.left" :right-label="diff.right" :hostname="policy.name" :pattern-count="0" /></section>
            </template>
          </template>

          <!-- Escopo -->
          <section v-else class="panel" aria-label="Escopo">
            <h3 class="panel-title">Escopo</h3>
            <p class="panel-desc">As listas se combinam com E; dentro de cada lista vale OU. A contagem de dispositivos no escopo vem da simulação: esta tela não resolve o escopo.</p>
            <dl v-if="doc" class="cmp-facts">
              <div v-if="doc.scope.all"><dt>Abrangência</dt><dd>Todos os dispositivos da organização</dd></div>
              <div v-if="doc.scope.tags_any?.length"><dt>Tags (qualquer uma)</dt><dd class="cmp-tags"><span v-for="t in doc.scope.tags_any" :key="t" class="pill-role">{{ t }}</span></dd></div>
              <div v-if="doc.scope.sites?.length"><dt>Sites</dt><dd class="cmp-tags"><span v-for="t in doc.scope.sites" :key="t" class="pill-role mono">{{ t }}</span></dd></div>
              <div v-if="doc.scope.models?.length"><dt>Modelos</dt><dd class="cmp-tags"><span v-for="t in doc.scope.models" :key="t" class="pill-role mono">{{ t }}</span></dd></div>
            </dl>
            <p v-if="policy.draft && policy.current" class="field-hint">Mostrando o escopo do rascunho.</p>
          </section>
        </div>
      </template>
    </div>

    <PolicyWizard v-if="wizard && policy" :organization-id="organizationId" :policy="policy" :initial-step="wizardStart.step" :open-picker="wizardStart.picker" @close="closeWizard" />

    <ModalDialog v-if="dialog === 'publish' && policy" :title="`Publicar v${nextRevision}`" :subtitle="policy.name" @close="closeDialog">
      <div class="dlg-body"><p class="wide">O rascunho vira a revisão v{{ nextRevision }} e passa a ser avaliado. Uma revisão publicada é imutável. {{ policy.mode === 'fix_automatically' || doc?.mode === 'fix_automatically' ? 'Modo automático: publicar não liga nada sozinho, a correção automática também exige a adesão da organização e da regra.' : '' }}</p>
        <p class="wide field-hint">Simulou antes? A simulação mostra quantos dispositivos serão afetados sem efeito algum.</p>
        <p v-if="failure" class="notice wide" data-tone="err" role="alert">{{ problemText(failure) }}</p></div>
      <div class="dlg-foot"><span></span><div class="dlg-actions"><button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="closeDialog">Cancelar</button><button class="ui-btn ui-btn-primary ui-btn-lg" type="button" :disabled="busy" @click="publish">{{ busy ? 'Publicando…' : `Publicar v${nextRevision}` }}</button></div></div>
    </ModalDialog>
    <ModalDialog v-if="dialog === 'retire' && policy" title="Retirar política" :subtitle="policy.name" @close="closeDialog">
      <div class="dlg-body"><p class="wide"><strong>Retirar é definitivo.</strong> A política deixa de ser avaliada e não volta: não há reativação, nova revisão nem restauração. Resultados e histórico continuam legíveis. Para reaproveitar o documento, duplique a política antes.</p>
        <p v-if="failure" class="notice wide" data-tone="err" role="alert">{{ problemText(failure) }}</p></div>
      <div class="dlg-foot"><span></span><div class="dlg-actions"><button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="closeDialog">Cancelar</button><button class="ui-btn ui-btn-outline ui-btn-danger ui-btn-lg" type="button" :disabled="busy" @click="retire">{{ busy ? 'Retirando…' : 'Retirar em definitivo' }}</button></div></div>
    </ModalDialog>
    <ModalDialog v-if="dialog === 'discard' && policy" title="Descartar rascunho" :subtitle="policy.name" @close="closeDialog">
      <div class="dlg-body"><p class="wide">O rascunho em edição é descartado; a revisão vigente continua como está.</p><p v-if="failure" class="notice wide" data-tone="err" role="alert">{{ problemText(failure) }}</p></div>
      <div class="dlg-foot"><span></span><div class="dlg-actions"><button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="closeDialog">Manter</button><button class="ui-btn ui-btn-outline ui-btn-danger ui-btn-lg" type="button" :disabled="busy" @click="discard">Descartar rascunho</button></div></div>
    </ModalDialog>
    <ModalDialog v-if="dialog === 'duplicate' && policy" title="Duplicar política" :subtitle="policy.name" @close="closeDialog">
      <form @submit.prevent="duplicate"><div class="dlg-body"><div class="field wide"><label :for="`${id}-dup`">Nome da cópia</label><input :id="`${id}-dup`" v-model="dupName" class="ui-input" maxlength="80" required><p class="field-hint">A cópia nasce como rascunho, com o documento vigente desta política; a original não muda.</p></div>
        <p v-if="failure" class="notice wide" data-tone="err" role="alert">{{ problemText(failure) }}</p></div>
        <div class="dlg-foot"><span></span><div class="dlg-actions"><button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="closeDialog">Cancelar</button><button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="busy || dupName.trim() === ''">{{ busy ? 'Copiando…' : 'Duplicar' }}</button></div></div></form>
    </ModalDialog>
    <ModalDialog v-if="dialog === 'exception' && policy" title="Nova exceção" :subtitle="policy.name" @close="closeDialog">
      <form @submit.prevent="createException"><div class="dlg-body">
        <div class="field wide"><label :for="`${id}-ea`">Dispositivo</label>
          <div v-if="excPicked" class="toolbar"><span class="mono strong">{{ excPicked.hostname }}</span><button class="cmp-link" type="button" @click="excPicked = null">trocar</button></div>
          <template v-else><div class="toolbar"><input :id="`${id}-ea`" v-model="exc.assetQuery" class="ui-input" maxlength="128" placeholder="Hostname" @keydown.enter.prevent="findAsset"><button class="ui-btn ui-btn-outline" type="button" @click="findAsset">Buscar</button></div>
            <ul v-if="excAssets" class="v4-matches"><li v-if="!excAssets.length" class="field-hint">Nenhum dispositivo.</li><li v-for="a in excAssets" :key="a.id"><span class="mono strong">{{ a.hostname }}</span><button class="ui-btn ui-btn-outline" type="button" @click="excPicked = a">Escolher</button></li></ul></template></div>
        <div class="field"><label :for="`${id}-er`">Regra</label><span class="ui-select"><select :id="`${id}-er`" v-model="exc.rule" class="ui-input"><option value="">Todas as regras</option><option v-for="r in ruleIds" :key="r.id" :value="r.id">{{ r.title || r.id }}</option></select></span></div>
        <div class="field"><label :for="`${id}-eu`">Vale até</label><input :id="`${id}-eu`" v-model="exc.until" class="ui-input mono" type="datetime-local" required><p class="field-hint">No futuro e em até 180 dias (horário do navegador).</p></div>
        <div class="field wide"><label :for="`${id}-em`">Motivo</label><textarea :id="`${id}-em`" v-model="exc.reason" class="ui-input" rows="2" maxlength="300" required></textarea><p class="field-hint">Não escreva segredos: o SERVER recusa texto que pareça um.</p></div>
        <p v-if="failure" class="notice wide" data-tone="err" role="alert">{{ problemText(failure) }}</p></div>
        <div class="dlg-foot"><span></span><div class="dlg-actions"><button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="closeDialog">Cancelar</button><button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="busy || !excPicked">{{ busy ? 'Criando…' : 'Criar exceção' }}</button></div></div></form>
    </ModalDialog>
</template>

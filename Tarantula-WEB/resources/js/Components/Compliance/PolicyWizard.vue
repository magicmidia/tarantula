<script setup lang="ts">
import { computed, onMounted, reactive, ref, useId } from 'vue';
import { router } from '@inertiajs/vue3';
import ModalDialog from '../ModalDialog.vue';
import CandidatePicker from './CandidatePicker.vue';
import SimulationPanel from './SimulationPanel.vue';
import { FREQUENCIES, MODES, RULE_KINDS, SEVERITIES, problemText, type Failure } from '../../lib/compliance';
import { callJson, mutate } from '../../lib/json';
import {
  FACT_OPS, KINDS, LIMITS, OP_LABELS, appendCandidates, buildDocument, emptyDocument, factValue, factValueText, linesToText, localIssues, matchOf, newRule, paramsToText, switchKind, textToLines, textToParams,
  type PolicyDoc, type Rule,
} from '../../lib/policyDocument';

// Assistente de 3 etapas (mockup "Nova política de configuração"): (1) identidade, modo, frequência e severidade; (2) escopo; (3) regras, candidatos e simulação.
// A tela monta o documento `tarantula.policy/v1` e o envia; a validação é do SERVER. Nada é publicado aqui: "Salvar rascunho" grava só o rascunho
// (If-Match; 412 = outra pessoa salvou, nada é sobrescrito). O SERVER recusa rascunho inválido, então a política nasce ao salvar a etapa 3.
type Policy = { id: string; name: string; current_revision: number | null; draft: { row_version: number | null; document: PolicyDoc | null } | null; current: { document: PolicyDoc | null } | null };
const props = defineProps<{ organizationId: string; policy: Policy | null; initialStep?: 1 | 2 | 3; openPicker?: boolean }>();
const emit = defineEmits<{ close: [savedPolicyId: string | null] }>();

const id = useId();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/compliance/api`);
const source = props.policy?.draft?.document ?? props.policy?.current?.document ?? null;
const doc = reactive<PolicyDoc>(source ? (JSON.parse(JSON.stringify(source)) as PolicyDoc) : emptyDocument());
doc.scope ??= {};
const policyId = ref<string | null>(props.policy?.id ?? null);
const rowVersion = ref<number | null>(props.policy?.draft?.row_version ?? null);
const step = ref<1 | 2 | 3>(props.initialStep ?? 1);
const saving = ref(false);
const failure = ref<Failure | null>(null);
const stale = ref(false);
const saved = ref(false);
const issues = ref<string[]>([]);
const picker = ref(props.openPicker ?? false);
const editing = computed(() => policyId.value !== null);
// Identificador de regra já publicado é estável entre revisões: não se edita.
const published = new Set((props.policy?.current?.document?.rules ?? []).map((rule) => rule.id));

type Pickers = { sites: { id: string; name: string }[]; models: { model_id: string; vendor: string | null; platform: string | null; title: string | null }[] };
const pickers = ref<Pickers | null>(null);
const pickersFailed = ref(false);
onMounted(async () => {
  const reply = await callJson<Pickers>('GET', `${base.value}/pickers`);
  if (reply.ok) pickers.value = reply.data; else pickersFailed.value = true;
});

const STEPS = ['Identidade e modo', 'Escopo', 'Regras e simulação'];
// ---- escopo
const tag = ref('');
function toggleIn(key: 'sites' | 'models', value: string) {
  const list = new Set(doc.scope[key] ?? []);
  if (list.has(value)) list.delete(value); else list.add(value);
  doc.scope[key] = [...list];
}
function addTag() {
  const value = tag.value.trim();
  if (value && !(doc.scope.tags_any ?? []).includes(value) && value.length <= 64) doc.scope.tags_any = [...(doc.scope.tags_any ?? []), value];
  tag.value = '';
}
const removeTag = (value: string) => { doc.scope.tags_any = (doc.scope.tags_any ?? []).filter((t) => t !== value); };
function setAll(on: boolean) { if (on) doc.scope = { all: true }; else doc.scope = {}; }

// ---- regras
const newKind = ref<string>('lines_present');
const open = ref<Set<string>>(new Set());
function addRule() { const rule = newRule(newKind.value, doc.rules); doc.rules.push(rule); open.value = new Set([...open.value, rule.id]); }
function removeRule(index: number) { doc.rules.splice(index, 1); }
function move(index: number, by: -1 | 1) { const to = index + by; if (to < 0 || to >= doc.rules.length) return; const [rule] = doc.rules.splice(index, 1); doc.rules.splice(to, 0, rule); }
function changeKind(index: number, kind: string) { doc.rules[index] = switchKind(doc.rules[index], kind); }
function toggleOpen(ruleId: string) { const next = new Set(open.value); if (next.has(ruleId)) next.delete(ruleId); else next.add(ruleId); open.value = next; }
function setLines(rule: Rule, key: 'lines' | 'contains' | 'forbids', text: string, match: 'exact' | 'regex') { const lines = textToLines(text, match); if (lines.length || key === 'lines') rule[key] = lines; else delete rule[key]; }
function setMatch(rule: Rule, key: 'lines' | 'contains' | 'forbids', match: 'exact' | 'regex') { setLines(rule, key, linesToText(rule[key]), match); }
function setRemediation(rule: Rule, action: string) { if (action.trim() === '') { delete rule.remediation; delete rule.auto; } else rule.remediation = { action, params: rule.remediation?.params }; }
function setParams(rule: Rule, text: string) { if (!rule.remediation) return; const params = textToParams(text); rule.remediation = Object.keys(params).length ? { action: rule.remediation.action, params } : { action: rule.remediation.action }; }
function onNumber(rule: Rule, key: 'min' | 'max', raw: string) { if (raw === '') delete rule[key]; else rule[key] = Math.max(0, Math.min(100000, Math.trunc(Number(raw)) || 0)); }
function setExtent(rule: Rule, by: string) { rule.extent = by === 'delimiter' ? { by, close: rule.extent?.close ?? '' } : { by }; }
function addCandidates(chosen: { rule: Record<string, unknown> }[]) { doc.rules = appendCandidates(doc.rules, chosen); }

// ---- salvar
async function save(then?: () => void) {
  issues.value = localIssues(doc);
  if (issues.value.length) { failure.value = null; return false; }
  saving.value = true; failure.value = null; stale.value = false;
  const body = buildDocument(JSON.parse(JSON.stringify(doc)) as PolicyDoc);
  const reply = policyId.value === null
    ? await mutate<{ id: string; draft: { row_version: number } | null }>('policy-create', 'POST', `${base.value}/policies`, { document: body })
    : await mutate<{ id: string; draft: { row_version: number } | null }>(`policy-draft:${policyId.value}`, 'PUT', `${base.value}/policies/${encodeURIComponent(policyId.value)}/draft`, { document: body, row_version: rowVersion.value ?? 0 });
  saving.value = false;
  if (!reply.ok) { failure.value = reply; stale.value = reply.status === 412 || reply.code === 'policy_draft_changed'; return false; }
  policyId.value = reply.data.id;
  rowVersion.value = reply.data.draft?.row_version ?? reply.row_version;
  saved.value = true;
  snapshot = JSON.stringify(doc);
  then?.();
  return true;
}
// Candidatos e simulação pertencem a uma política com rascunho salvo no SERVER (já existente ou salvo agora).
const sourceOk = computed(() => policyId.value !== null && rowVersion.value !== null);
// Fechar (Esc, fundo ou "Cancelar") não pode perder um rascunho digitado sem avisar: compara com o último estado salvo (ou o inicial).
let snapshot = JSON.stringify(doc);
function leave() {
  if (JSON.stringify(doc) !== snapshot && !window.confirm('Há alterações que não foram salvas no SERVER. Fechar o assistente e descartá-las?')) return;
  emit('close', saved.value ? policyId.value : null);
}
const titles = computed(() => Object.fromEntries(doc.rules.map((rule) => [rule.id, rule.title || rule.id])));
const sevOptions = Object.entries(SEVERITIES);
</script>

<template>
  <ModalDialog class="dlg-wide cmp-wizard" :title="editing ? 'Editar rascunho da política' : 'Nova política de configuração'" subtitle="Defina o padrão, escolha onde ele vale e simule antes de publicar." @close="leave">
    <ol class="cmp-steps-bar" aria-label="Etapas">
      <li v-for="(label, index) in STEPS" :key="label" :aria-current="step === index + 1 ? 'step' : undefined" :data-done="step > index + 1 || undefined">
        <button type="button" class="cmp-stepbtn" @click="step = (index + 1) as 1 | 2 | 3"><span class="cmp-stepnum" aria-hidden="true">{{ index + 1 }}</span>{{ label }}</button>
        <span v-if="index < 2" class="cmp-stepline" aria-hidden="true"></span>
      </li>
    </ol>

    <form @submit.prevent="step < 3 ? (step = (step + 1) as 2 | 3) : save()">
      <div v-show="step === 1" class="dlg-body">
        <div class="field wide"><label :for="`${id}-name`">Nome da política <span class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-name`" v-model="doc.name" class="ui-input" :maxlength="LIMITS.name" :disabled="editing" :aria-describedby="`${id}-name-h`">
          <p :id="`${id}-name-h`" class="field-hint">{{ editing ? 'O nome identifica a política e não muda depois de criada.' : 'Único na organização (maiúsculas e minúsculas não diferenciam). Não pode mudar depois.' }}</p></div>
        <div class="field wide"><label :for="`${id}-desc`">Descrição</label>
          <textarea :id="`${id}-desc`" v-model="doc.description" class="ui-input" rows="2" :maxlength="LIMITS.description"></textarea></div>
        <fieldset class="field wide cmp-modes"><legend class="cmp-legend">Modo de aplicação</legend>
          <div class="cmp-mode-grid">
            <label v-for="(mode, key) in MODES" :key="key" class="cmp-mode" :data-on="doc.mode === key || undefined"><input v-model="doc.mode" type="radio" :value="key" name="modo"><span><span class="cmp-mode-t">{{ mode.label }}</span><span class="cmp-mode-h">{{ mode.hint }}</span></span></label>
          </div>
        </fieldset>
        <div class="field"><label :for="`${id}-freq`">Frequência de verificação</label>
          <span class="ui-select"><select :id="`${id}-freq`" v-model.number="doc.frequency_seconds" class="ui-input"><option v-for="f in FREQUENCIES" :key="f.seconds" :value="f.seconds">{{ f.label }}</option></select></span></div>
        <div class="field"><label :for="`${id}-sev`">Severidade padrão das regras</label>
          <span class="ui-select"><select :id="`${id}-sev`" v-model="doc.default_severity" class="ui-input"><option v-for="[key, sev] in sevOptions" :key="key" :value="key">{{ sev.label }}</option></select></span></div>
        <p v-if="doc.mode === 'fix_automatically'" class="notice wide" data-tone="warn">Publicar uma política automática não liga nada sozinho: a correção automática também exige a adesão da organização e da regra (04-T7).</p>
      </div>

      <div v-show="step === 2" class="dlg-body cmp-scope">
        <p class="notice wide">Escopo vazio é recusado pelo SERVER (nunca “tudo” por omissão). As listas se combinam com E; dentro de cada lista vale OU. A contagem de dispositivos no escopo vem da simulação (etapa 3): esta tela não resolve o escopo.</p>
        <label class="cmp-radio wide"><input type="checkbox" :checked="!!doc.scope.all" @change="setAll(($event.target as HTMLInputElement).checked)"> Todos os dispositivos da organização</label>
        <template v-if="!doc.scope.all">
          <div class="field wide"><label :for="`${id}-tag`">Tags (qualquer uma)</label>
            <div class="chips"><span v-for="t in doc.scope.tags_any ?? []" :key="t" class="chip" aria-pressed="true">{{ t }}<button type="button" class="cmp-x" :aria-label="`Remover a tag ${t}`" @click="removeTag(t)">×</button></span></div>
            <div class="toolbar"><input :id="`${id}-tag`" v-model="tag" class="ui-input" maxlength="64" placeholder="Nova tag" @keydown.enter.prevent="addTag"><button class="ui-btn ui-btn-outline" type="button" @click="addTag">Adicionar tag</button></div>
            <p class="field-hint">Até {{ LIMITS.tags }} tags.</p></div>
          <fieldset class="field"><legend class="cmp-legend">Sites</legend>
            <p v-if="pickersFailed" class="notice" data-tone="err" role="alert">Não foi possível listar os sites. Nada foi alterado no escopo.</p>
            <p v-else-if="!pickers" class="field-hint" role="status">Carregando sites…</p>
            <p v-else-if="pickers.sites.length === 0" class="field-hint">A organização não tem sites cadastrados.</p>
            <label v-for="site in pickers?.sites ?? []" :key="site.id" class="cmp-radio"><input type="checkbox" :checked="(doc.scope.sites ?? []).includes(site.id)" @change="toggleIn('sites', site.id)"> {{ site.name }}</label>
          </fieldset>
          <fieldset class="field"><legend class="cmp-legend">Modelos (opcional)</legend>
            <p v-if="!pickers && !pickersFailed" class="field-hint" role="status">Carregando modelos…</p>
            <p v-else-if="pickers && pickers.models.length === 0" class="field-hint">Nenhum modelo publicado.</p>
            <div class="cmp-scroll"><label v-for="model in pickers?.models ?? []" :key="model.model_id" class="cmp-radio"><input type="checkbox" :checked="(doc.scope.models ?? []).includes(model.model_id)" @change="toggleIn('models', model.model_id)"> {{ model.title || model.model_id }}<span v-if="model.vendor" class="v4-sub"> {{ model.vendor }}{{ model.platform ? ` · ${model.platform}` : '' }}</span></label></div>
          </fieldset>
        </template>
      </div>

      <div v-show="step === 3" class="dlg-body cmp-rules">
        <div class="wide cmp-rules-head">
          <h3 class="cmp-sub">Regras <span class="field-hint">· {{ doc.rules.length }} (até {{ LIMITS.rules }})</span></h3>
          <div class="toolbar"><span class="ui-select"><select v-model="newKind" class="ui-input" aria-label="Tipo da nova regra"><option v-for="k in KINDS" :key="k" :value="k">{{ RULE_KINDS[k] }}</option></select></span>
            <button class="ui-btn ui-btn-outline" type="button" @click="addRule">+ Regra</button>
            <button class="ui-btn ui-btn-outline" type="button" :disabled="!sourceOk" :title="sourceOk ? '' : 'Salve o rascunho primeiro: o SERVER lê os candidatos para uma política existente.'" @click="picker = !picker">Importar candidatos…</button></div>
        </div>
        <p v-if="!sourceOk" class="field-hint wide">Para importar candidatos e simular, salve o rascunho antes: o SERVER recusa rascunho inválido, e candidatos e simulação pertencem a uma política salva.</p>
        <CandidatePicker v-if="picker && sourceOk && policyId" class="wide" :organization-id="organizationId" :policy-id="policyId" @add="addCandidates" />
        <p v-if="doc.rules.length === 0" class="field-hint wide">Nenhuma regra ainda. Use “+ Regra” ou importe candidatos de um dispositivo de referência.</p>
        <ol class="cmp-rule-list wide">
          <li v-for="(rule, index) in doc.rules" :key="index" class="cmp-rule">
            <div class="cmp-rule-head">
              <button type="button" class="cmp-rulebtn" :aria-expanded="open.has(rule.id)" @click="toggleOpen(rule.id)"><span class="mono cmp-rid">{{ rule.id }}</span><span class="strong">{{ rule.title || 'Sem título' }}</span><span class="pill-role muted">{{ RULE_KINDS[rule.kind] ?? rule.kind }}</span></button>
              <span class="cmp-rule-tools"><button type="button" class="ui-btn ui-btn-outline" :disabled="index === 0" :aria-label="`Subir a regra ${rule.id}`" @click="move(index, -1)">↑</button><button type="button" class="ui-btn ui-btn-outline" :disabled="index === doc.rules.length - 1" :aria-label="`Descer a regra ${rule.id}`" @click="move(index, 1)">↓</button><button type="button" class="ui-btn ui-btn-outline ui-btn-danger" :aria-label="`Remover a regra ${rule.id}`" @click="removeRule(index)">Remover</button></span>
            </div>
            <div v-if="open.has(rule.id)" class="cmp-rule-body">
              <div class="field"><label :for="`${id}-r${index}-id`">Identificador</label><input :id="`${id}-r${index}-id`" v-model="rule.id" class="ui-input mono" maxlength="32" :disabled="published.has(rule.id)" :aria-describedby="`${id}-r${index}-idh`"><p :id="`${id}-r${index}-idh`" class="field-hint">a-z, 0-9 e _. Estável entre revisões.</p></div>
              <div class="field"><label :for="`${id}-r${index}-title`">Título</label><input :id="`${id}-r${index}-title`" v-model="rule.title" class="ui-input" :maxlength="LIMITS.title"></div>
              <div class="field"><label :for="`${id}-r${index}-sev`">Severidade</label><span class="ui-select"><select :id="`${id}-r${index}-sev`" :value="rule.severity ?? ''" class="ui-input" @change="rule.severity = ($event.target as HTMLSelectElement).value || undefined"><option value="">Padrão da política</option><option v-for="[key, sev] in sevOptions" :key="key" :value="key">{{ sev.label }}</option></select></span></div>
              <div class="field"><label :for="`${id}-r${index}-kind`">Tipo</label><span class="ui-select"><select :id="`${id}-r${index}-kind`" :value="rule.kind" class="ui-input" @change="changeKind(index, ($event.target as HTMLSelectElement).value)"><option v-for="k in KINDS" :key="k" :value="k">{{ RULE_KINDS[k] }}</option></select></span></div>

              <template v-if="rule.kind === 'lines_present' || rule.kind === 'lines_absent'">
                <div class="field wide"><label :for="`${id}-r${index}-lines`">Linhas (uma por linha, até {{ LIMITS.lines }})</label><textarea :id="`${id}-r${index}-lines`" class="ui-input mono" rows="4" :value="linesToText(rule.lines)" spellcheck="false" @input="setLines(rule, 'lines', ($event.target as HTMLTextAreaElement).value, matchOf(rule.lines))"></textarea></div>
                <div class="field"><label :for="`${id}-r${index}-m`">Comparação</label><span class="ui-select"><select :id="`${id}-r${index}-m`" :value="matchOf(rule.lines)" class="ui-input" @change="setMatch(rule, 'lines', ($event.target as HTMLSelectElement).value as 'exact' | 'regex')"><option value="exact">Linha exata</option><option value="regex">Expressão regular</option></select></span></div>
              </template>
              <template v-else-if="rule.kind === 'block_present' || rule.kind === 'block_absent'">
                <div class="field wide"><label :for="`${id}-r${index}-open`">Expressão que abre o bloco</label><input :id="`${id}-r${index}-open`" v-model="rule.open" class="ui-input mono" spellcheck="false"></div>
                <div class="field"><label :for="`${id}-r${index}-by`">Extensão do bloco</label><span class="ui-select"><select :id="`${id}-r${index}-by`" :value="rule.extent?.by ?? 'indent'" class="ui-input" @change="setExtent(rule, ($event.target as HTMLSelectElement).value)"><option value="indent">Por indentação</option><option value="delimiter">Por delimitador</option></select></span></div>
                <div v-if="rule.extent?.by === 'delimiter'" class="field"><label :for="`${id}-r${index}-close`">Expressão que fecha</label><input :id="`${id}-r${index}-close`" class="ui-input mono" :value="rule.extent?.close ?? ''" @input="rule.extent = { by: 'delimiter', close: ($event.target as HTMLInputElement).value }"></div>
                <div v-if="rule.kind === 'block_present'" class="field"><label :for="`${id}-r${index}-q`">Quantos blocos</label><span class="ui-select"><select :id="`${id}-r${index}-q`" v-model="rule.quantifier" class="ui-input"><option value="all">Todos os blocos que abrem assim</option><option value="any">Pelo menos um</option></select></span></div>
                <template v-if="rule.kind === 'block_present'">
                  <div class="field wide"><label :for="`${id}-r${index}-c`">Deve conter (uma linha por linha)</label><textarea :id="`${id}-r${index}-c`" class="ui-input mono" rows="3" :value="linesToText(rule.contains)" spellcheck="false" @input="setLines(rule, 'contains', ($event.target as HTMLTextAreaElement).value, matchOf(rule.contains))"></textarea></div>
                  <div class="field wide"><label :for="`${id}-r${index}-f`">Não pode conter (uma linha por linha)</label><textarea :id="`${id}-r${index}-f`" class="ui-input mono" rows="3" :value="linesToText(rule.forbids)" spellcheck="false" @input="setLines(rule, 'forbids', ($event.target as HTMLTextAreaElement).value, matchOf(rule.forbids))"></textarea></div>
                </template>
              </template>
              <template v-else-if="rule.kind === 'count'">
                <div class="field wide"><label :for="`${id}-r${index}-pat`">Padrão a contar (expressão regular)</label><input :id="`${id}-r${index}-pat`" v-model="rule.pattern" class="ui-input mono" spellcheck="false"></div>
                <div class="field"><label :for="`${id}-r${index}-min`">Mínimo</label><input :id="`${id}-r${index}-min`" class="ui-input mono" type="number" min="0" max="100000" :value="rule.min ?? ''" @input="onNumber(rule, 'min', ($event.target as HTMLInputElement).value)"></div>
                <div class="field"><label :for="`${id}-r${index}-max`">Máximo</label><input :id="`${id}-r${index}-max`" class="ui-input mono" type="number" min="0" max="100000" :value="rule.max ?? ''" @input="onNumber(rule, 'max', ($event.target as HTMLInputElement).value)"></div>
              </template>
              <template v-else-if="rule.kind === 'fact'">
                <div class="field"><label :for="`${id}-r${index}-fact`">Fato coletado</label><input :id="`${id}-r${index}-fact`" v-model="rule.fact" class="ui-input mono" maxlength="48" spellcheck="false"></div>
                <div class="field"><label :for="`${id}-r${index}-op`">Condição</label><span class="ui-select"><select :id="`${id}-r${index}-op`" v-model="rule.op" class="ui-input"><option v-for="op in FACT_OPS" :key="op" :value="op">{{ OP_LABELS[op] }}</option></select></span></div>
                <div v-if="rule.op !== 'present' && rule.op !== 'absent'" class="field"><label :for="`${id}-r${index}-val`">Valor</label><input :id="`${id}-r${index}-val`" class="ui-input mono" :value="factValueText(rule.value)" @input="rule.value = factValue(rule.op ?? 'equals', ($event.target as HTMLInputElement).value)"><p class="field-hint">{{ rule.op === 'in' ? 'Separe os valores por vírgula (até 20).' : 'Texto, número inteiro ou true/false.' }}</p></div>
              </template>

              <div class="field wide"><label :for="`${id}-r${index}-rem`">Correção (ação do modelo, opcional)</label><input :id="`${id}-r${index}-rem`" class="ui-input mono" :value="rule.remediation?.action ?? ''" maxlength="64" spellcheck="false" @input="setRemediation(rule, ($event.target as HTMLInputElement).value)">
                <p class="field-hint">A regra só REFERENCIA uma ação publicada no modelo; nunca digite comandos. O SERVER confere ação e parâmetros ao salvar.</p></div>
              <div v-if="rule.remediation" class="field wide"><label :for="`${id}-r${index}-prm`">Parâmetros da ação (chave=valor, um por linha)</label><textarea :id="`${id}-r${index}-prm`" class="ui-input mono" rows="2" :value="paramsToText(rule.remediation.params)" spellcheck="false" @input="setParams(rule, ($event.target as HTMLTextAreaElement).value)"></textarea></div>
              <label v-if="rule.remediation" class="cmp-radio wide"><input type="checkbox" :checked="!!rule.auto" @change="rule.auto = ($event.target as HTMLInputElement).checked"> Aderir à correção automática (só declara a intenção; a organização também precisa aderir)</label>
              <p v-if="rule.when?.length" class="field-hint wide">Esta regra tem {{ rule.when.length }} condição(ões) “quando”, preservada(s) ao salvar (não editáveis nesta tela).</p>
            </div>
          </li>
        </ol>

        <div v-if="issues.length" class="notice wide" data-tone="warn" role="alert"><p><strong>Corrija antes de salvar:</strong></p><ul><li v-for="issue in issues" :key="issue">{{ issue }}</li></ul></div>
        <div v-if="failure" class="notice wide" :data-tone="stale ? 'warn' : 'err'" role="alert">
          <p>{{ stale ? 'Outra pessoa salvou este rascunho enquanto você editava. Nada foi sobrescrito. Recarregue a política para ver a versão atual; suas alterações deste assistente não serão aplicadas sobre ela automaticamente.' : problemText(failure) }}</p>
          <p v-if="stale" class="notice-actions"><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Recarregar a política</button></p>
        </div>
        <p v-if="saved && !failure" class="notice wide" data-tone="ok" role="status">Rascunho salvo no SERVER. Ele ainda não vale: simule abaixo e publique na página da política.</p>
        <SimulationPanel v-if="sourceOk && policyId" class="wide" :organization-id="organizationId" :policy-id="policyId" :has-draft="true" :current-revision="policy?.current_revision ?? null" :titles="titles" />
      </div>

      <div class="dlg-foot">
        <button v-if="step > 1" class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="step = (step - 1) as 1 | 2">Voltar</button><span v-else></span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="leave">{{ saved ? 'Concluir' : 'Cancelar' }}</button>
          <button v-if="step < 3" class="ui-btn ui-btn-primary ui-btn-lg" type="submit">Continuar</button>
          <button v-else class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="saving">{{ saving ? 'Salvando…' : 'Salvar rascunho' }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>

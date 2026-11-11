<script setup lang="ts">
import { computed, ref, useId } from 'vue';
import { problemText, type Failure } from '../../lib/compliance';
import { callJson, query } from '../../lib/json';
import { ruleSummary } from '../../lib/policyDocument';

// "Importar de referência" e "Gerar a partir das diferenças" (04-T4). O SERVER devolve CANDIDATOS a partir da representação sanitizada; nada é gravado
// aqui. Eles chegam DESMARCADOS: a pessoa revisa, marca e só então os acrescenta ao rascunho do assistente (que ainda precisa ser salvo e simulado).
// A contagem do que foi descartado (`skipped_*`, `omitted`) é dita, nunca escondida.
type Candidate = { line: number; rule: Record<string, unknown>; selected: boolean };
type Result = { candidates: Candidate[]; omitted: number; skipped_sensitive: number; skipped_volatile: number; skipped_invalid: number; asset_id: string };
const props = defineProps<{ organizationId: string; policyId: string }>();
const emit = defineEmits<{ add: [rules: { rule: Record<string, unknown> }[]] }>();

const id = useId();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/compliance/api`);
const mode = ref<'reference' | 'diff'>('reference');
const search = ref('');
const assets = ref<{ id: string; hostname: string }[] | null>(null);
const asset = ref<{ id: string; hostname: string } | null>(null);
const versions = ref<{ id: string; created_at_unix_seconds: number | null }[]>([]);
const version = ref('');
const from = ref('');
const to = ref('');
const result = ref<Result | null>(null);
const failure = ref<Failure | null>(null);
const busy = ref(false);
const chosen = ref<Set<number>>(new Set());

async function find() {
  failure.value = null;
  const reply = await callJson<{ assets: { id: string; hostname: string }[] }>('GET', `${base.value}/assets${query({ q: search.value.trim() })}`);
  if (reply.ok) assets.value = reply.data.assets; else failure.value = reply;
}
async function pick(item: { id: string; hostname: string }) {
  asset.value = item; result.value = null; version.value = from.value = to.value = ''; failure.value = null;
  const reply = await callJson<{ versions: { id: string; created_at_unix_seconds: number | null }[] }>('GET', `${base.value}/assets${query({ asset: item.id })}`);
  if (reply.ok) { versions.value = reply.data.versions; to.value = versions.value[0]?.id ?? ''; from.value = versions.value[1]?.id ?? ''; } else failure.value = reply;
}
const when = (s: number | null) => (s ? new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' }).format(new Date(s * 1000)) : '—');
const ready = computed(() => asset.value !== null && (mode.value === 'reference' || (from.value !== '' && to.value !== '' && from.value !== to.value)));

async function run() {
  if (!asset.value || busy.value) return;
  busy.value = true; failure.value = null; result.value = null; chosen.value = new Set();
  const path = `${base.value}/policies/${encodeURIComponent(props.policyId)}/${mode.value === 'reference' ? 'import-reference' : 'from-diff'}`;
  const body = mode.value === 'reference' ? { asset_id: asset.value.id, ...(version.value ? { version_id: version.value } : {}) } : { asset_id: asset.value.id, from_version: from.value, to_version: to.value };
  const reply = await callJson<Result>('POST', path, body);
  busy.value = false;
  if (reply.ok) result.value = reply.data; else failure.value = reply;
}
function toggle(index: number) { const next = new Set(chosen.value); if (next.has(index)) next.delete(index); else next.add(index); chosen.value = next; }
function add() {
  const picked = (result.value?.candidates ?? []).filter((_, index) => chosen.value.has(index));
  if (picked.length) { emit('add', picked); chosen.value = new Set(); }
}
</script>

<template>
  <section class="cmp-picker" :aria-labelledby="`${id}-t`">
    <h3 :id="`${id}-t`" class="cmp-sub">Candidatos de regras a partir de um dispositivo</h3>
    <p class="field-hint">O SERVER lê a configuração <strong>sanitizada</strong> e propõe regras de linhas exatas. Nada é gravado: você escolhe quais entram no rascunho. Segredos, linhas voláteis e linhas que não viram regra são descartados e contados.</p>
    <div class="chips" role="group" aria-label="Origem dos candidatos">
      <button class="chip" type="button" :aria-pressed="mode === 'reference'" @click="mode = 'reference'; result = null">Importar de referência</button>
      <button class="chip" type="button" :aria-pressed="mode === 'diff'" @click="mode = 'diff'; result = null">Gerar a partir das diferenças</button>
    </div>
    <form class="toolbar" role="search" @submit.prevent="find">
      <label class="search"><span class="sr-only">Buscar o dispositivo de referência</span><input v-model="search" type="search" maxlength="128" placeholder="Hostname do dispositivo de referência"></label>
      <button class="ui-btn ui-btn-outline" type="submit">Buscar</button>
    </form>
    <ul v-if="assets && !asset" class="v4-matches" aria-label="Dispositivos encontrados">
      <li v-if="assets.length === 0" class="field-hint">Nenhum dispositivo corresponde à busca.</li>
      <li v-for="item in assets" :key="item.id"><span class="mono strong">{{ item.hostname }}</span><button class="ui-btn ui-btn-outline" type="button" @click="pick(item)">Usar {{ item.hostname }}</button></li>
    </ul>
    <template v-if="asset">
      <p class="field-hint">Dispositivo: <span class="mono strong">{{ asset.hostname }}</span> · <button class="cmp-link" type="button" @click="asset = null; result = null">trocar</button></p>
      <p v-if="versions.length === 0" class="notice" data-tone="warn">Este dispositivo não tem versão coletada: o SERVER recusa importar sem versão.</p>
      <div v-else class="form-grid">
        <div v-if="mode === 'reference'" class="field"><label :for="`${id}-v`">Versão</label><span class="ui-select"><select :id="`${id}-v`" v-model="version" class="ui-input"><option value="">A versão atual</option><option v-for="v in versions" :key="v.id" :value="v.id">{{ when(v.created_at_unix_seconds) }} · {{ v.id.slice(0, 8) }}</option></select></span></div>
        <template v-else>
          <div class="field"><label :for="`${id}-f`">De (antiga)</label><span class="ui-select"><select :id="`${id}-f`" v-model="from" class="ui-input"><option v-for="v in versions" :key="v.id" :value="v.id">{{ when(v.created_at_unix_seconds) }} · {{ v.id.slice(0, 8) }}</option></select></span></div>
          <div class="field"><label :for="`${id}-t2`">Para (nova)</label><span class="ui-select"><select :id="`${id}-t2`" v-model="to" class="ui-input"><option v-for="v in versions" :key="v.id" :value="v.id">{{ when(v.created_at_unix_seconds) }} · {{ v.id.slice(0, 8) }}</option></select></span></div>
        </template>
      </div>
      <button class="ui-btn ui-btn-primary" type="button" :disabled="busy || !ready || versions.length === 0" @click="run">{{ busy ? 'Buscando…' : 'Buscar candidatos' }}</button>
    </template>
    <p v-if="failure" class="notice" data-tone="err" role="alert">{{ problemText(failure) }}</p>

    <div v-if="result" class="cmp-cands">
      <p class="notice" data-tone="warn" role="status">
        {{ result.candidates.length }} candidato{{ result.candidates.length === 1 ? '' : 's' }}, todos desmarcados: revise antes de usar.
        <template v-if="result.omitted > 0"> {{ result.omitted }} não coube{{ result.omitted === 1 ? '' : 'ram' }} nos 200 do SERVER.</template>
        <template v-if="result.skipped_sensitive > 0"> {{ result.skipped_sensitive }} linha{{ result.skipped_sensitive === 1 ? '' : 's' }} descartada{{ result.skipped_sensitive === 1 ? '' : 's' }} por parecer{{ result.skipped_sensitive === 1 ? '' : 'em' }} segredo (um bloco com uma linha assim sai inteiro).</template>
        <template v-if="result.skipped_volatile > 0"> {{ result.skipped_volatile }} volátil{{ result.skipped_volatile === 1 ? '' : 'eis' }} do modelo.</template>
        <template v-if="result.skipped_invalid > 0"> {{ result.skipped_invalid }} não {{ result.skipped_invalid === 1 ? 'pode' : 'podem' }} virar regra.</template>
      </p>
      <ul v-if="result.candidates.length" class="cmp-candlist" aria-label="Candidatos">
        <li v-for="(candidate, index) in result.candidates" :key="index">
          <label class="cmp-radio"><input type="checkbox" :checked="chosen.has(index)" @change="toggle(index)"><span><span class="strong">{{ String(candidate.rule.kind ?? '') }}</span> <span class="mono">{{ ruleSummary(candidate.rule as never) }}</span><span class="v4-sub">linha {{ candidate.line }}</span></span></label>
        </li>
      </ul>
      <button class="ui-btn ui-btn-primary" type="button" :disabled="chosen.size === 0" @click="add">Acrescentar {{ chosen.size }} ao rascunho</button>
    </div>
  </section>
</template>

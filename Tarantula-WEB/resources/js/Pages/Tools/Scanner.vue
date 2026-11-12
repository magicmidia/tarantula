<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import CandidateTable from '../../Components/Tools/CandidateTable.vue';
import RegisterDialog from '../../Components/Tools/RegisterDialog.vue';
import RunProgress from '../../Components/Tools/RunProgress.vue';
import ScopePanel from '../../Components/Tools/ScopePanel.vue';
import { callJson, mutate, query } from '../../lib/json';
import { describe } from '../../lib/subnet';
import { scopeMethods, toolsBase, type Run, type Scope } from '../../lib/tools/api';
import type { Candidate } from '../../lib/tools/candidates';
import { fitsScope, isFinal, toolProblemText, trackUntilFinal } from '../../lib/tools/runs';

// Scanner de rede (descoberta; 05-T10). A WEB só pede e acompanha: escopo, grant, faixa dentro do escopo, limites e estado são do SERVER (o `422 target_out_of_scope`, `429` e `409`
// aparecem como vierem). O número de endereços é o `effective_hosts` do SERVER. Candidatos nunca são cadastrados sozinhos: registrar/ignorar/restaurar são ações da pessoa.
const props = defineProps<{ organizationId: string; caps: { admin: boolean; operate: boolean; global: boolean }; siteNames: Record<string, string> }>();
const base = toolsBase(props.organizationId);

const scopesState = ref<'loading' | 'ready' | 'forbidden' | 'unavailable'>('loading');
const scopes = ref<Scope[]>([]);
const scopeId = ref('');
const cidr = ref('');
const run = ref<Run | null>(null);
const stale = ref(false);
const starting = ref(false);
const problem = ref<string | null>(null);
const notice = ref<string | null>(null);
const candState = ref<'loading' | 'ready' | 'forbidden' | 'unavailable'>('loading');
const candidates = ref<Candidate[]>([]);
const nextCursor = ref<string | null>(null);
const filterState = ref('');
const onlyRun = ref(false);
const loadingMore = ref(false);
const registering = ref<Candidate | null>(null);
let stopTracking: (() => void) | null = null;

const scope = computed(() => scopes.value.find((s) => s.id === scopeId.value) ?? null);
const active = computed(() => scopes.value.filter((s) => s.state === 'enabled'));
const hint = computed(() => {
  const text = cidr.value.trim();
  if (text === '' || !scope.value) return null;
  const parsed = describe(text);
  if (!parsed.ok) return { tone: 'err', text: parsed.error };
  return fitsScope(text, scope.value.allow) === false ? { tone: 'warn', text: `Dica: ${parsed.cidr} parece fora das faixas permitidas do escopo. Quem decide é o SERVER, que recusa o que não couber.` } : null;
});
const running = computed(() => !!run.value && !isFinal(run.value.state));

async function loadScopes() {
  const reply = await callJson<{ scopes: Scope[] }>('GET', `${base}/scopes`);
  if (reply.ok) { scopes.value = reply.data.scopes; scopesState.value = 'ready'; if (!scopes.value.some((s) => s.id === scopeId.value)) scopeId.value = active.value[0]?.id ?? ''; }
  else scopesState.value = reply.state === 'refused' && reply.status === 403 ? 'forbidden' : 'unavailable';
}
async function loadCandidates(more = false) {
  if (more) loadingMore.value = true; else candState.value = 'loading';
  const reply = await callJson<{ candidates: Candidate[]; next_cursor: string | null }>('GET', `${base}/candidates${query({ state: filterState.value, run: onlyRun.value ? run.value?.id : null, cursor: more ? nextCursor.value : null })}`);
  loadingMore.value = false;
  if (reply.ok) { candidates.value = more ? [...candidates.value, ...reply.data.candidates] : reply.data.candidates; nextCursor.value = reply.data.next_cursor; candState.value = 'ready'; }
  else if (!more) candState.value = reply.state === 'refused' && reply.status === 403 ? 'forbidden' : 'unavailable';
}
function follow(id: string) {
  stopTracking?.();
  let lastHosts = -1;
  stopTracking = trackUntilFinal<Run>({
    read: async () => { const r = await callJson<{ run: Run }>('GET', `${base}/runs/${encodeURIComponent(id)}`); return r.ok ? { ok: true as const, data: r.data.run } : r; },
    onUpdate: (value) => { run.value = value; const hosts = value.summary.received_hosts ?? 0; if (hosts !== lastHosts || isFinal(value.state)) { lastHosts = hosts; void loadCandidates(); } },
    onGone: () => { run.value = null; notice.value = 'A execução não existe mais ou saiu do seu alcance.'; },
    onStale: (s) => { stale.value = s; },
  });
}
async function resumeOpenRun() {
  const reply = await callJson<{ runs: Run[] }>('GET', `${base}/runs`);
  if (!reply.ok) return;
  const open = reply.data.runs.find((r) => !isFinal(r.state));
  if (open) { run.value = open; follow(open.id); }
}
onMounted(async () => { await loadScopes(); void loadCandidates(); void resumeOpenRun(); });
onBeforeUnmount(() => stopTracking?.());

async function start() {
  problem.value = null; notice.value = null;
  const parsed = describe(cidr.value);
  if (!parsed.ok) { problem.value = parsed.error; return; }
  if (!scope.value) { problem.value = 'Escolha um escopo de descoberta.'; return; }
  starting.value = true;
  const reply = await mutate<{ id: string; state: string; wait_reason: string | null; scope_id: string; scope_revision: number; effective_hosts: number }>(`scan:${scope.value.id}`, 'POST', `${base}/runs`, { scope_id: scope.value.id, targets: [parsed.cidr] });
  starting.value = false;
  if (!reply.ok) { problem.value = toolProblemText(reply); return; }
  const r = reply.data;
  run.value = { id: r.id, scope_id: r.scope_id, scope_revision: r.scope_revision, scope_name: scope.value.name, state: r.state, wait_reason: r.wait_reason, progress: 0, cancel_requested: false, targets: [parsed.cidr], tcp_ports: [], protocols: [],
    effective_hosts: r.effective_hosts, summary: {}, failure_code: null, stopped_reason: null, created_at_unix_seconds: 0, started_at_unix_seconds: null, finished_at_unix_seconds: null, authorized_until_unix_seconds: null, revision: 1 };
  notice.value = `Pedido aceito pelo SERVER: ${r.effective_hosts} endereço${r.effective_hosts === 1 ? '' : 's'} efetivo${r.effective_hosts === 1 ? '' : 's'} em ${scope.value.name}. O AGENT sonda e os candidatos aparecem abaixo.`;
  follow(r.id);
}
async function cancel() {
  if (!run.value) return;
  const reply = await mutate<{ run: Run }>(`scan-cancel:${run.value.id}`, 'POST', `${base}/runs/${encodeURIComponent(run.value.id)}/cancel`, { revision: run.value.revision });
  if (reply.ok) run.value = reply.data.run; else problem.value = toolProblemText(reply);
}
function updated(c: Candidate) { candidates.value = candidates.value.map((x) => (x.id === c.id ? c : x)); }
</script>

<template>
  <div class="tool-grid">
    <div class="tool-col">
      <section class="tool-card tool-center" aria-labelledby="scan-title">
        <svg class="tool-radar" width="64" height="64" viewBox="0 0 64 64" fill="none" stroke="var(--web)" stroke-width="1.5" aria-hidden="true"><circle cx="32" cy="32" r="28" /><circle cx="32" cy="32" r="18" /><circle cx="32" cy="32" r="8" /><path d="M32 32L52 16" stroke="var(--pri)" stroke-width="2" stroke-linecap="round" :class="{ 'tool-sweep': running }" /></svg>
        <div><h2 id="scan-title" class="tool-title">{{ running ? `Varrendo ${run?.targets[0] ?? ''}…` : 'Scanner de rede' }}</h2><p class="tool-sub">Descubra hosts ativos e identifique equipamentos ainda não cadastrados, dentro de um escopo autorizado.</p></div>

        <div v-if="scopesState === 'loading'" class="tool-sub" role="status">Carregando os escopos…</div>
        <div v-else-if="scopesState === 'forbidden'" class="state" role="status"><strong>Sem permissão para usar o scanner</strong><span>O SERVER não liberou a descoberta para a sua conta nesta organização (o Leitor não vê escopos nem candidatos).</span></div>
        <div v-else-if="scopesState === 'unavailable'" class="state state-error" role="alert"><strong>Não foi possível consultar os escopos</strong><span>O SERVER não respondeu como esperado.</span><button class="ui-btn ui-btn-outline" type="button" @click="loadScopes">Tentar novamente</button></div>
        <div v-else-if="active.length === 0" class="state" role="status"><strong>Nenhum escopo de descoberta</strong>
          <span>{{ caps.admin ? 'Defina as redes que podem ser varridas em "Novo escopo", abaixo.' : 'Um administrador define as redes que podem ser varridas. O Operador só vê os escopos dos sites cobertos pelas permissões dele.' }}</span></div>
        <form v-else class="tool-form" @submit.prevent="start">
          <div class="field"><label for="scan-scope">Escopo</label><div class="ui-select"><select id="scan-scope" v-model="scopeId" class="ui-input"><option v-for="s in active" :key="s.id" :value="s.id">{{ s.name }}</option></select></div>
            <p v-if="scope" class="field-hint">Faixas permitidas: <span class="mono">{{ scope.allow.slice(0, 3).join(', ') }}{{ scope.allow.length > 3 ? ` +${scope.allow.length - 3}` : '' }}</span></p></div>
          <div class="field"><label for="scan-cidr">Faixa (CIDR)</label><input id="scan-cidr" v-model="cidr" class="ui-input mono" inputmode="text" autocomplete="off" spellcheck="false" placeholder="192.0.2.0/24" :aria-invalid="hint?.tone === 'err'" aria-describedby="scan-cidr-hint">
            <p id="scan-cidr-hint" class="field-hint" :class="{ 'field-error': hint?.tone === 'err' }">{{ hint?.text ?? 'Deve caber DENTRO de uma faixa permitida do escopo.' }}</p></div>
          <div v-if="scope" class="field"><span class="tool-label">Métodos do escopo</span>
            <div class="chips"><span v-for="m in scopeMethods(scope)" :key="m" class="tool-chip-static">{{ m }}</span></div>
            <p v-if="scope.protocols.includes('snmp')" class="field-hint">O SNMP usa a credencial de finalidade "descoberta" do escopo, apresentada a todos os hosts vivos, inclusive não cadastrados.</p></div>
          <p v-if="problem" class="notice" data-tone="err" role="alert">{{ problem }}</p>
          <p v-if="notice" class="notice" role="status">{{ notice }}</p>
          <div class="tool-actions tool-actions-col">
            <button v-if="caps.operate" class="ui-btn ui-btn-primary ui-btn-lg tool-block" type="submit" :disabled="starting || running || !scope">{{ starting ? 'Enviando…' : running ? 'Varredura em andamento' : 'Iniciar varredura' }}</button>
            <p v-else class="field-hint">Sua conta pode ver escopos e candidatos, mas não iniciar varreduras.</p>
            <button v-if="running && run && caps.operate" class="ui-btn ui-btn-outline tool-block" type="button" @click="cancel">Cancelar varredura</button>
          </div>
        </form>
        <RunProgress v-if="run" :run="run" :stale="stale" class="tool-left" />
      </section>
      <ScopePanel v-if="scopesState === 'ready'" :organization-id="organizationId" :scopes="scopes" :can-manage="caps.admin" :site-names="siteNames" @changed="loadScopes" />
    </div>

    <section class="tool-card tool-flush tool-results" aria-labelledby="cand-title">
      <div class="tool-card-head">
        <h2 id="cand-title" class="tool-card-title">Hosts encontrados <span class="tool-muted">· {{ candidates.length }}{{ nextCursor ? '+' : '' }}</span></h2>
        <div class="tool-filters">
          <label class="sr-only" for="cand-state">Filtrar por estado</label>
          <div class="ui-select"><select id="cand-state" v-model="filterState" class="ui-input tool-filter-select" @change="loadCandidates()"><option value="">Todos os estados</option><option value="new">Novo</option><option value="known">Conhecido</option><option value="ambiguous">Ambíguo</option><option value="ignored">Ignorado</option><option value="registered">Cadastrado</option></select></div>
          <label v-if="run" class="check"><input v-model="onlyRun" type="checkbox" @change="loadCandidates()"> Só desta execução</label>
        </div>
      </div>
      <div v-if="candState === 'loading'" class="state" role="status"><strong>Carregando os candidatos…</strong></div>
      <div v-else-if="candState === 'forbidden'" class="state" role="status"><strong>Sem permissão para ver candidatos</strong><span>Candidatos são reconhecimento de hosts fora do inventário: o SERVER os mostra só a administradores e a operadores (nos sites dos grants deles).</span></div>
      <div v-else-if="candState === 'unavailable'" class="state state-error" role="alert"><strong>Não foi possível consultar os candidatos</strong><span>A lista não é mostrada como vazia.</span><button class="ui-btn ui-btn-outline" type="button" @click="loadCandidates()">Tentar novamente</button></div>
      <div v-else-if="candidates.length === 0" class="state" role="status"><strong>{{ filterState || onlyRun ? 'Nenhum candidato com estes filtros' : 'Nenhum candidato ainda' }}</strong>
        <span>{{ filterState || onlyRun ? 'Ajuste os filtros para ver outros hosts.' : 'Informe uma faixa dentro de um escopo e clique em "Iniciar varredura". Os hosts que responderem aparecem aqui, com a evidência que o AGENT colheu.' }}</span></div>
      <template v-else>
        <CandidateTable :organization-id="organizationId" :candidates="candidates" :can-triage="caps.operate" :site-names="siteNames" @register="registering = $event" @updated="updated" />
        <div v-if="nextCursor" class="tool-more"><button class="ui-btn ui-btn-outline" type="button" :disabled="loadingMore" @click="loadCandidates(true)">{{ loadingMore ? 'Carregando…' : 'Carregar mais' }}</button></div>
      </template>
    </section>

    <RegisterDialog v-if="registering" :organization-id="organizationId" :candidate="registering" :site-names="siteNames" @close="registering = null" @registered="updated" />
  </div>
</template>

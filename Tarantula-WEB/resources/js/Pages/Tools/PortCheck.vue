<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import PortChips from '../../Components/Tools/PortChips.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { callJson, mutate, query } from '../../lib/json';
import { toolsBase, type Check, type Choice, type Scope } from '../../lib/tools/api';
import { CHECK_STATE, countPorts, isFinal, portResult, stateInfo, toolProblemText, trackUntilFinal, waitText } from '../../lib/tools/runs';

// Verificador de portas (TCP; 05-T10): por endereço IPv4 DENTRO de um escopo de descoberta, ou por ativo do inventário (o endereço é o do inventário: a WEB nunca o envia).
// O AGENT é quem testa (a partir do escopo assinado); a WEB pede e acompanha. Resultado por porta: Aberta / Fechada / Filtrada / Inalcançável, nada do que o alvo enviou.
const props = defineProps<{ organizationId: string; caps: { admin: boolean; operate: boolean; global: boolean } }>();
const base = toolsBase(props.organizationId);
const SERVICES: Record<number, string> = { 22: 'SSH', 23: 'Telnet', 80: 'HTTP', 161: 'SNMP (UDP; aqui só TCP)', 443: 'HTTPS', 830: 'NETCONF sobre SSH', 8443: 'HTTPS alternativo' };
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

const by = ref<'address' | 'asset'>('address');
const scopes = ref<Scope[]>([]);
const scopesState = ref<'loading' | 'ready' | 'forbidden' | 'unavailable'>('loading');
const scopeId = ref('');
const ip = ref('');
const assetQ = ref('');
const assets = ref<Choice[]>([]);
const assetId = ref('');
const ports = ref<number[]>([22, 23, 443]);
const check = ref<Check | null>(null);
const target = ref('');
const stale = ref(false);
const starting = ref(false);
const problem = ref<string | null>(null);
let stop: (() => void) | null = null;

const ipHint = computed(() => {
  const text = ip.value.trim();
  if (text === '') return null;
  if (!IPV4.test(text) || text.split('.').some((p) => Number(p) > 255)) return /[a-z]/i.test(text) ? 'Nome de host não é aceito: informe um endereço IPv4 literal.' : 'Endereço IPv4 inválido.';
  return null;
});
const running = computed(() => !!check.value && !isFinal(check.value.state));
const info = computed(() => (check.value ? stateInfo(CHECK_STATE, check.value.state) : null));
const counts = computed(() => countPorts(check.value?.results ?? []));
const wait = computed(() => (check.value?.state === 'queued' ? waitText(check.value.wait_reason) : null));
const ready = computed(() => ports.value.length > 0 && (by.value === 'address' ? scopeId.value !== '' && ip.value.trim() !== '' && ipHint.value === null : assetId.value !== ''));

onMounted(async () => {
  const reply = await callJson<{ scopes: Scope[] }>('GET', `${base}/scopes`);
  if (reply.ok) { scopes.value = reply.data.scopes.filter((s) => s.state === 'enabled'); scopesState.value = 'ready'; scopeId.value = scopes.value[0]?.id ?? ''; }
  else scopesState.value = reply.state === 'refused' && reply.status === 403 ? 'forbidden' : 'unavailable';
});
onBeforeUnmount(() => stop?.());

async function findAssets() {
  const reply = await callJson<{ assets: Choice[] }>('GET', `${base}/pickers${query({ part: 'assets', q: assetQ.value.trim() })}`);
  if (reply.ok) { assets.value = reply.data.assets; assetId.value = reply.data.assets[0]?.id ?? ''; } else problem.value = toolProblemText(reply);
}
async function start() {
  problem.value = null;
  starting.value = true;
  const chosen = assets.value.find((a) => a.id === assetId.value);
  const body = by.value === 'address' ? { scope_id: scopeId.value, ip: ip.value.trim(), ports: ports.value } : { asset_id: assetId.value, ports: ports.value };
  const reply = await mutate<{ id: string }>('portcheck', 'POST', `${base}/port-checks`, body);
  starting.value = false;
  if (!reply.ok) { problem.value = toolProblemText(reply); return; }
  target.value = by.value === 'address' ? ip.value.trim() : (chosen?.hostname ?? assetId.value);
  check.value = null;
  stop?.();
  stop = trackUntilFinal<Check>({
    read: async () => { const r = await callJson<{ check: Check }>('GET', `${base}/port-checks/${encodeURIComponent(reply.data.id)}`); return r.ok ? { ok: true as const, data: r.data.check } : r; },
    onUpdate: (value) => { check.value = value; }, onGone: () => { check.value = null; problem.value = 'A verificação não existe mais ou saiu do seu alcance.'; }, onStale: (s) => { stale.value = s; },
  });
}
async function cancel() {
  if (!check.value) return;
  const reply = await mutate<{ check: Check }>(`portcheck-cancel:${check.value.id}`, 'POST', `${base}/port-checks/${encodeURIComponent(check.value.id)}/cancel`, { revision: check.value.revision });
  if (reply.ok) check.value = reply.data.check; else problem.value = toolProblemText(reply);
}
</script>

<template>
  <div class="tool-grid">
    <section class="tool-card" aria-labelledby="pc-title">
      <div><h2 id="pc-title" class="tool-title">Verificador de portas</h2><p class="tool-sub">Testa conectividade TCP a partir do AGENT que atende o escopo. Útil antes de cadastrar um equipamento. A porta é testada pelo AGENT, nunca por esta tela.</p></div>
      <div v-if="scopesState === 'forbidden'" class="state" role="status"><strong>Sem permissão para usar o verificador</strong><span>O SERVER não liberou a descoberta para a sua conta nesta organização.</span></div>
      <div v-else-if="scopesState === 'unavailable'" class="state state-error" role="alert"><strong>Não foi possível consultar os escopos</strong><span>O SERVER não respondeu como esperado.</span></div>
      <form v-else class="tool-form" @submit.prevent="start">
        <fieldset class="field"><legend>Alvo</legend>
          <label class="check"><input v-model="by" type="radio" value="address"> Endereço IPv4 dentro de um escopo</label>
          <label class="check"><input v-model="by" type="radio" value="asset"> Ativo do inventário</label></fieldset>
        <template v-if="by === 'address'">
          <p v-if="scopesState === 'ready' && scopes.length === 0" class="notice" role="status">Nenhum escopo de descoberta disponível: o alvo precisa estar dentro de um escopo. {{ caps.admin ? 'Crie um na aba Scanner de rede.' : 'Um administrador define os escopos.' }}</p>
          <div class="field"><label for="pc-scope">Escopo</label><div class="ui-select"><select id="pc-scope" v-model="scopeId" class="ui-input"><option v-for="s in scopes" :key="s.id" :value="s.id">{{ s.name }}</option></select></div></div>
          <div class="field"><label for="pc-ip">Host ou IP</label><input id="pc-ip" v-model="ip" class="ui-input mono" autocomplete="off" spellcheck="false" placeholder="192.0.2.10" :aria-invalid="ipHint !== null" aria-describedby="pc-ip-hint">
            <p id="pc-ip-hint" class="field-hint" :class="{ 'field-error': ipHint !== null }">{{ ipHint ?? 'Só IPv4 literal (nome de host não é aceito), privado e dentro do escopo.' }}</p></div>
        </template>
        <template v-else>
          <div class="field"><label for="pc-asset-q">Ativo</label>
            <div class="topo-search-row"><input id="pc-asset-q" v-model="assetQ" class="ui-input" type="search" maxlength="128" placeholder="Buscar pelo nome" @keydown.enter.prevent="findAssets"><button class="ui-btn ui-btn-outline" type="button" @click="findAssets">Buscar</button></div></div>
          <div v-if="assets.length" class="field"><label for="pc-asset">Resultado</label><div class="ui-select"><select id="pc-asset" v-model="assetId" class="ui-input"><option v-for="a in assets" :key="a.id" :value="a.id">{{ a.hostname }}{{ a.management_ip ? ` · ${a.management_ip}` : '' }}</option></select></div></div>
          <p class="field-hint">Usa o endereço de gestão do inventário (a tela não o envia). O ativo precisa estar dentro de um escopo de descoberta do AGENT que o atende.</p>
        </template>
        <div class="field"><span class="tool-label">Portas</span><PortChips v-model="ports" /></div>
        <p v-if="problem" class="notice" data-tone="err" role="alert">{{ problem }}</p>
        <div class="tool-actions tool-actions-col">
          <button v-if="caps.operate" class="ui-btn ui-btn-primary ui-btn-lg tool-block" type="submit" :disabled="starting || running || !ready">{{ starting ? 'Enviando…' : running ? 'Verificando…' : check ? 'Verificar novamente' : 'Verificar' }}</button>
          <p v-else class="field-hint">Sua conta não pode iniciar verificações (o SERVER exige permissão de descoberta com escopo e validade).</p>
          <button v-if="running && caps.operate" class="ui-btn ui-btn-outline tool-block" type="button" :disabled="!check" @click="cancel">Cancelar verificação</button>
        </div>
      </form>
    </section>

    <section class="tool-card tool-flush tool-results" aria-labelledby="pc-result">
      <div class="tool-card-head">
        <h2 id="pc-result" class="tool-card-title">Resultado <span v-if="target" class="tool-muted">· <span class="mono">{{ target }}</span></span></h2>
        <div v-if="check" class="tool-counts"><span class="tool-ok">{{ counts.open }} abertas</span><span>{{ counts.closed }} fechadas</span><span class="tool-warnt">{{ counts.filtered }} filtradas</span><span v-if="counts.unreachable" class="tool-errt">{{ counts.unreachable }} inalcançáveis</span></div>
      </div>
      <div v-if="!check && !running" class="state" role="status"><strong>Nenhuma verificação ainda</strong><span>Escolha o alvo e as portas e clique em <strong>Verificar</strong>.</span></div>
      <template v-else-if="check">
        <div v-if="info" class="tool-pad tool-checkhead" role="status" aria-live="polite"><StatusPill :tone="info.tone" :label="info.label" /><span class="tool-sub">{{ info.text }}</span></div>
        <p v-if="wait" class="notice tool-pad" :data-tone="check.wait_reason === 'agent_outdated' ? 'warn' : undefined">{{ wait }}</p>
        <p v-if="check.failure_code" class="notice tool-pad" data-tone="err">A verificação falhou: {{ check.failure_code === 'scope_changed' ? 'o escopo mudou depois do pedido; refaça a verificação' : check.failure_code === 'agent_out_of_scope' ? 'o AGENT recusou: o alvo estava fora do escopo do pacote dele' : check.failure_code === 'authorization_expired' ? 'a permissão venceu antes de começar' : check.failure_code === 'agent_lost' ? 'o AGENT perdeu a conexão' : `código ${check.failure_code}` }}.</p>
        <p v-if="stale" class="notice tool-pad" data-tone="warn">Não foi possível atualizar: o resultado pode estar desatualizado.</p>
        <div v-for="r in check.results" :key="r.port" class="row tool-port-row"><span class="mono tool-portnum">{{ r.port }}</span><span><strong>{{ SERVICES[r.port] ?? 'Porta TCP' }}</strong></span><span class="mono tool-sub">{{ r.latency_ms != null ? `${r.latency_ms} ms` : '—' }}</span><StatusPill :tone="portResult(r.state).tone" :label="portResult(r.state).label" /></div>
        <div v-if="running" class="row tool-sub" role="status">Aguardando o AGENT testar {{ check.ports.length }} porta{{ check.ports.length === 1 ? '' : 's' }}…</div>
      </template>
    </section>
  </div>
</template>

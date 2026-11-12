<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import ModalDialog from '../ModalDialog.vue';
import { fieldErrors } from '../../lib/compliance';
import { callJson, mutate, query } from '../../lib/json';
import { PROTOCOL_LABELS, toolsBase, type Choice, type Scope } from '../../lib/tools/api';
import { parsePorts, toolProblemText } from '../../lib/tools/runs';

// Escopo de descoberta (administrador): o que PODE ser sondado e por qual AGENT. A tela só confere a forma; faixa privada, lista de negação, tetos e credenciais são do SERVER e o
// motivo exato do `422` aparece. Salvar escreve a PRÓXIMA REVISÃO (o escopo antigo fica no histórico; uma varredura pedida na revisão anterior fecha como `scope_changed`).
const props = defineProps<{ organizationId: string; scope: Scope | null }>();
const emit = defineEmits<{ close: []; saved: [] }>();
const DAYS = ['Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb', 'Dom'];
const lines = (list: string[]) => list.join('\n');
const split = (text: string) => text.split(/[\s,;]+/).filter(Boolean);
const minutes = (m: number) => `${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`;
const toMinutes = (text: string) => { const m = /^(\d{1,2}):(\d{2})$/.exec(text); return m ? Number(m[1]) * 60 + Number(m[2]) : NaN; };

const s = props.scope;
const form = reactive({
  name: s?.name ?? '', site_id: s?.site_id ?? '', agent_id: s?.agent_id ?? '', allow: lines(s?.allow ?? []), exclude: lines(s?.exclude ?? []), ports: (s?.tcp_ports ?? [22, 23, 443]).join(', '),
  protocols: new Set<string>(s?.protocols ?? ['icmp', 'tcp']), creds: new Set<string>(s?.snmp_credentials ?? []), v2c: s?.allow_snmp_v2c ?? false, windowOn: s?.window != null,
  days: new Set<number>(s?.window ? DAYS.map((_, i) => i).filter((i) => (s.window!.days_mask >> i) & 1) : [0, 1, 2, 3, 4]), from: minutes(s?.window?.start_minute_utc ?? 0), to: minutes(s?.window?.end_minute_utc ?? 1439),
  max_hosts: String(s?.max_hosts ?? 256), rate: String(s?.rate_hosts_per_second ?? 10), concurrency: String(s?.concurrency ?? 16), state: s?.state === 'disabled' ? 'disabled' : 'enabled',
});
const sites = ref<Choice[]>([]);
const agents = ref<Choice[]>([]);
const creds = ref<Choice[]>([]);
const credState = ref<'loading' | 'ready' | 'forbidden' | 'unavailable'>('loading');
const busy = ref(false);
const problem = ref<string | null>(null);
const errors = ref<Record<string, string>>({});
const base = toolsBase(props.organizationId);

onMounted(async () => {
  const [a, c, st] = await Promise.all([
    callJson<{ agents: Choice[] }>('GET', `${base}/pickers${query({ part: 'agents' })}`), callJson<{ credentials: Choice[] }>('GET', `${base}/pickers${query({ part: 'credentials' })}`), callJson<{ sites: Choice[] }>('GET', `${base}/pickers${query({ part: 'sites' })}`)]);
  if (a.ok) agents.value = a.data.agents.filter((x) => x.binding_status === 'active' || x.id === form.agent_id);
  if (st.ok) sites.value = st.data.sites;
  if (c.ok) { creds.value = c.data.credentials; credState.value = 'ready'; } else credState.value = c.state === 'refused' && c.status === 403 ? 'forbidden' : 'unavailable';
});
const toggle = <T,>(set: Set<T>, value: T) => { if (set.has(value)) set.delete(value); else set.add(value); };
const ready = computed(() => form.name.trim() !== '' && form.agent_id !== '' && split(form.allow).length > 0 && form.protocols.size > 0);

function body() {
  const ports = form.ports.trim() === '' ? { ports: [] as number[] } : parsePorts(form.ports);
  if ('error' in ports) { errors.value = { tcp_ports: ports.error }; return null; }
  const from = toMinutes(form.from); const to = toMinutes(form.to);
  if (form.windowOn && (Number.isNaN(from) || Number.isNaN(to) || form.days.size === 0)) { problem.value = 'Janela: escolha ao menos um dia e informe horas no formato HH:MM (UTC).'; return null; }
  return {
    name: form.name.trim(), site_id: form.site_id || null, agent_id: form.agent_id, allow: split(form.allow), exclude: split(form.exclude), tcp_ports: ports.ports, protocols: [...form.protocols],
    snmp_credentials: [...form.creds].slice(0, 3), allow_snmp_v2c: form.v2c, window: form.windowOn ? { days_mask: [...form.days].reduce((m, i) => m | (1 << i), 0), start_minute_utc: from, end_minute_utc: to } : null,
    max_hosts: Number(form.max_hosts), rate_hosts_per_second: Number(form.rate), concurrency: Number(form.concurrency), ...(props.scope ? { state: form.state } : {}),
  };
}
async function submit() {
  problem.value = null; errors.value = {};
  const payload = body();
  if (!payload) return;
  busy.value = true;
  const reply = props.scope
    ? await mutate(`scope-edit:${props.scope.id}`, 'PUT', `${base}/scopes/${encodeURIComponent(props.scope.id)}`, { ...payload, revision: props.scope.revision })
    : await mutate('scope-new', 'POST', `${base}/scopes`, payload);
  busy.value = false;
  if (reply.ok) { emit('saved'); return; }
  if ('errors' in reply) errors.value = fieldErrors(reply.errors);
  problem.value = toolProblemText(reply);
}
</script>

<template>
  <ModalDialog :title="scope ? 'Editar escopo de descoberta' : 'Novo escopo de descoberta'" subtitle="Um escopo diz o que pode ser sondado. Salvar cria a próxima revisão." class="dlg-wide" @close="emit('close')">
    <form @submit.prevent="submit">
      <div class="dlg-body">
        <div class="field"><label for="sc-name">Nome <span class="req" aria-hidden="true">*</span></label><input id="sc-name" v-model="form.name" class="ui-input" required maxlength="200" autofocus><p v-if="errors.name" class="field-error">{{ errors.name }}</p></div>
        <div class="field"><label for="sc-agent">AGENT que sonda <span class="req" aria-hidden="true">*</span></label>
          <div class="ui-select"><select id="sc-agent" v-model="form.agent_id" class="ui-input" required><option value="" disabled>Escolha</option><option v-for="a in agents" :key="a.id" :value="a.id">{{ a.label || a.id }}</option></select></div>
          <p v-if="errors.agent_id" class="field-error">{{ errors.agent_id }}</p></div>
        <div class="field"><label for="sc-site">Site</label>
          <div class="ui-select"><select id="sc-site" v-model="form.site_id" class="ui-input"><option value="">Sem site</option><option v-for="x in sites" :key="x.id" :value="x.id">{{ x.name }}</option></select></div>
          <p v-if="errors.site_id" class="field-error">{{ errors.site_id }}</p></div>
        <div class="field wide"><label for="sc-allow">Faixas permitidas (CIDR) <span class="req" aria-hidden="true">*</span></label>
          <textarea id="sc-allow" v-model="form.allow" class="ui-input mono" rows="3" spellcheck="false" required :aria-describedby="errors.allow ? 'sc-allow-err' : 'sc-allow-hint'"></textarea>
          <p id="sc-allow-hint" class="field-hint">Uma por linha. Só IPv4 privado (RFC 1918 e 100.64.0.0/10), sem cruzar a lista fixa de endereços proibidos. Até 64.</p><p v-if="errors.allow" id="sc-allow-err" class="field-error">{{ errors.allow }}</p></div>
        <div class="field wide"><label for="sc-exclude">Exclusões (CIDR)</label>
          <textarea id="sc-exclude" v-model="form.exclude" class="ui-input mono" rows="2" spellcheck="false"></textarea><p v-if="errors.exclude" class="field-error">{{ errors.exclude }}</p></div>
        <fieldset class="field wide"><legend>Protocolos</legend>
          <div class="chips"><label v-for="(text, key) in PROTOCOL_LABELS" :key="key" class="check"><input type="checkbox" :checked="form.protocols.has(key)" @change="toggle(form.protocols, key)"> {{ text }}</label></div>
          <p class="field-hint">A v1 sonda por conexão TCP e ICMP, sem privilégio especial (nada de "TCP SYN").</p><p v-if="errors.protocols" class="field-error">{{ errors.protocols }}</p></fieldset>
        <div class="field"><label for="sc-ports">Portas TCP</label><input id="sc-ports" v-model="form.ports" class="ui-input mono" inputmode="numeric" placeholder="22, 23, 443"><p v-if="errors.tcp_ports" class="field-error">{{ errors.tcp_ports }}</p></div>
        <fieldset class="field wide tool-warn"><legend>Credencial SNMP</legend>
          <p class="notice" data-tone="warn">A credencial de descoberta é apresentada a todos os hosts vivos do escopo, inclusive os não cadastrados; use uma credencial dedicada e somente leitura.</p>
          <p v-if="credState === 'loading'" class="field-hint" role="status">Carregando os perfis de credencial…</p>
          <p v-else-if="credState === 'forbidden'" class="field-hint">Sem permissão para listar credenciais: peça a um administrador da organização.</p>
          <p v-else-if="credState === 'unavailable'" class="field-error" role="alert">Não foi possível listar as credenciais.</p>
          <p v-else-if="creds.length === 0" class="field-hint">Não há perfis de credencial com a finalidade "descoberta". Crie um em Credenciais (finalidade: descoberta).</p>
          <div v-else class="chips"><label v-for="c in creds" :key="c.id" class="check"><input type="checkbox" :checked="form.creds.has(c.id)" :disabled="!form.creds.has(c.id) && form.creds.size >= 3" @change="toggle(form.creds, c.id)"> {{ c.name }}</label></div>
          <p class="field-hint">Só perfis de finalidade "descoberta" são listados (até 3; a ordem de escolha é a prioridade).</p>
          <label class="check"><input v-model="form.v2c" type="checkbox"> Permitir SNMP v2c</label>
          <p v-if="form.v2c" class="notice" data-tone="warn" role="status">A community v2c trafega em claro para todos os hosts vivos.</p>
          <p v-if="errors.snmp_credentials" class="field-error">{{ errors.snmp_credentials }}</p></fieldset>
        <fieldset class="field wide"><legend>Janela de varredura (UTC)</legend>
          <label class="check"><input v-model="form.windowOn" type="checkbox"> Só varrer dentro de uma janela</label>
          <template v-if="form.windowOn"><div class="chips"><label v-for="(d, i) in DAYS" :key="d" class="check"><input type="checkbox" :checked="form.days.has(i)" @change="toggle(form.days, i)"> {{ d }}</label></div>
            <div class="tool-row"><label class="field" for="sc-from"><span>De</span><input id="sc-from" v-model="form.from" class="ui-input mono" placeholder="00:00" maxlength="5"></label><label class="field" for="sc-to"><span>Até</span><input id="sc-to" v-model="form.to" class="ui-input mono" placeholder="23:59" maxlength="5"></label></div></template>
          <p v-if="errors.window" class="field-error">{{ errors.window }}</p></fieldset>
        <div class="field"><label for="sc-max">Máximo de endereços</label><input id="sc-max" v-model="form.max_hosts" class="ui-input mono" type="number" min="1" max="4096"><p v-if="errors.max_hosts" class="field-error">{{ errors.max_hosts }}</p></div>
        <div class="field"><label for="sc-rate">Endereços por segundo</label><input id="sc-rate" v-model="form.rate" class="ui-input mono" type="number" min="1" max="50"></div>
        <div class="field"><label for="sc-conc">Sondas simultâneas</label><input id="sc-conc" v-model="form.concurrency" class="ui-input mono" type="number" min="1" max="64"></div>
        <div v-if="scope" class="field"><label for="sc-state">Situação</label><div class="ui-select"><select id="sc-state" v-model="form.state" class="ui-input"><option value="enabled">Ligado</option><option value="disabled">Desligado</option></select></div></div>
        <p v-if="problem" class="notice wide" data-tone="err" role="alert">{{ problem }}</p>
      </div>
      <div class="dlg-foot"><span></span><div class="dlg-actions">
        <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Cancelar</button>
        <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="busy || !ready">{{ busy ? 'Salvando…' : scope ? 'Salvar nova revisão' : 'Criar escopo' }}</button></div></div>
    </form>
  </ModalDialog>
</template>

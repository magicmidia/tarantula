<script setup lang="ts">
import { computed, reactive, ref } from 'vue';
import ModalDialog from '../ModalDialog.vue';
import { problemText, fieldErrors, type Failure } from '../../lib/compliance';
import { callJson, mutate, query } from '../../lib/json';
import { topologyBase } from '../../lib/topology/api';
import { nodeLabel, type TopoNode } from '../../lib/topology/model';

// Enlace manual (administrador). Cada ponta é um nó do grafo carregado OU um ativo do inventário (busca no SERVER); a porta é texto livre de até 64 caracteres. Um enlace manual
// nunca é sobrescrito por observação: uma divergência na mesma porta vira conflito (decisão do SERVER). Resultado incerto nunca é reenviado sozinho: a chave de idempotência
// derivada do conteúdo faz a repetição manual devolver o mesmo enlace.
const props = defineProps<{ organizationId: string; nodes: TopoNode[]; prefillNode: string | null }>();
const emit = defineEmits<{ close: []; created: [] }>();

type Option = { value: string; label: string };
type End = { q: string; options: Option[]; value: string; port: string };
const start = (prefill: string | null): End => ({ q: '', options: [], value: prefill ? `node:${prefill}` : '', port: '' });
const ends = reactive<{ a: End; b: End }>({ a: start(props.prefillNode), b: start(null) });
const note = ref('');
const busy = ref(false);
const problem = ref<string | null>(null);
const errors = ref<Record<string, string>>({});
const searching = ref(false);

const local = (q: string): Option[] => props.nodes.filter((n) => nodeLabel(n).toLowerCase().includes(q.toLowerCase())).slice(0, 25).map((n) => ({ value: `node:${n.id}`, label: `${nodeLabel(n)} (${n.kind === 'asset' ? 'gerenciado' : 'vizinho'})` }));
const prefilled = computed(() => (props.prefillNode ? props.nodes.filter((n) => n.id === props.prefillNode).map((n) => ({ value: `node:${n.id}`, label: `${nodeLabel(n)} (${n.kind === 'asset' ? 'gerenciado' : 'vizinho'})` })) : []));
ends.a.options = prefilled.value;

async function find(key: 'a' | 'b') {
  const end = ends[key];
  searching.value = true;
  const reply = await callJson<{ assets: { id: string; hostname: string; management_ip: string | null }[] }>('GET', `${topologyBase(props.organizationId)}/pickers${query({ part: 'assets', q: end.q.trim() })}`);
  searching.value = false;
  const assets = reply.ok ? reply.data.assets.map((a) => ({ value: `asset:${a.id}`, label: `${a.hostname}${a.management_ip ? ` · ${a.management_ip}` : ''} (ativo)` })) : [];
  end.options = [...local(end.q.trim()), ...assets.filter((a) => !props.nodes.some((n) => `asset:${n.asset_id}` === a.value))];
  if (!reply.ok) problem.value = problemText(reply as Failure);
}
const part = (end: End) => {
  const [kind, id] = end.value.split(/:(.*)/s);
  return kind === 'node' ? { node_id: id, ...(end.port.trim() ? { port: end.port.trim() } : {}) } : { asset_id: id, ...(end.port.trim() ? { port: end.port.trim() } : {}) };
};
const ready = computed(() => ends.a.value !== '' && ends.b.value !== '' && ends.a.value !== ends.b.value);

async function submit() {
  if (!ready.value) return;
  busy.value = true; problem.value = null; errors.value = {};
  const reply = await mutate('topo-new-link', 'POST', `${topologyBase(props.organizationId)}/links`, { a: part(ends.a), b: part(ends.b), ...(note.value.trim() ? { note: note.value.trim() } : {}) });
  busy.value = false;
  if (reply.ok) { emit('created'); return; }
  if (!reply.ok && 'errors' in reply) errors.value = fieldErrors(reply.errors);
  problem.value = reply.state === 'refused' && reply.code === 'link_exists' ? 'Já existe um enlace vivo entre estas duas pontas.' : problemText(reply);
}
</script>

<template>
  <ModalDialog title="Novo enlace manual" subtitle="Declara uma ligação que o AGENT não observou. Uma observação divergente na mesma porta vira conflito." @close="emit('close')">
    <form @submit.prevent="submit">
      <div class="dlg-body">
        <fieldset v-for="key in (['a', 'b'] as const)" :key="key" class="topo-endbox wide">
          <legend>Ponta {{ key.toUpperCase() }}</legend>
          <div class="topo-search-row">
            <label class="sr-only" :for="`topo-end-${key}-q`">Buscar equipamento da ponta {{ key.toUpperCase() }}</label>
            <input :id="`topo-end-${key}-q`" v-model="ends[key].q" class="ui-input" type="search" maxlength="128" placeholder="Nome do nó ou do ativo" @keydown.enter.prevent="find(key)">
            <button class="ui-btn ui-btn-outline" type="button" :disabled="searching" @click="find(key)">Buscar</button>
          </div>
          <div class="ui-select field">
            <label :for="`topo-end-${key}-v`" class="sr-only">Equipamento da ponta {{ key.toUpperCase() }}</label>
            <select :id="`topo-end-${key}-v`" v-model="ends[key].value" class="ui-input" required>
              <option value="" disabled>Escolha (busque acima)</option>
              <option v-for="o in ends[key].options" :key="o.value" :value="o.value">{{ o.label }}</option>
            </select>
          </div>
          <div class="field"><label :for="`topo-end-${key}-p`">Porta</label>
            <input :id="`topo-end-${key}-p`" v-model="ends[key].port" class="ui-input mono" maxlength="64" placeholder="ex.: Gi1/0/1">
            <p v-if="errors[`${key}.port`] || errors.port" class="field-error">{{ errors[`${key}.port`] ?? errors.port }}</p></div>
        </fieldset>
        <div class="field wide"><label for="topo-new-note">Nota (opcional)</label>
          <textarea id="topo-new-note" v-model="note" class="ui-input" rows="2" maxlength="500"></textarea></div>
        <p v-if="ends.a.value !== '' && ends.a.value === ends.b.value" class="notice wide" data-tone="warn" role="alert">As duas pontas são o mesmo equipamento.</p>
        <p v-if="problem" class="notice wide" data-tone="err" role="alert">{{ problem }}</p>
      </div>
      <div class="dlg-foot">
        <span></span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Cancelar</button>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="busy || !ready">{{ busy ? 'Criando…' : 'Criar enlace' }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>

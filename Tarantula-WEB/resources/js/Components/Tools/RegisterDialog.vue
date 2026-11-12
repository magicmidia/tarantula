<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import ModalDialog from '../ModalDialog.vue';
import { callJson, mutate, query } from '../../lib/json';
import { toolsBase, type Choice } from '../../lib/tools/api';
import { candidateActions, draftFrom, type Candidate } from '../../lib/tools/candidates';
import { toolProblemText } from '../../lib/tools/runs';

// Registrar candidato no inventário: CRIAR um ativo (o endereço é o do candidato e não é digitável; nome do host/exibição/site vêm pré-preenchidos do que o SERVER devolveu) ou
// VINCULAR a um dos ativos que a correspondência indicou (só preenche campos VAZIOS: nunca sobrescreve). Ambíguo exige confirmação explícita; conhecido não oferece "criar".
// O SERVER recalcula a correspondência sob trava e decide; o erro dele aparece com o código. Repetir depois de incerto reaproveita a chave e não duplica.
const props = defineProps<{ organizationId: string; candidate: Candidate; siteNames: Record<string, string> }>();
const emit = defineEmits<{ close: []; registered: [candidate: Candidate] }>();
const actions = candidateActions(props.candidate, true);
const draft = draftFrom(props.candidate);
const mode = ref<'create' | 'link'>(actions.create ? 'create' : 'link');
const form = reactive({ hostname: draft.hostname, display_name: draft.display_name, site_id: draft.site_id ?? '', use_serial: false, asset_id: props.candidate.matched_asset_ids[0] ?? '', ack: false });
const sites = ref<Choice[]>([]);
const busy = ref(false);
const problem = ref<string | null>(null);
const done = ref<{ asset_id: string; resolution: string; filled: string[] } | null>(null);
const FILLED: Record<string, string> = { serial_number: 'número de série', management_ip: 'IP de gerenciamento' };

onMounted(async () => {
  const reply = await callJson<{ sites: Choice[] }>('GET', `${toolsBase(props.organizationId)}/pickers${query({ part: 'sites' })}`);
  if (reply.ok) sites.value = reply.data.sites;
});
const needsAck = computed(() => actions.needsAcknowledgement);
const ready = computed(() => (mode.value === 'create' ? form.hostname.trim() !== '' : form.asset_id !== '') && (!needsAck.value || form.ack));

async function submit() {
  busy.value = true; problem.value = null;
  const base = { revision: props.candidate.revision, acknowledge_ambiguity: needsAck.value && form.ack };
  const body = mode.value === 'create'
    ? { ...base, resolution: 'create', asset: { hostname: form.hostname.trim(), display_name: form.display_name.trim(), site_id: form.site_id || null, use_serial: form.use_serial } }
    : { ...base, resolution: 'link', asset_id: form.asset_id };
  const reply = await mutate<{ candidate: Candidate; asset_id: string; resolution: string; filled: string[] }>(`cand-register:${props.candidate.id}`, 'POST', `${toolsBase(props.organizationId)}/candidates/${encodeURIComponent(props.candidate.id)}/register`, body);
  busy.value = false;
  if (reply.ok) { done.value = { asset_id: reply.data.asset_id, resolution: reply.data.resolution, filled: reply.data.filled }; emit('registered', reply.data.candidate); } else problem.value = toolProblemText(reply);
}
</script>

<template>
  <ModalDialog :title="`Registrar ${candidate.ip}`" subtitle="Cria um ativo ou vincula o candidato a um ativo existente. Nada é vinculado sozinho." @close="emit('close')">
    <div v-if="done" class="dlg-body" role="status">
      <p class="wide">{{ done.resolution === 'create' ? 'Ativo criado no inventário.' : 'Candidato vinculado ao ativo.' }}</p>
      <p v-if="done.resolution === 'link'" class="wide">{{ done.filled.length ? `Campos vazios preenchidos: ${done.filled.map((f) => FILLED[f] ?? f).join(', ')}.` : 'Nenhum campo foi alterado (só campos vazios são preenchidos; nada é sobrescrito).' }}</p>
      <p class="wide"><a class="ui-btn ui-btn-primary" :href="`/organizations/${encodeURIComponent(organizationId)}/assets/${encodeURIComponent(done.asset_id)}`">Abrir o ativo</a></p>
      <div class="dlg-foot wide"><span></span><div class="dlg-actions"><button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Fechar</button></div></div>
    </div>
    <form v-else @submit.prevent="submit">
      <div class="dlg-body">
        <p class="wide tool-sub">Endereço de gestão: <span class="mono strong">{{ candidate.ip }}</span> (é o do candidato; não é editável).</p>
        <fieldset v-if="actions.create && actions.link" class="field wide"><legend>O que fazer</legend>
          <label class="check"><input v-model="mode" type="radio" value="create"> Criar um ativo novo</label>
          <label class="check"><input v-model="mode" type="radio" value="link"> Vincular a um ativo que já existe</label></fieldset>
        <p v-if="candidate.state === 'known'" class="notice wide" data-tone="ok">O SERVER encontrou um ativo que corresponde por serial/chassi: vincule-o em vez de criar outro.</p>
        <p v-if="candidate.state === 'ambiguous'" class="notice wide" data-tone="warn">Mais de um ativo pode corresponder. Escolha com cuidado e confirme abaixo: o SERVER não vincula nada automaticamente.</p>

        <template v-if="mode === 'create'">
          <div class="field"><label for="reg-host">Nome do host <span class="req" aria-hidden="true">*</span></label><input id="reg-host" v-model="form.hostname" class="ui-input mono" required maxlength="253" autofocus><p class="field-hint">Pré-preenchido com o sysName que o equipamento informou (dado da rede): confira.</p></div>
          <div class="field"><label for="reg-display">Nome de exibição</label><input id="reg-display" v-model="form.display_name" class="ui-input" maxlength="253"></div>
          <div class="field"><label for="reg-site">Site</label><div class="ui-select"><select id="reg-site" v-model="form.site_id" class="ui-input"><option value="">Sem site</option><option v-for="x in sites" :key="x.id" :value="x.id">{{ x.name }}</option></select></div></div>
          <label v-if="draft.serial" class="check wide"><input v-model="form.use_serial" type="checkbox"> Gravar o serial que o equipamento informou (<span class="mono">{{ draft.serial }}</span>, não verificado)</label>
        </template>
        <div v-else class="field wide"><label for="reg-asset">Ativo correspondente</label>
          <div class="ui-select"><select id="reg-asset" v-model="form.asset_id" class="ui-input"><option v-for="id in candidate.matched_asset_ids" :key="id" :value="id">{{ id }}</option></select></div>
          <p class="field-hint">Só os ativos que a correspondência indicou. O vínculo preenche apenas campos vazios (série e IP de gerenciamento) e nunca sobrescreve.</p>
          <p class="field-hint"><a v-for="id in candidate.matched_asset_ids.slice(0, 3)" :key="id" :href="`/organizations/${encodeURIComponent(organizationId)}/assets/${encodeURIComponent(id)}`" target="_blank" rel="noopener">Ver {{ id }}</a></p></div>
        <label v-if="needsAck" class="check wide"><input v-model="form.ack" type="checkbox"> Entendo que há mais de um ativo possível e confirmo esta escolha</label>
        <p v-if="problem" class="notice wide" data-tone="err" role="alert">{{ problem }}</p>
      </div>
      <div class="dlg-foot"><span></span><div class="dlg-actions">
        <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Cancelar</button>
        <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="busy || !ready">{{ busy ? 'Registrando…' : mode === 'create' ? 'Criar ativo' : 'Vincular' }}</button></div></div>
    </form>
  </ModalDialog>
</template>

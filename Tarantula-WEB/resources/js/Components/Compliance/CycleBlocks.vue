<script setup lang="ts">
import { computed, onMounted, ref, useId } from 'vue';
import { Link } from '@inertiajs/vue3';
import ModalDialog from '../ModalDialog.vue';
import StatusPill from '../StatusPill.vue';
import { formatUnix } from '../../lib/activity';
import { problemText, type Failure } from '../../lib/compliance';
import { callJson, mutate } from '../../lib/json';

// Bloqueios de ciclo de correção (04-T5, P-47): a 4ª mudança não manual da mesma regra no mesmo ativo em 24 h não existe; fica um bloqueio até um administrador da
// organização liberá-lo com um motivo (o ato é auditado; reconhecer ou silenciar o alerta NÃO libera). Esta área só existe para administradores; o SERVER decide.
type Block = { id: string; asset_id: string; policy_id: string; rule_id: string; blocked_at_unix_seconds: number; released_by: string | null; released_at_unix_seconds: number | null; release_reason: string | null; row_version: number };
const props = defineProps<{ organizationId: string }>();

const id = useId();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/compliance`);
const state = ref<'loading' | 'ready' | 'error'>('loading');
const failure = ref<Failure | null>(null);
const blocks = ref<Block[]>([]);
const history = ref(false);
const notice = ref<string | null>(null);

async function load() {
  state.value = 'loading';
  const reply = await callJson<{ blocks: Block[] }>('GET', `${base.value}/api/change-cycle-blocks?released=${history.value ? 1 : 0}`);
  if (reply.ok) { blocks.value = reply.data.blocks; state.value = 'ready'; failure.value = null; } else { failure.value = reply; state.value = 'error'; }
}
onMounted(load);
function toggleHistory() { history.value = !history.value; void load(); }

const target = ref<Block | null>(null);
const reason = ref('');
const busy = ref(false);
const problem = ref<string | null>(null);
function open(block: Block) { target.value = block; reason.value = ''; problem.value = null; }
async function release() {
  const block = target.value;
  const text = reason.value.trim();
  if (!block || busy.value) return;
  if (text.length < 3 || text.length > 300) { problem.value = 'Informe o motivo (de 3 a 300 caracteres).'; return; }
  busy.value = true; problem.value = null;
  const reply = await mutate<{ released: boolean }>(`cycle-release:${block.id}`, 'POST', `${base.value}/api/change-cycle-blocks/${encodeURIComponent(block.id)}/release`, { row_version: block.row_version, reason: text });
  busy.value = false;
  if (!reply.ok) { problem.value = problemText(reply); if (reply.status === 412 || reply.status === 409) void load(); return; }
  target.value = null;
  notice.value = 'Bloqueio liberado: a contagem da regra neste ativo recomeça. O ato ficou registrado na auditoria.';
  await load();
}
const when = (s: number | null) => (s ? formatUnix(s) : '—');
</script>

<template>
  <section class="panel" :aria-labelledby="`${id}-t`">
    <div class="panel-head">
      <div><h2 :id="`${id}-t`" class="panel-title">Bloqueios de ciclo de correção</h2>
        <p class="panel-desc">Quando a mesma regra no mesmo ativo precisaria de uma 4ª mudança não manual em 24 h, o SERVER a bloqueia. Só um administrador da organização libera, com motivo; reconhecer ou silenciar o alerta não libera.</p></div>
      <button class="ui-btn ui-btn-outline" type="button" :aria-pressed="history" @click="toggleHistory">{{ history ? 'Ver abertos' : 'Ver liberados' }}</button>
    </div>
    <p v-if="notice" class="notice" data-tone="ok" role="status">{{ notice }}</p>
    <p v-if="state === 'loading'" class="field-hint" role="status">Carregando…</p>
    <div v-else-if="state === 'error'" class="state state-error" role="alert"><strong>Não foi possível consultar os bloqueios</strong><span>{{ failure ? problemText(failure) : '' }} Nenhuma lista é mostrada sem a confirmação do SERVER.</span><button class="ui-btn ui-btn-outline" type="button" @click="load">Tentar novamente</button></div>
    <div v-else-if="blocks.length === 0" class="state"><strong>{{ history ? 'Nenhum bloqueio liberado' : 'Nenhum bloqueio aberto' }}</strong><span>{{ history ? 'O histórico dos bloqueios já liberados aparece aqui.' : 'Nenhuma regra está parada pelo ciclo de correções.' }}</span></div>
    <ul v-else class="cmp-results" aria-label="Bloqueios de ciclo">
      <li v-for="block in blocks" :key="block.id"><div class="cmp-res-head">
        <span class="cmp-res-main"><span class="strong"><Link class="mono" :href="`/organizations/${encodeURIComponent(organizationId)}/assets/${encodeURIComponent(block.asset_id)}?tab=conformidade`">{{ block.asset_id }}</Link> · <span class="mono">{{ block.rule_id }}</span></span>
          <span class="v4-sub">política <Link class="mono" :href="`${base}?policy=${encodeURIComponent(block.policy_id)}`">{{ block.policy_id }}</Link> · bloqueado em {{ when(block.blocked_at_unix_seconds) }}<template v-if="block.released_at_unix_seconds"> · liberado em {{ when(block.released_at_unix_seconds) }} por {{ block.released_by ?? '—' }}</template></span>
          <span v-if="block.release_reason" class="v4-sub">Motivo: {{ block.release_reason }}</span></span>
        <StatusPill :tone="block.released_at_unix_seconds ? 'neutral' : 'warn'" :label="block.released_at_unix_seconds ? 'Liberado' : 'Bloqueado'" />
        <button v-if="!block.released_at_unix_seconds" class="ui-btn ui-btn-outline" type="button" @click="open(block)">Liberar<span class="sr-only"> o bloqueio de {{ block.rule_id }} em {{ block.asset_id }}</span></button>
      </div></li>
    </ul>

    <ModalDialog v-if="target" title="Liberar bloqueio de ciclo" :subtitle="`${target.rule_id} · ${target.asset_id}`" @close="target = null">
      <form @submit.prevent="release">
        <div class="dlg-body">
          <p class="notice wide" data-tone="warn">Liberar faz a contagem da regra neste ativo recomeçar: o SERVER voltará a aceitar correções automáticas dela. Confira por que o ciclo se repetiu antes de liberar.</p>
          <div class="field wide"><label :for="`${id}-r`">Motivo <span class="req" aria-hidden="true">*</span></label><textarea :id="`${id}-r`" v-model="reason" class="ui-input" rows="2" maxlength="300" required></textarea><p class="field-hint">De 3 a 300 caracteres; não escreva segredos.</p></div>
          <p v-if="problem" class="notice wide" data-tone="err" role="alert">{{ problem }}</p>
        </div>
        <div class="dlg-foot"><span></span><div class="dlg-actions"><button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="target = null">Cancelar</button><button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="busy">{{ busy ? 'Liberando…' : 'Liberar bloqueio' }}</button></div></div>
      </form>
    </ModalDialog>
  </section>
</template>

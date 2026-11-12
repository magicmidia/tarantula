<script setup lang="ts">
import StatusPill from '../StatusPill.vue';
import { computed, ref } from 'vue';
import { Link, router } from '@inertiajs/vue3';
import { callJson } from '../../lib/json';
import { tabQuery } from '../../lib/configView';
import { endText } from '../../lib/terminal/session';
import { clock, STATE_LABEL, TRANSPORT_LABEL, type TerminalProp, type TerminalSessionRow } from '../../lib/terminal/view';

// Sessões de terminal do dispositivo (05-T7 `GET terminal-sessions`): só metadados. Operador vê as próprias; administrador, todas (o SERVER
// filtra e decide cada ação). "Encerrar" vale para quem o SERVER aceitar (dono, ou administrador); a gravação só aparece para administradores
// e é um download em fluxo do SERVER, sem texto algum na página.
const props = defineProps<{ organizationId: string; assetId: string; sessions: TerminalProp['sessions']; isAdministrator: boolean; userId: string | null; currentId: string | null }>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}`);
const busy = ref<string | null>(null);
const error = ref<string | null>(null);

const TONE = { pending: 'info', connecting: 'info', active: 'ok', closed: 'neutral', refused: 'err', expired: 'neutral' } as const;
const isOpen = (row: TerminalSessionRow) => row.state === 'pending' || row.state === 'connecting' || row.state === 'active';
const when = (unix: number) => new Date(unix * 1000).toLocaleString('pt-BR');
const duration = (row: TerminalSessionRow) => (row.opened_at_unix_seconds !== null && row.ended_at_unix_seconds !== null ? clock(row.ended_at_unix_seconds - row.opened_at_unix_seconds) : '—');
const who = (row: TerminalSessionRow) => (props.userId !== null && row.user_id === props.userId ? 'Você' : 'Outro usuário');
const outcome = (row: TerminalSessionRow) => (row.close_reason ? endText(row.close_reason) : row.state === 'expired' ? 'O ticket não foi usado em 60 s.' : '');

async function close(row: TerminalSessionRow) {
  busy.value = row.id;
  error.value = null;
  const reply = await callJson('POST', `${base.value}/terminal-sessions/${encodeURIComponent(row.id)}/close`, { idempotency_key: globalThis.crypto.randomUUID() });
  busy.value = null;
  if (!reply.ok && reply.state !== 'unauthorized') error.value = reply.state === 'uncertain' ? 'Não foi possível confirmar o encerramento: o SERVER pode tê-lo aplicado. Confira a lista.' : 'O SERVER não aceitou encerrar esta sessão.';
  router.reload({ only: ['terminal'] });
}
</script>

<template>
  <div class="t9-list">
    <p v-if="sessions.data.length === 0" class="w4-note" role="status">Nenhuma sessão de terminal neste dispositivo{{ isAdministrator ? '' : ' para a sua conta' }}.</p>
    <ul v-else class="v3-list" aria-label="Sessões de terminal">
      <li v-for="row in sessions.data" :key="row.id" class="v3-item">
        <div class="v3-item-head">
          <div class="v3-item-title">
            <strong>{{ when(row.created_at_unix_seconds) }} <span class="w4-note">· {{ TRANSPORT_LABEL[row.transport] }} · {{ who(row) }}</span></strong>
            <span class="w4-note t9-reason-text">{{ row.reason }}</span>
          </div>
          <div class="v3-actions">
            <StatusPill :tone="TONE[row.state]" :label="STATE_LABEL[row.state]" />
            <StatusPill v-if="row.recording" tone="warn" label="Gravada" />
          </div>
        </div>
        <p v-if="outcome(row)" class="w4-note">{{ outcome(row) }}<template v-if="duration(row) !== '—'"> Duração {{ duration(row) }}.</template></p>
        <div class="v3-actions">
          <button v-if="isOpen(row) && row.id !== currentId" class="ui-btn ui-btn-outline ui-btn-danger w4-link-btn" type="button" :disabled="busy === row.id" @click="close(row)">{{ busy === row.id ? 'Encerrando…' : 'Encerrar sessão' }}</button>
          <a v-if="isAdministrator && row.recording && !isOpen(row)" class="ui-btn ui-btn-outline w4-link-btn" :href="`${base}/terminal-sessions/${row.id}/recording`" download>Baixar gravação (NDJSON)</a>
        </div>
      </li>
    </ul>
    <p v-if="error" class="notice" data-tone="err" role="alert">{{ error }}</p>
    <Link v-if="sessions.nextCursor" class="ui-btn ui-btn-outline" :href="`/organizations/${encodeURIComponent(organizationId)}/assets/${encodeURIComponent(assetId)}`" :data="tabQuery('terminal', { cursor: sessions.nextCursor })" preserve-scroll>Sessões mais antigas</Link>
  </div>
</template>

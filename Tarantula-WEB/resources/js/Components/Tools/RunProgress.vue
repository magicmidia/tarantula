<script setup lang="ts">
import { computed } from 'vue';
import StatusPill from '../StatusPill.vue';
import type { Run } from '../../lib/tools/api';
import { RUN_STATE, failureText, isFinal, stateInfo, stoppedText, waitText } from '../../lib/tools/runs';

// Acompanhamento de uma varredura: estado com texto (nunca só cor), motivo da espera (`agent_outdated`, `waiting_package`...), progresso e resumo (só contagens, do SERVER).
// Falha, parcial, cancelada e expirada têm texto próprio.
const props = defineProps<{ run: Run; stale: boolean }>();
const info = computed(() => stateInfo(RUN_STATE, props.run.state));
const wait = computed(() => (props.run.state === 'queued' ? waitText(props.run.wait_reason) : null));
const reason = computed(() => (props.run.state === 'failed' ? failureText(props.run.failure_code) : props.run.state === 'partial' ? stoppedText(props.run.stopped_reason) : null));
const summary = computed(() => props.run.summary);
</script>

<template>
  <div class="tool-run" role="status" aria-live="polite">
    <div class="tool-run-head"><StatusPill :tone="info.tone" :label="info.label" /><span v-if="run.cancel_requested && !isFinal(run.state)" class="pill-role muted">cancelamento pedido</span></div>
    <p class="tool-sub">{{ info.text }}</p>
    <p v-if="wait" class="notice" :data-tone="run.wait_reason === 'agent_outdated' ? 'warn' : undefined">{{ wait }}</p>
    <p v-if="reason" class="notice" :data-tone="run.state === 'failed' ? 'err' : 'warn'">{{ run.state === 'partial' ? `Parou porque ${reason}.` : `${reason[0].toUpperCase()}${reason.slice(1)}.` }}</p>
    <p v-if="stale" class="notice" data-tone="warn">Não foi possível atualizar a execução: os números abaixo podem estar desatualizados.</p>
    <div class="tool-bar" :aria-label="`Progresso: ${run.progress}%`"><div class="tool-bar-fill" :style="{ width: `${Math.min(100, Math.max(0, run.progress))}%` }"></div></div>
    <div class="tool-counters">
      <div><div class="tool-num">{{ summary.probed ?? '—' }}</div><div class="tool-sub">varridos de {{ run.effective_hosts }}</div></div>
      <div><div class="tool-num tool-pri">{{ summary.alive ?? '—' }}</div><div class="tool-sub">responderam</div></div>
      <div><div class="tool-num">{{ summary.received_hosts ?? '—' }}</div><div class="tool-sub">candidatos</div></div>
    </div>
    <p v-if="summary.icmp_unavailable" class="tool-sub">ICMP indisponível para {{ summary.icmp_unavailable }} endereço{{ summary.icmp_unavailable === 1 ? '' : 's' }} (o AGENT sondou só por TCP).</p>
    <p v-if="summary.sanitized_fields" class="tool-sub">{{ summary.sanitized_fields }} campo{{ summary.sanitized_fields === 1 ? '' : 's' }} de texto com caracteres de controle removidos pelo SERVER.</p>
    <p v-if="summary.rejected_batches" class="notice" data-tone="warn">O SERVER recusou {{ summary.rejected_batches }} lote{{ summary.rejected_batches === 1 ? '' : 's' }} do AGENT: a evidência deles NÃO está nos candidatos.</p>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue';
import { EVIDENCE_LINES_SHOWN, explanationText, reasonText, type Evidence } from '../../lib/compliance';

// Evidência sanitizada de um resultado (04-T3): código da explicação + até 20 linhas numeradas que o SERVER já sanitizou. Conteúdo de equipamento é
// DADO: tudo entra por interpolação (nunca v-html), com limite de renderização e "mostrar mais". Trecho redigido fica marcado, nunca revelado.
const props = defineProps<{ evidence: Evidence; reason?: string | null }>();
const all = ref(false);
const shown = computed(() => (all.value ? props.evidence.lines : props.evidence.lines.slice(0, EVIDENCE_LINES_SHOWN)));
const redacted = (text: string) => text.startsWith('[redacted:');
</script>

<template>
  <div class="cmp-evidence">
    <p class="cmp-explain"><span class="mono">{{ explanationText(evidence.explanation) }}</span></p>
    <p v-if="reasonText(reason)" class="field-hint">{{ reasonText(reason) }}</p>
    <ol v-if="evidence.lines.length" class="cmp-lines mono" aria-label="Linhas da evidência (sanitizadas)">
      <li v-for="line in shown" :key="line.line_no" :value="line.line_no" :data-redacted="redacted(line.text) || undefined"><span class="cmp-lineno" aria-hidden="true">{{ line.line_no }}</span><span class="cmp-linetext">{{ line.text }}</span><span v-if="redacted(line.text)" class="sr-only"> (trecho redigido pelo SERVER)</span></li>
    </ol>
    <button v-if="!all && evidence.lines.length > EVIDENCE_LINES_SHOWN" class="ui-btn ui-btn-outline" type="button" @click="all = true">Mostrar mais {{ evidence.lines.length - EVIDENCE_LINES_SHOWN }} linhas</button>
    <p v-if="evidence.omitted > 0 || evidence.redacted > 0" class="field-hint">
      <template v-if="evidence.omitted > 0">{{ evidence.omitted }} linha{{ evidence.omitted === 1 ? '' : 's' }} não cabe{{ evidence.omitted === 1 ? '' : 'm' }} na evidência. </template>
      <template v-if="evidence.redacted > 0">{{ evidence.redacted }} linha{{ evidence.redacted === 1 ? '' : 's' }} redigida{{ evidence.redacted === 1 ? '' : 's' }} por parecer{{ evidence.redacted === 1 ? '' : 'em' }} segredo.</template>
    </p>
  </div>
</template>

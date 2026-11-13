<script setup lang="ts">
import { reactive } from 'vue';
import StatusPill from '../StatusPill.vue';
import { ago } from '../../lib/compliance';
import { mutate } from '../../lib/json';
import { toolsBase } from '../../lib/tools/api';
import { candidateActions, candidateState, evidenceRows, matchText, type Candidate } from '../../lib/tools/candidates';
import { toolProblemText } from '../../lib/tools/runs';

// Candidatos da descoberta (hosts vistos que podem não estar no inventário). Estado com texto E ícone (não só cor). Tudo da evidência vem da REDE: é DADO, mostrado como texto
// (nunca HTML) e MAC/fabricante/serial/chassi saem rotulados "não verificado". A correspondência com o inventário é do SERVER; aqui só se oferece o que ele aceitaria:
// conhecido não oferece "criar", ambíguo nunca tem vínculo automático, ignorado só restaura, cadastrado é definitivo. Operador/administrador: a dica de papel; o SERVER decide.
const props = defineProps<{ organizationId: string; candidates: Candidate[]; canTriage: boolean; siteNames: Record<string, string> }>();
const emit = defineEmits<{ register: [candidate: Candidate]; updated: [candidate: Candidate] }>();
const busy = reactive<Record<string, boolean>>({});
const problems = reactive<Record<string, string>>({});
const now = Math.floor(Date.now() / 1000);

async function triage(c: Candidate, action: 'ignore' | 'restore') {
  busy[c.id] = true; delete problems[c.id];
  const reply = await mutate<{ candidate: Candidate }>(`cand-${action}:${c.id}`, 'POST', `${toolsBase(props.organizationId)}/candidates/${encodeURIComponent(c.id)}/${action}`, { revision: c.revision });
  busy[c.id] = false;
  if (reply.ok) emit('updated', reply.data.candidate); else problems[c.id] = toolProblemText(reply);
}
const ident = (c: Candidate) => ({ name: c.evidence?.snmp?.sys_name ?? null, descr: c.evidence?.snmp?.sys_descr ?? c.evidence?.ssh_banner ?? c.evidence?.telnet_banner ?? null });
const ports = (c: Candidate) => (c.evidence?.ports?.length ? c.evidence.ports.join(' ') : '—');
</script>

<template>
  <div class="tool-cands" role="table" aria-label="Candidatos">
    <div class="row row-head tool-cand-grid" role="row">
      <span role="columnheader">Endereço</span><span class="tool-desktop" role="columnheader">Estado</span><span role="columnheader">Identificação</span><span class="tool-desktop" role="columnheader">MAC</span><span class="tool-desktop" role="columnheader">Portas</span><span role="columnheader"><span class="sr-only">Ações</span></span>
    </div>
    <div v-for="c in candidates" :key="c.id" class="tool-cand" role="rowgroup">
      <div class="row tool-cand-grid" role="row">
        <span role="cell" class="mono strong">{{ c.ip }}<span class="tool-sub tool-mobile">{{ candidateState(c.state).label }}</span></span>
        <span role="cell" class="tool-desktop"><StatusPill :tone="candidateState(c.state).tone" :label="`${candidateState(c.state).icon} ${candidateState(c.state).label}`" />
          <span v-if="c.match_kind" class="tool-sub">por {{ matchText(c.match_kind) }}</span>
          <span v-if="c.identity_changed_at_unix_seconds" class="tool-sub tool-warnt">identidade mudou {{ ago(c.identity_changed_at_unix_seconds, now) }}</span></span>
        <span role="cell"><strong class="ellipsis o5-data" :title="ident(c).name ?? undefined">{{ ident(c).name ?? 'sem nome SNMP' }}</strong><span class="tool-sub ellipsis o5-data" :title="ident(c).descr ?? undefined">{{ ident(c).descr ?? c.evidence?.via ?? '—' }}</span></span>
        <span role="cell" class="tool-desktop"><span class="mono tool-sub o5-data">{{ c.evidence?.mac ?? '—' }}</span><span v-if="c.evidence?.mac || c.evidence?.oui_vendor" class="tool-sub o5-data">{{ c.evidence?.oui_vendor ?? '' }} <em>(não verificado)</em></span></span>
        <span role="cell" class="tool-desktop mono tool-sub">{{ ports(c) }}<template v-if="c.evidence?.latency_ms != null"> · {{ c.evidence.latency_ms }} ms</template></span>
        <span role="cell" class="tool-actions">
          <button v-if="candidateActions(c, canTriage).create || candidateActions(c, canTriage).link" class="ui-btn ui-btn-primary tool-sm" type="button" @click="emit('register', c)">Registrar<span class="sr-only"> {{ c.ip }}</span></button>
          <button v-if="candidateActions(c, canTriage).ignore" class="ui-btn ui-btn-outline tool-sm" type="button" :disabled="busy[c.id]" @click="triage(c, 'ignore')">Ignorar<span class="sr-only"> {{ c.ip }}</span></button>
          <button v-if="candidateActions(c, canTriage).restore" class="ui-btn ui-btn-outline tool-sm" type="button" :disabled="busy[c.id]" @click="triage(c, 'restore')">Restaurar<span class="sr-only"> {{ c.ip }}</span></button>
          <a v-if="c.state === 'registered' && c.registered_asset_id" class="ui-btn ui-btn-outline tool-sm" :href="`/organizations/${encodeURIComponent(organizationId)}/assets/${encodeURIComponent(c.registered_asset_id)}`">Abrir ativo</a>
        </span>
      </div>
      <details class="tool-evidence">
        <summary>Evidência de {{ c.ip }} · visto {{ ago(c.last_seen_at_unix_seconds, now) }} · {{ c.seen_count }}×{{ c.site_id ? ` · ${siteNames[c.site_id] ?? c.site_id}` : '' }}</summary>
        <p v-if="c.state === 'ambiguous'" class="notice" data-tone="warn">Mais de um ativo pode corresponder ({{ c.matched_asset_ids.length }}): nada é vinculado automaticamente. Escolha o ativo e confirme ao registrar.</p>
        <dl class="tool-ev">
          <div v-for="(row, i) in evidenceRows(c.evidence)" :key="i"><dt>{{ row.label }}<em v-if="row.unverified"> (não verificado)</em></dt><dd class="mono o5-data" :title="row.value">{{ row.value }}</dd></div>
        </dl>
        <p v-if="!evidenceRows(c.evidence).length" class="tool-sub">Sem evidência além do endereço.</p>
      </details>
      <p v-if="problems[c.id]" class="notice tool-pad" data-tone="err" role="alert">{{ problems[c.id] }}</p>
    </div>
  </div>
</template>

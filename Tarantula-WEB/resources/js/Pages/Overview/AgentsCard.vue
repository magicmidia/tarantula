<script setup lang="ts">
import { Link, router, usePage } from '@inertiajs/vue3';
import { computed } from 'vue';
import OverviewCard from '../../Components/OverviewCard.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { canManageAgents } from '../../lib/menuAccess';
import { ago, agentCounts, agentPill, storagePill, type Operational } from '../../lib/overview';

// AGENTs ligados à organização e se estão falando com o SERVER (presença derivada por ele). Presença não é estado de
// dispositivo: um AGENT sem contato pode estar coletando isolado (DEC-014).
const props = defineProps<{ operational: Operational | null; scopeKind: 'organization' | 'all' | 'none'; organizationId: string | null; nowSeconds: number }>();

const agents = computed(() => (props.operational?.agents?.state === 'ready' ? props.operational.agents : null));
const counts = computed(() => (agents.value ? agentCounts(agents.value.items) : null));
const active = computed(() => (agents.value?.items ?? []).filter((agent) => agent.binding_status === 'active' && agent.identity_status === 'active'));
const SHOWN = 6;
const page = usePage<{ shell?: { capabilities?: string[] | null } }>();
const capabilities = computed(() => page.props.shell?.capabilities);
// ROLE: a inscrição de AGENTs é de quem gere AGENTs; o atalho some para os demais (o SERVER recusa a rota digitada).
const href = computed(() => (props.organizationId && canManageAgents(capabilities.value) ? `/organizations/${encodeURIComponent(props.organizationId)}/agent-enrollment-grants` : null));
const name = (agent: { id: string; label: string | null }) => agent.label ?? `AGENT ${agent.id.slice(0, 8)}`;
</script>

<template>
  <OverviewCard title="AGENTs" flush>
    <template #aside>
      <span v-if="counts" class="ov-aside">{{ counts.online }} de {{ counts.active }} conectados</span>
      <span v-else class="ov-aside">presença</span>
    </template>
    <div v-if="scopeKind !== 'organization'" class="ov-empty"><span>Escolha uma organização na barra superior: os AGENTs são lidos por organização.</span></div>
    <div v-else-if="operational?.state === 'not_loaded'" class="ov-empty"><span>Não carregado. Use “Carregar dados detalhados” no alto da página.</span></div>
    <div v-else-if="operational?.agents?.state === 'forbidden'" class="ov-empty"><strong>Sem permissão para ver os AGENTs</strong><span>Sua conta não tem vínculo ativo com esta organização.</span></div>
    <div v-else-if="!agents" class="ov-empty" role="alert">
      <strong>Não foi possível consultar os AGENTs</strong><span>O SERVER não respondeu. Nenhuma presença é exibida sem a confirmação dele.</span>
      <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
    </div>
    <div v-else-if="active.length === 0" class="ov-empty">
      <strong>Nenhum AGENT ativo nesta organização</strong>
      <span>Sem AGENT ligado, nada coleta. Emita uma permissão de inscrição para ligar o primeiro.</span>
      <Link v-if="href" class="ui-btn ui-btn-outline" :href="href">Inscrever um AGENT</Link>
    </div>
    <template v-else>
      <ul class="v4-agents" aria-label="AGENTs da organização">
        <li v-for="agent in active.slice(0, SHOWN)" :key="agent.id">
          <span class="v4-agent-name"><span class="mono strong ellipsis" :title="agent.id">{{ name(agent) }}</span>
            <span class="v4-sub">{{ [agent.reported.version, agent.reported.platform].filter(Boolean).join(' · ') || 'versão ainda não informada' }}</span></span>
          <span class="v4-agent-state"><StatusPill v-bind="agentPill(agent)" />
            <StatusPill v-if="storagePill(agent.storage)" v-bind="storagePill(agent.storage)!" :title="`${agent.storage!.free_mib} MiB livres${agent.storage!.collection_paused ? ' · novas coletas pausadas' : ''} · informado ${ago(agent.storage!.reported_at_unix_seconds, nowSeconds) ?? ''}`" /><span class="v4-sub">{{ ago(agent.presence.last_seen_at_unix_seconds, nowSeconds) ?? 'nunca falou com o SERVER' }}</span></span>
        </li>
      </ul>
      <p v-if="active.length > SHOWN || agents.truncated || (counts && counts.history > 0)" class="ov-footnote v4-pad">
        <template v-if="active.length > SHOWN">e mais {{ active.length - SHOWN }} AGENTs. </template>
        <template v-if="counts && counts.history > 0">{{ counts.history }} com vínculo encerrado (histórico). </template>
        <template v-if="agents.truncated">Lista limitada aos 100 primeiros.</template>
      </p>
      <Link v-if="href" class="v4-more" :href="href">Gerenciar inscrição de AGENTs →</Link>
    </template>
  </OverviewCard>
</template>

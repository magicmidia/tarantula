<script setup lang="ts">
import { Link, usePage } from '@inertiajs/vue3';
import { computed } from 'vue';
import OverviewCard from '../../Components/OverviewCard.vue';
import { canManageAgents } from '../../lib/menuAccess';
import { attentionItems, type Operational } from '../../lib/overview';

// Pontos de atenção CALCULADOS dos dados reais da própria Visão geral (credenciais, AGENTs, coletas, retenção). Não são os
// "alertas" do mockup: ainda não existe mecanismo de alertas no SERVER. O que não pôde ser lido é dito, nunca omitido.
const props = defineProps<{ operational: Operational | null; scopeKind: 'organization' | 'all' | 'none'; organizationId: string | null; nowSeconds: number }>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId ?? '')}`);
const page = usePage<{ shell?: { capabilities?: string[] | null } }>();
const items = computed(() => (props.operational ? attentionItems(props.operational, props.nowSeconds, base.value, canManageAgents(page.props.shell?.capabilities)) : []));
const sources = computed(() => {
  const op = props.operational;
  return op ? [op.jobs, op.agents, op.credentials, op.retention] : [];
});
const readable = computed(() => sources.value.filter((source) => source?.state === 'ready').length);
const unreadable = computed(() => sources.value.filter((source) => source?.state === 'unavailable').length);
const TONE_DOT: Record<string, string> = { err: 'var(--err)', warn: 'var(--warn)', info: 'var(--info)', ok: 'var(--ok)' };
</script>

<template>
  <OverviewCard title="Pontos de atenção" flush>
    <template #aside><span class="ov-aside">calculados</span></template>
    <div v-if="scopeKind !== 'organization'" class="ov-empty"><span>Escolha uma organização na barra superior para ver os pontos de atenção.</span></div>
    <div v-else-if="operational?.state === 'not_loaded'" class="ov-empty"><span>Não carregado. Use “Carregar dados detalhados” no alto da página.</span></div>
    <div v-else-if="readable === 0" class="ov-empty" role="alert"><strong>Não foi possível calcular</strong><span>Nenhuma das fontes (coletas, AGENTs, credenciais, retenção) pôde ser lida.</span></div>
    <template v-else>
      <ul v-if="items.length" class="v4-attention" aria-label="Pontos de atenção">
        <li v-for="item in items" :key="item.key">
          <i class="v4-dot" :style="{ background: TONE_DOT[item.tone] }" aria-hidden="true"></i>
          <span class="v4-attention-copy">
            <Link v-if="item.href" class="strong" :href="item.href">{{ item.title }}</Link><span v-else class="strong">{{ item.title }}</span>
            <span class="v4-sub">{{ item.detail }}</span>
          </span>
        </li>
      </ul>
      <div v-else class="ov-empty"><strong>Nada a apontar agora</strong><span>Nenhuma credencial vencendo, AGENT sem contato ou coleta com falha nas fontes que puderam ser lidas.</span></div>
      <p v-if="unreadable > 0 || sources.some((s) => s?.state === 'forbidden')" class="ov-footnote v4-pad">
        <template v-if="unreadable > 0">{{ unreadable }} {{ unreadable === 1 ? 'fonte não respondeu' : 'fontes não responderam' }}. </template>
        <template v-if="sources.some((s) => s?.state === 'forbidden')">Algumas fontes exigem papel de administrador e não aparecem para a sua conta.</template>
      </p>
    </template>
  </OverviewCard>
</template>

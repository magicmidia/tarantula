<script setup lang="ts">
import { router, usePage } from '@inertiajs/vue3';
import { computed } from 'vue';
import { permissionLabel, type RoleCatalog } from '../lib/accessCatalog';
import { GRANT_STATES, scopeSummary, type Grant } from '../lib/accessGrants';
import { formatUnix } from '../lib/accessTime';
import StatusPill from './StatusPill.vue';

// "O que posso fazer?" (GET /auth/me/grants): as permissões de operação da própria conta, entre organizações. Só leitura;
// o SERVER só lista as que ainda valem ou valerão.
defineProps<{
  grants: { state: 'ready' | 'forbidden' | 'unavailable' | 'blocked'; data: Grant[]; more: boolean };
  roles: RoleCatalog;
}>();
const shell = computed(() => usePage<{ shell?: { organizations: { id: string; name: string }[] | null } }>().props.shell ?? null);
const organizationName = (id: string) => shell.value?.organizations?.find((organization) => organization.id === id)?.name ?? id;
</script>

<template>
  <section class="panel" aria-labelledby="own-grants-title">
    <div><h2 id="own-grants-title" class="panel-title">Minhas permissões de operação</h2><p class="panel-desc">O que o seu papel de operador permite além da consulta e da edição de ativos: cada permissão tem escopo e validade.</p></div>
    <div v-if="grants.state === 'unavailable'" class="state state-error" role="alert">
      <strong>Não foi possível consultar as suas permissões.</strong>
      <span>A lista não está atualizada. Tente novamente.</span>
      <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
    </div>
    <div v-else-if="grants.state === 'forbidden'" class="state" role="status"><strong>Sem permissão para ver esta lista</strong></div>
    <div v-else-if="grants.data.length === 0" class="state">
      <strong>Nenhuma permissão de operação ativa ou agendada</strong>
      <span>Um administrador da organização pode conceder permissões de coleta, descoberta, terminal e mudanças ao operador.</span>
    </div>
    <ul v-else class="sub-list" aria-label="Minhas permissões de operação">
      <li v-for="grant in grants.data" :key="grant.id" class="sub-row">
        <div class="sub-copy">
          <div class="sub-name">{{ permissionLabel(roles.data, grant.capability) }}</div>
          <p class="panel-desc">{{ organizationName(grant.organization_id) }} · {{ scopeSummary(grant.scope) }} · {{ grant.state === 'scheduled' ? `a partir de ${formatUnix(grant.valid_from_unix_seconds)} até` : 'até' }} {{ formatUnix(grant.valid_until_unix_seconds) }}</p>
        </div>
        <StatusPill :tone="GRANT_STATES[grant.state].tone" :label="GRANT_STATES[grant.state].label" />
      </li>
    </ul>
    <p v-if="grants.more" class="field-hint">Mostrando as primeiras permissões; há outras que esta tela ainda não lista.</p>
  </section>
</template>

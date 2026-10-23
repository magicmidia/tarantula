<script setup lang="ts">
import AppLayout from '../../Components/AppLayout.vue';
import StatusPill from '../../Components/StatusPill.vue';
import W2AssetDeleteDialog from '../../Components/W2AssetDeleteDialog.vue';
import W2AssetFormDialog from '../../Components/W2AssetFormDialog.vue';
import { computed, nextTick, ref } from 'vue';
import { Link, router } from '@inertiajs/vue3';
import { ASSET_ADMIN_STATUS, ASSET_OBSERVED_STATUS, statusLabel } from '../../lib/labels';
import type { Asset, Site } from '../../lib/assetForm';

type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
const props = defineProps<{
  user: User | null; organizationId: string; asset: Asset | null; sites: Site[]; sitesTruncated: boolean;
  serverState: 'ready' | 'unavailable'; success?: string | null;
}>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/assets`);
const formOpen = ref(false);
const staleNotice = ref<string | null>(null);
const deleting = ref(false);
const empty = '—';

type Row = { label: string; value: string | null; mono?: boolean };
const groups = computed<{ title: string; rows: Row[] }[]>(() => {
  const a = props.asset;
  if (!a) return [];
  return [
    { title: 'Identificação', rows: [
      { label: 'Hostname', value: a.hostname, mono: true }, { label: 'Nome de exibição', value: a.display_name },
      { label: 'IP de gerenciamento', value: a.management_ip, mono: true }, { label: 'Número de série', value: a.serial_number, mono: true },
    ] },
    { title: 'Plataforma', rows: [
      { label: 'Fabricante', value: a.vendor }, { label: 'Modelo', value: a.model },
      { label: 'Plataforma', value: a.platform }, { label: 'Versão de sistema', value: a.os_version },
    ] },
    { title: 'Classificação', rows: [
      { label: 'Site', value: a.site }, { label: 'Rack', value: a.rack }, { label: 'Tenant', value: a.tenant },
      { label: 'Função', value: a.asset_role }, { label: 'Ambiente', value: a.environment }, { label: 'Criticidade', value: a.criticality },
    ] },
  ];
});
const customFields = computed(() => (props.asset && !Array.isArray(props.asset.custom_fields) ? JSON.stringify(props.asset.custom_fields, null, 2) : '{}'));
const hasCustomFields = computed(() => customFields.value !== '{}');

// 412: recarrega o registro e reabre o diálogo com a revisão atual.
function reloadStale(message: string) {
  router.reload({
    only: ['asset'],
    onSuccess: () => {
      formOpen.value = false;
      nextTick(() => { staleNotice.value = message; formOpen.value = true; });
    },
  });
}
function editFromDelete() { deleting.value = false; staleNotice.value = null; formOpen.value = true; }
</script>

<template>
  <AppLayout title="Dispositivo" :subtitle="asset?.hostname" :user="user" :server-state="serverState">
    <div class="screen" data-screen-label="Dispositivo">
      <div class="toolbar">
        <Link class="page-btn" :href="base">‹ Dispositivos</Link>
        <span class="spacer"></span>
        <template v-if="asset">
          <button class="ui-btn ui-btn-outline" type="button" @click="staleNotice = null; formOpen = true">Editar dispositivo</button>
          <button class="ui-btn ui-btn-outline ui-btn-danger" type="button" @click="deleting = true">Excluir dispositivo</button>
        </template>
      </div>

      <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>

      <div v-if="!asset" class="list-card">
        <div class="state state-error" role="alert">
          <strong>Não foi possível consultar o SERVER.</strong>
          <span>Os dados do dispositivo não estão atualizados. Nenhuma alteração foi declarada como concluída.</span>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
        </div>
      </div>

      <template v-else>
        <section class="panel" aria-labelledby="asset-title">
          <div class="panel-head">
            <div>
              <h2 id="asset-title" class="panel-title mono">{{ asset.hostname }}</h2>
              <p class="panel-desc">Revisão {{ asset.revision }} · leitura direta do SERVER.</p>
            </div>
            <div class="w2-pills">
              <StatusPill v-bind="statusLabel(ASSET_ADMIN_STATUS, asset.status)" />
              <StatusPill v-bind="statusLabel(ASSET_OBSERVED_STATUS, asset.observed_status)" />
            </div>
          </div>
          <div class="w2-groups">
            <section v-for="group in groups" :key="group.title" :aria-label="group.title">
              <h3 class="section-title">{{ group.title }}</h3>
              <dl class="w2-dl">
                <div v-for="row in group.rows" :key="row.label">
                  <dt>{{ row.label }}</dt>
                  <dd :class="{ mono: row.mono }">{{ row.value || empty }}</dd>
                </div>
              </dl>
            </section>
            <section aria-label="Tags">
              <h3 class="section-title">Tags</h3>
              <ul v-if="asset.tags.length" class="w2-tags"><li v-for="tag in asset.tags" :key="tag" class="pill-role">{{ tag }}</li></ul>
              <p v-else class="panel-desc">Sem tags.</p>
            </section>
            <section v-if="hasCustomFields" aria-label="Campos adicionais">
              <h3 class="section-title">Campos adicionais</h3>
              <pre class="w2-json mono" tabindex="0">{{ customFields }}</pre>
            </section>
          </div>
        </section>
      </template>
    </div>

    <W2AssetFormDialog v-if="formOpen && asset" :organization-id="organizationId" :asset="asset" :sites="sites" :sites-truncated="sitesTruncated" :notice="staleNotice" @close="formOpen = false; staleNotice = null" @stale="reloadStale" />
    <W2AssetDeleteDialog v-if="deleting && asset" :organization-id="organizationId" :asset="asset" @close="deleting = false" @edit="editFromDelete" />
  </AppLayout>
</template>

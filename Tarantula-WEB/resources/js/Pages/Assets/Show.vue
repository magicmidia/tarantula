<script setup lang="ts">
import AppLayout from '../../Components/AppLayout.vue';
import StatusPill from '../../Components/StatusPill.vue';
import W2AssetDeleteDialog from '../../Components/W2AssetDeleteDialog.vue';
import W2AssetFormDialog from '../../Components/W2AssetFormDialog.vue';
import AssetConfigTab from '../../Components/Assets/AssetConfigTab.vue';
import AssetHistoryTab from '../../Components/Assets/AssetHistoryTab.vue';
import AssetInfoTab from '../../Components/Assets/AssetInfoTab.vue';
import AssetInterfacesTab from '../../Components/Assets/AssetInterfacesTab.vue';
import AssetCollectTab from '../../Components/Assets/AssetCollectTab.vue';
import AssetNeighborsPanel from '../../Components/AssetNeighborsPanel.vue';
import AssetComplianceTab from '../../Components/Assets/AssetComplianceTab.vue';
import AssetSecurityTab from '../../Components/Assets/AssetSecurityTab.vue';
import AssetTerminalTab from '../../Components/Assets/AssetTerminalTab.vue';
import DiffTab from '../../Components/DiffTab.vue';
import { computed, nextTick, onBeforeUnmount, ref } from 'vue';
import { Link, router } from '@inertiajs/vue3';
import { ASSET_ADMIN_STATUS, ASSET_OBSERVED_STATUS, statusLabel } from '../../lib/labels';
import type { Asset, Site } from '../../lib/assetForm';
import type { DiffProp } from '../../lib/diffView';
import type { ComplianceProp } from '../../lib/compliance';
import type { Operations } from '../../lib/operations';
import type { TerminalProp } from '../../lib/terminal/view';
import { TABS, tabQuery, type AssetFact, type ConfigState, type ConfigVersion, type Content, type Panel, type TabKey, type View } from '../../lib/configView';

type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
const props = defineProps<{
  user: User | null; organizationId: string; asset: Asset | null; sites: Site[]; sitesTruncated: boolean;
  serverState: 'ready' | 'unavailable'; success?: string | null;
  // 03-T20: abas de configuração. Só a aba aberta traz dados; as demais chegam nulas.
  tab: TabKey; isAdministrator: boolean; view: View | null; configuration: Panel<ConfigState | null> | null; versions: Panel<ConfigVersion[]> | null;
  content: Content | null; facts: Panel<AssetFact[]> | null; diff: DiffProp;
  // 03-T20/T21: Coleta e Segurança (só a aba aberta traz dados).
  operations: Operations | null;
  // 04-T13: aba Conformidade (só a aba aberta traz dados).
  compliance: ComplianceProp | null;
  // A2: o que a aba Histórico precisa para oferecer "Restaurar esta versão" (dica de interface; o SERVER decide na prévia e na confirmação).
  restoreAccess: { apply: boolean; manage: boolean } | null;
  // 05-T9: aba Terminal (só a aba aberta traz dados).
  terminal: TerminalProp | null;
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
      { label: 'IP de gerenciamento', value: a.management_ip, mono: true }, { label: 'Porta de gerenciamento', value: a.management_port != null ? String(a.management_port) : null, mono: true }, { label: 'Número de série', value: a.serial_number, mono: true },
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

// Aba = visita Inertia (`?tab=`): o SERVER lê só o que a aba mostra e a URL fica compartilhável. A troca é anunciada como
// "carregando" no painel (aria-busy) e o foco permanece na aba.
const loading = ref(false);
const assetUrl = computed(() => `${base.value}/${encodeURIComponent(props.asset?.id ?? '')}`);
function openTab(key: TabKey) {
  if (key === props.tab || loading.value) return;
  router.get(assetUrl.value, tabQuery(key), {
    preserveScroll: true, preserveState: true,
    onStart: () => { loading.value = true; }, onFinish: () => { loading.value = false; },
  });
}
// Padrão WAI-ARIA de abas com ativação manual: setas movem o foco, Enter/Espaço (o clique do botão) abrem.
function onTabKey(event: KeyboardEvent) {
  const keys = ['ArrowLeft', 'ArrowRight', 'Home', 'End'];
  if (!keys.includes(event.key)) return;
  const tabs = [...(event.currentTarget as HTMLElement).querySelectorAll<HTMLButtonElement>('[role="tab"]')];
  const at = tabs.indexOf(document.activeElement as HTMLButtonElement);
  const next = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : (at + (event.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length;
  event.preventDefault();
  tabs[next]?.focus();
}
onBeforeUnmount(() => { loading.value = false; });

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
              <p class="panel-desc">{{ asset.display_name && asset.display_name !== asset.hostname ? `${asset.display_name} · ` : '' }}Revisão {{ asset.revision }} · leitura direta do SERVER.</p>
            </div>
            <div class="w2-pills">
              <StatusPill v-bind="statusLabel(ASSET_ADMIN_STATUS, asset.status)" />
              <StatusPill v-bind="statusLabel(ASSET_OBSERVED_STATUS, asset.observed_status)" />
            </div>
          </div>
        </section>

        <div class="w4-tabs" role="tablist" aria-label="Seções do dispositivo" @keydown="onTabKey">
          <button v-for="t in TABS" :id="`w4-tab-${t.key}`" :key="t.key" class="w4-tab" type="button" role="tab" :aria-selected="tab === t.key"
            :aria-controls="'w4-panel'" :tabindex="tab === t.key ? 0 : -1" @click="openTab(t.key)">{{ t.label }}</button>
        </div>
        <span class="sr-only" role="status">{{ loading ? 'Carregando a seção…' : '' }}</span>

        <div id="w4-panel" class="w4-panel" role="tabpanel" :aria-labelledby="`w4-tab-${tab}`" :aria-busy="loading" tabindex="0">
          <section v-if="tab === 'cadastro'" class="panel" aria-label="Cadastro">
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
          <AssetComplianceTab v-else-if="tab === 'conformidade' && compliance" :organization-id="organizationId" :asset-id="asset.id" :hostname="asset.hostname" :compliance="compliance" />
          <AssetConfigTab v-else-if="tab === 'configuracao' && configuration && content && view" :organization-id="organizationId" :asset-id="asset.id" :hostname="asset.hostname"
            :configuration="configuration" :content="content" :view="view" :is-administrator="isAdministrator" />
          <AssetHistoryTab v-else-if="tab === 'historico' && versions && configuration && view" :organization-id="organizationId" :asset-id="asset.id" :versions="versions"
            :configuration="configuration" :view="view" :is-administrator="isAdministrator" :hostname="asset.hostname" :can-restore="restoreAccess?.apply === true" :can-resolve="restoreAccess?.manage === true" />
          <DiffTab v-else-if="tab === 'diff' && versions && view" :organization-id="organizationId" :asset-id="asset.id" :hostname="asset.hostname" :versions="versions" :diff="diff" :view="view" />
          <template v-else-if="tab === 'informacoes' && configuration && facts">
            <AssetInfoTab :observed-status="asset.observed_status" :configuration="configuration" :facts="facts" />
            <AssetNeighborsPanel :organization-id="organizationId" :asset-id="asset.id" :hostname="asset.hostname" :can-refresh="isAdministrator" />
          </template>
          <AssetInterfacesTab v-else-if="tab === 'interfaces' && configuration && facts" :configuration="configuration" :facts="facts" />
          <AssetCollectTab v-else-if="tab === 'coleta' && operations?.collect" :organization-id="organizationId" :asset-id="asset.id" :hostname="asset.hostname" :user-id="user?.id ?? null" :collect="operations.collect" />
          <AssetTerminalTab v-else-if="tab === 'terminal' && terminal" :organization-id="organizationId" :asset-id="asset.id" :hostname="asset.hostname" :management-ip="asset.management_ip" :terminal="terminal" :is-administrator="isAdministrator" :user-id="user?.id ?? null" />
          <AssetSecurityTab v-else-if="tab === 'seguranca' && operations?.security" :organization-id="organizationId" :asset-id="asset.id" :hostname="asset.hostname" :management-ip="asset.management_ip" :security="operations.security" />
        </div>
      </template>
    </div>

    <W2AssetFormDialog v-if="formOpen && asset" :organization-id="organizationId" :asset="asset" :sites="sites" :sites-truncated="sitesTruncated" :notice="staleNotice" @close="formOpen = false; staleNotice = null" @stale="reloadStale" />
    <W2AssetDeleteDialog v-if="deleting && asset" :organization-id="organizationId" :asset="asset" @close="deleting = false" @edit="editFromDelete" />
  </AppLayout>
</template>

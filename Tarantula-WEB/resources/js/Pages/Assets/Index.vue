<script setup lang="ts">
import AppLayout from '../../Components/AppLayout.vue';
import Dropdown from '../../Components/Dropdown.vue';
import StatusPill from '../../Components/StatusPill.vue';
import W2AssetDeleteDialog from '../../Components/W2AssetDeleteDialog.vue';
import W2AssetFormDialog from '../../Components/W2AssetFormDialog.vue';
import W3AssetImportDialog from '../../Components/W3AssetImportDialog.vue';
import { computed, nextTick, ref, watch } from 'vue';
import { Link, router, usePage } from '@inertiajs/vue3';
import { ASSET_ADMIN_STATUS, ASSET_OBSERVED_STATUS, statusLabel } from '../../lib/labels';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { formatUnix, type Asset, type Site } from '../../lib/assetForm';
import { useNavigating } from '../../lib/navigating';

type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
type Filters = { q: string; status: string; observed_status: string; tag: string; site_id: string; vendor: string; sort: string; deleted: string };
const props = defineProps<{
  user: User | null; organizationId: string; assets: Asset[]; nextCursor: string | null;
  serverState: 'ready' | 'unavailable'; success?: string | null;
  filters: Filters; filterError?: string | null;
  sites: Site[]; sitesTruncated: boolean; canViewDeleted: boolean; deletedForbidden: boolean;
  exportError?: string | null;
  importResult?: unknown; // só de uma exibição; quem o lê é o diálogo de importação (no onSuccess da visita)
}>();

const page = usePage<{ errors: Record<string, string> }>();
const loading = useNavigating();
const filters = ref({ ...props.filters });
watch(() => props.filters, (value) => { filters.value = { ...value }; }); // voltar/avançar no histórico traz outros filtros
const formOpen = ref(false);
const formAsset = ref<Asset | null>(null);
const staleNotice = ref<string | null>(null);
const deleteTarget = ref<Asset | null>(null);

const ADMIN_OPTIONS = Object.entries(ASSET_ADMIN_STATUS).map(([value, { label }]) => ({ value, label }));
const OBSERVED_OPTIONS = Object.entries(ASSET_OBSERVED_STATUS).map(([value, { label }]) => ({ value, label }));
const SORT_OPTIONS = [
  { value: '', label: 'Hostname (A–Z)' }, { value: '-hostname', label: 'Hostname (Z–A)' },
  { value: 'vendor', label: 'Fabricante (A–Z)' }, { value: '-vendor', label: 'Fabricante (Z–A)' },
  { value: 'status', label: 'Estado administrativo (A–Z)' }, { value: '-status', label: 'Estado administrativo (Z–A)' },
  { value: '-updated_at', label: 'Alterados mais recentemente' }, { value: 'updated_at', label: 'Alterados há mais tempo' },
];
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/assets`);
const sitesHref = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/sites`);
const onFirstPage = computed(() => !page.url.includes('cursor='));
const deletedView = computed(() => props.filters.deleted === 'only');
const siteName = (id: string) => props.sites.find((site) => site.id === id)?.name ?? id;
// Erro de uma operação sem diálogo (restaurar): o SERVER recusou ou não confirmou. Os diálogos mostram os próprios erros.
const restoreFailed = ref(false);
const pageError = computed(() => (restoreFailed.value ? page.props.errors?.asset : undefined));

function startCreate() { formAsset.value = null; staleNotice.value = null; formOpen.value = true; }
function startEdit(asset: Asset) { formAsset.value = asset; staleNotice.value = null; formOpen.value = true; }
function closeForm() { formOpen.value = false; formAsset.value = null; staleNotice.value = null; }

// 412: o ativo mudou desde a leitura. Recarrega a lista e reabre o diálogo com o registro atual (e a revisão atual).
function reloadStale(message: string) {
  const id = formAsset.value?.id;
  router.reload({
    only: ['assets'],
    onSuccess: () => {
      const fresh = props.assets.find((asset) => asset.id === id);
      closeForm();
      if (fresh) nextTick(() => { formAsset.value = fresh; staleNotice.value = message; formOpen.value = true; });
    },
  });
}
function editFromDelete(asset: Asset) { deleteTarget.value = null; startEdit(asset); }

async function restore(asset: Asset) {
  const scope = `asset-restore:${asset.id}`;
  const data = { revision: asset.revision, idempotency_key: await idempotencyKey(scope, { revision: asset.revision }) };
  router.post(`${base.value}/${encodeURIComponent(asset.id)}/restore`, data, {
    preserveScroll: true,
    onStart: () => { restoreFailed.value = false; },
    onSuccess: () => forgetIdempotencyKey(scope),
    onError: () => { restoreFailed.value = true; },
  });
}

function applyFilters() {
  const query = Object.fromEntries(Object.entries(filters.value).filter(([, value]) => value !== ''));
  router.get(base.value, query, { preserveState: true, preserveScroll: true, replace: true });
}
function setFilter(key: keyof Filters, value: string) { filters.value[key] = value; applyFilters(); }
function clearFilters() { filters.value = { q: '', status: '', observed_status: '', tag: '', site_id: '', vendor: '', sort: filters.value.sort, deleted: filters.value.deleted }; applyFilters(); }

// Filtros ativos como etiquetas removíveis (a busca textual e os chips de estado observado têm controle próprio).
const activeFilters = computed(() => [
  props.filters.status && { key: 'status' as const, text: `Estado: ${statusLabel(ASSET_ADMIN_STATUS, props.filters.status).label}` },
  props.filters.site_id && { key: 'site_id' as const, text: `Site: ${siteName(props.filters.site_id)}` },
  props.filters.tag && { key: 'tag' as const, text: `Tag: ${props.filters.tag}` },
  props.filters.vendor && { key: 'vendor' as const, text: `Fabricante: ${props.filters.vendor}` },
].filter((item): item is { key: 'status' | 'site_id' | 'tag' | 'vendor'; text: string } => Boolean(item)));
const filtered = computed(() => Boolean(props.filters.q || props.filters.status || props.filters.observed_status || props.filters.tag || props.filters.site_id || props.filters.vendor));

// W3: a exportação leva os filtros ativos (os da lista, menos ordem e “excluídos”, que o SERVER recusa na exportação).
const importOpen = ref(false);
const exportHref = computed(() => {
  const query = new URLSearchParams();
  for (const key of ['q', 'status', 'observed_status', 'tag', 'site_id', 'vendor'] as const) if (props.filters[key]) query.set(key, props.filters[key]);
  const text = query.toString();
  return `${base.value}/export${text ? `?${text}` : ''}`;
});

function pageUrl(cursor?: string): string {
  const query = new URLSearchParams();
  if (cursor) query.set('cursor', cursor);
  for (const [key, value] of Object.entries(props.filters)) if (value) query.set(key, value);
  const text = query.toString();
  return text ? `${base.value}?${text}` : base.value;
}
</script>

<template>
  <AppLayout title="Dispositivos" :user="user" :server-state="serverState">
    <div class="screen" data-screen-label="Dispositivos">
      <form class="toolbar" role="search" @submit.prevent="applyFilters">
        <label class="search">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg>
          <span class="sr-only">Buscar dispositivo</span>
          <input v-model="filters.q" type="search" maxlength="128" placeholder="Buscar por hostname, IP, fabricante, modelo ou site">
        </label>
        <button v-for="item in activeFilters" :key="item.key" class="ui-btn ui-btn-acc" type="button" @click="setFilter(item.key, '')">
          {{ item.text }}
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18" /></svg>
          <span class="sr-only">Remover este filtro</span>
        </button>
        <Dropdown label="Adicionar filtro" trigger-class="ui-btn ui-btn-dashed" align="left">
          <template #trigger><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Filtro</template>
          <div class="popover-field">
            <label for="asset-admin-status">Estado administrativo</label>
            <span class="ui-select"><select id="asset-admin-status" v-model="filters.status" class="ui-input" @change="applyFilters"><option value="">Todos</option><option v-for="option in ADMIN_OPTIONS" :key="option.value" :value="option.value">{{ option.label }}</option></select></span>
          </div>
          <div class="popover-field">
            <label for="asset-filter-site">Site</label>
            <span class="ui-select"><select id="asset-filter-site" v-model="filters.site_id" class="ui-input" @change="applyFilters"><option value="">Todos</option><option v-for="site in sites" :key="site.id" :value="site.id">{{ site.name }}</option></select></span>
          </div>
          <div class="popover-field">
            <label for="asset-filter-tag">Tag (exata)</label>
            <input id="asset-filter-tag" v-model="filters.tag" class="ui-input" maxlength="64" @keydown.enter.prevent="applyFilters">
          </div>
          <div class="popover-field">
            <label for="asset-filter-vendor">Fabricante</label>
            <input id="asset-filter-vendor" v-model="filters.vendor" class="ui-input" maxlength="160" @keydown.enter.prevent="applyFilters">
          </div>
          <div class="popover-field"><button class="ui-btn ui-btn-primary" type="button" @click="applyFilters">Aplicar filtros</button></div>
        </Dropdown>
        <label class="w2-sort">
          <span class="sr-only">Ordenar por</span>
          <span class="ui-select"><select v-model="filters.sort" class="ui-input" aria-label="Ordenar por" @change="applyFilters"><option v-for="option in SORT_OPTIONS" :key="option.value" :value="option.value">{{ option.label }}</option></select></span>
        </label>
        <span class="spacer"></span>
        <!-- W3: exportar e importar CSV num só menu, para a barra manter a altura do mockup -->
        <Dropdown v-if="serverState === 'ready' && !deletedView" label="Importar ou exportar CSV" trigger-class="ui-btn ui-btn-outline" menu>
          <template #trigger><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 4v11M8 11l4 4 4-4M5 20h14" /></svg>CSV</template>
          <template #default="{ close }">
            <a class="menu-item" role="menuitem" :href="exportHref" title="Baixa os dispositivos com os filtros atuais" @click="close(false)">Exportar CSV</a>
            <button class="menu-item" type="button" role="menuitem" @click="close(); importOpen = true">Importar CSV…</button>
          </template>
        </Dropdown>
        <button v-if="serverState === 'ready' && !deletedView" class="ui-btn ui-btn-primary" type="button" @click="startCreate">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Novo
        </button>
        <button class="sr-only" type="submit">Buscar</button>
      </form>

      <div v-if="serverState === 'ready'" class="chips" role="group" aria-label="Filtrar por visão e estado observado">
        <template v-if="canViewDeleted">
          <button class="chip" type="button" :aria-pressed="!deletedView" @click="setFilter('deleted', '')">Em uso</button>
          <button class="chip" type="button" :aria-pressed="deletedView" @click="setFilter('deleted', 'only')">Excluídos</button>
          <span class="w2-chip-sep" aria-hidden="true"></span>
        </template>
        <template v-if="!deletedView">
          <button class="chip" type="button" :aria-pressed="filters.observed_status === ''" @click="setFilter('observed_status', '')">Todos</button>
          <button v-for="option in OBSERVED_OPTIONS" :key="option.value" class="chip" type="button" :aria-pressed="filters.observed_status === option.value" @click="setFilter('observed_status', option.value)">{{ option.label }}</button>
        </template>
      </div>

      <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
      <p v-if="filterError" class="notice" data-tone="err" role="alert">{{ filterError }}</p>
      <p v-if="pageError" class="notice" data-tone="err" role="alert">{{ pageError }}</p>
      <p v-if="exportError" class="notice" data-tone="err" role="alert">{{ exportError }}</p>
      <p v-if="serverState === 'ready' && !deletedView && sites.length === 0" class="notice" data-tone="warn" role="status">
        Esta organização ainda não tem sites. <Link :href="sitesHref">Crie um site em Configurações → Sites</Link> para classificar os dispositivos por local.
      </p>

      <div class="list-card" :aria-busy="loading">
        <div v-if="serverState === 'unavailable'" class="state state-error" role="alert">
          <strong>Não foi possível consultar o SERVER.</strong>
          <span>O inventário não está atualizado. Nenhuma alteração foi declarada como concluída.</span>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
        </div>
        <div v-else-if="deletedForbidden" class="state" role="alert">
          <strong>Sem permissão para ver os dispositivos excluídos</strong>
          <span>Só administradores da organização consultam e restauram dispositivos excluídos.</span>
          <Link class="ui-btn ui-btn-outline" :href="base">Voltar aos dispositivos</Link>
        </div>
        <div v-else-if="assets.length === 0" class="state">
          <strong>{{ deletedView ? 'Nenhum dispositivo excluído' : filtered ? 'Nenhum dispositivo corresponde aos filtros' : 'Nenhum dispositivo nesta organização' }}</strong>
          <span>{{ deletedView ? 'Os dispositivos excluídos aparecem aqui enquanto o SERVER os retém, e podem ser restaurados.' : filtered ? 'Ajuste a busca ou remova filtros para ver outros dispositivos.' : 'Cadastre um dispositivo com “Novo”. O SERVER mantém a fonte canônica do inventário.' }}</span>
          <button v-if="filtered" class="ui-btn ui-btn-outline" type="button" @click="clearFilters">Limpar filtros</button>
        </div>
        <template v-else>
          <div class="grid-table asset-grid" role="table" aria-label="Dispositivos">
            <div class="row row-head" role="row">
              <span class="c-device" role="columnheader">Dispositivo</span><span class="c-ip" role="columnheader">Endereço IP</span><span class="c-vendor" role="columnheader">Fabricante</span><span class="c-model" role="columnheader">Modelo</span><span class="c-site" role="columnheader">Site</span><span class="c-adm" role="columnheader">Estado administrativo</span><span class="c-obs" role="columnheader">{{ deletedView ? 'Excluído em' : 'Estado observado' }}</span><span class="c-menu" role="columnheader"><span class="sr-only">Ações</span></span>
            </div>
            <div v-for="asset in assets" :key="asset.id" class="row" role="row">
              <span class="c-device device" role="cell">
                <span class="device-icon" aria-hidden="true"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M3 4h18v7H3zM3 13h18v7H3z" /></svg></span>
                <span class="device-copy">
                  <Link v-if="!deletedView" class="device-host w2-hostlink" :href="`${base}/${encodeURIComponent(asset.id)}`">{{ asset.hostname }}</Link>
                  <span v-else class="device-host">{{ asset.hostname }}</span>
                  <span class="device-sub only-desktop">{{ asset.display_name && asset.display_name !== asset.hostname ? asset.display_name : ' ' }}</span>
                  <span class="device-sub only-mobile">{{ [asset.vendor, asset.model].filter(Boolean).join(' ') || 'Sem modelo' }} · <span class="mono">{{ asset.management_ip || 'sem IP' }}</span></span>
                </span>
              </span>
              <span class="c-ip mono" role="cell">{{ asset.management_ip || '—' }}</span>
              <span class="c-vendor" role="cell">{{ asset.vendor || '—' }}</span>
              <span class="c-model" role="cell">{{ asset.model || '—' }}</span>
              <span class="c-site" role="cell">{{ asset.site || '—' }}</span>
              <span class="c-adm" role="cell"><StatusPill v-bind="statusLabel(ASSET_ADMIN_STATUS, asset.status)" /></span>
              <span class="c-obs" role="cell">
                <template v-if="deletedView">{{ asset.deleted_at_unix_seconds ? formatUnix(asset.deleted_at_unix_seconds) : '—' }}</template>
                <StatusPill v-else v-bind="statusLabel(ASSET_OBSERVED_STATUS, asset.observed_status)" />
              </span>
              <span class="c-menu" role="cell">
                <Dropdown :label="`Ações de ${asset.hostname}`" menu>
                  <template #default="{ close }">
                    <button v-if="deletedView" class="menu-item" type="button" role="menuitem" @click="close(); restore(asset)">Restaurar dispositivo</button>
                    <template v-else>
                      <Link class="menu-item" role="menuitem" :href="`${base}/${encodeURIComponent(asset.id)}`">Ver detalhes</Link>
                      <button class="menu-item" type="button" role="menuitem" @click="close(); startEdit(asset)">Editar dispositivo</button>
                      <button class="menu-item" type="button" role="menuitem" data-danger @click="close(); deleteTarget = asset">Excluir dispositivo</button>
                    </template>
                  </template>
                </Dropdown>
              </span>
            </div>
          </div>
          <div class="list-foot">
            <span>{{ assets.length }} {{ assets.length === 1 ? 'dispositivo' : 'dispositivos' }} nesta página</span>
            <nav class="foot-actions" aria-label="Paginação de dispositivos">
              <Link v-if="!onFirstPage" class="page-btn" :href="pageUrl()">‹ Início</Link>
              <Link v-if="nextCursor" class="page-btn" :href="pageUrl(nextCursor)">Próxima página ›</Link>
            </nav>
          </div>
        </template>
      </div>
    </div>

    <W2AssetFormDialog v-if="formOpen" :organization-id="organizationId" :asset="formAsset" :sites="sites" :sites-truncated="sitesTruncated" :notice="staleNotice" @close="closeForm" @stale="reloadStale" />
    <W3AssetImportDialog v-if="importOpen" :organization-id="organizationId" @close="importOpen = false" />
    <W2AssetDeleteDialog v-if="deleteTarget":organization-id="organizationId" :asset="deleteTarget" @close="deleteTarget = null" @edit="deleteTarget && editFromDelete(deleteTarget)" />
  </AppLayout>
</template>

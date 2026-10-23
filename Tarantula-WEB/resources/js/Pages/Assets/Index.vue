<script setup lang="ts">
import AppLayout from '../../Components/AppLayout.vue';
import Dropdown from '../../Components/Dropdown.vue';
import FieldError from '../../Components/FieldError.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { computed, ref } from 'vue';
import { Link, router, useForm, usePage } from '@inertiajs/vue3';
import { ASSET_ADMIN_STATUS, ASSET_OBSERVED_STATUS, statusLabel } from '../../lib/labels';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { useNavigating } from '../../lib/navigating';

type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
type Asset = {
  id: string; hostname: string; display_name: string; management_ip: string | null; vendor: string | null;
  platform: string | null; model: string | null; serial_number: string | null; os_version: string | null;
  site: string | null; rack: string | null; tenant: string | null; asset_role: string | null;
  environment: string | null; criticality: string | null; status: string; observed_status: string; tags: string[];
  custom_fields: Record<string, unknown>; revision: number;
};
const props = defineProps<{
  user: User | null; organizationId: string; assets: Asset[]; nextCursor: string | null;
  serverState: 'ready' | 'unavailable'; success?: string | null;
  filters: { q: string; status: string; observed_status: string }; filterError?: string | null;
}>();

const formOpen = ref(false);
const editingId = ref<string | null>(null);
const loading = useNavigating();
const form = useForm({
  hostname: '', display_name: '', management_ip: '', vendor: '', platform: '', model: '',
  serial_number: '', os_version: '', site: '', rack: '', tenant: '', asset_role: '',
  environment: '', criticality: '', status: 'planned', tags: '', custom_fields: '{}',
  revision: 1, idempotency_key: window.crypto.randomUUID() as string,
});
const errors = computed(() => form.errors as Record<string, string>);
// Erros de itens da lista chegam como `tags.0`, `tags.1`...: mostra o primeiro junto ao campo.
const tagsError = computed(() => errors.value.tags ?? Object.entries(errors.value).find(([key]) => key.startsWith('tags.'))?.[1]);
const filters = ref({ ...props.filters });
const fields = [
  ['hostname', 'Hostname', true], ['management_ip', 'IP de gerenciamento', false],
  ['display_name', 'Nome de exibição', false], ['vendor', 'Fabricante', false],
  ['model', 'Modelo', false], ['platform', 'Plataforma', false], ['site', 'Site', false],
  ['serial_number', 'Número de série', false], ['os_version', 'Versão de sistema', false], ['rack', 'Rack', false],
  ['tenant', 'Tenant', false], ['asset_role', 'Função', false], ['environment', 'Ambiente', false],
  ['criticality', 'Criticidade', false],
] as const;
const MONO_FIELDS = ['hostname', 'management_ip', 'serial_number'];
const ADMIN_OPTIONS = Object.entries(ASSET_ADMIN_STATUS).map(([value, { label }]) => ({ value, label }));
const OBSERVED_OPTIONS = Object.entries(ASSET_OBSERVED_STATUS).map(([value, { label }]) => ({ value, label }));
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/assets`);
const page = usePage();
const onFirstPage = computed(() => !page.url.includes('cursor='));

function startCreate() {
  editingId.value = null;
  form.reset();
  form.clearErrors();
  form.idempotency_key = window.crypto.randomUUID();
  formOpen.value = true;
}
function startEdit(asset: Asset) {
  editingId.value = asset.id;
  form.clearErrors();
  for (const [key] of fields) form[key] = String(asset[key] ?? '');
  form.status = asset.status;
  form.tags = asset.tags.join(', ');
  // O PHP devolve {} vazio como [] (array); o formulário exige objeto JSON.
  form.custom_fields = Array.isArray(asset.custom_fields) ? '{}' : JSON.stringify(asset.custom_fields, null, 2);
  form.revision = asset.revision;
  form.idempotency_key = window.crypto.randomUUID();
  formOpen.value = true;
}
function closeForm() { formOpen.value = false; editingId.value = null; form.clearErrors(); }
async function submitAsset() {
  let customFields: unknown;
  try { customFields = JSON.parse(form.custom_fields || '{}'); }
  catch { form.setError('custom_fields', 'Informe um objeto JSON válido.'); return; }
  if (customFields === null || Array.isArray(customFields) || typeof customFields !== 'object') {
    form.setError('custom_fields', 'Os campos adicionais devem ser um objeto JSON.'); return;
  }
  const payload = {
    ...form.data(),
    tags: form.tags.split(',').map((tag) => tag.trim()).filter(Boolean),
    custom_fields: customFields,
  };
  // Chave derivada do conteúdo (e da revisão, na edição): repetir após resultado incerto reaproveita; alterar gera outra.
  const scope = `asset:${editingId.value ?? 'new'}`;
  const { idempotency_key: _key, ...content } = payload;
  payload.idempotency_key = await idempotencyKey(scope, content);
  const options = { preserveScroll: true, onSuccess: () => {
    forgetIdempotencyKey(scope);
    formOpen.value = false; editingId.value = null; form.reset(); form.idempotency_key = window.crypto.randomUUID();
  }, onError: (problems: Record<string, string>) => { if (problems.revision) reloadStaleAsset(problems.revision); } };
  if (editingId.value) form.transform(() => payload).patch(`${base.value}/${encodeURIComponent(editingId.value)}`, options);
  else form.transform(() => payload).post(base.value, options);
}

// 412: o ativo mudou desde a leitura. Recarrega a lista e reabre o diálogo com o registro atual (e a revisão atual).
function reloadStaleAsset(message: string) {
  const id = editingId.value;
  router.reload({
    only: ['assets'],
    onSuccess: () => {
      const fresh = props.assets.find((asset) => asset.id === id);
      if (!fresh) { closeForm(); return; }
      startEdit(fresh);
      form.setError('revision', message);
    },
  });
}

function applyFilters() {
  const query = Object.fromEntries(Object.entries(filters.value).filter(([, value]) => value !== ''));
  router.get(base.value, query, { preserveState: true, preserveScroll: true, replace: true });
}
function setObserved(value: string) { filters.value.observed_status = value; applyFilters(); }
function clearAdminStatus() { filters.value.status = ''; applyFilters(); }
const nextPageUrl = computed(() => {
  const query = new URLSearchParams({ cursor: props.nextCursor || '' });
  for (const [key, value] of Object.entries(props.filters)) if (value) query.set(key, value);
  return `${base.value}?${query.toString()}`;
});
const filtered = computed(() => Boolean(props.filters.q || props.filters.status || props.filters.observed_status));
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
        <button v-if="filters.status" class="ui-btn ui-btn-acc" type="button" @click="clearAdminStatus">
          Estado: {{ statusLabel(ASSET_ADMIN_STATUS, filters.status).label }}
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18" /></svg>
          <span class="sr-only">Remover filtro de estado administrativo</span>
        </button>
        <Dropdown label="Adicionar filtro" trigger-class="ui-btn ui-btn-dashed" align="left">
          <template #trigger><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Filtro</template>
          <div class="popover-field">
            <label for="asset-admin-status">Estado administrativo</label>
            <span class="ui-select"><select id="asset-admin-status" v-model="filters.status" class="ui-input" @change="applyFilters"><option value="">Todos</option><option v-for="option in ADMIN_OPTIONS" :key="option.value" :value="option.value">{{ option.label }}</option></select></span>
          </div>
        </Dropdown>
        <span class="spacer"></span>
        <button v-if="serverState === 'ready'" class="ui-btn ui-btn-primary" type="button" @click="startCreate">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Novo
        </button>
        <button class="sr-only" type="submit">Buscar</button>
      </form>

      <div v-if="serverState === 'ready'" class="chips" role="group" aria-label="Filtrar por estado observado">
        <button class="chip" type="button" :aria-pressed="filters.observed_status === ''" @click="setObserved('')">Todos</button>
        <button v-for="option in OBSERVED_OPTIONS" :key="option.value" class="chip" type="button" :aria-pressed="filters.observed_status === option.value" @click="setObserved(option.value)">{{ option.label }}</button>
      </div>

      <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
      <p v-if="filterError" class="notice" data-tone="err" role="alert">{{ filterError }}</p>

      <div class="list-card" :aria-busy="loading">
        <div v-if="serverState === 'unavailable'" class="state state-error" role="alert">
          <strong>Não foi possível consultar o SERVER.</strong>
          <span>O inventário não está atualizado. Nenhuma alteração foi declarada como concluída.</span>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
        </div>
        <div v-else-if="assets.length === 0" class="state">
          <strong>{{ filtered ? 'Nenhum dispositivo corresponde aos filtros' : 'Nenhum dispositivo nesta organização' }}</strong>
          <span>{{ filtered ? 'Ajuste a busca ou remova filtros para ver outros dispositivos.' : 'Cadastre um dispositivo com “Novo”. O SERVER mantém a fonte canônica do inventário.' }}</span>
        </div>
        <template v-else>
          <div class="grid-table asset-grid" role="table" aria-label="Dispositivos">
            <div class="row row-head" role="row">
              <span class="c-device" role="columnheader">Dispositivo</span><span class="c-ip" role="columnheader">Endereço IP</span><span class="c-vendor" role="columnheader">Fabricante</span><span class="c-model" role="columnheader">Modelo</span><span class="c-site" role="columnheader">Site</span><span class="c-adm" role="columnheader">Estado administrativo</span><span class="c-obs" role="columnheader">Estado observado</span><span class="c-menu" role="columnheader"><span class="sr-only">Ações</span></span>
            </div>
            <div v-for="asset in assets" :key="asset.id" class="row" role="row">
              <span class="c-device device" role="cell">
                <span class="device-icon" aria-hidden="true"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M3 4h18v7H3zM3 13h18v7H3z" /></svg></span>
                <span class="device-copy">
                  <span class="device-host">{{ asset.hostname }}</span>
                  <span class="device-sub only-desktop">{{ asset.display_name && asset.display_name !== asset.hostname ? asset.display_name : ' ' }}</span>
                  <span class="device-sub only-mobile">{{ [asset.vendor, asset.model].filter(Boolean).join(' ') || 'Sem modelo' }} · <span class="mono">{{ asset.management_ip || 'sem IP' }}</span></span>
                </span>
              </span>
              <span class="c-ip mono" role="cell">{{ asset.management_ip || '—' }}</span>
              <span class="c-vendor" role="cell">{{ asset.vendor || '—' }}</span>
              <span class="c-model" role="cell">{{ asset.model || '—' }}</span>
              <span class="c-site" role="cell">{{ asset.site || '—' }}</span>
              <span class="c-adm" role="cell"><StatusPill v-bind="statusLabel(ASSET_ADMIN_STATUS, asset.status)" /></span>
              <span class="c-obs" role="cell"><StatusPill v-bind="statusLabel(ASSET_OBSERVED_STATUS, asset.observed_status)" /></span>
              <span class="c-menu" role="cell">
                <Dropdown :label="`Ações de ${asset.hostname}`" menu>
                  <template #default="{ close }"><button class="menu-item" type="button" role="menuitem" @click="close(); startEdit(asset)">Editar dispositivo</button></template>
                </Dropdown>
              </span>
            </div>
          </div>
          <div class="list-foot">
            <span>{{ assets.length }} {{ assets.length === 1 ? 'dispositivo' : 'dispositivos' }} nesta página</span>
            <nav class="foot-actions" aria-label="Paginação de dispositivos">
              <Link v-if="!onFirstPage" class="page-btn" :href="base">‹ Início</Link>
              <Link v-if="nextCursor" class="page-btn" :href="nextPageUrl">Próxima página ›</Link>
            </nav>
          </div>
        </template>
      </div>
    </div>

    <ModalDialog v-if="formOpen" :title="editingId ? 'Editar dispositivo' : 'Novo dispositivo'" :subtitle="editingId ? 'A alteração só vale depois da confirmação do SERVER.' : 'Cadastre o equipamento no inventário desta organização.'" @close="closeForm">
      <form @submit.prevent="submitAsset">
        <div class="dlg-body">
          <div v-for="[key, label, required] in fields" :key="key" class="field">
            <label :for="`asset-${key}`">{{ label }} <span v-if="required" class="req" aria-hidden="true">*</span></label>
            <input :id="`asset-${key}`" v-model="form[key]" class="ui-input" :class="{ mono: MONO_FIELDS.includes(key) }" :required="required || (Boolean(editingId) && key === 'display_name')" :maxlength="key === 'hostname' ? 253 : 160" :autofocus="key === 'hostname'" :aria-invalid="Boolean(errors[key])" :aria-describedby="errors[key] ? `asset-${key}-error` : undefined">
            <p v-if="editingId && key === 'display_name'" class="field-hint">O SERVER não permite limpar o nome de exibição; para trocá-lo, escreva o novo nome.</p>
            <FieldError :id="`asset-${key}-error`" :message="errors[key]" />
          </div>
          <div class="field">
            <label for="asset-status">Estado administrativo</label>
            <span class="ui-select"><select id="asset-status" v-model="form.status" class="ui-input" :aria-invalid="Boolean(errors.status)" :aria-describedby="errors.status ? 'asset-status-error' : undefined"><option v-for="option in ADMIN_OPTIONS" :key="option.value" :value="option.value">{{ option.label }}</option></select></span>
            <FieldError id="asset-status-error" :message="errors.status" />
          </div>
          <div class="field"><label for="asset-tags">Tags, separadas por vírgula</label><input id="asset-tags" v-model="form.tags" class="ui-input" maxlength="2048" :aria-invalid="Boolean(tagsError)" :aria-describedby="tagsError ? 'asset-tags-error' : undefined"><FieldError id="asset-tags-error" :message="tagsError" /></div>
          <div class="field wide">
            <label for="asset-custom-fields">Campos adicionais (JSON)</label>
            <textarea id="asset-custom-fields" v-model="form.custom_fields" class="ui-input mono" rows="3" spellcheck="false" :aria-invalid="Boolean(errors.custom_fields)" :aria-describedby="errors.custom_fields ? 'asset-custom-fields-error' : undefined"></textarea>
            <FieldError id="asset-custom-fields-error" :message="errors.custom_fields" />
          </div>
          <p v-if="errors.asset" class="notice wide" data-tone="err" role="alert">{{ errors.asset }}</p>
          <p v-if="errors.revision" class="notice wide" data-tone="err" role="alert">{{ errors.revision }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="closeForm">Cancelar</button>
            <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Salvando…' : editingId ? 'Salvar alterações' : 'Cadastrar dispositivo' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>
  </AppLayout>
</template>

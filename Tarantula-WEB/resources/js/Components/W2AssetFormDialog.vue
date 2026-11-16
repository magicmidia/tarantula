<script setup lang="ts">
import { computed } from 'vue';
import { Link, useForm } from '@inertiajs/vue3';
import FieldError from './FieldError.vue';
import ModalDialog from './ModalDialog.vue';
import { ASSET_ADMIN_STATUS } from '../lib/labels';
import { forgetIdempotencyKey, idempotencyKey } from '../lib/idempotency';
import { assetPayload, parseCustomFields, siteOptions, type Asset, type Site } from '../lib/assetForm';

// Cadastro e edição de dispositivo (Dispositivos e detalhe). O pai remonta o diálogo para reabri-lo com o registro novo
// (412), por isso o ativo é lido uma vez na montagem. O site é sempre um site REAL da organização (`site_id`).
const props = defineProps<{ organizationId: string; asset: Asset | null; sites: Site[]; sitesTruncated?: boolean; notice?: string | null }>();
const emit = defineEmits<{ close: []; stale: [message: string] }>();

const asset = props.asset;
const editing = asset !== null;
// custom_fields: o PHP devolve o objeto vazio como lista vazia; o formulário exige um objeto JSON.
const form = useForm({
  hostname: asset?.hostname ?? '', display_name: asset?.display_name ?? '', management_ip: asset?.management_ip ?? '', management_port: asset?.management_port != null ? String(asset.management_port) : '',
  vendor: asset?.vendor ?? '', platform: asset?.platform ?? '', model: asset?.model ?? '', serial_number: asset?.serial_number ?? '',
  os_version: asset?.os_version ?? '', site_id: asset?.site_id ?? '', rack: asset?.rack ?? '', tenant: asset?.tenant ?? '',
  asset_role: asset?.asset_role ?? '', environment: asset?.environment ?? '', criticality: asset?.criticality ?? '',
  status: asset?.status ?? 'planned', tags: asset?.tags.join(', ') ?? '',
  custom_fields: !asset || Array.isArray(asset.custom_fields) ? '{}' : JSON.stringify(asset.custom_fields, null, 2),
  revision: asset?.revision ?? 1, idempotency_key: window.crypto.randomUUID() as string,
});
if (props.notice) form.setError('revision', props.notice);

const errors = computed(() => form.errors as Record<string, string>);
// Erros de itens da lista chegam como `tags.0`, `tags.1`...: mostra o primeiro junto ao campo.
const tagsError = computed(() => errors.value.tags ?? Object.entries(errors.value).find(([key]) => key.startsWith('tags.'))?.[1]);
const fields = [
  ['hostname', 'Hostname', true], ['management_ip', 'IP de gerenciamento', false], ['management_port', 'Porta de gerenciamento', false],
  ['display_name', 'Nome de exibição', false], ['vendor', 'Fabricante', false],
  ['model', 'Modelo', false], ['platform', 'Plataforma', false], ['site_id', 'Site', false],
  ['serial_number', 'Número de série', false], ['os_version', 'Versão de sistema', false], ['rack', 'Rack', false],
  ['tenant', 'Tenant', false], ['asset_role', 'Função', false], ['environment', 'Ambiente', false],
  ['criticality', 'Criticidade', false],
] as const;
const MONO_FIELDS = ['hostname', 'management_ip', 'management_port', 'serial_number'];
const ADMIN_OPTIONS = Object.entries(ASSET_ADMIN_STATUS).map(([value, { label }]) => ({ value, label }));
const options = computed(() => siteOptions(props.sites, asset));
const sitesHref = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/sites`);
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/assets`);

async function submit() {
  const custom = parseCustomFields(form.custom_fields);
  if ('error' in custom) { form.setError('custom_fields', custom.error); return; }
  const payload = assetPayload(form.data(), custom.value);
  // Chave derivada do conteúdo (e da revisão, na edição): repetir após resultado incerto reaproveita; alterar gera outra.
  const scope = `asset:${asset?.id ?? 'new'}`;
  const { idempotency_key: _key, ...content } = payload;
  payload.idempotency_key = await idempotencyKey(scope, content);
  const request = {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); emit('close'); },
    onError: (problems: Record<string, string>) => { if (problems.revision) emit('stale', problems.revision); },
  };
  if (asset) form.transform(() => payload).patch(`${base.value}/${encodeURIComponent(asset.id)}`, request);
  else form.transform(() => payload).post(base.value, request);
}
</script>

<template>
  <ModalDialog :title="editing ? 'Editar dispositivo' : 'Novo dispositivo'" :subtitle="editing ? 'A alteração só vale depois da confirmação do SERVER.' : 'Cadastre o equipamento no inventário desta organização.'" @close="emit('close')">
    <form @submit.prevent="submit">
      <div class="dlg-body">
        <div v-for="[key, label, required] in fields" :key="key" class="field">
          <label :for="`asset-${key}`">{{ label }} <span v-if="required" class="req" aria-hidden="true">*</span></label>
          <span v-if="key === 'site_id'" class="ui-select">
            <select id="asset-site_id" v-model="form.site_id" class="ui-input" :disabled="options.length === 0" :aria-invalid="Boolean(errors.site_id)" :aria-describedby="[errors.site_id ? 'asset-site_id-error' : '', 'asset-site_id-hint'].filter(Boolean).join(' ')">
              <option value="">Sem site</option>
              <option v-for="site in options" :key="site.id" :value="site.id">{{ site.name }}</option>
            </select>
          </span>
          <input v-else :id="`asset-${key}`" v-model="form[key]" class="ui-input" :class="{ mono: MONO_FIELDS.includes(key) }" :required="required || (editing && key === 'display_name')" :maxlength="key === 'hostname' ? 253 : key === 'management_port' ? 5 : 160" :inputmode="key === 'management_port' ? 'numeric' : undefined" :autofocus="key === 'hostname'" :aria-invalid="Boolean(errors[key])" :aria-describedby="errors[key] ? `asset-${key}-error` : undefined">
          <p v-if="key === 'site_id' && options.length === 0" id="asset-site_id-hint" class="field-hint">Nenhum site cadastrado. <Link :href="sitesHref">Crie um site em Configurações → Sites</Link> para classificar o dispositivo.</p>
          <p v-else-if="key === 'site_id'" id="asset-site_id-hint" class="field-hint">{{ editing ? 'Alterar o site de um dispositivo já cadastrado exige administrador da organização.' : 'Sites cadastrados nesta organização.' }}{{ sitesTruncated ? ' A lista está incompleta: há mais sites do que a tela carrega.' : '' }}</p>
          <p v-if="key === 'management_port'" class="field-hint">Opcional (1 a 65535). Vazio usa a porta padrão do protocolo do modelo (SSH 22, Telnet 23, HTTPS 443). Vale para uma só porta de SSH, Telnet ou HTTPS; trocar desliga o Telnet do dispositivo.</p>
          <p v-if="editing && key === 'display_name'" class="field-hint">O SERVER não permite limpar o nome de exibição; para trocá-lo, escreva o novo nome.</p>
          <FieldError :id="`asset-${key}-error`" :message="errors[key]" />
        </div>
        <div class="field">
          <label for="asset-status">Estado administrativo</label>
          <span class="ui-select"><select id="asset-status" v-model="form.status" class="ui-input" :aria-invalid="Boolean(errors.status)" :aria-describedby="errors.status ? 'asset-status-error' : undefined"><option v-for="option in ADMIN_OPTIONS" :key="option.value" :value="option.value">{{ option.label }}</option></select></span>
          <FieldError id="asset-status-error" :message="errors.status" />
        </div>
        <div class="field">
          <label for="asset-tags">Tags, separadas por vírgula</label>
          <input id="asset-tags" v-model="form.tags" class="ui-input" maxlength="2048" :aria-invalid="Boolean(tagsError)" :aria-describedby="tagsError ? 'asset-tags-error' : undefined">
          <p v-if="editing" class="field-hint">Alterar as tags de um dispositivo já cadastrado exige administrador da organização.</p>
          <FieldError id="asset-tags-error" :message="tagsError" />
        </div>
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
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Cancelar</button>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Salvando…' : editing ? 'Salvar alterações' : 'Cadastrar dispositivo' }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>

<script setup lang="ts">
import { computed } from 'vue';
import { useForm } from '@inertiajs/vue3';
import ModalDialog from './ModalDialog.vue';
import StatusPill from './StatusPill.vue';
import { ASSET_ADMIN_STATUS, statusLabel } from '../lib/labels';
import { forgetIdempotencyKey, idempotencyKey } from '../lib/idempotency';
import type { Asset } from '../lib/assetForm';

// Exclusão lógica (DEC-075): só no estado Descomissionado. Em outro estado a tela explica o caminho em vez de tentar.
// Quem pode excluir é decidido pelo SERVER; a recusa (403/404/409/412) volta aqui como mensagem.
const props = defineProps<{ organizationId: string; asset: Asset }>();
const emit = defineEmits<{ close: []; edit: [] }>();

const decommissioned = props.asset.status === 'decommissioned';
const form = useForm({ revision: props.asset.revision, idempotency_key: '' });
const errors = computed(() => form.errors as Record<string, string>);

async function submit() {
  // Chave derivada da revisão: repetir após resultado incerto reaproveita a mesma chave; outra revisão gera outra.
  const scope = `asset-delete:${props.asset.id}`;
  form.idempotency_key = await idempotencyKey(scope, { revision: props.asset.revision });
  form.delete(`/organizations/${encodeURIComponent(props.organizationId)}/assets/${encodeURIComponent(props.asset.id)}`, {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); emit('close'); },
  });
}
</script>

<template>
  <ModalDialog :title="decommissioned ? 'Excluir dispositivo' : 'Antes de excluir'" :subtitle="asset.hostname" @close="emit('close')">
    <form @submit.prevent="submit">
      <div class="dlg-body">
        <template v-if="decommissioned">
          <p class="wide">O dispositivo deixa de aparecer nas listas, no resumo e no detalhe, e o hostname volta a ficar livre. O SERVER mantém o registro durante o período de retenção e um administrador pode restaurá-lo em “Excluídos”.</p>
        </template>
        <template v-else>
          <p class="wide">Só é possível excluir um dispositivo no estado <strong>Descomissionado</strong>. Este está em <StatusPill v-bind="statusLabel(ASSET_ADMIN_STATUS, asset.status)" />.</p>
          <p class="wide">Edite o dispositivo, mude o estado administrativo para Descomissionado e volte a excluir.</p>
        </template>
        <p v-if="errors.asset" class="notice wide" data-tone="err" role="alert">{{ errors.asset }}</p>
      </div>
      <div class="dlg-foot">
        <span></span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">{{ decommissioned ? 'Cancelar' : 'Fechar' }}</button>
          <button v-if="decommissioned" class="ui-btn ui-btn-outline ui-btn-danger ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Excluindo…' : 'Excluir dispositivo' }}</button>
          <button v-else class="ui-btn ui-btn-primary ui-btn-lg" type="button" @click="emit('edit')">Editar dispositivo</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>

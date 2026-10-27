<script setup lang="ts">
import ModalDialog from '../ModalDialog.vue';

// Confirmação de uma operação com efeito sobre o equipamento ou a segurança. O texto de cada uso diz O QUE muda e o que NÃO muda
// (nunca um "tem certeza?" genérico). O erro do SERVER aparece aqui dentro, junto do botão que o causou.
defineProps<{ title: string; subtitle?: string; confirmLabel: string; busyLabel: string; busy: boolean; danger?: boolean; error?: string }>();
const emit = defineEmits<{ confirm: []; close: [] }>();
</script>

<template>
  <ModalDialog :title="title" :subtitle="subtitle" @close="emit('close')">
    <form @submit.prevent="emit('confirm')">
      <div class="dlg-body v3-confirm"><slot /></div>
      <p v-if="error" class="notice v3-dlg-error" data-tone="err" role="alert">{{ error }}</p>
      <div class="dlg-foot">
        <span></span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Cancelar</button>
          <button class="ui-btn ui-btn-lg" :class="danger ? 'ui-btn-outline ui-btn-danger' : 'ui-btn-primary'" type="submit" :disabled="busy">{{ busy ? busyLabel : confirmLabel }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>

<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, useId } from 'vue';

// Montado = aberto. <dialog>.showModal() dá foco preso, Esc e fundo inerte sem biblioteca.
defineProps<{ title: string; subtitle?: string }>();
const emit = defineEmits<{ close: [] }>();
const dialog = ref<HTMLDialogElement | null>(null);
const titleId = useId();
const pressedOnBackdrop = ref(false);

onMounted(() => dialog.value?.showModal());
// close() devolve o foco ao elemento que abriu o diálogo.
onBeforeUnmount(() => { if (dialog.value?.open) dialog.value.close(); });
</script>

<template>
  <dialog ref="dialog" class="dlg" :aria-labelledby="titleId" @cancel.prevent="emit('close')"
    @pointerdown="pressedOnBackdrop = $event.target === dialog"
    @click="$event.target === dialog && pressedOnBackdrop && emit('close')">
    <div class="dlg-head">
      <div><h2 :id="titleId" class="dlg-title">{{ title }}</h2><p v-if="subtitle" class="dlg-sub">{{ subtitle }}</p></div>
      <button class="dlg-close" type="button" aria-label="Fechar" @click="emit('close')">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18" /></svg>
      </button>
    </div>
    <slot />
  </dialog>
</template>

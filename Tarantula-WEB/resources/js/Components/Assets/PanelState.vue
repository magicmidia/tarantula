<script setup lang="ts">
import { computed } from 'vue';
import { router } from '@inertiajs/vue3';
import { panelMessage, type PanelState } from '../../lib/configView';

// Estado de leitura que não é "pronto": cada causa tem texto próprio (nunca um vazio que esconda a falha).
const props = defineProps<{ state: PanelState; what: string; retryAfter?: number | null }>();
const message = computed(() => panelMessage(props.state, props.what));
const retryable = computed(() => ['unavailable', 'busy', 'storage_unavailable'].includes(props.state));
</script>

<template>
  <div class="state" :class="{ 'state-error': state !== 'forbidden' && state !== 'not_found' }" :role="state === 'forbidden' || state === 'not_found' ? 'status' : 'alert'">
    <strong>{{ message.title }}</strong>
    <span>{{ message.text }}<template v-if="retryAfter && state === 'busy'"> O SERVER sugere esperar cerca de {{ retryAfter }} s.</template></span>
    <button v-if="retryable" class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
  </div>
</template>

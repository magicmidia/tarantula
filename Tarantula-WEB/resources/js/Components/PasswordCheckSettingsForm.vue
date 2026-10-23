<script setup lang="ts">
import { router, useForm } from '@inertiajs/vue3';
import { computed, watch } from 'vue';
import type { PasswordCheckSettings as Settings } from '../lib/passwordCheck';

// Cartão "Consulta de senhas comprometidas" (DEC-108), só do administrador global. Endereço e prazo valem para a instalação;
// vazio volta ao padrão do SERVER. O SERVER valida o endereço (https, nome DNS) e decide a revisão.
const props = defineProps<{ state: 'ready' | 'forbidden' | 'unavailable'; settings?: Settings }>();

const initial = (settings?: Settings) => ({ endpoint: settings?.endpoint ?? '', timeout_ms: settings?.timeout_ms == null ? '' : String(settings.timeout_ms) });
const form = useForm({ ...initial(props.settings), revision: props.settings?.revision ?? 1, idempotency_key: window.crypto.randomUUID() });
const errors = computed(() => form.errors as Record<string, string>);

// Resposta nova do SERVER (salvo, ou 412 com valores mais novos) substitui o formulário.
watch(() => props.settings?.revision, () => {
  form.defaults({ ...initial(props.settings), revision: props.settings?.revision ?? 1, idempotency_key: window.crypto.randomUUID() });
  form.reset();
});

const changes = computed(() => {
  const before = initial(props.settings);
  return (['endpoint', 'timeout_ms'] as const).filter((key) => form[key].trim() !== before[key]);
});
// Dados diferentes pedem chave nova; repetir os mesmos dados reaproveita a chave.
watch(() => changes.value.map((key) => `${key}=${form[key]}`).join('|'), () => { form.idempotency_key = window.crypto.randomUUID(); });

function submit(): void {
  form.transform((data) => ({
    revision: data.revision, idempotency_key: data.idempotency_key,
    ...Object.fromEntries(changes.value.map((key) => [key, data[key].trim() === '' ? null : key === 'timeout_ms' ? Number(data[key]) : data[key].trim()])),
  })).patch('/settings/security/password-check', { preserveScroll: true });
}
</script>

<template>
  <div v-if="state !== 'ready' || !settings" class="panel">
    <div class="state" :class="{ 'state-error': state === 'unavailable' }" :role="state === 'unavailable' ? 'alert' : undefined">
      <strong>{{ state === 'forbidden' ? 'Sem permissão para a consulta de senhas comprometidas' : 'Não foi possível consultar a configuração da consulta de senhas' }}</strong>
      <span>{{ state === 'forbidden' ? 'Somente administradores globais configuram o endereço e o prazo da consulta.' : 'O SERVER está indisponível ou não oferece este recurso. Nada foi alterado.' }}</span>
      <button v-if="state === 'unavailable'" class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
    </div>
  </div>

  <form v-else class="panel" aria-labelledby="password-check-title" @submit.prevent="submit">
    <div>
      <h2 id="password-check-title" class="panel-title">Consulta de senhas comprometidas</h2>
      <p class="panel-desc">Endereço do serviço e prazo da consulta, para toda a instalação. Cada organização liga ou desliga a consulta em Configurações &gt; Organizações.</p>
    </div>
    <p class="notice" role="note">Somente os 5 primeiros caracteres do hash SHA-1 da senha são enviados; a senha nunca sai do servidor.</p>
    <p v-if="errors.password_check" class="notice" data-tone="err" role="alert">{{ errors.password_check }}</p>

    <div class="form-grid">
      <div class="field">
        <label for="password-check-endpoint">Endereço do serviço</label>
        <input id="password-check-endpoint" v-model="form.endpoint" class="ui-input mono" inputmode="url" autocomplete="off" spellcheck="false" maxlength="2048" placeholder="Vazio = serviço padrão" aria-describedby="password-check-endpoint-hint" :aria-invalid="Boolean(errors.endpoint)">
        <p id="password-check-endpoint-hint" class="field-hint">Somente https (porta 443) com nome DNS, sem IP, usuário, consulta nem fragmento. O serviço precisa ser público, com certificado de CA pública. Em uso: <span class="mono">{{ settings.effective_endpoint }}</span></p>
        <p v-if="errors.endpoint" class="field-error" role="alert">{{ errors.endpoint }}</p>
      </div>
      <div class="field">
        <label for="password-check-timeout">Prazo total (ms)</label>
        <input id="password-check-timeout" v-model="form.timeout_ms" class="ui-input mono" inputmode="numeric" pattern="[0-9]{1,5}" maxlength="5" autocomplete="off" placeholder="Vazio = padrão" aria-describedby="password-check-timeout-hint" :aria-invalid="Boolean(errors.timeout_ms)">
        <p id="password-check-timeout-hint" class="field-hint">De 1 a 30000. Em uso: {{ settings.effective_timeout_ms }} ms.</p>
        <p v-if="errors.timeout_ms" class="field-error" role="alert">{{ errors.timeout_ms }}</p>
      </div>
    </div>

    <div class="panel-actions">
      <p class="field-hint">Revisão {{ settings.revision }}</p>
      <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing || changes.length === 0">{{ form.processing ? 'Salvando…' : 'Salvar alterações' }}</button>
    </div>
  </form>
</template>

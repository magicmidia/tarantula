<script setup lang="ts">
import { router, useForm } from '@inertiajs/vue3';
import { computed, watch } from 'vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';

type Instance = {
  instance_name: string; public_url?: string | null; timezone: string; locale: string;
  revision: number; updated_at_unix_seconds: number; updated_by?: string;
};
const props = defineProps<{
  user: { username: string; display_name: string; is_global_administrator: boolean } | null;
  serverState: 'ready' | 'unavailable';
  instance: Instance | null;
  success?: string | null;
}>();

// Sugestões comuns; qualquer nome IANA pode ser digitado e só o SERVER valida (pg_timezone_names).
const TIMEZONES = [
  'America/Sao_Paulo', 'America/Manaus', 'America/Belem', 'America/Fortaleza', 'America/Recife', 'America/Bahia',
  'America/Cuiaba', 'America/Campo_Grande', 'America/Porto_Velho', 'America/Rio_Branco', 'America/Noronha',
  'America/Argentina/Buenos_Aires', 'America/Santiago', 'America/Bogota', 'America/Lima', 'America/Mexico_City',
  'America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles', 'UTC',
  'Europe/Lisbon', 'Europe/London', 'Europe/Madrid', 'Europe/Paris', 'Europe/Berlin', 'Europe/Rome',
  'Africa/Johannesburg', 'Asia/Dubai', 'Asia/Kolkata', 'Asia/Singapore', 'Asia/Tokyo', 'Australia/Sydney',
];
const LOCALES = [{ value: 'pt-BR', label: 'Português (Brasil)' }];

const canEdit = computed(() => props.user?.is_global_administrator === true);
const current = computed(() => props.instance);
const initial = (instance: Instance | null) => ({
  instance_name: instance?.instance_name ?? '',
  public_url: instance?.public_url ?? '',
  timezone: instance?.timezone ?? '',
  locale: instance?.locale ?? 'pt-BR',
});
const form = useForm({ ...initial(props.instance), revision: props.instance?.revision ?? 1, idempotency_key: window.crypto.randomUUID() });
const errors = computed(() => form.errors as Record<string, string>);

// Qualquer resposta nova do SERVER (salvo, ou 412 com valores mais novos) substitui o formulário.
watch(() => [props.instance?.revision, props.instance?.updated_at_unix_seconds], () => {
  form.defaults({ ...initial(props.instance), revision: props.instance?.revision ?? 1, idempotency_key: window.crypto.randomUUID() });
  form.reset();
});

const changes = computed(() => {
  const before = initial(props.instance);
  return (['instance_name', 'public_url', 'timezone', 'locale'] as const).filter((key) => form[key].trim() !== before[key]);
});
// Nova tentativa com dados diferentes precisa de nova chave; a mesma tentativa repetida reaproveita a chave.
watch(() => changes.value.map((key) => `${key}=${form[key]}`).join('|'), () => { form.idempotency_key = window.crypto.randomUUID(); });

function submit(): void {
  form.transform((data) => ({
    revision: data.revision, idempotency_key: data.idempotency_key,
    ...Object.fromEntries(changes.value.map((key) => [key, data[key].trim()])),
  })).patch('/settings/general', { preserveScroll: true });
}
function updatedAt(seconds: number): string {
  try { return new Date(seconds * 1000).toLocaleString('pt-BR', { timeZone: props.instance?.timezone }); }
  catch { return new Date(seconds * 1000).toLocaleString('pt-BR'); } // fuso que o navegador não conhece
}
</script>

<template>
  <SettingsLayout active="general" subtitle="Identificação da instância e localidade" :user="user" :server-state="serverState">
    <div v-if="serverState === 'unavailable' || !current" class="panel">
      <div class="state state-error" role="alert">
        <strong>Não foi possível consultar as configurações gerais.</strong>
        <span>O SERVER está indisponível ou não oferece este recurso. Nada foi alterado.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
      </div>
    </div>

    <form v-else class="panel" aria-labelledby="general-title" @submit.prevent="submit">
      <div>
        <h2 id="general-title" class="panel-title">Geral</h2>
        <p class="panel-desc">Identificação da instância e localidade.</p>
      </div>
      <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
      <p v-if="errors.instance" class="notice" data-tone="err" role="alert">{{ errors.instance }}</p>
      <p v-if="!canEdit" class="notice" role="status">Somente administradores globais alteram estas configurações. Você pode consultar o nome, o fuso horário e o idioma da instalação.</p>

      <div class="form-grid">
        <div class="field">
          <label for="instance-name">Nome da instância</label>
          <input id="instance-name" v-model="form.instance_name" class="ui-input" maxlength="80" required :readonly="!canEdit" :aria-invalid="Boolean(errors.instance_name)">
          <p v-if="errors.instance_name" class="field-error" role="alert">{{ errors.instance_name }}</p>
        </div>
        <div v-if="canEdit" class="field">
          <label for="instance-url">URL pública</label>
          <input id="instance-url" v-model="form.public_url" class="ui-input mono" type="url" inputmode="url" maxlength="2048" placeholder="https://tarantula.empresa.local" aria-describedby="instance-url-hint" :aria-invalid="Boolean(errors.public_url)">
          <p id="instance-url-hint" class="field-hint">Endereço que o navegador usa para abrir esta interface (esquema, host e porta). O terminal remoto só aceita conexões vindas exatamente desse endereço: em branco ou diferente dele, o terminal responde 403 origin_not_allowed. Apenas http ou https, sem usuário nem fragmento.</p>
          <p v-if="errors.public_url" class="field-error" role="alert">{{ errors.public_url }}</p>
        </div>
        <div class="field">
          <label for="instance-timezone">Fuso horário</label>
          <input id="instance-timezone" v-model="form.timezone" class="ui-input" list="timezone-options" maxlength="64" required autocomplete="off" :readonly="!canEdit" aria-describedby="instance-timezone-hint" :aria-invalid="Boolean(errors.timezone)">
          <datalist id="timezone-options"><option v-for="zone in TIMEZONES" :key="zone" :value="zone" /></datalist>
          <p id="instance-timezone-hint" class="field-hint">Nome IANA (por exemplo America/Sao_Paulo). Define só o padrão de exibição de horários.</p>
          <p v-if="errors.timezone" class="field-error" role="alert">{{ errors.timezone }}</p>
        </div>
        <div class="field">
          <label for="instance-locale">Idioma</label>
          <span class="ui-select"><select id="instance-locale" v-model="form.locale" class="ui-input" :disabled="!canEdit"><option v-for="locale in LOCALES" :key="locale.value" :value="locale.value">{{ locale.label }}</option></select></span>
        </div>
      </div>

      <div class="panel-actions">
        <p class="field-hint">
          Revisão {{ current.revision }} · atualizado em {{ updatedAt(current.updated_at_unix_seconds) }}<template v-if="current.updated_by"> por <span class="mono">{{ current.updated_by }}</span></template>
        </p>
        <button v-if="canEdit" class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing || changes.length === 0">{{ form.processing ? 'Salvando…' : 'Salvar alterações' }}</button>
      </div>
    </form>
  </SettingsLayout>
</template>

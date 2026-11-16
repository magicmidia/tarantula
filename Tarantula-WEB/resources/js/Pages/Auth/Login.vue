<script setup lang="ts">
import { useForm, usePage } from '@inertiajs/vue3';
import { computed, onMounted, ref } from 'vue';
import FieldError from '../../Components/FieldError.vue';
import LoginPanel from '../../Components/LoginPanel.vue';
import { clearIdempotencyKeys } from '../../lib/idempotency';
import { applyTheme, currentTheme } from '../../theme';

defineProps<{ sessionExpired?: boolean; status?: string }>();
// Quem chega aqui está sem sessão (logout, expiração, senha ou TOTP trocados): nenhuma chave de idempotência da sessão anterior sobrevive.
onMounted(clearIdempotencyKeys);
const form = useForm({ username: '', password: '', totp: '' });
const errors = computed(() => form.errors as Record<string, string>);
const version = computed(() => (usePage<{ shell?: { version?: string } }>().props.shell?.version) ?? '');
const showPassword = ref(false);
const theme = ref(currentTheme());
const THEME_ICON = { dark: 'M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6l1.4 1.4M17 17l1.4 1.4M5.6 18.4L7 17M17 7l1.4-1.4M12 8a4 4 0 100 8 4 4 0 000-8z', light: 'M21 13A8.5 8.5 0 0111 3a8 8 0 1010 10z' };
function toggleTheme() { theme.value = theme.value === 'dark' ? 'light' : 'dark'; applyTheme(theme.value); }
function submit() { form.post('/login', { onFinish: () => { form.password = ''; form.totp = ''; } }); }
</script>

<template>
  <main class="login-page" data-screen-label="Login">
    <LoginPanel />

    <div class="login-side">
      <form class="login-form" @submit.prevent="submit">
        <div>
          <h1 class="login-title">Entrar</h1>
          <p class="login-intro">Use sua conta Tarantula e o código do autenticador para acessar a instalação.</p>
        </div>

        <div v-if="sessionExpired" class="notice" role="status">Sua sessão expirou. Entre novamente para continuar.</div>
        <div v-if="status" class="notice" role="status">{{ status }}</div>
        <div v-if="errors.service" class="notice" data-tone="err" role="alert">{{ errors.service }}</div>
        <div v-if="errors.credentials" class="notice" data-tone="err" role="alert">{{ errors.credentials }}</div>

        <div class="field">
          <label for="username">Nome de usuário</label>
          <input id="username" v-model="form.username" class="ui-input login-input" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus :aria-invalid="Boolean(errors.username)" :aria-describedby="errors.username ? 'username-error' : undefined">
          <FieldError id="username-error" :message="errors.username" />
        </div>

        <div class="field">
          <label for="password">Senha</label>
          <div class="input-with-action">
            <input id="password" v-model="form.password" class="login-input" :type="showPassword ? 'text' : 'password'" name="password" autocomplete="current-password" required :aria-invalid="Boolean(errors.password)" :aria-describedby="errors.password ? 'password-error' : undefined">
            <button class="input-action" type="button" :aria-label="showPassword ? 'Ocultar senha' : 'Mostrar senha'" :aria-pressed="showPassword" @click="showPassword = !showPassword">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z" /><circle cx="12" cy="12" r="3" /><path v-if="showPassword" d="M4 4l16 16" /></svg>
            </button>
          </div>
          <FieldError id="password-error" :message="errors.password" />
        </div>

        <div class="field">
          <label for="totp">Código de autenticação</label>
          <input id="totp" v-model="form.totp" class="ui-input login-input otp-input" type="text" inputmode="numeric" autocomplete="one-time-code" name="totp" pattern="[0-9]{6}" maxlength="6" placeholder="000000" :aria-invalid="Boolean(errors.totp)" :aria-describedby="errors.totp ? 'totp-hint totp-error' : 'totp-hint'">
          <p id="totp-hint" class="field-hint">Digite o código de 6 dígitos do seu autenticador. Deixe em branco se o segundo fator da sua conta estiver desligado.</p>
          <FieldError id="totp-error" :message="errors.totp" />
        </div>

        <button class="ui-btn ui-btn-primary ui-btn-login" type="submit" :disabled="form.processing">
          {{ form.processing ? 'Verificando…' : 'Entrar' }}
          <svg v-if="!form.processing" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6" /></svg>
        </button>

        <div class="login-meta">
          <span v-if="version">v{{ version }}</span>
          <button class="theme-pill" type="button" @click="toggleTheme">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="THEME_ICON[theme]" /></svg>
            {{ theme === 'dark' ? 'Escuro' : 'Claro' }}
          </button>
        </div>
      </form>
    </div>
  </main>
</template>

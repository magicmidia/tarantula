<script setup lang="ts">
import { Link, router, useForm, usePage } from '@inertiajs/vue3';
import { computed } from 'vue';
import FieldError from '../../Components/FieldError.vue';
import PasswordCheckSettingsForm from '../../Components/PasswordCheckSettingsForm.vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';
import type { PasswordCheckSettings } from '../../lib/passwordCheck';
import { generateTotpSecret, totpProvisioningUri } from '../../lib/totp';

type PasswordCheck = { state: 'ready' | 'forbidden' | 'unavailable' | 'blocked'; settings?: PasswordCheckSettings } | null;
defineProps<{
  user: { username: string; display_name: string; is_global_administrator: boolean } | null;
  serverState: 'ready' | 'unavailable';
  mustChangePassword: boolean;
  passwordCheck: PasswordCheck;
  success?: string | null;
}>();

const form = useForm({ current_password: '', new_password: '', new_password_confirmation: '', totp: '' });
const errors = computed(() => form.errors as Record<string, string>);
const rotation = useForm({ current_password: '', current_totp: '', new_secret_base32: generateTotpSecret(), new_totp: '' });
const rotationErrors = computed(() => rotation.errors as Record<string, string>);
const identity = usePage().props.user as { username?: string } | null;
const provisioningUri = computed(() => totpProvisioningUri(identity?.username || 'usuario', rotation.new_secret_base32));

// Falha de código ou de senha não troca o segredo novo: o aplicativo autenticador já o cadastrou e o operador
// só precisa digitar outro código. O segredo só muda por ação explícita (ou ao sair da página após o sucesso).
function clearRotationCodes(): void {
  rotation.reset('current_password', 'current_totp', 'new_totp');
}
function generateNewSecret(): void {
  rotation.new_secret_base32 = generateTotpSecret();
  rotation.reset('new_totp');
  rotation.clearErrors();
}

function rotateTotp(): void {
  rotation.post('/account/totp', { preserveScroll: true, onFinish: clearRotationCodes });
}

function submit() {
  form.post('/account/password', {
    preserveScroll: true,
    // Consulta indisponível (503): nada mudou e o TOTP não foi consumido, então os campos ficam para "Tentar de novo".
    onFinish: () => { if (!errors.value.password_check) form.reset('current_password', 'new_password', 'new_password_confirmation', 'totp'); },
  });
}
</script>

<template>
  <SettingsLayout active="security" subtitle="Segurança da conta" :user="user" :server-state="serverState">
    <div v-if="serverState === 'unavailable'" class="panel">
      <div class="state state-error" role="alert">
        <strong>O SERVER está indisponível.</strong>
        <span>A senha e o autenticador não foram alterados. Tente novamente quando a conexão for restabelecida.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
      </div>
    </div>

    <template v-else>
      <p v-if="mustChangePassword" class="notice" data-tone="warn" role="alert">Sua senha precisa ser trocada antes de continuar: a organização exige verificação contra senhas comprometidas.</p>
      <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
      <form class="panel" aria-labelledby="password-title" @submit.prevent="submit">
        <div><h2 id="password-title" class="panel-title">Senha</h2><p class="panel-desc">Confirme sua senha atual e o TOTP para definir uma nova frase-senha.</p></div>
        <p v-if="errors.service" class="notice" data-tone="err" role="alert">{{ errors.service }}</p>
        <p v-if="errors.credentials" class="notice" data-tone="err" role="alert">{{ errors.credentials }}</p>
        <div v-if="errors.password_check" class="notice" data-tone="err" role="alert">
          <p>{{ errors.password_check }}</p>
          <p class="notice-actions">
            <button class="ui-btn ui-btn-outline" type="button" :disabled="form.processing" @click="submit">Tentar de novo</button>
            <Link href="/settings/organizations">Desativar a consulta desta organização</Link>
          </p>
        </div>

        <div class="form-grid">
          <div class="field">
            <label for="current-password">Senha atual</label>
            <input id="current-password" v-model="form.current_password" class="ui-input" type="password" autocomplete="current-password" required :aria-invalid="Boolean(errors.current_password)" :aria-describedby="errors.current_password ? 'current-password-error' : undefined">
            <FieldError id="current-password-error" :message="errors.current_password" />
          </div>
          <div class="field">
            <label for="totp">Código TOTP</label>
            <input id="totp" v-model="form.totp" class="ui-input otp-input" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required :aria-invalid="Boolean(errors.totp)" :aria-describedby="errors.totp ? 'totp-error' : undefined">
            <FieldError id="totp-error" :message="errors.totp" />
          </div>
          <div class="field">
            <label for="new-password">Nova frase-senha</label>
            <input id="new-password" v-model="form.new_password" class="ui-input" type="password" autocomplete="new-password" maxlength="1024" required :aria-describedby="errors.new_password ? 'new-password-hint new-password-error' : 'new-password-hint'" :aria-invalid="Boolean(errors.new_password)">
            <p id="new-password-hint" class="field-hint">Use uma frase-senha longa; o SERVER confere a política. Não há regras de composição.</p>
            <FieldError id="new-password-error" :message="errors.new_password" />
          </div>
          <div class="field">
            <label for="new-password-confirmation">Repita a nova frase-senha</label>
            <input id="new-password-confirmation" v-model="form.new_password_confirmation" class="ui-input" type="password" autocomplete="new-password" maxlength="1024" required>
          </div>
        </div>

        <div class="panel-actions">
          <p class="field-hint">Após a alteração, todas as sessões atuais serão encerradas e será necessário entrar novamente.</p>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Validando…' : 'Alterar senha' }}</button>
        </div>
      </form>

      <form class="panel totp-rotation" autocomplete="off" aria-labelledby="totp-rotation-title" @submit.prevent="rotateTotp">
        <div><h2 id="totp-rotation-title" class="panel-title">Autenticador (TOTP)</h2><p class="panel-desc">Confirme a senha e o código atual; prove o novo autenticador antes de salvar.</p></div>
        <p v-if="rotationErrors.service" class="notice" data-tone="err" role="alert">{{ rotationErrors.service }}</p>
        <p v-if="rotationErrors.factor" class="notice" data-tone="err" role="alert">{{ rotationErrors.factor }}</p>

        <div class="form-grid">
          <div class="field"><label for="rotation-password">Senha atual</label><input id="rotation-password" v-model="rotation.current_password" class="ui-input" type="password" autocomplete="current-password" required :aria-invalid="Boolean(rotationErrors.current_password)" :aria-describedby="rotationErrors.current_password ? 'rotation-password-error' : undefined"><FieldError id="rotation-password-error" :message="rotationErrors.current_password" /></div>
          <div class="field"><label for="rotation-current-totp">Código do autenticador atual</label><input id="rotation-current-totp" v-model="rotation.current_totp" class="ui-input otp-input" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required :aria-invalid="Boolean(rotationErrors.current_totp)" :aria-describedby="rotationErrors.current_totp ? 'rotation-current-totp-error' : undefined"><FieldError id="rotation-current-totp-error" :message="rotationErrors.current_totp" /></div>
        </div>
        <section class="enrollment-panel" aria-labelledby="rotation-panel-title">
          <h3 id="rotation-panel-title">Cadastre o novo autenticador antes de continuar</h3>
          <p>O novo segredo só é enviado para validação e nunca é devolvido pelo SERVER.</p>
          <label id="rotation-secret-label">Chave manual Base32</label>
          <code id="rotation-secret" class="enrollment-secret" role="textbox" aria-readonly="true" tabindex="0" aria-labelledby="rotation-secret-label">{{ rotation.new_secret_base32 }}</code>
          <details><summary>URI de configuração manual</summary><code class="enrollment-uri">{{ provisioningUri }}</code></details>
          <button class="ui-btn ui-btn-outline" type="button" @click="generateNewSecret">Gerar novo segredo</button>
        </section>
        <div class="form-grid">
          <div class="field"><label for="rotation-new-totp">Código do novo autenticador</label><input id="rotation-new-totp" v-model="rotation.new_totp" class="ui-input otp-input" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required :aria-invalid="Boolean(rotationErrors.new_totp)" :aria-describedby="rotationErrors.new_totp ? 'rotation-new-totp-error' : undefined"><FieldError id="rotation-new-totp-error" :message="rotationErrors.new_totp" /></div>
        </div>
        <div class="panel-actions">
          <p class="field-hint">Ao concluir, todas as sessões serão encerradas. Você entrará novamente com o novo TOTP.</p>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="rotation.processing">{{ rotation.processing ? 'Validando…' : 'Validar e trocar autenticador' }}</button>
        </div>
      </form>

      <PasswordCheckSettingsForm v-if="passwordCheck && passwordCheck.state !== 'blocked'" :state="passwordCheck.state" :settings="passwordCheck.settings" />
    </template>
  </SettingsLayout>
</template>

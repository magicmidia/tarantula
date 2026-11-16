<script setup lang="ts">
import { Link, router, useForm, usePage } from '@inertiajs/vue3';
import { computed } from 'vue';
import AccessOwnGrants from '../../Components/AccessOwnGrants.vue';
import AccessProfileForm from '../../Components/AccessProfileForm.vue';
import AccessSessionList from '../../Components/AccessSessionList.vue';
import FieldError from '../../Components/FieldError.vue';
import PasswordCheckSettingsForm from '../../Components/PasswordCheckSettingsForm.vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';
import type { RoleCatalog } from '../../lib/accessCatalog';
import type { Grant } from '../../lib/accessGrants';
import { formatUnix } from '../../lib/accessTime';
import type { PasswordCheckSettings } from '../../lib/passwordCheck';
import { generateTotpSecret, totpProvisioningUri } from '../../lib/totp';

type PasswordCheck = { state: 'ready' | 'forbidden' | 'unavailable' | 'blocked'; settings?: PasswordCheckSettings } | null;
type Session = { id: string; current?: boolean; created_at_unix_seconds: number; last_activity_at_unix_seconds: number; expires_at_unix_seconds: number; origin: string | null };
const props = defineProps<{
  user: { username: string; display_name: string; is_global_administrator: boolean; email?: string | null; revision?: number; last_login_at_unix_seconds?: number | null; mfa_enabled?: boolean } | null;
  serverState: 'ready' | 'unavailable';
  mustChangePassword: boolean;
  passwordCheck: PasswordCheck;
  success?: string | null;
  sessions: { state: 'ready' | 'forbidden' | 'unavailable' | 'blocked'; data: Session[]; nextCursor: string | null };
  ownGrants: { state: 'ready' | 'forbidden' | 'unavailable' | 'blocked'; data: Grant[]; more: boolean };
  roles: RoleCatalog;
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

// DEC-139: o segundo fator é opcional por conta. O SERVER decide; sem o campo (contas antigas) vale "ligado".
const factorOn = computed(() => props.user?.mfa_enabled !== false);
const disableForm = useForm({ current_password: '', totp: '' });
const disableErrors = computed(() => disableForm.errors as Record<string, string>);
const enableForm = useForm({ current_password: '', new_secret_base32: generateTotpSecret(), new_totp: '' });
const enableErrors = computed(() => enableForm.errors as Record<string, string>);
const enableUri = computed(() => totpProvisioningUri(identity?.username || 'usuario', enableForm.new_secret_base32));
function disableMfa(): void {
  disableForm.post('/account/mfa/disable', { preserveScroll: true, onFinish: () => disableForm.reset('current_password', 'totp') });
}
// Falha de senha ou de código não troca o segredo novo (o autenticador já o cadastrou); só o sucesso ou a ação explícita o trocam.
function enableMfa(): void {
  enableForm.post('/account/mfa/enable', {
    preserveScroll: true,
    onSuccess: () => { enableForm.new_secret_base32 = generateTotpSecret(); },
    onFinish: () => enableForm.reset('current_password', 'new_totp'),
  });
}
function newEnableSecret(): void {
  enableForm.new_secret_base32 = generateTotpSecret();
  enableForm.reset('new_totp');
  enableForm.clearErrors();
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
      <section v-if="user && typeof user.revision === 'number'" class="panel" aria-labelledby="profile-title">
        <div><h2 id="profile-title" class="panel-title">Perfil</h2><p class="panel-desc">Seu nome de exibição e e-mail. O último acesso registrado é {{ formatUnix(user.last_login_at_unix_seconds, 'indisponível') }}.</p></div>
        <AccessProfileForm :account="{ username: user.username, display_name: user.display_name, email: user.email ?? null, revision: user.revision }" endpoint="/account/profile" scope="own-profile" />
      </section>
      <form class="panel" aria-labelledby="password-title" @submit.prevent="submit">
        <div><h2 id="password-title" class="panel-title">Senha</h2><p class="panel-desc">{{ factorOn ? 'Confirme sua senha atual e o TOTP para definir uma nova frase-senha.' : 'Confirme sua senha atual para definir uma nova frase-senha (o segundo fator está desligado).' }}</p></div>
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
          <div v-if="factorOn" class="field">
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

      <form v-if="factorOn" class="panel totp-rotation" autocomplete="off" aria-labelledby="totp-rotation-title" @submit.prevent="rotateTotp">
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

      <form v-if="factorOn" class="panel" autocomplete="off" aria-labelledby="mfa-off-title" @submit.prevent="disableMfa">
        <div><h2 id="mfa-off-title" class="panel-title">Segundo fator</h2><p class="panel-desc">Está ligado. Desligar faz o login, a troca de senha e as confirmações sensíveis pedirem só a senha. Confirme a senha atual e um código do autenticador.</p></div>
        <p v-if="disableErrors.service" class="notice" data-tone="err" role="alert">{{ disableErrors.service }}</p>
        <p v-if="disableErrors.mfa" class="notice" data-tone="err" role="alert">{{ disableErrors.mfa }}</p>
        <div class="form-grid">
          <div class="field"><label for="mfa-off-password">Senha atual</label><input id="mfa-off-password" v-model="disableForm.current_password" class="ui-input" type="password" autocomplete="current-password" required :aria-invalid="Boolean(disableErrors.current_password)" :aria-describedby="disableErrors.current_password ? 'mfa-off-password-error' : undefined"><FieldError id="mfa-off-password-error" :message="disableErrors.current_password" /></div>
          <div class="field"><label for="mfa-off-totp">Código TOTP</label><input id="mfa-off-totp" v-model="disableForm.totp" class="ui-input otp-input" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required :aria-invalid="Boolean(disableErrors.totp)" :aria-describedby="disableErrors.totp ? 'mfa-off-totp-error' : undefined"><FieldError id="mfa-off-totp-error" :message="disableErrors.totp" /></div>
        </div>
        <div class="panel-actions">
          <p class="field-hint">As suas outras sessões serão encerradas; esta continua aberta. A liberação da cerca de restauração e a emissão do material de recuperação seguem exigindo o segundo fator ligado.</p>
          <button class="ui-btn ui-btn-outline ui-btn-lg ui-btn-danger" type="submit" :disabled="disableForm.processing">{{ disableForm.processing ? 'Validando…' : 'Desligar o segundo fator' }}</button>
        </div>
      </form>

      <form v-else class="panel totp-rotation" autocomplete="off" aria-labelledby="mfa-on-title" @submit.prevent="enableMfa">
        <div><h2 id="mfa-on-title" class="panel-title">Segundo fator</h2><p class="panel-desc">Está desligado: o login pede só a senha. Para ligar de novo, cadastre um autenticador novo e prove-o com um código.</p></div>
        <p v-if="enableErrors.service" class="notice" data-tone="err" role="alert">{{ enableErrors.service }}</p>
        <p v-if="enableErrors.mfa" class="notice" data-tone="err" role="alert">{{ enableErrors.mfa }}</p>
        <div class="form-grid">
          <div class="field"><label for="mfa-on-password">Senha atual</label><input id="mfa-on-password" v-model="enableForm.current_password" class="ui-input" type="password" autocomplete="current-password" required :aria-invalid="Boolean(enableErrors.current_password)" :aria-describedby="enableErrors.current_password ? 'mfa-on-password-error' : undefined"><FieldError id="mfa-on-password-error" :message="enableErrors.current_password" /></div>
        </div>
        <section class="enrollment-panel" aria-labelledby="mfa-on-panel-title">
          <h3 id="mfa-on-panel-title">Cadastre o novo autenticador antes de continuar</h3>
          <p>O novo segredo só é enviado para validação e nunca é devolvido pelo SERVER.</p>
          <label id="mfa-on-secret-label">Chave manual Base32</label>
          <code id="mfa-on-secret" class="enrollment-secret" role="textbox" aria-readonly="true" tabindex="0" aria-labelledby="mfa-on-secret-label">{{ enableForm.new_secret_base32 }}</code>
          <details><summary>URI de configuração manual</summary><code class="enrollment-uri">{{ enableUri }}</code></details>
          <button class="ui-btn ui-btn-outline" type="button" @click="newEnableSecret">Gerar novo segredo</button>
        </section>
        <div class="form-grid">
          <div class="field"><label for="mfa-on-totp">Código do novo autenticador</label><input id="mfa-on-totp" v-model="enableForm.new_totp" class="ui-input otp-input" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required :aria-invalid="Boolean(enableErrors.new_totp)" :aria-describedby="enableErrors.new_totp ? 'mfa-on-totp-error' : undefined"><FieldError id="mfa-on-totp-error" :message="enableErrors.new_totp" /></div>
        </div>
        <div class="panel-actions">
          <p class="field-hint">As suas outras sessões serão encerradas; esta continua aberta. O próximo login pedirá o código do novo autenticador.</p>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="enableForm.processing">{{ enableForm.processing ? 'Validando…' : 'Validar e ligar o segundo fator' }}</button>
        </div>
      </form>

      <section v-if="sessions.state !== 'blocked'" class="panel" aria-labelledby="sessions-title">
        <div><h2 id="sessions-title" class="panel-title">Sessões ativas</h2><p class="panel-desc">Navegadores com a sua conta aberta. Encerre os que você não reconhece; a origem é o que o navegador informou no login e não é verificada.</p></div>
        <AccessSessionList
          :sessions="sessions as { state: 'ready' | 'forbidden' | 'unavailable'; data: Session[]; nextCursor: string | null }"
          :item-url="(id) => `/account/sessions/${encodeURIComponent(id)}`"
          :bulk="{ label: 'Encerrar as demais sessões', url: '/account/sessions/revoke-others', method: 'post', confirm: 'Encerrar todas as sessões, exceto esta?' }"
          :next-href="(cursor) => `/settings/security?sessions_cursor=${encodeURIComponent(cursor)}`"
          empty-text="Nenhuma sessão ativa"
        />
      </section>

      <AccessOwnGrants v-if="ownGrants.state !== 'blocked'" :grants="ownGrants as { state: 'ready' | 'forbidden' | 'unavailable'; data: Grant[]; more: boolean }" :roles="roles" />

      <PasswordCheckSettingsForm v-if="passwordCheck && passwordCheck.state !== 'blocked'" :state="passwordCheck.state" :settings="passwordCheck.settings" />
    </template>
  </SettingsLayout>
</template>

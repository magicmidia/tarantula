<script setup lang="ts">
import PanelState from './PanelState.vue';
import OperationConfirm from './OperationConfirm.vue';
import StatusPill from '../StatusPill.vue';
import FieldError from '../FieldError.vue';
import { computed, ref } from 'vue';
import { when, type Panel } from '../../lib/configView';
import { ALGORITHMS, HOST_FINGERPRINT, HOST_KEY_STATES, hostKeyGroups, replacedBy, type HostKey } from '../../lib/operations';
import { useAction } from '../../lib/useAction';

// Chaves de host SSH (03-T5): o AGENT só entrega credencial por SSH a um equipamento cuja chave esteja APROVADA aqui. Registrar não
// torna a chave confiável; aprovar e revogar são de administrador (o SERVER decide) e a revogação é definitiva.
const props = defineProps<{ organizationId: string; assetId: string; hostname: string; keys: Panel<HostKey[]> | null; isAdministrator: boolean }>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/assets/${encodeURIComponent(props.assetId)}/host-keys`);
const groups = computed(() => hostKeyGroups(props.keys?.data ?? []));
const all = computed(() => props.keys?.data ?? []);

// --- Registrar candidata ---
const algorithm = ref('ssh-ed25519');
const fingerprint = ref('');
const localError = ref<string | null>(null);
const register = useAction(`hostkey-register:${props.assetId}`);
const registerErrors = register.errors;
function submitRegister() {
  fingerprint.value = fingerprint.value.trim();
  localError.value = HOST_FINGERPRINT.test(fingerprint.value) ? null : 'Informe a impressão digital no formato SHA256:… (43 caracteres), como o ssh-keygen -lf mostra.';
  if (localError.value) return;
  register.run('post', base.value, { algorithm: algorithm.value, fingerprint: fingerprint.value }, () => { fingerprint.value = ''; });
}

// --- Aprovar / revogar ---
const target = ref<{ key: HostKey; state: 'approved' | 'revoked' } | null>(null);
const decide = useAction(`hostkey-decide:${props.assetId}`);
const replaced = computed(() => (target.value && target.value.state === 'approved' ? replacedBy(all.value, target.value.key) : null));
function ask(key: HostKey, state: 'approved' | 'revoked') { decide.form.clearErrors(); target.value = { key, state }; }
function confirmDecision() {
  if (!target.value) return;
  const { key, state } = target.value;
  decide.run('patch', `${base.value}/${encodeURIComponent(key.id)}`, { state, revision: key.revision }, () => { target.value = null; });
}
const algorithmLabel = (value: string) => ALGORITHMS[value] ?? value;
</script>

<template>
  <section class="panel" aria-labelledby="v3-keys-title">
    <div class="panel-head">
      <div>
        <h3 id="v3-keys-title" class="section-title">Chaves de host SSH</h3>
        <p class="panel-desc">O AGENT só envia credencial por SSH a este equipamento se a chave que ele apresentar estiver <strong>aprovada</strong> aqui. Uma chave nova ou diferente nunca é aceita sozinha.</p>
      </div>
    </div>

    <p v-if="!isAdministrator" class="notice" role="status">As chaves de host só são visíveis e decididas por administradores da organização; o SERVER recusa a leitura aos demais papéis.</p>
    <PanelState v-else-if="!keys || keys.state !== 'ready'" :state="keys?.state ?? 'unavailable'" what="as chaves de host" />
    <template v-else>
      <p v-if="groups.approved.length === 0" class="notice" data-tone="warn" role="status">Nenhuma chave aprovada: coletas e ações por SSH neste dispositivo não enviam credencial até que uma chave seja aprovada.</p>
      <div v-if="all.length === 0" class="state">
        <strong>Nenhuma chave de host registrada</strong>
        <span>As chaves aparecem aqui quando o equipamento é visto ou quando você registra uma candidata.</span>
      </div>
      <ul v-else class="v3-list" aria-label="Chaves de host">
        <li v-for="key in all" :key="key.id" class="v3-item">
          <div class="v3-item-head">
            <div class="v3-item-title">
              <strong>{{ algorithmLabel(key.algorithm) }}</strong>
              <span class="w4-note mono">{{ key.algorithm }}</span>
            </div>
            <StatusPill v-bind="HOST_KEY_STATES[key.state] ?? { tone: 'neutral', label: key.state }" />
          </div>
          <p class="v3-fp mono">{{ key.fingerprint }}</p>
          <p class="w4-note">Vista pela primeira vez em {{ when(key.first_seen_at_unix_seconds) }}, por último em {{ when(key.last_seen_at_unix_seconds) }} ({{ key.seen_count }} {{ key.seen_count === 1 ? 'vez' : 'vezes' }}).<template v-if="key.approved_at_unix_seconds"> Aprovada em {{ when(key.approved_at_unix_seconds) }}.</template><template v-if="key.revoked_at_unix_seconds"> Revogada em {{ when(key.revoked_at_unix_seconds) }}.</template></p>
          <div v-if="key.state !== 'revoked'" class="v3-actions">
            <button v-if="key.state === 'candidate'" class="ui-btn ui-btn-primary w4-link-btn" type="button" :aria-label="`Aprovar a chave ${key.fingerprint}`" @click="ask(key, 'approved')">Aprovar</button>
            <button class="ui-btn ui-btn-outline ui-btn-danger w4-link-btn" type="button" :aria-label="`${key.state === 'candidate' ? 'Rejeitar' : 'Revogar'} a chave ${key.fingerprint}`" @click="ask(key, 'revoked')">{{ key.state === 'candidate' ? 'Rejeitar' : 'Revogar' }}</button>
          </div>
        </li>
      </ul>

      <details class="v3-details">
        <summary>Registrar uma chave candidata</summary>
        <form class="v3-form" @submit.prevent="submitRegister">
          <div class="field">
            <label for="v3-key-algorithm">Algoritmo</label>
            <span class="ui-select">
              <select id="v3-key-algorithm" v-model="algorithm" class="ui-input mono" :aria-invalid="Boolean(registerErrors.algorithm)">
                <option v-for="(label, value) in ALGORITHMS" :key="value" :value="value">{{ label }} ({{ value }})</option>
              </select>
            </span>
            <FieldError id="v3-key-algorithm-error" :message="registerErrors.algorithm" />
          </div>
          <div class="field v3-grow">
            <label for="v3-key-fingerprint">Impressão digital</label>
            <input id="v3-key-fingerprint" v-model="fingerprint" class="ui-input mono" type="text" autocomplete="off" spellcheck="false" placeholder="SHA256:…" maxlength="64" :aria-invalid="Boolean(localError || registerErrors.fingerprint)" aria-describedby="v3-key-fingerprint-hint v3-key-fingerprint-error">
            <p id="v3-key-fingerprint-hint" class="field-hint">Como o <span class="mono">ssh-keygen -lf</span> mostra, lida do próprio equipamento. Registrar não confia na chave: ela entra como candidata (até 8 por dispositivo).</p>
            <FieldError id="v3-key-fingerprint-error" :message="localError ?? registerErrors.fingerprint" />
          </div>
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="submit" :disabled="register.form.processing">{{ register.form.processing ? 'Registrando…' : 'Registrar candidata' }}</button>
        </form>
        <p v-if="registerErrors.host_key" class="notice" data-tone="err" role="alert">{{ registerErrors.host_key }}</p>
      </details>
    </template>

    <OperationConfirm v-if="target" :title="target.state === 'approved' ? 'Aprovar a chave de host' : target.key.state === 'candidate' ? 'Rejeitar a chave candidata' : 'Revogar a chave de host'" :subtitle="hostname"
      :confirm-label="target.state === 'approved' ? 'Aprovar a chave' : target.key.state === 'candidate' ? 'Rejeitar a chave' : 'Revogar a chave'" :busy-label="target.state === 'approved' ? 'Aprovando…' : 'Revogando…'"
      :busy="decide.form.processing" :danger="target.state === 'revoked'" :error="decide.errors.value.host_key" @confirm="confirmDecision" @close="target = null">
      <p class="wide v3-fp mono">{{ target.key.fingerprint }}</p>
      <template v-if="target.state === 'approved'">
        <p class="wide">Aprovar <strong>libera o envio de credencial</strong> (senha ou chave SSH) ao equipamento que apresentar esta chave. Confira a impressão digital acima diretamente no equipamento antes de aprovar: aprovar uma chave de um intermediário entrega a credencial a ele.</p>
        <p v-if="replaced" class="wide">A chave aprovada agora para o mesmo algoritmo (<span class="mono">{{ replaced.fingerprint }}</span>) é revogada na mesma operação, e a revogação é definitiva.</p>
      </template>
      <template v-else-if="target.key.state === 'candidate'">
        <p class="wide">A chave candidata é descartada como revogada. Se o equipamento voltar a apresentá-la, o SERVER registra que uma chave revogada foi vista de novo. A revogação é definitiva.</p>
      </template>
      <template v-else>
        <p class="wide">O AGENT deixa de confiar neste equipamento por SSH com esta chave: coletas e ações por SSH falham, sem enviar credencial, até que outra chave seja aprovada. <strong>A revogação é definitiva</strong>: o SERVER não reabre uma chave revogada.</p>
      </template>
    </OperationConfirm>
  </section>
</template>

<script setup lang="ts">
import PanelState from './PanelState.vue';
import OperationConfirm from './OperationConfirm.vue';
import StatusPill from '../StatusPill.vue';
import FieldError from '../FieldError.vue';
import { computed, ref } from 'vue';
import { when, type Panel } from '../../lib/configView';
import { cleanHash, REST_TRUST_REASONS, SHA256_HEX, type RestTrust } from '../../lib/operations';
import { useAction } from '../../lib/useAction';

// Âncora TLS do REST (03-T13): o SHA-256 do certificado que o dispositivo precisa apresentar antes de o AGENT entregar uma credencial
// à sua interface REST. É dado do DISPOSITIVO (a coleta não a carrega), presa ao IP de gerenciamento da aprovação, e só administradores
// a definem. Mudar o IP de gerenciamento a revoga sozinha.
const props = defineProps<{ organizationId: string; assetId: string; hostname: string; managementIp: string | null; trust: Panel<RestTrust | null> | null; isAdministrator: boolean }>();

const url = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/assets/${encodeURIComponent(props.assetId)}/rest-trust`);
const current = computed(() => props.trust?.data ?? null);
const approved = computed(() => current.value?.state === 'approved');

const hash = ref('');
const localError = ref<string | null>(null);
const editing = ref(false);
const approving = ref(false);
const revoking = ref(false);
const save = useAction(`rest-trust-set:${props.assetId}`);
const revoke = useAction(`rest-trust-revoke:${props.assetId}`);
const saveErrors = save.errors;
const showForm = computed(() => !current.value || current.value.state === 'revoked' || editing.value);

function review() {
  hash.value = cleanHash(hash.value);
  localError.value = SHA256_HEX.test(hash.value) ? null : 'Informe o SHA-256 do certificado: 64 dígitos hexadecimais.';
  save.form.clearErrors();
  if (!localError.value) approving.value = true;
}
function confirmApprove() {
  // Sem anchor existente cria (sem If-Match); com uma (inclusive revogada) substitui ou aprova de novo com a revisão lida.
  save.run('put', url.value, { certificate_sha256: hash.value, ...(current.value ? { revision: current.value.revision } : {}) }, () => { approving.value = false; editing.value = false; hash.value = ''; });
}
function confirmRevoke() {
  if (current.value) revoke.run('delete', url.value, { revision: current.value.revision }, () => { revoking.value = false; });
}
</script>

<template>
  <section class="panel" aria-labelledby="v3-trust-title">
    <div class="panel-head">
      <div>
        <h3 id="v3-trust-title" class="section-title">Âncora TLS do REST</h3>
        <p class="panel-desc">Para dispositivos coletados por REST/HTTPS: o AGENT só entrega credencial à interface REST se o certificado apresentado tiver este SHA-256. Nenhuma autoridade certificadora é confiada. Mudar o IP de gerenciamento do dispositivo <strong>revoga a âncora</strong>, e será preciso aprovar de novo.</p>
      </div>
    </div>

    <p v-if="!isAdministrator" class="notice" role="status">A âncora TLS só é visível e definida por administradores da organização; o SERVER recusa a leitura aos demais papéis.</p>
    <PanelState v-else-if="!trust || trust.state !== 'ready'" :state="trust?.state ?? 'unavailable'" what="a âncora TLS" />
    <template v-else>
      <template v-if="current">
        <p v-if="current.state === 'revoked'" class="notice" data-tone="warn" role="status">
          A âncora está <strong>{{ REST_TRUST_REASONS[current.revoked_reason ?? ''] ?? 'revogada' }}</strong>{{ current.revoked_at_unix_seconds ? ` em ${when(current.revoked_at_unix_seconds)}` : '' }}.
          Nenhuma credencial vai à interface REST deste dispositivo até uma nova aprovação; as coletas REST falham cedo.
        </p>
        <p v-else-if="managementIp && current.bound_ip !== managementIp" class="notice" data-tone="warn" role="alert">
          A âncora aprovada está presa a {{ current.bound_ip }}, mas o IP de gerenciamento do cadastro é {{ managementIp }}. Revise e aprove de novo.
        </p>
        <dl class="w4-kv">
          <div><dt>Estado</dt><dd class="plain"><StatusPill :tone="approved ? 'ok' : 'neutral'" :label="approved ? 'Aprovada' : 'Revogada'" /></dd></div>
          <div><dt>SHA-256 do certificado</dt><dd class="v3-fp">{{ current.certificate_sha256 }}</dd></div>
          <div><dt>Presa ao IP</dt><dd>{{ current.bound_ip }}</dd></div>
          <div><dt>Aprovada em</dt><dd class="plain">{{ when(current.approved_at_unix_seconds) }}</dd></div>
        </dl>
      </template>
      <p v-else class="notice" data-tone="warn" role="status">Este dispositivo não tem âncora TLS. Uma coleta REST falha cedo (<span class="mono">rest_trust_missing</span>) e nenhuma credencial é enviada. Dispositivos que não usam REST não precisam dela.</p>

      <div v-if="approved && !editing" class="v3-actions">
        <button class="ui-btn ui-btn-outline w4-link-btn" type="button" @click="editing = true">Substituir a âncora</button>
        <button class="ui-btn ui-btn-outline ui-btn-danger w4-link-btn" type="button" @click="revoke.form.clearErrors(); revoking = true">Revogar</button>
      </div>
      <p v-if="revoke.errors.value.rest_trust && !revoking" class="notice" data-tone="err" role="alert">{{ revoke.errors.value.rest_trust }}</p>

      <form v-if="showForm" class="v3-form" @submit.prevent="review">
        <div class="field v3-grow">
          <label for="v3-trust-hash">{{ current ? 'Novo SHA-256 do certificado' : 'SHA-256 do certificado do dispositivo' }}</label>
          <input id="v3-trust-hash" v-model="hash" class="ui-input mono" type="text" autocomplete="off" spellcheck="false" maxlength="80" :disabled="!managementIp" :aria-invalid="Boolean(localError || saveErrors.certificate_sha256)" aria-describedby="v3-trust-hash-hint v3-trust-hash-error">
          <p id="v3-trust-hash-hint" class="field-hint">
            <template v-if="managementIp">Será presa ao IP de gerenciamento atual, <span class="mono">{{ managementIp }}</span>. </template>
            <template v-else><strong>O dispositivo não tem IP de gerenciamento</strong>: cadastre o IP antes de aprovar. </template>
            O SHA-256 (64 dígitos) é o do certificado em DER que o equipamento apresenta; leia-o do próprio equipamento, por exemplo com <span class="mono">openssl s_client -connect {{ managementIp ?? 'IP' }}:443 | openssl x509 -outform der | openssl dgst -sha256</span>.
          </p>
          <FieldError id="v3-trust-hash-error" :message="localError ?? saveErrors.certificate_sha256" />
        </div>
        <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="!managementIp">{{ current ? 'Revisar e aprovar' : 'Revisar e aprovar a âncora' }}</button>
        <button v-if="editing" class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="editing = false; hash = ''; localError = null">Cancelar</button>
      </form>
      <p v-if="saveErrors.rest_trust && !approving" class="notice" data-tone="err" role="alert">{{ saveErrors.rest_trust }}</p>
    </template>

    <OperationConfirm v-if="approving" title="Aprovar a âncora TLS" :subtitle="hostname" confirm-label="Aprovar a âncora" busy-label="Aprovando…" :busy="save.form.processing"
      :error="saveErrors.rest_trust ?? saveErrors.certificate_sha256" @confirm="confirmApprove" @close="approving = false">
      <p class="wide v3-fp mono">{{ hash }}</p>
      <p class="wide">Aprovar <strong>libera o envio de credencial HTTPS</strong> ao equipamento que, no IP <span class="mono">{{ managementIp }}</span>, apresentar um certificado com este SHA-256. Confira o valor acima diretamente no equipamento: um certificado de intermediário receberia a credencial.</p>
      <p class="wide">Se o IP de gerenciamento do dispositivo mudar, o SERVER revoga a âncora e será preciso aprovar de novo.<template v-if="current"> Esta aprovação substitui a âncora atual.</template></p>
    </OperationConfirm>

    <OperationConfirm v-if="revoking" title="Revogar a âncora TLS" :subtitle="hostname" confirm-label="Revogar a âncora" busy-label="Revogando…" :busy="revoke.form.processing" danger
      :error="revoke.errors.value.rest_trust" @confirm="confirmRevoke" @close="revoking = false">
      <p class="wide">Nenhuma credencial vai à interface REST deste dispositivo até que uma nova âncora seja aprovada: as coletas REST falham cedo, sem enviar nada ao equipamento. A âncora revogada fica no histórico.</p>
    </OperationConfirm>
  </section>
</template>

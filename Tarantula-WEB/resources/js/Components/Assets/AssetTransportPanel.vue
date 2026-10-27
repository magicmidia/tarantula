<script setup lang="ts">
import PanelState from './PanelState.vue';
import OperationConfirm from './OperationConfirm.vue';
import StatusPill from '../StatusPill.vue';
import { computed, ref } from 'vue';
import type { Panel } from '../../lib/configView';
import type { AssetTransport, OrgTransport } from '../../lib/operations';
import { useAction } from '../../lib/useAction';

// Telnet (DEC-038): transporte legado SEM cifra, desligado por padrão. Só vale para um dispositivo se a organização E o dispositivo o
// têm ligado. Ligar não concede permissão de operar equipamento. Qualquer membro lê; só administradores mudam (o SERVER decide).
const props = defineProps<{ organizationId: string; assetId: string; hostname: string; org: Panel<OrgTransport | null>; asset: Panel<AssetTransport | null>; isAdministrator: boolean }>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/assets/${encodeURIComponent(props.assetId)}`);
const orgOn = computed(() => props.org.data?.telnet_enabled === true);
const assetOn = computed(() => props.asset.data?.telnet_enabled === true);
const allowed = computed(() => props.asset.data?.telnet_allowed === true);
const ready = computed(() => props.org.state === 'ready' && props.asset.state === 'ready' && !!props.org.data && !!props.asset.data);

const asking = ref<'org' | 'asset' | null>(null);
const orgAction = useAction(`transport-org:${props.organizationId}`);
const assetAction = useAction(`transport-asset:${props.assetId}`);

function changeOrg(enabled: boolean) {
  orgAction.run('put', `${base.value}/organization-transport-policy`, { telnet_enabled: enabled, revision: props.org.data?.revision ?? 1 }, () => { asking.value = null; });
}
function changeAsset(enabled: boolean) {
  assetAction.run('patch', `${base.value}/transport-policy`, { telnet_enabled: enabled, revision: props.asset.data?.revision ?? 1 }, () => { asking.value = null; });
}
// Ligar pede confirmação (risco); desligar a organização também (afeta todos os dispositivos); desligar um dispositivo não.
function toggleAsset() { if (assetOn.value) changeAsset(false); else { assetAction.form.clearErrors(); asking.value = 'asset'; } }
function toggleOrg() { orgAction.form.clearErrors(); asking.value = 'org'; }
</script>

<template>
  <section class="panel" aria-labelledby="v3-telnet-title">
    <div class="panel-head">
      <div>
        <h3 id="v3-telnet-title" class="section-title">Telnet (transporte sem cifra)</h3>
        <p class="panel-desc">Telnet envia usuário, senha e comandos <strong>sem criptografia</strong>: qualquer equipamento no caminho da rede pode ler e alterar a sessão. Está desligado por padrão e só é usado neste dispositivo se estiver ligado na organização <strong>e</strong> no dispositivo. Ligar não dá permissão de operar equipamentos.</p>
      </div>
    </div>

    <PanelState v-if="org.state !== 'ready'" :state="org.state" what="a política de transporte da organização" />
    <PanelState v-else-if="asset.state !== 'ready'" :state="asset.state" what="a política de transporte do dispositivo" />
    <template v-else-if="ready">
      <p v-if="allowed" class="notice" data-tone="warn" role="status">O Telnet está <strong>permitido</strong> neste dispositivo: coletas e ações autorizadas podem usá-lo, e a sessão trafega sem cifra.</p>
      <p v-else-if="assetOn && !orgOn" class="notice" data-tone="warn" role="status">Este dispositivo está habilitado, mas a organização não: o Telnet continua <strong>bloqueado</strong>. A habilitação incompleta não vale.</p>
      <p v-else class="w4-note" role="status">O Telnet está bloqueado neste dispositivo.</p>

      <ul class="v3-list" aria-label="Chaves do Telnet">
        <li class="v3-item v3-switch">
          <div class="v3-item-title"><strong>Organização inteira</strong><span class="w4-note">Vale para todos os dispositivos desta organização, e cada um ainda precisa ser habilitado.</span></div>
          <StatusPill :tone="orgOn ? 'warn' : 'neutral'" :label="orgOn ? 'Ligado' : 'Desligado'" />
          <button v-if="isAdministrator" class="ui-btn w4-link-btn" :class="orgOn ? 'ui-btn-outline' : 'ui-btn-outline ui-btn-danger'" type="button" @click="toggleOrg">{{ orgOn ? 'Desligar na organização' : 'Ligar na organização' }}</button>
        </li>
        <li class="v3-item v3-switch">
          <div class="v3-item-title"><strong>Este dispositivo</strong><span class="w4-note mono">{{ hostname }}</span></div>
          <StatusPill :tone="assetOn ? 'warn' : 'neutral'" :label="assetOn ? 'Ligado' : 'Desligado'" />
          <button v-if="isAdministrator" class="ui-btn w4-link-btn" :class="assetOn ? 'ui-btn-outline' : 'ui-btn-outline ui-btn-danger'" type="button" :disabled="assetAction.form.processing" @click="toggleAsset">{{ assetOn ? 'Desligar neste dispositivo' : 'Ligar neste dispositivo' }}</button>
        </li>
      </ul>
      <p v-if="!isAdministrator" class="w4-note">Só administradores da organização mudam a política de transporte; operadores, mesmo com todas as permissões, não.</p>
      <p v-if="assetAction.errors.value.asset_transport && asking !== 'asset'" class="notice" data-tone="err" role="alert">{{ assetAction.errors.value.asset_transport }}</p>
    </template>
    <PanelState v-else state="unavailable" what="a política de transporte" />

    <OperationConfirm v-if="asking === 'org'" :title="orgOn ? 'Desligar o Telnet na organização' : 'Ligar o Telnet na organização'" :confirm-label="orgOn ? 'Desligar o Telnet' : 'Ligar o Telnet'"
      :busy-label="orgOn ? 'Desligando…' : 'Ligando…'" :busy="orgAction.form.processing" :danger="!orgOn" :error="orgAction.errors.value.org_transport" @confirm="changeOrg(!orgOn)" @close="asking = null">
      <template v-if="!orgOn">
        <p class="wide">Ligar permite o Telnet <strong>em toda a organização</strong>, mas só nos dispositivos em que ele também estiver ligado. Nesses, usuário, senha e comandos passam sem cifra pela rede.</p>
        <p class="wide">Ligar não concede permissão de operar equipamentos nem muda as permissões existentes.</p>
      </template>
      <template v-else>
        <p class="wide">Desligar bloqueia o Telnet em <strong>todos os dispositivos da organização</strong>, mesmo nos que estão ligados individualmente: as chaves deles ficam guardadas, mas deixam de valer. Coletas e ações por Telnet passam a ser recusadas.</p>
      </template>
    </OperationConfirm>

    <OperationConfirm v-if="asking === 'asset'" title="Ligar o Telnet neste dispositivo" :subtitle="hostname" confirm-label="Ligar o Telnet" busy-label="Ligando…" :busy="assetAction.form.processing" danger
      :error="assetAction.errors.value.asset_transport" @confirm="changeAsset(true)" @close="asking = null">
      <p class="wide">Neste dispositivo, usuário, senha e comandos passarão <strong>sem cifra</strong> pela rede sempre que um fluxo Telnet autorizado for executado.</p>
      <p v-if="!orgOn" class="wide">A organização está com o Telnet desligado: a chave deste dispositivo fica gravada, mas <strong>o Telnet continua bloqueado</strong> até que um administrador o ligue na organização.</p>
      <p class="wide">Ligar não concede permissão de operar este equipamento.</p>
    </OperationConfirm>
  </section>
</template>

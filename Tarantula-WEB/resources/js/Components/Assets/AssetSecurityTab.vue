<script setup lang="ts">
import AssetCredentialsPanel from './AssetCredentialsPanel.vue';
import AssetHostKeysPanel from './AssetHostKeysPanel.vue';
import AssetRestTrustPanel from './AssetRestTrustPanel.vue';
import AssetTransportPanel from './AssetTransportPanel.vue';
import type { SecurityOps } from '../../lib/operations';

// Segurança (03-T5/T9/T13): como o AGENT chega ao equipamento sem entregar credencial a quem não deve. Credenciais vinculadas, chaves de
// host SSH, âncora TLS do REST e Telnet. Cada painel mostra o que o SERVER leu e só oferece mudar o que o papel pode; quem decide é o SERVER.
defineProps<{ organizationId: string; assetId: string; hostname: string; managementIp: string | null; security: SecurityOps }>();
</script>

<template>
  <div class="v3-stack">
    <AssetCredentialsPanel :organization-id="organizationId" :asset-id="assetId" :hostname="hostname" :is-administrator="security.isAdministrator" :credentials="security.credentials" />
    <AssetHostKeysPanel :organization-id="organizationId" :asset-id="assetId" :hostname="hostname" :keys="security.hostKeys" :is-administrator="security.isAdministrator" />
    <AssetRestTrustPanel :organization-id="organizationId" :asset-id="assetId" :hostname="hostname" :management-ip="managementIp" :trust="security.restTrust" :is-administrator="security.isAdministrator" />
    <AssetTransportPanel :organization-id="organizationId" :asset-id="assetId" :hostname="hostname" :org="security.orgTransport" :asset="security.assetTransport" :is-administrator="security.isAdministrator" />
  </div>
</template>

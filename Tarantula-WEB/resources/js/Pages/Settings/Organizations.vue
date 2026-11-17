<script setup lang="ts">
import { Link } from '@inertiajs/vue3';
import OrganizationsPanel from '../../Components/OrganizationsPanel.vue';
import PasswordCheckPanel from '../../Components/PasswordCheckPanel.vue';
import SecondFactorPolicyPanel from '../../Components/SecondFactorPolicyPanel.vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';

type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
type Organization = { id: string; name: string; status: 'active' | 'suspended'; revision: number };
type Check = { state: 'ready' | 'forbidden' | 'unavailable'; enabled?: boolean; revision?: number };
type Policy = { state: 'ready' | 'forbidden' | 'blocked' | 'unavailable'; required?: boolean; revision?: number; members_without_factor?: number | null };
defineProps<{
  user: User | null; organizations: Organization[]; nextCursor?: string | null; serverState: 'ready' | 'unavailable'; success?: string | null;
  passwordChecks: Record<string, Check>; secondFactorPolicies: Record<string, Policy>; restricted: boolean;
}>();
</script>

<template>
  <SettingsLayout active="organizations" subtitle="Organizações da instalação" :user="user" :server-state="serverState">
    <!-- Troca de senha pendente (DEC-108): o SERVER só libera o interruptor; o resto da administração volta com a troca. -->
    <div v-if="restricted" class="notice" data-tone="warn" role="alert">
      Sua senha precisa ser trocada antes de continuar. Enquanto isso o SERVER libera só o interruptor da consulta de senhas.
      <Link href="/settings/security">Trocar a senha</Link>
      <template v-if="organizations.length === 0"> A lista de organizações não está disponível enquanto a senha não for trocada; um administrador global ou outro administrador da organização pode desligar a consulta.</template>
    </div>
    <OrganizationsPanel v-else :user="user" :organizations="organizations" :next-cursor="nextCursor" :server-state="serverState" :success="success" base-path="/settings/organizations" />
    <p v-if="restricted && success" class="notice" data-tone="ok" role="status">{{ success }}</p>
    <PasswordCheckPanel :organizations="organizations" :checks="passwordChecks" :server-state="serverState" />
    <SecondFactorPolicyPanel v-if="!restricted" :organizations="organizations" :policies="secondFactorPolicies" :server-state="serverState" />
  </SettingsLayout>
</template>

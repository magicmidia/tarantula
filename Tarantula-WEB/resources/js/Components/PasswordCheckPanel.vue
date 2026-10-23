<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { computed, ref } from 'vue';
import { forgetIdempotencyKey, idempotencyKey } from '../lib/idempotency';
import { confirmEnable } from '../lib/passwordCheck';

// Interruptor "Consulta remota de senhas" por organização (DEC-063/098/108). O estado vem do GET do SERVER; o interruptor
// só muda depois que o SERVER confirma (a página é recarregada com o valor dele), nunca por otimismo.
type Organization = { id: string; name: string; status: 'active' | 'suspended' };
type Check = { state: 'ready' | 'forbidden' | 'unavailable'; enabled?: boolean; revision?: number; affected_accounts?: number | null };
const props = defineProps<{ organizations: Organization[]; checks: Record<string, Check>; serverState: 'ready' | 'unavailable' }>();

const pending = ref('');
const failure = ref<{ id: string; message: string } | null>(null);

const rows = computed(() => props.organizations.filter((organization) => props.checks[organization.id]?.state !== 'forbidden'));
const allForbidden = computed(() => props.organizations.length > 0 && rows.value.length === 0);

async function toggle(organization: Organization, event: Event): Promise<void> {
  const input = event.target as HTMLInputElement;
  const check = props.checks[organization.id];
  const next = input.checked;
  input.checked = check?.enabled === true; // volta ao valor do SERVER; só a resposta dele muda o interruptor
  if (!check || check.state !== 'ready' || typeof check.revision !== 'number' || pending.value) return;
  if (next && !window.confirm(confirmEnable(check.affected_accounts))) return;
  const scope = `password-check-${organization.id}`;
  const key = await idempotencyKey(scope, { enabled: next, revision: check.revision });
  pending.value = organization.id;
  failure.value = null;
  router.patch(`/organizations/${encodeURIComponent(organization.id)}/password-check`, {
    enabled: next, revision: check.revision, idempotency_key: key,
  }, {
    preserveScroll: true,
    onSuccess: () => forgetIdempotencyKey(scope),
    onError: (problems) => { failure.value = { id: organization.id, message: String(problems.password_check || 'A alteração não foi aplicada.') }; },
    onFinish: () => { pending.value = ''; },
  });
}
</script>

<template>
  <section class="panel" aria-labelledby="password-check-org-title" :aria-busy="Boolean(pending)">
    <div>
      <h2 id="password-check-org-title" class="panel-title">Consulta remota de senhas</h2>
      <p class="panel-desc">Confere novas senhas contra vazamentos conhecidos antes de aceitá-las. Desligada por padrão.</p>
    </div>
    <p class="notice" role="note">
      Falha fechada: com a consulta ligada e o serviço indisponível, o cadastro e a troca de senha ficam bloqueados até o serviço voltar ou até um administrador desligar a consulta. Desligar libera a troca de senha na hora. A lista local de senhas bloqueadas vale sempre.
    </p>

    <div v-if="serverState === 'unavailable'" class="state state-error" role="alert">
      <strong>Não foi possível consultar o SERVER.</strong>
      <span>O estado da consulta não está atualizado e nada foi alterado.</span>
      <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
    </div>
    <div v-else-if="organizations.length === 0" class="state">
      <strong>Nenhuma organização disponível</strong>
      <span>O interruptor aparece quando houver uma organização em que você seja administrador.</span>
    </div>
    <div v-else-if="allForbidden" class="state">
      <strong>Sem permissão</strong>
      <span>Somente administradores globais ou da organização ligam e desligam a consulta de senhas.</span>
    </div>
    <ul v-else class="sub-list">
      <li v-for="organization in rows" :key="organization.id" class="sub-row">
        <div class="sub-copy">
          <label class="switch-row" :data-disabled="checks[organization.id]?.state !== 'ready' || Boolean(pending) || undefined">
            <span>
              <span class="switch-name">{{ organization.name }}</span>
              <span class="switch-hint">
                <template v-if="checks[organization.id]?.state === 'ready'">{{ checks[organization.id].enabled ? 'Consulta ligada' : 'Consulta desligada' }} · revisão {{ checks[organization.id].revision }}</template>
                <template v-else>Estado indisponível agora</template>
                <template v-if="organization.status === 'suspended'"> · organização suspensa (somente administrador global altera)</template>
              </span>
            </span>
            <input
              class="switch-input" type="checkbox" role="switch"
              :checked="checks[organization.id]?.enabled === true"
              :disabled="checks[organization.id]?.state !== 'ready' || Boolean(pending)"
              :aria-label="`Consulta remota de senhas da organização ${organization.name}`"
              :aria-describedby="failure?.id === organization.id ? `password-check-error-${organization.id}` : undefined"
              @change="toggle(organization, $event)"
            >
            <span class="switch-track" aria-hidden="true"></span>
          </label>
          <p v-if="failure?.id === organization.id" :id="`password-check-error-${organization.id}`" class="field-error" role="alert">{{ failure.message }}</p>
        </div>
      </li>
    </ul>
  </section>
</template>

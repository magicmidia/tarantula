<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { computed, ref } from 'vue';
import { forgetIdempotencyKey, idempotencyKey } from '../lib/idempotency';
import { reauthBody, reauthIssue, reauthLabel, reauthValid, useFactorOn } from '../lib/reauth';

// Interruptor "Segundo fator obrigatório" por organização (07-T21, DEC-139). Mesmo desenho do interruptor da consulta de
// senhas: o estado vem do GET do SERVER e só muda depois que ele confirma (a página recarrega com o valor dele). A prova
// fresca (código do autenticador; com o fator desligado, a senha atual) é digitada aqui, vai uma vez no corpo e é apagada
// depois de cada envio; LIGAR exige o código (o SERVER recusa a senha para ligar).
type Organization = { id: string; name: string; status: 'active' | 'suspended' };
type Policy = { state: 'ready' | 'forbidden' | 'blocked' | 'unavailable'; required?: boolean; revision?: number; members_without_factor?: number | null };
const props = defineProps<{ organizations: Organization[]; policies: Record<string, Policy>; serverState: 'ready' | 'unavailable' }>();

const factorOn = useFactorOn();
const proof = ref('');
const pending = ref('');
const failure = ref<{ id: string; message: string } | null>(null);

const rows = computed(() => props.organizations.filter((organization) => ['ready', 'blocked'].includes(props.policies[organization.id]?.state ?? '')));

function confirmOn(policy: Policy): string {
  const without = policy.members_without_factor;
  const effect = typeof without !== 'number' ? '- Não foi possível contar quantos membros estão sem o segundo fator.\n'
    : without === 0 ? ''
      : `- ${without === 1 ? '1 membro está' : `${without} membros estão`} sem o segundo fator e ficará(ão) bloqueado(s) nesta organização até ligá-lo.\n`;
  return 'Exigir o segundo fator de todos os membros desta organização?\n\n' + effect
    + '- Quem tem vínculo ativo aqui não poderá desligar o segundo fator.\n'
    + '- As outras organizações da mesma conta não são afetadas.';
}

async function toggle(organization: Organization, event: Event): Promise<void> {
  const input = event.target as HTMLInputElement;
  const policy = props.policies[organization.id];
  const next = input.checked;
  input.checked = policy?.required === true; // volta ao valor do SERVER; só a resposta dele muda o interruptor
  if (!policy || policy.state !== 'ready' || typeof policy.revision !== 'number' || pending.value) return;
  if (next && !factorOn.value) { failure.value = { id: organization.id, message: 'Para exigir o segundo fator o seu precisa estar ligado (a senha não vale para ligar). Ligue-o em Configurações > Segurança.' }; return; }
  if (!reauthValid(next ? true : factorOn.value, proof.value)) { failure.value = { id: organization.id, message: reauthIssue(next ? true : factorOn.value) }; return; }
  if (next && !window.confirm(confirmOn(policy))) return;
  const scope = `second-factor-${organization.id}`;
  const content = { required: next, revision: policy.revision };
  const key = await idempotencyKey(scope, content);
  pending.value = organization.id;
  failure.value = null;
  router.patch(`/organizations/${encodeURIComponent(organization.id)}/second-factor-policy`, { ...content, idempotency_key: key, ...reauthBody(factorOn.value, proof.value) }, {
    preserveScroll: true,
    onSuccess: () => forgetIdempotencyKey(scope),
    onError: (problems) => { failure.value = { id: organization.id, message: String(problems.second_factor || 'A alteração não foi aplicada.') }; },
    onFinish: () => { pending.value = ''; proof.value = ''; },
  });
}
</script>

<template>
  <section class="panel" aria-labelledby="second-factor-org-title" :aria-busy="Boolean(pending)">
    <div>
      <h2 id="second-factor-org-title" class="panel-title">Segundo fator obrigatório</h2>
      <p class="panel-desc">Exige o segundo fator (TOTP) de todos os membros da organização. Desligado por padrão.</p>
    </div>
    <p class="notice" role="note">
      Ligado, quem tem vínculo ativo na organização não pode desligar o próprio segundo fator, e quem já está sem ele fica bloqueado nesta organização até ligá-lo de novo em Configurações > Segurança. Outras organizações da mesma conta seguem normalmente. Ligar exige o código do autenticador; desligar aceita o código ou, com o seu segundo fator desligado, a senha atual.
    </p>

    <div v-if="serverState === 'unavailable'" class="state state-error" role="alert">
      <strong>Não foi possível consultar o SERVER.</strong>
      <span>O estado não está atualizado e nada foi alterado.</span>
      <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
    </div>
    <div v-else-if="rows.length === 0" class="state">
      <strong>Nenhuma organização disponível</strong>
      <span>O interruptor aparece para as organizações em que você seja administrador.</span>
    </div>
    <template v-else>
      <div class="field">
        <label for="second-factor-proof">{{ reauthLabel(factorOn) }}</label>
        <input id="second-factor-proof" v-model="proof" class="ui-input" :type="factorOn ? 'text' : 'password'" :inputmode="factorOn ? 'numeric' : undefined"
          :maxlength="factorOn ? 6 : 1024" spellcheck="false" autocomplete="off" autocapitalize="off" data-1p-ignore data-lpignore="true" aria-describedby="second-factor-proof-hint">
        <p id="second-factor-proof-hint" class="field-hint">Digite a prova e use o interruptor da organização. Ela vale uma vez e é apagada depois de cada envio.</p>
      </div>
      <ul class="sub-list">
        <li v-for="organization in rows" :key="organization.id" class="sub-row">
          <div class="sub-copy">
            <label class="switch-row" :data-disabled="policies[organization.id]?.state !== 'ready' || Boolean(pending) || undefined">
              <span>
                <span class="switch-name">{{ organization.name }}</span>
                <span class="switch-hint">
                  <template v-if="policies[organization.id]?.state === 'ready'">{{ policies[organization.id].required ? 'Segundo fator obrigatório' : 'Segundo fator opcional' }} · revisão {{ policies[organization.id].revision }}<template v-if="typeof policies[organization.id].members_without_factor === 'number'"> · {{ policies[organization.id].members_without_factor }} membro(s) sem o fator</template></template>
                  <template v-else>Bloqueada para você: o seu segundo fator está desligado e esta organização o exige. Ligue-o em Configurações > Segurança.</template>
                  <template v-if="organization.status === 'suspended'"> · organização suspensa (somente administrador global altera)</template>
                </span>
              </span>
              <input
                class="switch-input" type="checkbox" role="switch"
                :checked="policies[organization.id]?.required === true"
                :disabled="policies[organization.id]?.state !== 'ready' || Boolean(pending)"
                :aria-label="`Segundo fator obrigatório na organização ${organization.name}`"
                :aria-describedby="failure?.id === organization.id ? `second-factor-error-${organization.id}` : undefined"
                @change="toggle(organization, $event)"
              >
              <span class="switch-track" aria-hidden="true"></span>
            </label>
            <p v-if="failure?.id === organization.id" :id="`second-factor-error-${organization.id}`" class="field-error" role="alert">{{ failure.message }}</p>
          </div>
        </li>
      </ul>
    </template>
  </section>
</template>

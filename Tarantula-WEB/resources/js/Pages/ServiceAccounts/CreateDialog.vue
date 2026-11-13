<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { computed, useId, watch } from 'vue';
import FieldError from '../../Components/FieldError.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import { roleName, type RoleCatalog } from '../../lib/accessCatalog';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { ACCOUNT_ROLES, scopeGroups } from '../../lib/serviceAccounts';

// Nova conta de serviço. A conta pertence à organização e a quem a cria (o dono) e age como essa pessoa, restrita ao papel e aos escopos
// escolhidos. Quais escopos existem para cada papel é do SERVER (`GET /roles`, `service_eligible`); a conta nunca pode ter mais poder que o dono.
const props = defineProps<{ organizationId: string; roles: RoleCatalog }>();
const emit = defineEmits<{ close: [] }>();

const id = useId();
const form = useForm({ name: '', description: '', role: 'reader', scopes: [] as string[], idempotency_key: '' });
const errors = computed(() => form.errors as Record<string, string>);
const groups = computed(() => scopeGroups(props.roles.data, form.role));
const known = computed(() => new Set([...groups.value.base, ...groups.value.extra].map((permission) => permission.id)));
const catalogReady = computed(() => props.roles.state === 'ready');
// Trocar o papel descarta os escopos que o novo papel não oferece (o SERVER confere de novo no envio).
watch(() => form.role, () => { form.scopes = form.scopes.filter((scope) => known.value.has(scope)); });

async function submit() {
  form.clearErrors();
  const content = { name: form.name.trim(), description: form.description.trim(), role: form.role, scopes: [...form.scopes].sort() };
  const key = await idempotencyKey('service-account:new', content);
  form.transform(() => ({ ...content, idempotency_key: key })).post(`/organizations/${encodeURIComponent(props.organizationId)}/service-accounts`, {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey('service-account:new'); emit('close'); },
  });
}
</script>

<template>
  <ModalDialog title="Nova conta de serviço" subtitle="Credencial nomeada para automação, como a CLI sem terminal. Ela age como você, com menos poder." @close="emit('close')">
    <form autocomplete="off" @submit.prevent="submit">
      <div class="dlg-body">
        <div class="field wide">
          <label :for="`${id}-name`">Nome <span class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-name`" v-model="form.name" class="ui-input" required maxlength="120" autofocus :aria-invalid="Boolean(errors.name)" :aria-describedby="errors.name ? `${id}-name-error` : undefined">
          <FieldError :id="`${id}-name-error`" :message="errors.name" />
        </div>
        <div class="field wide">
          <label :for="`${id}-description`">Descrição</label>
          <input :id="`${id}-description`" v-model="form.description" class="ui-input" maxlength="500" :aria-invalid="Boolean(errors.description)" :aria-describedby="errors.description ? `${id}-description-error` : undefined">
          <FieldError :id="`${id}-description-error`" :message="errors.description" />
        </div>
        <div class="field wide">
          <label :for="`${id}-role`">Papel da conta</label>
          <span class="ui-select"><select :id="`${id}-role`" v-model="form.role" class="ui-input" :aria-invalid="Boolean(errors.role)">
            <option v-for="role in ACCOUNT_ROLES" :key="role" :value="role">{{ roleName(roles.data, role) }}</option>
          </select></span>
          <p class="field-hint">O papel não muda depois. A conta nunca é administradora e nunca tem mais poder que você.</p>
          <FieldError :id="`${id}-role-error`" :message="errors.role" />
        </div>
        <p v-if="!catalogReady" class="notice wide" data-tone="err" role="alert">Não foi possível carregar os escopos do SERVER. Feche e tente de novo.</p>
        <fieldset v-else class="field wide rule-fieldset" :aria-describedby="errors.scopes ? `${id}-scopes-error` : undefined">
          <legend>Escopos <span class="req" aria-hidden="true">*</span></legend>
          <p class="field-hint">O token só alcança o que marcar aqui, dentro do papel da conta. Operar equipamento ainda exige a permissão de operação concedida a você, por ativo e com validade.</p>
          <template v-for="group in [{ title: 'Leitura', items: groups.base }, { title: `Só do papel ${roleName(roles.data, form.role)}`, items: groups.extra }]" :key="group.title">
            <p v-if="group.items.length" class="field-hint strong">{{ group.title }}</p>
            <label v-for="permission in group.items" :key="permission.id" class="rule-check">
              <input v-model="form.scopes" type="checkbox" :value="permission.id">
              <span>{{ permission.label }} <span class="mono field-hint">{{ permission.id }}</span><span v-if="permission.access === 'grant_required'" class="field-hint"> · exige permissão concedida a você</span></span>
            </label>
          </template>
          <FieldError :id="`${id}-scopes-error`" :message="errors.scopes" />
        </fieldset>
        <p v-if="errors.account" class="notice wide" data-tone="err" role="alert">{{ errors.account }}</p>
      </div>
      <div class="dlg-foot">
        <span class="field-hint">A conta nasce sem token: emitir um é o passo seguinte.</span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline" type="button" @click="emit('close')">Cancelar</button>
          <button class="ui-btn ui-btn-primary" type="submit" :disabled="form.processing || !catalogReady || form.scopes.length === 0">{{ form.processing ? 'Aguardando o SERVER…' : 'Criar conta' }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>

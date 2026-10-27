<script setup lang="ts">
import { router, useForm } from '@inertiajs/vue3';
import { computed, ref, watch } from 'vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';

type User = { username: string; display_name: string; is_global_administrator: boolean };
const props = defineProps<{
  user: User | null; serverState: 'ready' | 'unavailable'; organizationId: string; state: 'ready' | 'forbidden' | 'unavailable';
  policy: { local_copy_allowed: boolean; revision: number } | null; success?: string | null;
}>();

const form = useForm({ local_copy_allowed: props.policy?.local_copy_allowed ?? false, revision: props.policy?.revision ?? 1 });
const errors = computed(() => form.errors as Record<string, string>);
const changed = computed(() => props.policy !== null && form.local_copy_allowed !== props.policy.local_copy_allowed);
watch(() => props.policy?.revision, () => {
  form.defaults({ local_copy_allowed: props.policy?.local_copy_allowed ?? false, revision: props.policy?.revision ?? 1 });
  form.reset();
});

const confirming = ref(false);
const understood = ref(false);
function requestSave() {
  form.clearErrors();
  if (form.local_copy_allowed) { understood.value = false; confirming.value = true; } else void save();
}
async function save() {
  const scope = `credential-policy:${props.organizationId}`;
  const content = { local_copy_allowed: form.local_copy_allowed, revision: form.revision };
  const key = await idempotencyKey(scope, content);
  form.transform(() => ({ ...content, idempotency_key: key })).put(`/organizations/${encodeURIComponent(props.organizationId)}/credential-policy`, {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); confirming.value = false; },
    onError: () => { confirming.value = false; },
  });
}
</script>

<template>
  <SettingsLayout active="credential-policy" subtitle="Entrega de credenciais aos AGENTs" :user="user" :server-state="serverState">
    <div v-if="state === 'forbidden'" class="panel">
      <div class="state">
        <strong>Sem permissão para ver a política de entrega</strong>
        <span>Só administradores da organização e administradores globais leem e mudam a entrega de credenciais aos AGENTs.</span>
      </div>
    </div>
    <div v-else-if="state === 'unavailable' || !policy" class="panel">
      <div class="state state-error" role="alert">
        <strong>Não foi possível consultar a política de entrega</strong>
        <span>O SERVER não respondeu. Nada foi alterado.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
      </div>
    </div>

    <form v-else class="panel" aria-labelledby="delivery-title" @submit.prevent="requestSave">
      <div>
        <h2 id="delivery-title" class="panel-title">Entrega de credenciais aos AGENTs</h2>
        <p class="panel-desc">Se o SERVER pode entregar uma cópia local das credenciais aos AGENTs desta organização (DEC-021).</p>
      </div>
      <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
      <p v-if="errors.policy" class="notice" data-tone="err" role="alert">{{ errors.policy }}</p>
      <p v-if="errors.revision" class="notice" data-tone="err" role="alert">{{ errors.revision }}</p>
      <p class="notice" :data-tone="policy.local_copy_allowed ? 'warn' : undefined" role="status">
        <strong>{{ policy.local_copy_allowed ? 'Cópia local autorizada.' : 'Cópia local proibida (padrão).' }}</strong>
        {{ policy.local_copy_allowed ? 'Os AGENTs podem receber as credenciais e guardá-las cifradas no cofre local, conforme a configuração da organização.' : 'Nenhuma credencial é entregue a nenhum AGENT desta organização.' }}
      </p>

      <label class="switch-row">
        <span><span class="switch-name">Permitir cópia local das credenciais no AGENT</span><span class="switch-hint">Desligado, o SERVER não entrega credenciais a nenhum AGENT. Ligado, ele pode entregá-las.</span></span>
        <input v-model="form.local_copy_allowed" class="switch-input" type="checkbox" role="switch"><span class="switch-track" aria-hidden="true"></span>
      </label>

      <ul class="v4-rules" aria-label="O que a política significa">
        <li>A cópia local no AGENT nunca é presumida: sem esta autorização, um AGENT isolado do SERVER só autentica se a organização tiver outro caminho aprovado (por exemplo um cofre externo acessível).</li>
        <li>Ao proibir, o SERVER para de entregar e o AGENT descarta as cópias que tem no próximo contato com ele; um AGENT sem contato mantém a cópia até voltar a falar com o SERVER.</li>
        <li>Rotacionar um segredo invalida o que foi entregue para a revisão antiga.</li>
      </ul>

      <div class="panel-actions">
        <p class="field-hint">Revisão {{ policy.revision }}<template v-if="policy.revision === 1"> (padrão: nunca gravada)</template></p>
        <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing || !changed">{{ form.processing ? 'Gravando…' : form.local_copy_allowed ? 'Revisar e gravar…' : 'Gravar política' }}</button>
      </div>
    </form>

    <ModalDialog v-if="confirming" title="Autorizar a cópia local" subtitle="Os AGENTs passam a poder receber credenciais." @close="confirming = false">
      <form @submit.prevent="save">
        <div class="dlg-body">
          <p class="wide">Com a cópia local autorizada, o SERVER pode entregar credenciais aos AGENTs desta organização, que as guardam no cofre local cifrado. Um AGENT comprometido passa a ter material de acesso aos dispositivos dele.</p>
          <label class="check wide"><input v-model="understood" type="checkbox"> Entendo e autorizo a entrega de cópia local das credenciais aos AGENTs desta organização.</label>
          <p v-if="errors.policy" class="notice wide" data-tone="err" role="alert">{{ errors.policy }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="confirming = false">Cancelar</button>
            <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="!understood || form.processing">{{ form.processing ? 'Gravando…' : 'Autorizar' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>
  </SettingsLayout>
</template>

<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { computed, onMounted, ref, useId } from 'vue';
import FieldError from './FieldError.vue';
import ModalDialog from './ModalDialog.vue';
import { formatUnix } from '../lib/activity';
import { forgetIdempotencyKey, idempotencyKey } from '../lib/idempotency';
import { requestJson } from '../lib/jsonApi';

// Relatório de problema (04-T11/T14): o SERVER monta um pacote SANITIZADO (sem configuração de equipamento, comandos, segredos, endereços ou
// dados de outras contas) que vale 24 h e fica para download. Nada é enviado a terceiros; descrição com segredo suspeito volta como erro do campo.
const props = defineProps<{ organizationId: string; screen: string }>();
const emit = defineEmits<{ close: [] }>();

const id = useId();
const form = useForm({ screen: props.screen, description: '', agent_id: '', report: '' });
const errors = computed(() => form.errors as Record<string, string>);
const result = ref<{ id: string; size_bytes: number; expires_at_unix_seconds: number } | null>(null);
const agents = ref<{ state: string; data: { id: string; label: string | null; binding_status: string }[]; canReport?: boolean } | null>(null);
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}`);

onMounted(async () => {
  const response = await requestJson<{ state: string; data: { id: string; label: string | null; binding_status: string }[]; canReport?: boolean }>('GET', `${base.value}/agents/list`);
  agents.value = response.ok ? response.body : { state: 'unavailable', data: [] };
});

async function submit() {
  form.clearErrors();
  const content = { screen: form.screen, description: form.description.trim(), agent_id: form.agent_id };
  const scope = `problem-report:${props.organizationId}`;
  const key = await idempotencyKey(scope, content);
  form.transform(() => ({ ...content, idempotency_key: key })).post(`${base.value}/problem-reports`, {
    preserveScroll: true, preserveState: true,
    onSuccess: (page) => {
      forgetIdempotencyKey(scope);
      const report = (page.props as { problemReport?: { id: string; size_bytes: number; expires_at_unix_seconds: number } | null }).problemReport;
      if (report) result.value = report;
    },
  });
}
const kb = (bytes: number) => `${Math.max(1, Math.round(bytes / 1024))} KiB`;
</script>

<template>
  <ModalDialog title="Reportar problema" subtitle="Gera um pacote de diagnóstico sanitizado, só para download: nada é enviado a terceiros." @close="emit('close')">
    <div v-if="result" class="dlg-body" role="status">
      <p class="notice wide" data-tone="ok"><strong>Relatório gerado.</strong> {{ kb(result.size_bytes) }}, disponível para download até {{ formatUnix(result.expires_at_unix_seconds) }} (24 horas).</p>
      <p class="wide field-hint">O pacote traz versões, estado do SERVER, contadores e as últimas entradas do log do AGENT escolhido, já sanitizadas, e o que você escreveu. Nunca traz configuração de equipamento, comandos, segredos, endereços ou e-mails de outras contas.</p>
      <div class="wide"><a class="ui-btn ui-btn-primary ui-btn-lg" :href="`${base}/problem-reports/${encodeURIComponent(result.id)}/download`">Baixar relatório</a></div>
    </div>
    <form v-else autocomplete="off" @submit.prevent="submit">
      <div class="dlg-body">
        <p v-if="agents && agents.canReport === false" class="notice wide" data-tone="warn" role="status">Só administradores e operadores geram relatório de problema. Sua conta apenas consulta: o SERVER recusaria o pedido, então o botão está desabilitado.</p>
        <div class="field wide">
          <label :for="`${id}-screen`">Tela</label>
          <input :id="`${id}-screen`" class="ui-input mono" :value="form.screen" readonly :aria-describedby="`${id}-screen-hint`">
          <p :id="`${id}-screen-hint`" class="field-hint">Preenchida pela WEB com a tela em que você está.</p>
          <FieldError :id="`${id}-screen-error`" :message="errors.screen" />
        </div>
        <div class="field wide">
          <label :for="`${id}-description`">O que aconteceu</label>
          <textarea :id="`${id}-description`" v-model="form.description" class="ui-input" rows="5" maxlength="2000" autofocus :aria-invalid="Boolean(errors.description)" :aria-describedby="errors.description ? `${id}-description-error` : `${id}-description-hint`"></textarea>
          <p :id="`${id}-description-hint`" class="field-hint">Até 2.000 caracteres. Não cole senhas, tokens ou chaves: o SERVER recusa um texto que pareça conter segredo.</p>
          <FieldError :id="`${id}-description-error`" :message="errors.description" />
        </div>
        <div class="field wide">
          <label :for="`${id}-agent`">Incluir o diagnóstico de um AGENT</label>
          <span class="ui-select"><select :id="`${id}-agent`" v-model="form.agent_id" class="ui-input" :disabled="!agents || agents.state !== 'ready'" :aria-invalid="Boolean(errors.agent_id)">
            <option value="">Nenhum (só o estado do SERVER)</option>
            <option v-for="agent in agents?.data ?? []" :key="agent.id" :value="agent.id">{{ agent.label ?? agent.id.slice(0, 8) }}{{ agent.binding_status === 'active' ? '' : ' (vínculo encerrado)' }}</option>
          </select></span>
          <p class="field-hint">{{ agents && agents.state !== 'ready' ? 'Não foi possível listar os AGENTs agora; o relatório sai sem o diagnóstico de AGENT.' : `Leva os contadores e as últimas 200 entradas já sanitizadas do log do AGENT.${agents && agents.data.length >= 100 ? ' A lista mostra só os 100 primeiros AGENTs; os demais não aparecem aqui.' : ''}` }}</p>
          <FieldError :id="`${id}-agent-error`" :message="errors.agent_id" />
        </div>
        <p v-if="errors.report" class="notice wide" data-tone="err" role="alert">{{ errors.report }}</p>
      </div>
      <div class="dlg-foot">
        <span></span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Cancelar</button>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing || (agents !== null && agents.canReport === false)">{{ form.processing ? 'Gerando…' : 'Gerar relatório' }}</button>
        </div>
      </div>
    </form>
    <div v-if="result" class="dlg-foot"><span></span><div class="dlg-actions"><button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Fechar</button></div></div>
  </ModalDialog>
</template>

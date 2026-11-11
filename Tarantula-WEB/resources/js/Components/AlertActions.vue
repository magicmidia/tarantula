<script setup lang="ts">
import { computed, ref } from 'vue';
import OperationConfirm from './Assets/OperationConfirm.vue';
import { actionsFor, silenceCeilingHours, silenceOptionsFor, typeLabel, type Alert, type Caps } from '../lib/alerts';
import { useAction } from '../lib/useAction';

// Reconhecer, silenciar e resolver à mão. O botão só aparece quando a capacidade e o estado o permitem, mas quem decide é o SERVER:
// ele confere papel, estado, revisão (`If-Match`) e o teto do silêncio (7 dias operador, 30 administrador) pelo relógio central.
const props = defineProps<{ organizationId: string; alert: Alert; caps: Caps; compact?: boolean }>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/alerts/${encodeURIComponent(props.alert.id)}`);
const can = computed(() => actionsFor(props.alert, props.caps));
const ack = useAction(`alert-ack:${props.alert.id}`);
const silence = useAction(`alert-silence:${props.alert.id}`);
const resolve = useAction(`alert-resolve:${props.alert.id}`);
const options = computed(() => silenceOptionsFor(props.caps));
const hours = ref(options.value.find((option) => option.hours === 24)?.hours ?? options.value[0].hours);
const dialog = ref<'silence' | 'resolve' | null>(null);
const rowError = computed(() => ack.errors.value.alert ?? ack.errors.value.revision ?? '');
const dialogError = computed(() => (dialog.value === 'silence' ? silence : resolve).errors.value.alert ?? (dialog.value === 'silence' ? silence.errors.value.hours : '') ?? '');

function acknowledge() { void ack.run('post', `${base.value}/acknowledge`, { revision: props.alert.revision }); }
function open(kind: 'silence' | 'resolve') { silence.form.clearErrors(); resolve.form.clearErrors(); dialog.value = kind; }
function confirm() {
  const done = () => { dialog.value = null; };
  if (dialog.value === 'silence') void silence.run('post', `${base.value}/silence`, { revision: props.alert.revision, hours: hours.value }, done);
  else void resolve.run('post', `${base.value}/resolve`, { revision: props.alert.revision, confirm: true }, done);
}
</script>

<template>
  <div v-if="can.acknowledge || can.silence || can.resolve" class="alert-actions" :class="{ 'alert-actions-compact': compact }">
    <button v-if="can.acknowledge" class="alert-btn alert-btn-main" type="button" :disabled="ack.form.processing" @click="acknowledge">{{ ack.form.processing ? 'Reconhecendo…' : 'Reconhecer' }}</button>
    <button v-if="can.silence" class="alert-btn alert-btn-ghost" type="button" @click="open('silence')">Silenciar…</button>
    <button v-if="can.resolve" class="alert-btn alert-btn-ghost" type="button" @click="open('resolve')">Resolver…</button>
    <span v-if="rowError" class="alert-error" role="alert">{{ rowError }}</span>
  </div>

  <OperationConfirm v-if="dialog" :title="dialog === 'silence' ? 'Silenciar alerta' : 'Resolver alerta'" :subtitle="typeLabel(alert.type)" :danger="dialog === 'resolve'" :error="dialogError"
    :busy="silence.form.processing || resolve.form.processing" :confirm-label="dialog === 'silence' ? 'Silenciar' : 'Resolver alerta'" :busy-label="dialog === 'silence' ? 'Silenciando…' : 'Resolvendo…'"
    @confirm="confirm" @close="dialog = null">
    <template v-if="dialog === 'silence'">
      <div class="field wide">
        <label for="silence-hours">Silenciar por</label>
        <span class="ui-select"><select id="silence-hours" v-model.number="hours" class="ui-input">
          <option v-for="option in options" :key="option.hours" :value="option.hours">{{ option.label }}</option>
        </select></span>
        <p class="field-hint">Seu papel silencia por até {{ silenceCeilingHours(caps) / 24 }} dias; o SERVER confere pelo relógio dele.</p>
      </div>
      <p class="wide">O silêncio só suspende as <strong>notificações</strong>: o alerta continua na lista, e se a condição passar ele se resolve sozinho. Se o silêncio terminar com o alerta ainda aberto, uma nova notificação sai.</p>
    </template>
    <p v-else class="wide">Resolver à mão <strong>encerra o alerta de forma final</strong>: ele não reabre (se a condição voltar, nasce um alerta novo). Só tipos de resolução manual podem ser resolvidos por uma pessoa; os demais se resolvem quando a condição passa.</p>
  </OperationConfirm>
</template>

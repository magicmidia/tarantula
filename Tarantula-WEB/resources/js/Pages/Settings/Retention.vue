<script setup lang="ts">
import { router, useForm } from '@inertiajs/vue3';
import { computed, ref, useId, watch } from 'vue';
import FieldError from '../../Components/FieldError.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { draftChanged, draftOf, formatBytes, policyBody, policySentence, tightens, type PolicyDraft, type RetentionEstimate, type RetentionPolicy, type RetentionRun } from '../../lib/retention';

type User = { username: string; display_name: string; is_global_administrator: boolean };
const props = defineProps<{
  user: User | null; serverState: 'ready' | 'unavailable'; organizationId: string; state: 'ready' | 'forbidden' | 'unavailable';
  policy: RetentionPolicy | null; canManage: boolean; estimate: RetentionEstimate | null; estimateState: 'ready' | 'forbidden' | 'unavailable';
  lastRun?: RetentionRun | null; success?: string | null;
}>();

const id = useId();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/retention`);
const form = useForm<PolicyDraft & { revision: number }>({ ...draftOf(props.policy), revision: props.policy?.revision ?? 1 });
const errors = computed(() => form.errors as Record<string, string>);
const draft = computed<PolicyDraft>(() => ({ enabled: form.enabled, max_age_days: String(form.max_age_days ?? ''), keep_versions: String(form.keep_versions ?? '') }));
const changed = computed(() => draftChanged(props.policy, draft.value));
const needsConfirmation = computed(() => tightens(props.policy, draft.value));

// Resposta nova do SERVER (salvo, ou 412 com a política mais nova) substitui o formulário.
watch(() => props.policy?.revision, () => {
  form.defaults({ ...draftOf(props.policy), revision: props.policy?.revision ?? 1 });
  form.reset();
});

const confirmSave = ref(false);
const understood = ref(false);
function requestSave() {
  form.clearErrors();
  if (needsConfirmation.value) { understood.value = false; confirmSave.value = true; } else void save();
}
async function save() {
  const body = policyBody(draft.value);
  const scope = `retention-policy:${props.organizationId}`;
  const content = { ...body, revision: form.revision };
  const key = await idempotencyKey(scope, content);
  form.transform(() => ({ ...content, idempotency_key: key })).put(base.value, {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); confirmSave.value = false; },
    onError: () => { confirmSave.value = false; },
  });
}

const runOpen = ref(false);
const runConfirmed = ref(false);
const run = useForm({ confirm: false });
const runErrors = computed(() => run.errors as Record<string, string>);
function openRun() { run.clearErrors(); runConfirmed.value = false; runOpen.value = true; }
function execute() {
  run.transform(() => ({ confirm: true })).post(`${base.value}/runs`, { preserveScroll: true, onSuccess: () => { runOpen.value = false; } });
}

const policyText = computed(() => (props.policy ? policySentence(props.policy) : ''));
const estimateIsZero = computed(() => props.estimate !== null && props.estimate.versions === 0 && props.estimate.pending_files === 0);
</script>

<template>
  <SettingsLayout active="retention" subtitle="Retenção de versões" :user="user" :server-state="serverState">
    <div v-if="state === 'forbidden'" class="panel">
      <div class="state">
        <strong>Sem permissão para ver a retenção</strong>
        <span>Sua conta não tem vínculo ativo com esta organização, ou a organização está suspensa.</span>
      </div>
    </div>
    <div v-else-if="state === 'unavailable' || !policy" class="panel">
      <div class="state state-error" role="alert">
        <strong>Não foi possível consultar a política de retenção</strong>
        <span>O SERVER não respondeu ou devolveu uma resposta inesperada. Nada foi alterado e nada é removido por causa desta tela.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
      </div>
    </div>

    <template v-else>
      <form class="panel" aria-labelledby="retention-title" @submit.prevent="requestSave">
        <div>
          <h2 id="retention-title" class="panel-title">Retenção de versões</h2>
          <p class="panel-desc">Quantas configurações manter por dispositivo.</p>
        </div>
        <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
        <p v-if="errors.retention" class="notice" data-tone="err" role="alert">{{ errors.retention }}</p>
        <p v-if="errors.revision" class="notice" data-tone="err" role="alert">{{ errors.revision }}</p>
        <p class="notice" :data-tone="policy.enabled ? 'warn' : undefined" role="status"><strong>{{ policySentence(policy) }}</strong> A retenção é desligada por padrão: enquanto ninguém a ligar, o histórico é mantido por inteiro.</p>
        <p v-if="!canManage" class="notice" role="status">Só administradores da organização mudam a política, veem a estimativa e executam a retenção. Você pode consultar a política em vigor.</p>

        <fieldset class="v4-fieldset" :disabled="!canManage">
          <legend class="sr-only">Política de retenção</legend>
          <label class="switch-row">
            <span><span class="switch-name">Remover versões antigas do histórico</span><span class="switch-hint">Desligada, nenhuma versão é removida. Ligada, precisa de ao menos um critério.</span></span>
            <input v-model="form.enabled" class="switch-input" type="checkbox" role="switch"><span class="switch-track" aria-hidden="true"></span>
          </label>
          <div class="form-grid">
            <div class="field">
              <label :for="`${id}-age`">Idade máxima (dias)</label>
              <input :id="`${id}-age`" v-model="form.max_age_days" class="ui-input mono" inputmode="numeric" pattern="[0-9]{1,5}" maxlength="5" autocomplete="off" placeholder="Sem critério de idade" :aria-invalid="Boolean(errors.max_age_days)" :aria-describedby="errors.max_age_days ? `${id}-age-error` : `${id}-age-hint`">
              <p :id="`${id}-age-hint`" class="field-hint">De 1 a 36500. Conta da confirmação da versão no SERVER, não do horário do equipamento.</p>
              <FieldError :id="`${id}-age-error`" :message="errors.max_age_days" />
            </div>
            <div class="field">
              <label :for="`${id}-keep`">Manter as últimas (versões por dispositivo)</label>
              <input :id="`${id}-keep`" v-model="form.keep_versions" class="ui-input mono" inputmode="numeric" pattern="[0-9]{1,7}" maxlength="7" autocomplete="off" placeholder="Sem critério de quantidade" :aria-invalid="Boolean(errors.keep_versions)" :aria-describedby="errors.keep_versions ? `${id}-keep-error` : `${id}-keep-hint`">
              <p :id="`${id}-keep-hint`" class="field-hint">As mais novas pela ordem de chegada ao SERVER, também para dispositivos excluídos.</p>
              <FieldError :id="`${id}-keep-error`" :message="errors.keep_versions" />
            </div>
          </div>
          <FieldError :id="`${id}-enabled-error`" :message="errors.enabled" />
        </fieldset>

        <ul class="v4-rules" aria-label="Como a retenção decide">
          <li>Com idade <strong>e</strong> quantidade, uma versão só sai se passou da idade <strong>e</strong> está fora das mais novas. Com um critério só, vale esse.</li>
          <li>Nunca saem: a versão atual de um dispositivo ativo, as versões protegidas, as usadas por uma comparação, restauração, execução ou exportação em andamento, e o que o AGENT ainda não sincronizou.</li>
          <li>Uma mudança que deixa a retenção mais severa só vale depois de uma carência de 24 horas, contada pelo banco do SERVER. Desligar vale na hora.</li>
        </ul>

        <div class="panel-actions">
          <p class="field-hint">Revisão {{ policy.revision }}<template v-if="policy.revision === 1"> (padrão: nunca gravada)</template></p>
          <button v-if="canManage" class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing || !changed">{{ form.processing ? 'Gravando…' : needsConfirmation ? 'Revisar e gravar…' : 'Gravar política' }}</button>
        </div>
      </form>

      <section v-if="canManage" class="panel" aria-labelledby="estimate-title">
        <div class="panel-head">
          <div>
            <h2 id="estimate-title" class="panel-title">Estimativa do que sairia agora</h2>
            <p class="panel-desc">A mesma decisão da execução, sem remover nada. Vale para a política gravada, com a carência de 24 horas e o que é protegido ou está em uso.</p>
          </div>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload({ only: ['estimate', 'estimateState', 'lastRun', 'success'] })">Atualizar estimativa</button>
        </div>
        <div v-if="estimateState !== 'ready' || !estimate" class="state state-error" role="alert">
          <strong>Não foi possível obter a estimativa</strong>
          <span>O SERVER não respondeu. Sem estimativa, não execute a retenção.</span>
        </div>
        <template v-else>
          <dl class="v4-stats">
            <div><dt>Versões</dt><dd class="mono">{{ estimate.versions }}</dd></div>
            <div><dt>Dispositivos afetados</dt><dd class="mono">{{ estimate.assets }}</dd></div>
            <div><dt>Tamanho lógico</dt><dd class="mono">{{ formatBytes(estimate.logical_bytes) }}</dd></div>
            <div><dt>Arquivos a remover</dt><dd class="mono">{{ estimate.pending_files }}</dd></div>
          </dl>
          <p class="field-hint">Tamanho lógico é a soma das três representações de cada versão; os artefatos são deduplicados, então não é uso de disco. “Arquivos a remover” são restos de execuções anteriores.</p>
          <p v-if="!estimate.enabled" class="notice" role="status">A política gravada está desligada: o SERVER não escolhe nada para remover. O SERVER não calcula estimativa para uma política ainda não gravada; depois de gravar e ligar, esta tela passa a mostrar o efeito (zerado durante a carência de 24 horas).</p>
          <p v-else-if="estimateIsZero" class="notice" role="status">Nada a remover agora: ou nada passou do critério, ou a carência de 24 horas da última mudança ainda não terminou.</p>
        </template>
        <div class="panel-actions">
          <p class="field-hint">Executar remove de verdade o que a estimativa mostra, em uma rodada limitada; o que sobrar fica para a próxima rodada ou para a rotina agendada.</p>
          <button class="ui-btn ui-btn-outline ui-btn-danger ui-btn-lg" type="button" :disabled="!policy.enabled || estimateState !== 'ready'" @click="openRun">Executar retenção agora…</button>
        </div>
      </section>

      <section v-if="lastRun" class="panel" aria-labelledby="run-title">
        <h2 id="run-title" class="panel-title">Resultado da última execução</h2>
        <p class="notice" :data-tone="lastRun.complete ? 'ok' : 'warn'" role="status">{{ lastRun.complete ? 'Concluída: nada vencido ficou para trás.' : 'Parcial: ainda resta trabalho para a próxima rodada.' }}</p>
        <dl class="v4-stats">
          <div><dt>Versões removidas</dt><dd class="mono">{{ lastRun.versions }}</dd></div>
          <div><dt>Dispositivos afetados</dt><dd class="mono">{{ lastRun.assets }}</dd></div>
          <div><dt>Tamanho lógico</dt><dd class="mono">{{ formatBytes(lastRun.logical_bytes) }}</dd></div>
          <div><dt>Coletas removidas</dt><dd class="mono">{{ lastRun.collections }}</dd></div>
          <div><dt>Artefatos liberados</dt><dd class="mono">{{ lastRun.artifacts }} · {{ formatBytes(lastRun.artifact_bytes) }}</dd></div>
          <div><dt>Arquivos removidos</dt><dd class="mono">{{ lastRun.files_removed }}</dd></div>
          <div><dt>Arquivos que não saíram</dt><dd class="mono">{{ lastRun.files_failed }}</dd></div>
        </dl>
        <p v-if="lastRun.files_failed > 0" class="field-hint">Os arquivos que o armazenamento não removeu continuam marcados e a próxima execução tenta de novo.</p>
      </section>
    </template>

    <ModalDialog v-if="confirmSave && policy" title="Confirmar a política de retenção" subtitle="Antes de gravar, confira o efeito." @close="confirmSave = false">
      <form @submit.prevent="save">
        <div class="dlg-body">
          <p class="wide">Você vai gravar: <strong>{{ policySentence(policyBody(draft)) }}</strong></p>
          <div class="wide notice" role="note">
            <p v-if="estimate"><strong>Estimativa da política hoje gravada:</strong> {{ estimate.versions }} {{ estimate.versions === 1 ? 'versão' : 'versões' }} em {{ estimate.assets }} {{ estimate.assets === 1 ? 'dispositivo' : 'dispositivos' }} ({{ formatBytes(estimate.logical_bytes) }}).</p>
            <p v-else>Não há estimativa disponível agora.</p>
            <p>O SERVER não calcula o efeito de uma política ainda não gravada, e a nova só passa a remover depois de 24 horas. Nesse intervalo você pode voltar atrás desligando a retenção; versões já removidas não voltam.</p>
          </div>
          <label class="check wide"><input v-model="understood" type="checkbox"> Entendo que, depois da carência de 24 horas, o SERVER remove versões antigas do histórico de forma definitiva.</label>
          <p v-if="errors.retention" class="notice wide" data-tone="err" role="alert">{{ errors.retention }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="confirmSave = false">Cancelar</button>
            <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="!understood || form.processing">{{ form.processing ? 'Gravando…' : 'Gravar política' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>

    <ModalDialog v-if="runOpen && estimate" title="Executar a retenção agora" subtitle="A remoção é definitiva." @close="runOpen = false">
      <form @submit.prevent="execute">
        <div class="dlg-body">
          <p class="wide">A estimativa atual é de <strong>{{ estimate.versions }} {{ estimate.versions === 1 ? 'versão' : 'versões' }}</strong> em {{ estimate.assets }} {{ estimate.assets === 1 ? 'dispositivo' : 'dispositivos' }} ({{ formatBytes(estimate.logical_bytes) }} lógicos), mais {{ estimate.pending_files }} {{ estimate.pending_files === 1 ? 'arquivo pendente' : 'arquivos pendentes' }}. Versões protegidas ou em uso ficam.</p>
          <label class="check wide"><input v-model="runConfirmed" type="checkbox"> Confirmo remover agora, de forma definitiva, o que a política em vigor determina.</label>
          <p v-if="runErrors.retention" class="notice wide" data-tone="err" role="alert">{{ runErrors.retention }}</p>
          <p v-if="runErrors.confirm" class="notice wide" data-tone="err" role="alert">{{ runErrors.confirm }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="runOpen = false">Cancelar</button>
            <button class="ui-btn ui-btn-outline ui-btn-danger ui-btn-lg" type="submit" :disabled="!runConfirmed || run.processing">{{ run.processing ? 'Executando…' : 'Executar agora' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>
  </SettingsLayout>
</template>

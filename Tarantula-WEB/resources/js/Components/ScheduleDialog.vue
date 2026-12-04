<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { computed, useId } from 'vue';
import FieldError from './FieldError.vue';
import ModalDialog from './ModalDialog.vue';
import { forgetIdempotencyKey, idempotencyKey } from '../lib/idempotency';
import { AUTH_DAYS, scheduleDraft, type Pickers, type Schedule } from '../lib/schedules';

// Nova agenda. Criar uma agenda é o ATO de autorização do administrador: a validade é explícita e o SERVER exige a permissão de coleta do próprio
// administrador (dada por outro) cobrindo todos os dispositivos do alvo. Agenda de escrita não existe aqui; a de avaliação de política roda no SERVER
// sem tocar em equipamento. A cadência é cron em fuso IANA ou intervalo fixo.
const props = defineProps<{ organizationId: string; pickers: Pickers | undefined; schedule?: Schedule | null }>();
const emit = defineEmits<{ close: []; stale: [message: string] }>();

const id = useId();
const zone = (() => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch { return 'UTC'; } })();
const editing = computed(() => Boolean(props.schedule));
const form = useForm(scheduleDraft(props.schedule ?? null, zone));
const errors = computed(() => form.errors as Record<string, string>);
const collects = computed(() => form.kind !== 'policy_evaluation');
const loading = computed(() => props.pickers === undefined);

async function submit() {
  form.clearErrors();
  const content = { ...form.data(), name: form.name.trim() };
  const scope = props.schedule ? `schedule:${props.schedule.id}` : 'schedule:new';
  const key = await idempotencyKey(scope, content);
  const base = `/organizations/${encodeURIComponent(props.organizationId)}/schedules`;
  const send = form.transform(() => ({ ...content, idempotency_key: key }));
  const request = {
    preserveScroll: true, onSuccess: () => { forgetIdempotencyKey(scope); emit('close'); },
    // Revisão antiga: a lista já foi relida; a tela reabre o diálogo com a definição atual (nunca sobrescreve a mudança de outra pessoa).
    onError: (problems: Record<string, string>) => { if (problems.schedule && /mudou desde a leitura/.test(problems.schedule)) emit('stale', problems.schedule); },
  };
  if (props.schedule) send.put(`${base}/${encodeURIComponent(props.schedule.id)}`, request); else send.post(base, request);
}
const label = (a: { hostname: string | null; display_name: string | null; id: string }) => a.display_name ?? a.hostname ?? a.id;
</script>

<template>
  <ModalDialog :title="editing ? 'Editar agenda' : 'Nova agenda'" :subtitle="editing ? schedule?.name : 'Você autoriza a agenda ao criá-la, com validade explícita.'" @close="emit('close')">
    <form autocomplete="off" @submit.prevent="submit">
      <div class="dlg-body">
        <div class="field wide">
          <label :for="`${id}-name`">Nome <span class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-name`" v-model="form.name" class="ui-input" required maxlength="120" autofocus :aria-invalid="Boolean(errors.name)" :aria-describedby="errors.name ? `${id}-name-error` : undefined">
          <FieldError :id="`${id}-name-error`" :message="errors.name" />
        </div>
        <div class="field wide">
          <label :for="`${id}-kind`">Tipo</label>
          <span class="ui-select"><select :id="`${id}-kind`" v-model="form.kind" class="ui-input" :disabled="editing">
            <option value="config">Coleta de configuração</option><option value="facts">Coleta de fatos</option><option value="policy_evaluation">Avaliação de política (roda no SERVER)</option>
          </select></span>
          <p v-if="editing" class="field-hint">O tipo não muda depois de criada. Editar grava uma nova revisão e uma NOVA autorização sua (validade abaixo); o SERVER exige de novo a sua permissão de coleta, dada por outro administrador.</p>
          <p class="field-hint">{{ collects ? 'Coletar opera equipamento: o SERVER exige a sua permissão de coleta, dada por outro administrador, cobrindo todos os dispositivos do alvo. Não existe agenda que escreve no equipamento.' : 'Reavalia as políticas com dados já guardados; não toca em equipamento nem pede permissão de coleta.' }}</p>
        </div>
        <p v-if="loading" class="field-hint wide" role="status">Carregando as escolhas…</p>
        <p v-else-if="[pickers!.assets, pickers!.models, pickers!.policies, pickers!.sites].some((p) => p.state !== 'ready')" class="notice wide" data-tone="warn" role="alert">Parte das escolhas (dispositivos, modelos, sites ou políticas) não pôde ser carregada. O que faltar aparece desabilitado; o SERVER confere tudo no envio.</p>

        <template v-if="collects">
          <div class="field wide">
            <label :for="`${id}-model`">Modelo do equipamento <span class="req" aria-hidden="true">*</span></label>
            <span class="ui-select"><select :id="`${id}-model`" v-model="form.model_sha256" class="ui-input" required :disabled="!pickers || pickers.models.state !== 'ready'" :aria-invalid="Boolean(errors.model_sha256)">
              <option value="" disabled>Escolha o modelo</option>
              <option v-for="m in pickers?.models.data ?? []" :key="m.model_sha256" :value="m.model_sha256">{{ m.model_id }} v{{ m.version }}{{ m.vendor ? ` · ${m.vendor}` : '' }}</option>
            </select></span>
            <FieldError :id="`${id}-model-error`" :message="errors.model_sha256" />
          </div>
          <fieldset class="field wide rule-fieldset">
            <legend>Alvo</legend>
            <label class="rule-check"><input v-model="form.target_kind" type="radio" value="asset"> Um dispositivo</label>
            <span v-if="form.target_kind === 'asset'" class="ui-select"><select v-model="form.asset_id" class="ui-input" aria-label="Dispositivo" :disabled="!pickers || pickers.assets.state !== 'ready'">
              <option value="" disabled>Escolha o dispositivo</option>
              <option v-for="a in pickers?.assets.data ?? []" :key="a.id" :value="a.id">{{ label(a) }}</option>
            </select></span>
            <p v-if="form.target_kind === 'asset' && pickers?.assets.truncated" class="field-hint">A lista mostra os 100 primeiros dispositivos; para um alvo mais amplo use o filtro.</p>
            <label class="rule-check"><input v-model="form.target_kind" type="radio" value="filter"> Filtro (todo critério informado precisa casar)</label>
            <div v-if="form.target_kind === 'filter'" class="form-grid">
              <span class="ui-select"><select v-model="form.site_id" class="ui-input" aria-label="Site" :disabled="!pickers || pickers.sites.state !== 'ready'"><option value="">Qualquer site</option><option v-for="s in pickers?.sites.data ?? []" :key="s.id" :value="s.id">{{ s.name }}</option></select></span>
              <input v-model="form.tag" class="ui-input" maxlength="64" placeholder="Etiqueta" aria-label="Etiqueta">
              <input v-model="form.model" class="ui-input" maxlength="120" placeholder="Modelo do dispositivo" aria-label="Modelo do dispositivo">
            </div>
            <FieldError :id="`${id}-target-error`" :message="errors.target" />
          </fieldset>
        </template>
        <div v-else class="field wide">
          <label :for="`${id}-policy`">Política</label>
          <span class="ui-select"><select :id="`${id}-policy`" v-model="form.policy_id" class="ui-input" :disabled="!pickers || pickers.policies.state !== 'ready'">
            <option value="">Todas as políticas ativas</option>
            <option v-for="p in pickers?.policies.data ?? []" :key="p.id" :value="p.id">{{ p.name }}</option>
          </select></span>
          <FieldError :id="`${id}-policy-error`" :message="errors.policy_id" />
        </div>

        <fieldset class="field wide rule-fieldset">
          <legend>Quando</legend>
          <label class="rule-check"><input v-model="form.cadence_type" type="radio" value="cron"> Expressão cron (cinco campos) em um fuso horário</label>
          <div v-if="form.cadence_type === 'cron'" class="form-grid">
            <div class="field"><label :for="`${id}-expr`">Expressão</label><input :id="`${id}-expr`" v-model="form.expression" class="ui-input mono" maxlength="128" spellcheck="false" :aria-invalid="Boolean(errors.expression)"><FieldError :id="`${id}-expr-error`" :message="errors.expression" /></div>
            <div class="field"><label :for="`${id}-tz`">Fuso (IANA)</label><input :id="`${id}-tz`" v-model="form.time_zone" class="ui-input mono" maxlength="64" spellcheck="false" :aria-invalid="Boolean(errors.time_zone)"><FieldError :id="`${id}-tz-error`" :message="errors.time_zone" /></div>
          </div>
          <p v-if="form.cadence_type === 'cron'" class="field-hint">minuto hora dia-do-mês mês dia-da-semana. Ex.: <span class="mono">0 2 * * *</span> = todo dia às 02:00.</p>
          <label class="rule-check"><input v-model="form.cadence_type" type="radio" value="interval"> Intervalo fixo (60 s ou mais)</label>
          <div v-if="form.cadence_type === 'interval'" class="field"><label :for="`${id}-sec`">A cada (segundos)</label><input :id="`${id}-sec`" v-model="form.seconds" class="ui-input mono" type="number" min="60" max="31622400" :aria-invalid="Boolean(errors.seconds)"><FieldError :id="`${id}-sec-error`" :message="errors.seconds" /></div>
        </fieldset>

        <div class="field wide">
          <label :for="`${id}-valid`">Validade da autorização <span class="req" aria-hidden="true">*</span></label>
          <span class="ui-select"><select :id="`${id}-valid`" v-model.number="form.valid_days" class="ui-input" :aria-invalid="Boolean(errors.valid_days)"><option v-for="d in AUTH_DAYS" :key="d" :value="d">{{ d }} {{ d === 1 ? 'dia' : 'dias' }}</option></select></span>
          <p class="field-hint">Depois dela a agenda para de rodar até alguém renová-la. O máximo da organização vale; o SERVER recusa o que passar.</p>
          <FieldError :id="`${id}-valid-error`" :message="errors.valid_days" />
        </div>
        <p v-if="errors.schedule" class="notice wide" data-tone="err" role="alert">{{ errors.schedule }}</p>
      </div>
      <div class="dlg-foot"><span></span><div class="dlg-actions">
        <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Cancelar</button>
        <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing || loading">{{ form.processing ? (editing ? 'Gravando…' : 'Criando…') : (editing ? 'Gravar agenda' : 'Criar agenda') }}</button>
      </div></div>
    </form>
  </ModalDialog>
</template>

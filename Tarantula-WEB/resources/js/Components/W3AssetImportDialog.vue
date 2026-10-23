<script setup lang="ts">
import { computed, ref } from 'vue';
import { useForm } from '@inertiajs/vue3';
import FieldError from './FieldError.vue';
import ModalDialog from './ModalDialog.vue';
import StatusPill from './StatusPill.vue';
import { forgetIdempotencyKey, idempotencyKey } from '../lib/idempotency';
import { canCommit, fileFingerprint, ROW_ACTIONS, rowProblems, tooLarge, type ImportResult } from '../lib/assetImport';

// Importação de dispositivos por CSV: escolher o arquivo, SIMULAR (o SERVER diz o que cada linha faria, sem gravar) e só então
// CONFIRMAR (tudo ou nada). O arquivo segue com os bytes originais; a codificação, os limites e cada linha são decididos pelo
// SERVER. A chave de idempotência deriva do arquivo e do modo: repetir o mesmo envio depois de um resultado incerto não duplica.
const props = defineProps<{ organizationId: string }>();
const emit = defineEmits<{ close: [] }>();

const form = useForm({ file: null as File | null, mode: 'dry-run', idempotency_key: '' });
const errors = computed(() => form.errors as Record<string, string>);
const picked = ref<File | null>(null);
const fingerprint = ref<string | null>(null);
const report = ref<ImportResult | null>(null);
const simulatedFor = ref<string | null>(null);
const onlyProblems = ref(false);
const url = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/assets/import`);

const sizeError = computed(() => (picked.value && tooLarge(picked.value.size) ? 'O arquivo passa de 2 MiB, o limite do SERVER. Divida-o em arquivos menores.' : null));
const fileError = computed(() => sizeError.value ?? errors.value.file);
const ready = computed(() => picked.value !== null && sizeError.value === null && fingerprint.value !== null && !form.processing);
const committable = computed(() => canCommit(report.value, simulatedFor.value, fingerprint.value));
const finished = computed(() => report.value?.kind === 'commit');
const rows = computed(() => {
  const current = report.value;
  const list = current && current.kind !== 'commit' ? current.rows : [];
  return onlyProblems.value ? list.filter((row) => row.action === 'reject') : list;
});
const truncated = computed(() => (report.value && report.value.kind !== 'commit' ? report.value.rowsTruncated : false));
const rejectedCount = computed(() => (report.value && report.value.kind !== 'commit' ? report.value.reject : 0));

async function pick(event: Event) {
  const file = (event.target as HTMLInputElement).files?.[0] ?? null;
  picked.value = file;
  form.file = file;
  form.clearErrors();
  report.value = null;
  simulatedFor.value = null;
  fingerprint.value = null;
  if (file && !tooLarge(file.size)) {
    const digest = await fileFingerprint(file);
    if (picked.value === file) fingerprint.value = `${digest.size}:${digest.sha256}`;
  }
}

async function submit(mode: 'dry-run' | 'commit') {
  if (!ready.value || fingerprint.value === null) return;
  const sent = fingerprint.value;
  const scope = `asset-import:${mode}:${props.organizationId}`;
  form.mode = mode;
  form.idempotency_key = await idempotencyKey(scope, { fingerprint: sent });
  form.post(url.value, {
    forceFormData: true,
    preserveScroll: true,
    preserveState: true, // o diálogo continua aberto com o relatório; o redirecionamento só traz os dados
    onSuccess: (page) => {
      const result = (page.props as { importResult?: ImportResult | null }).importResult ?? null;
      report.value = result;
      if (result?.kind === 'dry-run') simulatedFor.value = sent;
      if (result?.kind === 'commit') forgetIdempotencyKey(scope);
    },
  });
}
</script>

<template>
  <ModalDialog class="dlg-wide" title="Importar dispositivos por CSV" subtitle="Simule primeiro: nada é gravado até você confirmar." @close="emit('close')">
    <form @submit.prevent="submit('dry-run')">
      <div class="dlg-body">
        <div class="field wide">
          <label for="import-file">Arquivo CSV</label>
          <input id="import-file" class="ui-input" type="file" accept=".csv,text/csv" :disabled="form.processing || finished" :aria-invalid="Boolean(fileError)" :aria-describedby="fileError ? 'import-file-error import-file-hint' : 'import-file-hint'" @change="pick">
          <p id="import-file-hint" class="field-hint">UTF-8, até 5.000 linhas e 2 MiB, com as 16 colunas do arquivo exportado (o modelo é o próprio “Exportar CSV”). Cada linha é o estado desejado do dispositivo de mesmo hostname; célula vazia limpa o campo opcional.</p>
          <FieldError id="import-file-error" :message="fileError" />
        </div>

        <p v-if="errors.import" class="notice wide" data-tone="err" role="alert">{{ errors.import }}</p>
        <p v-if="errors.mode || errors.idempotency_key" class="notice wide" data-tone="err" role="alert">A WEB não conseguiu preparar o envio. Escolha o arquivo de novo e repita.</p>

        <div v-if="report?.kind === 'commit'" class="notice wide" data-tone="ok" role="status">
          <p><strong>Importação concluída no SERVER.</strong> {{ report.total }} {{ report.total === 1 ? 'linha' : 'linhas' }}: {{ report.created }} criados, {{ report.updated }} atualizados, {{ report.unchanged }} sem mudança.</p>
        </div>

        <template v-else-if="report">
          <div class="wide w3-import-summary" :role="report.kind === 'rejected' ? 'alert' : 'status'">
            <p v-if="report.kind === 'rejected'" class="notice" data-tone="err"><strong>Nada foi gravado.</strong> {{ report.reject }} de {{ report.total }} {{ report.total === 1 ? 'linha foi rejeitada' : 'linhas foram rejeitadas' }}: a importação é tudo ou nada. Corrija o arquivo e simule de novo.</p>
            <p v-else class="notice" :data-tone="report.reject > 0 ? 'warn' : 'ok'">
              <strong>Simulação de {{ report.total }} {{ report.total === 1 ? 'linha' : 'linhas' }}</strong> (nada foi gravado):
              {{ report.create }} a criar, {{ report.update }} a atualizar, {{ report.unchanged }} sem mudança, {{ report.reject }} {{ report.reject === 1 ? 'rejeitada' : 'rejeitadas' }}.
              <template v-if="report.reject > 0"> Corrija as linhas rejeitadas e simule de novo para poder confirmar.</template>
              <template v-else-if="report.create + report.update === 0"> Não há nada a gravar: o arquivo já corresponde ao inventário.</template>            </p>
          </div>

          <div v-if="report.reject > 0" class="check wide">
            <input id="import-only-problems" v-model="onlyProblems" type="checkbox">
            <label for="import-only-problems">Mostrar só as linhas rejeitadas</label>
          </div>
          <div v-if="rows.length > 0" class="wide w3-import-table">
            <div class="grid-table w3-import-grid" role="table" aria-label="Resultado por linha do arquivo">
              <div class="row row-head" role="row">
                <span class="c-line" role="columnheader">Linha</span><span class="c-host" role="columnheader">Hostname</span><span class="c-act" role="columnheader">Resultado</span><span class="c-why" role="columnheader">Problemas</span>
              </div>
              <div v-for="row in rows" :key="row.line" class="row" role="row">
                <span class="c-line mono" role="cell">{{ row.line }}</span>
                <span class="c-host mono ellipsis" role="cell" :title="row.hostname">{{ row.hostname || '—' }}</span>
                <span class="c-act" role="cell"><StatusPill v-bind="ROW_ACTIONS[row.action]" /></span>
                <span class="c-why" role="cell">
                  <span v-if="rowProblems(row).length === 0" class="w2-muted only-desktop">—</span>
                  <ul v-else class="w3-problems">
                    <li v-for="problem in rowProblems(row)" :key="problem.field"><span class="mono">{{ problem.field }}</span>: {{ problem.text }}</li>
                  </ul>
                </span>
              </div>
            </div>
          </div>
          <p v-if="truncated" class="field-hint wide">O relatório mostra só parte das linhas ({{ rows.length }} de {{ report.total }}{{ report.kind === 'rejected' ? '; até 100 rejeitadas' : '' }}); as rejeitadas vêm primeiro. Corrija essas e simule de novo para ver o restante.</p>
          <p v-else-if="rejectedCount > 0 && rows.length === 0" class="field-hint wide">Nenhuma linha rejeitada na parte exibida.</p>
        </template>
      </div>
      <div class="dlg-foot">
        <span class="field-hint" aria-live="polite">{{ form.processing ? 'Enviando ao SERVER…' : '' }}</span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">{{ finished ? 'Fechar' : 'Cancelar' }}</button>
          <button v-if="!finished" class="ui-btn ui-btn-outline ui-btn-lg" type="submit" :disabled="!ready">{{ form.processing && form.mode === 'dry-run' ? 'Simulando…' : 'Simular' }}</button>
          <button v-if="!finished" class="ui-btn ui-btn-primary ui-btn-lg" type="button" :disabled="!ready || !committable" :title="committable ? undefined : 'Simule o arquivo, sem linhas rejeitadas, para poder confirmar'" @click="submit('commit')">{{ form.processing && form.mode === 'commit' ? 'Importando…' : 'Confirmar importação' }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>

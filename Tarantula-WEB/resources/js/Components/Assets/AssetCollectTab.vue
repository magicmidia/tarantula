<script setup lang="ts">
import PanelState from './PanelState.vue';
import OperationConfirm from './OperationConfirm.vue';
import StatusPill from '../StatusPill.vue';
import FieldError from '../FieldError.vue';
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { Link } from '@inertiajs/vue3';
import { errorText, tabQuery, when } from '../../lib/configView';
import {
  closedText, failureText, initialModel, jobCancellable, jobOpen, jobState, modelLabel, openIds, outcomeText, progressText, waitingText,
  type CollectionRow, type CollectOps,
} from '../../lib/operations';
import { useAction } from '../../lib/useAction';

// Coleta (03-T20/T21): "Coletar agora" e as coletas recentes DESTE dispositivo com estado, andamento e motivo de espera. O pedido
// só vale com a permissão de coleta que cubra o dispositivo (para todos os papéis; o SERVER decide). "Aceito" não é "executado":
// a tela renova o andamento enquanto houver tarefa em aberto e nunca mostra sucesso sem o estado vindo do SERVER.
const props = defineProps<{ organizationId: string; assetId: string; hostname: string; userId: string | null; collect: CollectOps }>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/assets/${encodeURIComponent(props.assetId)}`);

// --- Coletar agora ---
const model = ref(initialModel(props.collect.models.data, props.collect.preferredModel));
const chosen = computed(() => props.collect.models.data.find((m) => m.model_sha256 === model.value) ?? null);
const missingModel = ref(false);
const start = useAction(`collect:${props.assetId}`);
const startErrors = start.errors;
const modelsReady = computed(() => props.collect.models.state === 'ready' && props.collect.models.data.length > 0);
function collectNow() {
  missingModel.value = model.value === '';
  if (missingModel.value) return;
  start.run('post', `${base.value}/collections`, { model_sha256: model.value });
}

// --- Janela de coletas recentes ---
const rows = ref<CollectionRow[]>(props.collect.recent.data);
const nextCursor = ref<string | null>(props.collect.recent.nextCursor);
const scanned = ref(props.collect.recent.scanned);
watch(() => props.collect.recent, (recent) => { rows.value = recent.data; nextCursor.value = recent.nextCursor; scanned.value = recent.scanned; });

const announcement = ref('');
const liveError = ref(false);
const updatedAt = ref<number | null>(null);
const loadingMore = ref(false);
const moreError = ref<string | null>(null);
let timer: number | undefined;
let failures = 0;
let alive = true;

type Body = { state: string; data?: CollectionRow[]; nextCursor?: string | null; scanned?: number };
async function getJson(query: string): Promise<{ status: number; body: Body | null }> {
  // `redirect: 'manual'`: sem sessão da WEB a rota redireciona ao login (nunca uma página HTML tomada por resposta).
  const response = await fetch(`${base.value}/collections?${query}`, { headers: { Accept: 'application/json' }, credentials: 'same-origin', redirect: 'manual' });
  if (response.type === 'opaqueredirect') return { status: 401, body: null };
  const body = (await response.json().catch(() => null)) as Body | null;
  return { status: response.status, body };
}
function toLogin() { window.location.assign('/login'); }

function schedule() {
  window.clearTimeout(timer);
  if (!alive || openIds(rows.value).length === 0) return;
  timer = window.setTimeout(refresh, Math.min(30000, 4000 * 2 ** failures));
}
async function refresh() {
  const ids = openIds(rows.value);
  if (!alive || ids.length === 0) return;
  if (document.hidden) { schedule(); return; }
  try {
    const { status, body } = await getJson(`ids=${encodeURIComponent(ids.join(','))}`);
    if (status === 401) { toLogin(); return; }
    if (status !== 200 || !body || body.state !== 'ready' || !Array.isArray(body.data)) throw new Error('unavailable');
    const fresh = new Map(body.data.map((row) => [row.id, row]));
    const changed: string[] = [];
    rows.value = rows.value.map((row) => {
      const next = fresh.get(row.id);
      if (next && jobState(next.job).label !== jobState(row.job).label) changed.push(jobState(next.job).label);
      return next ?? row;
    });
    if (changed.length) announcement.value = `Coleta de ${props.hostname}: ${changed.join(', ')}.`;
    failures = 0;
    liveError.value = false;
    updatedAt.value = Math.floor(Date.now() / 1000);
  } catch {
    failures = Math.min(failures + 1, 3);
    liveError.value = true;
  }
  schedule();
}
function onVisible() { if (!document.hidden && openIds(rows.value).length) { failures = 0; window.clearTimeout(timer); refresh(); } }
watch(rows, schedule);
onMounted(() => { schedule(); document.addEventListener('visibilitychange', onVisible); });
onBeforeUnmount(() => { alive = false; window.clearTimeout(timer); document.removeEventListener('visibilitychange', onVisible); });

async function more() {
  if (!nextCursor.value || loadingMore.value) return;
  loadingMore.value = true;
  moreError.value = null;
  try {
    const { status, body } = await getJson(`cursor=${encodeURIComponent(nextCursor.value)}`);
    if (status === 401) { toLogin(); return; }
    if (status !== 200 || !body || body.state !== 'ready' || !Array.isArray(body.data)) throw new Error('unavailable');
    const known = new Set(rows.value.map((row) => row.id));
    rows.value = [...rows.value, ...body.data.filter((row) => !known.has(row.id))];
    nextCursor.value = body.nextCursor ?? null;
    scanned.value += body.scanned ?? 0;
  } catch {
    moreError.value = 'Não foi possível consultar o SERVER. As solicitações anteriores não foram carregadas; tente de novo.';
  } finally {
    loadingMore.value = false;
  }
}

// --- Cancelar ---
const cancelTarget = ref<CollectionRow | null>(null);
const cancel = useAction(`collection-cancel:${props.assetId}`);
function confirmCancel() {
  if (cancelTarget.value) cancel.run('post', `${base.value}/collections/${encodeURIComponent(cancelTarget.value.id)}/cancel`, { collection: cancelTarget.value.id }, () => { cancelTarget.value = null; });
}

const shortId = (id: string) => id.slice(0, 12);
const requester = (row: CollectionRow) => (props.userId && row.requested_by === props.userId ? 'Pedida por você' : 'Pedida por outro usuário');
</script>

<template>
  <div class="v3-stack">
    <section class="panel" aria-labelledby="v3-collect-title">
      <div class="panel-head">
        <div>
          <h3 id="v3-collect-title" class="section-title">Coletar agora</h3>
          <p class="panel-desc">Pede ao SERVER uma coleta manual da configuração deste dispositivo. Quem executa é o AGENT, com as credenciais vinculadas na aba Segurança.</p>
        </div>
      </div>
      <PanelState v-if="collect.models.state !== 'ready'" :state="collect.models.state" what="os modelos de equipamento" />
      <div v-else-if="collect.models.data.length === 0" class="state">
        <strong>Nenhum modelo publicado</strong>
        <span>O SERVER não tem modelo de equipamento publicado, e a coleta precisa de um. Um administrador do SERVER publica os modelos pelo console.</span>
      </div>
      <form v-else class="v3-form" @submit.prevent="collectNow">
        <div class="field v3-grow">
          <label for="v3-model">Modelo de equipamento</label>
          <span class="ui-select">
            <select id="v3-model" v-model="model" class="ui-input" :aria-invalid="missingModel || Boolean(startErrors.model_sha256)" aria-describedby="v3-model-hint v3-model-error">
              <option value="" disabled>Escolha o modelo</option>
              <option v-for="m in collect.models.data" :key="m.model_sha256" :value="m.model_sha256">{{ modelLabel(m) }}</option>
            </select>
          </span>
          <p id="v3-model-hint" class="field-hint">O SERVER ainda não guarda qual modelo cada dispositivo usa{{ collect.preferredModel && chosen?.model_sha256 === collect.preferredModel ? '; este é o da última coleta recebida.' : '.' }}<template v-if="collect.models.truncated"> A lista está incompleta: há mais modelos do que a tela carrega.</template></p>
          <FieldError id="v3-model-error" :message="missingModel ? 'Escolha o modelo de equipamento da coleta.' : startErrors.model_sha256" />
        </div>
        <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="start.form.processing || !modelsReady">{{ start.form.processing ? 'Pedindo ao SERVER…' : 'Coletar agora' }}</button>
      </form>
      <p v-if="startErrors.collect" class="notice" data-tone="err" role="alert">{{ startErrors.collect }}</p>
    </section>

    <section class="w4-card" aria-labelledby="v3-recent-title">
      <div class="w4-bar">
        <div>
          <h3 id="v3-recent-title" class="section-title">Coletas recentes deste dispositivo</h3>
          <p class="w4-note">{{ rows.some((row) => jobOpen(row.job)) ? 'O andamento é renovado sozinho enquanto houver coleta em aberto.' : 'Do mais novo ao mais antigo, como o SERVER recebeu os pedidos.' }}</p>
        </div>
        <span v-if="liveError" class="pill" data-tone="warn">Sem atualização: o SERVER não respondeu</span>
        <span v-else-if="updatedAt" class="w4-note">Atualizado às {{ when(updatedAt) }}</span>
      </div>
      <span class="sr-only" role="status">{{ announcement }}</span>
      <PanelState v-if="collect.recent.state !== 'ready'" :state="collect.recent.state" what="as coletas recentes" />
      <div v-else-if="rows.length === 0" class="state">
        <strong>Nenhuma coleta deste dispositivo{{ scanned ? '' : ' ainda' }}</strong>
        <span>{{ scanned ? `Entre as últimas ${scanned} solicitações da organização não há coleta deste dispositivo.` : 'A organização ainda não pediu nenhuma coleta.' }}{{ nextCursor ? ' Há solicitações mais antigas para examinar.' : '' }}</span>
      </div>
      <ul v-else class="v3-list" aria-label="Coletas recentes">
        <li v-for="row in rows" :key="row.id" class="v3-item">
          <div class="v3-item-head">
            <div class="v3-item-title">
              <strong>{{ when(row.created_at_unix_seconds) }}</strong>
              <span class="w4-note">{{ requester(row) }}<template v-if="row.mode === 'batch'"> · lote de {{ row.asset_count }} dispositivos</template> · recibo <span class="mono">{{ shortId(row.id) }}</span></span>
            </div>
            <StatusPill v-bind="jobState(row.job)" />
          </div>

          <div v-if="jobOpen(row.job) && (row.job.state === 'running' || row.job.progress > 0)" class="v3-progress-row">
            <progress class="v3-progress" :value="row.job.progress" max="100" :aria-label="`Andamento da coleta de ${hostname}`">{{ progressText(row.job) }}</progress>
            <span class="w4-note" aria-hidden="true">{{ progressText(row.job) }}</span>
          </div>
          <p v-if="waitingText(row.job.waiting_reason)" class="notice" :data-tone="row.job.state === 'uncertain' ? 'warn' : 'info'" :role="row.job.state === 'uncertain' ? 'alert' : 'status'">{{ waitingText(row.job.waiting_reason) }}</p>
          <p v-else-if="row.job.state === 'uncertain'" class="notice" data-tone="warn" role="alert">{{ waitingText('needs_decision') }}</p>
          <p v-if="row.job.cancel_requested && jobOpen(row.job)" class="notice" data-tone="warn" role="status">O cancelamento foi pedido. O AGENT só para quando o receber, na próxima renovação; a tarefa ainda pode terminar.</p>
          <p v-if="closedText(row.job.closed_reason)" class="notice" data-tone="warn" role="status">{{ closedText(row.job.closed_reason) }}</p>
          <p v-if="row.job.state === 'failed' || row.job.result?.outcome === 'failed'" class="notice" data-tone="err" role="alert">
            A coleta falhou. Motivo: {{ failureText(row.job, errorText).text }} <span v-if="failureText(row.job, errorText).code" class="mono">[{{ failureText(row.job, errorText).code }}]</span>
          </p>
          <p v-if="outcomeText(row.job) && row.job.result?.outcome !== 'failed'" class="w4-note">
            {{ outcomeText(row.job) }}
            <template v-if="row.job.result?.observed_skewed"> O relógio do AGENT estava muito atrasado; a ordem foi pela chegada ao SERVER.</template>
          </p>
          <div v-if="row.job.result?.version_id || jobCancellable(row.job)" class="v3-actions">
            <Link v-if="row.job.result?.version_id" class="ui-btn ui-btn-outline w4-link-btn" :href="base" :data="tabQuery('configuracao', { version: row.job.result.version_id })" :aria-label="`Ver a versão criada pela coleta de ${when(row.created_at_unix_seconds)}`">Ver a versão criada</Link>
            <button v-if="jobCancellable(row.job)" class="ui-btn ui-btn-outline ui-btn-danger w4-link-btn" type="button" @click="cancel.form.clearErrors(); cancelTarget = row">Cancelar coleta</button>
          </div>
        </li>
      </ul>
      <div class="list-foot">
        <span>{{ rows.length }} {{ rows.length === 1 ? 'coleta' : 'coletas' }} deste dispositivo · {{ scanned }} solicitações da organização examinadas</span>
        <div class="foot-actions">
          <span v-if="moreError" class="field-error" role="alert">{{ moreError }}</span>
          <button v-if="nextCursor" class="page-btn" type="button" :disabled="loadingMore" @click="more">{{ loadingMore ? 'Procurando…' : 'Procurar em solicitações anteriores' }}</button>
        </div>
      </div>
    </section>

    <OperationConfirm v-if="cancelTarget" title="Cancelar a coleta" :subtitle="hostname" confirm-label="Cancelar a coleta" busy-label="Cancelando…" :busy="cancel.form.processing" danger
      :error="cancel.errors.value.cancel" @confirm="confirmCancel" @close="cancelTarget = null">
      <p class="wide">O SERVER cancela agora o que ainda não começou. Se o AGENT já está executando, ele só é <strong>avisado</strong> e para na próxima renovação: a coleta ainda pode terminar, ou ficar com resultado incerto.</p>
      <p class="wide">Nada já coletado é apagado: as versões que existem continuam no histórico.</p>
    </OperationConfirm>
  </div>
</template>

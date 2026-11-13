<script setup lang="ts">
import OperationConfirm from './OperationConfirm.vue';
import PanelState from './PanelState.vue';
import TerminalReadCredentials from './TerminalReadCredentials.vue';
import TerminalSessionList from './TerminalSessionList.vue';
import FieldError from '../FieldError.vue';
import StatusPill from '../StatusPill.vue';
import { computed, defineAsyncComponent, onBeforeUnmount, ref, watch } from 'vue';
import { router } from '@inertiajs/vue3';
import { callJson } from '../../lib/json';
import { preparePaste, sendPaste, type PreparedPaste } from '../../lib/terminal/paste';
import { OpenGuard, settleTicket, shouldCloseOnServer } from '../../lib/terminal/lifecycle';
import { isRefusal, socketUrl, TerminalSession, type Ending, type Ready } from '../../lib/terminal/session';
import { clock, openFailureText, remainingAnnouncement, TRANSPORT_LABEL, unavailableView, type TerminalProp, type Ticket } from '../../lib/terminal/view';

// Aba Terminal (05-T9), v1 SOMENTE LEITURA. O PHP só emite o ticket e repassa; o WebSocket é aberto AQUI, direto no SERVER. Cada estado vem
// do SERVER (disponibilidade, recusa do pedido, quadros do protocolo): nada de sessão simulada. A leitura é imposta pelo privilégio da
// credencial no equipamento, que o administrador DECLARA (o SERVER não consegue verificá-lo): a tela diz "declarada", nunca "verificada".
// O emulador (xterm) só é baixado quando a aba Terminal abre: as demais abas do dispositivo não pagam esse peso.
const Terminal = defineAsyncComponent(() => import('../Terminal.vue'));
type Emulator = { write(bytes: Uint8Array, consumed: () => void): void; size(): { cols: number; rows: number } | null; refit(): void; focus(): void; blur(): void };

const props = defineProps<{ organizationId: string; assetId: string; hostname: string; managementIp: string | null; terminal: TerminalProp; isAdministrator: boolean; userId: string | null }>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}`);
type View = 'form' | 'requesting' | 'connecting' | 'active' | 'ended' | 'refused' | 'error';
const view = ref<View>('form');
const reason = ref('');
const transport = ref<'ssh' | 'telnet'>('ssh');
const screenReader = ref(false);
const reasonError = ref<string | null>(null);
const failure = ref<{ text: string; unavailable: boolean } | null>(null);
const ending = ref<Ending | null>(null);
const ready = ref<Ready | null>(null);
const sessionId = ref<string | null>(null);
const notice = ref<string | null>(null);
const live = ref('');
const pasteDraft = ref<PreparedPaste | null>(null);
const pasteNote = ref<string | null>(null);
const termRef = ref<Emulator | null>(null);
// Saída que chegou antes de o componente do emulador terminar de carregar (limitada pelo crédito do SERVER: 256 KiB).
const backlog: [Uint8Array, () => void][] = [];
watch(termRef, (emulator) => { if (emulator) for (const [bytes, consumed] of backlog.splice(0)) emulator.write(bytes, consumed); });
const now = ref(Date.now());

let session: TerminalSession | null = null;
const guard = new OpenGuard(); // pedido em curso (cancelar, pedir de novo ou desmontar invalida o anterior)
let openedAt = 0;
let tick: number | undefined;
let pasting: { cancel(): void } | null = null;

const blocked = computed(() => unavailableView(props.terminal.availability));
const telnetAvailable = computed(() => props.terminal.availability.data?.telnetAvailable === true);
const left = computed(() => (ready.value ? ready.value.maxSeconds - Math.floor((now.value - openedAt) / 1000) : 0));
const reasonLength = computed(() => reason.value.trim().length);
const open = computed(() => view.value === 'requesting' || view.value === 'connecting' || view.value === 'active');
const showTerminal = computed(() => open.value || (view.value === 'ended' && ending.value?.opened === true));

function validReason(): boolean {
  const n = reasonLength.value;
  reasonError.value = n < 10 ? 'Informe o motivo (de 10 a 500 caracteres).' : n > 500 ? 'O motivo passa de 500 caracteres.' : null;
  return reasonError.value === null;
}

async function openTerminal() {
  if (open.value || !validReason()) return;
  failure.value = null;
  ending.value = null;
  ready.value = null;
  notice.value = null;
  pasteNote.value = null;
  const mine = guard.begin();
  view.value = 'requesting';
  // A Idempotency-Key é NOVA a cada pedido: o SERVER não devolve o ticket numa repetição (`ticket: null`).
  const reply = await callJson<Ticket>('POST', `${base.value}/assets/${encodeURIComponent(props.assetId)}/terminal-sessions`, {
    reason: reason.value.trim(), transport: transport.value, idempotency_key: globalThis.crypto.randomUUID(),
  });
  if (!reply.ok) {
    if (!guard.current(mine)) return;
    const text = openFailureText(reply);
    failure.value = { text: text.text, unavailable: text.unavailable };
    reasonError.value = text.field === 'reason' ? text.text : null;
    view.value = text.field === 'reason' ? 'form' : 'error';
    return;
  }
  // Cancelou, pediu de novo ou SAIU DA ABA durante o pedido: nenhum WebSocket é criado e a sessão que o SERVER criou é encerrada, não deixada
  // "pending" até expirar (M1/B2).
  settleTicket(guard, mine, reply.data, connect, (id) => void closeOnServer(id));
}

function connect(data: Ticket) {
  const url = socketUrl(window.location, data.ws_path);
  if (data.ticket === null || url === null) {
    failure.value = { text: 'O SERVER não entregou um ticket utilizável. Nada foi aberto; peça de novo.', unavailable: false };
    view.value = 'error';
    return;
  }
  sessionId.value = data.id;
  const ticket = data.ticket;
  data.ticket = null; // o ticket só vive no objeto da sessão até o `hello`
  view.value = 'connecting';
  session = new TerminalSession({ url, ticket, createSocket: (u, protocols) => new WebSocket(u, protocols) }, {
    onPhase: () => {},
    onReady,
    onNotice: ({ seconds }) => { notice.value = `Sem atividade: a sessão será encerrada em ${seconds} s se nada for digitado.`; },
    onOutput: (bytes, consumed) => (termRef.value ? termRef.value.write(bytes, consumed) : backlog.push([bytes, consumed])),
    onEnd,
  });
}

function onReady(r: Ready) {
  ready.value = r;
  openedAt = Date.now();
  now.value = openedAt;
  view.value = 'active';
  tick = window.setInterval(() => {
    const before = left.value;
    now.value = Date.now();
    const said = remainingAnnouncement(before, left.value);
    if (said) live.value = said;
  }, 1000);
  window.addEventListener('beforeunload', warnLeaving);
  queueMicrotask(() => {
    termRef.value?.refit();
    const size = termRef.value?.size();
    if (size) session?.resize(size.cols, size.rows);
    termRef.value?.focus();
  });
}

function onEnd(e: Ending) {
  stopClock();
  pasting?.cancel();
  pasting = null;
  session = null;
  if (guard.gone) return; // saiu da aba: nada a mostrar nem a recarregar (um reload aqui atropelaria a navegação)
  ending.value = e;
  pasteDraft.value = null;
  view.value = e.opened ? 'ended' : isRefusal(e.code) ? 'refused' : 'error';
  if (view.value === 'error') failure.value = { text: e.text, unavailable: e.code === 'connection_failed' };
  live.value = e.text;
  // A lista de sessões e a disponibilidade mudaram no SERVER: relê só a aba.
  router.reload({ only: ['terminal'] });
}

function stopClock() {
  window.clearInterval(tick);
  window.removeEventListener('beforeunload', warnLeaving);
}
function warnLeaving(event: BeforeUnloadEvent) { event.preventDefault(); }

async function closeOnServer(id: string) {
  await callJson('POST', `${base.value}/terminal-sessions/${encodeURIComponent(id)}/close`, { idempotency_key: globalThis.crypto.randomUUID() });
  if (!guard.gone) router.reload({ only: ['terminal'] });
}

/** "Encerrar" e "Cancelar": avisa o SERVER pelo canal e termina; antes de o pedido voltar, só marca o cancelamento. */
function stop() {
  if (view.value === 'requesting') {
    guard.invalidate();
    view.value = 'form';
    return;
  }
  closeSession();
}

function reset() {
  view.value = 'form';
  ending.value = null;
  failure.value = null;
  ready.value = null;
  sessionId.value = null;
  reason.value = ''; // nova sessão = novo pedido, novo motivo (W9-5)
}

function onInput(data: string) { session?.sendInput(data); }
function onSize(cols: number, rows: number) { session?.resize(cols, rows); }

// --- Colagem (05-T1 T-11): linha única vai direto; mais de uma linha pede confirmação com o texto à vista.
function onPaste(raw: string) {
  if (view.value !== 'active') return;
  const paste = preparePaste(raw);
  pasteNote.value = null;
  if (paste.tooLarge) { pasteNote.value = 'A colagem passa de 64 KiB e não foi enviada.'; return; }
  if (paste.text === '') return;
  if (paste.multiline) { pasteDraft.value = paste; return; }
  send(paste);
}
function send(paste: PreparedPaste) {
  pasting?.cancel();
  pasting = sendPaste(paste.text, (chunk) => session?.sendInput(chunk) ?? false, { setTimeout: (cb, ms) => window.setTimeout(cb, ms), clearTimeout: (h) => window.clearTimeout(h as number) });
  if (paste.removed > 0) pasteNote.value = `${paste.removed} caractere(s) de controle foram removidos da colagem.`;
}
function confirmPaste() {
  const paste = pasteDraft.value;
  pasteDraft.value = null;
  if (paste && view.value === 'active') send(paste);
}

/** Encerra o canal; antes de "opening" o SERVER ainda não ouviu nenhum quadro desta sessão: ela é encerrada pelo pedido HTTP (B2). */
function closeSession() {
  const id = sessionId.value;
  if (id !== null && shouldCloseOnServer(session?.phase)) void closeOnServer(id);
  session?.close();
}

onBeforeUnmount(() => {
  guard.dispose();
  stopClock();
  pasting?.cancel();
  closeSession(); // sair da aba encerra a sessão: não há retomada (05-T7)
});

const pill = computed(() => (view.value === 'active' ? { tone: 'ok' as const, label: 'Ativa' } : view.value === 'ended' ? { tone: 'neutral' as const, label: 'Encerrada' }
  : view.value === 'refused' ? { tone: 'err' as const, label: 'Recusada' } : open.value ? { tone: 'info' as const, label: 'Conectando' } : { tone: 'neutral' as const, label: 'Sem sessão' }));
const idleMinutes = computed(() => (ready.value ? Math.round(ready.value.idleSeconds / 60) : 0));
</script>

<template>
  <div class="v3-stack">
    <section class="panel" aria-labelledby="t9-title">
      <div class="panel-head">
        <div>
          <h3 id="t9-title" class="section-title">Terminal remoto</h3>
          <p class="panel-desc">Sessão interativa de <strong>leitura</strong> com o equipamento, por um AGENT. Toda sessão é auditada e exige um motivo. Esta versão não permite alterar a configuração pelo terminal.</p>
        </div>
        <StatusPill :tone="pill.tone" :label="pill.label" />
      </div>

      <!-- Indisponível: o SERVER disse que não pode abrir (ou a abertura foi recusada por isso). Sem botão de abrir. -->
      <div v-if="view === 'form' && blocked" class="state" role="status" :data-reason="blocked.key">
        <strong>{{ blocked.title }}</strong>
        <span>{{ blocked.text }}</span>
        <span v-if="blocked.key === 'no_read_credential' && isAdministrator">A credencial de leitura é declarada por um administrador, com o código do autenticador: use o painel "Credencial de leitura do terminal", logo abaixo.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload({ only: ['terminal'] })">Consultar de novo</button>
      </div>

      <!-- Pronto: motivo + transporte + abrir. -->
      <form v-else-if="view === 'form'" class="t9-form" @submit.prevent="openTerminal">
        <p class="notice" data-tone="info" role="status">Sessão de leitura: a credencial foi <strong>declarada como somente leitura pelo administrador</strong>. O SERVER não consegue verificar o privilégio no equipamento; quem o impõe é o próprio equipamento.</p>
        <div class="field">
          <label for="t9-reason">Motivo do acesso</label>
          <textarea id="t9-reason" v-model="reason" class="ui-input t9-reason" rows="3" maxlength="600" :aria-invalid="reasonError ? 'true' : undefined" aria-describedby="t9-reason-hint t9-reason-error" placeholder="Por que você precisa abrir o terminal neste dispositivo?"></textarea>
          <p id="t9-reason-hint" class="field-hint">De 10 a 500 caracteres, sem segredos. Fica registrado na auditoria. <span class="t9-count" :data-over="reasonLength > 500 || undefined">{{ reasonLength }}/500</span></p>
          <FieldError id="t9-reason-error" :message="reasonError ?? undefined" />
        </div>
        <fieldset class="t9-transport">
          <legend>Transporte</legend>
          <label class="t9-radio"><input v-model="transport" type="radio" value="ssh" name="t9-transport"> SSH</label>
          <label class="t9-radio" :data-off="!telnetAvailable || undefined"><input v-model="transport" type="radio" value="telnet" name="t9-transport" :disabled="!telnetAvailable"> Telnet</label>
        </fieldset>
        <p v-if="!telnetAvailable" class="field-hint">O Telnet não está habilitado para este dispositivo (organização e dispositivo).</p>
        <p v-else-if="transport === 'telnet'" class="notice" data-tone="warn" role="status">Telnet <strong>não cifra</strong>: usuário, senha e tudo o que aparece no terminal trafegam em texto claro pela rede.</p>
        <label class="t9-radio"><input v-model="screenReader" type="checkbox"> Modo para leitor de tela (mais lento em saídas longas)</label>
        <div class="panel-actions">
          <p class="field-hint">Sair desta aba encerra a sessão: não há retomada.</p>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit">Abrir terminal</button>
        </div>
      </form>

      <!-- Erro / recusa: sem detalhe técnico. -->
      <div v-else-if="view === 'error' || view === 'refused'" class="state" :class="{ 'state-error': view === 'error' && !failure?.unavailable }" role="alert">
        <strong>{{ view === 'refused' ? 'Recusada' : failure?.unavailable ? 'Terminal indisponível' : 'Não foi possível abrir o terminal' }}</strong>
        <span>{{ view === 'refused' ? ending?.text : failure?.text }}</span>
        <span v-if="view === 'error' && ending?.code === 'connection_failed'">Se o problema persistir, o SERVER pode não oferecer o canal do terminal nesta instalação.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="reset">Abrir nova sessão</button>
      </div>

      <!-- Sessão (conectando, ativa ou encerrada): bloco do mockup (faixa + área escura). -->
      <div v-if="showTerminal" class="t9-card">
        <div class="t9-bar">
          <div class="t9-bar-group">
            <span class="t9-dot" :data-state="view === 'active' ? 'on' : view === 'ended' ? 'off' : 'wait'" aria-hidden="true"></span>
            <span class="mono t9-conn">{{ TRANSPORT_LABEL[ready?.transport ?? transport] }} · {{ managementIp ?? hostname }}</span>
            <span v-if="sessionId" class="t9-meta">· sessão auditada #{{ sessionId.slice(0, 8) }}</span>
            <span v-if="view === 'active'" class="t9-meta" role="timer" aria-label="Tempo restante da sessão">· restam {{ clock(left) }}</span>
          </div>
          <div class="t9-bar-group t9-tags">
            <span v-if="ready?.recording" class="t9-tag" data-tone="warn">Sessão gravada</span>
            <span class="t9-tag">Leitura declarada pelo administrador</span>
            <button v-if="view === 'active'" class="t9-tag t9-tag-btn" type="button" @click="termRef?.blur()">Sair do foco</button>
            <button v-if="open" class="t9-tag t9-tag-btn" data-tone="err" type="button" @click="stop">{{ view === 'active' ? 'Encerrar' : 'Cancelar' }}</button>
          </div>
        </div>
        <p v-if="notice && view === 'active'" class="notice t9-inline" data-tone="warn" role="status">{{ notice }}</p>
        <div class="t9-body" :data-phase="view">
          <Terminal ref="termRef" :input-enabled="view === 'active'" :screen-reader="screenReader" :label="`Terminal de ${hostname}`" @input="onInput" @paste="onPaste" @resize="onSize" />
          <div v-if="view === 'requesting' || view === 'connecting'" class="t9-overlay" role="status">
            <strong>{{ view === 'requesting' ? 'Solicitando a sessão ao SERVER…' : `Conectando a ${hostname}…` }}</strong>
            <span>O AGENT abre a conexão com o equipamento; isso pode levar até cerca de 35 segundos.</span>
          </div>
        </div>
        <div v-if="view === 'ended'" class="t9-end" role="status">
          <span><strong>{{ ending?.text }}</strong> A saída acima é somente leitura.</span>
          <button class="ui-btn ui-btn-outline" type="button" @click="reset">Abrir nova sessão</button>
        </div>
        <p v-if="view === 'active'" class="t9-foot">Sem digitar por {{ idleMinutes }} min a sessão é encerrada. Sair desta aba também a encerra.</p>
        <p v-if="pasteNote" class="t9-foot" role="status">{{ pasteNote }}</p>
      </div>
      <span class="sr-only" role="status" aria-live="polite">{{ live }}</span>
    </section>

    <!-- Só administradores (o SERVER responde 403 aos demais e o painel some). Declarar a leitura é ato do administrador, auditado, com TOTP. -->
    <TerminalReadCredentials :organization-id="organizationId" :asset-id="assetId" :hostname="hostname" :read-credentials="terminal.readCredentials" :read-reason="terminal.availability.data?.readReason" @changed="router.reload({ only: ['terminal'] })" />

    <section class="panel" aria-labelledby="t9-sessions-title">
      <div class="panel-head">
        <div>
          <h3 id="t9-sessions-title" class="section-title">Sessões deste dispositivo</h3>
          <p class="panel-desc">{{ isAdministrator ? 'Todas as sessões da organização neste dispositivo.' : 'As suas sessões neste dispositivo.' }} Só metadados: a saída do equipamento não é guardada aqui.</p>
        </div>
      </div>
      <PanelState v-if="terminal.sessions.state !== 'ready'" :state="terminal.sessions.state" what="as sessões de terminal" />
      <TerminalSessionList v-else :organization-id="organizationId" :asset-id="assetId" :sessions="terminal.sessions" :is-administrator="isAdministrator" :user-id="userId" :current-id="open || view === 'ended' ? sessionId : null" />
    </section>

    <OperationConfirm v-if="pasteDraft" title="Colar várias linhas no terminal" :subtitle="hostname" confirm-label="Enviar ao equipamento" busy-label="Enviando…" :busy="false" @confirm="confirmPaste" @close="pasteDraft = null">
      <p class="wide">O texto abaixo será enviado como se você o digitasse, <strong>uma linha após a outra</strong>, inclusive os Enter. Confira antes de enviar.</p>
      <pre class="t9-paste mono" tabindex="0">{{ pasteDraft.display }}</pre>
      <p v-if="pasteDraft.removed > 0" class="w4-note">{{ pasteDraft.removed }} caractere(s) de controle foram removidos.</p>
    </OperationConfirm>
  </div>
</template>

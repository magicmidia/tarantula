<script setup lang="ts">
import { Link, router } from '@inertiajs/vue3';
import { computed, nextTick, ref, watch } from 'vue';
import OperationConfirm from '../../Components/Assets/OperationConfirm.vue';
import GitDestinationDialog from '../../Components/GitDestinationDialog.vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { formatUnix } from '../../lib/activity';
import { ITEM_STATES, MAX_DESTINATIONS, STATES, WARNINGS, errorMessage, lagText, runSummary, shortCommit, testSummary, type GitDestination, type GitExportItem, type GitItemState, type GitProfile, type GitRun, type GitTest } from '../../lib/gitExport';
import { useAction } from '../../lib/useAction';

type User = { username: string; display_name: string; is_global_administrator: boolean };
type Page<T> = { state: 'idle' | 'ready' | 'forbidden' | 'unavailable'; data: T[]; nextCursor: string | null };
const props = defineProps<{
  user: User | null; serverState: 'ready' | 'unavailable'; organizationId: string; state: 'ready' | 'forbidden' | 'unavailable';
  destinations: GitDestination[]; gitAvailable: boolean; exportConfigured: boolean; hostAllowlistConfigured: boolean; exportAvailable: boolean;
  profiles: { state: 'ready' | 'unavailable'; truncated: boolean; data: GitProfile[] };
  selected: string | null; exports: Page<GitExportItem>; exportFilter: GitItemState | null;
  lastRun?: GitRun | null; lastTest?: GitTest | null; warning?: string | null; success?: string | null;
}>();

const org = computed(() => encodeURIComponent(props.organizationId));
const base = computed(() => `/organizations/${org.value}/git-export`);
const dest = (destination: GitDestination) => `${base.value}/destinations/${encodeURIComponent(destination.id)}`;
const byId = computed(() => new Map(props.destinations.map((d) => [d.id, d])));
const profileName = (id: string | null) => (id ? props.profiles.data.find((p) => p.id === id)?.name ?? id : null);
const when = (seconds: number | null) => (seconds === null ? '—' : formatUnix(seconds));
const full = computed(() => props.destinations.length >= MAX_DESTINATIONS);
const runView = computed(() => (props.lastRun ? { ...runSummary(props.lastRun), name: byId.value.get(props.lastRun.destination_id)?.name ?? 'destino' } : null));
const testView = computed(() => (props.lastTest ? { ...testSummary(props.lastTest), name: byId.value.get(props.lastTest.destination_id)?.name ?? 'destino' } : null));

// Uma ação por vez em cada destino (o SERVER também serializa); `destination` entra no conteúdo para a chave de idempotência não valer entre destinos.
const toggle = useAction('git-toggle');
const test = useAction('git-test');
const run = useAction('git-run');
const ack = useAction('git-ack');
const del = useAction('git-delete');
const testing = ref<string | null>(null);
const pageError = computed(() => test.errors.value.git ?? toggle.errors.value.git ?? toggle.errors.value.revision ?? '');

function runTest(destination: GitDestination) {
  testing.value = destination.id;
  void test.run('post', `${dest(destination)}/test`, { destination: destination.id }, () => { testing.value = null; });
}

type Confirm = { kind: 'run' | 'ack' | 'delete' | 'enable' | 'disable'; destination: GitDestination };
const confirming = ref<Confirm | null>(null);
const confirmError = computed(() => {
  const kind = confirming.value?.kind;
  const source = kind === 'run' ? run : kind === 'ack' ? ack : kind === 'delete' ? del : toggle;
  return source.errors.value.git ?? source.errors.value.revision ?? '';
});
const confirmBusy = computed(() => run.form.processing || ack.form.processing || del.form.processing || toggle.form.processing);
function ask(kind: Confirm['kind'], destination: GitDestination) {
  for (const action of [run, ack, del, toggle]) action.form.clearErrors();
  confirming.value = { kind, destination };
}
function confirmNow() {
  const current = confirming.value;
  if (!current) return;
  const { kind, destination } = current;
  const done = () => { confirming.value = null; };
  if (kind === 'run') void run.run('post', `${dest(destination)}/run`, { destination: destination.id, confirm: true }, done);
  else if (kind === 'ack') void ack.run('post', `${dest(destination)}/acknowledge-divergence`, { destination: destination.id, confirm: true }, done);
  else if (kind === 'delete') void del.run('delete', dest(destination), { destination: destination.id, revision: destination.revision, confirm: true }, done);
  else void toggle.run('patch', dest(destination), { destination: destination.id, revision: destination.revision, enabled: kind === 'enable' }, done);
}

// Resposta nova do SERVER (412 com o destino mais novo, ou o destino sumiu): a confirmação aberta usa a revisão atual, nunca a antiga.
watch(() => props.destinations, () => {
  const current = confirming.value;
  if (!current) return;
  const fresh = byId.value.get(current.destination.id);
  confirming.value = fresh ? { ...current, destination: fresh } : null;
});

const dialog = ref<{ destination: GitDestination | null; notice?: string } | null>(null);
function reopenFresh(id: string, message: string) {
  dialog.value = null;
  const fresh = props.destinations.find((d) => d.id === id);
  if (fresh) nextTick(() => { dialog.value = { destination: fresh, notice: message }; });
}

function showExports(destination: string | null, state: GitItemState | null, cursor?: string | null) {
  router.get(base.value, { ...(destination ? { destination } : {}), ...(state ? { state } : {}), ...(cursor ? { cursor } : {}) }, { preserveScroll: true, preserveState: true });
}
const selectedName = computed(() => (props.selected ? byId.value.get(props.selected)?.name ?? '' : ''));
const FILTERS: { key: GitItemState | null; label: string }[] = [
  { key: null, label: 'Todas' }, { key: 'pending', label: 'Aguardando' }, { key: 'exported', label: 'Exportadas' },
  { key: 'refused', label: 'Recusadas' }, { key: 'unchanged', label: 'Sem mudança' }, { key: 'gone', label: 'Removidas' },
];
</script>

<template>
  <SettingsLayout active="git-export" subtitle="Exportação Git" :user="user" :server-state="serverState">
    <div v-if="state === 'forbidden'" class="panel">
      <div class="state">
        <strong>Sem permissão para ver a exportação Git</strong>
        <span>Só administradores da organização e administradores globais veem e gerenciam os destinos: o endereço de um repositório interno é infraestrutura. Sua conta também pode não ter vínculo ativo com esta organização, ou ela está suspensa.</span>
      </div>
    </div>
    <div v-else-if="state === 'unavailable'" class="panel">
      <div class="state state-error" role="alert">
        <strong>Não foi possível consultar a exportação Git</strong>
        <span>O SERVER não respondeu ou devolveu uma resposta inesperada. Nada foi alterado e nenhum destino é mostrado sem a confirmação dele.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
      </div>
    </div>

    <template v-else>
      <section class="panel" aria-labelledby="git-title">
        <div class="panel-head">
          <div>
            <h2 id="git-title" class="panel-title">Exportação Git</h2>
            <p class="panel-desc">Cópia a jusante das configurações sanitizadas em um repositório Git da organização. Opcional e desligada por padrão; a cópia canônica fica no SERVER.</p>
          </div>
          <button class="ui-btn ui-btn-primary" type="button" :disabled="full" :title="full ? `Limite de ${MAX_DESTINATIONS} destinos por organização` : undefined" @click="dialog = { destination: null }">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Novo destino
          </button>
        </div>

        <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
        <p v-if="warning && WARNINGS[warning]" class="notice" data-tone="warn" role="status">{{ WARNINGS[warning] }}</p>
        <p v-if="runView" class="notice" :data-tone="runView.tone === 'neutral' ? undefined : runView.tone" :role="runView.tone === 'err' ? 'alert' : 'status'"><strong>{{ runView.name }}:</strong> {{ runView.text }}</p>
        <p v-if="testView" class="notice" :data-tone="testView.tone === 'neutral' ? undefined : testView.tone" :role="testView.tone === 'err' ? 'alert' : 'status'"><strong>{{ testView.name }}:</strong> {{ testView.text }}</p>
        <p v-if="pageError" class="notice" data-tone="err" role="alert">{{ pageError }}</p>

        <p v-if="!hostAllowlistConfigured" class="notice" data-tone="err" role="alert">
          <strong>A lista de hosts permitidos não está configurada na instalação.</strong> Sem ela o SERVER não alcança nenhum repositório: criar, testar e exportar falham. Quem opera o SERVER precisa definir <span class="mono">TARANTULA_GIT_EXPORT_ALLOWED_HOSTS</span>; a coleta e o backup canônico seguem normalmente e as versões ficam guardadas.
        </p>
        <p v-else-if="!gitAvailable" class="notice" data-tone="err" role="alert"><strong>O SERVER não encontrou o programa git.</strong> A exportação está indisponível e sinalizada; a coleta e o backup canônico não dependem dela.</p>
        <p v-else-if="!exportConfigured" class="notice" data-tone="warn" role="status"><strong>O SERVER está sem o exportador Git</strong> (armazenamento de artefatos não configurado). Testar e exportar não funcionam.</p>

        <ul class="v4-rules" aria-label="Como a exportação funciona">
          <li>Só o texto <strong>sanitizado</strong> sai, uma versão por commit, com varredura de segredo antes de gravar; uma versão suspeita fica recusada e visível, e as demais seguem.</li>
          <li>O SERVER <strong>nunca força</strong> o envio: se o histórico remoto mudar, o destino para em “divergente” até um administrador conferir e reconhecer.</li>
          <li>O histórico anterior à criação do destino não é exportado. Apagar um destino não apaga nada do repositório.</li>
        </ul>

        <div v-if="destinations.length === 0" class="state">
          <strong>Nenhum destino de exportação</strong>
          <span>Crie primeiro um perfil de credencial com a finalidade “Exportação Git” em <Link :href="`/organizations/${org}/credentials`">Credenciais</Link> e depois um destino aqui. Ele nasce desligado.</span>
        </div>
        <div v-else class="git-grid">
          <article v-for="d in destinations" :key="d.id" class="git-card" :aria-label="`Destino ${d.name}`">
            <div class="git-card-head">
              <h3 class="git-card-name" :title="d.name">{{ d.name }}</h3>
              <span class="w4-bar-group">
                <StatusPill :tone="d.enabled ? 'ok' : 'neutral'" :label="d.enabled ? 'Ligado' : 'Desligado'" />
                <StatusPill v-bind="STATES[d.status.state]" />
              </span>
            </div>
            <div class="git-url mono" :title="d.url">{{ d.url }}</div>
            <div class="git-sub">branch <span class="mono">{{ d.branch }}</span> · {{ d.base_dir ? `diretório ${d.base_dir}` : 'raiz do repositório' }}</div>

            <p v-if="d.status.state === 'diverged'" class="notice" data-tone="err" role="alert">
              <strong>Parado por divergência.</strong> {{ errorMessage('diverged') }}
              Confira o repositório; ao reconhecer, a exportação continua <strong>por cima</strong> do que o remoto tem (nada é forçado).
            </p>
            <p v-else-if="d.status.stalled" class="notice" data-tone="warn" role="alert">
              <strong>Sem exportar há mais de uma hora</strong> com versões aguardando (atraso de {{ lagText(d.status.lag_seconds) }}). A retenção mantém essas versões até exportarem.
            </p>
            <p v-if="d.status.last_error_code && d.status.state !== 'diverged'" class="notice" data-tone="warn" role="status">
              Último erro: {{ errorMessage(d.status.last_error_code) }} <span class="mono">[{{ d.status.last_error_code }}]</span>
              <template v-if="d.status.next_attempt_at_unix_seconds"> Próxima tentativa: {{ when(d.status.next_attempt_at_unix_seconds) }}.</template>
            </p>

            <dl class="w4-kv">
              <div><dt>Autor</dt><dd class="plain">{{ d.author_name }} &lt;{{ d.author_email }}&gt;</dd></div>
              <div><dt>Credencial</dt><dd class="plain">{{ profileName(d.credential_id) ?? 'nenhuma' }}</dd></div>
              <div v-if="d.ssh_host_key_fingerprint"><dt>Chave do servidor</dt><dd>{{ d.ssh_host_key_fingerprint }}</dd></div>
              <div><dt>Exporta desde</dt><dd class="plain">{{ when(d.export_since_unix_seconds) }}</dd></div>
              <div><dt>Último sucesso</dt><dd class="plain">{{ when(d.status.last_success_at_unix_seconds) }}</dd></div>
              <div><dt>Último commit enviado</dt><dd>{{ shortCommit(d.status.last_exported_commit) }}</dd></div>
              <div><dt>Fila</dt><dd class="plain">{{ d.status.pending }} aguardando · {{ d.status.exported }} exportadas · {{ d.status.unchanged }} sem mudança · {{ d.status.refused }} recusadas · {{ d.status.gone }} removidas</dd></div>
            </dl>

            <div class="v3-actions">
              <button class="ui-btn ui-btn-outline w4-link-btn" type="button" :disabled="!exportAvailable || test.form.processing" :title="exportAvailable ? undefined : 'Indisponível: veja o aviso acima'" @click="runTest(d)">{{ testing === d.id && test.form.processing ? 'Testando…' : 'Testar conexão' }}</button>
              <button class="ui-btn ui-btn-outline w4-link-btn" type="button" :disabled="!exportAvailable || !d.enabled" :title="!d.enabled ? 'Ligue o destino para exportar' : exportAvailable ? undefined : 'Indisponível: veja o aviso acima'" @click="ask('run', d)">Exportar agora…</button>
              <button v-if="d.status.state === 'diverged'" class="ui-btn ui-btn-outline ui-btn-danger w4-link-btn" type="button" @click="ask('ack', d)">Reconhecer divergência…</button>
              <button class="ui-btn ui-btn-outline w4-link-btn" type="button" @click="ask(d.enabled ? 'disable' : 'enable', d)">{{ d.enabled ? 'Desligar…' : 'Ligar…' }}</button>
              <button class="ui-btn ui-btn-outline w4-link-btn" type="button" @click="dialog = { destination: d }">Editar</button>
              <button class="ui-btn ui-btn-outline w4-link-btn" type="button" :aria-pressed="selected === d.id" @click="showExports(d.id, null)">Ver exportações</button>
              <button class="ui-btn ui-btn-outline ui-btn-danger w4-link-btn" type="button" @click="ask('delete', d)">Apagar…</button>
            </div>
          </article>
        </div>
      </section>

      <section v-if="destinations.length > 0" class="panel" aria-labelledby="git-exports-title">
        <div class="panel-head">
          <div>
            <h2 id="git-exports-title" class="panel-title">Exportações recentes</h2>
            <p class="panel-desc">Uma linha por versão sanitizada enfileirada para <strong>{{ selectedName }}</strong>, da mais nova à mais antiga.</p>
          </div>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload({ only: ['destinations', 'exports', 'lastRun', 'lastTest', 'success'] })">Atualizar</button>
        </div>
        <div class="chips" role="group" aria-label="Filtrar por situação">
          <button v-for="f in FILTERS" :key="f.label" class="chip" type="button" :aria-pressed="exportFilter === f.key" @click="showExports(selected, f.key)">{{ f.label }}</button>
        </div>

        <div v-if="exports.state === 'unavailable' || exports.state === 'forbidden'" class="state state-error" role="alert">
          <strong>Não foi possível consultar as exportações</strong>
          <span>{{ exports.state === 'forbidden' ? 'O SERVER negou a leitura da fila deste destino.' : 'O SERVER não respondeu. A lista não é mostrada como vazia porque não se sabe o que há nela.' }}</span>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
        </div>
        <div v-else-if="exports.data.length === 0" class="state">
          <strong>{{ exportFilter ? 'Nenhuma exportação nesta situação' : 'Nenhuma versão enfileirada ainda' }}</strong>
          <span>{{ exportFilter ? 'Escolha “Todas” para ver as demais.' : 'As versões confirmadas no SERVER depois que o destino foi criado entram na fila quando ele estiver ligado.' }}</span>
        </div>
        <div v-else class="grid-table git-exports-grid" role="table" aria-label="Exportações do destino">
          <div class="row row-head" role="row">
            <span class="c-seq" role="columnheader">Ordem</span><span class="c-ver" role="columnheader">Versão</span><span class="c-state" role="columnheader">Situação</span>
            <span class="c-commit" role="columnheader">Commit</span><span class="c-when" role="columnheader">Na fila desde / concluída</span>
          </div>
          <div v-for="item in exports.data" :key="item.sequence" class="row" role="row">
            <span class="c-seq mono" role="cell"><span class="sr-only">Ordem </span>{{ item.sequence }}</span>
            <span class="c-ver mono" role="cell"><span class="git-lbl">Versão</span>{{ item.version_id.slice(0, 8) }}</span>
            <span class="c-state" role="cell">
              <StatusPill v-bind="ITEM_STATES[item.state]" />
              <span v-if="item.error_code" class="v4-sub" :title="item.error_code">{{ errorMessage(item.error_code) }}</span>
              <span v-else-if="item.attempts > 1" class="v4-sub">{{ item.attempts }} tentativas</span>
            </span>
            <span class="c-commit mono" role="cell"><span class="git-lbl">Commit</span>{{ shortCommit(item.commit) }}</span>
            <span class="c-when" role="cell"><span><span class="git-lbl">Na fila desde</span>{{ when(item.queued_at_unix_seconds) }}</span><span class="v4-sub">{{ item.finished_at_unix_seconds ? `concluída ${when(item.finished_at_unix_seconds)}` : 'em andamento' }}</span></span>
          </div>
        </div>
        <div v-if="exports.data.length > 0" class="list-foot">
          <span>{{ exports.data.length }} {{ exports.data.length === 1 ? 'linha' : 'linhas' }} nesta página</span>
          <nav class="foot-actions" aria-label="Paginação das exportações">
            <button v-if="exports.nextCursor" class="page-btn" type="button" @click="showExports(selected, exportFilter, exports.nextCursor)">Mais antigas ›</button>
          </nav>
        </div>
      </section>
    </template>

    <GitDestinationDialog v-if="dialog" :organization-id="organizationId" :destination="dialog.destination" :profiles="profiles.data" :profiles-state="profiles.state" :truncated="profiles.truncated"
      :host-allowlist-configured="hostAllowlistConfigured" :notice="dialog.notice" @close="dialog = null"
      @stale="(message) => dialog?.destination && reopenFresh(dialog.destination.id, message)" />

    <OperationConfirm v-if="confirming" :title="{ run: 'Exportar agora', ack: 'Reconhecer a divergência', delete: 'Apagar o destino', enable: 'Ligar o destino', disable: 'Desligar o destino' }[confirming.kind]"
      :subtitle="confirming.destination.name" :danger="confirming.kind === 'delete' || confirming.kind === 'ack'" :busy="confirmBusy" :error="confirmError"
      :confirm-label="{ run: 'Exportar agora', ack: 'Reconhecer', delete: 'Apagar destino', enable: 'Ligar', disable: 'Desligar' }[confirming.kind]"
      :busy-label="{ run: 'Exportando…', ack: 'Reconhecendo…', delete: 'Apagando…', enable: 'Ligando…', disable: 'Desligando…' }[confirming.kind]" @confirm="confirmNow" @close="confirming = null">
      <template v-if="confirming.kind === 'run'">
        <p class="wide">O SERVER vai gravar um commit por versão sanitizada aguardando e enviá-los <strong>sem força</strong> ao ramo <span class="mono">{{ confirming.destination.branch }}</span> do repositório. Não se desfaz pela tela: um commit enviado só sai por quem administra o repositório.</p>
        <p class="wide">Se o destino falhar (remoto fora, credencial, divergência), o resultado aparece como falha e o SERVER tenta de novo com intervalo crescente.</p>
      </template>
      <template v-else-if="confirming.kind === 'ack'">
        <p class="wide">Antes de continuar, confira o repositório remoto: o histórico foi reescrito, o ramo foi trocado ou apagado. Ao reconhecer, o SERVER esquece o último commit que enviou e a exportação segue <strong>por cima</strong> do que o remoto tem, sem forçar nada.</p>
      </template>
      <template v-else-if="confirming.kind === 'delete'">
        <p class="wide">O SERVER apaga a configuração do destino, o estado e a fila. <strong>Nada é removido do repositório</strong>, e as versões que o destino segurava voltam a seguir a retenção. O perfil de credencial continua existindo.</p>
      </template>
      <template v-else-if="confirming.kind === 'enable'">
        <p class="wide">Ligado, o destino passa a exportar as versões sanitizadas confirmadas a partir da criação dele, a cada ciclo do SERVER. O histórico anterior não é exportado. Confira antes o endereço, o ramo e o diretório (<span class="mono">{{ confirming.destination.url }}</span>).</p>
      </template>
      <template v-else>
        <p class="wide">Desligado, o destino deixa de exportar e as versões que ele segurava voltam a seguir a retenção; elas são seguradas de novo se você o ligar. Nada é removido do repositório.</p>
      </template>
    </OperationConfirm>
  </SettingsLayout>
</template>

<script setup lang="ts">
import { Link, router } from '@inertiajs/vue3';
import { computed, nextTick, ref, watch } from 'vue';
import OperationConfirm from '../../Components/Assets/OperationConfirm.vue';
import NotificationChannelDialog from '../../Components/NotificationChannelDialog.vue';
import NotificationRuleDialog from '../../Components/NotificationRuleDialog.vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { formatUnix } from '../../lib/activity';
import { SEVERITIES } from '../../lib/alerts';
import { DELIVERY_STATES, errorText, EVENTS, FORMATS, MODES, ruleScope, type Channel, type Rule } from '../../lib/notifications';
import { useAction } from '../../lib/useAction';

type Delivery = { id: string; channel_id: string; alert_id: string | null; event: string; state: string; attempts: number; last_error: string | null; manual_of: string | null; created_at_unix_seconds: number; delivered_at_unix_seconds: number | null };
type List<T> = { state: string; data: T[]; nextCursor: string | null; retryAfter: number | null };
const props = defineProps<{
  user: { username: string; display_name: string; is_global_administrator: boolean } | null; serverState: 'ready' | 'unavailable'; organizationId: string;
  channels: List<Channel>; rules: List<Rule>; deliveries: List<Delivery>; profiles: { state: string; truncated: boolean; data: { id: string; name: string; state: string }[] };
  destinations: { global: boolean; empty: boolean }; filters: { state: string | null; channel: string | null };
  success?: string | null; channelTest?: { channel_id: string; ok: boolean } | null;
}>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}`);
const forbidden = computed(() => props.channels.state === 'forbidden');
const channelById = computed(() => new Map(props.channels.data.map((c) => [c.id, c])));
const when = (seconds: number | null) => (seconds === null ? '—' : formatUnix(seconds));

const test = useAction('channel-test');
const del = useAction('notification-delete');
const retry = useAction('delivery-retry');
const testing = ref<string | null>(null);
const testedName = computed(() => (props.channelTest ? channelById.value.get(props.channelTest.channel_id)?.name ?? 'canal' : ''));
const pageError = computed(() => test.errors.value.test ?? del.errors.value.channel ?? del.errors.value.rule ?? del.errors.value.revision ?? retry.errors.value.delivery ?? '');
function runTest(channel: Channel) { testing.value = channel.id; void test.run('post', `${base.value}/notification-channels/${encodeURIComponent(channel.id)}/test`, { channel: channel.id }, () => { testing.value = null; }); }

type Confirm = { kind: 'channel' | 'rule' | 'retry'; id: string; name: string; revision: number };
const confirming = ref<Confirm | null>(null);
const confirmError = computed(() => {
  const e = (confirming.value?.kind === 'retry' ? retry : del).errors.value;
  return e.channel ?? e.rule ?? e.delivery ?? e.revision ?? '';
});
function ask(confirm: Confirm) { del.form.clearErrors(); retry.form.clearErrors(); confirming.value = confirm; }
function confirmNow() {
  const c = confirming.value;
  if (!c) return;
  const done = () => { confirming.value = null; };
  if (c.kind === 'retry') void retry.run('post', `${base.value}/notification-deliveries/${encodeURIComponent(c.id)}/retry`, { delivery: c.id, confirm: true }, done);
  else void del.run('delete', `${base.value}/notification-${c.kind === 'channel' ? 'channels' : 'rules'}/${encodeURIComponent(c.id)}`, { id: c.id, revision: c.revision, confirm: true }, done);
}
// Dados novos (412): a confirmação aberta usa a revisão atual ou fecha se o item sumiu.
watch(() => [props.channels.data, props.rules.data], () => {
  const c = confirming.value;
  if (!c || c.kind === 'retry') return;
  const fresh = c.kind === 'channel' ? props.channels.data.find((x) => x.id === c.id) : props.rules.data.find((x) => x.id === c.id);
  confirming.value = fresh ? { ...c, revision: fresh.revision } : null;
});

const channelDialog = ref<{ channel: Channel | null; notice?: string } | null>(null);
const ruleDialog = ref<{ rule: Rule | null; notice?: string } | null>(null);
function reopenChannel(id: string, message: string) { channelDialog.value = null; const fresh = props.channels.data.find((c) => c.id === id); if (fresh) nextTick(() => { channelDialog.value = { channel: fresh, notice: message }; }); }
function reopenRule(id: string, message: string) { ruleDialog.value = null; const fresh = props.rules.data.find((r) => r.id === id); if (fresh) nextTick(() => { ruleDialog.value = { rule: fresh, notice: message }; }); }

function showDeliveries(state: string | null, cursor?: string | null) {
  router.get(`${base.value}/settings/notifications`, { ...(state ? { state } : {}), ...(props.filters.channel ? { channel: props.filters.channel } : {}), ...(cursor ? { cursor } : {}) }, { preserveScroll: true, preserveState: true });
}
const FILTERS = [{ key: null, label: 'Todas' }, { key: 'dead', label: 'Falharam' }, { key: 'retry', label: 'Nova tentativa' }, { key: 'pending', label: 'Aguardando' }, { key: 'delivered', label: 'Entregues' }, { key: 'suppressed', label: 'Suprimidas' }];
</script>

<template>
  <SettingsLayout active="notifications" subtitle="Notificações" :user="user" :server-state="serverState">
    <div v-if="forbidden" class="panel"><div class="state"><strong>Sem permissão para configurar notificações</strong><span>Só administradores da organização gerenciam canais, regras e entregas: o endereço de um webhook e os destinatários são infraestrutura. Os avisos que você recebe aparecem no sino do cabeçalho.</span></div></div>
    <div v-else-if="channels.state !== 'ready'" class="panel"><div class="state state-error" role="alert"><strong>Não foi possível consultar as notificações</strong><span>O SERVER não respondeu ou devolveu uma resposta inesperada. Nada foi alterado e nenhum canal é mostrado sem a confirmação dele.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div></div>

    <template v-else>
      <section class="panel" aria-labelledby="channels-title">
        <div class="panel-head ops-head">
          <div><h2 id="channels-title" class="panel-title">Canais</h2><p class="panel-desc">Por onde as notificações externas saem: e-mail ou webhook (genérico com assinatura HMAC, ou texto para Slack). Nunca mostramos o segredo nem o caminho de um webhook.</p></div>
          <button class="ui-btn ui-btn-primary" type="button" :disabled="channels.data.length >= 20" :title="channels.data.length >= 20 ? 'Limite de 20 canais por organização' : undefined" @click="channelDialog = { channel: null }">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Novo canal
          </button>
        </div>
        <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
        <p v-if="channelTest?.ok" class="notice" data-tone="ok" role="status"><strong>{{ testedName }}:</strong> o destino aceitou a mensagem de teste.</p>
        <p v-if="pageError" class="notice" data-tone="err" role="alert">{{ pageError }}</p>
        <p v-if="destinations.global && destinations.empty" class="notice" data-tone="err" role="alert"><strong>A lista de destinos da instalação está vazia: nenhum destino permitido, nada será enviado por webhook.</strong> <Link href="/settings/notification-destinations">Liberar hosts</Link> (e-mail não depende dela).</p>
        <p v-else-if="!destinations.global" class="notice" role="status">Um webhook só alcança hosts liberados pelo administrador global da instalação. Use “Testar” para conferir; se o host não estiver liberado, nada é enviado.</p>

        <div v-if="channels.data.length === 0" class="state"><strong>Nenhum canal</strong><span>Sem canal nenhuma notificação externa sai (o sino do cabeçalho continua funcionando). Crie um canal e depois uma regra.</span></div>
        <div v-else class="git-grid">
          <article v-for="c in channels.data" :key="c.id" class="git-card" :aria-label="`Canal ${c.name}`">
            <div class="git-card-head">
              <h3 class="git-card-name" :title="c.name">{{ c.name }}</h3>
              <span class="w4-bar-group"><StatusPill tone="neutral" :label="c.kind === 'email' ? 'E-mail' : 'Webhook'" /><StatusPill :tone="c.enabled ? 'ok' : 'neutral'" :label="c.enabled ? 'Ligado' : 'Desligado'" /></span>
            </div>
            <div v-if="c.webhook" class="git-url mono" :title="c.webhook.host ?? undefined">{{ c.webhook.host ? `https://${c.webhook.host}/…` : 'host desconhecido' }}</div>
            <div v-if="c.webhook" class="git-sub">{{ FORMATS[c.webhook.format ?? ''] ?? c.webhook.format }} · credencial: <span class="mono">{{ c.webhook.credential_profile_id ?? '—' }}</span> · segredo oculto</div>
            <div v-if="c.email" class="git-sub">{{ c.email.to.length }} {{ c.email.to.length === 1 ? 'destinatário' : 'destinatários' }}: <span class="mono">{{ c.email.to.join(', ') }}</span></div>
            <div class="v3-actions">
              <button class="ui-btn ui-btn-outline w4-link-btn" type="button" :disabled="test.form.processing" @click="runTest(c)">{{ testing === c.id && test.form.processing ? 'Testando…' : 'Testar' }}</button>
              <button class="ui-btn ui-btn-outline w4-link-btn" type="button" @click="channelDialog = { channel: c }">Editar</button>
              <button class="ui-btn ui-btn-outline ui-btn-danger w4-link-btn" type="button" @click="ask({ kind: 'channel', id: c.id, name: c.name, revision: c.revision })">Apagar…</button>
            </div>
          </article>
        </div>
      </section>

      <section class="panel" aria-labelledby="rules-title">
        <div class="panel-head ops-head">
          <div><h2 id="rules-title" class="panel-title">Regras</h2><p class="panel-desc">Quais alertas vão para quais canais, de imediato ou no resumo diário (uma mensagem às 08:00 UTC; dia sem nada a informar não envia).</p></div>
          <button class="ui-btn ui-btn-primary" type="button" :disabled="channels.data.length === 0" :title="channels.data.length === 0 ? 'Crie um canal primeiro' : undefined" @click="ruleDialog = { rule: null }">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Nova regra
          </button>
        </div>
        <div v-if="rules.state !== 'ready'" class="state state-error" role="alert"><strong>Não foi possível consultar as regras</strong><span>O SERVER não respondeu. A lista não é mostrada como vazia.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div>
        <div v-else-if="rules.data.length === 0" class="state"><strong>Nenhuma regra</strong><span>Sem regra, nenhum alerta sai por canal externo.</span></div>
        <ul v-else class="rule-list">
          <li v-for="r in rules.data" :key="r.id" class="rule-row">
            <div class="rule-main"><strong>{{ r.name }}</strong> <StatusPill :tone="r.enabled ? 'ok' : 'neutral'" :label="r.enabled ? 'Ligada' : 'Desligada'" />
              <div class="git-sub">{{ ruleScope(r, SEVERITIES[r.min_severity]?.label ?? r.min_severity) }} · {{ MODES[r.mode] ?? r.mode }} → {{ r.channel_ids.map((id) => channelById.get(id)?.name ?? id).join(', ') }}</div></div>
            <div class="v3-actions">
              <button class="ui-btn ui-btn-outline w4-link-btn" type="button" @click="ruleDialog = { rule: r }">Editar</button>
              <button class="ui-btn ui-btn-outline ui-btn-danger w4-link-btn" type="button" @click="ask({ kind: 'rule', id: r.id, name: r.name, revision: r.revision })">Apagar…</button>
            </div>
          </li>
        </ul>
      </section>

      <section class="panel" aria-labelledby="deliveries-title">
        <div class="panel-head ops-head"><div><h2 id="deliveries-title" class="panel-title">Entregas</h2><p class="panel-desc">O que o SERVER tentou enviar, da mais nova à mais antiga. Só “Entregue” é entrega confirmada pelo destino.</p></div>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload({ only: ['deliveries', 'success'] })">Atualizar</button></div>
        <div class="chips" role="group" aria-label="Filtrar por situação">
          <button v-for="f in FILTERS" :key="f.label" class="chip" type="button" :aria-pressed="filters.state === f.key" @click="showDeliveries(f.key)">{{ f.label }}</button>
        </div>
        <div v-if="deliveries.state !== 'ready'" class="state state-error" role="alert"><strong>Não foi possível consultar as entregas</strong><span>O SERVER não respondeu. A lista não é mostrada como vazia.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div>
        <div v-else-if="deliveries.data.length === 0" class="state"><strong>{{ filters.state ? 'Nenhuma entrega nesta situação' : 'Nenhuma entrega ainda' }}</strong><span>{{ filters.state ? 'Escolha “Todas” para ver as demais.' : 'As entregas aparecem quando uma regra casa com um alerta.' }}</span></div>
        <div v-else class="grid-table delivery-grid" role="table" aria-label="Entregas de notificação">
          <div class="row row-head" role="row"><span role="columnheader">Situação</span><span role="columnheader">Canal</span><span role="columnheader">Evento</span><span role="columnheader">Criada</span><span role="columnheader"><span class="sr-only">Ações</span></span></div>
          <div v-for="d in deliveries.data" :key="d.id" class="row" role="row">
            <span role="cell"><StatusPill v-bind="DELIVERY_STATES[d.state] ?? { tone: 'neutral', label: d.state }" /><span v-if="d.last_error" class="v4-sub" :title="d.last_error">{{ errorText(d.last_error) }}</span><span v-else-if="d.attempts > 1" class="v4-sub">{{ d.attempts }} tentativas</span></span>
            <span role="cell">{{ channelById.get(d.channel_id)?.name ?? d.channel_id }}</span>
            <span role="cell">{{ EVENTS[d.event] ?? d.event }}<Link v-if="d.alert_id" class="v4-sub" :href="`${base}/alerts/${encodeURIComponent(d.alert_id)}`">ver alerta</Link></span>
            <span role="cell">{{ when(d.created_at_unix_seconds) }}<span v-if="d.manual_of" class="v4-sub">reenvio de outra entrega</span></span>
            <span role="cell"><button v-if="d.state === 'dead'" class="ui-btn ui-btn-outline w4-link-btn" type="button" @click="ask({ kind: 'retry', id: d.id, name: channelById.get(d.channel_id)?.name ?? d.channel_id, revision: 0 })">Reenviar…</button></span>
          </div>
        </div>
        <div v-if="deliveries.state === 'ready' && (deliveries.nextCursor || deliveries.data.length > 0)" class="list-foot">
          <span>{{ deliveries.data.length }} {{ deliveries.data.length === 1 ? 'entrega' : 'entregas' }} nesta página</span>
          <nav class="foot-actions" aria-label="Paginação das entregas"><button v-if="deliveries.nextCursor" class="page-btn" type="button" @click="showDeliveries(filters.state, deliveries.nextCursor)">Mais antigas ›</button></nav>
        </div>
      </section>
    </template>

    <NotificationChannelDialog v-if="channelDialog" :organization-id="organizationId" :channel="channelDialog.channel" :profiles="profiles.data" :profiles-state="profiles.state" :notice="channelDialog.notice" @close="channelDialog = null"
      @stale="(message) => channelDialog?.channel && reopenChannel(channelDialog.channel.id, message)" />
    <NotificationRuleDialog v-if="ruleDialog" :organization-id="organizationId" :rule="ruleDialog.rule" :channels="channels.data" @close="ruleDialog = null"
      @stale="(message) => ruleDialog?.rule && reopenRule(ruleDialog.rule.id, message)" />

    <OperationConfirm v-if="confirming" :title="{ channel: 'Apagar o canal', rule: 'Apagar a regra', retry: 'Reenviar a notificação' }[confirming.kind]" :subtitle="confirming.name" :danger="confirming.kind !== 'retry'"
      :busy="del.form.processing || retry.form.processing" :error="confirmError" :confirm-label="confirming.kind === 'retry' ? 'Reenviar' : 'Apagar'" :busy-label="confirming.kind === 'retry' ? 'Reenviando…' : 'Apagando…'" @confirm="confirmNow" @close="confirming = null">
      <p v-if="confirming.kind === 'channel'" class="wide">O SERVER apaga o canal <strong>e as entregas dele</strong>. Se uma regra ainda envia para ele, o SERVER recusa: remova-o da regra antes. O perfil de credencial continua existindo.</p>
      <p v-else-if="confirming.kind === 'rule'" class="wide">A regra deixa de existir e nada mais sai por ela. As entregas já feitas continuam na lista.</p>
      <p v-else class="wide">O SERVER cria uma entrega <strong>nova</strong> (a morta nunca reabre) e ela passa pelas mesmas regras de novo; pode sair outra vez e falhar de novo se o destino continuar fora do ar. Só uma entrega morta é reenviada, uma por vez.</p>
    </OperationConfirm>
  </SettingsLayout>
</template>

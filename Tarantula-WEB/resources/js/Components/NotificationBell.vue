<script setup lang="ts">
import { Link, router } from '@inertiajs/vue3';
import { computed, onBeforeUnmount, ref, watch } from 'vue';
import { ago, SEVERITIES, subjectText, typeLabel } from '../lib/alerts';
import { requestJson } from '../lib/jsonApi';
import { badgeText, bellHref, kindLabel, type BellCount, type BellItem } from '../lib/notifications';
import { startPolling } from '../lib/polling';

// Sino do cabeçalho (04-T10/T14): contagem por polling a cada 30 s com a aba visível; a lista só é pedida quando o painel abre. Só as
// notificações de quem está na sessão (o SERVER as entrega por usuário; esta tela nunca envia `user_id`). Falha nunca vira "0 novas".
const props = defineProps<{ organizationId: string | null; open: boolean }>();
const emit = defineEmits<{ 'update:open': [value: boolean]; toggled: [] }>();

const base = computed(() => (props.organizationId ? `/organizations/${encodeURIComponent(props.organizationId)}/bell` : null));
const count = ref<BellCount | null>(null);
const stale = ref(false);
const items = ref<{ state: string; data: BellItem[] } | null>(null);
const onlyUnread = ref(false);
const loading = ref(false);
const now = ref(Math.floor(Date.now() / 1000));
let stop: (() => void) | null = null;
let generation = 0;

async function fetchCount(): Promise<{ ok: boolean; retryAfter?: number | null }> {
  if (!base.value) return { ok: true };
  const mine = generation;
  const result = await requestJson<BellCount>('GET', `${base.value}/count`);
  if (mine !== generation) return { ok: true };
  if (result.ok && result.body.state === 'ready') { count.value = result.body; return { ok: true }; }
  return { ok: false, retryAfter: result.retryAfter };
}

async function loadItems() {
  if (!base.value) return;
  loading.value = true;
  const mine = generation;
  const result = await requestJson<{ state: string; data: BellItem[] }>('GET', `${base.value}/items${onlyUnread.value ? '?unread=1' : ''}`);
  if (mine !== generation) return;
  loading.value = false;
  now.value = Math.floor(Date.now() / 1000);
  items.value = result.ok ? result.body : { state: 'unavailable', data: [] };
}

watch(() => props.organizationId, () => {
  generation++;
  stop?.();
  count.value = null; items.value = null; stale.value = false;
  if (props.organizationId) stop = startPolling({ baseMs: 30_000, tick: fetchCount, onState: (s) => { stale.value = s.stale; } });
}, { immediate: true });
watch(() => props.open, (value) => { if (value) { void loadItems(); void fetchCount(); } });
watch(onlyUnread, () => { void loadItems(); });
onBeforeUnmount(() => { generation++; stop?.(); });

const total = computed(() => count.value?.unread?.total ?? null);
const badge = computed(() => badgeText(total.value));
const label = computed(() => (total.value ? `Notificações (${total.value} não lidas)` : 'Notificações'));

async function markAll() {
  if (!base.value) return;
  await requestJson('POST', `${base.value}/read-all`);
  await Promise.all([loadItems(), fetchCount()]);
}
async function openItem(item: BellItem) {
  const href = props.organizationId ? bellHref(props.organizationId, item) : null;
  if (!item.read && base.value) { await requestJson('POST', `${base.value}/${encodeURIComponent(item.id)}/read`); void fetchCount(); }
  emit('update:open', false);
  if (href) router.visit(href); else void loadItems();
}
const tone = (severity: string) => SEVERITIES[severity as keyof typeof SEVERITIES]?.tone ?? 'neutral';
const title = (item: BellItem) => `${kindLabel(item.kind)}: ${item.code === 'delivery_dead' ? 'canal de notificação' : typeLabel(item.code)}`;
</script>

<template>
  <button class="icon-button bell-button" type="button" title="Notificações" :aria-label="label" aria-controls="painel-notificacoes" :aria-expanded="open" @click="emit('update:open', !open); emit('toggled')">
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 16V11a6 6 0 0112 0v5l2 2H4zM10 21h4" /></svg>
    <span v-if="badge" class="bell-badge" aria-hidden="true">{{ badge }}</span>
    <span v-else-if="stale" class="bell-badge bell-stale" aria-hidden="true">!</span>
  </button>
  <template v-if="open">
    <div class="notif-backdrop" @click="emit('update:open', false)"></div>
    <div id="painel-notificacoes" class="notif-panel" role="region" aria-label="Notificações">
      <div class="notif-head bell-head">
        <span>Notificações<span v-if="total !== null" class="bell-count"> · {{ total }} {{ total === 1 ? 'nova' : 'novas' }}</span></span>
        <button class="bell-link" type="button" :disabled="!total" @click="markAll">Marcar todas como lidas</button>
      </div>
      <div v-if="organizationId" class="bell-filters chips" role="group" aria-label="Filtrar notificações">
        <button class="chip" type="button" :aria-pressed="!onlyUnread" @click="onlyUnread = false">Todas</button>
        <button class="chip" type="button" :aria-pressed="onlyUnread" @click="onlyUnread = true">Não lidas</button>
      </div>
      <p v-if="!organizationId" class="notif-empty">Selecione uma organização para ver as suas notificações.</p>
      <p v-else-if="loading && !items" class="notif-empty" role="status">Carregando…</p>
      <p v-else-if="items?.state === 'unavailable' || items?.state === 'busy'" class="notif-empty bell-error" role="alert">Não foi possível consultar as notificações agora. Isso não significa que não haja avisos: tente de novo em instantes.</p>
      <p v-else-if="items?.state === 'forbidden'" class="notif-empty">O SERVER não liberou as notificações desta organização para a sua conta.</p>
      <p v-else-if="items && items.data.length === 0" class="notif-empty">{{ onlyUnread ? 'Nenhuma notificação não lida.' : 'Nenhuma notificação. Quem só lê (leitor) não recebe avisos.' }}</p>
      <ul v-else-if="items" class="bell-list">
        <li v-for="item in items.data" :key="item.id">
          <a class="bell-row" :href="bellHref(organizationId, item) ?? '#'" @click.prevent="openItem(item)">
            <span class="bell-icon" :data-tone="tone(item.severity)" aria-hidden="true">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 9v4M12 17h.01M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z" /></svg>
            </span>
            <span class="bell-body">
              <span class="bell-title">{{ title(item) }}</span>
              <span class="bell-sub"><span class="mono">{{ item.subject.label ?? subjectText({ ...item.subject, hostname: null }) }}</span> · {{ SEVERITIES[item.severity]?.label ?? item.severity }}</span>
            </span>
            <span class="bell-side"><span>{{ ago(item.created_at_unix_seconds, now) }}</span><i v-if="!item.read" class="bell-dot" aria-label="não lida"></i></span>
          </a>
        </li>
      </ul>
      <p v-if="count && (count.overflow ?? 0) > 0" class="bell-overflow" role="status">{{ count.overflow }} {{ count.overflow === 1 ? 'notificação não lida antiga foi descartada' : 'notificações não lidas antigas foram descartadas' }} (limite de 500 por pessoa). “Marcar todas” zera este aviso.</p>
      <p v-if="stale" class="bell-overflow" role="status">A contagem pode estar desatualizada: as últimas consultas ao SERVER falharam.</p>
      <Link v-if="organizationId" class="bell-all" :href="`/organizations/${encodeURIComponent(organizationId)}/alerts`" @click="emit('update:open', false)">Ver todos os alertas →</Link>
    </div>
  </template>
</template>

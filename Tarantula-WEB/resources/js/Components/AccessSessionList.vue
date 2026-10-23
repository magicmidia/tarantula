<script setup lang="ts">
import { Link, router } from '@inertiajs/vue3';
import { ref } from 'vue';
import { formatUnix } from '../lib/accessTime';
import { useNavigating } from '../lib/navigating';
import StatusPill from './StatusPill.vue';

// Sessões vivas de uma conta (a própria em Segurança; a de qualquer conta, para o administrador global). O id é
// público e sem relação com o token; o SERVER confere o par conta/sessão. A origem é o que a WEB informou no login.
type Session = { id: string; current?: boolean; created_at_unix_seconds: number; last_activity_at_unix_seconds: number; expires_at_unix_seconds: number; origin: string | null };
const props = defineProps<{
  sessions: { state: 'ready' | 'forbidden' | 'unavailable'; data: Session[]; nextCursor: string | null };
  itemUrl: (id: string) => string;
  bulk?: { label: string; url: string; method: 'post' | 'delete'; confirm: string };
  nextHref?: (cursor: string) => string;
  emptyText: string;
}>();

const loading = useNavigating();
const error = ref('');
const busy = ref(false);

function done(): void { busy.value = false; }
function failed(problems: Record<string, string>): void { error.value = String(problems.session || 'A alteração não foi aplicada.'); }
function revoke(session: Session): void {
  if (!window.confirm('Encerrar esta sessão? Quem a usa precisará entrar de novo.')) return;
  error.value = '';
  busy.value = true;
  router.delete(props.itemUrl(session.id), { preserveScroll: true, onError: failed, onFinish: done });
}
function revokeAll(): void {
  if (!props.bulk || !window.confirm(props.bulk.confirm)) return;
  error.value = '';
  busy.value = true;
  const options = { preserveScroll: true, onError: failed, onFinish: done };
  if (props.bulk.method === 'delete') router.delete(props.bulk.url, options);
  else router.post(props.bulk.url, {}, options);
}
</script>

<template>
  <div :aria-busy="loading || busy">
    <p v-if="error" class="notice" data-tone="err" role="alert">{{ error }}</p>
    <div v-if="sessions.state === 'unavailable'" class="state state-error" role="alert">
      <strong>Não foi possível consultar as sessões.</strong>
      <span>A lista não está atualizada e nenhuma sessão foi encerrada. Tente novamente.</span>
      <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
    </div>
    <div v-else-if="sessions.state === 'forbidden'" class="state" role="status">
      <strong>Sem permissão para ver as sessões</strong>
      <span>O SERVER não liberou esta lista para a sua conta.</span>
    </div>
    <div v-else-if="sessions.data.length === 0" class="state"><strong>{{ emptyText }}</strong></div>
    <template v-else>
      <ul class="sub-list" aria-label="Sessões ativas">
        <li v-for="session in sessions.data" :key="session.id" class="sub-row">
          <div class="sub-copy">
            <div class="sub-name">{{ session.origin || 'Origem não informada' }} <StatusPill v-if="session.current" tone="acc" label="Esta sessão" /></div>
            <p class="panel-desc">Iniciada {{ formatUnix(session.created_at_unix_seconds) }} · última atividade {{ formatUnix(session.last_activity_at_unix_seconds) }} · expira {{ formatUnix(session.expires_at_unix_seconds) }}</p>
          </div>
          <button v-if="!session.current" class="ui-btn ui-btn-outline" type="button" :disabled="busy" @click="revoke(session)">Encerrar<span class="sr-only"> a sessão de {{ session.origin || 'origem não informada' }}, iniciada {{ formatUnix(session.created_at_unix_seconds) }}</span></button>
        </li>
      </ul>
      <div v-if="bulk || (sessions.nextCursor && nextHref)" class="panel-actions">
        <nav v-if="sessions.nextCursor && nextHref" aria-label="Paginação de sessões"><Link class="page-btn" :href="nextHref(sessions.nextCursor)">Mais sessões ›</Link></nav>
        <button v-if="bulk" class="ui-btn ui-btn-outline ui-btn-danger" type="button" :disabled="busy" @click="revokeAll">{{ bulk.label }}</button>
      </div>
    </template>
  </div>
</template>

<script setup lang="ts">
import { Link, router } from '@inertiajs/vue3';
import { computed } from 'vue';
import AlertActions from '../../Components/AlertActions.vue';
import AlertsLayout from '../../Components/AlertsLayout.vue';
import { formatUnix } from '../../lib/activity';
import { ago, detailPairs, EVENTS, isSilenced, SEVERITIES, STATES, SUBJECT_KINDS, subjectText, typeLabel, type Alert, type Caps } from '../../lib/alerts';

type Event = { id: number; event: string; actor_user_id: string | null; detail: Record<string, string | number | boolean | null>; at_unix_seconds: number };
const props = defineProps<{
  user: { id?: string; username: string; display_name: string; is_global_administrator: boolean } | null; serverState: 'ready' | 'unavailable'; organizationId: string; caps: Caps;
  state: 'ready' | 'forbidden' | 'not_found' | 'busy' | 'unavailable'; alert: (Alert & { events: Event[] }) | null; success?: string | null;
}>();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/alerts`);
const now = Math.floor(Date.now() / 1000);
const who = (id: string | null) => (id === null ? 'o sistema' : id === props.user?.id ? 'você' : `a conta ${id.slice(0, 8)}`);
</script>

<template>
  <AlertsLayout active="alerts" :organization-id="organizationId" :caps="caps" :user="user" :server-state="serverState">
    <p><Link class="alert-back" :href="base">‹ Voltar aos alertas</Link></p>
    <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>

    <div v-if="state === 'not_found'" class="w4-card"><div class="state" role="status"><strong>Alerta não encontrado</strong><span>Ele não existe nesta organização (um alerta de outra organização é indistinguível de um inexistente).</span></div></div>
    <div v-else-if="state === 'forbidden'" class="w4-card"><div class="state" role="status"><strong>Sem permissão para ver este alerta</strong><span>O SERVER não liberou a leitura para a sua conta.</span></div></div>
    <div v-else-if="state !== 'ready' || !alert" class="w4-card">
      <div class="state state-error" role="alert"><strong>Não foi possível consultar o alerta</strong><span>O SERVER não respondeu ou devolveu uma resposta inesperada. Nada foi alterado.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div>
    </div>

    <template v-else>
      <section class="panel" aria-labelledby="alert-title">
        <div class="panel-head ops-head">
          <div>
            <h2 id="alert-title" class="panel-title">{{ typeLabel(alert.type) }}</h2>
            <p class="panel-desc"><span class="mono">{{ alert.type }}</span> · {{ SUBJECT_KINDS[alert.subject.kind] ?? alert.subject.kind }} <span class="mono">{{ subjectText(alert.subject) }}</span></p>
          </div>
          <div class="w4-bar-group">
            <span class="alert-sev" :data-tone="SEVERITIES[alert.severity]?.tone ?? 'neutral'">{{ SEVERITIES[alert.severity]?.label ?? alert.severity }}</span>
            <span class="pill" :data-tone="STATES[alert.state]?.tone ?? 'neutral'">{{ STATES[alert.state]?.label ?? alert.state }}</span>
            <span v-if="isSilenced(alert, now)" class="pill" data-tone="warn">Silenciado até {{ formatUnix(alert.silenced_until_unix_seconds!) }}</span>
          </div>
        </div>
        <AlertActions :organization-id="organizationId" :alert="alert" :caps="caps" />
        <p v-if="alert.state !== 'resolved' && alert.resolution_mode === 'auto'" class="field-hint">Este tipo se resolve sozinho quando a condição passa: ninguém o resolve à mão.</p>
        <p v-if="alert.recurrence_of" class="notice" data-tone="warn" role="status">A condição voltou depois de resolvida: este é um alerta novo, reincidência de <Link :href="`${base}/${encodeURIComponent(alert.recurrence_of)}`">outro já resolvido</Link>.</p>

        <dl class="w4-kv">
          <div><dt>Primeira vez</dt><dd class="plain">{{ formatUnix(alert.first_seen_at_unix_seconds) }} ({{ ago(alert.first_seen_at_unix_seconds, now) }})</dd></div>
          <div><dt>Última vez</dt><dd class="plain">{{ formatUnix(alert.last_seen_at_unix_seconds) }} · {{ alert.occurrences }} {{ alert.occurrences === 1 ? 'ocorrência' : 'ocorrências' }}</dd></div>
          <div v-if="alert.acknowledged_at_unix_seconds"><dt>Reconhecido</dt><dd class="plain">{{ formatUnix(alert.acknowledged_at_unix_seconds) }} por {{ who(alert.acknowledged_by) }}</dd></div>
          <div v-if="alert.silenced_until_unix_seconds"><dt>Silêncio</dt><dd class="plain">até {{ formatUnix(alert.silenced_until_unix_seconds) }}{{ alert.silenced_by ? ` (por ${who(alert.silenced_by)})` : '' }}. Só suspende notificações.</dd></div>
          <div v-if="alert.state === 'resolved'"><dt>Resolvido</dt><dd class="plain">{{ alert.resolved_at_unix_seconds ? formatUnix(alert.resolved_at_unix_seconds) : '—' }} · {{ alert.resolution === 'manual' ? `à mão por ${who(alert.resolved_by)}` : 'pelo sistema (a condição passou)' }}</dd></div>
          <div v-for="pair in detailPairs(alert.detail)" :key="pair.key"><dt>{{ pair.label }}</dt><dd>{{ pair.value }}</dd></div>
        </dl>
      </section>

      <section class="panel" aria-labelledby="alert-trail">
        <div class="panel-head ops-head"><div><h2 id="alert-trail" class="panel-title">Histórico do alerta</h2><p class="panel-desc">Trilha imutável das transições, do início ao fim.</p></div></div>
        <ol v-if="alert.events.length" class="alert-trail">
          <li v-for="event in alert.events" :key="event.id">
            <span class="alert-trail-when">{{ formatUnix(event.at_unix_seconds) }}</span>
            <span class="alert-trail-what">{{ EVENTS[event.event] ?? event.event }}</span>
            <span class="alert-trail-who">{{ event.actor_user_id ? who(event.actor_user_id) : 'sistema' }}</span>
          </li>
        </ol>
        <div v-else class="state"><strong>Sem eventos</strong><span>O SERVER não devolveu transições para este alerta.</span></div>
      </section>
    </template>
  </AlertsLayout>
</template>

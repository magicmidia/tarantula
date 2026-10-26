<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { Link, router, usePage } from '@inertiajs/vue3';
import FieldError from '../../Components/FieldError.vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { detailRows, filterQuery, formatUnix, OUTCOMES, outcomeLabel, unixToDateInput, type AuditEvent, type AuditFilters } from '../../lib/activity';
import { useNavigating } from '../../lib/navigating';

// Atividade (auditoria): lista do SERVER, mais recente primeiro. Quem pode ler e o que aparece em `details` é decisão do
// SERVER; a tela só mostra, filtra e pagina. Operador e leitor recebem 403 e veem a explicação, nunca uma lista vazia.
type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
const props = defineProps<{
  user: User | null; scope: 'organization' | 'installation'; organizationId: string | null;
  state: 'ready' | 'forbidden' | 'unavailable'; serverState: 'ready' | 'unavailable';
  events: AuditEvent[]; nextCursor: string | null; filters: AuditFilters; filterErrors: Record<string, string>;
}>();

const page = usePage<{ shell?: { activeOrganizationId: string | null; organizations: { id: string; name: string }[] | null; roles?: { id: string; name: string }[] } }>();
const loading = useNavigating();
const shell = computed(() => page.props.shell ?? null);
const roleNames = computed(() => Object.fromEntries((shell.value?.roles ?? []).map((role) => [role.id, role.name])));
const isGlobal = computed(() => props.user?.is_global_administrator === true);

const base = computed(() => (props.scope === 'organization' && props.organizationId ? `/organizations/${encodeURIComponent(props.organizationId)}/activity` : '/activity'));
const organizationName = computed(() => shell.value?.organizations?.find((o) => o.id === props.organizationId)?.name ?? props.organizationId ?? '');
const subtitle = computed(() => (props.scope === 'installation' ? 'Atividade de toda a instalação' : `Atividade da organização ${organizationName.value}`));
// Alternância do administrador global: a organização ativa (se houver) ou a instalação inteira.
const organizationHref = computed(() => (shell.value?.activeOrganizationId ? `/organizations/${encodeURIComponent(shell.value.activeOrganizationId)}/activity` : null));

const form = ref({ actor_id: props.filters.actor_id, action: props.filters.action, outcome: props.filters.outcome, from: unixToDateInput(props.filters.from_unix_seconds), to: unixToDateInput(props.filters.to_unix_seconds, true) });
watch(() => props.filters, (value) => {
  form.value = { actor_id: value.actor_id, action: value.action, outcome: value.outcome, from: unixToDateInput(value.from_unix_seconds), to: unixToDateInput(value.to_unix_seconds, true) };
});
const filtered = computed(() => Object.values(props.filters).some((value) => value !== ''));
const OUTCOME_OPTIONS = Object.entries(OUTCOMES).map(([value, { label }]) => ({ value, label }));

function apply() { router.get(base.value, filterQuery(form.value), { preserveState: true, preserveScroll: true, replace: true }); }
function clearFilters() { form.value = { actor_id: '', action: '', outcome: '', from: '', to: '' }; router.get(base.value, {}, { preserveState: true, preserveScroll: true, replace: true }); }

function pageUrl(cursor?: string): string {
  const query = new URLSearchParams();
  if (cursor) query.set('cursor', cursor);
  for (const [key, value] of Object.entries(props.filters)) if (value) query.set(key, value);
  const text = query.toString();
  return text ? `${base.value}?${text}` : base.value;
}
const onFirstPage = computed(() => !page.url.includes('cursor='));
// O SERVER manda os erros por filtro; `cursor` e `filters` (sem campo) viram aviso geral.
const generalError = computed(() => props.filterErrors.cursor ?? props.filterErrors.filters);
const forbiddenText = computed(() => (props.scope === 'installation'
  ? 'A atividade de toda a instalação é só do administrador global.'
  : 'A atividade da organização é só dos administradores dela e do administrador global. Operadores e leitores não a consultam.'));
</script>

<template>
  <SettingsLayout active="activity" :subtitle="subtitle" :user="user" :server-state="serverState">
    <div class="w3-activity">
      <div v-if="isGlobal" class="chips" role="group" aria-label="Âmbito da atividade">
        <Link v-if="organizationHref" class="chip" :href="organizationHref" :aria-current="scope === 'organization' ? 'page' : undefined" :data-pressed="scope === 'organization' || undefined">Organização ativa</Link>
        <Link class="chip" href="/activity" :aria-current="scope === 'installation' ? 'page' : undefined" :data-pressed="scope === 'installation' || undefined">Toda a instalação</Link>
      </div>

      <form v-if="state === 'ready' || filtered" class="panel w3-filters" role="search" aria-label="Filtros da atividade" @submit.prevent="apply">
        <div class="form-grid">
          <div class="field">
            <label for="act-actor">Conta (identificador)</label>
            <input id="act-actor" v-model="form.actor_id" class="ui-input mono" maxlength="64" autocomplete="off" spellcheck="false" :aria-invalid="Boolean(filterErrors.actor_id)" :aria-describedby="filterErrors.actor_id ? 'act-actor-error' : undefined">
            <FieldError id="act-actor-error" :message="filterErrors.actor_id" />
          </div>
          <div class="field">
            <label for="act-action">Ação (prefixo)</label>
            <input id="act-action" v-model="form.action" class="ui-input mono" maxlength="64" placeholder="site. ou asset.deleted" autocomplete="off" spellcheck="false" :aria-invalid="Boolean(filterErrors.action)" :aria-describedby="filterErrors.action ? 'act-action-error' : 'act-action-hint'">
            <p id="act-action-hint" class="field-hint">“site.” lista todos os eventos de sites.</p>
            <FieldError id="act-action-error" :message="filterErrors.action" />
          </div>
          <div class="field">
            <label for="act-outcome">Resultado</label>
            <span class="ui-select"><select id="act-outcome" v-model="form.outcome" class="ui-input" :aria-invalid="Boolean(filterErrors.outcome)" :aria-describedby="filterErrors.outcome ? 'act-outcome-error' : undefined">
              <option value="">Todos</option><option v-for="option in OUTCOME_OPTIONS" :key="option.value" :value="option.value">{{ option.label }}</option>
            </select></span>
            <FieldError id="act-outcome-error" :message="filterErrors.outcome" />
          </div>
          <div class="field">
            <label for="act-from">De</label>
            <input id="act-from" v-model="form.from" type="date" class="ui-input" :aria-invalid="Boolean(filterErrors.from_unix_seconds)" :aria-describedby="filterErrors.from_unix_seconds ? 'act-from-error' : undefined">
            <FieldError id="act-from-error" :message="filterErrors.from_unix_seconds" />
          </div>
          <div class="field">
            <label for="act-to">Até (inclusive)</label>
            <input id="act-to" v-model="form.to" type="date" class="ui-input" :aria-invalid="Boolean(filterErrors.to_unix_seconds)" :aria-describedby="filterErrors.to_unix_seconds ? 'act-to-error' : undefined">
            <FieldError id="act-to-error" :message="filterErrors.to_unix_seconds" />
          </div>
        </div>
        <div class="w3-filter-actions">
          <button class="ui-btn ui-btn-primary" type="submit">Filtrar</button>
          <button v-if="filtered" class="ui-btn ui-btn-outline" type="button" @click="clearFilters">Limpar filtros</button>
          <span class="field-hint">Datas no fuso do seu navegador.</span>
        </div>
      </form>

      <p v-if="generalError" class="notice" data-tone="err" role="alert">{{ generalError }} <Link v-if="filterErrors.cursor" :href="base">Voltar ao início</Link></p>

      <div class="list-card" :aria-busy="loading">
        <div v-if="state === 'unavailable'" class="state state-error" role="alert">
          <strong>Não foi possível consultar o SERVER.</strong>
          <span>A atividade não está atualizada e nenhum evento é exibido sem a confirmação do SERVER.</span>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
        </div>
        <div v-else-if="state === 'forbidden'" class="state" role="alert">
          <strong>Sem permissão para ver a atividade</strong>
          <span>{{ forbiddenText }}</span>
        </div>
        <div v-else-if="events.length === 0 && !generalError" class="state">
          <strong>{{ filtered ? 'Nenhum evento corresponde aos filtros' : 'Nenhum evento registrado' }}</strong>
          <span>{{ filtered ? 'Ajuste ou limpe os filtros para ver outros eventos.' : 'Os eventos de auditoria aparecem aqui assim que o SERVER os registra.' }}</span>
          <button v-if="filtered" class="ui-btn ui-btn-outline" type="button" @click="clearFilters">Limpar filtros</button>
        </div>
        <template v-else-if="events.length > 0">
          <div class="grid-table w3-activity-grid" role="table" aria-label="Eventos de auditoria">
            <div class="row row-head" role="row">
              <span class="c-when" role="columnheader">Quando</span><span class="c-action" role="columnheader">Ação</span><span class="c-outcome" role="columnheader">Resultado</span><span class="c-actor" role="columnheader">Conta</span><span class="c-details" role="columnheader">Detalhes</span>
            </div>
            <div v-for="event in events" :key="event.id" class="row" role="row">
              <span class="c-when" role="cell">{{ formatUnix(event.occurred_at_unix_seconds) }}</span>
              <span class="c-action mono ellipsis" role="cell" :title="event.action">{{ event.action }}</span>
              <span class="c-outcome" role="cell"><StatusPill v-bind="outcomeLabel(event.outcome)" /></span>
              <span class="c-actor" role="cell">
                <template v-if="event.actor_user_id === null"><span class="w2-muted">Sem conta (sistema)</span></template>
                <Link v-else-if="isGlobal" class="mono w2-hostlink" :href="`/users/${encodeURIComponent(event.actor_user_id)}`">{{ event.actor_user_id }}</Link>
                <span v-else class="mono">{{ event.actor_user_id }}</span>
                <span v-if="scope === 'installation'" class="w3-sub">{{ event.organization_id === null ? 'Sem organização' : `Organização ${event.organization_id}` }}</span>
              </span>
              <span class="c-details" role="cell">
                <dl class="w3-details">
                  <div v-for="row in detailRows(event.details, roleNames)" :key="row.key"><dt>{{ row.label }}</dt><dd>{{ row.value }}</dd></div>
                  <div class="w3-corr"><dt>Correlação</dt><dd class="mono">{{ event.correlation_id }}</dd></div>
                </dl>
              </span>
            </div>
          </div>
          <div class="list-foot">
            <span>{{ events.length }} {{ events.length === 1 ? 'evento' : 'eventos' }} nesta página</span>
            <nav class="foot-actions" aria-label="Paginação da atividade">
              <Link v-if="!onFirstPage" class="page-btn" :href="pageUrl()">‹ Início</Link>
              <Link v-if="nextCursor" class="page-btn" :href="pageUrl(nextCursor)">Próxima página ›</Link>
            </nav>
          </div>
        </template>
      </div>
    </div>
  </SettingsLayout>
</template>

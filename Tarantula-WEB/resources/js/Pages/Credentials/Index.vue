<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue';
import { Link, router, useForm } from '@inertiajs/vue3';
import AppLayout from '../../Components/AppLayout.vue';
import Dropdown from '../../Components/Dropdown.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { formatUnix } from '../../lib/activity';
import { CREDENTIAL_TYPES, CREDENTIAL_TYPE_ORDER, EXPIRING_SOON_SECONDS, PURPOSES, expiryBadge, purposeOf, summarizeExpiry, typeLabel, type Credential } from '../../lib/credentials';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { useNavigating } from '../../lib/navigating';
import CredentialDialog from './CredentialDialog.vue';
import RotateDialog from './RotateDialog.vue';

type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
type AssetMatch = { id: string; hostname: string; display_name: string; management_ip: string | null };
const props = defineProps<{
  user: User | null; organizationId: string; state: 'ready' | 'forbidden' | 'unavailable'; credentials: Credential[]; truncated: boolean;
  filters: { q: string }; assetQuery: string; assetMatches: { state: string; data: AssetMatch[] }; success?: string | null;
}>();

const loading = useNavigating();
const org = computed(() => encodeURIComponent(props.organizationId));
const base = computed(() => `/organizations/${org.value}/credentials`);
const now = Math.floor(Date.now() / 1000);

// Busca no SERVER (nome); estado e tipo filtram o que foi carregado (até o teto declarado de 500 perfis).
const search = ref(props.filters.q);
watch(() => props.filters.q, (value) => { search.value = value; });
function runSearch() {
  const q = search.value.trim();
  router.get(base.value, { ...(q ? { q } : {}), ...(props.assetQuery ? { asset_q: props.assetQuery } : {}) }, { preserveState: true, preserveScroll: true, replace: true });
}
const stateFilter = ref<'all' | 'soon' | 'expired'>('all');
const typeFilter = ref('');
const summary = computed(() => summarizeExpiry(props.credentials, now));
const shown = computed(() => props.credentials.filter((credential) => {
  if (typeFilter.value && credential.type !== typeFilter.value) return false;
  if (stateFilter.value === 'expired') return credential.state === 'expired';
  if (stateFilter.value === 'soon') return credential.state === 'active' && credential.expires_at_unix_seconds !== null && credential.expires_at_unix_seconds - now <= EXPIRING_SOON_SECONDS;
  return true;
}));

const dialog = ref<{ kind: 'form' | 'rotate' | 'delete'; credential: Credential | null; notice?: string } | null>(null);
function openForm(credential: Credential | null, notice?: string) { dialog.value = { kind: 'form', credential, notice }; }
function reopenFresh(kind: 'form' | 'rotate', id: string, message: string) {
  dialog.value = null;
  const fresh = props.credentials.find((credential) => credential.id === id);
  if (fresh) nextTick(() => { dialog.value = { kind, credential: fresh, notice: message }; });
}

const removal = useForm({ revision: 1, idempotency_key: '' });
const removalErrors = computed(() => removal.errors as Record<string, string>);
async function remove() {
  const target = dialog.value?.credential;
  if (!target) return;
  const scope = `credential-delete:${target.id}`;
  removal.revision = target.revision;
  removal.idempotency_key = await idempotencyKey(scope, { revision: target.revision });
  removal.delete(`${base.value}/${encodeURIComponent(target.id)}`, {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); dialog.value = null; },
    onError: (problems: Record<string, string>) => {
      const fresh = props.credentials.find((credential) => credential.id === target.id);
      if (problems.revision && fresh) dialog.value = { kind: 'delete', credential: fresh };
    },
  });
}
function openDelete(credential: Credential) { removal.clearErrors(); dialog.value = { kind: 'delete', credential }; }

const assetSearch = ref(props.assetQuery);
function runAssetSearch() {
  const asset_q = assetSearch.value.trim();
  router.get(base.value, { ...(props.filters.q ? { q: props.filters.q } : {}), ...(asset_q ? { asset_q } : {}) }, { preserveState: true, preserveScroll: true, replace: true });
}
const when = (seconds: number) => formatUnix(seconds);
</script>

<template>
  <AppLayout title="Credenciais" :user="user" :server-state="state === 'unavailable' ? 'unavailable' : 'ready'">
    <div class="screen" data-screen-label="Credenciais">
      <div v-if="state === 'forbidden'" class="panel">
        <div class="state">
          <strong>Sem permissão para ver as credenciais</strong>
          <span>Só administradores da organização e administradores globais veem e gerenciam perfis de credencial. Operadores e leitores nem veem os nomes.</span>
        </div>
      </div>

      <div v-else-if="state === 'unavailable'" class="panel">
        <div class="state state-error" role="alert">
          <strong>Não foi possível consultar as credenciais</strong>
          <span>O SERVER não respondeu. Nenhuma lista é exibida sem a confirmação dele e nada foi alterado.</span>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
        </div>
      </div>

      <template v-else>
        <div v-if="summary.expired + summary.soon > 0" class="v4-banner" data-tone="warn" role="status">
          <i class="v4-banner-dot" aria-hidden="true"></i>
          <p>
            <span v-if="summary.soon > 0"><strong>{{ summary.soon }} {{ summary.soon === 1 ? 'credencial vence' : 'credenciais vencem' }} em 7 dias.</strong>{{ ' ' }}</span>
            <span v-if="summary.expired > 0"><strong>{{ summary.expired }} {{ summary.expired === 1 ? 'credencial expirada' : 'credenciais expiradas' }}.</strong>{{ ' ' }}O SERVER não usa perfis expirados: atualize a validade ou rotacione o segredo.</span>
          </p>
          <button class="ui-btn ui-btn-outline" type="button" @click="stateFilter = summary.soon > 0 ? 'soon' : 'expired'">Ver {{ summary.soon > 0 ? 'as que vencem' : 'as expiradas' }}</button>
        </div>

        <div class="v4-head">
          <p class="v4-lead">Segredos são gravados cifrados no SERVER e nunca voltam à tela: só se cria ou se substitui. Aqui ficam apenas nome, tipo, validade e as revisões.</p>
          <button class="ui-btn ui-btn-primary" type="button" @click="openForm(null)">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Nova credencial
          </button>
        </div>

        <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>

        <form class="toolbar" role="search" @submit.prevent="runSearch">
          <label class="search">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg>
            <span class="sr-only">Buscar credencial pelo nome</span>
            <input v-model="search" type="search" maxlength="128" placeholder="Buscar credencial pelo nome">
          </label>
          <span class="ui-select v4-type-filter"><select v-model="typeFilter" class="ui-input" aria-label="Filtrar por tipo">
            <option value="">Todos os tipos</option>
            <option v-for="type in CREDENTIAL_TYPE_ORDER" :key="type" :value="type">{{ CREDENTIAL_TYPES[type].label }}</option>
          </select></span>
          <div class="chips" role="group" aria-label="Filtrar por validade">
            <button class="chip" type="button" :aria-pressed="stateFilter === 'all'" @click="stateFilter = 'all'">Todas</button>
            <button class="chip" type="button" :aria-pressed="stateFilter === 'soon'" @click="stateFilter = 'soon'">Vencem em 7 dias · {{ summary.soon }}</button>
            <button class="chip" type="button" :aria-pressed="stateFilter === 'expired'" @click="stateFilter = 'expired'">Expiradas · {{ summary.expired }}</button>
          </div>
          <button class="sr-only" type="submit">Buscar</button>
        </form>

        <div class="list-card" :aria-busy="loading">
          <div v-if="credentials.length === 0" class="state">
            <strong>{{ filters.q ? 'Nenhuma credencial corresponde à busca' : 'Nenhuma credencial nesta organização' }}</strong>
            <span>{{ filters.q ? 'Ajuste o texto buscado.' : 'Crie um perfil com “Nova credencial” e vincule-o aos dispositivos que o usam.' }}</span>
            <Link v-if="filters.q" class="ui-btn ui-btn-outline" :href="base">Limpar busca</Link>
          </div>
          <div v-else-if="shown.length === 0" class="state">
            <strong>Nenhuma credencial neste filtro</strong>
            <span>Mude o filtro de tipo ou de validade para ver as demais.</span>
            <button class="ui-btn ui-btn-outline" type="button" @click="stateFilter = 'all'; typeFilter = ''">Mostrar todas</button>
          </div>
          <div v-else class="grid-table v4-cred-grid" role="table" aria-label="Credenciais">
            <div class="row row-head" role="row">
              <span class="c-name" role="columnheader">Nome</span><span class="c-type" role="columnheader">Tipo</span><span class="c-user" role="columnheader">Usuário</span>
              <span class="c-valid" role="columnheader">Validade</span><span class="c-secret" role="columnheader">Segredo</span><span class="c-menu" role="columnheader"><span class="sr-only">Ações</span></span>
            </div>
            <div v-for="credential in shown" :key="credential.id" class="row" role="row">
              <span class="c-name device" role="cell">
                <span class="device-icon" aria-hidden="true"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M4 10h16v11H4zM8 10V7a4 4 0 018 0v3" /></svg></span>
                <span class="device-copy">
                  <span class="device-host" :title="credential.name">{{ credential.name }}</span>
                  <span class="device-sub only-mobile">{{ typeLabel(credential.type) }} · {{ PURPOSES[purposeOf(credential)].label }}</span>
                  <span class="device-sub only-desktop" :title="credential.description ?? undefined">{{ credential.description || 'Sem descrição' }}</span>
                </span>
              </span>
              <span class="c-type" role="cell">{{ typeLabel(credential.type) }}<span class="v4-sub">{{ PURPOSES[purposeOf(credential)].label }}</span></span>
              <span class="c-user mono ellipsis" role="cell" :title="credential.username ?? undefined">{{ credential.username || '—' }}</span>
              <span class="c-valid" role="cell">
                <StatusPill v-bind="expiryBadge(credential, now)" />
                <span v-if="credential.expires_at_unix_seconds !== null" class="v4-sub">{{ when(credential.expires_at_unix_seconds) }}</span>
              </span>
              <span class="c-secret" role="cell"><span class="mono">rev. {{ credential.secret_revision }}</span><span class="v4-sub">atualizado {{ when(credential.updated_at_unix_seconds) }}</span></span>
              <span class="c-menu" role="cell">
                <Dropdown :label="`Ações de ${credential.name}`" menu>
                  <template #default="{ close }">
                    <button class="menu-item" type="button" role="menuitem" @click="close(); openForm(credential)">Editar</button>
                    <button class="menu-item" type="button" role="menuitem" @click="close(); dialog = { kind: 'rotate', credential }">Rotacionar segredo</button>
                    <button class="menu-item" type="button" role="menuitem" data-danger @click="close(); openDelete(credential)">Excluir</button>
                  </template>
                </Dropdown>
              </span>
            </div>
          </div>
          <div v-if="credentials.length > 0" class="list-foot">
            <span>{{ shown.length }} de {{ credentials.length }} {{ credentials.length === 1 ? 'perfil' : 'perfis' }}<template v-if="truncated"> · mostrando os primeiros 500; refine a busca para ver os demais</template></span>
          </div>
        </div>

        <section class="panel" aria-labelledby="v4-links-title">
          <div>
            <h2 id="v4-links-title" class="panel-title">Vínculos por dispositivo</h2>
            <p class="panel-desc">Cada dispositivo usa até 8 perfis, tentados pela prioridade (1 primeiro). Busque o dispositivo para ver e mudar os vínculos. Vincular não habilita o Telnet nem concede permissão de operar.</p>
          </div>
          <form class="toolbar" role="search" @submit.prevent="runAssetSearch">
            <label class="search">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg>
              <span class="sr-only">Buscar dispositivo</span>
              <input v-model="assetSearch" type="search" maxlength="128" placeholder="Hostname ou nome do dispositivo">
            </label>
            <button class="ui-btn ui-btn-outline" type="submit">Buscar dispositivo</button>
          </form>
          <p v-if="assetMatches.state === 'unavailable' || assetMatches.state === 'forbidden'" class="notice" data-tone="err" role="alert">{{ assetMatches.state === 'forbidden' ? 'Sem permissão para listar dispositivos.' : 'Não foi possível buscar os dispositivos agora.' }}</p>
          <p v-else-if="assetQuery && assetMatches.data.length === 0" class="field-hint">Nenhum dispositivo corresponde a “{{ assetQuery }}”.</p>
          <ul v-else-if="assetMatches.data.length" class="v4-matches" aria-label="Dispositivos encontrados">
            <li v-for="asset in assetMatches.data" :key="asset.id">
              <span class="v4-match-name"><span class="mono strong">{{ asset.hostname }}</span><span class="v4-sub">{{ asset.display_name }}<template v-if="asset.management_ip"> · {{ asset.management_ip }}</template></span></span>
              <Link class="ui-btn ui-btn-outline" :href="`/organizations/${org}/assets/${encodeURIComponent(asset.id)}/credentials`">Gerenciar vínculos<span class="sr-only"> de {{ asset.hostname }}</span></Link>
            </li>
          </ul>
        </section>
      </template>
    </div>

    <CredentialDialog v-if="dialog?.kind === 'form'" :organization-id="organizationId" :credential="dialog.credential" :notice="dialog.notice" @close="dialog = null"
      @stale="(message) => dialog?.credential && reopenFresh('form', dialog.credential.id, message)" />
    <RotateDialog v-if="dialog?.kind === 'rotate' && dialog.credential" :organization-id="organizationId" :credential="dialog.credential" @close="dialog = null"
      @stale="(message) => dialog?.credential && reopenFresh('rotate', dialog.credential.id, message)" />

    <ModalDialog v-if="dialog?.kind === 'delete' && dialog.credential" title="Excluir credencial" :subtitle="dialog.credential.name" @close="dialog = null">
      <form @submit.prevent="remove">
        <div class="dlg-body">
          <p class="wide">A exclusão destrói o segredo cifrado e libera o nome. Ela só é aceita se nenhum dispositivo usar o perfil: do contrário o SERVER recusa, diz quantos ainda o usam e nada muda. Para soltar um perfil, desvincule-o em “Vínculos por dispositivo”.</p>
          <p v-if="removalErrors.credential" class="notice wide" data-tone="err" role="alert">{{ removalErrors.credential }}</p>
          <p v-if="removalErrors.revision" class="notice wide" data-tone="err" role="alert">{{ removalErrors.revision }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="dialog = null">Cancelar</button>
            <button class="ui-btn ui-btn-outline ui-btn-danger ui-btn-lg" type="submit" :disabled="removal.processing">{{ removal.processing ? 'Excluindo…' : 'Excluir credencial' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>
  </AppLayout>
</template>

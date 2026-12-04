<script setup lang="ts">
import PanelState from './PanelState.vue';
import OperationConfirm from './OperationConfirm.vue';
import StatusPill from '../StatusPill.vue';
import ChangeFlow from '../Compliance/ChangeFlow.vue';
import { computed, ref } from 'vue';
import { Link, router } from '@inertiajs/vue3';
import { useAction } from '../../lib/useAction';
import { shortHash, tabQuery, versionLabel, when, type ConfigState, type ConfigVersion, type Panel, type View } from '../../lib/configView';

// Histórico (03-T20): versões do dispositivo, da mais nova à mais antiga POR INSTANTE OBSERVADO (o SERVER ordena), em páginas por
// cursor. Mostra o horário observado e a confirmação central lado a lado (a retenção conta da segunda; DEC-027).
const props = defineProps<{
  organizationId: string; assetId: string; versions: Panel<ConfigVersion[]>; configuration: Panel<ConfigState | null>; view: View; isAdministrator: boolean;
  hostname: string; canRestore: boolean; canResolve: boolean;
}>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/assets/${encodeURIComponent(props.assetId)}`);
const picked = ref<string[]>([]);
const rows = computed(() => props.versions.data);
const byId = computed(() => new Map(rows.value.map((v) => [v.id, v])));

function toggle(id: string) {
  picked.value = picked.value.includes(id) ? picked.value.filter((p) => p !== id) : picked.value.length < 2 ? [...picked.value, id] : picked.value;
}
function compare(left: string, right: string) {
  router.get(base.value, tabQuery('diff', { left, right }), { preserveScroll: false });
}
/** A mais antiga (por instante observado, depois chegada) fica à esquerda, como no patch. */
function compareSelected() {
  const [a, b] = picked.value.map((id) => byId.value.get(id)).filter((v): v is ConfigVersion => !!v);
  if (!a || !b) return;
  const older = a.observed_at_unix_seconds === b.observed_at_unix_seconds ? (a.sequence_number < b.sequence_number ? a : b) : a.observed_at_unix_seconds < b.observed_at_unix_seconds ? a : b;
  compare(older.id, older.id === a.id ? b.id : a.id);
}

// ETag fraco do SERVER: muda a cada coleta do dispositivo (inclusive sem mudança). Guardamos o da abertura para dizer se algo chegou.
const seen = ref(props.versions.etag ?? null);
const checked = ref<'changed' | 'same' | null>(null);
function refresh() {
  router.reload({
    onSuccess: () => {
      const etag = props.versions.etag ?? null;
      checked.value = etag !== seen.value ? 'changed' : 'same';
      seen.value = etag;
    },
  });
}

// Proteção contra a retenção (03-T16, DEC-027): só administradores (o SERVER recusa os demais com 403). O SERVER informa `protected` em
// cada versão (07-T16) e qualquer membro vê o rótulo "Retida"; a retenção em si não muda. Só um SERVER sem o campo deixa o estado
// desconhecido: então a tela oferece as duas ações (ambas idempotentes) e lembra a última ação aceita até a página ser reaberta.
const protection = useAction('version-protection');
const known = ref<Record<string, boolean>>({});
const stateOf = (v: ConfigVersion): boolean | null => v.protected ?? known.value[v.id] ?? null;
const protectionUrl = (v: ConfigVersion) => `${base.value}/versions/${encodeURIComponent(v.id)}/protection`;
const protectionError = computed(() => protection.errors.value.retention ?? '');
const unprotecting = ref<ConfigVersion | null>(null);
function protect(v: ConfigVersion) {
  void protection.run('put', protectionUrl(v), { version: v.id }, () => { known.value = { ...known.value, [v.id]: true }; });
}
function unprotect(v: ConfigVersion) {
  void protection.run('delete', protectionUrl(v), { version: v.id }, () => { known.value = { ...known.value, [v.id]: false }; unprotecting.value = null; });
}
const anyKnown = computed(() => rows.value.some((v) => v.protected !== undefined) || Object.keys(known.value).length > 0);
// Restaurar (A2, DEC-019): abre o fluxo de mudança existente; o SERVER deriva os passos da diferença com a versão atual e só envia o que o modelo escreve.
const restoring = ref<string | null>(null);
const total = computed(() => (props.configuration.state === 'ready' ? props.configuration.data?.versions_count : null));
</script>

<template>
  <div class="w4-card">
    <PanelState v-if="versions.state !== 'ready'" :state="versions.state" what="as versões" />
    <template v-else>
      <div class="w4-bar">
        <div class="w4-bar-group">
          <button class="ui-btn ui-btn-primary" type="button" :disabled="picked.length !== 2" @click="compareSelected">Comparar selecionadas</button>
          <span class="w4-note" role="status">{{ picked.length === 2 ? '2 versões selecionadas' : `Marque duas versões para comparar (${picked.length} de 2)` }}</span>
        </div>
        <div class="w4-bar-group">
          <span v-if="checked" class="w4-note" role="status">{{ checked === 'changed' ? 'Chegaram coletas novas desde que esta lista foi aberta.' : 'Nada novo desde que esta lista foi aberta.' }}</span>
          <button class="ui-btn ui-btn-outline" type="button" @click="refresh">Verificar novidades</button>
        </div>
      </div>

      <p v-if="protectionError && !unprotecting" class="notice" data-tone="err" role="alert">{{ protectionError }}</p>
      <p v-if="rows.some((v) => stateOf(v) === true)" class="w4-note w4-pad" role="note"><strong>Retida</strong> é a versão que um administrador protegeu: a retenção automática não a remove.</p>
      <p v-if="isAdministrator && rows.length > 0 && !anyKnown" class="w4-note w4-pad">Proteger mantém a versão fora da retenção automática. Este SERVER não informa quais versões já estão protegidas: proteger e desproteger podem ser repetidos sem efeito colateral.</p>

      <div v-if="rows.length === 0" class="state">
        <strong>{{ view.cursor ? 'Esta página não tem versões' : 'Nenhuma versão ainda' }}</strong>
        <span>{{ view.cursor ? 'O cursor aponta para além da última versão.' : 'Aguardando a primeira coleta: o histórico começa quando um AGENT enviar a primeira configuração deste dispositivo.' }}</span>
        <Link v-if="view.cursor" class="ui-btn ui-btn-outline" :href="base" :data="tabQuery('historico')" preserve-scroll>Voltar ao início</Link>
      </div>
      <div v-else class="grid-table w4-hist-grid" role="table" aria-label="Versões da configuração">
        <div class="row row-head" role="row">
          <span class="c-pick" role="columnheader"><span class="sr-only">Selecionar</span></span><span class="c-ver" role="columnheader">Versão</span><span class="c-observed" role="columnheader">Observada em</span><span class="c-confirmed" role="columnheader">Confirmada no SERVER</span><span class="c-hash" role="columnheader">Hash</span><span class="c-act" role="columnheader"><span class="sr-only">Ações</span></span>
        </div>
        <div v-for="v in rows" :key="v.id" class="row" role="row">
          <span class="c-pick" role="cell"><input type="checkbox" :aria-label="`Selecionar ${versionLabel(v)} para comparar`" :checked="picked.includes(v.id)" :disabled="picked.length >= 2 && !picked.includes(v.id)" @change="toggle(v.id)"></span>
          <span class="c-ver" role="cell">
            <span class="w4-hash">{{ versionLabel(v) }}</span>
            <span class="w4-bar-group">
              <StatusPill v-if="v.current" tone="ok" label="Atual" />
              <StatusPill v-if="stateOf(v) === true" tone="info" label="Retida" />
            </span>
          </span>
          <span class="c-observed" role="cell"><span class="only-mobile w4-lbl">Observada em</span>{{ when(v.observed_at_unix_seconds) }}</span>
          <span class="c-confirmed" role="cell"><span class="only-mobile w4-lbl">Confirmada no SERVER</span>{{ when(v.created_at_unix_seconds) }}</span>
          <span class="c-hash mono" role="cell">{{ shortHash(v.sanitized_sha256) }}<template v-if="isAdministrator && v.normalized_sha256"> · norm. {{ shortHash(v.normalized_sha256) }}</template></span>
          <span class="c-act" role="cell">
            <span class="w4-actions">
              <Link class="ui-btn ui-btn-outline w4-link-btn" :href="base" :data="tabQuery('configuracao', { version: v.current ? '' : v.id })" :aria-label="`Ver a configuração de ${versionLabel(v)}`">Ver</Link>
              <button v-if="v.previous_version_id" class="ui-btn ui-btn-outline w4-link-btn" type="button" :aria-label="`Comparar ${versionLabel(v)} com a versão anterior`" @click="compare(v.previous_version_id, v.id)">Diff com a anterior</button>
              <button v-if="canRestore && !v.current" class="ui-btn ui-btn-outline w4-link-btn" type="button" :aria-label="`Restaurar ${versionLabel(v)}`" @click="restoring = v.id">Restaurar esta versão</button>
              <template v-if="isAdministrator">
                <button v-if="stateOf(v) !== true" class="ui-btn ui-btn-outline w4-link-btn" type="button" :disabled="protection.form.processing" :aria-label="`Proteger ${versionLabel(v)} da retenção`" @click="protect(v)">Proteger</button>
                <button v-if="stateOf(v) !== false" class="ui-btn ui-btn-outline w4-link-btn" type="button" :disabled="protection.form.processing" :aria-label="`Remover a proteção de ${versionLabel(v)}`" @click="protection.form.clearErrors(); unprotecting = v">Desproteger</button>
              </template>
            </span>
          </span>
        </div>
      </div>
      <div class="list-foot">
        <span>{{ rows.length }} {{ rows.length === 1 ? 'versão' : 'versões' }} nesta página<template v-if="total !== null && total !== undefined"> · {{ total }} no total</template></span>
        <nav class="foot-actions" aria-label="Paginação do histórico">
          <Link v-if="view.cursor" class="page-btn" :href="base" :data="tabQuery('historico')" preserve-scroll>‹ Início</Link>
          <Link v-if="versions.nextCursor" class="page-btn" :href="base" :data="tabQuery('historico', { cursor: versions.nextCursor })" preserve-scroll>Próxima página ›</Link>
        </nav>
      </div>
    </template>

    <ChangeFlow v-if="restoring" :organization-id="organizationId" :asset-id="assetId" :hostname="hostname" :steps="[]" :restore-version="restoring" :can-cancel="true" :can-resolve="canResolve" @close="restoring = null; router.reload()" />

    <OperationConfirm v-if="unprotecting" title="Remover a proteção da versão" :subtitle="versionLabel(unprotecting)" confirm-label="Remover proteção" busy-label="Removendo…" danger :busy="protection.form.processing"
      :error="protectionError" @confirm="unprotect(unprotecting)" @close="unprotecting = null">
      <p class="wide">A versão volta a seguir a política de retenção da organização e pode ser removida <strong>de forma definitiva</strong> quando passar dos critérios (idade e quantidade), a menos que algo ainda a use.</p>
    </OperationConfirm>
  </div>
</template>

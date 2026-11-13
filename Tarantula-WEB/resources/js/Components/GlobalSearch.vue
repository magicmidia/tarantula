<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { requestJson } from '../lib/jsonApi';
import { flatten, group, moveActive, resultHref, searchText, searchUrl, type SearchReply, type SearchRow } from '../lib/search';

// Busca global do topo (07-T15, DEC-134). A WEB só envia o texto e a organização ativa; o SERVER decide o que a pessoa pode achar
// (permissão e isolamento por organização). Campo combobox/listbox: o foco fica sempre no campo e a opção ativa é apontada por
// `aria-activedescendant`. Estados: ocioso (sem painel), carregando, resultados, vazio, sem permissão, ocupado e erro; falha nunca
// vira "nada encontrado".
const props = defineProps<{ organizationId: string | null; globalAdministrator: boolean }>();

type View = { phase: 'idle' } | { phase: 'loading' } | { phase: 'ready'; rows: SearchRow[]; more: boolean } | { phase: 'empty' } | { phase: 'forbidden' } | { phase: 'busy' } | { phase: 'error' };

const DEBOUNCE_MS = 300;
const query = ref('');
const open = ref(false);
const view = ref<View>({ phase: 'idle' });
const active = ref<number | null>(null);
const box = ref<HTMLElement | null>(null);
const input = ref<HTMLInputElement | null>(null);
let timer: ReturnType<typeof setTimeout> | null = null;
let controller: AbortController | null = null;
let generation = 0;
let before: HTMLElement | null = null; // quem tinha o foco quando o atalho levou ao campo: o Esc o devolve

const rows = computed(() => (view.value.phase === 'ready' ? flatten(view.value.rows) : []));
const groups = computed(() => (view.value.phase === 'ready' ? group(view.value.rows) : []));
const expanded = computed(() => open.value && rows.value.length > 0);
const optionId = (index: number) => `busca-global-opcao-${index}`;
const activeId = computed(() => (expanded.value && active.value !== null ? optionId(active.value) : undefined));
const announce = computed(() => {
  switch (view.value.phase) {
    case 'loading': return 'Buscando…';
    case 'ready': return `${rows.value.length} ${rows.value.length === 1 ? 'resultado' : 'resultados'}. Use as setas para escolher e Enter para abrir.`;
    case 'empty': return 'Nada encontrado.';
    case 'forbidden': return 'Busca não liberada para a sua conta.';
    case 'busy': return 'A busca está ocupada.';
    case 'error': return 'Não foi possível buscar agora.';
    default: return '';
  }
});

function cancel() {
  generation++;
  if (timer) clearTimeout(timer);
  timer = null;
  controller?.abort();
  controller = null;
}

async function run(text: string) {
  const mine = ++generation;
  controller?.abort();
  controller = new AbortController();
  const result = await requestJson<SearchReply>('GET', searchUrl(text, props.organizationId), controller.signal);
  if (mine !== generation) return; // resposta de uma busca que já foi trocada ou cancelada
  active.value = null;
  if (!result.ok) { view.value = { phase: result.status === 429 ? 'busy' : 'error' }; return; }
  const body = result.body;
  if (body.state === 'ready') view.value = body.data.length === 0 ? { phase: 'empty' } : { phase: 'ready', rows: body.data, more: body.more };
  else view.value = { phase: body.state === 'forbidden' ? 'forbidden' : body.state === 'busy' ? 'busy' : 'error' };
}

function schedule() {
  cancel();
  active.value = null;
  const text = searchText(query.value);
  if (!text) { view.value = { phase: 'idle' }; open.value = false; return; }
  view.value = { phase: 'loading' };
  open.value = true;
  timer = setTimeout(() => { timer = null; void run(text); }, DEBOUNCE_MS);
}

watch(() => props.organizationId, () => { if (searchText(query.value)) schedule(); }); // outra organização: o resultado antigo não vale

function reveal(index: number | null) {
  if (index === null) return;
  void nextTick(() => document.getElementById(optionId(index))?.scrollIntoView({ block: 'nearest' }));
}

function go(row: SearchRow) {
  const href = resultHref(row, props.globalAdministrator);
  if (!href) return;
  cancel();
  query.value = '';
  view.value = { phase: 'idle' };
  open.value = false;
  active.value = null;
  router.visit(href);
}

function onKeydown(event: KeyboardEvent) {
  if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    if (rows.value.length === 0) return;
    event.preventDefault();
    open.value = true;
    active.value = moveActive(active.value, event.key === 'ArrowDown' ? 1 : -1, rows.value.length);
    reveal(active.value);
  } else if (event.key === 'Enter') {
    if (active.value !== null && expanded.value) { event.preventDefault(); go(rows.value[active.value]); }
  } else if (event.key === 'Escape') {
    if (open.value) { event.preventDefault(); open.value = false; active.value = null; } // 1º Esc: fecha o painel e guarda o texto
    else if (query.value !== '' || before) { // 2º Esc: limpa e devolve o foco a quem o tinha
      event.preventDefault();
      cancel(); query.value = ''; view.value = { phase: 'idle' };
      const target = before; before = null;
      input.value?.blur();
      target?.focus();
    }
  }
}

function onFocus() { if (searchText(query.value) && view.value.phase !== 'idle') open.value = true; }
function onFocusout(event: FocusEvent) {
  if (!box.value?.contains(event.relatedTarget as Node | null)) { open.value = false; active.value = null; before = null; }
}

function onShortcut(event: KeyboardEvent) {
  if (!(event.ctrlKey || event.metaKey) || event.altKey || event.key.toLowerCase() !== 'k') return;
  event.preventDefault();
  const current = document.activeElement as HTMLElement | null;
  before = current && current !== input.value && current !== document.body ? current : null;
  input.value?.focus();
  input.value?.select();
}

onMounted(() => window.addEventListener('keydown', onShortcut));
onBeforeUnmount(() => { window.removeEventListener('keydown', onShortcut); cancel(); });
</script>

<template>
  <div ref="box" class="search-box" @focusout="onFocusout">
    <label class="sidebar-search">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg>
      <input
        ref="input" v-model="query" type="search" role="combobox" placeholder="Buscar…" aria-label="Buscar dispositivos, organizações e usuários"
        autocomplete="off" spellcheck="false" maxlength="64" aria-autocomplete="list" aria-haspopup="listbox" :aria-controls="expanded ? 'busca-global-lista' : undefined"
        aria-describedby="busca-global-dica" :aria-expanded="expanded" :aria-activedescendant="activeId"
        @input="schedule" @keydown="onKeydown" @focus="onFocus"
      >
      <kbd aria-hidden="true">⌘K</kbd>
    </label>
    <span id="busca-global-dica" class="sr-only">Digite ao menos 2 caracteres. Use as setas para escolher um resultado e Enter para abrir. Esc fecha. Atalho: Ctrl ou Cmd mais K.</span>
    <span class="sr-only" role="status" aria-live="polite">{{ announce }}</span>

    <div v-if="open" class="search-panel" @mousedown.prevent>
      <p v-if="view.phase === 'loading'" class="search-note">Buscando…</p>
      <p v-else-if="view.phase === 'empty'" class="search-note">Nada encontrado para “{{ searchText(query) }}”. A busca olha o que a sua conta pode ler.</p>
      <p v-else-if="view.phase === 'forbidden'" class="search-note">O SERVER não liberou a busca nesta organização para a sua conta.</p>
      <p v-else-if="view.phase === 'busy'" class="search-note" data-tone="err">A busca está ocupada ou demorou demais. Aguarde um instante e tente de novo.</p>
      <p v-else-if="view.phase === 'error'" class="search-note" data-tone="err" role="alert">Não foi possível buscar agora. Isso não significa que não haja resultados: tente de novo em instantes.</p>
      <template v-else-if="view.phase === 'ready'">
        <div id="busca-global-lista" role="listbox" aria-label="Resultados da busca">
          <div v-for="entry in groups" :key="entry.kind" role="group" :aria-labelledby="`busca-global-grupo-${entry.kind}`">
            <div :id="`busca-global-grupo-${entry.kind}`" class="search-group-title">{{ entry.label }}</div>
            <div
              v-for="item in entry.rows" :id="optionId(item.index)" :key="`${item.row.type}:${item.row.id}`" class="search-row" role="option"
              :aria-selected="active === item.index"
              @click="go(item.row)" @mousemove="active = item.index"
            >
              <span class="search-row-title">{{ item.row.title }}</span>
              <span v-if="item.row.subtitle || (item.row.type === 'asset' && item.row.organization_name)" class="search-row-sub mono">{{ [item.row.subtitle, item.row.type === 'asset' ? item.row.organization_name : null].filter(Boolean).join(' · ') }}</span>
            </div>
          </div>
        </div>
        <p v-if="view.more" class="search-note" role="status">Mostrando os primeiros resultados. Refine o termo para ver os demais.</p>
      </template>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue';
import {
  hunkLabel, hunksWithin, hunkTitle, lineEndingText, pairHunk, patchFileName, summaryText, unifiedLines, type Hunk, type Marked, type TextDiff,
} from '../lib/diffView';

// Resultado de uma comparação do SERVER (`POST /diff`): visão unificada e lado a lado, destaque por trecho, navegação por teclado
// entre trechos e patch copiável/baixável. O texto vem escapado pelo SERVER e é exibido sempre como texto (nunca HTML).
const props = defineProps<{ diff: TextDiff; leftLabel: string; rightLabel: string; hostname: string; patternCount: number }>();

const BUDGET = 2500;
const wide = ref(true);
let media: MediaQueryList | null = null;
const onMedia = () => { wide.value = media?.matches ?? true; };
onMounted(() => {
  media = window.matchMedia('(min-width: 768px)');
  onMedia();
  media.addEventListener('change', onMedia);
});
onBeforeUnmount(() => media?.removeEventListener('change', onMedia));

const preferSide = ref(true);
const side = computed(() => preferSide.value && wide.value);
const onlyChanges = ref(false);
const hunks = computed(() => props.diff.hunks);
const shownCount = ref(hunksWithin(props.diff.hunks, BUDGET));
const shownHunks = computed(() => hunks.value.slice(0, shownCount.value));
const active = ref(-1);
const copied = ref<'ok' | 'fail' | null>(null);

function showMore() {
  shownCount.value += Math.max(hunksWithin(hunks.value.slice(shownCount.value), BUDGET), 1);
}
async function go(index: number) {
  const total = hunks.value.length;
  if (!total) return;
  const target = Math.min(Math.max(index, 0), total - 1);
  while (target >= shownCount.value) showMore();
  active.value = target;
  await nextTick();
  const heading = document.getElementById(`hunk-${target}`);
  heading?.focus();
  heading?.scrollIntoView({ block: 'nearest' });
}
function onKey(event: KeyboardEvent) {
  // Atalhos só valem com o foco dentro do diff (WCAG 2.1.4); com modificador ficam para o navegador.
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.key === ']') { event.preventDefault(); go(active.value + 1); }
  if (event.key === '[') { event.preventDefault(); go(active.value <= 0 ? 0 : active.value - 1); }
}

type Row = { kind: string; l: Marked | null; r: Marked | null };
function rows(h: Hunk): Row[] {
  return pairHunk(h).filter((r) => !onlyChanges.value || (r.left?.kind ?? 'context') !== 'context').map((r): Row => {
    const context = r.left?.kind === 'context';
    const paired = !context && r.left !== null && r.right !== null;
    return { kind: context ? 'context' : paired ? 'mod' : r.left ? 'removed' : 'added', l: r.left, r: r.right };
  });
}
function unified(h: Hunk): Marked[] {
  return unifiedLines(h).filter((l) => !onlyChanges.value || l.kind !== 'context');
}
const SIGN: Record<string, string> = { context: '', removed: '−', added: '+', mod: '~' };
const SPOKEN: Record<string, string> = { removed: 'removida: ', added: 'adicionada: ' };

const summary = computed(() => props.diff.summary);
const lineEndingsDiffer = computed(() => props.diff.line_endings.left !== props.diff.line_endings.right);

async function copyPatch() {
  try {
    await navigator.clipboard.writeText(props.diff.patch ?? '');
    copied.value = 'ok';
  } catch {
    copied.value = 'fail';
  }
}
function downloadPatch() {
  const blob = new Blob([props.diff.patch ?? ''], { type: 'text/x-diff;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = patchFileName(props.hostname, props.leftLabel, props.rightLabel);
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}
</script>

<template>
  <section class="w4-card" aria-labelledby="diff-result-title">
    <div class="w4-bar">
      <div class="w4-bar-group">
        <h3 id="diff-result-title" class="section-title"><span class="mono">{{ leftLabel }}</span> → <span class="mono">{{ rightLabel }}</span></h3>
        <div class="w4-stats" role="group" :aria-label="summaryText(summary)"><span class="add" aria-hidden="true">+{{ summary.added }}</span><span class="del" aria-hidden="true">−{{ summary.removed }}</span><span class="mod" aria-hidden="true">~{{ summary.changed }}</span></div>
      </div>
      <div v-if="!diff.identical" class="w4-bar-group">
        <div class="w4-seg" role="group" aria-label="Modo de exibição">
          <button type="button" :aria-pressed="side" :disabled="!wide" :title="wide ? undefined : 'Lado a lado exige tela mais larga'" @click="preferSide = true">Lado a lado</button>
          <button type="button" :aria-pressed="!side" @click="preferSide = false">Unificado</button>
        </div>
        <button class="chip" type="button" :aria-pressed="onlyChanges" @click="onlyChanges = !onlyChanges">Só alterações</button>
        <div class="w4-pager" role="group" aria-label="Navegar entre trechos">
          <button class="page-btn" type="button" @click="go(active <= 0 ? 0 : active - 1)">‹ Trecho anterior</button>
          <button class="page-btn" type="button" @click="go(active + 1)">Próximo trecho ›</button>
          <span class="w4-count">{{ active >= 0 ? `Trecho ${active + 1} de ${hunks.length}` : `${hunks.length} ${hunks.length === 1 ? 'trecho' : 'trechos'}` }}</span>
        </div>
      </div>
    </div>

    <p v-if="patternCount > 0" class="notice" data-tone="info" role="status">
      Linhas voláteis ignoradas pelos {{ patternCount }} {{ patternCount === 1 ? 'padrão' : 'padrões' }}: {{ diff.hidden.left }} à esquerda e {{ diff.hidden.right }} à direita. Números de linha e contagens se referem ao texto já filtrado.
    </p>
    <p v-if="lineEndingsDiffer" class="notice" data-tone="info" role="status">
      Fim de linha diferente: {{ lineEndingText(diff.line_endings.left) }} à esquerda, {{ lineEndingText(diff.line_endings.right) }} à direita. Isso sozinho não conta como mudança.
    </p>
    <p v-if="diff.display_escaped" class="notice" data-tone="warn" role="status">
      O texto tem caracteres de controle, de direção ou invisíveis, mostrados como <span class="mono">\u{…}</span>. O patch serve para leitura, não para aplicação byte a byte.
    </p>

    <div v-if="diff.identical" class="state w4-empty-diff" role="status">
      <strong>Sem diferenças</strong>
      <span>As duas versões são iguais{{ patternCount > 0 ? ' depois de ignorar as linhas voláteis' : '' }}.</span>
    </div>
    <template v-else>
      <div class="w4-diff" role="region" tabindex="0" :aria-label="`Diferenças entre ${leftLabel} e ${rightLabel}: ${hunks.length} ${hunks.length === 1 ? 'trecho' : 'trechos'}. Use os colchetes para mudar de trecho.`" aria-keyshortcuts="[ ]" @keydown="onKey">
        <div class="w4-diff-body">
          <template v-if="side">
            <div class="w4-side">
              <div class="w4-side-head l"><span class="mono">{{ leftLabel }}</span></div><div class="w4-side-head"><span class="mono">{{ rightLabel }}</span></div>
              <template v-for="(h, hi) in shownHunks" :key="hi">
                <h4 :id="`hunk-${hi}`" class="w4-hunk" style="grid-column: 1 / -1" tabindex="-1" :aria-label="hunkLabel(h, hi, hunks.length)">{{ hunkTitle(h) }}</h4>
                <template v-for="(row, ri) in rows(h)" :key="`${hi}-${ri}`">
                  <div class="w4-dl l" :data-kind="row.l ? row.kind : 'empty'"><template v-if="row.l"><span class="n" aria-hidden="true">{{ row.l.old_line }}</span><span class="s" aria-hidden="true">{{ SIGN[row.kind] }}</span><span v-if="row.kind === 'mod'" class="sr-only">antes: </span><span v-else-if="SPOKEN[row.kind]" class="sr-only">{{ SPOKEN[row.kind] }}</span><span class="t"><template v-if="row.l.parts">{{ row.l.parts.pre }}<span class="hl-removed">{{ row.l.parts.mid }}</span>{{ row.l.parts.post }}</template><template v-else>{{ row.l.text }}</template></span></template></div>
                  <div class="w4-dl r" :data-kind="row.r ? row.kind : 'empty'"><template v-if="row.r"><span class="n" aria-hidden="true">{{ row.r.new_line }}</span><span class="s" aria-hidden="true">{{ SIGN[row.kind] }}</span><span v-if="row.kind === 'mod'" class="sr-only">depois: </span><span v-else-if="SPOKEN[row.kind]" class="sr-only">{{ SPOKEN[row.kind] }}</span><span class="t"><template v-if="row.r.parts">{{ row.r.parts.pre }}<span class="hl-added">{{ row.r.parts.mid }}</span>{{ row.r.parts.post }}</template><template v-else>{{ row.r.text }}</template></span></template></div>
                </template>
              </template>
            </div>
          </template>
          <template v-else>
            <template v-for="(h, hi) in shownHunks" :key="hi">
              <h4 :id="`hunk-${hi}`" class="w4-hunk" tabindex="-1" :aria-label="hunkLabel(h, hi, hunks.length)">{{ hunkTitle(h) }}</h4>
              <div v-for="(l, li) in unified(h)" :key="`${hi}-${li}`" class="w4-dl" :data-kind="l.kind"><span class="n" aria-hidden="true">{{ l.old_line ?? '' }}</span><span class="n" aria-hidden="true">{{ l.new_line ?? '' }}</span><span class="s" aria-hidden="true">{{ SIGN[l.kind] }}</span><span v-if="SPOKEN[l.kind]" class="sr-only">{{ SPOKEN[l.kind] }}</span><span class="t"><template v-if="l.parts">{{ l.parts.pre }}<span :class="l.kind === 'removed' ? 'hl-removed' : 'hl-added'">{{ l.parts.mid }}</span>{{ l.parts.post }}</template><template v-else>{{ l.text }}</template></span></div>
            </template>
          </template>
          <div v-if="shownCount < hunks.length" class="w4-more"><button class="ui-btn ui-btn-outline" type="button" @click="showMore">Mostrar mais trechos ({{ shownCount }} de {{ hunks.length }})</button></div>
        </div>
      </div>
      <div class="w4-foot">
        <span>{{ summaryText(summary) }} · atalhos <kbd>[</kbd> <kbd>]</kbd> com o foco no diff</span>
        <span class="w4-bar-group">
          <span v-if="copied" class="w4-note" role="status">{{ copied === 'ok' ? 'Patch copiado.' : 'Não foi possível copiar; use Baixar patch.' }}</span>
          <button class="ui-btn ui-btn-outline" type="button" :disabled="!diff.patch" @click="copyPatch">Copiar patch</button>
          <button class="ui-btn ui-btn-outline" type="button" :disabled="!diff.patch" @click="downloadPatch">Baixar patch</button>
        </span>
      </div>
    </template>
  </section>
</template>

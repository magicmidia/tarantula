<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { createInputGate } from '../lib/terminal/input';
import { withStyleNonce } from '../lib/terminal/nonce';
import { createOutputFilter } from '../lib/terminal/output';
import { consumeHostileSequences } from '../lib/terminal/sequences';

// Emulador do terminal (05-T9): a SAÍDA do equipamento é dado hostil. Aqui só se desenha texto em um emulador (nunca HTML), com as
// sequências que respondem ou agem fora do terminal consumidas (lib/terminal/sequences.ts), o que o emulador emite filtrado
// (lib/terminal/input.ts), colagem interceptada (confirmação no componente pai), sem links, sem título e sem escrita automática na
// área de transferência. Fonte e cores do mockup aprovado (JetBrains Mono 12 px, linha 1,7, bloco --code com texto #D6F0EA).
const props = defineProps<{ inputEnabled: boolean; screenReader: boolean; label: string }>();
const emit = defineEmits<{ input: [data: string]; paste: [text: string]; resize: [cols: number, rows: number] }>();

const mount = ref<HTMLDivElement | null>(null);
let term: Terminal | null = null;
let fit: FitAddon | null = null;
let observer: ResizeObserver | null = null;
let stopSequences: (() => void) | null = null;
const gate = createInputGate();
const filter = createOutputFilter();
// Saída que chegou antes de o emulador existir (a fonte carrega antes de abrir); o crédito do SERVER limita o total (256 KiB).
const waiting: [Uint8Array, () => void][] = [];

const THEME = {
  background: '#0F1A17', foreground: '#D6F0EA', cursor: '#7ACBBD', cursorAccent: '#0F1A17', selectionBackground: 'rgba(122, 203, 189, 0.32)',
  black: '#0F1A17', red: '#F26B6B', green: '#4CCB93', yellow: '#F2B75A', blue: '#5FB3EA', magenta: '#C792EA', cyan: '#7ACBBD', white: '#D6F0EA',
  brightBlack: '#5F6E69', brightRed: '#F58E8E', brightGreen: '#74DDAE', brightYellow: '#F6CB86', brightBlue: '#8DC9F0', brightMagenta: '#D9B3F0', brightCyan: '#A5E0D5', brightWhite: '#FFFFFF',
};

function nonce(): string | undefined {
  return document.querySelector<HTMLMetaElement>('meta[property="csp-nonce"]')?.nonce || undefined;
}

function onPaste(event: ClipboardEvent) {
  // O emulador nunca recebe a colagem: o texto vai ao componente pai, que mostra e confirma antes de enviar (05-T1 T-11).
  event.preventDefault();
  event.stopPropagation();
  emit('paste', event.clipboardData?.getData('text/plain') ?? '');
}

onMounted(async () => {
  try {
    await document.fonts.load('500 12px "JetBrains Mono"');
  } catch {
    // Sem a fonte o emulador usa a monoespaçada do sistema; a medição das células segue correta.
  }
  const host = mount.value;
  if (!host) return;
  term = new Terminal({
    scrollback: 5000, fontFamily: '"JetBrains Mono", ui-monospace, monospace', fontSize: 12, fontWeight: '500', fontWeightBold: '700', lineHeight: 1.29, // 12 px x 1,7 = 20,4 px do mockup: o xterm multiplica a altura natural da fonte (1,32 em), não o corpo
    cursorBlink: !window.matchMedia('(prefers-reduced-motion: reduce)').matches, theme: THEME, screenReaderMode: props.screenReader, disableStdin: !props.inputEnabled,
    windowOptions: {}, linkHandler: null, allowProposedApi: false, macOptionIsMeta: false,
  });
  fit = new FitAddon();
  term.loadAddon(fit);
  stopSequences = consumeHostileSequences(term.parser);
  withStyleNonce(document, nonce(), () => term?.open(host));
  term.onData((data) => { if (gate.allow(data)) emit('input', data); });
  term.onBinary(() => gate.dropBinary());
  term.onResize(({ cols, rows }) => emit('resize', cols, rows));
  // Copiar com Ctrl+C só quando há seleção (gesto do usuário, pelo navegador); sem seleção o Ctrl+C é a tecla do terminal.
  term.attachCustomKeyEventHandler((event) => !(event.type === 'keydown' && (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'c' && term?.hasSelection()));
  host.addEventListener('paste', onPaste, true);
  observer = new ResizeObserver(() => refit());
  observer.observe(host);
  refit();
  for (const [bytes, done] of waiting.splice(0)) term.write(bytes, done);
});

watch(() => props.inputEnabled, (enabled) => { if (term) term.options.disableStdin = !enabled; });
watch(() => props.screenReader, (on) => { if (term) term.options.screenReaderMode = on; });

function refit() {
  if (!term || !fit || !mount.value || mount.value.clientWidth === 0 || mount.value.clientHeight === 0) return;
  try {
    fit.fit();
  } catch {
    // Contêiner sem tamanho ainda (oculto): a próxima medição refaz.
  }
}

onBeforeUnmount(() => {
  observer?.disconnect();
  mount.value?.removeEventListener('paste', onPaste, true);
  stopSequences?.();
  term?.dispose();
  term = null;
  waiting.length = 0;
});

defineExpose({
  /** Escreve a saída; `consumed` é chamado quando o emulador TERMINOU de processar (só então o `ack` pode sair). */
  write(bytes: Uint8Array, consumed: () => void) {
    const data = filter(bytes); // mouse/foco saem sem levar outros modos (B5); cor de 24 bits vira paleta 256 (M2); sequência partida é completada (lib/terminal/output.ts)
    if (term) term.write(data, consumed);
    else waiting.push([data, consumed]);
  },
  size(): { cols: number; rows: number } | null { return term ? { cols: term.cols, rows: term.rows } : null; },
  refit,
  focus() { term?.focus(); },
  blur() { term?.blur(); },
  /** Contagem do que o filtro de entrada descartou (respostas do emulador que não são teclas). */
  blocked(): number { return gate.blocked; },
});
</script>

<template>
  <div ref="mount" class="t9-screen" role="region" :aria-label="label"></div>
</template>

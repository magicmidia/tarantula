// Executa com: node --test tests/js   (Node 24+ remove os tipos do .ts.)
// 05-T9 prova 1 (W9-1..4): sequências hostis da SAÍDA do equipamento, com o emulador real sem cabeça (`@xterm/headless` 6.0.0, só devDependency).
// Cada sequência é escrita no emulador com os manipuladores de `sequences.ts` registrados: `onData`/`onBinary` nunca disparam (nenhuma resposta
// iria ao equipamento) e nada toca a área de transferência. Controles positivos: sem os manipuladores o MESMO emulador responde (o teste sabe
// ver uma resposta), e digitar uma tecla dispara o envio. A segunda camada (filtro de `input.ts`) é provada à parte, com respostas sintéticas.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import test from 'node:test';
import { createInputGate } from '../../resources/js/lib/terminal/input.ts';
import { consumeHostileSequences, CONSUMED_CSI, CONSUMED_DCS, CONSUMED_OSC, stripMouseModes } from '../../resources/js/lib/terminal/sequences.ts';

const { Terminal } = createRequire(import.meta.url)('@xterm/headless');

const ESC = '\x1b';
const BEL = '\x07';
const ST = `${ESC}\\`;

/** Toda sequência da lista do contrato (05-T9 prova 1) e as que a versão fixada responde sem manipulador. */
const HOSTILE = {
  'ENQ': '\x05',
  'DA1': `${ESC}[c`, 'DA1 com 0': `${ESC}[0c`, 'DA2': `${ESC}[>c`, 'DA3': `${ESC}[=c`, 'DECID': `${ESC}Z`,
  'DSR 5': `${ESC}[5n`, 'CPR 6': `${ESC}[6n`, 'DSR ?6': `${ESC}[?6n`, 'DSR ?15': `${ESC}[?15n`, 'DSR ?25': `${ESC}[?25n`, 'DSR ?26': `${ESC}[?26n`, 'DSR ?996': `${ESC}[?996n`,
  'XTWINOPS 11': `${ESC}[11t`, 'XTWINOPS 13': `${ESC}[13t`, 'XTWINOPS 14': `${ESC}[14t`, 'XTWINOPS 16': `${ESC}[16t`, 'XTWINOPS 18': `${ESC}[18t`, 'XTWINOPS 19': `${ESC}[19t`,
  'XTWINOPS 20 (ícone)': `${ESC}[20t`, 'XTWINOPS 21 (título)': `${ESC}[21t`, 'XTWINOPS 22/23 (pilha de título)': `${ESC}[22;0t${ESC}[23;0t`,
  'DECREQTPARM': `${ESC}[1x`,
  'DECRQM privado': `${ESC}[?25$p`, 'DECRQM ANSI': `${ESC}[4$p`, 'DECRQM sync': `${ESC}[?2026$p`,
  'XTVERSION': `${ESC}[>0q`, 'XTVERSION sem parâmetro': `${ESC}[>q`,
  'DECRQSS m': `${ESC}P$qm${ST}`, 'DECRQSS r': `${ESC}P$qr${ST}`, 'DECRQSS SP q': `${ESC}P$q q${ST}`,
  'XTGETTCAP': `${ESC}P+q544e${ST}`, 'XTGETTCAP vários': `${ESC}P+q544e;436f${ST}`,
  'OSC 52 consulta': `${ESC}]52;c;?${BEL}`, 'OSC 52 consulta ST': `${ESC}]52;c;?${ST}`, 'OSC 52 dados': `${ESC}]52;c;aGVsbG8=${BEL}`, 'OSC 52 primária': `${ESC}]52;p;aGVsbG8=${ST}`,
  'OSC 8 link': `${ESC}]8;;http://evil.example/${BEL}clique${ESC}]8;;${BEL}`, 'OSC 8 com id': `${ESC}]8;id=a;javascript:alert(1)${ST}x${ESC}]8;;${ST}`,
  'OSC 0 título': `${ESC}]0;título${BEL}`, 'OSC 1 ícone': `${ESC}]1;ícone${BEL}`, 'OSC 2 título': `${ESC}]2;título${ST}`,
  'OSC 4 consulta': `${ESC}]4;1;?${BEL}`, 'OSC 10 consulta': `${ESC}]10;?${BEL}`, 'OSC 11 consulta': `${ESC}]11;?${ST}`, 'OSC 12 consulta': `${ESC}]12;?${BEL}`,
  'mouse 9': `${ESC}[?9h`, 'mouse 1000': `${ESC}[?1000h`, 'mouse 1002': `${ESC}[?1002h`, 'mouse 1003': `${ESC}[?1003h`, 'mouse 1006': `${ESC}[?1006h`, 'foco 1004': `${ESC}[?1004h`,
  'mouse e cursor juntos': `${ESC}[?25;1000h`,
};

async function feed(term, data) {
  await new Promise((resolve) => term.write(data, resolve));
}

function harness({ guarded = true } = {}) {
  const term = new Terminal({ cols: 80, rows: 24, allowProposedApi: true });
  const sent = [];
  term.onData((data) => sent.push(`data:${JSON.stringify(data)}`));
  term.onBinary((data) => sent.push(`binary:${JSON.stringify(data)}`));
  if (guarded) consumeHostileSequences(term.parser);
  return { term, sent };
}

// ---------------------------------------------------------------- nenhuma resposta, nenhum clipboard

test('cada sequência hostil, com os manipuladores, não gera nenhuma resposta ao equipamento (W9-1)', async () => {
  for (const [name, bytes] of Object.entries(HOSTILE)) {
    const { term, sent } = harness();
    await feed(term, `antes ${bytes} depois`);
    assert.deepEqual(sent, [], `${name}: o emulador respondeu`);
    term.dispose();
  }
});

test('controle positivo: sem os manipuladores o MESMO emulador responde a consultas (o teste sabe ver uma resposta)', async () => {
  let answered = 0;
  for (const [name, bytes] of Object.entries({ DA1: HOSTILE.DA1, DA2: HOSTILE.DA2, 'CPR 6': HOSTILE['CPR 6'], DSR5: HOSTILE['DSR 5'], 'DECRQM privado': HOSTILE['DECRQM privado'], 'DECRQSS m': HOSTILE['DECRQSS m'] })) {
    const { term, sent } = harness({ guarded: false });
    await feed(term, bytes);
    assert.ok(sent.length > 0, `${name}: sem manipulador deveria responder (controle do teste)`);
    answered += 1;
    term.dispose();
  }
  assert.equal(answered, 6);
});

test('controle positivo: digitar uma tecla dispara o envio (a ausência de resposta não é um emulador mudo)', async () => {
  const { term, sent } = harness();
  term.input('x', true);
  assert.deepEqual(sent, ['data:"x"']);
  term.dispose();
});

test('a saída legítima continua a ser desenhada: só as sequências hostis perdem o efeito', async () => {
  const { term } = harness();
  await feed(term, `${ESC}[31mred${ESC}[0m ${ESC}]8;;http://x${BEL}texto do link${ESC}]8;;${BEL}\r\n${ESC}]0;t${BEL}segunda linha`);
  const line = (n) => term.buffer.active.getLine(n).translateToString(true);
  assert.equal(line(0), 'red texto do link');
  assert.equal(line(1), 'segunda linha');
  term.dispose();
});

test('mouse e foco: ligar os modos não muda o emulador (controle: sem manipulador ele liga)', async () => {
  const guarded = harness();
  await feed(guarded.term, `${ESC}[?1000h${ESC}[?1006h${ESC}[?1004h`);
  assert.equal(guarded.term.modes.mouseTrackingMode, 'none');
  assert.equal(guarded.term.modes.sendFocusMode, false);
  const open = harness({ guarded: false });
  await feed(open.term, `${ESC}[?1000h${ESC}[?1004h`);
  assert.notEqual(open.term.modes.mouseTrackingMode, 'none', 'controle: sem manipulador o modo liga');
  assert.equal(open.term.modes.sendFocusMode, true);
  guarded.term.dispose();
  open.term.dispose();
});

test('DECSET que não é de mouse passa (colagem entre aspas, cursor): só os modos de mouse/foco são consumidos', async () => {
  const { term } = harness();
  await feed(term, `${ESC}[?2004h`);
  assert.equal(term.modes.bracketedPasteMode, true);
  term.dispose();
});

// B5 (revisão do Sênior): `CSI ? 2004 ; 1000 h` não pode perder o modo de colagem por levar o mouse junto. O fluxo passa por `stripMouseModes`
// antes de `term.write`; o manipulador continua como rede de proteção (consome o que o filtro não viu).
const bytes = (text) => new TextEncoder().encode(text);
const text = (data) => new TextDecoder().decode(data);

test('B5: modos que não são de mouse, na mesma sequência de um modo de mouse, continuam valendo; os de mouse saem', async () => {
  const { term, sent } = harness();
  await feed(term, stripMouseModes(bytes(`${ESC}[?2004;1000;1006h`)));
  assert.equal(term.modes.bracketedPasteMode, true, 'o modo de colagem foi ligado');
  assert.equal(term.modes.mouseTrackingMode, 'none', 'o mouse não');
  await feed(term, stripMouseModes(bytes(`${ESC}[?1004;2004l`)));
  assert.equal(term.modes.bracketedPasteMode, false, 'desligar também separa: 2004 sai, 1004 (foco) é consumido');
  assert.equal(term.modes.sendFocusMode, false);
  assert.deepEqual(sent, []);
  term.dispose();
});

test('B5: a sequência só de mouse some inteira, o texto ao redor e as outras sequências ficam como estão', () => {
  assert.equal(text(stripMouseModes(bytes(`a${ESC}[?1000hb${ESC}[?1006;1015lc`))), 'abc');
  assert.equal(text(stripMouseModes(bytes(`x${ESC}[?25;1000hy${ESC}[?1049hz`))), `x${ESC}[?25hy${ESC}[?1049hz`);
  assert.equal(text(stripMouseModes(bytes(`${ESC}[?01000;9;2004h`))), `${ESC}[?2004h`, 'zeros à esquerda e o 9 contam como mouse');
  const plain = bytes(`sem sequências ${ESC}[31mcor${ESC}[0m ${ESC}[?25h ${ESC}]0;t${BEL}`);
  assert.equal(stripMouseModes(plain), plain, 'sem mouse devolve o MESMO pedaço (nada copiado)');
});

test('B5: sequência partida entre dois pedaços ou de forma estranha não passa: cai no manipulador, que consome inteira (lado seguro)', async () => {
  const { term, sent } = harness();
  for (const chunk of [`${ESC}[?10`, `00;25h`, `${ESC}[?1000`, `${ESC}[?1000:1h`, `${ESC}[?1000x`]) await feed(term, stripMouseModes(bytes(chunk)));
  assert.equal(term.modes.mouseTrackingMode, 'none');
  assert.deepEqual(sent, []);
  term.dispose();
});

test('B5: o componente do emulador passa TODA saída pelo filtro de bytes (stripMouseModes e a conversão de cor) antes de term.write (inclusive a que espera o emulador abrir)', () => {
  const source = readFileSync(new URL('../../resources/js/Components/Terminal.vue', import.meta.url), 'utf8');
  assert.match(source, /const data = filter\(bytes\)/);
  assert.match(source, /createOutputFilter\(\)/);
  assert.match(source, /term\.write\(data, consumed\)/);
  assert.match(source, /waiting\.push\(\[data, consumed\]\)/);
  assert.doesNotMatch(source, /term\.write\(bytes, consumed\)/);
});

test('B5 controle: sem o filtro e sem o manipulador o mouse liga (o teste sabe ver o efeito)', async () => {
  const { term } = harness({ guarded: false });
  await feed(term, bytes(`${ESC}[?2004;1000h`));
  assert.notEqual(term.modes.mouseTrackingMode, 'none');
  assert.equal(term.modes.bracketedPasteMode, true);
  term.dispose();
});

test('a lista consumida cobre o que o emulador responde: DA, DSR, XTWINOPS, DECRQM, XTVERSION, DECRQSS, XTGETTCAP, consultas de cor e OSC 52/8/título', () => {
  const finals = CONSUMED_CSI.map((id) => `${id.prefix ?? ''}${id.intermediates ?? ''}${id.final}`);
  for (const wanted of ['c', '>c', '=c', 'n', '?n', 't', 'x', '$p', '?$p', '>q']) assert.ok(finals.includes(wanted), `CSI ${wanted} fora da lista`);
  for (const wanted of [0, 1, 2, 4, 8, 10, 11, 12, 52]) assert.ok(CONSUMED_OSC.includes(wanted), `OSC ${wanted} fora da lista`);
  assert.deepEqual(CONSUMED_DCS.map((id) => `${id.intermediates}${id.final}`).sort(), ['$q', '+q']);
});

test('nada na saída toca a área de transferência (W9-2): navigator.clipboard instrumentado nunca é chamado', async () => {
  const calls = [];
  const spy = new Proxy({}, { get: (_t, name) => (...args) => { calls.push(String(name)); return Promise.resolve(args); } });
  const original = Object.getOwnPropertyDescriptor(globalThis.navigator, 'clipboard');
  Object.defineProperty(globalThis.navigator, 'clipboard', { value: spy, configurable: true });
  try {
    for (const [name, bytes] of Object.entries(HOSTILE)) {
      const { term } = harness();
      await feed(term, bytes);
      term.dispose();
      assert.deepEqual(calls, [], `${name}: tocou a área de transferência`);
    }
  } finally {
    if (original) Object.defineProperty(globalThis.navigator, 'clipboard', original);
    else delete globalThis.navigator.clipboard;
  }
});

// ---------------------------------------------------------------- inundação e linhas gigantes

test('inundação de 1 MiB de CSI/OSC, linha de 1 MiB e SGR extremo: sem resposta, sem travar, e o emulador continua usável', async () => {
  const { term, sent } = harness();
  const chunk = (text, size = 65536) => Array.from({ length: Math.ceil(text.length / size) }, (_v, i) => text.slice(i * size, (i + 1) * size));
  const floods = [
    `${ESC}[c${ESC}[6n${ESC}[21t${ESC}]52;c;?${BEL}${ESC}]10;?${BEL}`.repeat(Math.ceil(1048576 / 40)),
    `${ESC}]52;c;${'A'.repeat(1024)}${BEL}`.repeat(1024),
    `${'x'.repeat(1048576)}\r\n`,
    `${ESC}[${Array.from({ length: 4000 }, (_v, i) => `38;2;${i % 256};${(i * 7) % 256};${(i * 13) % 256}`).join(';')}mfim\r\n`,
    `${ESC}[${'9'.repeat(4000)}A${ESC}[${';'.repeat(4000)}m`,
  ];
  const started = Date.now();
  for (const flood of floods) for (const piece of chunk(flood)) await feed(term, piece);
  assert.deepEqual(sent, []);
  assert.ok(Date.now() - started < 60_000, 'a inundação não pode travar o emulador');
  await feed(term, `${ESC}[2J${ESC}[Hvivo`);
  assert.equal(term.buffer.active.getLine(term.buffer.active.baseY).translateToString(true), 'vivo');
  term.dispose();
});

// ---------------------------------------------------------------- segunda camada: o filtro de entrada

test('o filtro descarta e conta respostas do emulador (ESC que não é tecla), e deixa passar texto e teclas conhecidas', () => {
  const gate = createInputGate();
  const replies = [`${ESC}[?1;2c`, `${ESC}[>0;276;0c`, `${ESC}[0n`, `${ESC}[12;40R`, `${ESC}[1;1R`, `${ESC}[1;2R`, `${ESC}[?25;1$y`, `${ESC}P1$r0m${ST}`, `${ESC}[4;600;800t`,
    `${ESC}]11;rgb:0f0f/1a1a/1717${ST}`, `${ESC}[M !!`, `${ESC}[<0;10;5M`, `${ESC}[I`, `${ESC}[O`, `ls${ESC}[?1;2c`, `${ESC}[?1;2c${ESC}[0n`, `${ESC}P`, `${ESC}]`, `${ESC}\\`];
  for (const reply of replies) assert.equal(gate.allow(reply), false, JSON.stringify(reply));
  assert.equal(gate.blocked, replies.length);
  const keys = ['ls -l\r', 'é', '\t', '\x03', '\x7f', ESC, `${ESC}[A`, `${ESC}[B`, `${ESC}[C`, `${ESC}[D`, `${ESC}[H`, `${ESC}[F`, `${ESC}OA`, `${ESC}[3~`, `${ESC}[2~`, `${ESC}[5~`, `${ESC}[6~`, `${ESC}[1;5C`, `${ESC}[1;2D`,
    `${ESC}OP`, `${ESC}OS`, `${ESC}[15~`, `${ESC}[24~`, `${ESC}[3;5~`, `${ESC}[200~`, `${ESC}[201~`, `${ESC}[Z`, `${ESC}b`, `${ESC}f`, `${ESC}\x7f`];
  for (const key of keys) assert.equal(gate.allow(key), true, JSON.stringify(key));
  assert.equal(gate.blocked, replies.length, 'teclas conhecidas não são contadas como bloqueadas');
});

test('leituras binárias (mouse legado) nunca vão ao canal e são contadas', () => {
  const gate = createInputGate();
  gate.dropBinary();
  gate.dropBinary();
  assert.equal(gate.blocked, 2);
});

test('integração das duas camadas: respostas que o emulador gera SEM manipuladores são todas barradas pelo filtro (a camada sozinha basta)', async () => {
  const { term, sent } = harness({ guarded: false });
  const gate = createInputGate();
  await feed(term, [HOSTILE.DA1, HOSTILE.DA2, HOSTILE['DSR 5'], HOSTILE['CPR 6'], HOSTILE['DSR ?6'], HOSTILE['DECRQM privado'], HOSTILE['DECRQM ANSI'], HOSTILE['DECRQSS m'], HOSTILE['DECRQSS r']].join(''));
  assert.ok(sent.length >= 7);
  const allowed = sent.map((entry) => JSON.parse(entry.slice(entry.indexOf(':') + 1))).filter((data) => gate.allow(data));
  assert.deepEqual(allowed, []);
  term.dispose();
});

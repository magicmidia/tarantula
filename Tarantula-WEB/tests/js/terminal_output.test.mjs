// Executa com: node --test tests/js   (Node 24+ remove os tipos do .ts.)
// 05-T9 M2 (aprovado pelo Gerente): cor de 24 bits vira a paleta de 256 antes do `term.write` (o xterm pinta RGB com setAttribute('style'), que a CSP sem
// unsafe-inline bloqueia: uma violação por trecho colorido). Com o emulador real sem cabeça: o que chega à célula é paleta, nunca RGB; a paleta 16/256 passa
// intacta (controle positivo); sequência incompleta ou fora de faixa não vira atributo errado; sequência partida entre quadros mantém o estado.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';
import { convertSgr, createOutputFilter, downconvertTrueColor, nearest256 } from '../../resources/js/lib/terminal/output.ts';

const { Terminal } = createRequire(import.meta.url)('@xterm/headless');
const ESC = '\x1b';
const bytes = (text) => new TextEncoder().encode(text);
const text = (data) => new TextDecoder().decode(data);
const feed = (term, data) => new Promise((resolve) => term.write(data, resolve));

/** A primeira célula da primeira linha, como cor: `palette`, `rgb` ou `default`. */
function fg(term) {
  const cell = term.buffer.active.getLine(0).getCell(0);
  return cell.isFgRGB() ? { kind: 'rgb', value: cell.getFgColor() } : cell.isFgPalette() ? { kind: 'palette', value: cell.getFgColor() } : { kind: 'default' };
}
function bg(term) {
  const cell = term.buffer.active.getLine(0).getCell(0);
  return cell.isBgRGB() ? { kind: 'rgb', value: cell.getBgColor() } : cell.isBgPalette() ? { kind: 'palette', value: cell.getBgColor() } : { kind: 'default' };
}

// ---------------------------------------------------------------- a cor mais próxima

test('nearest256: cubo 6x6x6, escala de cinza e os extremos', () => {
  assert.equal(nearest256(0, 0, 0), 16);
  assert.equal(nearest256(255, 255, 255), 231);
  assert.equal(nearest256(255, 0, 0), 196);
  assert.equal(nearest256(0, 255, 0), 46);
  assert.equal(nearest256(0, 0, 255), 21);
  assert.equal(nearest256(95, 135, 175), 16 + 36 * 1 + 6 * 2 + 3, 'um ponto exato do cubo');
  const grey = nearest256(128, 128, 128);
  assert.ok(grey >= 232 && grey <= 255, `cinza médio vai para a escala de cinza (${grey})`);
  for (const [r, g, b] of [[0, 0, 0], [1, 2, 3], [255, 254, 253], [12, 200, 77], [250, 250, 250], [8, 8, 8]]) {
    const n = nearest256(r, g, b);
    assert.ok(n >= 16 && n <= 255, `${r},${g},${b} -> ${n}`);
  }
});

// ---------------------------------------------------------------- conversão de uma SGR

test('as formas de 24 bits (`;` e `:`, com e sem espaço de cor, 38/48/58) viram `;5;n`; o resto da SGR fica', () => {
  assert.equal(convertSgr('38;2;255;0;0'), '38;5;196');
  assert.equal(convertSgr('48;2;0;255;0'), '48;5;46');
  assert.equal(convertSgr('58;2;0;0;255'), '58;5;21');
  assert.equal(convertSgr('38:2:255:0:0'), '38;5;196');
  assert.equal(convertSgr('38:2::255:0:0'), '38;5;196', 'espaço de cor vazio');
  assert.equal(convertSgr('1;38;2;255;0;0;4;48;2;0;0;255;7'), '1;38;5;196;4;48;5;21;7');
  assert.equal(convertSgr('31;1;4:3'), '31;1;4:3', 'sem cor de 24 bits: intacta, inclusive subparâmetro de sublinhado');
});

test('controle positivo: a paleta 16/256 e o reset passam INTACTOS', () => {
  for (const same of ['', '0', '31', '1;32;44', '38;5;196', '48;5;21', '58;5;9', '38:5:196', '90;100', '38;5;38;1', '1;38;5;38']) assert.equal(convertSgr(same), same, same);
});

test('incompleta ou fora de faixa: descartada com os parâmetros dela (nunca um número solto lido como outro atributo), sem virar RESET', () => {
  assert.equal(convertSgr('38;2;255;0'), null, 'faltou canal: a cor sai inteira (nenhum 38 solto sobra) e, sem nada, a sequência sai');
  assert.equal(convertSgr('1;38;2;255;0'), '1');
  assert.equal(convertSgr('31;38;2;256;0;0;1'), '31;1', 'canal acima de 255: sai inteira, o resto fica');
  assert.equal(convertSgr('38;2;a;b;c'), null, 'sem nada sobrando: a sequência sai (ESC[m seria o RESET)');
  assert.equal(convertSgr('38:2:1:2'), null);
  assert.equal(convertSgr('48:2::300:0:0;1'), '1');
  assert.equal(convertSgr('38;2'), null);
});

test('nos bytes: só as SGR completas com cor de 24 bits são reescritas; o texto e as outras sequências ficam como estão', () => {
  const plain = bytes(`x ${ESC}[31mvermelho${ESC}[0m ${ESC}[38;5;196m ${ESC}[?25h ${ESC}]0;t\x07 ${ESC}[2J`);
  assert.equal(downconvertTrueColor(plain), plain, 'o MESMO pedaço (nada copiado)');
  assert.equal(text(downconvertTrueColor(bytes(`a${ESC}[38;2;255;0;0mb${ESC}[0mc${ESC}[48:2::0:0:255md`))), `a${ESC}[38;5;196mb${ESC}[0mc${ESC}[48;5;21md`);
  assert.equal(text(downconvertTrueColor(bytes(`a${ESC}[1;38;2;255;0mb`))), `a${ESC}[1mb`);
  assert.equal(text(downconvertTrueColor(bytes(`a${ESC}[38;2;999;0;0mb`))), 'ab', 'nada sobrou: a sequência inteira sai');
});

// ---------------------------------------------------------------- com o emulador real

test('o emulador recebe PALETA, nunca RGB: fg, bg e sublinhado de 24 bits chegam como cor de paleta (controle: sem o filtro chega RGB)', async () => {
  const filter = createOutputFilter();
  const filtered = new Terminal({ cols: 40, rows: 5, allowProposedApi: true });
  await feed(filtered, filter(bytes(`${ESC}[38;2;255;0;0;48;2;0;0;255mX`)));
  assert.deepEqual(fg(filtered), { kind: 'palette', value: 196 });
  assert.deepEqual(bg(filtered), { kind: 'palette', value: 21 });
  const raw = new Terminal({ cols: 40, rows: 5, allowProposedApi: true });
  await feed(raw, bytes(`${ESC}[38;2;255;0;0;48;2;0;0;255mX`));
  assert.equal(fg(raw).kind, 'rgb', 'controle: sem o filtro o MESMO emulador recebe RGB (é o que a CSP bloqueia)');
  filtered.dispose();
  raw.dispose();
});

test('a paleta 16/256 chega ao emulador exatamente como o equipamento mandou', async () => {
  const filter = createOutputFilter();
  const term = new Terminal({ cols: 40, rows: 5, allowProposedApi: true });
  await feed(term, filter(bytes(`${ESC}[38;5;196mA`)));
  assert.deepEqual(fg(term), { kind: 'palette', value: 196 });
  const sixteen = new Terminal({ cols: 40, rows: 5, allowProposedApi: true });
  await feed(sixteen, filter(bytes(`${ESC}[31mA`)));
  assert.deepEqual(fg(sixteen), { kind: 'palette', value: 1 });
  term.dispose();
  sixteen.dispose();
});

test('sequência de 24 bits PARTIDA entre quadros mantém o estado: em qualquer ponto de corte o resultado é o mesmo do quadro inteiro', async () => {
  const whole = `before ${ESC}[38;2;255;0;0mRED${ESC}[0m after`;
  const expected = text(createOutputFilter()(bytes(whole)));
  for (let cut = 1; cut < whole.length; cut += 1) {
    const filter = createOutputFilter();
    const out = text(filter(bytes(whole.slice(0, cut)))) + text(filter(bytes(whole.slice(cut))));
    assert.equal(out, expected, `corte em ${cut}`);
  }
  assert.match(expected, new RegExp(`${ESC}\\[38;5;196m`));
});

test('três ou mais cortes (um byte por quadro) também fecham, e o que fica retido é só o começo de uma CSI', () => {
  const filter = createOutputFilter();
  const whole = `${ESC}[1;38:2::10:200:30;4mtexto${ESC}[?1000;25hfim`;
  const out = [...bytes(whole)].map((byte) => text(filter(Uint8Array.of(byte)))).join('');
  assert.equal(out, text(createOutputFilter()(bytes(whole))));
  assert.match(out, /texto/);
  assert.match(out, new RegExp(`${ESC}\\[\\?25h`), 'o mouse saiu, o cursor ficou (B5 também com a sequência partida)');
  assert.doesNotMatch(out, /1000/);
  // Texto comum nunca fica retido.
  assert.equal(text(createOutputFilter()(bytes('so texto'))), 'so texto');
});

test('lixo hostil: parâmetro gigante, ESC solto e CSI sem final não travam nem crescem a retenção', () => {
  const filter = createOutputFilter();
  const huge = `${ESC}[${'38;2;1;2;3;'.repeat(50_000)}m`;
  const out = filter(bytes(huge));
  assert.ok(out.length > 0);
  assert.equal(text(filter(bytes(`${ESC}[${'1;'.repeat(500)}`))).startsWith(`${ESC}[1;1;`), true, 'mais de 66 bytes de parâmetros não ficam retidos');
  assert.equal(text(filter(bytes(`${ESC}`))), '', 'o ESC solto fica à espera do próximo quadro');
  assert.equal(text(filter(bytes('x'))), `${ESC}x`, 'e sai inteiro, na ordem, com ele');
});

test('o CSI de 8 bits (U+009B) é visto pelos filtros: 24 bits e mouse nele também são tratados', () => {
  const filter = createOutputFilter();
  const out = text(filter(bytes('\u009b38;2;255;0;0mA\u009b?1000;25h')));
  assert.equal(out, `${ESC}[38;5;196mA${ESC}[?25h`);
});

test('inundação de 25 linhas x 100 cores distintas: nenhuma célula chega como RGB (sem violação de CSP) e o texto é o mesmo', async () => {
  let flood = '';
  for (let row = 0; row < 25; row += 1) { for (let c = 0; c < 100; c += 1) flood += `${ESC}[38;2;${(row * 10 + c) % 256};${(c * 2) % 256};${(row * 9) % 256}m#${ESC}[48;2;${c % 256};${row % 256};9m.`; flood += `${ESC}[0m\r\n`; }
  const term = new Terminal({ cols: 200, rows: 30, allowProposedApi: true });
  await feed(term, createOutputFilter()(bytes(flood)));
  let rgb = 0;
  let cells = 0;
  for (let y = 0; y < 25; y += 1) {
    const line = term.buffer.active.getLine(y);
    for (let x = 0; x < 200; x += 1) { const cell = line.getCell(x); if (cell.getChars() !== '') { cells += 1; if (cell.isFgRGB() || cell.isBgRGB()) rgb += 1; } }
  }
  assert.equal(cells, 25 * 200);
  assert.equal(rgb, 0, 'nenhuma célula RGB');
  term.dispose();
});

test('quadro todo retido devolve vazio, e o emulador ainda chama o callback de uma escrita vazia (o `ack` do quadro não se perde)', async () => {
  const out = createOutputFilter()(bytes(`${ESC}`));
  assert.equal(out.length, 0);
  const term = new Terminal({ cols: 10, rows: 2, allowProposedApi: true });
  await feed(term, out); // resolve só se o callback de term.write(vazio, cb) for chamado
  term.dispose();
});

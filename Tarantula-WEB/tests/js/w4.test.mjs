// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts.)
// W4 (03-T20): destaque/busca da configuração, leitura tolerante de fatos e arrumação do diff.
import assert from 'node:assert/strict';
import test from 'node:test';
import { collectionHealth, factTable, generalFacts, lineKind, linkTone, matchingLines, panelMessage, segments, shortHash, splitLines } from '../../resources/js/lib/configView.ts';
import { hunkLabel, hunksWithin, inlineParts, pairHunk, patchFileName, unifiedLines } from '../../resources/js/lib/diffView.ts';

test('splitLines trata CRLF e descarta só a linha vazia final', () => {
  assert.deepEqual(splitLines('a\r\nb\n'), ['a', 'b']);
  assert.deepEqual(splitLines('a\n\nb'), ['a', '', 'b']);
});

test('lineKind: comentário, seção sem recuo e linha recuada', () => {
  assert.equal(lineKind('! Last change'), 'comment');
  assert.equal(lineKind('  # nota'), 'comment');
  assert.equal(lineKind('interface Gi1/0/1'), 'section');
  assert.equal(lineKind(' description uplink'), 'plain');
  assert.equal(lineKind(''), 'plain');
});

test('segments marca a busca sem diferenciar maiúsculas e a redação da sanitização, sem perder texto', () => {
  const line = 'enable secret 9 <redacted> NTP server';
  const parts = segments(line, 'ntp');
  assert.equal(parts.map((p) => p.text).join(''), line);
  assert.deepEqual(parts.filter((p) => p.redacted).map((p) => p.text), ['<redacted>']);
  assert.deepEqual(parts.filter((p) => p.mark).map((p) => p.text), ['NTP']);
  assert.deepEqual(segments('abc', ''), [{ text: 'abc' }]);
  // HTML do equipamento é só texto: nada é interpretado.
  assert.equal(segments('<script>x</script>', 'script').map((p) => p.text).join(''), '<script>x</script>');
});

test('matchingLines acha as linhas e respeita o teto', () => {
  assert.deepEqual(matchingLines(['a', 'Ntp x', 'b', 'ntp y'], 'NTP'), [1, 3]);
  assert.deepEqual(matchingLines(['a'], ''), []);
  assert.equal(matchingLines(Array(6000).fill('x'), 'x').length, 5000);
});

test('collectionHealth: falha nunca parece sucesso e vazio não parece saudável', () => {
  assert.equal(collectionHealth(null).tone, 'neutral');
  const failed = { versions_count: 3, last_collected_at_unix_seconds: 10, last_attempt: { observed_at_unix_seconds: 20, ok: false, error_code: 'auth_rejected' }, last_collection: null, current_version: null, asset_id: 'a' };
  assert.equal(collectionHealth(failed).tone, 'err');
  assert.match(collectionHealth(failed).detail, /credenciais/);
  assert.equal(collectionHealth({ ...failed, last_attempt: { observed_at_unix_seconds: 20, ok: true, error_code: null } }).tone, 'ok');
  assert.equal(collectionHealth({ ...failed, versions_count: 0, last_attempt: null }).label, 'Aguardando a primeira coleta');
});

test('panelMessage nunca devolve texto de sucesso e cobre os estados de degradação', () => {
  for (const state of ['forbidden', 'not_found', 'unavailable', 'too_large', 'budget', 'busy', 'not_text', 'corrupt', 'storage_unavailable', 'invalid', 'invalid_patterns']) {
    const message = panelMessage(state, 'as versões');
    assert.ok(message.title.length > 0 && message.text.length > 0, state);
  }
  assert.match(panelMessage('budget', 'x').text, /parcial/);
});

test('shortHash', () => {
  assert.equal(shortHash('4b1d0e7aabbcc'), '4b1d0e7');
  assert.equal(shortHash(null), '—');
});

test('factTable lê lista de mapas, mapa de mapas e mapa de valores', () => {
  const list = factTable([{ name: 'Gi1/0/1', status: 'up', speed: 1000 }, { name: 'Gi1/0/2', status: 'down' }]);
  assert.deepEqual(list?.columns, ['name', 'status', 'speed']);
  assert.equal(list?.statusColumn, 1);
  assert.deepEqual(list?.rows[1], ['Gi1/0/2', 'down', '—']);
  const map = factTable({ Gi1: { status: 'up' }, Gi2: { status: 'down' } });
  assert.deepEqual(map?.columns, ['name', 'status']);
  assert.deepEqual(map?.rows, [['Gi1', 'up'], ['Gi2', 'down']]);
  assert.deepEqual(factTable({ a: 1, b: 'x' })?.rows, [['a', '1'], ['b', 'x']]);
  assert.deepEqual(factTable(['x', 'y'])?.rows, [['x'], ['y']]);
  assert.equal(factTable('texto'), null);
  assert.deepEqual(factTable([])?.rows, []);
});

test('factTable limita colunas e linkTone sempre devolve um tom', () => {
  const wide = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`k${i}`, i]));
  assert.equal(factTable([wide])?.columns.length, 8);
  assert.equal(linkTone('up'), 'ok');
  assert.equal(linkTone('err-disabled'), 'err');
  assert.equal(linkTone('down'), 'neutral');
});

test('generalFacts põe a identidade primeiro e deixa interfaces/vizinhos para a aba própria', () => {
  const facts = [{ name: 'zeta', value: 1, observed_at_unix_seconds: 1 }, { name: 'interfaces', value: [], observed_at_unix_seconds: 1 }, { name: 'firmware', value: '1', observed_at_unix_seconds: 1 }, { name: 'model', value: 'x', observed_at_unix_seconds: 1 }];
  assert.deepEqual(generalFacts(facts).map((f) => f.name), ['model', 'firmware', 'zeta']);
});

const hunk = {
  old_start: 3, old_lines: 4, new_start: 3, new_lines: 4,
  lines: [
    { kind: 'context', old_line: 3, new_line: 3, text: 'interface Gi1' },
    { kind: 'removed', old_line: 4, text: ' description uplink-a' },
    { kind: 'removed', old_line: 5, text: ' shutdown' },
    { kind: 'added', new_line: 4, text: ' description uplink-b' },
    { kind: 'context', old_line: 6, new_line: 5, text: '!' },
  ],
};

test('inlineParts destaca só o trecho que mudou e não destaca linha totalmente diferente', () => {
  const [l, r] = inlineParts(' description uplink-a', ' description uplink-b');
  assert.deepEqual(l, { pre: ' description uplink-', mid: 'a', post: '' });
  assert.deepEqual(r, { pre: ' description uplink-', mid: 'b', post: '' });
  assert.deepEqual(inlineParts('abc', 'xyz'), [null, null]);
});

test('pairHunk pareia remoções e adições do bloco e deixa o excedente sem par', () => {
  const rows = pairHunk(hunk);
  assert.equal(rows.length, 4);
  assert.equal(rows[0].left.text, rows[0].right.text);
  assert.equal(rows[1].left.old_line, 4);
  assert.equal(rows[1].right.new_line, 4);
  assert.equal(rows[2].left.old_line, 5);
  assert.equal(rows[2].right, null);
});

test('unifiedLines mantém a ordem do patch e leva o destaque do par', () => {
  const lines = unifiedLines(hunk);
  assert.deepEqual(lines.map((l) => l.kind), ['context', 'removed', 'removed', 'added', 'context']);
  assert.equal(lines[1].parts?.mid, 'a');
  assert.equal(lines[2].parts, null);
  assert.equal(lines[3].parts?.mid, 'b');
});

test('hunkLabel descreve o trecho para o leitor de tela', () => {
  assert.match(hunkLabel(hunk, 1, 3), /^Trecho 2 de 3: linhas antigas 3 a 6, novas 3 a 6, 3 linhas alteradas$/);
});

test('hunksWithin mostra ao menos um trecho e corta pelo orçamento de linhas', () => {
  const big = (n) => ({ ...hunk, lines: Array(n).fill(hunk.lines[0]) });
  assert.equal(hunksWithin([big(5000)], 100), 1);
  assert.equal(hunksWithin([big(40), big(40), big(40)], 100), 2);
  assert.equal(hunksWithin([big(10)], 100), 1);
  assert.equal(hunksWithin([], 100), 0);
});

test('patchFileName só tem caracteres seguros', () => {
  assert.equal(patchFileName('sw-01.example.net', 'v3 4b1d0e7', 'v4 a9f3c2e'), 'sw-01.example.net_v3-4b1d0e7_v4-a9f3c2e.patch');
  assert.doesNotMatch(patchFileName('../../x\\y', 'a b', ''), /[\\/ ]/);
});

test('coleta que falhou com storage_full diz que o volume do AGENT está cheio e que o equipamento não foi tocado (03-T5b)', () => {
  const failed = { versions_count: 3, last_collected_at_unix_seconds: 10, last_attempt: { observed_at_unix_seconds: 20, ok: false, error_code: 'storage_full' }, last_collection: null, current_version: null, asset_id: 'a' };
  assert.match(collectionHealth(failed).detail, /volume do AGENT está cheio/);
  assert.match(collectionHealth(failed).detail, /equipamento não foi tocado/);
});

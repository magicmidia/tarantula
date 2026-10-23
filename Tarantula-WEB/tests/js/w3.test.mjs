// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts.)
import assert from 'node:assert/strict';
import test from 'node:test';
import { dayEndUnix, dayStartUnix, detailRows, filterQuery, outcomeLabel, unixToDateInput } from '../../resources/js/lib/activity.ts';
import { canCommit, fileFingerprint, rowErrorText, rowProblems, tooLarge } from '../../resources/js/lib/assetImport.ts';
import { initials } from '../../resources/js/lib/labels.ts';

test('iniciais ignoram parênteses e pontuação: o avatar do shell não vira "A("', () => {
  assert.equal(initials('Administrador Global (sintético)'), 'AG');
  assert.equal(initials('Helena Duarte (sintético)'), 'HD');
  assert.equal(initials('Ana Souza'), 'AS');
  assert.equal(initials('core-sw'), 'CS');
  assert.equal(initials('(só parênteses)'), '?');
  assert.equal(initials('  ... Ana'), 'A');
  assert.equal(initials(''), '?');
});

test('os detalhes viram rótulo/valor: booleano, instante, lista e papel pelo catálogo', () => {
  const rows = detailRows(
    { role: 'operator', enabled: true, valid_until_unix_seconds: 1777000000, fields: ['tags', 'site'], reason: null, desconhecida: 7, scope: { kind: 'tag' } },
    { operator: 'Operador do catálogo' },
  );
  const by = Object.fromEntries(rows.map((row) => [row.key, row]));
  assert.equal(by.role.value, 'Operador do catálogo');
  assert.equal(by.enabled.value, 'Sim');
  assert.equal(by.fields.value, 'tags, site');
  assert.equal(by.reason.value, '—');
  assert.equal(by.desconhecida.label, 'desconhecida'); // chave fora da lista aparece como veio
  assert.equal(by.scope.value, '{"kind":"tag"}');
  assert.match(by.valid_until_unix_seconds.value, /\d{2}\/\d{2}\/\d{2,4}/);
  assert.deepEqual(detailRows(null), []);
  assert.deepEqual(detailRows([]), []);
});

test('um papel que o catálogo não conhece aparece pelo id (nunca some)', () => {
  assert.equal(detailRows({ role: 'novo_papel' }, { operator: 'x' })[0].value, 'novo_papel');
});

test('o resultado nunca depende só da cor: todo código tem rótulo e um código novo aparece como veio', () => {
  for (const code of ['accepted', 'denied', 'completed', 'failed']) assert.notEqual(outcomeLabel(code).label, code);
  assert.deepEqual(outcomeLabel('xyz'), { label: 'xyz', tone: 'neutral' });
});

test('datas do filtro: "de" é o começo do dia e "até" entra inteiro (fim exclusivo do SERVER)', () => {
  const from = dayStartUnix('2026-10-01');
  const to = dayEndUnix('2026-10-01');
  assert.equal(to - from, 86400); // fuso de horário de verão aparte, um dia
  assert.equal(unixToDateInput(String(from)), '2026-10-01');
  assert.equal(unixToDateInput(String(to), true), '2026-10-01'); // a URL guarda o fim exclusivo; o campo mostra o dia escolhido
  assert.equal(dayStartUnix('01/10/2026'), null);
  assert.equal(dayStartUnix(''), null);
  assert.equal(unixToDateInput('abc'), '');
});

test('a consulta dos filtros usa os nomes do SERVER e omite o que está vazio', () => {
  assert.deepEqual(filterQuery({ actor_id: ' u-1 ', action: 'site.', outcome: 'denied', from: '', to: '' }), { actor_id: 'u-1', action: 'site.', outcome: 'denied' });
  assert.deepEqual(filterQuery({ actor_id: '', action: '', outcome: '', from: '', to: '' }), {});
  const query = filterQuery({ actor_id: '', action: '', outcome: '', from: '2026-10-01', to: '2026-10-02' });
  assert.deepEqual(Object.keys(query).sort(), ['from_unix_seconds', 'to_unix_seconds']);
  assert.ok(Number(query.to_unix_seconds) > Number(query.from_unix_seconds));
  assert.deepEqual(filterQuery({ actor_id: '', action: '', outcome: '', from: 'ontem', to: '' }), {}); // data inválida não vai
});

test('a importação: limite de 2 MiB, mensagens por código e código novo preservado', () => {
  assert.equal(tooLarge(2 * 1024 * 1024), false);
  assert.equal(tooLarge(2 * 1024 * 1024 + 1), true);
  assert.match(rowErrorText('reclassify_forbidden'), /administrador da organização/);
  assert.match(rowErrorText('invalid_ip'), /IP/);
  assert.match(rowErrorText('codigo_novo'), /codigo_novo/);
  assert.deepEqual(rowProblems({ line: 2, hostname: 'h', action: 'reject', errors: { tags: 'reclassify_forbidden', site: 'unknown_site' } }).map((p) => p.field), ['tags', 'site']);
  assert.deepEqual(rowProblems({ line: 2, hostname: 'h', action: 'create', errors: {} }), []);
});

test('a impressão digital do arquivo muda com um byte e só confirma a simulação do mesmo arquivo', async () => {
  const file = (bytes) => ({ size: bytes.length, arrayBuffer: async () => Uint8Array.from(bytes).buffer });
  const a = await fileFingerprint(file([104, 105]));
  assert.deepEqual(a, await fileFingerprint(file([104, 105])));
  assert.notDeepEqual(a, await fileFingerprint(file([104, 106])));
  const report = { kind: 'dry-run', total: 2, create: 1, update: 1, unchanged: 0, reject: 0, rows: [], rowsTruncated: false };
  assert.equal(canCommit(report, 'x', 'x'), true);
  assert.equal(canCommit(report, 'x', 'y'), false); // arquivo trocado depois da simulação
  assert.equal(canCommit(report, null, null), false);
  assert.equal(canCommit({ ...report, reject: 1 }, 'x', 'x'), false); // tudo ou nada: com rejeição não se confirma
  assert.equal(canCommit({ ...report, create: 0, update: 0, unchanged: 2 }, 'x', 'x'), false); // nada a gravar
  assert.equal(canCommit({ kind: 'commit', total: 1, created: 1, updated: 0, unchanged: 0 }, 'x', 'x'), false);
  assert.equal(canCommit(null, 'x', 'x'), false);
});

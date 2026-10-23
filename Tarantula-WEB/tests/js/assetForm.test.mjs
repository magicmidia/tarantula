// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts.)
import assert from 'node:assert/strict';
import test from 'node:test';
import { assetPayload, parseCustomFields, siteOptions, splitTags } from '../../resources/js/lib/assetForm.ts';
import { splitCidrs, sitePayload } from '../../resources/js/lib/siteForm.ts';

test('tags digitadas viram lista sem itens vazios nem espaços', () => {
  assert.deepEqual(splitTags(' core , edge,, '), ['core', 'edge']);
  assert.deepEqual(splitTags(''), []);
});

test('campos adicionais só valem como objeto JSON, e o objeto vazio aninhado continua objeto', () => {
  assert.deepEqual(parseCustomFields('{"a":{}}'), { value: { a: {} } });
  assert.deepEqual(parseCustomFields(''), { value: {} });
  for (const text of ['[1]', '"x"', 'null', '3', '{x']) assert.ok('error' in parseCustomFields(text), text);
});

test('o corpo do ativo leva site_id, tags em lista e custom_fields como objeto', () => {
  const body = assetPayload({ hostname: 'h', site_id: 's1', tags: 'a, b', custom_fields: 'texto ignorado' }, { k: 1 });
  assert.deepEqual(body, { hostname: 'h', site_id: 's1', tags: ['a', 'b'], custom_fields: { k: 1 } });
  assert.equal('site' in body, false);
});

test('o seletor de sites inclui o site do ativo mesmo que a lista carregada não o traga', () => {
  const sites = [{ id: 'a', name: 'A' }];
  assert.deepEqual(siteOptions(sites, { site_id: 'b', site: 'B' }), [{ id: 'a', name: 'A' }, { id: 'b', name: 'B' }]);
  assert.deepEqual(siteOptions(sites, { site_id: 'a', site: 'A' }), sites);
  assert.deepEqual(siteOptions(sites, null), sites);
});

test('redes do site: uma por linha, vírgula ou ponto e vírgula; vazio limpa a lista', () => {
  assert.deepEqual(splitCidrs('192.0.2.0/24\n198.51.100.0/24, 203.0.113.0/24;'), ['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24']);
  assert.deepEqual(splitCidrs('  \n '), []);
  assert.deepEqual(sitePayload({ name: 'n', cidrs: '' }), { name: 'n', cidrs: [] });
});

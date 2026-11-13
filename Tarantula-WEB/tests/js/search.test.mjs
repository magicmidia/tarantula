// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts.)
// Busca global do topo (07-T15): a forma da chamada, o agrupamento por tipo (ordem do SERVER dentro do grupo), o destino de cada
// resultado e as setas. Nada aqui filtra nem decide o que a pessoa pode achar: isso é do SERVER.
import assert from 'node:assert/strict';
import test from 'node:test';
import { flatten, group, moveActive, resultHref, searchText, searchUrl } from '../../resources/js/lib/search.ts';

const row = (type, id, title, over = {}) => ({ type, id, title, subtitle: null, status: 'active', organization_id: 'org-1', organization_name: 'Org', ...over });

test('o texto só segue com o mínimo de 2 caracteres (contados em caracteres, não em bytes) e sem espaços nas pontas', () => {
  assert.equal(searchText('  a '), '');
  assert.equal(searchText(''), '');
  assert.equal(searchText(' ab '), 'ab');
  assert.equal(searchText('é'), '', 'um caractere acentuado é um caractere');
  assert.equal(searchText('éé'), 'éé');
});

test('a URL leva o texto codificado e a organização só quando há uma', () => {
  assert.equal(searchUrl('50% core', 'org-1'), '/search?q=50%25+core&organization_id=org-1');
  assert.equal(searchUrl('core', null), '/search?q=core', 'administrador global em "Todas": a instalação inteira');
});

test('agrupa por tipo na ordem Dispositivos, Organizações, Usuários e mantém a ordem do SERVER dentro do grupo', () => {
  const rows = [row('user', 'u1', 'Ana'), row('asset', 'a2', 'b'), row('organization', 'o1', 'Org'), row('asset', 'a1', 'a'), row('user', 'u2', 'Bia')];
  const groups = group(rows);

  assert.deepEqual(groups.map((g) => g.label), ['Dispositivos', 'Organizações', 'Usuários']);
  assert.deepEqual(groups[0].rows.map((item) => item.row.id), ['a2', 'a1'], 'a ordem do SERVER (relevância) não é refeita aqui');
  // O índice é a posição na lista plana, a que as setas e o aria-activedescendant percorrem.
  assert.deepEqual(flatten(rows).map((r) => r.id), ['a2', 'a1', 'o1', 'u1', 'u2']);
  for (const g of groups) for (const item of g.rows) assert.equal(flatten(rows)[item.index].id, item.row.id);
});

test('um grupo sem resultado não aparece e uma lista vazia não tem grupo', () => {
  assert.deepEqual(group([row('asset', 'a1', 'x')]).map((g) => g.kind), ['asset']);
  assert.deepEqual(group([]), []);
});

test('o destino: ativo na sua organização, organização pelo seletor, usuário pela tela de usuários só para o administrador global', () => {
  assert.equal(resultHref(row('asset', 'a/1', 'x', { organization_id: 'o 1' }), false), '/organizations/o%201/assets/a%2F1');
  assert.equal(resultHref(row('organization', 'org-1', 'Org'), false), '/?active_organization=org-1');
  assert.equal(resultHref(row('user', 'u1', 'Ana', { organization_id: null }), true), '/users/u1');
  assert.equal(resultHref(row('user', 'u1', 'Ana'), false), '/organizations/org-1/members');
  // Sem o dado para abrir, a linha não leva a lugar errado: não tem destino.
  assert.equal(resultHref(row('asset', 'a1', 'x', { organization_id: null }), true), null);
  assert.equal(resultHref(row('user', 'u1', 'Ana', { organization_id: null }), false), null);
});

test('as setas: sem ativo ↓ vai ao primeiro e ↑ ao último, nas pontas dá a volta e lista vazia não tem ativo', () => {
  assert.equal(moveActive(null, 1, 3), 0);
  assert.equal(moveActive(null, -1, 3), 2);
  assert.equal(moveActive(2, 1, 3), 0);
  assert.equal(moveActive(0, -1, 3), 2);
  assert.equal(moveActive(1, 1, 3), 2);
  assert.equal(moveActive(0, 1, 0), null);
});

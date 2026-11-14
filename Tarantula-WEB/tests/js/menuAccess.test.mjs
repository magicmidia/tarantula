// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts.)
// ROLE: o menu só esconde o que a lista do SERVER (`shell.capabilities`) diz que o papel não alcança; sem lista nada some (o SERVER recusa a rota).
// As listas são sentinelas por papel, não a matriz: quebram se o item passar a ignorar a lista, esconder sem lista ou liberar o que ela nega.
import assert from 'node:assert/strict';
import test from 'node:test';
import { MENU_NEEDS, canManageAgents, menuAllows } from '../../resources/js/lib/menuAccess.ts';

const ADMIN = Object.values(MENU_NEEDS); // quem tem tudo o que o menu pede
const OPERATOR = ['asset.read', 'asset.create', 'discovery.read'];
const READER = ['asset.read'];
const shown = (capabilities) => Object.keys(MENU_NEEDS).filter((key) => menuAllows(capabilities, key));

test('quem tem a capacidade vê o item; quem não tem, não vê (controle positivo e negativo no mesmo cenário)', () => {
  assert.deepEqual(shown(ADMIN), Object.keys(MENU_NEEDS));
  assert.deepEqual(shown(OPERATOR), []);
  assert.deepEqual(shown(READER), []);
  // Uma capacidade só libera o seu item.
  assert.deepEqual(shown(['service_account.read']), ['service-accounts']);
  assert.deepEqual(shown(['credential.read']), ['credentials']);
});

test('contas de serviço pedem service_account.read: operador e leitor não a veem, o administrador sim', () => {
  assert.equal(menuAllows(OPERATOR, 'service-accounts'), false);
  assert.equal(menuAllows(READER, 'service-accounts'), false);
  assert.equal(menuAllows(['service_account.read', 'service_account.manage'], 'service-accounts'), true);
});

test('sem lista (organização não ativa, SERVER não informou) nada é escondido; lista vazia esconde tudo o que exige capacidade', () => {
  for (const unknown of [null, undefined]) assert.deepEqual(shown(unknown), Object.keys(MENU_NEEDS));
  assert.deepEqual(shown([]), []);
});

test('item fora da tabela é de todo membro; o atalho de AGENTs segue agent.manage', () => {
  for (const key of ['overview', 'devices', 'sites', 'retention', 'general']) assert.equal(menuAllows(READER, key), true, key);
  assert.equal(canManageAgents(ADMIN), true);
  assert.equal(canManageAgents(OPERATOR), false);
  assert.equal(canManageAgents(null), true);
});

test('a tabela fala só de nomes de capacidade do SERVER (ponto no meio), nunca de papel', () => {
  for (const [key, needed] of Object.entries(MENU_NEEDS)) {
    assert.match(needed, /^[a-z_]+\.[a-z_]+$/, key);
    assert.doesNotMatch(needed, /admin|operator|reader|leitor|operador/i, key);
  }
});

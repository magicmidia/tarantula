// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts; sem dependências nem navegador.)
import assert from 'node:assert/strict';
import test from 'node:test';
import { clearIdempotencyKeys, forgetIdempotencyKey, idempotencyKey } from '../../resources/js/lib/idempotency.ts';

const content = { username: 'qa', password: 'uma frase-senha bem longa', role: 'reader' };

test.beforeEach(() => clearIdempotencyKeys());

test('o mesmo conteúdo no mesmo escopo devolve a mesma chave', async () => {
  const first = await idempotencyKey('user-create', content);
  assert.equal(await idempotencyKey('user-create', { ...content }), first);
});

test('conteúdo diferente gera chave nova, e voltar ao anterior não a recupera', async () => {
  const first = await idempotencyKey('user-create', content);
  const second = await idempotencyKey('user-create', { ...content, role: 'operator' });
  assert.notEqual(second, first);
  assert.notEqual(await idempotencyKey('user-create', content), first, 'guarda só o último conteúdo de cada escopo');
});

test('escopos diferentes não dividem a chave', async () => {
  assert.notEqual(await idempotencyKey('a', content), await idempotencyKey('b', content));
});

test('depois do sucesso a chave é esquecida', async () => {
  const first = await idempotencyKey('user-create', content);
  forgetIdempotencyKey('user-create');
  assert.notEqual(await idempotencyKey('user-create', content), first);
});

test('encerrar a sessão esquece todas as chaves', async () => {
  const [a, b] = [await idempotencyKey('a', content), await idempotencyKey('b', content)];
  clearIdempotencyKeys();
  assert.notEqual(await idempotencyKey('a', content), a);
  assert.notEqual(await idempotencyKey('b', content), b);
});

test('a chave tem o formato aceito pela WEB (ASCII imprimível, 8 a 128)', async () => {
  assert.match(await idempotencyKey('x', content), /^[\x21-\x7E]{8,128}$/);
});

test('a impressão digital passa pelo SHA-256 (o Map não guarda o conteúdo, que pode levar a senha)', async (t) => {
  const seen = [];
  const digest = globalThis.crypto.subtle.digest.bind(globalThis.crypto.subtle);
  t.mock.method(globalThis.crypto.subtle, 'digest', async (algorithm, data) => {
    seen.push(algorithm);
    return digest(algorithm, data);
  });
  const first = await idempotencyKey('user-create', content);
  assert.deepEqual(seen, ['SHA-256']);
  // Só o hash decide a igualdade: uma senha diferente é outra operação, a mesma é a mesma.
  assert.notEqual(await idempotencyKey('user-create', { ...content, password: 'outra frase-senha bem longa' }), first);
});

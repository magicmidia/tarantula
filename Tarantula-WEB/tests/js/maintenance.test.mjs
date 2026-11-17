// Executa com: node --test tests/js
// 07-T17: a forma do formulário de liberação da cerca. Quebra se o botão habilitar com o que o SERVER (e a WEB) recusam.
import assert from 'node:assert/strict';
import test from 'node:test';
import { noteHasControl, releaseReady, toggleReady, toggleWord } from '../../resources/js/lib/maintenance.ts';

test('a palavra da direção: LIGAR liga, DESLIGAR desliga, e o botão só habilita com a certa e a prova válida (07-T18)', () => {
  assert.equal(toggleWord(true), 'LIGAR');
  assert.equal(toggleWord(false), 'DESLIGAR');
  assert.equal(toggleReady(true, 'LIGAR', true), true);
  assert.equal(toggleReady(false, 'DESLIGAR', true), true);
  assert.equal(toggleReady(true, 'DESLIGAR', true), false);
  assert.equal(toggleReady(false, 'LIGAR', true), false);
  assert.equal(toggleReady(true, 'ligar', true), false);
  assert.equal(toggleReady(true, 'LIGAR', false), false);
});

test('libera só com LIBERAR exato, observação válida e código de 6 dígitos (controle positivo incluído)', () => {
  assert.equal(releaseReady('LIBERAR', 'Conferi o checklist.', '123456'), true);
  assert.equal(releaseReady('liberar', 'Conferi o checklist.', '123456'), false);
  assert.equal(releaseReady('LIBERAR', '   ', '123456'), false);
  assert.equal(releaseReady('LIBERAR', 'a'.repeat(501), '123456'), false);
  assert.equal(releaseReady('LIBERAR', 'a'.repeat(500), '123456'), true);
  assert.equal(releaseReady('LIBERAR', 'ok', '12345'), false);
  assert.equal(releaseReady('LIBERAR', 'ok', '12a456'), false);
});

test('observação com quebra de linha ou outro caractere de controle não habilita o botão (o SERVER a recusaria)', () => {
  assert.equal(noteHasControl('duas\nlinhas'), true);
  assert.equal(noteHasControl('com\ttab'), true);
  assert.equal(noteHasControl('uma linha só, com acentuação'), false);
  assert.equal(noteHasControl('termina em quebra\n'), false); // a WEB apara as pontas antes de enviar
  assert.equal(releaseReady('LIBERAR', 'duas\nlinhas', '123456'), false);
});

// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts.)
// V3 (03-T20/T21): estados da coleta manual e regras puras das telas Coleta e Segurança.
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  cleanHash, closedText, failureText, HOST_FINGERPRINT, hostKeyGroups, initialModel, jobCancellable, jobOpen, jobState, nextPriority, openIds,
  outcomeText, progressText, replacedBy, SHA256_HEX, waitingText,
} from '../../resources/js/lib/operations.ts';

const job = (state, extra = {}) => ({ id: 'j', state, attempt: 1, progress: 40, cancel_requested: false, failure_code: null, closed_reason: null, waiting_reason: null, result: null, ...extra });

test('só a tarefa que anda sozinha é renovada; incerta espera uma pessoa e não é renovada', () => {
  for (const state of ['accepted', 'dispatched', 'running']) assert.equal(jobOpen(job(state)), true, state);
  for (const state of ['completed', 'failed', 'uncertain', 'cancelled']) assert.equal(jobOpen(job(state)), false, state);
  assert.deepEqual(openIds([{ id: 'a', job: job('running') }, { id: 'b', job: job('completed') }, { id: 'c', job: job('uncertain') }, { id: 'd', job: job('accepted') }]), ['a', 'd']);
});

test('cancelar só é oferecido a tarefa aberta e sem cancelamento já pedido', () => {
  assert.equal(jobCancellable(job('running')), true);
  assert.equal(jobCancellable(job('running', { cancel_requested: true })), false);
  assert.equal(jobCancellable(job('completed')), false);
  assert.equal(jobCancellable(job('uncertain')), false);
});

test('cancelamento pedido não parece cancelado, e incerto não parece sucesso nem falha', () => {
  assert.equal(jobState(job('running', { cancel_requested: true })).label, 'Cancelamento pedido');
  assert.equal(jobState(job('cancelled', { cancel_requested: true })).label, 'Cancelada');
  assert.equal(jobState(job('uncertain')).tone, 'warn');
  assert.equal(jobState(job('failed')).tone, 'err');
  assert.equal(jobState(job('desconhecido')).label, 'desconhecido');
});

test('motivos de espera: decisão manual é dita com todas as letras e código novo aparece como veio', () => {
  assert.match(waitingText('needs_decision'), /decisão manual/);
  assert.match(waitingText('needs_decision'), /não repete a coleta sozinho/);
  assert.match(waitingText('agent_offline'), /offline/);
  assert.match(waitingText('codigo_novo'), /codigo_novo/);
  assert.equal(waitingText(null), null);
  assert.match(closedText('authorization_expired'), /sem executar/);
  assert.equal(closedText(null), null);
});

test('falha mostra o código e usa a descrição do coletor quando o SERVER não tem texto próprio', () => {
  const described = (code) => `descrição de ${code}`;
  assert.deepEqual(failureText(job('failed', { failure_code: 'auth_rejected' }), described), { text: 'descrição de auth_rejected', code: 'auth_rejected' });
  assert.match(failureText(job('failed', { failure_code: 'rest_trust_missing' }), described).text, /âncora TLS/);
  // O código do resultado vale mais que o da tarefa.
  assert.equal(failureText(job('failed', { failure_code: 'a', result: { error_code: 'b' } }), described).code, 'b');
  assert.equal(failureText(job('failed'), described).code, null);
});

test('resultado: nova versão, sem mudança e falha são ditos; tarefa aberta não tem resultado', () => {
  assert.match(outcomeText(job('completed', { result: { outcome: 'changed' } })), /nova versão/);
  assert.match(outcomeText(job('completed', { result: { outcome: 'unchanged' } })), /nenhuma versão nova/);
  assert.equal(outcomeText(job('running')), null);
  assert.equal(progressText(job('running', { progress: 250 })), '100%');
  assert.equal(progressText(job('completed', { progress: 0 })), '100%');
  assert.equal(progressText(job('failed')), '—');
});

test('o modelo só vem preenchido se o preferido ainda existe na lista', () => {
  const models = [{ model_sha256: 'a'.repeat(64) }, { model_sha256: 'b'.repeat(64) }];
  assert.equal(initialModel(models, 'b'.repeat(64)), 'b'.repeat(64));
  assert.equal(initialModel(models, 'c'.repeat(64)), '');
  assert.equal(initialModel(models, null), '');
  assert.equal(initialModel([], 'a'.repeat(64)), '');
});

test('chave candidata de mesmo algoritmo substitui a aprovada; outro algoritmo não', () => {
  const key = (id, state, algorithm) => ({ id, state, algorithm });
  const keys = [key('1', 'approved', 'ssh-ed25519'), key('2', 'candidate', 'ssh-ed25519'), key('3', 'candidate', 'ssh-rsa'), key('4', 'revoked', 'ssh-rsa')];
  assert.equal(replacedBy(keys, keys[1])?.id, '1');
  assert.equal(replacedBy(keys, keys[2]), null);
  assert.equal(replacedBy(keys, keys[0]), null);
  const groups = hostKeyGroups(keys);
  assert.deepEqual([groups.approved.length, groups.candidates.length, groups.revoked.length], [1, 2, 1]);
});

test('próxima prioridade nunca passa de 100', () => {
  assert.equal(nextPriority([]), 1);
  assert.equal(nextPriority([{ priority: 3 }, { priority: 1 }]), 4);
  assert.equal(nextPriority([{ priority: 100 }]), 100);
});

test('hash do certificado e impressão digital: só o formato exato passa; cleanHash tira espaços e maiúsculas', () => {
  assert.equal(SHA256_HEX.test('ab'.repeat(32)), true);
  assert.equal(SHA256_HEX.test('AB'.repeat(32)), false);
  assert.equal(SHA256_HEX.test('ab'.repeat(31)), false);
  assert.equal(cleanHash(' AB cd\n'.repeat(1)), 'abcd');
  assert.equal(HOST_FINGERPRINT.test(`SHA256:${'A'.repeat(43)}`), true);
  assert.equal(HOST_FINGERPRINT.test(`SHA256:${'A'.repeat(42)}`), false);
  assert.equal(HOST_FINGERPRINT.test(`MD5:${'A'.repeat(43)}`), false);
});

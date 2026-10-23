// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts.)
import assert from 'node:assert/strict';
import test from 'node:test';
import { confirmEnable } from '../../resources/js/lib/passwordCheck.ts';

test('a confirmação ao ligar diz quantas contas trocam a senha no próximo login (plural e singular)', () => {
  assert.match(confirmEnable(7), /7 contas serão obrigadas a trocar a senha no próximo login/);
  assert.match(confirmEnable(1), /1 conta será obrigada a trocar a senha no próximo login/);
});

test('com zero contas afetadas não há aviso numérico nem aviso de falha', () => {
  const text = confirmEnable(0);
  assert.doesNotMatch(text, /obrigad/);
  assert.doesNotMatch(text, /Não foi possível calcular/);
});

test('sem o número do SERVER avisa que não foi possível calcular, sem inventar 0', () => {
  for (const unknown of [null, undefined]) {
    const text = confirmEnable(unknown);
    assert.match(text, /Não foi possível calcular quantas contas/);
    assert.doesNotMatch(text, /\b0 contas/);
  }
});

test('todas as variantes explicam sessão aberta e falha fechada', () => {
  for (const value of [0, 3, null]) {
    const text = confirmEnable(value);
    assert.match(text, /Sessões já abertas continuam/);
    assert.match(text, /cadastro e troca de senha ficam bloqueados/);
  }
});

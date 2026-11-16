// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts.)
// 04-T13: Conformidade. Só a lógica de apresentação que as telas usam para decidir (o SERVER decide cada regra de verdade); estes testes quebram se a
// tela passar a decidir errado, a somar `insufficient_data` ao percentual, a oferecer "confirmar" numa prévia bloqueada ou a esconder um código desconhecido.
import assert from 'node:assert/strict';
import test from 'node:test';
import { documentProblem, explanationText, fieldErrors, percentText, percentTone, problemText, reasonText, sideCounts } from '../../resources/js/lib/compliance.ts';
import {
  CHANGE_STATES, POLL_STOPS, blockedText, cancellable, confirmIssues, confirmable, fixSteps, shouldPoll, stateNote, MAX_STEPS,
} from '../../resources/js/lib/changePreview.ts';
import {
  appendCandidates, buildDocument, emptyDocument, factValue, localIssues, newRule, nextRuleId, switchKind, textToLines, textToParams, scopeText,
} from '../../resources/js/lib/policyDocument.ts';

const counts = (over = {}) => ({ compliant: 8, violation: 2, not_applicable: 0, insufficient_data: 5, error: 0, percent_compliant: 80, ...over });

test('o percentual é o do SERVER, sem recalcular nem somar dados insuficientes', () => {
  // 8 conformes, 2 violações, 5 sem dados: o SERVER diz 80,0; somar os 5 daria 53,3 ou 8/15.
  assert.equal(percentText(counts()), '80,0%');
  assert.equal(percentText(counts({ percent_compliant: 86.3 })), '86,3%');
  assert.equal(percentText(counts({ percent_compliant: null })), '—'); // nada decidido: nunca um zero fictício
  assert.equal(percentTone(counts({ percent_compliant: null })), 'neutral');
  assert.equal(percentTone(counts({ percent_compliant: 95 })), 'ok');
  assert.equal(percentTone(counts({ percent_compliant: 80 })), 'warn');
  assert.equal(percentTone(counts({ percent_compliant: 40 })), 'err');
});

test('dados insuficientes e erros aparecem à parte do percentual, nunca somem', () => {
  const text = sideCounts(counts({ error: 3 }));
  assert.match(text, /8 conformes/);
  assert.match(text, /2 violações/);
  assert.match(text, /5 sem dados suficientes/);
  assert.match(text, /3 com erro/);
  assert.doesNotMatch(sideCounts(counts({ insufficient_data: 0 })), /sem dados/); // controle positivo: só some quando é zero de verdade
});

test('um código de problema desconhecido nunca some: aparece com o código; o conhecido tem texto próprio', () => {
  assert.match(problemText({ ok: false, state: 'refused', status: 409, code: 'preview_stale' }), /nova prévia/);
  assert.match(problemText({ ok: false, state: 'refused', status: 409, code: 'codigo_novo_do_servidor' }), /codigo_novo_do_servidor/);
  assert.match(problemText({ ok: false, state: 'refused', status: 403, code: null }), /não permitiu/);
  assert.match(problemText({ ok: false, state: 'refused', status: 429, code: 'simulation_busy', retry_after: 30 }), /30 s/);
});

test('resultado incerto nunca diz que não foi feito', () => {
  const text = problemText({ ok: false, state: 'uncertain' });
  assert.match(text, /pode ter aplicado/);
  assert.doesNotMatch(text, /não foi (feito|criad|alterad)/i);
  assert.match(problemText({ ok: false, state: 'unavailable' }), /Nada foi declarado como concluído/);
});

test('o erro do documento aponta a regra (a partir de 1) e um código novo aparece como está', () => {
  assert.match(documentProblem({ document: 'pattern_invalid', rule_index: 2 }), /regra 3/);
  assert.match(documentProblem({ document: 'qualquer_novo' }), /qualquer_novo/);
  assert.deepEqual(fieldErrors({ document: 'x', rule_index: 1, name: 'too_long' }), { name: 'Valor recusado (too_long).' });
});

test('a explicação da evidência e o motivo são texto: código e parâmetros, nunca HTML', () => {
  assert.equal(explanationText({ code: 'lines_present_missing', params: { line: '<b>x</b>' } }), 'lines_present_missing (line=<b>x</b>)');
  assert.match(reasonText('no_version'), /primeira coleta/);
  assert.match(reasonText('excepted'), /nunca conta como conforme/);
  assert.match(reasonText('motivo_novo'), /motivo_novo/);
  assert.equal(reasonText(null), null);
});

// ---------------------------------------------------------------- mudanças

test('prévia bloqueada nunca se confirma, mesmo com referência; expirada também não', () => {
  const ref = { id: 'p', digest: 'd'.repeat(64), expires_at_unix_seconds: 2000 };
  assert.equal(confirmable({ blocked: [], preview: ref }, 1000), true); // controle positivo
  assert.equal(confirmable({ blocked: ['action_not_writable'], preview: ref }, 1000), false);
  assert.equal(confirmable({ blocked: [], preview: null }, 1000), false);
  assert.equal(confirmable({ blocked: [], preview: ref }, 2000), false); // venceu
  assert.equal(confirmable(null, 1000), false);
});

test('action_not_writable é explicado e um bloqueio desconhecido mostra o código', () => {
  assert.match(blockedText('action_not_writable'), /falha fechado/);
  assert.match(blockedText('action_not_writable'), /nada será escrito/i);
  assert.match(blockedText('bloqueio_novo'), /bloqueio_novo/);
  for (const code of ['telnet_not_enabled', 'precondition_unmet', 'param_rejected', 'no_base_version']) assert.doesNotMatch(blockedText(code), /sem explicação/);
});

test('o polling pára em estado terminal e em incerto, e só roda com a aba visível', () => {
  for (const state of ['requested', 'authorized', 'prepared', 'started', 'verifying']) assert.equal(shouldPoll(state, true), true, state);
  for (const state of ['completed', 'failed', 'cancelled', 'uncertain']) assert.equal(shouldPoll(state, true), false, state);
  assert.equal(shouldPoll('started', false), false); // aba oculta
  assert.deepEqual([...POLL_STOPS].sort(), ['cancelled', 'completed', 'failed', 'uncertain']);
});

test('só `completed` é sucesso; incerto não oferece tentar de novo e prepared com cancelamento não é cancelado', () => {
  assert.equal(CHANGE_STATES.completed.tone, 'ok');
  for (const state of Object.keys(CHANGE_STATES)) if (state !== 'completed') assert.notEqual(CHANGE_STATES[state].tone, 'ok', state);
  assert.doesNotMatch(CHANGE_STATES.uncertain.hint, /tente de novo|tentar de novo/i);
  assert.match(CHANGE_STATES.uncertain.hint, /nada roda de novo/);
  assert.match(stateNote({ state: 'prepared', cancel_requested_at_unix_seconds: 5 }), /aguardando confirmação do AGENT/);
  assert.doesNotMatch(stateNote({ state: 'prepared', cancel_requested_at_unix_seconds: 5 }), /^Cancelada/);
  assert.match(stateNote({ state: 'failed', partial_effect: true }), /efeito parcial/i);
});

test('cancelar só se oferece antes de começar e uma única vez', () => {
  for (const state of ['requested', 'authorized', 'prepared']) assert.equal(cancellable({ state }), true, state);
  for (const state of ['started', 'verifying', 'uncertain', 'completed', 'failed', 'cancelled']) assert.equal(cancellable({ state }), false, state);
  assert.equal(cancellable({ state: 'prepared', cancel_requested_at_unix_seconds: 9 }), false);
});

test('a confirmação exige motivo, ciência e, quando se sabe que exige, o TOTP de 6 dígitos', () => {
  const ok = { reason: 'janela aprovada', acknowledged: true, totp: '123456', totpRequired: true };
  assert.deepEqual(confirmIssues(ok), []);
  assert.equal(confirmIssues({ ...ok, reason: 'ab' }).length, 1);
  assert.equal(confirmIssues({ ...ok, acknowledged: false }).length, 1);
  assert.equal(confirmIssues({ ...ok, totp: '' }).length, 1);
  assert.equal(confirmIssues({ ...ok, totp: '12345' }).length, 1);
  assert.deepEqual(confirmIssues({ ...ok, totp: '', totpRequired: false }), []); // organização que desligou: o campo é opcional
  assert.equal(confirmIssues({ ...ok, totp: '12ab', totpRequired: false }).length, 1); // digitado, tem de ter forma
});

test('"corrigir tudo" respeita o teto de 20 passos e diz o que ficou de fora', () => {
  const rows = Array.from({ length: 25 }, (_, i) => ({ policy_id: 'p', rule_id: `r${i}`, fix: { action: 'a', params: {} } }));
  const { steps, omitted } = fixSteps([...rows, { policy_id: 'p', rule_id: 'sem', fix: null }]);
  assert.equal(steps.length, MAX_STEPS);
  assert.equal(omitted, 5);
  assert.equal('params' in steps[0], false); // params vazio nunca vai (o PHP o transformaria em lista)
  assert.deepEqual(fixSteps([{ policy_id: 'p', rule_id: 'r', fix: { action: 'a', params: { v: '1' } } }]).steps[0], { action: 'a', params: { v: '1' }, rule_id: 'r', policy_id: 'p' });
});

// ---------------------------------------------------------------- documento de política

test('o documento sai sem vazios: descrição, listas do escopo, params e valor de present/absent', () => {
  const doc = emptyDocument();
  doc.name = '  Acesso  ';
  doc.description = '   ';
  doc.scope = { tags_any: [], sites: ['s1'], models: [] };
  const rule = newRule('fact', []);
  Object.assign(rule, { title: ' Fato ', fact: 'ntp', op: 'present', value: 'x', remediation: { action: 'fix', params: {} }, auto: false });
  doc.rules = [rule];
  const built = buildDocument(doc);
  assert.equal(built.name, 'Acesso');
  assert.equal('description' in built, false);
  assert.deepEqual(built.scope, { sites: ['s1'] });
  assert.equal('value' in built.rules[0], false);
  assert.deepEqual(built.rules[0].remediation, { action: 'fix' });
  assert.equal('auto' in built.rules[0], false);
  assert.equal(built.rules[0].title, 'Fato');
  assert.equal(built.schema, 'tarantula.policy/v1');
});

test('o que o editor não conhece (when) é preservado e o escopo "todos" ignora as listas', () => {
  const doc = emptyDocument();
  doc.name = 'P';
  doc.scope = { all: true, sites: ['s1'] };
  doc.rules = [{ id: 'r1', title: 't', kind: 'lines_present', lines: [{ text: 'a', match: 'exact' }], when: [{ fact: 'x', op: 'present' }] }];
  const built = buildDocument(doc);
  assert.deepEqual(built.scope, { all: true });
  assert.deepEqual(built.rules[0].when, [{ fact: 'x', op: 'present' }]);
  assert.equal(scopeText({ all: true }), 'Todos os dispositivos');
  assert.equal(scopeText({ sites: ['a', 'b'], tags_any: ['t'] }), '1 tag · 2 sites');
});

test('escopo vazio, regra sem linha e id repetido são apontados antes do envio', () => {
  const doc = emptyDocument();
  doc.name = 'P';
  assert.ok(localIssues(doc).some((issue) => /escopo/i.test(issue)));
  assert.ok(localIssues(doc).some((issue) => /ao menos uma regra/i.test(issue)));
  doc.scope = { all: true };
  doc.rules = [{ id: 'r1', title: 't', kind: 'lines_present', lines: [] }, { id: 'r1', title: 't', kind: 'count', pattern: 'x' }];
  const issues = localIssues(doc);
  assert.ok(issues.some((issue) => /ao menos uma linha/.test(issue)));
  assert.ok(issues.some((issue) => /repetido/.test(issue)));
  assert.ok(issues.some((issue) => /mínimo, o máximo/.test(issue)));
  doc.rules = [{ id: 'r1', title: 't', kind: 'lines_present', lines: [{ text: 'a', match: 'exact' }] }];
  assert.deepEqual(localIssues(doc), []); // controle positivo
});

test('candidatos entram como regras novas: id regenerado se repetido, sem correção e sem alterar o original', () => {
  const rules = [{ id: 'c1', title: 'a', kind: 'lines_present', lines: [{ text: 'a', match: 'exact' }] }];
  const candidate = { rule: { id: 'c1', title: 'b', kind: 'lines_present', lines: [{ text: 'b', match: 'exact' }], remediation: { action: 'x' }, auto: true } };
  const out = appendCandidates(rules, [candidate]);
  assert.equal(out.length, 2);
  assert.notEqual(out[1].id, 'c1');
  assert.equal('remediation' in out[1], false); // candidato nunca leva correção
  assert.equal('auto' in out[1], false);
  assert.equal(candidate.rule.remediation.action, 'x'); // a cópia não toca no objeto do SERVER
  assert.equal(rules.length, 1);
});

test('texto de linhas e parâmetros: linhas em branco saem e só chave=valor vale', () => {
  assert.deepEqual(textToLines('a\n  \n b \n', 'regex'), [{ text: 'a', match: 'regex' }, { text: 'b', match: 'regex' }]);
  assert.deepEqual(textToParams('vty=0 4\nruim\n=x\nk=a=b'), { vty: '0 4', k: 'a=b' });
  assert.equal(nextRuleId([{ id: 'r1' }, { id: 'r3' }]), 'r4'); // nunca repete um id em uso
  assert.equal(switchKind({ id: 'r1', title: 't', kind: 'lines_present', lines: [{ text: 'a', match: 'exact' }], severity: 'low' }, 'count').lines, undefined);
  assert.equal(switchKind({ id: 'r1', title: 't', kind: 'lines_present', severity: 'low' }, 'count').severity, 'low');
});

test('valores de fato: tipo conforme o operador', () => {
  assert.equal(factValue('present', 'x'), undefined);
  assert.deepEqual(factValue('in', 'a, 2 ,true'), ['a', 2, true]);
  assert.equal(factValue('gte', ' 5 '), 5);
  assert.equal(factValue('equals', 'true'), true);
  assert.equal(factValue('matches', '^a+$'), '^a+$');
});

test('DEC-139: sem segundo fator a confirmação aceita a senha atual (qualquer texto não vazio) no lugar do código de 6 dígitos', () => {
  const ok = { reason: 'janela aprovada', acknowledged: true, totp: 'uma senha atual', totpRequired: true, factorOn: false };
  assert.deepEqual(confirmIssues(ok), []);
  assert.equal(confirmIssues({ ...ok, totp: '' }).length, 1, 'exigida e vazia');
  assert.match(confirmIssues({ ...ok, totp: '' })[0], /senha/);
  assert.equal(confirmIssues({ ...ok, totp: 'uma senha atual', factorOn: true }).length, 1, 'controle: com o fator ligado a senha não é um código');
});

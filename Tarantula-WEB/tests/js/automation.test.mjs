// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts.)
// 07-T18: correção automática. Só a lógica de apresentação que o painel usa para decidir o que oferecer e o que dizer (o SERVER decide cada regra de
// verdade); estes testes quebram se o painel passar a oferecer validade acima do teto, escrita offline sem a organização ter habilitado, regra sem
// `auto`, a dizer "em vigor" de algo vencido, ou a esconder um código de problema que não conhece.
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  authorizationBody, cancelledText, durationLabel, durationOptions, eligibleRules, formIssues, inactiveOwnerText, offlineOffered, problemOf, remainingText, renewalText, runText, scopeText, shownState, totpIssue,
} from '../../resources/js/lib/automation.ts';

const NOW = 1_777_000_000;
const rule = (over = {}) => ({ id: 'r1', title: 'Sem telnet', kind: 'lines_absent', remediation: { action: 'disable_telnet' }, auto: true, ...over });

test('só regra com auto e correção, da revisão vigente de uma política ativa e automática, pode ser autorizada', () => {
  const doc = { mode: 'fix_automatically', rules: [rule(), rule({ id: 'r2', auto: false }), rule({ id: 'r3', remediation: undefined }), rule({ id: 'r4', auto: undefined })] };
  assert.deepEqual(eligibleRules(doc, 'active').map((r) => r.id), ['r1']);
  assert.deepEqual(eligibleRules({ ...doc, mode: 'fix_with_approval' }, 'active'), []); // outro modo: nada a oferecer
  assert.deepEqual(eligibleRules(doc, 'retired'), []); // política retirada não aceita autorização
  assert.deepEqual(eligibleRules(null, 'active'), []);
});

test('a validade oferecida nunca passa do teto que o SERVER informou', () => {
  const day = durationOptions(86_400).map((o) => o.seconds);
  assert.equal(Math.max(...day), 86_400);
  assert.ok(day.every((s) => s >= 60 && s <= 86_400));
  assert.ok(durationOptions(604_800).some((o) => o.seconds === 604_800)); // 7 dias: o teto máximo existe
  assert.ok(!durationOptions(86_400).some((o) => o.seconds === 259_200)); // 3 dias passa do teto de 24 h
  // Teto fora da lista de atalhos: ele mesmo vira opção (nada de teto escondido).
  assert.deepEqual(durationOptions(5_400).map((o) => o.seconds), [3_600, 5_400]);
  assert.deepEqual(durationOptions(30), []); // sem opção válida não se oferece nenhuma
  assert.equal(durationLabel(3_600), '1 hora');
  assert.equal(durationLabel(86_400), '24 horas');
  assert.equal(durationLabel(604_800), '7 dias');
});

test('escrita offline só é oferecida quando a organização a habilitou', () => {
  assert.equal(offlineOffered({ offline_write_enabled: true }), true);
  assert.equal(offlineOffered({ offline_write_enabled: false }), false);
  assert.equal(offlineOffered(null), false); // sem leitura confirmada, nada de oferecer
});

test('o corpo leva só o identificador do escopo escolhido e nunca offline sem a organização habilitar', () => {
  const form = { rule_id: 'r1', kind: 'site', site_id: 'site-1', tag: 'x', asset_id: 'a', allow_offline: true, valid_for_seconds: 3_600 };
  assert.deepEqual(authorizationBody('pol-1', form, { offline_write_enabled: true }), { policy_id: 'pol-1', rule_id: 'r1', scope: { kind: 'site', site_id: 'site-1' }, allow_offline: true, valid_for_seconds: 3_600 });
  assert.equal(authorizationBody('pol-1', form, { offline_write_enabled: false }).allow_offline, false); // controle: com a chave desligada, vai false
  assert.deepEqual(authorizationBody('pol-1', { ...form, kind: 'organization' }, { offline_write_enabled: true }).scope, { kind: 'organization' });
  assert.deepEqual(authorizationBody('pol-1', { ...form, kind: 'tag' }, { offline_write_enabled: true }).scope, { kind: 'tag', tag: 'x' });
  assert.deepEqual(authorizationBody('pol-1', { ...form, kind: 'asset' }, { offline_write_enabled: true }).scope, { kind: 'asset', asset_id: 'a' });
  assert.equal(authorizationBody('pol-1', { ...form, tag: '  borda  ', kind: 'tag' }, { offline_write_enabled: true }).scope.tag, 'borda');
});

test('o formulário aponta regra, escopo e validade fora do aceito antes do envio', () => {
  const ok = { rule_id: 'r1', kind: 'organization', site_id: '', tag: '', asset_id: '', allow_offline: false, valid_for_seconds: 3_600 };
  const settings = { max_valid_for_seconds: 86_400, offline_write_enabled: false };
  assert.deepEqual(formIssues(ok, settings), []); // controle positivo
  assert.ok(formIssues({ ...ok, rule_id: '' }, settings).some((m) => /regra/i.test(m)));
  assert.ok(formIssues({ ...ok, kind: 'site' }, settings).some((m) => /site/i.test(m)));
  assert.ok(formIssues({ ...ok, kind: 'tag', tag: '   ' }, settings).some((m) => /tag/i.test(m)));
  assert.ok(formIssues({ ...ok, kind: 'asset' }, settings).some((m) => /dispositivo/i.test(m)));
  assert.ok(formIssues({ ...ok, valid_for_seconds: 59 }, settings).some((m) => /validade/i.test(m)));
  assert.ok(formIssues({ ...ok, valid_for_seconds: 86_401 }, settings).some((m) => /validade/i.test(m)));
  assert.ok(formIssues({ ...ok, allow_offline: true }, settings).some((m) => /offline/i.test(m)));
  assert.deepEqual(formIssues({ ...ok, allow_offline: true }, { ...settings, offline_write_enabled: true }), []);
});

test('o código do autenticador tem 6 dígitos e a mensagem não repete o valor digitado', () => {
  assert.equal(totpIssue('123456'), null);
  for (const bad of ['', '12345', '1234567', '12345a', ' 123456']) {
    const message = totpIssue(bad);
    assert.ok(message, `aceitou ${JSON.stringify(bad)}`);
    assert.ok(!message.includes(bad.trim() || 'zzz'));
  }
});

test('o selo nunca diz "em vigor" para o que o relógio já venceu e mantém revogada como revogada', () => {
  const auth = (state, until) => ({ state, valid_until_unix_seconds: until });
  assert.equal(shownState(auth('active', NOW + 60), NOW), 'active');
  assert.equal(shownState(auth('active', NOW), NOW), 'expired'); // no instante do vencimento já não vale
  assert.equal(shownState(auth('active', NOW - 5), NOW), 'expired');
  assert.equal(shownState(auth('expired', NOW + 999), NOW), 'expired'); // o SERVER diz vencida: a WEB não "ressuscita"
  assert.equal(shownState(auth('removed', NOW + 999), NOW), 'removed');
});

test('validade restante em português, sem arredondar para cima o que está acabando', () => {
  assert.equal(remainingText(NOW + 59, NOW), 'vence em menos de 1 min');
  assert.equal(remainingText(NOW + 600, NOW), 'vence em 10 min');
  assert.equal(remainingText(NOW + 3_600 + 1_200, NOW), 'vence em 1 h 20 min');
  assert.equal(remainingText(NOW + 2 * 86_400 + 3 * 3_600, NOW), 'vence em 2 dias 3 h');
  assert.equal(remainingText(NOW, NOW), 'venceu');
  assert.equal(remainingText(NOW - 7_200, NOW), 'venceu há 2 h');
});

test('a última decisão do motor: aplicada ou pulada com o motivo em português; código novo aparece com o código', () => {
  assert.match(runText({ outcome: 'applied', code: 'applied', at_unix_seconds: NOW, outside_window: null }), /solicitada|aplicada/i);
  assert.match(runText({ outcome: 'skipped', code: 'cycle_blocked', at_unix_seconds: NOW, outside_window: null }), /ciclo/i);
  assert.match(runText({ outcome: 'skipped', code: 'owner_inactive', at_unix_seconds: NOW, outside_window: null }), /administrador/i);
  assert.match(runText({ outcome: 'skipped', code: 'rule_changed', at_unix_seconds: NOW, outside_window: null }), /regra/i);
  assert.match(runText({ outcome: 'skipped', code: 'precondition_changed', at_unix_seconds: NOW, outside_window: null }), /mudou/i);
  assert.match(runText({ outcome: 'skipped', code: 'asset_not_served', at_unix_seconds: NOW, outside_window: null }), /AGENT/);
  assert.match(runText({ outcome: 'skipped', code: 'motivo_novo_do_servidor', at_unix_seconds: NOW, outside_window: null }), /motivo_novo_do_servidor/);
  // O sinal da janela de mudança só informa (P-41): nunca vira bloqueio nem some quando é verdadeiro.
  assert.match(runText({ outcome: 'applied', code: 'applied', at_unix_seconds: NOW, outside_window: true }), /fora da janela/i);
  assert.doesNotMatch(runText({ outcome: 'applied', code: 'applied', at_unix_seconds: NOW, outside_window: null }), /janela/i);
  assert.doesNotMatch(runText({ outcome: 'applied', code: 'applied', at_unix_seconds: NOW, outside_window: false }), /fora da janela/i);
});

test('o escopo é dito por tipo e identificador; o autorizador caído é explicado sem prometer herança', () => {
  assert.equal(scopeText({ kind: 'organization' }), 'Toda a organização');
  assert.equal(scopeText({ kind: 'site', site_id: 'site-1' }), 'Site site-1');
  assert.equal(scopeText({ kind: 'tag', tag: 'borda' }), 'Tag borda');
  assert.equal(scopeText({ kind: 'asset', asset_id: 'a1' }), 'Dispositivo a1');
  assert.match(scopeText({ kind: 'novo' }), /novo/); // tipo desconhecido não some
  assert.match(inactiveOwnerText(), /deixou de ser administrador/);
  assert.match(inactiveOwnerText(), /nada dispara/);
  assert.match(inactiveOwnerText(), /outro administrador/);
});

test('a autorização em vigor que a política deixou para trás diz que nada dispara até renovar; motivo novo aparece com o código', () => {
  assert.match(renewalText('remediation_changed'), /nada dispara/);
  assert.match(renewalText('remediation_changed'), /renovar/);
  assert.match(renewalText('motivo_novo'), /motivo_novo/);
  assert.match(runText({ outcome: 'skipped', code: 'remediation_changed', at_unix_seconds: NOW, outside_window: null }), /renove a autorização/i);
});

test('o resultado da revogação diz quantas mudanças foram canceladas e que o que o AGENT já recebeu só depende da validade', () => {
  assert.match(cancelledText(2), /2 mudanças/);
  assert.match(cancelledText(1), /1 mudança /);
  assert.match(cancelledText(0), /nenhuma mudança/i);
  for (const n of [0, 1, 2]) assert.match(cancelledText(n), /já entregue ao AGENT.*validade/i);
});

test('cada recusa do SERVER vira texto próprio e o código novo nunca some', () => {
  const refused = (status, code, extra = {}) => problemOf({ ok: false, state: 'refused', status, code, ...extra });
  assert.match(refused(422, 'policy_not_automatic'), /corrigir automaticamente/i);
  assert.match(refused(422, 'rule_not_automatic'), /automática/i);
  assert.match(refused(422, 'policy_not_active'), /ativa/i);
  assert.match(refused(422, 'offline_write_not_enabled'), /offline/i);
  assert.match(refused(409, 'automation_quota_exceeded'), /limite/i);
  assert.match(refused(409, 'automation_removed'), /revogada/i);
  assert.match(refused(429, 'reauthentication_locked', { retry_after: 30 }), /30 s/);
  assert.match(refused(400, 'invalid_request', { errors: { valid_for_seconds: 'out_of_range' } }), /validade/i);
  assert.match(refused(400, 'invalid_request', { errors: { valid_for_seconds: 'out_of_range' } }), /teto|limite/i);
  assert.match(refused(412, 'precondition_failed'), /Outra pessoa alterou/);
  assert.match(refused(409, 'codigo_novo_do_servidor'), /codigo_novo_do_servidor/);
  assert.match(problemOf({ ok: false, state: 'uncertain' }), /pode ter aplicado/);
});

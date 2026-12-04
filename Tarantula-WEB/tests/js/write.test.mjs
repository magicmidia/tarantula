// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts.)
// A7 (04-T7, DEC-020/035): lógica de apresentação da tela "Configurações > Escrita". Quebra se a tela deixar de pedir a prova ao LIGAR a escrita offline ou
// ao ampliar um teto, se enviar a prova sem necessidade (ou no campo errado), se mandar um teto fora da forma ou se oferecer revogar o que já é final.
// O SERVER decide cada regra de verdade.
import assert from 'node:assert/strict';
import test from 'node:test';
import { ceilingError, ceilingSeconds, changed, formOf, needsProof, policyBody, revocable } from '../../resources/js/lib/write.ts';
import { scheduleActions, scheduleDraft } from '../../resources/js/lib/schedules.ts';

const policy = (over = {}) => ({
  offline_write_enabled: false, ceilings: { manual: null, restore: 0, remediation: 3600 }, effective_ceilings: { manual: 14400, restore: 0, remediation: 3600 },
  max_ceiling_seconds: 604800, row_version: 3, updated_by: null, ...over,
});

test('ligar a escrita offline exige a prova; desligar e reduzir teto não', () => {
  const off = policy();
  assert.equal(needsProof(off, { ...formOf(off), enabled: true }), true);
  const on = policy({ offline_write_enabled: true });
  assert.equal(needsProof(on, { ...formOf(on), enabled: false }), false, 'desligar não pede prova');
  assert.equal(needsProof(on, { ...formOf(on), ceilings: { ...formOf(on).ceilings, manual: '60' } }), false, 'reduzir (14400 s para 3600 s) não pede prova');
  assert.equal(needsProof(on, formOf(on)), false, 'sem mudança');
});

test('ampliar um teto em vigor pede a prova, inclusive de 0 a mais e voltar ao padrão', () => {
  const on = policy({ offline_write_enabled: true });
  assert.equal(needsProof(on, { ...formOf(on), ceilings: { ...formOf(on).ceilings, remediation: '120' } }), true, '3600 s para 7200 s');
  assert.equal(needsProof(on, { ...formOf(on), ceilings: { ...formOf(on).ceilings, restore: '15' } }), true, '0 para 900 s');
  assert.equal(needsProof(on, { ...formOf(on), ceilings: { ...formOf(on).ceilings, remediation: '' } }), true, 'voltar ao padrão (valor desconhecido) conta como ampliar');
  assert.equal(needsProof(on, { ...formOf(on), ceilings: { ...formOf(on).ceilings, manual: '' } }), false, 'já era o padrão');
});

test('o corpo leva o documento inteiro e a prova só quando a mudança a exige, no campo do fator da conta', () => {
  const off = policy();
  const next = { ...formOf(off), enabled: true, ceilings: { manual: '120', restore: '', remediation: '60' } };
  assert.deepEqual(policyBody(off, next, '482915'), { offline_write_enabled: true, ceilings: { manual: 7200, remediation: 3600 }, revision: 3, totp_code: '482915' });
  assert.deepEqual(policyBody(off, next, 'minha-senha', false), { offline_write_enabled: true, ceilings: { manual: 7200, remediation: 3600 }, revision: 3, current_password: 'minha-senha' });
  const on = policy({ offline_write_enabled: true });
  const lower = { ...formOf(on), enabled: false };
  assert.equal('totp_code' in policyBody(on, lower, '482915'), false, 'desligar não leva prova, mesmo digitada');
});

test('o teto: vazio é o padrão, 0 desliga o tipo, o resto fica entre 15 min e o máximo, só inteiros', () => {
  assert.equal(ceilingSeconds(''), null);
  assert.equal(ceilingSeconds('0'), 0);
  assert.equal(ceilingSeconds('15'), 900);
  assert.ok(Number.isNaN(ceilingSeconds('1,5')));
  assert.ok(Number.isNaN(ceilingSeconds('-1')));
  assert.equal(ceilingError('Manual', '', 604800), null);
  assert.equal(ceilingError('Manual', '0', 604800), null);
  assert.equal(ceilingError('Manual', '10080', 604800), null);
  assert.match(ceilingError('Manual', '14', 604800) ?? '', /de 15 a 10080 minutos/);
  assert.match(ceilingError('Manual', '10081', 604800) ?? '', /de 15 a 10080 minutos/);
  assert.match(ceilingError('Manual', 'abc', 604800) ?? '', /número inteiro/);
});

test('só há o que gravar quando algo mudou; só a autorização ativa pode ser revogada', () => {
  const off = policy();
  assert.equal(changed(off, formOf(off)), false);
  assert.equal(changed(off, { ...formOf(off), enabled: true }), true);
  assert.equal(changed(off, { ...formOf(off), ceilings: { ...formOf(off).ceilings, restore: '15' } }), true);
  assert.deepEqual(['issued', 'used', 'revoked', 'expired'].filter((state) => revocable({ state })), ['issued']);
});

// ------------------------------------------------------------------ A8: editar agenda

const schedule = (over = {}) => ({
  id: 's-1', kind: 'config', name: 'noturna', state: 'active', effective_state: 'running', revision: 5, model_sha256: 'a'.repeat(64), flow: null, target: { asset_id: 'as-1' },
  cadence: { type: 'cron', expression: '0 3 * * *', time_zone: 'UTC', seconds: null }, starts_at_unix_seconds: null, ends_at_unix_seconds: null, authorization: null, next_run_at_unix_seconds: null, managed_by: 'schedules', ...over,
});

test('editar uma agenda preenche a definição atual, leva a revisão e começa com uma NOVA validade', () => {
  const draft = scheduleDraft(schedule(), 'America/Sao_Paulo');
  assert.deepEqual([draft.name, draft.model_sha256, draft.target_kind, draft.asset_id, draft.cadence_type, draft.expression, draft.time_zone, draft.revision, draft.valid_days], ['noturna', 'a'.repeat(64), 'asset', 'as-1', 'cron', '0 3 * * *', 'UTC', 5, 30]);
  const byFilter = scheduleDraft(schedule({ target: { filter: { site_id: 'site-1', tag: 'core' } }, cadence: { type: 'interval', seconds: 7200 } }), 'UTC');
  assert.deepEqual([byFilter.target_kind, byFilter.site_id, byFilter.tag, byFilter.cadence_type, byFilter.seconds], ['filter', 'site-1', 'core', 'interval', 7200]);
  assert.equal(scheduleDraft(null, 'UTC').revision, 1, 'nova agenda: sem revisão anterior');
});

test('só se edita agenda de administrador, ativa ou pausada, que a política não gere e que não é o status legado', () => {
  assert.equal(scheduleActions(schedule(), true).edit, true);
  assert.equal(scheduleActions(schedule({ state: 'paused' }), true).edit, true);
  assert.equal(scheduleActions(schedule(), false).edit, false, 'quem não administra não vê');
  assert.equal(scheduleActions(schedule({ state: 'removed' }), true).edit, false, 'a remoção é final');
  assert.equal(scheduleActions(schedule({ managed_by: 'policy', kind: 'policy_evaluation' }), true).edit, false, 'gerida pela política');
  assert.equal(scheduleActions(schedule({ kind: 'status', managed_by: 'status_schedules', revision: null }), true).edit, false, 'status legado é só leitura');
});

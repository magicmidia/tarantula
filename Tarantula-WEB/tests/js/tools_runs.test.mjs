// Executa com: node --test tests/js
// 05-T10: estados das execuções, candidatos e acompanhamento. Quebram se a tela passar a oferecer "criar" sobre conhecido, vínculo automático sobre
// ambíguo, MAC/serial sem "não verificado", ou se a consulta não parar no estado final / em 404 / ao sair (relógio falso: nada de espera real).
import assert from 'node:assert/strict';
import test from 'node:test';
import { candidateActions, candidateState, draftFrom, evidenceRows, matchText } from '../../resources/js/lib/tools/candidates.ts';
import { countPorts, failureText, fitsScope, isFinal, parsePorts, portResult, stateInfo, CHECK_STATE, RUN_STATE, toolProblemText, trackUntilFinal, waitText } from '../../resources/js/lib/tools/runs.ts';

// ---- candidatos
const cand = (state, matched = []) => ({ state, matched_asset_ids: matched });
test('candidato novo: criar e ignorar; nunca vincular (não há ativo correspondente)', () => {
  assert.deepEqual(candidateActions(cand('new'), true), { create: true, link: false, ignore: true, restore: false, needsAcknowledgement: false });
});
test('candidato conhecido: vincular ao correspondente e ignorar; NUNCA criar (já existe)', () => {
  const a = candidateActions(cand('known', ['a1']), true);
  assert.equal(a.create, false);
  assert.equal(a.link, true);
  assert.equal(candidateActions(cand('known', []), true).link, false, 'sem ativo indicado não há o que vincular');
});
test('candidato ambíguo: a pessoa escolhe e confirma a ambiguidade; nada automático', () => {
  const a = candidateActions(cand('ambiguous', ['a1', 'a2']), true);
  assert.equal(a.needsAcknowledgement, true);
  assert.equal(a.link && a.create, true);
});
test('ignorado só restaura; cadastrado é definitivo; estado desconhecido não oferece nada', () => {
  assert.deepEqual(candidateActions(cand('ignored'), true), { create: false, link: false, ignore: false, restore: true, needsAcknowledgement: false });
  for (const state of ['registered', 'futuro']) assert.ok(Object.values(candidateActions(cand(state, ['a']), true)).every((v) => v === false), state);
});
test('sem papel para triar (leitor) nenhuma ação aparece, em nenhum estado', () => {
  for (const state of ['new', 'known', 'ambiguous', 'ignored', 'registered']) assert.ok(Object.values(candidateActions(cand(state, ['a']), false)).every((v) => v === false), state);
});
test('rascunho do registro: sysName/serial vêm da evidência e o endereço nunca é um campo', () => {
  const d = draftFrom({ ip: '10.0.0.5', site_id: 's1', evidence: { snmp: { sys_name: ' sw-lab ', serial: 'SN1' } } });
  assert.deepEqual(d, { hostname: 'sw-lab', display_name: 'sw-lab', site_id: 's1', serial: 'SN1' });
  assert.equal('ip' in d || 'management_ip' in d, false);
  assert.deepEqual(draftFrom({ ip: '10.0.0.5', site_id: null, evidence: {} }), { hostname: '', display_name: '', site_id: null, serial: null });
});
test('evidência: texto puro; MAC, OUI, serial e chassi rotulados "não verificado" (via flag); banner com HTML fica literal', () => {
  const rows = evidenceRows({ via: 'icmp', ssh_banner: '<script>alert(1)</script>', mac: 'aa:bb:cc:dd:ee:ff', oui_vendor: 'Acme', snmp: { serial: 'S1', chassis_id: 'C1', sys_descr: 'x' } });
  assert.equal(rows.find((r) => r.label === 'Banner SSH').value, '<script>alert(1)</script>');
  for (const label of ['MAC (do cache de vizinhos do SO)', 'Fabricante (OUI)', 'Serial (informado pelo equipamento)', 'Chassi (informado pelo equipamento)']) assert.equal(rows.find((r) => r.label === label).unverified, true, label);
  assert.equal(rows.find((r) => r.label === 'Detectado por').unverified, false);
  assert.equal(evidenceRows({}).length, 0);
});
test('rótulos: estado do candidato tem texto e ícone; correspondência fraca diz que não identifica', () => {
  for (const s of ['new', 'known', 'ambiguous', 'ignored', 'registered']) assert.ok(candidateState(s).label && candidateState(s).icon, s);
  assert.equal(candidateState('zzz').label, 'zzz');
  assert.match(matchText('ip_only'), /não identifica/);
});

// ---- execuções
test('estados finais e textos próprios para cada estado, incluindo parcial/cancelada/expirada', () => {
  for (const s of ['completed', 'partial', 'failed', 'cancelled', 'expired']) assert.equal(isFinal(s), true, s);
  for (const s of ['queued', 'running', 'novo']) assert.equal(isFinal(s), false, s);
  assert.equal(new Set(Object.values(RUN_STATE).map((v) => v.text)).size, Object.keys(RUN_STATE).length, 'cada estado com texto próprio');
  assert.match(CHECK_STATE.expired.text, /10 minutos/);
  assert.equal(stateInfo(RUN_STATE, 'novo').label, 'novo');
});
test('espera e falha explicadas: agent_outdated, waiting_package e scope_changed', () => {
  assert.match(waitText('agent_outdated'), /desatualizado/);
  assert.match(waitText('waiting_package'), /pacote/);
  assert.equal(waitText(null), null);
  assert.match(waitText('novo'), /novo/);
  assert.match(failureText('scope_changed'), /o escopo mudou depois do pedido; refaça a operação/);
  assert.match(failureText('agent_lost'), /AGENT/);
});
test('erros do SERVER viram texto próprio; código novo aparece com o código (nunca some)', () => {
  const f = (code, status = 422) => ({ ok: false, state: 'refused', status, code, errors: {}, retry_after: null });
  assert.match(toolProblemText(f('target_out_of_scope')), /DENTRO/);
  assert.match(toolProblemText(f('asset_outside_discovery_scope')), /escopo de descoberta/);
  assert.match(toolProblemText(f('discovery_limit_reached', 429)), /varreduras abertas/);
  assert.match(toolProblemText(f('codigo_novo_xyz')), /codigo_novo_xyz/);
  assert.match(toolProblemText({ ok: false, state: 'uncertain' }), /pode ter aplicado/);
});
test('resultado por porta: aberta/fechada/filtrada/inalcançável com contadores', () => {
  assert.equal(portResult('filtered').label, 'Filtrada');
  assert.equal(portResult('x').label, 'x');
  assert.deepEqual(countPorts([{ state: 'open' }, { state: 'open' }, { state: 'closed' }, { state: 'filtered' }, { state: 'unreachable' }]), { open: 2, closed: 1, filtered: 1, unreachable: 1 });
});
test('dica de faixa: dentro/fora do escopo (a decisão continua do SERVER); forma inválida = sem dica', () => {
  const allow = ['10.20.0.0/16', '192.168.1.0/24'];
  assert.equal(fitsScope('10.20.3.0/24', allow), true);
  assert.equal(fitsScope('10.20.0.0/16', allow), true);
  assert.equal(fitsScope('10.0.0.0/8', allow), false, 'a mãe do escopo não cabe');
  assert.equal(fitsScope('10.21.0.0/24', allow), false, 'a vizinha não cabe');
  assert.equal(fitsScope('192.168.1.128/25', allow), true);
  assert.equal(fitsScope('lixo', allow), null);
  assert.equal(fitsScope('10.20.3.0/24', []), false);
});
test('portas digitadas: 1 a 65535, sem repetição, até 16', () => {
  assert.deepEqual(parsePorts('22, 23 443 22'), { ports: [22, 23, 443] });
  for (const bad of ['', '0', '65536', 'ssh', '22;abc', '-1']) assert.ok('error' in parsePorts(bad), bad);
  assert.ok('error' in parsePorts(Array.from({ length: 17 }, (_, i) => 1000 + i).join(',')));
  assert.equal(parsePorts(Array.from({ length: 16 }, (_, i) => 1000 + i).join(',')).ports.length, 16);
});

// ---- acompanhamento com relógio falso
function fakeEnv() {
  const timers = new Map();
  let id = 0;
  return {
    timers,
    env: {
      isHidden: () => false, onVisibility: () => () => {}, onActivity: () => () => {}, now: () => 0,
      setTimer: (cb) => { timers.set(++id, cb); return id; }, clearTimer: (h) => { timers.delete(h); },
    },
    async fire() { const [[handle, cb]] = [...timers]; timers.delete(handle); cb(); await new Promise((r) => setImmediate(r)); },
  };
}
const flush = () => new Promise((r) => setImmediate(r));

test('acompanhamento: continua enquanto não for final e PARA no estado final (nenhum temporizador sobra)', async () => {
  const clock = fakeEnv();
  const states = ['queued', 'running', 'completed'];
  const seen = [];
  trackUntilFinal({ read: async () => ({ ok: true, data: { state: states.shift() } }), onUpdate: (v) => seen.push(v.state), onGone: () => assert.fail('não era 404'), env: clock.env });
  await flush();
  await clock.fire();
  await clock.fire();
  assert.deepEqual(seen, ['queued', 'running', 'completed']);
  assert.equal(clock.timers.size, 0, 'estado final: nenhuma nova consulta agendada');
});
test('acompanhamento: 404 para e avisa; sair da tela (stop) cancela o próximo agendamento', async () => {
  const clock = fakeEnv();
  let gone = 0;
  trackUntilFinal({ read: async () => ({ ok: false, state: 'refused', status: 404, code: 'not_found' }), onUpdate: () => assert.fail(), onGone: () => { gone++; }, env: clock.env });
  await flush();
  assert.equal(gone, 1);
  assert.equal(clock.timers.size, 0);

  const clock2 = fakeEnv();
  const stop = trackUntilFinal({ read: async () => ({ ok: true, data: { state: 'running' } }), onUpdate: () => {}, onGone: () => {}, env: clock2.env });
  await flush();
  assert.equal(clock2.timers.size, 1);
  stop();
  assert.equal(clock2.timers.size, 0, 'sair da tela cancela a consulta agendada');
});
test('acompanhamento: falha (5xx/rede) recua em vez de martelar e marca desatualizado após 3 falhas; Retry-After nunca é encurtado', async () => {
  const clock = fakeEnv();
  const delays = [];
  const original = clock.env.setTimer;
  clock.env.setTimer = (cb, ms) => { delays.push(ms); return original(cb, ms); };
  const stale = [];
  trackUntilFinal({ read: async () => ({ ok: false, state: 'unavailable' }), onUpdate: () => {}, onGone: () => {}, onStale: (s) => stale.push(s), env: clock.env });
  await flush();
  await clock.fire();
  await clock.fire();
  assert.ok(delays[1] > delays[0] && delays[2] > delays[1], `recuo crescente: ${delays}`);
  assert.equal(stale.at(-1), true);

  const clock3 = fakeEnv();
  const delays3 = [];
  const orig3 = clock3.env.setTimer;
  clock3.env.setTimer = (cb, ms) => { delays3.push(ms); return orig3(cb, ms); };
  trackUntilFinal({ read: async () => ({ ok: false, state: 'refused', status: 429, code: 'x', retry_after: 30 }), onUpdate: () => {}, onGone: () => {}, env: clock3.env });
  await flush();
  assert.ok(delays3[0] >= 30_000);
});

// 03-T5c (DEC-138): o volume cheio do AGENT falha a descoberta, a verificação de porta e a coleta com `storage_full`; a tela diz a causa em PT-BR.
test('storage_full tem rótulo próprio na descoberta e na verificação de porta (nunca o código cru) e a tela usa a fonte única', async () => {
  const { readFileSync } = await import('node:fs');
  assert.match(failureText('storage_full'), /volume do AGENT está cheio/);
  assert.doesNotMatch(failureText('storage_full'), /storage_full/);
  assert.match(failureText('codigo_novo'), /codigo_novo/); // código fora da lista continua à mostra
  const portCheck = readFileSync(new URL('../../resources/js/Pages/Tools/PortCheck.vue', import.meta.url), 'utf8');
  assert.match(portCheck, /failureText\(check\.failure_code\)/, 'a verificação de porta voltou a traduzir códigos por conta própria');
  assert.doesNotMatch(portCheck, /check\.failure_code === '/);
});

// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts.)
// KPIs "Em conformidade", "Alertas críticos" e "Mudanças de config" da Visão geral (OVR): a tela só lê o que o SERVER devolveu;
// estes testes quebram se ela passar a inventar número, esconder falha ou contar fora da janela.
import assert from 'node:assert/strict';
import test from 'node:test';
import { alertsKpi, changesWindow, complianceKpi, kpiProblem } from '../../resources/js/lib/overview.ts';

const NOW = 1_800_000_000;
const totals = (over = {}) => ({ compliant: 0, violation: 0, not_applicable: 0, insufficient_data: 0, error: 0, percent_compliant: null, ...over });
const change = (id, age, over = {}) => ({ id, asset_id: 'a1', origin: 'manual', state: 'completed', requested_by: 'u1', created_at_unix_seconds: NOW - age, ...over });

test('conformidade: o percentual é o do SERVER, a barra exclui "não se aplica" e erro/sem dados ficam ao lado', () => {
  const kpi = complianceKpi(totals({ compliant: 75, violation: 5, insufficient_data: 11, error: 2, not_applicable: 40, percent_compliant: 93.75 }));

  assert.equal(kpi.value, '93,8');
  assert.deepEqual(kpi.bar, { ok: (75 / 93) * 100, warn: (11 / 93) * 100, err: (7 / 93) * 100 });
  assert.equal(kpi.note, '5 divergentes · 2 falhas · 11 sem dados');
});

test('conformidade: nada decidido não vira 0%: sem valor e com o motivo; sem nenhuma regra, sem barra', () => {
  const some = complianceKpi(totals({ insufficient_data: 3, percent_compliant: null }));
  const none = complianceKpi(totals());

  assert.equal(some.value, null);
  assert.notEqual(some.bar, null); // há dados insuficientes: a barra mostra só o que existe
  assert.equal(none.value, null);
  assert.equal(none.bar, null);
  assert.match(none.note, /nenhuma regra avaliada/);
});

test('alertas: críticos abertos "de N abertos", tipos distintos e dispositivos como o SERVER os nomeou', () => {
  const kpi = alertsKpi({ state: 'ready', open_critical: 2, open_total: 7, first: [
    { id: 'x', type: 'credential_expiring', subject: { kind: 'asset', id: 'a1', hostname: 'acc-sw-17' } },
    { id: 'y', type: 'credential_expiring', subject: { kind: 'asset', id: 'a2', hostname: null } },
    { id: 'z', type: 'tipo_novo', subject: { kind: 'agent', id: '', hostname: null } },
  ] });

  assert.equal(kpi.value, 2);
  assert.equal(kpi.of, 7);
  assert.equal(kpi.note, 'Credencial perto de vencer · tipo_novo'); // tipo desconhecido aparece com o código
  assert.deepEqual(kpi.subjects, ['acc-sw-17', 'a2', 'AGENT']);
});

test('alertas: sem crítico aberto é zero verdadeiro, dito, e não some', () => {
  const kpi = alertsKpi({ state: 'ready', open_critical: 0, open_total: 3, first: [] });

  assert.equal(kpi.value, 0);
  assert.equal(kpi.note, 'nenhum alerta crítico aberto');
});

test('mudanças: só as da janela de 24 h; falha e incerto separados; dispositivos e solicitantes distintos', () => {
  const items = [
    change('c1', 60), change('c2', 3600, { asset_id: 'a2', state: 'failed' }), change('c3', 7200, { asset_id: 'a2', requested_by: 'u2', state: 'uncertain' }),
    change('c4', 9000, { origin: 'automatic', requested_by: null }),
    change('velha', 86400 + 1), change('futura', -5),
  ];
  const win = changesWindow(items, NOW);

  assert.equal(win.count, 4);
  assert.equal(win.problems, 2);
  assert.equal(win.devices, 2);
  assert.equal(win.authors, 2); // a automática não tem solicitante: não conta como pessoa
});

test('mudanças: nenhuma na janela', () => {
  assert.deepEqual(changesWindow([change('velha', 5 * 86400)], NOW), { count: 0, problems: 0, devices: 0, authors: 0 });
});

test('problema de fonte: cada estado tem o seu texto e a fonte pronta não tem', () => {
  const ready = { state: 'ready' };

  assert.equal(kpiProblem(false, { state: 'ready' }, ready, 'x'), 'escolha uma organização');
  assert.equal(kpiProblem(true, { state: 'not_loaded' }, null, 'x'), 'carregue os dados detalhados');
  assert.equal(kpiProblem(true, null, null, 'x'), 'carregue os dados detalhados');
  assert.equal(kpiProblem(true, { state: 'ready' }, { state: 'forbidden' }, 'os alertas'), 'sem permissão para ver os alertas');
  assert.equal(kpiProblem(true, { state: 'ready' }, { state: 'unavailable' }, 'x'), 'SERVER não respondeu');
  assert.equal(kpiProblem(true, { state: 'ready' }, undefined, 'x'), 'SERVER não respondeu');
  assert.equal(kpiProblem(true, { state: 'ready' }, ready, 'x'), null);
});

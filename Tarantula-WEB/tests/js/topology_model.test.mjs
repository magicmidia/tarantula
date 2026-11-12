// Executa com: node --test tests/js
// 05-T6: modelo de apresentação da Topologia. A WEB não decide nada do grafo (obsolescência, conflito, confiança, vínculo): estes testes quebram se o
// estado deixar de ter TEXTO (só cor), se a tela recalcular `stale`, se vocabulário desconhecido derrubar a tela ou se o filtro esconder equipamento.
import assert from 'node:assert/strict';
import test from 'node:test';
import { NO_FILTERS, applyFilters, dataIsLate, degrees, displayState, drawable, expandKey, groupByStyle, linkStyle, linksOf, nodeLabel, refusedText, searchNodeIds, sourceLabel, summaryText } from '../../resources/js/lib/topology/model.ts';

const end = (node_id, port = 'Gi0/1') => ({ node_id, port, name: node_id, kind: 'asset', asset_id: node_id });
const link = (id, a, b, over = {}) => ({ id, a: end(a), b: end(b), source: 'lldp', protocol: 'lldp', confidence: 'high', state: 'active', stale: false, first_observed_at_unix_seconds: 1, last_observed_at_unix_seconds: 2,
  observed_by_a_unix_seconds: 2, observed_by_b_unix_seconds: 2, note: null, revision: 1, ...over });
const node = (id, over = {}) => ({ id, kind: 'asset', asset_id: id, name: id, site_id: null, chassis_id: null, mgmt_address: null, bound_asset_id: null, suggested_asset_id: null, bound_by: null, unbound: false, last_seen_at_unix_seconds: 1, ...over });

test('estilo: cada estado tem TEXTO próprio e traço próprio (nunca só cor)', () => {
  const observed = linkStyle(link('1', 'a', 'b'));
  const manual = linkStyle(link('2', 'a', 'b', { source: 'manual', confidence: 'asserted' }));
  const stale = linkStyle(link('3', 'a', 'b', { stale: true }));
  const conflict = linkStyle(link('4', 'a', 'b', { state: 'conflict' }));
  assert.deepEqual([observed.label, manual.label, stale.label, conflict.label], ['Observado', 'Manual', 'Obsoleto', 'Em conflito']);
  assert.equal(observed.dash, '');
  assert.ok(manual.dash.length > 0 && stale.dash.length > 0 && manual.dash !== stale.dash, 'manual tracejado longo, obsoleto pontilhado');
  assert.equal(conflict.double, true);
  assert.equal(observed.double, false);
  assert.ok(observed.width > linkStyle(link('5', 'a', 'b', { confidence: 'medium' })).width, 'confiança alta é mais grossa');
});

test('prioridade: conflito vence obsoleto e manual; obsoleto vence manual', () => {
  assert.equal(linkStyle(link('1', 'a', 'b', { state: 'conflict', stale: true, source: 'manual' })).kind, 'conflict');
  assert.equal(linkStyle(link('1', 'a', 'b', { stale: true, source: 'manual' })).kind, 'stale');
});

test('vocabulário desconhecido não quebra: aparece com o próprio código', () => {
  const odd = link('x', 'a', 'b', { source: 'inferred', confidence: 'futura', state: 'novo_estado' });
  assert.equal(sourceLabel('inferred'), 'Inferido');
  assert.equal(sourceLabel('algo_novo'), 'algo_novo');
  assert.equal(linkStyle(odd).kind, 'observed');
  assert.equal(drawable(odd), false, 'estado desconhecido não é desenhado');
  assert.equal(displayState(odd), 'novo_estado');
});

test('`stale` é o do SERVER: a tela nunca o recalcula pelo tempo', () => {
  const old = link('1', 'a', 'b', { last_observed_at_unix_seconds: 1, stale: false });
  assert.equal(displayState(old), 'active');
  assert.equal(displayState(link('2', 'a', 'b', { stale: true })), 'stale');
  assert.equal(displayState(link('3', 'a', 'b', { state: 'conflict', stale: true })), 'conflict');
});

test('filtros: origem, estado, confiança e ocultar obsoletos; enlace filtrado conta como oculto e o equipamento fica', () => {
  const graph = { nodes: [node('a'), node('b'), node('c')], links: [
    link('1', 'a', 'b'), link('2', 'b', 'c', { source: 'manual', confidence: 'asserted' }), link('3', 'a', 'c', { stale: true, confidence: 'low' }), link('4', 'a', 'c', { state: 'conflict', confidence: 'medium' })] };
  const all = applyFilters(graph, NO_FILTERS);
  assert.equal(all.links.length, 4);
  assert.equal(applyFilters(graph, { ...NO_FILTERS, source: 'manual' }).links.map((l) => l.id).join(), '2');
  assert.equal(applyFilters(graph, { ...NO_FILTERS, state: 'stale' }).links.map((l) => l.id).join(), '3');
  assert.equal(applyFilters(graph, { ...NO_FILTERS, state: 'conflict' }).links.map((l) => l.id).join(), '4');
  assert.equal(applyFilters(graph, { ...NO_FILTERS, confidence: 'low' }).links.map((l) => l.id).join(), '3');
  const hide = applyFilters(graph, { ...NO_FILTERS, hideStale: true });
  assert.equal(hide.links.length, 3);
  assert.equal(hide.hidden, 1);
  assert.equal(hide.nodes.length, 3, 'o filtro é sobre enlaces: nenhum equipamento some');
});

test('enlace rejeitado, apontando para nó fora do carregado ou para si mesmo nunca é desenhado', () => {
  const graph = { nodes: [node('a'), node('b')], links: [link('1', 'a', 'b', { state: 'rejected' }), link('2', 'a', 'zzz'), link('3', 'a', 'a'), link('4', 'a', 'b')] };
  assert.deepEqual(applyFilters(graph, NO_FILTERS).links.map((l) => l.id), ['4']);
});

test('busca: nome, endereço de gestão e porta; só nos dados carregados; termo do usuário não é regex', () => {
  const nodes = [node('core-1', { name: 'core-sw-01' }), node('x', { name: null, mgmt_address: '10.0.0.9' }), node('y', { name: 'borda' })];
  const links = [link('1', 'core-1', 'y', { }), { ...link('2', 'x', 'y'), a: end('x', 'TenGigabitEthernet1/0/1') }];
  assert.deepEqual([...searchNodeIds(nodes, links, 'CORE')], ['core-1']);
  assert.deepEqual([...searchNodeIds(nodes, links, '10.0.0')], ['x']);
  assert.deepEqual([...searchNodeIds(nodes, links, 'tengig')], ['x']);
  assert.equal(searchNodeIds(nodes, links, '   ').size, 0);
  assert.equal(searchNodeIds(nodes, links, '(').size, 0, 'sem exceção para ( ou *');
  assert.equal(searchNodeIds(nodes, links, '.*').size, 0);
});

test('agrupar por estilo: um grupo por estilo (um <path> por grupo, não um por enlace)', () => {
  const links = [link('1', 'a', 'b'), link('2', 'b', 'c'), link('3', 'a', 'c', { stale: true }), link('4', 'a', 'd', { source: 'manual' })];
  const groups = groupByStyle(links);
  assert.equal(groups.size, 3);
  assert.equal([...groups.values()].reduce((s, g) => s + g.links.length, 0), 4);
});

test('grau e enlaces do nó', () => {
  const links = [link('1', 'a', 'b'), link('2', 'a', 'c')];
  assert.equal(degrees(links).get('a'), 2);
  assert.deepEqual(linksOf(links, 'c').map((l) => l.id), ['2']);
  assert.equal(nodeLabel(node('i', { name: null, mgmt_address: null })), 'i');
  assert.equal(nodeLabel(node('i', { name: null, mgmt_address: '10.1.1.1' })), '10.1.1.1');
});

test('resumo: a idade vem do SERVER; sem coleta a frase diz que não há (nenhum número inventado)', () => {
  const ago = (u) => `há ${u}`;
  assert.equal(summaryText({ node_count: 1, link_count: 1, latest_observation_at_unix_seconds: 7, grouped: false }, ago), '1 nó · 1 enlace · última coleta de vizinhos há 7');
  assert.equal(summaryText({ node_count: 0, link_count: 0, latest_observation_at_unix_seconds: null, grouped: false }, ago), '0 nós · 0 enlaces · ainda não há coleta de vizinhos');
});

test('dados atrasados: observação mais velha que o limite do SERVER', () => {
  assert.equal(dataIsLate({ latest_observation_at_unix_seconds: 100, stale_after_seconds: 3600, generated_at_unix_seconds: 100 + 3601 }), true);
  assert.equal(dataIsLate({ latest_observation_at_unix_seconds: 100, stale_after_seconds: 3600, generated_at_unix_seconds: 100 + 3600 }), false);
  assert.equal(dataIsLate({ latest_observation_at_unix_seconds: null, stale_after_seconds: 3600, generated_at_unix_seconds: 999999 }), false);
  assert.equal(dataIsLate({ latest_observation_at_unix_seconds: 1, stale_after_seconds: null, generated_at_unix_seconds: 999999 }), false, 'sem limite informado, nenhum aviso inventado');
});

test('cluster: nó sem site expande como "unassigned"; recusas do refresh têm texto e código novo aparece', () => {
  assert.equal(expandKey({ site_id: null }), 'unassigned');
  assert.equal(expandKey({ site_id: 'site-1' }), 'site-1');
  assert.match(refusedText('agent_outdated'), /AGENT desatualizado/);
  assert.match(refusedText('not_authorized'), /permissão/);
  assert.match(refusedText('novo_motivo'), /novo_motivo/);
});

// ---- visão: zoom, pan, ajustar e nível de detalhe
import { LABELS_ALWAYS_UP_TO, TAB_STOPS_UP_TO, ZOOM_MAX, ZOOM_MIN, boundsOf, clampZoom, fitView, panBy, showLabels, zoomAt } from '../../resources/js/lib/topology/detail.ts';

test('nível de detalhe: rótulos sempre até ~150 nós; acima só com zoom maior', () => {
  assert.equal(showLabels(LABELS_ALWAYS_UP_TO, 0.2), true);
  assert.equal(showLabels(LABELS_ALWAYS_UP_TO + 1, 1), false);
  assert.equal(showLabels(LABELS_ALWAYS_UP_TO + 1, 1.5), true);
  assert.ok(TAB_STOPS_UP_TO < LABELS_ALWAYS_UP_TO);
});

test('zoom mantém o ponto sob o cursor fixo e respeita os limites; NaN não quebra', () => {
  const v = zoomAt({ x: 0, y: 0, k: 1 }, 2, 100, 50);
  assert.deepEqual(v, { k: 2, x: -100, y: -50 });
  assert.equal(zoomAt({ x: 0, y: 0, k: 1 }, 1000, 0, 0).k, ZOOM_MAX);
  assert.equal(zoomAt({ x: 0, y: 0, k: 1 }, 0.0001, 0, 0).k, ZOOM_MIN);
  assert.equal(clampZoom(NaN), 1);
  assert.deepEqual(panBy({ x: 1, y: 2, k: 3 }, 10, -5), { x: 11, y: -3, k: 3 });
});

test('ajustar: enquadra tudo, centraliza, nunca amplia além de 1 e aceita grafo vazio', () => {
  const pts = [{ x: 0, y: 0 }, { x: 2000, y: 1000 }];
  const v = fitView(pts, 1000, 500);
  assert.ok(v.k < 1 && v.k >= ZOOM_MIN);
  for (const p of pts) { const sx = p.x * v.k + v.x; const sy = p.y * v.k + v.y; assert.ok(sx >= 0 && sx <= 1000 && sy >= 0 && sy <= 500, 'dentro da tela'); }
  assert.equal(fitView([{ x: 5, y: 5 }], 1000, 500).k, 1);
  assert.equal(boundsOf([]), null);
  assert.deepEqual(fitView([], 800, 400), { x: 400, y: 200, k: 1 });
});

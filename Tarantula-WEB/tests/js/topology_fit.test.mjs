// Executa com: node --test tests/js   (Node 24+ remove os tipos do .ts.)
// 05-T6 revisão do Sênior B7: a vista do grafo não é reenquadrada a cada atualização periódica (30 s); chaves de nó únicas; dado de equipamento isolado
// do texto ao redor (bidi).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { nextFit, uniqueById } from '../../resources/js/lib/topology/detail.ts';

const read = (path) => readFileSync(new URL(`../../${path}`, import.meta.url), 'utf8');

/** Reproduz o observador do Graph.vue: devolve quantas vezes a vista foi reenquadrada numa sequência de eventos. */
function run(events) {
  let want = true;
  let fits = 0;
  for (const [keyChanged, positionsChanged, count] of events) {
    const next = nextFit(want, keyChanged, positionsChanged, count);
    want = next.wantFit;
    if (next.fit) fits += 1;
  }
  return fits;
}

test('o primeiro layout com nós enquadra uma vez; layout vazio não conta', () => {
  assert.equal(run([[false, true, 0], [false, true, 12]]), 1, 'o vazio espera; o primeiro com nós enquadra');
});

test('atualização periódica (posições novas, mesma chave) NÃO reenquadra: 10 polls depois do primeiro, nenhum enquadramento a mais', () => {
  const polls = Array.from({ length: 10 }, () => [false, true, 40]);
  assert.equal(run([[false, true, 40], ...polls]), 1);
});

test('controle: ação explícita (outro modo/site/foco) reenquadra UMA vez, quando o layout novo chega', () => {
  // A chave muda antes de o layout novo existir (cálculo assíncrono): espera; quando as posições chegam, enquadra; os polls seguintes, não.
  const events = [[false, true, 40], [true, false, 40], [false, true, 25], [false, true, 25], [false, true, 25]];
  assert.equal(run(events), 2);
  // Chave e posições no mesmo ciclo (layout em cache): enquadra de imediato.
  assert.equal(run([[false, true, 40], [true, true, 40]]), 2);
});

test('uniqueById fica com o primeiro de cada id e preserva a ordem', () => {
  const out = uniqueById([{ id: 'a', n: 1 }, { id: 'b', n: 2 }, { id: 'a', n: 3 }, { id: 'c', n: 4 }, { id: 'b', n: 5 }]);
  assert.deepEqual(out.map((o) => `${o.id}${o.n}`), ['a1', 'b2', 'c4']);
  assert.deepEqual(uniqueById([]), []);
});

test('o Graph usa nextFit (não reenquadra a cada positions), deduplica os nós e a tela passa a chave de ações explícitas', () => {
  const graph = read('resources/js/Components/Topology/Graph.vue');
  assert.doesNotMatch(graph, /watch\(\(\) => props\.positions, fit\)/);
  assert.match(graph, /nextFit\(wantFit,/);
  assert.match(graph, /uniqueById\(props\.nodes\)/);
  const page = read('resources/js/Pages/Topology/Index.vue');
  assert.match(page, /:fit-key="`\$\{mode\}\|\$\{paramsKey\}`"/);
  assert.doesNotMatch(page, /<Graph v-else-if/, 'o grafo não é desmontado enquanto o layout é calculado (perderia a vista a cada poll)');
  assert.match(page, /<Graph v-if="mode !== 'list'" v-show="!layoutBusy"/);
});

test('dado de equipamento é isolado no sentido do texto (bidi): .o5-data existe e está nos campos de hostname, porta, chassi, evidência e rótulos do grafo', () => {
  assert.match(read('resources/css/o5-topology.css'), /\.o5-data \{ direction: ltr; unicode-bidi: isolate; \}/);
  const wanted = {
    'resources/js/Components/Topology/NodePanel.vue': ['topo-name o5-data', 'node.chassis_id', 'node.mgmt_address'],
    'resources/js/Components/Topology/LinkPanel.vue': ['topo-textbtn mono o5-data', 'link.a.port'],
    'resources/js/Components/Topology/GraphList.vue': ['mono ellipsis o5-data', 'topo-end o5-data'],
    'resources/js/Components/Topology/Graph.vue': ['topo-label o5-data', 'topo-port o5-data'],
    'resources/js/Components/Tools/CandidateTable.vue': ['ellipsis o5-data', 'row.value'],
  };
  for (const [file, parts] of Object.entries(wanted)) {
    const source = read(file);
    for (const part of parts) assert.ok(source.includes(part), `${file}: ${part}`);
    assert.match(source, /o5-data/);
  }
});

// Executa com: node --test tests/js
// 05-T6: layout da Topologia. Provas: determinismo (mesma entrada => mesmas posições), nunca NaN/Infinity, componentes desconexos, ciclo, nó isolado,
// um nó, vazio, regra de raízes, teto de iterações respeitado e a medição FUNCIONAL com 1.200 nós / 2.000 enlaces (contagem de posições e tetos;
// o tempo só é registrado, nunca vira limiar de relógio frágil).
import assert from 'node:assert/strict';
import test from 'node:test';
import { layoutHierarchical } from '../../resources/js/lib/topology/layoutHierarchical.ts';
import { DEFAULT_SEED, MAX_TICKS, layoutForce, seededRandom, ticksFor } from '../../resources/js/lib/topology/layoutForce.ts';

const ids = (n, prefix = 'n') => Array.from({ length: n }, (_, i) => ({ id: `${prefix}${String(i).padStart(4, '0')}` }));
const edge = (a, b) => ({ a, b });
const finite = (map) => [...map.values()].every((p) => Number.isFinite(p.x) && Number.isFinite(p.y));
const same = (x, y) => x.size === y.size && [...x].every(([id, p]) => y.get(id)?.x === p.x && y.get(id)?.y === p.y);

test('hierárquico: mesma entrada, mesmas posições (inclusive com a entrada embaralhada)', () => {
  const nodes = ids(30);
  const links = nodes.slice(1).map((n, i) => edge(nodes[Math.floor(i / 3)].id, n.id));
  const first = layoutHierarchical(nodes, links);
  assert.ok(same(first, layoutHierarchical(nodes, links)));
  assert.ok(same(first, layoutHierarchical([...nodes].reverse(), [...links].reverse())), 'a ordem de chegada não muda o resultado');
  assert.equal(first.size, 30);
  assert.ok(finite(first));
});

test('hierárquico: a raiz é o nó de maior grau e fica na primeira camada; os vizinhos na segunda', () => {
  const nodes = [{ id: 'a' }, { id: 'b' }, { id: 'c' }, { id: 'd' }, { id: 'hub' }];
  const links = [edge('hub', 'a'), edge('hub', 'b'), edge('hub', 'c'), edge('c', 'd')];
  const pos = layoutHierarchical(nodes, links);
  assert.ok(pos.get('hub').y < pos.get('a').y, 'hub acima dos vizinhos');
  assert.equal(pos.get('a').y, pos.get('b').y);
  assert.ok(pos.get('d').y > pos.get('c').y, 'd é filho de c: camada 3');
  // controle: sem o enlace de maior grau a raiz muda (o teste não passa por acaso)
  const other = layoutHierarchical(nodes, [edge('a', 'b'), edge('b', 'c'), edge('c', 'd')]);
  assert.ok(other.get('b').y < other.get('a').y || other.get('c').y < other.get('d').y);
});

test('hierárquico: ciclo termina; componentes desconexos não se sobrepõem; isolado, um nó e vazio', () => {
  const ring = ids(6, 'r');
  const cycle = ring.map((n, i) => edge(n.id, ring[(i + 1) % 6].id));
  const alone = [{ id: 'solo-1' }, { id: 'solo-2' }];
  const other = [{ id: 'p' }, { id: 'q' }];
  const pos = layoutHierarchical([...ring, ...alone, ...other], [...cycle, edge('p', 'q')]);
  assert.equal(pos.size, 10);
  assert.ok(finite(pos));
  const cells = new Set([...pos.values()].map((p) => `${Math.round(p.x)}:${Math.round(p.y)}`));
  assert.equal(cells.size, 10, 'nenhum nó sobre outro');
  assert.equal(layoutHierarchical([{ id: 'x' }], []).size, 1);
  assert.equal(layoutHierarchical([], []).size, 0);
  const loops = layoutHierarchical([{ id: 'x' }, { id: 'y' }], [edge('x', 'x'), edge('x', 'fantasma'), edge('x', 'y'), edge('x', 'y')]);
  assert.ok(finite(loops) && loops.size === 2, 'laço, ponta inexistente e duplicata não quebram');
});

test('teia: determinística com a mesma semente, diferente com outra, finita e com teto de iterações', () => {
  const nodes = ids(60);
  const links = nodes.slice(1).map((n, i) => edge(nodes[Math.floor(i / 2)].id, n.id));
  const a = layoutForce(nodes, links);
  const b = layoutForce(nodes, links);
  assert.ok(same(a.positions, b.positions));
  assert.ok(finite(a.positions));
  assert.equal(a.positions.size, 60);
  assert.ok(a.ticks <= MAX_TICKS);
  assert.ok(layoutForce(nodes, links, { maxTicks: 1000 }).ticks <= MAX_TICKS, 'o chamador não ultrapassa o teto');
  assert.equal(layoutForce(nodes, links, { maxTicks: 50 }).ticks, 50);
  const colliding = layoutForce(ids(40), [], { seed: 1 });
  const colliding2 = layoutForce(ids(40), [], { seed: 99999 });
  assert.ok(finite(colliding.positions) && finite(colliding2.positions));
  assert.equal(layoutForce([], []).positions.size, 0);
  assert.equal(layoutForce([{ id: 'x' }], []).positions.size, 1);
});

test('semente: o gerador é determinístico e cobre [0, 1)', () => {
  const r1 = seededRandom(DEFAULT_SEED);
  const r2 = seededRandom(DEFAULT_SEED);
  const xs = Array.from({ length: 1000 }, r1);
  assert.deepEqual(xs, Array.from({ length: 1000 }, r2));
  assert.ok(xs.every((x) => x >= 0 && x < 1));
  assert.ok(new Set(xs).size > 990);
  assert.ok(ticksFor(5000) >= 40 && ticksFor(5000) < ticksFor(100) && ticksFor(100) === MAX_TICKS);
});

test('desempenho funcional: 1.200 nós / 2.000 enlaces nos dois layouts (contagem e tetos; tempo só registrado)', () => {
  const nodes = ids(1200);
  const links = [];
  for (let i = 1; i < 1200; i++) links.push(edge(nodes[Math.floor((i - 1) / 4)].id, nodes[i].id)); // árvore de 1.199 enlaces
  for (let i = 0; links.length < 2000; i++) links.push(edge(nodes[(i * 7) % 1200].id, nodes[(i * 13 + 5) % 1200].id)); // 801 transversais
  const t0 = performance.now();
  const hier = layoutHierarchical(nodes, links);
  const t1 = performance.now();
  const force = layoutForce(nodes, links);
  const t2 = performance.now();
  assert.equal(hier.size, 1200);
  assert.equal(force.positions.size, 1200);
  assert.ok(finite(hier) && finite(force.positions));
  assert.ok(force.ticks <= MAX_TICKS && force.ticks >= 40);
  const cells = new Set([...hier.values()].map((p) => `${Math.round(p.x)}:${Math.round(p.y)}`));
  assert.equal(cells.size, 1200, 'o hierárquico não sobrepõe nós');
  console.log(`# medição (registrar no 05-T6): hierárquico ${(t1 - t0).toFixed(0)} ms; teia ${(t2 - t1).toFixed(0)} ms com ${force.ticks} iterações; node ${process.version}`);
});

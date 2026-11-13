// Executa com: node --test tests/js   (Node 24+ remove os tipos do .ts.)
// 05-T9 revisão do Sênior M1/B2: o pedido de abertura que o usuário não espera mais (cancelou, pediu de novo, saiu da aba) não abre WebSocket nem
// recarrega a página, e a sessão que o SERVER criou para ele é encerrada no SERVER.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { OpenGuard, settleTicket, shouldCloseOnServer } from '../../resources/js/lib/terminal/lifecycle.ts';

const ticket = { id: 'a'.repeat(32), ticket: 'b'.repeat(64) };
const run = (guard, mine) => {
  const log = { opened: [], closed: [] };
  const followed = settleTicket(guard, mine, ticket, (d) => log.opened.push(d.id), (id) => log.closed.push(id));
  return { followed, ...log };
};

test('controle positivo: o pedido que continua válido abre o canal e não encerra nada no SERVER', () => {
  const guard = new OpenGuard();
  const result = run(guard, guard.begin());
  assert.deepEqual([result.followed, result.opened, result.closed], [true, [ticket.id], []]);
});

test('desmontar durante o POST do ticket: não abre o canal e encerra a sessão no SERVER (M1)', () => {
  const guard = new OpenGuard();
  const mine = guard.begin();
  guard.dispose(); // onBeforeUnmount
  const result = run(guard, mine);
  assert.deepEqual([result.followed, result.opened, result.closed], [false, [], [ticket.id]]);
});

test('cancelar durante o POST: não abre o canal e encerra a sessão no SERVER', () => {
  const guard = new OpenGuard();
  const mine = guard.begin();
  guard.invalidate();
  const result = run(guard, mine);
  assert.deepEqual([result.opened, result.closed], [[], [ticket.id]]);
});

test('um pedido novo invalida o anterior (só o último abre), e a guarda desmontada nunca volta a valer', () => {
  const guard = new OpenGuard();
  const first = guard.begin();
  const second = guard.begin();
  assert.equal(run(guard, first).followed, false);
  assert.equal(run(guard, second).followed, true);
  guard.dispose();
  assert.equal(guard.gone, true);
  assert.equal(guard.current(guard.begin()), false, 'depois de desmontar, nem um pedido novo vale');
});

test('cancelar antes de `opening` encerra a sessão pending pelo SERVER; depois de `opening` o quadro close já basta (B2)', () => {
  assert.equal(shouldCloseOnServer('connecting'), true);
  for (const phase of ['opening', 'ready', 'ended', undefined]) assert.equal(shouldCloseOnServer(phase), false, String(phase));
});

test('o componente usa a guarda: desmonta com dispose, não cria canal fora dela e não recarrega a página depois de desmontado', () => {
  const source = readFileSync(new URL('../../resources/js/Components/Assets/AssetTerminalTab.vue', import.meta.url), 'utf8');
  assert.match(source, /onBeforeUnmount\(\(\) => \{[^}]*guard\.dispose\(\)/s);
  assert.match(source, /settleTicket\(guard, mine,/);
  assert.match(source, /if \(!guard\.gone\) router\.reload/);
  assert.doesNotMatch(source, /unmounting/);
  assert.match(source, /shouldCloseOnServer\(/);
});

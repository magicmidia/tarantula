// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts.)
// 04-T14: Alertas, sino, logs do AGENT, agendas e polling. Só a lógica de apresentação que as telas usam para decidir (o SERVER decide cada
// regra de verdade): estes testes quebram se a tela passar a oferecer o que o papel não pode, a esconder uma falha, a pedir demais ao SERVER
// (polling em aba oculta, requisições empilhadas) ou a mostrar segredo.
import assert from 'node:assert/strict';
import test from 'node:test';
import { actionsFor, ago, countFor, isSilenced, settingChanges, silenceCeilingHours, silenceOptionsFor, subjectText, typeLabel, unavailableText } from '../../resources/js/lib/alerts.ts';
import { lineText, mergeLines, MAX_LINES, pollQuery } from '../../resources/js/lib/agentLogs.ts';
import { badgeText, bellHref, channelDraft, errorText, ruleDraft } from '../../resources/js/lib/notifications.ts';
import { IDLE_AFTER_MS, nextDelay, startPolling, STALE_AFTER } from '../../resources/js/lib/polling.ts';
import { cadenceText, cancellable, durationText, scheduleActions, scopeText, targetText } from '../../resources/js/lib/schedules.ts';

// ------------------------------------------------------------------ polling

test('uma resposta boa volta ao intervalo base e zera as falhas; falha recua e nunca encurta o Retry-After', () => {
  assert.deepEqual(nextDelay(2000, { ok: true }, 5), { delayMs: 2000, failures: 0, stale: false });
  const first = nextDelay(2000, { ok: false }, 0);
  assert.equal(first.failures, 1);
  assert.ok(first.delayMs > 2000, 'recuo depois da falha');
  assert.ok(nextDelay(2000, { ok: false }, 4).delayMs <= 60_000, 'teto do recuo');
  assert.equal(nextDelay(2000, { ok: false, retryAfter: 30 }, 0).delayMs, 30_000);
  assert.equal(nextDelay(30_000, { ok: false, retryAfter: 1 }, 0).delayMs, 60_000, 'Retry-After menor que o recuo não o encurta');
});

test('"desatualizado" só depois de 3 falhas seguidas', () => {
  let failures = 0;
  const seen = [];
  for (let i = 0; i < STALE_AFTER; i++) { const next = nextDelay(30_000, { ok: false }, failures); failures = next.failures; seen.push(next.stale); }
  assert.deepEqual(seen, [false, false, true]);
  assert.equal(nextDelay(30_000, { ok: true }, failures).stale, false);
});

function fakeEnv(hidden = false) {
  const timers = [];
  const listeners = [];
  const activity = [];
  const env = {
    hidden,
    clock: 0,
    now: () => env.clock,
    onActivity: (listener) => { activity.push(listener); return () => activity.splice(activity.indexOf(listener), 1); },
    interact: () => activity.slice().forEach((l) => l()),
    activityListeners: activity,
    isHidden: () => env.hidden,
    onVisibility: (listener) => { listeners.push(listener); return () => listeners.splice(listeners.indexOf(listener), 1); },
    setTimer: (callback, ms) => { const timer = { callback, ms, cancelled: false }; timers.push(timer); return timer; },
    clearTimer: (timer) => { timer.cancelled = true; },
    live: () => timers.filter((t) => !t.cancelled),
    fire: async () => { const timer = env.live()[0]; timer.cancelled = true; timer.callback(); await new Promise((r) => setImmediate(r)); },
    toggle: (value) => { env.hidden = value; listeners.slice().forEach((l) => l()); },
    listeners,
  };
  return env;
}

test('com a aba oculta o polling não consulta nem agenda; ao voltar, consulta de imediato', async () => {
  const env = fakeEnv(true);
  let calls = 0;
  const stop = startPolling({ baseMs: 2000, env, tick: async () => { calls++; return { ok: true }; } });
  await new Promise((r) => setImmediate(r));
  assert.equal(calls, 0);
  assert.equal(env.live().length, 0, 'nenhum temporizador com a aba oculta');
  env.toggle(false);
  await new Promise((r) => setImmediate(r));
  assert.equal(calls, 1, 'consulta ao voltar');
  assert.equal(env.live().length, 1);
  assert.equal(env.live()[0].ms, 2000);
  stop();
});

test('esconder a aba cancela o próximo ciclo e parar remove o ouvinte', async () => {
  const env = fakeEnv(false);
  let calls = 0;
  const stop = startPolling({ baseMs: 2000, env, tick: async () => { calls++; return { ok: true }; } });
  await new Promise((r) => setImmediate(r));
  assert.equal(env.live().length, 1);
  env.toggle(true);
  assert.equal(env.live().length, 0, 'aba oculta cancela o temporizador');
  await env.toggle(false);
  await new Promise((r) => setImmediate(r));
  assert.equal(calls, 2);
  stop();
  assert.equal(env.live().length, 0);
  assert.equal(env.listeners.length, 0, 'parar remove o ouvinte de visibilidade');
});

test('sem interação há 10 min o polling para de consultar (a sessão não é mantida viva) e volta ao interagir', async () => {
  const env = fakeEnv(false);
  let calls = 0;
  const stop = startPolling({ baseMs: 30_000, env, tick: async () => { calls++; return { ok: true }; } });
  await new Promise((r) => setImmediate(r));
  assert.equal(calls, 1);
  // Controle positivo: com interação a cada 5 min, segue consultando bem depois dos 10 min.
  for (let i = 0; i < 4; i++) { env.clock += 5 * 60_000; env.interact(); await env.fire(); }
  assert.equal(calls, 5, 'quem interage continua sendo atualizado');
  // Sem nenhuma interação: o ciclo que vence os 10 min não consulta e não agenda mais nada.
  env.clock += IDLE_AFTER_MS - 1;
  await env.fire();
  assert.equal(calls, 6, 'um instante antes do limite ainda consulta');
  env.clock += 1;
  await env.fire();
  assert.equal(calls, 6, 'no limite de inatividade não consulta');
  assert.equal(env.live().length, 0, 'e não deixa temporizador pendente');
  env.interact();
  await new Promise((r) => setImmediate(r));
  assert.equal(calls, 7, 'ao interagir consulta de imediato');
  assert.equal(env.live().length, 1, 'e volta a agendar');
  stop();
  assert.equal(env.activityListeners.length, 0, 'parar remove os ouvintes de interação');
});

test('a próxima consulta só é agendada depois da resposta (nada empilha) e falhas seguidas recuam e avisam', async () => {
  const env = fakeEnv(false);
  let release;
  let calls = 0;
  const states = [];
  const pending = () => new Promise((resolve) => { release = resolve; });
  const stop = startPolling({ baseMs: 1000, env, onState: (s) => states.push(s), tick: () => { calls++; return pending(); } });
  await new Promise((r) => setImmediate(r));
  assert.equal(calls, 1);
  assert.equal(env.live().length, 0, 'enquanto a resposta não vem, nenhum temporizador');
  env.toggle(true); env.toggle(false); // voltar à aba com a consulta em voo não dispara outra
  await new Promise((r) => setImmediate(r));
  assert.equal(calls, 1, 'sem requisição em voo duplicada');
  release({ ok: false });
  await new Promise((r) => setImmediate(r));
  assert.equal(env.live().length, 1);
  assert.ok(env.live()[0].ms > 1000, 'recuo depois da falha');
  for (let i = 0; i < 2; i++) { const done = env.fire(); await new Promise((r) => setImmediate(r)); release({ ok: false }); await done; await new Promise((r) => setImmediate(r)); }
  assert.deepEqual(states.map((s) => s.stale), [false, false, true]);
  stop();
});

// ------------------------------------------------------------------ alertas

test('o teto do silêncio oferecido segue o papel: operador até 7 dias, administrador até 30', () => {
  assert.equal(silenceCeilingHours({ admin: false }), 168);
  assert.equal(silenceCeilingHours({ admin: true }), 720);
  assert.equal(Math.max(...silenceOptionsFor({ admin: false }).map((o) => o.hours)), 168);
  assert.equal(Math.max(...silenceOptionsFor({ admin: true }).map((o) => o.hours)), 720);
  assert.ok(silenceOptionsFor({ admin: false }).every((o) => o.hours <= 168));
});

test('os botões de um alerta seguem papel e estado: leitor nada, reconhecer só aberto, resolver só manual e vivo', () => {
  const open = { state: 'open', resolution_mode: 'auto' };
  assert.deepEqual(actionsFor(open, { operate: false }), { acknowledge: false, silence: false, resolve: false });
  assert.deepEqual(actionsFor(open, { operate: true }), { acknowledge: true, silence: true, resolve: false });
  assert.deepEqual(actionsFor({ state: 'acknowledged', resolution_mode: 'manual' }, { operate: true }), { acknowledge: false, silence: true, resolve: true });
  assert.deepEqual(actionsFor({ state: 'resolved', resolution_mode: 'manual' }, { operate: true }), { acknowledge: false, silence: false, resolve: false });
});

test('silenciado só enquanto vale e nunca um alerta resolvido', () => {
  assert.equal(isSilenced({ state: 'open', silenced_until_unix_seconds: 200 }, 100), true);
  assert.equal(isSilenced({ state: 'open', silenced_until_unix_seconds: 100 }, 100), false);
  assert.equal(isSilenced({ state: 'open', silenced_until_unix_seconds: null }, 100), false);
  assert.equal(isSilenced({ state: 'resolved', silenced_until_unix_seconds: 200 }, 100), false);
});

test('rótulos: tipo desconhecido aparece como veio e o motivo indisponível nunca some', () => {
  assert.equal(typeLabel('agent_offline'), 'AGENT sem sessão');
  assert.equal(typeLabel('tipo_novo'), 'tipo_novo');
  for (const code of ['agent_disk_full', 'agent_disk_low', 'automation_skipped', 'change_organization_suspended']) assert.notEqual(typeLabel(code), code);
  assert.match(unavailableText('agent_does_not_report_storage'), /espaço em disco/);
  assert.match(unavailableText('motivo_novo'), /motivo_novo/);
  assert.equal(subjectText({ kind: 'asset', id: 'a1', hostname: 'core-sw-01' }), 'core-sw-01');
  assert.equal(subjectText({ kind: 'agent', id: 'ab12', hostname: null }), 'ab12');
  assert.match(ago(100, 160), /há 1 min/);
  assert.match(ago(200, 100), /em 1 min/);
});

const SETTINGS = [
  { type: 'agent_offline', enabled: true, never_disabled: false, unit: 'minutes', threshold: 15, default_threshold: 15, availability: 'available' },
  { type: 'collection_failing', enabled: true, never_disabled: false, unit: 'failures', threshold: 5, default_threshold: 3, availability: 'available' },
  { type: 'host_key_changed', enabled: true, never_disabled: true, unit: null, threshold: null, default_threshold: null, availability: 'available' },
  { type: 'agent_disk_full', enabled: true, never_disabled: false, unit: null, threshold: null, default_threshold: null, availability: 'unavailable' },
];
const draftOf = (over = {}) => Object.fromEntries(SETTINGS.map((s) => [s.type, { enabled: s.enabled, threshold: s.threshold === null ? '' : String(s.threshold), ...(over[s.type] ?? {}) }]));

test('só o que mudou vai ao SERVER; limiar igual ao padrão volta a null; ★ e tipo sem fonte nunca são enviados', () => {
  assert.deepEqual(settingChanges(SETTINGS, draftOf()), [], 'sem mudança, nada enviado');
  assert.deepEqual(settingChanges(SETTINGS, draftOf({ agent_offline: { threshold: '30' } })), [{ type: 'agent_offline', threshold: 30 }]);
  assert.deepEqual(settingChanges(SETTINGS, draftOf({ collection_failing: { threshold: '3' } })), [{ type: 'collection_failing', threshold: null }]);
  assert.deepEqual(settingChanges(SETTINGS, draftOf({ collection_failing: { threshold: '' } })), [{ type: 'collection_failing', threshold: null }], 'em branco = padrão');
  assert.deepEqual(settingChanges(SETTINGS, draftOf({ agent_offline: { enabled: false } })), [{ type: 'agent_offline', enabled: false }]);
  // Tipo de segurança (★) desligado no rascunho e tipo sem fonte: ignorados (o SERVER recusaria / nada levanta).
  assert.deepEqual(settingChanges(SETTINGS, draftOf({ host_key_changed: { enabled: false }, agent_disk_full: { enabled: false } })), []);
});

// ------------------------------------------------------------------ sino e notificações

test('o selo do sino só mostra o que o SERVER contou e limita a 99+', () => {
  assert.equal(badgeText(null), null);
  assert.equal(badgeText(0), null);
  assert.equal(badgeText(7), '7');
  assert.equal(badgeText(100), '99+');
});

test('abrir uma notificação leva ao alerta; a de entrega morta, às entregas; sem alvo, a nada', () => {
  assert.equal(bellHref('org 1', { alert_id: 'al-1', kind: 'alert.opened' }), '/organizations/org%201/alerts/al-1');
  assert.equal(bellHref('o', { alert_id: null, kind: 'notification.dead_letter' }), '/organizations/o/settings/notifications?state=dead');
  assert.equal(bellHref('o', { alert_id: null, kind: 'alert.resolved' }), null);
});

test('o rascunho de um canal só conhece o host do webhook: o caminho (segredo do Slack) e a chave nunca entram', () => {
  const draft = channelDraft({ id: 'c', name: 'plantão', enabled: true, kind: 'webhook', revision: 4, webhook: { host: 'hooks.example.net', format: 'slack_text', credential_profile_id: 'cred-n' }, email: null });
  assert.equal(draft.url, '', 'editar não pré-preenche o endereço: um host sem caminho trocaria a URL inteira do SERVER');
  assert.equal(draft.revision, 4);
  assert.equal(JSON.stringify(draft).includes('xoxb'), false);
  assert.deepEqual(Object.keys(draft).sort(), ['credential_profile_id', 'enabled', 'format', 'kind', 'name', 'revision', 'subject_prefix', 'to', 'url']);
  const mail = channelDraft({ id: 'c', name: 'm', enabled: false, kind: 'email', revision: 1, webhook: null, email: { to: ['a@x.net', 'b@x.net'], subject_prefix: '[T]' } });
  assert.equal(mail.to, 'a@x.net\nb@x.net');
  assert.equal(channelDraft(null).kind, 'email');
  assert.equal(channelDraft(null).revision, 1);
});

test('o rascunho de uma regra copia as listas (editar não muda a lista da tela) e entende "todos"', () => {
  const rule = { id: 'r', name: 'n', channel_ids: ['a'], alert_types: ['agent_offline'], min_severity: 'critical', mode: 'immediate', enabled: true, revision: 2 };
  const draft = ruleDraft(rule);
  draft.channel_ids.push('b'); draft.alert_types.push('x');
  assert.deepEqual(rule.channel_ids, ['a']);
  assert.deepEqual(rule.alert_types, ['agent_offline']);
  assert.equal(draft.all_types, false);
  assert.equal(ruleDraft({ ...rule, alert_types: 'all' }).all_types, true);
  assert.equal(ruleDraft(null).all_types, true);
  assert.match(errorText('remote_unreachable'), /inalcançável/);
  assert.equal(errorText('codigo_novo'), 'codigo_novo');
  assert.equal(errorText(null), '');
});

// ------------------------------------------------------------------ logs

const entry = (id, over = {}) => ({ id, received_at_unix_seconds: 1, observed_at_unix_seconds: null, level: 'info', component: 'collector', code: 'ok', fields: {}, ...over });

test('o "ao vivo" não duplica entradas nem cresce sem limite', () => {
  const first = mergeLines([entry('a'), entry('b')], [entry('b'), entry('c')]);
  assert.deepEqual(first.lines.map((e) => e.id), ['a', 'b', 'c']);
  assert.equal(first.trimmed, 0);
  const many = Array.from({ length: MAX_LINES }, (_, i) => entry(`m${i}`));
  const capped = mergeLines(many, [entry('x1'), entry('x2')]);
  assert.equal(capped.lines.length, MAX_LINES);
  assert.equal(capped.trimmed, 2);
  assert.equal(capped.lines.at(-1).id, 'x2');
  assert.equal(capped.lines[0].id, 'm2', 'saem as mais antigas');
});

test('a consulta do polling continua da posição do SERVER e só usa "desde" sem ela', () => {
  const filters = { level: 'error', component: null, code: null, period: '1h' };
  const withCursor = new URLSearchParams(pollQuery(filters, 'cur-9', 1777000000));
  assert.equal(withCursor.get('after'), 'cur-9');
  assert.equal(withCursor.has('since'), false, 'com posição nunca recomeça do início do log');
  assert.equal(withCursor.get('level'), 'error');
  const without = new URLSearchParams(pollQuery(filters, null, 1777000000));
  assert.equal(without.get('since'), '1777000000');
  assert.equal(without.has('after'), false);
});

test('a linha do log é texto: componente, código e campos curtos', () => {
  assert.equal(lineText({ component: 'collector', code: 'collect_failed', fields: { asset: 'as-1', n: '3' } }), 'Coletor · collect_failed asset=as-1 n=3');
  assert.equal(lineText({ component: 'novo', code: 'x', fields: {} }), 'novo · x');
  assert.equal(lineText({ component: 'vault', code: '<img src=x onerror=1>', fields: {} }), 'Cofre · <img src=x onerror=1>', 'devolvido como texto; a tela o interpola sem HTML');
});

// ------------------------------------------------------------------ agendas

test('o que a linha de uma agenda oferece: leitor nada; gerida pela política só pausa; status legado é só leitura; removida nada', () => {
  const base = { kind: 'config', state: 'active', managed_by: 'schedules', revision: 3 };
  assert.deepEqual(scheduleActions(base, false), { pause: false, resume: false, run: false, edit: false, remove: false, history: true, readonly: false });
  assert.deepEqual(scheduleActions(base, true), { pause: true, resume: false, run: true, edit: true, remove: true, history: true, readonly: false });
  assert.equal(scheduleActions({ ...base, state: 'paused' }, true).resume, true);
  assert.equal(scheduleActions({ ...base, state: 'paused' }, true).run, false);
  const policy = scheduleActions({ ...base, kind: 'policy_evaluation', managed_by: 'policy' }, true);
  assert.equal(policy.pause, true);
  assert.equal(policy.remove, false, 'editar/remover a gerida pela política dá 409: nem se oferece');
  assert.equal(policy.run, true, 'avaliar agora é permitido');
  const legacy = scheduleActions({ kind: 'status', state: 'active', managed_by: 'status_schedules', revision: null }, true);
  assert.deepEqual([legacy.pause, legacy.resume, legacy.run, legacy.remove, legacy.history, legacy.readonly], [false, false, false, false, false, true]);
  assert.deepEqual(scheduleActions({ ...base, state: 'removed' }, true), { pause: false, resume: false, run: false, edit: false, remove: false, history: true, readonly: false });
});

test('só se cancela uma execução que ainda não terminou', () => {
  assert.equal(cancellable({ state: 'running', finished_at_unix_seconds: null }), true);
  assert.equal(cancellable({ state: 'pending', finished_at_unix_seconds: null }), true);
  assert.equal(cancellable({ state: 'running', finished_at_unix_seconds: 5 }), false);
  assert.equal(cancellable({ state: 'completed', finished_at_unix_seconds: null }), false);
  assert.equal(cancellable({ state: 'cancel_requested', finished_at_unix_seconds: null }), false, 'já foi pedido');
});

test('texto da cadência, do alvo e do escopo vem do que o SERVER devolveu, sem inventar', () => {
  assert.equal(cadenceText({ type: 'cron', expression: '0 2 * * *', time_zone: 'UTC' }), 'cron 0 2 * * * (UTC)');
  assert.equal(cadenceText({ type: 'interval', seconds: 3600 }), 'a cada 1 h');
  assert.equal(cadenceText(null), '—');
  assert.equal(targetText({ kind: 'policy_evaluation', target: { policy_id: null } }), 'todas as políticas ativas');
  assert.equal(targetText({ kind: 'config', target: { asset_id: 'as-1' } }, { 'as-1': 'core-sw' }), 'dispositivo core-sw');
  assert.equal(targetText({ kind: 'facts', target: { filter: { site_id: 's1', tag: null, model: 'X' } } }), 'filtro: site s1, modelo X');
  assert.equal(scopeText({ kind: 'sites', values: ['a', 'b'] }), 'Sites: a, b');
  assert.equal(scopeText({ kind: 'all' }), 'Todos os dispositivos');
  assert.equal(durationText(120), '2 h');
  assert.equal(durationText(90), '90 min');
});

test('o contador de uma aba e de uma severidade é do estado dela: resolvidos nunca somam nos abertos e sem dado não é zero', () => {
  const counts = { open: { critical: 2, medium: 1, low: 0, total: 3 }, acknowledged: { critical: 0, medium: 1, low: 0, total: 1 }, resolved: { critical: 5, medium: 0, low: 0, total: 5 }, silenced: 1 };
  assert.equal(countFor(counts, 'open', null), 3);
  assert.equal(countFor(counts, 'open', 'critical'), 2, 'os 5 críticos resolvidos não entram');
  assert.equal(countFor(counts, 'resolved', 'critical'), 5);
  assert.equal(countFor(null, 'open', null), null, 'falha de leitura nunca vira 0');
});

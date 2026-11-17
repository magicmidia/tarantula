// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts.)
// V4 (03-T21): credenciais, retenção e Visão geral operacional. Só a lógica de apresentação que as telas usam para decidir
// (o SERVER decide cada regra de verdade; estes testes quebram se a tela passar a decidir errado).
import assert from 'node:assert/strict';
import test from 'node:test';
import { CREDENTIAL_TYPES, EXPIRING_SOON_SECONDS, expiryBadge, localInputToUnix, missingSecret, nextPriority, secretPayload, summarizeExpiry, unixToLocalInput } from '../../resources/js/lib/credentials.ts';
import { criterion, draftChanged, formatBytes, policyBody, policySentence, tightens } from '../../resources/js/lib/retention.ts';
import { agentCounts, agentPill, attentionItems, bucketTotal, hourlyBuckets, jobsWindow, storagePill, sumCounts, withinWindow } from '../../resources/js/lib/overview.ts';

const NOW = 1_800_000_000;

// ---------------------------------------------------------------- credenciais

test('o segredo enviado leva só os membros do tipo que foram preenchidos', () => {
  assert.deepEqual(secretPayload('ssh_password', { password: 'a b', private_key: 'sobra' }), { password: 'a b' });
  assert.deepEqual(secretPayload('ssh_key', { private_key: 'K', passphrase: '' }), { private_key: 'K' });
  assert.deepEqual(secretPayload('snmp_v3', {}), {});
  // Espaços nas pontas fazem parte do segredo: nada é aparado.
  assert.equal(secretPayload('https_token', { token: ' t ' }).token, ' t ');
});

test('a senha de elevação em branco não entra no envio e a dica da rotação diz que o valor atual fica', () => {
  assert.deepEqual(secretPayload('ssh_password', { password: 'p', enable_secret: '' }), { password: 'p' });
  assert.deepEqual(secretPayload('ssh_password', { password: 'p', enable_secret: 'en' }), { password: 'p', enable_secret: 'en' });
  const enable = CREDENTIAL_TYPES.ssh_password.secret.find((field) => field.key === 'enable_secret');
  assert.match(enable.rotateHint, /mantém/);
});

test('membros obrigatórios em branco são apontados; SNMP v3 aceita sem senhas mas não privacidade sozinha', () => {
  assert.deepEqual(missingSecret('ssh_password', {}), ['Senha']);
  assert.deepEqual(missingSecret('ssh_key', { passphrase: 'x' }), ['Chave privada']);
  assert.deepEqual(missingSecret('snmp_v3', {}), []);
  assert.deepEqual(missingSecret('snmp_v3', { auth_password: 'a', priv_password: 'p' }), []);
  assert.equal(missingSecret('snmp_v3', { priv_password: 'p' }).length, 1);
});

test('cada tipo diz se o identificador é obrigatório, opcional ou não existe, como a API', () => {
  const rule = (type) => CREDENTIAL_TYPES[type].username;
  assert.deepEqual(['ssh_password', 'ssh_key', 'snmp_v3', 'https_basic'].map(rule), ['required', 'required', 'required', 'required']);
  assert.equal(rule('telnet_password'), 'optional');
  assert.deepEqual(['snmp_v2c', 'https_token'].map(rule), ['absent', 'absent']);
});

test('a validade: expirada pelo SERVER, vence em até 7 dias, ativa, sem expiração', () => {
  assert.deepEqual(expiryBadge({ state: 'expired', expires_at_unix_seconds: NOW - 5 }, NOW), { label: 'Expirada', tone: 'err' });
  assert.equal(expiryBadge({ state: 'active', expires_at_unix_seconds: null }, NOW).label, 'Sem expiração');
  assert.deepEqual(expiryBadge({ state: 'active', expires_at_unix_seconds: NOW + 3 * 86400 }, NOW), { label: 'Vence em 3 d', tone: 'warn' });
  assert.equal(expiryBadge({ state: 'active', expires_at_unix_seconds: NOW + 600 }, NOW).label, 'Vence hoje');
  assert.equal(expiryBadge({ state: 'active', expires_at_unix_seconds: NOW + EXPIRING_SOON_SECONDS }, NOW).tone, 'warn');
  assert.equal(expiryBadge({ state: 'active', expires_at_unix_seconds: NOW + EXPIRING_SOON_SECONDS + 1 }, NOW).tone, 'ok');
});

test('o resumo conta expiradas e a vencer sem contar duas vezes', () => {
  const list = [
    { state: 'expired', expires_at_unix_seconds: NOW - 1 },
    { state: 'active', expires_at_unix_seconds: NOW + 86400 },
    { state: 'active', expires_at_unix_seconds: NOW + 30 * 86400 },
    { state: 'active', expires_at_unix_seconds: null },
  ];
  assert.deepEqual(summarizeExpiry(list, NOW), { expired: 1, soon: 1 });
});

test('o campo de data volta ao mesmo instante e vazio ou inválido significa sem expiração', () => {
  const seconds = Math.floor(new Date(2031, 4, 17, 13, 45).getTime() / 1000);
  assert.equal(unixToLocalInput(seconds), '2031-05-17T13:45');
  assert.equal(localInputToUnix('2031-05-17T13:45'), seconds);
  assert.equal(localInputToUnix(''), null);
  assert.equal(localInputToUnix('17/05/2031'), null);
  assert.equal(unixToLocalInput(null), '');
});

test('a próxima prioridade sobe até 100 e não passa', () => {
  assert.equal(nextPriority([]), 1);
  assert.equal(nextPriority([{ priority: 1 }, { priority: 4 }]), 5);
  assert.equal(nextPriority([{ priority: 100 }]), 100);
});

// ---------------------------------------------------------------- retenção

test('os critérios aceitam só inteiros positivos; o resto é "sem critério" e o SERVER confere as faixas', () => {
  assert.equal(criterion(' 30 '), 30);
  assert.equal(criterion(''), null);
  assert.equal(criterion('0'), null);
  assert.equal(criterion('-3'), null);
  assert.equal(criterion('1,5'), null);
  assert.equal(criterion('abc'), null);
});

test('o corpo da política leva os três membros, critério ausente como null', () => {
  assert.deepEqual(policyBody({ enabled: true, max_age_days: '90', keep_versions: '' }), { enabled: true, max_age_days: 90, keep_versions: null });
});

const policy = (over = {}) => ({ organization_id: 'o', enabled: true, max_age_days: 90, keep_versions: 20, revision: 2, ...over });
const draft = (over = {}) => ({ enabled: true, max_age_days: '90', keep_versions: '20', ...over });

test('ligar a purga ou torná-la possivelmente mais severa exige confirmação; desligar e afrouxar, não', () => {
  const off = policy({ enabled: false, max_age_days: null, keep_versions: null, revision: 1 });
  assert.equal(tightens(off, draft({ keep_versions: '' })), true, 'ligar pela primeira vez');
  assert.equal(tightens(null, draft()), true, 'sem política gravada');
  assert.equal(tightens(policy(), draft({ enabled: false })), false, 'desligar');
  assert.equal(tightens(policy(), draft()), false, 'nada mudou');
  assert.equal(tightens(policy(), draft({ max_age_days: '30' })), true, 'idade menor');
  assert.equal(tightens(policy(), draft({ keep_versions: '5' })), true, 'menos versões mantidas');
  assert.equal(tightens(policy(), draft({ max_age_days: '180', keep_versions: '50' })), false, 'os dois mais brandos');
});

test('com idade E quantidade, soltar um critério aumenta o que sai e acrescentar um diminui', () => {
  assert.equal(tightens(policy(), draft({ keep_versions: '' })), true, 'só idade: sai tudo o que é velho, mesmo dentro da quantidade');
  assert.equal(tightens(policy(), draft({ max_age_days: '' })), true, 'só quantidade');
  assert.equal(tightens(policy({ keep_versions: null }), draft({ keep_versions: '20' })), false, 'acrescentar quantidade a uma política de idade');
  assert.equal(tightens(policy({ max_age_days: null }), draft({ max_age_days: '90' })), false, 'acrescentar idade a uma política de quantidade');
  // Mistura (um mais brando, outro mais severo): não dá para provar que sai menos, então confirma.
  assert.equal(tightens(policy(), draft({ max_age_days: '30', keep_versions: '50' })), true);
});

test('o rascunho só conta como alterado quando difere da política gravada', () => {
  assert.equal(draftChanged(policy(), draft()), false);
  assert.equal(draftChanged(policy(), draft({ keep_versions: ' 20 ' })), false);
  assert.equal(draftChanged(policy(), draft({ enabled: false })), true);
  assert.equal(draftChanged(null, { enabled: false, max_age_days: '', keep_versions: '' }), false);
});

test('a frase da política diz o que o SERVER faz e a contagem é da confirmação central', () => {
  assert.match(policySentence({ enabled: false, max_age_days: null, keep_versions: null }), /nenhuma versão é removida/);
  const on = policySentence({ enabled: true, max_age_days: 1, keep_versions: 20 });
  assert.match(on, /1 dia/);
  assert.match(on, /confirmação no SERVER/);
  assert.match(on, / e fora das 20 mais novas/);
});

test('bytes lógicos legíveis em base 1024', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(1023), '1023 B');
  assert.match(formatBytes(1536), /^1,5 KiB$/);
  assert.match(formatBytes(5 * 1024 ** 3), /^5 GiB$/);
});

// ---------------------------------------------------------------- Visão geral operacional

const counts = (over = {}) => ({ accepted: 0, dispatched: 0, running: 0, completed: 0, failed: 0, uncertain: 0, cancelled: 0, ...over });
const request = (age, over = {}) => ({ id: `r${age}`, mode: 'asset', requested_by: 'u', asset_count: 1, created_at_unix_seconds: NOW - age, counts: counts(over) });

test('a janela de 24 h exclui o que é mais velho e o que é do futuro', () => {
  const items = [request(10), request(86399), request(86400), request(-5)];
  assert.deepEqual(withinWindow(items, NOW).map((item) => item.id), ['r10', 'r86399']);
});

test('os trabalhos são somados por estado e os "abertos" não incluem os que já têm desfecho', () => {
  const items = [request(10, { completed: 3, failed: 1 }), request(20, { running: 2, accepted: 1, uncertain: 1, cancelled: 1 })];
  assert.deepEqual(sumCounts(items), counts({ completed: 3, failed: 1, running: 2, accepted: 1, uncertain: 1, cancelled: 1 }));
  const window = jobsWindow(items, NOW);
  assert.equal(window.requests, 2);
  assert.equal(window.jobs, 9);
});

test('uma barra por hora, a última termina agora, e cada trabalho entra no balde da hora do aceite', () => {
  const items = [request(30, { completed: 2 }), request(3700, { failed: 1, running: 1 }), request(23 * 3600 + 100, { uncertain: 4 })];
  const buckets = hourlyBuckets(items, NOW);
  assert.equal(buckets.length, 24);
  assert.equal(buckets[23].completed, 2);
  assert.equal(buckets[22].failed, 1);
  assert.equal(buckets[22].open, 1);
  assert.equal(buckets[0].uncertain, 4);
  assert.equal(buckets.reduce((sum, bucket) => sum + bucketTotal(bucket), 0), 8);
  assert.equal(buckets[23].start, NOW - 3600);
});

const agent = (over = {}) => ({ id: 'a', label: null, binding_status: 'active', identity_status: 'active', presence: { state: 'online', last_seen_at_unix_seconds: NOW }, reported: { version: null, platform: null, reported_at_unix_seconds: null }, storage: null, ...over });

test('AGENT com vínculo ou identidade encerrados é histórico e não entra na contagem de conectados', () => {
  const list = [agent(), agent({ presence: { state: 'offline', last_seen_at_unix_seconds: null } }), agent({ binding_status: 'revoked', presence: { state: 'offline', last_seen_at_unix_seconds: 1 } }), agent({ identity_status: 'revoked' })];
  assert.deepEqual(agentCounts(list), { active: 2, online: 1, delayed: 0, offline: 1, history: 2 });
  assert.equal(agentPill(list[2]).label, 'Vínculo revogado');
  assert.equal(agentPill(list[3]).label, 'Identidade revogada');
  assert.equal(agentPill(list[0]).tone, 'ok');
  assert.equal(agentPill(list[1]).tone, 'err');
});

test('o armazenamento do AGENT é o que ele relatou: cheio erra, baixo avisa, ok ou sem relato não aponta nada', () => {
  const storage = (level) => ({ level, free_mib: 9, collection_paused: level === 'full', reported_at_unix_seconds: NOW });
  assert.deepEqual(storagePill(storage('full')), { label: 'Armazenamento: cheio', tone: 'err' });
  assert.deepEqual(storagePill(storage('low')), { label: 'Armazenamento: baixo', tone: 'warn' });
  assert.deepEqual(storagePill(storage('ok')), { label: 'Armazenamento: ok', tone: 'ok' });
  assert.equal(storagePill(null), null, 'nunca relatou: não se inventa um estado');
  assert.equal(storagePill(storage('critical')), null, 'vocabulário desconhecido não vira rótulo');
  const op = (items) => ({ state: 'ready', jobs: null, credentials: null, retention: null, agents: { state: 'ready', truncated: false, items } });
  const keys = (items) => attentionItems(op(items), NOW, '/organizations/o').map((item) => `${item.key}:${item.tone}`);
  assert.deepEqual(keys([agent({ storage: storage('full') }), agent({ id: 'b', storage: storage('low') })]), ['agent-storage-full:err', 'agent-storage-low:warn']);
  // Controle positivo/negativo: ok, sem relato e vínculo encerrado (histórico) não geram atenção.
  assert.deepEqual(keys([agent({ storage: storage('ok') }), agent({ id: 'b' }), agent({ id: 'c', binding_status: 'revoked', storage: storage('full') })]), []);
});

test('os pontos de atenção saem só dos dados lidos, com a gravidade certa, e fonte ilegível não gera nem some', () => {
  const op = {
    state: 'ready',
    jobs: { state: 'ready', truncated: false, items: [request(60, { failed: 2, uncertain: 1 })] },
    agents: { state: 'ready', truncated: false, items: [agent({ presence: { state: 'offline', last_seen_at_unix_seconds: null } }), agent({ presence: { state: 'delayed', last_seen_at_unix_seconds: 1 } })] },
    credentials: { state: 'ready', expired: 1, soon: 2, truncated: false, first: [{ id: 'x', name: 'velha', state: 'expired', expires_at_unix_seconds: 1 }, { id: 'y', name: 'logo', state: 'active', expires_at_unix_seconds: NOW + 1 }] },
    retention: { state: 'ready', enabled: false, max_age_days: null, keep_versions: null },
  };
  const items = attentionItems(op, NOW, '/organizations/o');
  const tone = (key) => items.find((item) => item.key === key)?.tone;
  assert.equal(tone('cred-expired'), 'err');
  assert.equal(tone('cred-soon'), 'warn');
  assert.equal(tone('agent-offline'), 'err');
  assert.equal(tone('agent-delayed'), 'warn');
  assert.equal(tone('jobs-failed'), 'err');
  assert.equal(tone('jobs-uncertain'), 'warn');
  assert.equal(tone('retention-off'), 'info');
  assert.match(items.find((item) => item.key === 'cred-soon').detail, /^logo$/);
  assert.equal(items.find((item) => item.key === 'retention-off').href, '/organizations/o/retention');

  const partial = attentionItems({ ...op, jobs: { state: 'unavailable' }, credentials: { state: 'forbidden' }, agents: null, retention: { state: 'ready', enabled: true, max_age_days: 5, keep_versions: null } }, NOW, '/organizations/o');
  assert.deepEqual(partial, [], 'fonte que falhou não vira alerta nem "tudo certo" por si só');
});

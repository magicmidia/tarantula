// SERVER falso em loopback para os guardas E2E (07-T13). Ferramenta de teste; não é código de produto.
// Responde só o que a casca e as telas principais precisam para renderizar; o resto devolve lista vazia (200) e, em escrita, {} (200).
// Dados são de ensaio e nunca coincidem com o mockup. NÃO simula regra do SERVER: autorização real é do SERVER (Rust).
// Perfis por usuário de login: "admin" = administrador global; qualquer outro = leitor (sem papel global).
import http from 'node:http';
import { contaRest, state as conta } from './support/conta-fake.mjs';
import { handleUpgrade, log as terminalLog, resetLog, terminalRest } from './support/terminal-fake.mjs';

const PORT = Number(process.env.E2E_SERVER_PORT ?? 18311);
// Origem pública do proxy reverso do E2E do terminal (07-T17): o `Origin` do WebSocket tem de ser exatamente esta.
const PUBLIC_URL = process.env.E2E_PUBLIC_URL ?? `http://127.0.0.1:${process.env.E2E_PROXY_PORT ?? 18312}`;
const ORG = { id: 'org-e2e', name: 'Organização de ensaio', status: 'active', revision: 1 };
const ASSET = {
  id: 'asset-e2e', organization_id: ORG.id, hostname: 'ensaio-sw-01.invalid', display_name: 'Equipamento de ensaio', management_ip: '192.0.2.10',
  vendor: 'Fabricante de ensaio', platform: null, model: 'M-ensaio', serial_number: null, os_version: null, site: null, site_id: null, rack: null,
  tenant: null, asset_role: null, environment: null, criticality: null, status: 'active', observed_status: 'unknown', tags: [], custom_fields: {},
  revision: 1, deleted_at_unix_seconds: null,
};
const SUMMARY = {
  total: 1,
  by_status: { planned: 0, active: 1, maintenance: 0, decommissioning: 0, decommissioned: 0 },
  by_observed_status: { unknown: 1, reachable: 0, unreachable: 0, degraded: 0, auth_failed: 0, collection_failed: 0 },
  by_vendor: { top: [{ vendor: 'Fabricante de ensaio', count: 1 }], other_count: 0, unspecified_count: 0 },
};
const EMPTY = { data: [], next_cursor: null };

// Correção automática (07-T18): uma política `fix_automatically` com uma regra `auto`, a chave da organização e autorizações em estados distintos. Só dado de
// ensaio para a tela renderizar os estados; NÃO simula a regra do SERVER (papel, TOTP, teto): o leitor recebe 403 só para a tela mostrar o estado sem permissão.
const O = `/api/v1/organizations/${ORG.id}`;
const POLICY_DOC = {
  schema: 'tarantula.policy/v1', name: 'Política de ensaio', description: 'Política sintética do SERVER falso.', scope: { all: true }, mode: 'fix_automatically', frequency_seconds: 1800, default_severity: 'medium',
  rules: [
    { id: 'r1', title: 'Sem acesso legado', kind: 'lines_absent', lines: [{ text: 'legacy access on', match: 'exact' }], remediation: { action: 'disable_legacy' }, auto: true },
    { id: 'r2', title: 'Relógio sincronizado', kind: 'lines_present', lines: [{ text: 'clock sync on', match: 'exact' }] },
  ],
};
const POLICY = {
  id: 'pol-e2e', name: 'Política de ensaio', status: 'active', mode: 'fix_automatically', rule_count: 2, current_revision: 1, draft: null, created_by: 'u-admin', created_at_unix_seconds: 1_777_000_000, retired_at_unix_seconds: null, retired_by: null,
  current: { revision: 1, status: 'published', row_version: null, mode: 'fix_automatically', rule_count: 2, author_id: 'u-admin', updated_at_unix_seconds: 1_777_000_000, published_by: 'u-admin', published_at_unix_seconds: 1_777_000_100, document: POLICY_DOC },
};
const POLICY_ITEM = { id: POLICY.id, name: POLICY.name, status: 'active', mode: 'fix_automatically', rule_count: 2, current_revision: 1, has_draft: false, created_at_unix_seconds: 1_777_000_000, updated_at_unix_seconds: 1_777_000_100 };
const AUTOMATION_SETTINGS = { enabled: false, offline_write_enabled: true, max_valid_for_seconds: 86_400, row_version: 1, updated_by: null };
function automationAuthorizations() {
  const now = Math.floor(Date.now() / 1000);
  const base = { policy_id: POLICY.id, policy_name: POLICY.name, rule_id: 'r1', action: 'disable_legacy', authorized_by: 'u-admin', authorized_at_unix_seconds: now - 3_600, inactive_owner: false, allow_offline: false };
  return [
    { ...base, id: 'aut-e2e-1', revision: 2, state: 'active', scope: { kind: 'organization' }, valid_until_unix_seconds: now + 6 * 3_600, last_run: { outcome: 'skipped', code: 'cycle_blocked', change_id: null, outside_window: null, at_unix_seconds: now - 600 } },
    { ...base, id: 'aut-e2e-2', revision: 1, state: 'active', scope: { kind: 'site', site_id: 'site-e2e' }, allow_offline: true, inactive_owner: true, valid_until_unix_seconds: now + 3_600, last_run: null },
    { ...base, id: 'aut-e2e-3', revision: 3, state: 'expired', scope: { kind: 'tag', tag: 'borda' }, valid_until_unix_seconds: now - 7_200, last_run: { outcome: 'applied', code: 'applied', change_id: 'chg-e2e', outside_window: true, at_unix_seconds: now - 9_000 } },
    { ...base, id: 'aut-e2e-4', revision: 2, state: 'removed', scope: { kind: 'asset', asset_id: 'asset-e2e' }, valid_until_unix_seconds: now + 3_600, last_run: null },
  ];
}

// ROLE: o que o SERVER diria a cada perfil em `GET /organizations` (`capabilities`). Dado de ensaio escrito à mão, não a regra do SERVER: serve para a casca
// mostrar ou esconder itens de menu; o leitor continua recebendo 403 nas telas de administração.
const CAPABILITIES = {
  admin: ['asset.read', 'site.read', 'agent.read', 'agent.manage', 'credential.read', 'credential_policy.manage', 'git_export.read', 'audit.read', 'terminal_policy.manage', 'service_account.read', 'service_account.manage'],
  leitor: ['asset.read', 'site.read', 'agent.read', 'schedule.read', 'alert.read'],
};
const userFor = (token) => (token.startsWith('adm')
  ? { id: 'u-admin', username: 'admin', display_name: 'Administrador de ensaio', is_global_administrator: true, mfa_enabled: conta.mfa }
  : { id: 'u-leitor', username: 'leitor', display_name: 'Leitor de ensaio', is_global_administrator: false, mfa_enabled: false });

function route(method, path, token, body, query = new URLSearchParams()) {
  if (method === 'POST' && path === '/api/v1/auth/login') {
    const username = String(JSON.parse(body || '{}').username ?? '');
    return { token: (username === 'admin' ? 'adm' : 'lei') + 'x'.repeat(61), must_change_password: false, ...(username === 'admin' ? { mfa_enabled: conta.mfa } : {}) };
  }
  if (method === 'PUT' && path === `${O}/automation-settings`) return { ...AUTOMATION_SETTINGS, enabled: JSON.parse(body || '{}').enabled === true, row_version: 2 };
  if (method !== 'GET') return {};
  if (path === `${O}/policies`) return { data: [POLICY_ITEM], next_cursor: null };
  if (path === `${O}/policies/${POLICY.id}`) return POLICY;
  if (path === `${O}/automation-settings`) return AUTOMATION_SETTINGS;
  if (path === `${O}/automation-authorizations`) {
    const only = query.get('state');
    return { data: automationAuthorizations().filter((row) => !only || row.state === only), next_cursor: null };
  }
  if (path === '/api/v1/auth/me') return userFor(token);
  if (path === '/api/v1/instance') return { instance_name: 'Instância de ensaio', revision: 1 };
  if (path === '/api/v1/restore-hold') {
    return { state: 'held', backup_id: 'ab'.repeat(16), held_at_unix_seconds: 1_777_000_100, released_at_unix_seconds: null, released_by: null, restart_required: false,
      summary: { jobs: { completed: 2 }, changes_to_cancel: 0, outbox_pending: 1, last_receipt_at: 1_776_990_000, last_audit_at: null } };
  }
  if (path === '/api/v1/organizations') return { data: [{ ...ORG, capabilities: CAPABILITIES[token.startsWith('adm') ? 'admin' : 'leitor'] }], next_cursor: null };
  if (path === `/api/v1/organizations/${ORG.id}`) return ORG;
  if (path === `/api/v1/organizations/${ORG.id}/assets/summary`) return SUMMARY;
  if (path === `/api/v1/organizations/${ORG.id}/assets`) return { data: [ASSET], next_cursor: null };
  if (path === `/api/v1/organizations/${ORG.id}/assets/${ASSET.id}`) return ASSET;
  // Outros dispositivos de ensaio do terminal (07-T17): o mesmo cadastro com outro id e a disponibilidade própria (terminal-fake.mjs).
  const other = path.match(new RegExp(`^/api/v1/organizations/${ORG.id}/assets/(asset-(?:offline|noperm|nocred))$`));
  if (other) return { ...ASSET, id: other[1], hostname: `${other[1]}.invalid`, display_name: `Dispositivo ${other[1]}` };
  // Busca global (07-T15): responde por texto, SEM regra de permissão (o recorte por papel e por organização é do SERVER real).
  if (path === '/api/v1/search') {
    const text = (query.get('q') ?? '').toLowerCase();
    if (!text.includes('ensaio')) return EMPTY;
    const rows = [
      { type: 'asset', id: ASSET.id, title: ASSET.hostname, subtitle: ASSET.management_ip, status: 'active', organization_id: ORG.id, organization_name: ORG.name },
      { type: 'asset', id: 'asset-e2e-2', title: 'ensaio-sw-02.invalid', subtitle: null, status: 'planned', organization_id: ORG.id, organization_name: ORG.name },
      { type: 'organization', id: ORG.id, title: ORG.name, subtitle: null, status: 'active', organization_id: ORG.id, organization_name: ORG.name },
    ];
    if (token.startsWith('adm')) rows.push({ type: 'user', id: 'u-ensaio', title: 'Pessoa de ensaio', subtitle: 'pessoa.ensaio', status: 'active', organization_id: null, organization_name: null });
    return { data: rows, next_cursor: null };
  }
  // FIM-A/B/T21 (07-T18/T21): só dado de ensaio para as telas renderizarem o estado (credencial para rotacionar, AGENTs com o armazenamento que eles relataram,
  // o segundo fator obrigatório da organização). NÃO simula a regra do SERVER.
  const now = Math.floor(Date.now() / 1000);
  if (path === `${O}/credentials`) {
    return { data: [{ id: 'cred-e2e', organization_id: ORG.id, name: 'Credencial de ensaio', type: 'ssh_password', purpose: 'asset', description: null, username: 'ensaio',
      expires_at_unix_seconds: null, state: 'active', revision: 1, secret_revision: 1, created_at_unix_seconds: now - 86_400, updated_at_unix_seconds: now - 3_600 }], next_cursor: null };
  }
  if (path === `${O}/agents`) {
    const agent = (id, level, free) => ({ id, label: `AGENT ${level}`, binding_status: 'active', identity_status: 'active', presence: { state: 'online', last_seen_at_unix_seconds: now - 30 },
      reported: { version: '0.1.0', platform: 'linux-x86_64', reported_at_unix_seconds: now - 30 }, storage: { level, free_mib: free, collection_paused: level === 'full', reported_at_unix_seconds: now - 60 } });
    return { data: [agent('agent-e2e-ok', 'ok', 40_000), agent('agent-e2e-low', 'low', 300), agent('agent-e2e-full', 'full', 20)], next_cursor: null };
  }
  return EMPTY;
}

const server = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (chunk) => chunks.push(chunk));
  req.on('end', () => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const token = String(req.headers.authorization ?? '').replace(/^Bearer /, '');
    res.setHeader('content-type', 'application/json');
    // Registro do que o "equipamento" do terminal recebeu (o teste confere que só chegou o que foi digitado).
    if (url.pathname === '/__terminal-log') { if (req.method === 'DELETE') resetLog(); res.end(JSON.stringify(terminalLog)); return; }
    const terminal = terminalRest(req.method ?? 'GET', url.pathname, Buffer.concat(chunks).toString('utf8'));
    if (terminal) { res.statusCode = terminal[0]; res.end(JSON.stringify(terminal[1])); return; }
    // Só o administrador de ensaio alcança a automação; o leitor recebe 403 para a tela mostrar o estado "sem permissão" (o SERVER real decide pelo papel).
    if (/\/(automation-(settings|authorizations)|service-accounts|maintenance|restore-hold)/.test(url.pathname) && !token.startsWith('adm')) { res.statusCode = 403; res.end('{"code":"forbidden"}'); return; }
    // Prova fresca (07-T18/T21): manutenção, política de segundo fator e o fator da própria conta, com estado em memória (support/conta-fake.mjs).
    const account = contaRest(req.method ?? 'GET', url.pathname, token.startsWith('adm'), req.headers, Buffer.concat(chunks).toString('utf8'));
    if (account) { res.statusCode = account[0]; res.end(JSON.stringify(account[1])); return; }
    if (url.pathname === '/api/v1/search' && (url.searchParams.get('q') ?? '').includes('falha')) { res.statusCode = 503; res.end('{"code":"unavailable"}'); return; }
    // Varredura que estourou o tempo no SERVER real (`search_timeout`): 503 com Retry-After.
    if (url.pathname === '/api/v1/search' && (url.searchParams.get('q') ?? '').includes('ocupada')) { res.statusCode = 503; res.setHeader('retry-after', '5'); res.end('{"code":"search_timeout"}'); return; }
    res.end(JSON.stringify(route(req.method ?? 'GET', url.pathname, token, Buffer.concat(chunks).toString('utf8'), url.searchParams)));
  });
});
server.on('upgrade', (req, socket) => handleUpgrade(req, socket, PUBLIC_URL));
server.listen(PORT, '127.0.0.1');

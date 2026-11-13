// SERVER falso em loopback para os guardas E2E (07-T13). Ferramenta de teste; não é código de produto.
// Responde só o que a casca e as telas principais precisam para renderizar; o resto devolve lista vazia (200) e, em escrita, {} (200).
// Dados são de ensaio e nunca coincidem com o mockup. NÃO simula regra do SERVER: autorização real é do SERVER (Rust).
// Perfis por usuário de login: "admin" = administrador global; qualquer outro = leitor (sem papel global).
import http from 'node:http';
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

const userFor = (token) => (token.startsWith('adm')
  ? { id: 'u-admin', username: 'admin', display_name: 'Administrador de ensaio', is_global_administrator: true }
  : { id: 'u-leitor', username: 'leitor', display_name: 'Leitor de ensaio', is_global_administrator: false });

function route(method, path, token, body, query = new URLSearchParams()) {
  if (method === 'POST' && path === '/api/v1/auth/login') {
    const username = String(JSON.parse(body || '{}').username ?? '');
    return { token: (username === 'admin' ? 'adm' : 'lei') + 'x'.repeat(61), must_change_password: false };
  }
  if (method !== 'GET') return {};
  if (path === '/api/v1/auth/me') return userFor(token);
  if (path === '/api/v1/instance') return { instance_name: 'Instância de ensaio', revision: 1 };
  if (path === '/api/v1/organizations') return { data: [ORG], next_cursor: null };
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
    if (url.pathname === '/api/v1/search' && (url.searchParams.get('q') ?? '').includes('falha')) { res.statusCode = 503; res.end('{"code":"unavailable"}'); return; }
    // Varredura que estourou o tempo no SERVER real (`search_timeout`): 503 com Retry-After.
    if (url.pathname === '/api/v1/search' && (url.searchParams.get('q') ?? '').includes('ocupada')) { res.statusCode = 503; res.setHeader('retry-after', '5'); res.end('{"code":"search_timeout"}'); return; }
    res.end(JSON.stringify(route(req.method ?? 'GET', url.pathname, token, Buffer.concat(chunks).toString('utf8'), url.searchParams)));
  });
});
server.on('upgrade', (req, socket) => handleUpgrade(req, socket, PUBLIC_URL));
server.listen(PORT, '127.0.0.1');

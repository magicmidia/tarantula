// Chamadas da Topologia à própria WEB (que só repassa ao SERVER). O ETag do grafo é a revisão dele: validador de cache, nunca dado do produto.
import type { Failure } from '../compliance';
import type { TopoGraph } from './model';

export type GraphParams = { site?: string | null; focus?: string | null; depth?: number | null; includeStale: boolean; group?: 'site' | null; expand?: string | null; limit?: number | null };
export type GraphReply = { kind: 'ok'; graph: TopoGraph; etag: string | null } | { kind: 'not_modified' } | { kind: 'failure'; failure: Failure };

export const topologyBase = (organizationId: string): string => `/organizations/${encodeURIComponent(organizationId)}/topology/api`;

function xsrf(): string {
  const found = document.cookie.split('; ').find((part) => part.startsWith('XSRF-TOKEN='));
  return found ? decodeURIComponent(found.slice('XSRF-TOKEN='.length)) : '';
}

export function graphQuery(params: GraphParams): string {
  const query = new URLSearchParams();
  if (params.site) query.set('site', params.site);
  if (params.focus) { query.set('focus', params.focus); query.set('depth', String(params.depth ?? 1)); }
  if (params.includeStale) query.set('include_stale', '1');
  if (params.group) query.set('group', params.group);
  if (params.expand) query.set('expand', params.expand);
  if (params.limit) query.set('limit', String(params.limit));
  const text = query.toString();
  return text ? `?${text}` : '';
}

/** `GET graph` com `If-None-Match` quando já se tem o ETag desta consulta: 304 = nada mudou, mantém o que está na tela. */
export async function fetchGraph(organizationId: string, params: GraphParams, etag: string | null, signal?: AbortSignal): Promise<GraphReply> {
  try {
    const response = await fetch(`${topologyBase(organizationId)}/graph${graphQuery(params)}`, {
      credentials: 'same-origin', redirect: 'manual', cache: 'no-store', signal,
      headers: { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest', 'X-XSRF-TOKEN': xsrf(), ...(etag ? { 'If-None-Match': `"${etag}"` } : {}) },
    });
    if (response.status === 304) return { kind: 'not_modified' };
    if (response.status === 401 || response.type === 'opaqueredirect') { window.location.assign('/login'); return { kind: 'failure', failure: { ok: false, state: 'unauthorized' } }; }
    const json: unknown = await response.json().catch(() => null);
    const body = json as { ok?: boolean; data?: { graph: TopoGraph; etag: string | null } } | null;
    if (body?.ok === true && body.data) return { kind: 'ok', graph: body.data.graph, etag: body.data.etag };
    if (body && body.ok === false) return { kind: 'failure', failure: body as unknown as Failure };
    return { kind: 'failure', failure: { ok: false, state: 'unavailable' } };
  } catch (error) {
    if ((error as { name?: string }).name === 'AbortError') throw error;
    return { kind: 'failure', failure: { ok: false, state: 'unavailable' } };
  }
}

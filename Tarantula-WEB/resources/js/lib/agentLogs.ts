// Logs do AGENT (04-T11/T14): só apresentação. O log já vem sanitizado (código estável, componente, campos curtos); aqui ficam os rótulos,
// o texto de cada linha, a mesclagem do "ao vivo" sem duplicar nem crescer sem limite, e a URL do polling. Funções puras (teste Node).
export type LogEntry = { id: string; received_at_unix_seconds: number; observed_at_unix_seconds: number | null; level: string; component: string; code: string; fields: Record<string, string> };
export type LogCounters = { stored: number; dropped: number; rejected_batches: number; evicted: number; last_batch_at_unix_seconds: number | null };
export type LogFilters = { level: string | null; component: string | null; code: string | null; period: string };

export const MAX_LINES = 1000;
export const LEVELS = [{ key: null, label: 'Todos' }, { key: 'error', label: 'Erro' }, { key: 'warn', label: 'Aviso' }, { key: 'info', label: 'Info' }] as const;
export const COMPONENTS: Record<string, string> = {
  session: 'Sessão', collector: 'Coletor', scheduler: 'Agendador', vault: 'Cofre', storage: 'Armazenamento', time: 'Relógio', package: 'Pacote', change: 'Mudança',
};
export const PERIODS: Record<string, string> = { '1h': 'Última hora', '24h': 'Últimas 24 horas', '7d': 'Últimos 7 dias' };
export const LEVEL_LABEL: Record<string, string> = { error: 'ERRO', warn: 'AVISO', info: 'INFO' };

/** Linha legível: `componente · código campo=valor …`. Tudo vem como texto e é desenhado por interpolação. */
export function lineText(entry: Pick<LogEntry, 'component' | 'code' | 'fields'>): string {
  const fields = Object.entries(entry.fields).map(([key, value]) => `${key}=${value}`).join(' ');
  return `${COMPONENTS[entry.component] ?? entry.component} · ${entry.code}${fields ? ` ${fields}` : ''}`;
}

/** Junta o que o polling trouxe: ignora ids já vistos e guarda só as últimas `MAX_LINES` (devolve também quantas saíram do início). */
export function mergeLines(current: LogEntry[], incoming: LogEntry[], max = MAX_LINES): { lines: LogEntry[]; trimmed: number } {
  const seen = new Set(current.map((entry) => entry.id));
  const fresh = incoming.filter((entry) => !seen.has(entry.id));
  const all = current.concat(fresh);
  const trimmed = Math.max(0, all.length - max);
  return { lines: trimmed ? all.slice(trimmed) : all, trimmed };
}

/** Consulta do polling: filtros da tela + `after` (posição do SERVER) ou, sem posição, `since` = quando o "ao vivo" foi ligado. */
export function pollQuery(filters: LogFilters, cursor: string | null, sinceSeconds: number): string {
  const query = new URLSearchParams();
  if (filters.level) query.set('level', filters.level);
  if (filters.component) query.set('component', filters.component);
  if (filters.code) query.set('code', filters.code);
  if (cursor) query.set('after', cursor); else query.set('since', String(sinceSeconds));
  return query.toString();
}

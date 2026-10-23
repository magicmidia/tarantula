// Atividade (auditoria, 01R-T9/T11): só apresentação. O SERVER já redigiu `details` (lista fechada de chaves com valores
// simples) e decide quem lê; aqui ficam rótulos, formatação de valores e a conversão de datas dos filtros. Funções puras
// (o teste Node as executa). Só sintaxe apagável (Node 24 remove os tipos).
import type { Tone } from './labels';

export type AuditEvent = {
  id: string; organization_id: string | null; actor_user_id: string | null; action: string;
  outcome: string; correlation_id: string; occurred_at_unix_seconds: number; details: Record<string, unknown>;
};
export type AuditFilters = { actor_id: string; action: string; outcome: string; from_unix_seconds: string; to_unix_seconds: string };

export const OUTCOMES: Record<string, { label: string; tone: Tone }> = {
  accepted: { label: 'Aceito', tone: 'info' },
  denied: { label: 'Negado', tone: 'err' },
  completed: { label: 'Concluído', tone: 'ok' },
  failed: { label: 'Falhou', tone: 'err' },
};

export function outcomeLabel(code: string): { label: string; tone: Tone } {
  return OUTCOMES[code] ?? { label: code, tone: 'neutral' };
}

// Chaves da lista fechada de `details` (admin.openapi.yaml, AuditEvent). Chave fora da lista aparece como veio.
const DETAIL_LABELS: Record<string, string> = {
  count: 'Quantidade', total: 'Total', asset_id: 'Dispositivo', site_id: 'Site', schedule_id: 'Agenda', grant_id: 'Permissão',
  user_id: 'Conta', session_id: 'Sessão', current: 'Sessão atual', role: 'Papel', status: 'Estado', revision: 'Revisão',
  fields: 'Campos', capability: 'Capacidade', scope_kind: 'Tipo de escopo', max_seconds: 'Teto (segundos)',
  valid_from_unix_seconds: 'Válido desde', valid_until_unix_seconds: 'Válido até', expires_at_unix_seconds: 'Expira em',
  deleted_at_unix_seconds: 'Excluído em', retention_days: 'Retenção (dias)', enabled: 'Ativado', from: 'De', to: 'Para',
  is_global_administrator: 'Administrador global', password_changed: 'Senha trocada', material_revision: 'Revisão do material',
  origin: 'Origem', reason: 'Motivo', scope: 'Escopo',
};

export function formatUnix(seconds: number): string {
  return new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'medium' }).format(new Date(seconds * 1000));
}

function scalar(key: string, value: unknown, roleNames: Record<string, string>): string {
  if (value === null || value === undefined || value === '') return '—';
  if (typeof value === 'boolean') return value ? 'Sim' : 'Não';
  if (Array.isArray(value)) return value.map((item) => scalar(key, item, roleNames)).join(', ');
  if (typeof value === 'number' && key.endsWith('_unix_seconds')) return formatUnix(value);
  if (key === 'role' && typeof value === 'string') return roleNames[value] ?? value;
  return String(value);
}

/** `details` como linhas rótulo/valor, na ordem em que o SERVER as enviou. Objetos aninhados (não esperados) viram JSON. */
export function detailRows(details: Record<string, unknown> | null | undefined, roleNames: Record<string, string> = {}): { key: string; label: string; value: string }[] {
  return Object.entries(details ?? {}).map(([key, value]) => ({
    key,
    label: DETAIL_LABELS[key] ?? key,
    value: value !== null && typeof value === 'object' && !Array.isArray(value) ? JSON.stringify(value) : scalar(key, value, roleNames),
  }));
}

/** `AAAA-MM-DD` do campo de data no fuso do navegador => segundos Unix do começo daquele dia (inclusivo). */
export function dayStartUnix(date: string): number | null {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date);
  if (!match) return null;
  const start = new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
  return Number.isNaN(start.getTime()) ? null : Math.floor(start.getTime() / 1000);
}

/** O fim é exclusivo no SERVER: o dia escolhido em “até” entra inteiro, então vale o começo do dia seguinte. */
export function dayEndUnix(date: string): number | null {
  const start = dayStartUnix(date);
  if (start === null) return null;
  const next = new Date(start * 1000);
  next.setDate(next.getDate() + 1);
  return Math.floor(next.getTime() / 1000);
}

function toInput(date: Date): string {
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
}

/** Inverso de dayStartUnix para preencher o campo a partir da URL; valor que não é inteiro não volta. */
export function unixToDateInput(seconds: string, exclusiveEnd = false): string {
  if (!/^\d{1,11}$/.test(seconds)) return '';
  return toInput(new Date((Number(seconds) - (exclusiveEnd ? 1 : 0)) * 1000));
}

/** Filtros digitados => consulta da URL (nomes do SERVER). Vazio não vai; data inválida não vai. */
export function filterQuery(input: { actor_id: string; action: string; outcome: string; from: string; to: string }): Record<string, string> {
  const query: Record<string, string> = {};
  if (input.actor_id.trim()) query.actor_id = input.actor_id.trim();
  if (input.action.trim()) query.action = input.action.trim();
  if (input.outcome) query.outcome = input.outcome;
  const from = input.from ? dayStartUnix(input.from) : null;
  const to = input.to ? dayEndUnix(input.to) : null;
  if (from !== null) query.from_unix_seconds = String(from);
  if (to !== null) query.to_unix_seconds = String(to);
  return query;
}

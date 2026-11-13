// Busca global do topo (07-T15, DEC-134): só a forma da chamada, o agrupamento e o destino de cada resultado. O que a pessoa pode
// achar é decidido pelo SERVER (permissão e isolamento por organização); nada aqui filtra, ordena por conta própria ou completa.
export type SearchKind = 'asset' | 'organization' | 'user';
export type SearchRow = { type: SearchKind; id: string; title: string; subtitle: string | null; status: string; organization_id: string | null; organization_name: string | null };
export type SearchState = 'ready' | 'forbidden' | 'busy' | 'unavailable';
export type SearchReply = { state: SearchState; data: SearchRow[]; more: boolean };

export const MIN_CHARS = 2;
export const MAX_CHARS = 64;

// Ordem dos grupos na lista; dentro de cada grupo vale a ordem (relevância) que o SERVER mandou.
export const GROUPS: { kind: SearchKind; label: string }[] = [
  { kind: 'asset', label: 'Dispositivos' },
  { kind: 'organization', label: 'Organizações' },
  { kind: 'user', label: 'Usuários' },
];

/** Texto da busca como vai ao SERVER: sem espaços nas pontas; vazio quando ainda não tem o mínimo (nada é pedido). */
export function searchText(raw: string): string {
  const text = raw.trim();
  return [...text].length >= MIN_CHARS ? text : '';
}

export function searchUrl(text: string, organizationId: string | null): string {
  const query = new URLSearchParams({ q: text });
  if (organizationId) query.set('organization_id', organizationId);
  return `/search?${query.toString()}`;
}

export type Group = { kind: SearchKind; label: string; rows: { row: SearchRow; index: number }[] };

/** Agrupa por tipo mantendo a ordem do SERVER; `index` é a posição na lista plana (a que as setas percorrem). */
export function group(rows: SearchRow[]): Group[] {
  const flat = GROUPS.flatMap(({ kind }) => rows.filter((row) => row.type === kind));
  return GROUPS.map(({ kind, label }) => ({ kind, label, rows: flat.flatMap((row, index) => (row.type === kind ? [{ row, index }] : [])) })).filter((entry) => entry.rows.length > 0);
}

/** A lista plana na ordem em que aparece (grupos em ordem, itens na do SERVER). */
export function flatten(rows: SearchRow[]): SearchRow[] {
  return group(rows).flatMap((entry) => entry.rows.map((item) => item.row));
}

/** Destino de um resultado; `null` quando falta o dado para abrir (a linha fica sem ação em vez de levar a lugar errado). */
export function resultHref(row: SearchRow, globalAdministrator: boolean): string | null {
  const id = encodeURIComponent(row.id);
  if (row.type === 'organization') return `/?active_organization=${id}`;
  if (row.type === 'asset') return row.organization_id ? `/organizations/${encodeURIComponent(row.organization_id)}/assets/${id}` : null;
  if (globalAdministrator) return `/users/${id}`;
  return row.organization_id ? `/organizations/${encodeURIComponent(row.organization_id)}/members` : null;
}

/** Próximo item ativo com as setas: sem ativo, ↓ vai ao primeiro e ↑ ao último; nas pontas dá a volta. `null` se a lista é vazia. */
export function moveActive(current: number | null, delta: 1 | -1, count: number): number | null {
  if (count <= 0) return null;
  if (current === null) return delta === 1 ? 0 : count - 1;
  return (current + delta + count) % count;
}

export function kindLabel(kind: SearchKind): string {
  return GROUPS.find((entry) => entry.kind === kind)?.label ?? kind;
}

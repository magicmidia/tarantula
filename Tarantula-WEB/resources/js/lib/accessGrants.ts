// Permissões de operação (DEC-074/075, P-10): concessão com capacidade, escopo e validade obrigatória. Os tetos e
// padrões vêm do SERVER (`operator-grant-limits`); a WEB só propõe o padrão e mostra o teto. O SERVER decide.
import type { Tone } from './labels';

export type GrantScope = { kind: 'organization' | 'site' | 'tag' | 'asset'; site_id?: string; tag?: string; asset_id?: string };
export type GrantState = 'scheduled' | 'active' | 'expired' | 'revoked';
export type Grant = {
  id: string; organization_id: string; user_id: string; username: string; capability: string; scope: GrantScope;
  valid_from_unix_seconds: number; valid_until_unix_seconds: number; reason: string; granted_by: string;
  state: GrantState; revoked_at_unix_seconds: number | null; revoked_cause: 'administrator' | 'membership_changed' | 'restored' | null; revision: number;
};
export type GrantLimit = {
  capability: string; installation_max_seconds: number; organization_max_seconds: number | null;
  effective_max_seconds: number; default_seconds: number;
};
export type Named = { id: string; name: string };

export const SCOPE_KINDS: { value: GrantScope['kind']; label: string }[] = [
  { value: 'organization', label: 'Toda a organização' },
  { value: 'site', label: 'Um site' },
  { value: 'tag', label: 'Uma tag' },
  { value: 'asset', label: 'Um ativo' },
];

// Rótulo e tom do estado de uma concessão. O estado nunca depende só da cor: o selo leva texto.
export const GRANT_STATES: Record<GrantState, { label: string; tone: Tone }> = {
  scheduled: { label: 'Agendada', tone: 'info' },
  active: { label: 'Ativa', tone: 'ok' },
  expired: { label: 'Expirada', tone: 'neutral' },
  revoked: { label: 'Revogada', tone: 'neutral' },
};

export const REVOKED_CAUSES: Record<string, string> = {
  administrator: 'revogada por um administrador',
  membership_changed: 'o vínculo de operador mudou',
  restored: 'revogada na restauração de um backup',
};

/** Texto do escopo; site e ativo aparecem pelo nome quando a lista o traz, senão pelo id. */
export function scopeLabel(scope: GrantScope, sites: Named[], assets: Named[]): string {
  switch (scope.kind) {
    case 'organization': return 'Toda a organização';
    case 'site': return `Site ${sites.find((site) => site.id === scope.site_id)?.name ?? scope.site_id ?? ''}`.trim();
    case 'tag': return `Tag ${scope.tag ?? ''}`.trim();
    case 'asset': return `Ativo ${assets.find((asset) => asset.id === scope.asset_id)?.name ?? scope.asset_id ?? ''}`.trim();
    default: return String(scope.kind);
  }
}

/** Validade proposta: o padrão da capacidade, nunca acima do teto efetivo. Sem limite conhecido, sem proposta. */
export function proposedValidUntil(limit: GrantLimit | undefined, now: number): number | null {
  if (!limit) return null;
  return now + Math.min(limit.default_seconds, limit.effective_max_seconds);
}

/** Escopo sem consultar sites/ativos (lista própria, entre organizações): tag aparece pelo nome; site e ativo, pelo tipo. */
export function scopeSummary(scope: GrantScope): string {
  switch (scope.kind) {
    case 'organization': return 'Toda a organização';
    case 'site': return 'Um site da organização';
    case 'tag': return `Tag ${scope.tag ?? ''}`.trim();
    case 'asset': return 'Um ativo da organização';
    default: return String(scope.kind);
  }
}

/** Concessão que ainda pode ser ajustada ou revogada: agendada ou ativa (o resto é histórico). */
export function isChangeable(grant: Pick<Grant, 'state'>): boolean {
  return grant.state === 'scheduled' || grant.state === 'active';
}

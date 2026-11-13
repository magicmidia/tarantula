// Contas de serviço (06-T10, DEC-131). Tudo o que a tela mostra vem do SERVER; aqui ficam só tipos, rótulos de estado e a montagem das
// escolhas de escopo A PARTIR do catálogo `GET /roles` (campo `service_eligible`): nenhuma lista de capacidades vive na WEB.
import type { Permission, Role } from './accessCatalog';
import type { Tone } from './labels';

export type Page<T> = { state: 'ready' | 'forbidden' | 'unavailable'; data: T[]; nextCursor: string | null };
export type Account = {
  id: string; name: string; description: string; role: string; scopes: string[]; state: 'active' | 'dormant' | 'revoked';
  owner: { id: string; username: string | null }; active_tokens: number; revision: number;
  created_at_unix_seconds: number; updated_at_unix_seconds: number; revoked_at_unix_seconds: number | null;
};
export type ServiceToken = {
  id: string; service_account_id: string; hint: string; label: string; state: 'active' | 'expired' | 'revoked';
  created_at_unix_seconds: number; expires_at_unix_seconds: number; last_used_at_unix_seconds: number | null; revoked_at_unix_seconds: number | null;
};
export type Selected = { state: 'ready' | 'forbidden' | 'missing' | 'unavailable'; account: Account | null; tokens: Page<ServiceToken> };
export type ScopePermission = Permission & { service_eligible?: boolean };

/** Papéis que uma conta aceita: o enum de `ServiceAccountInput.role` do OpenAPI (o nome mostrado vem do catálogo). */
export const ACCOUNT_ROLES = ['reader', 'operator'] as const;

/** Escopos que um token pode ter para o papel da conta: as permissões `service_eligible` desse papel no catálogo do SERVER. */
export function eligibleScopes(roles: Role[], accountRole: string): ScopePermission[] {
  const role = roles.find((candidate) => candidate.id === accountRole);
  return ((role?.permissions ?? []) as ScopePermission[]).filter((permission) => permission.service_eligible === true);
}

/** Escopos do papel que o Leitor já teria e os que só o Operador acrescenta (para agrupar as caixas de seleção). */
export function scopeGroups(roles: Role[], accountRole: string): { base: ScopePermission[]; extra: ScopePermission[] } {
  const base = eligibleScopes(roles, ACCOUNT_ROLES[0]);
  const known = new Set(base.map((permission) => permission.id));
  const own = eligibleScopes(roles, accountRole);
  return { base: own.filter((permission) => known.has(permission.id)), extra: own.filter((permission) => !known.has(permission.id)) };
}

export const ACCOUNT_STATE: Record<Account['state'], { label: string; tone: Tone }> = {
  active: { label: 'Ativa', tone: 'ok' },
  dormant: { label: 'Sem dono ativo', tone: 'warn' },
  revoked: { label: 'Revogada', tone: 'neutral' },
};

export const TOKEN_STATE: Record<ServiceToken['state'], { label: string; tone: Tone }> = {
  active: { label: 'Ativo', tone: 'ok' },
  expired: { label: 'Expirado', tone: 'warn' },
  revoked: { label: 'Revogado', tone: 'neutral' },
};

/** Validade pedida em dias inteiros, em segundos (a faixa aceita é política do SERVER); vazio = o SERVER aplica o padrão dele. */
export function daysToSeconds(days: string): number | null {
  const count = Number(days);
  return days.trim() !== '' && Number.isInteger(count) && count > 0 ? count * 86_400 : null;
}

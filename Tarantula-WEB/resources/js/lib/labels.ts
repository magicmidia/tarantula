// Rótulos e tons de estado compartilhados pelas telas. O estado nunca depende só da cor: todo selo leva texto.
export type Tone = 'ok' | 'warn' | 'err' | 'info' | 'acc' | 'neutral';
type Label = { label: string; tone: Tone };

export const ASSET_ADMIN_STATUS: Record<string, Label> = {
  planned: { label: 'Planejado', tone: 'neutral' },
  active: { label: 'Ativo', tone: 'ok' },
  maintenance: { label: 'Em manutenção', tone: 'warn' },
  decommissioning: { label: 'Em descomissionamento', tone: 'warn' },
  decommissioned: { label: 'Descomissionado', tone: 'neutral' },
};

export const ASSET_OBSERVED_STATUS: Record<string, Label> = {
  unknown: { label: 'Desconhecido', tone: 'neutral' },
  reachable: { label: 'Alcançável', tone: 'ok' },
  unreachable: { label: 'Inalcançável', tone: 'err' },
  degraded: { label: 'Degradado', tone: 'warn' },
  auth_failed: { label: 'Falha de autenticação', tone: 'err' },
  collection_failed: { label: 'Falha de coleta', tone: 'err' },
};

export function statusLabel(map: Record<string, Label>, code: string): Label {
  return map[code] ?? { label: code, tone: 'neutral' };
}

export type LocalRole = 'organization_administrator' | 'operator' | 'reader';
export const LOCAL_ROLES: { value: LocalRole; label: string }[] = [
  { value: 'reader', label: 'Leitor' },
  { value: 'operator', label: 'Operador' },
  { value: 'organization_administrator', label: 'Administrador da organização' },
];

export function roleLabel(role: string): string {
  return LOCAL_ROLES.find((item) => item.value === role)?.label ?? role;
}

// Iniciais como no mockup: primeiras letras das palavras (separadas por espaço ou hífen), no máximo duas.
export function initials(name: string): string {
  const letters = name.split(/[\s-]+/).filter(Boolean).map((word) => word[0]).join('').slice(0, 2).toUpperCase();
  return letters || '?';
}

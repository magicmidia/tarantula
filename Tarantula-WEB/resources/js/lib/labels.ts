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

// W1: a lista de papéis saiu daqui; nomes e papéis vêm de GET /roles (lib/accessCatalog.ts).

// Iniciais como no mockup: primeiras letras das palavras (separadas por espaço ou hífen), no máximo duas. Trechos entre
// parênteses não contam ("Administrador Global (sintético)" => "AG") e pontuação solta não vira inicial.
export function initials(name: string): string {
  const letters = name.replace(/\([^)]*\)?/g, ' ').split(/[\s-]+/)
    .map((word) => /[\p{L}\p{N}]/u.exec(word)?.[0] ?? '').filter(Boolean).join('').slice(0, 2).toUpperCase();
  return letters || '?';
}

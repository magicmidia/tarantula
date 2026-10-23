// Catálogo de papéis servido por `GET /roles` (DEC-122): a fonte ÚNICA de nomes, descrições e permissões. A WEB não
// guarda lista própria de papéis nem de capacidades; tudo o que as telas mostram sobre papéis passa por aqui.
export type Permission = { id: string; label: string; access: 'allowed' | 'grant_required'; audited: boolean };
export type Role = { id: string; name: string; description: string; scope: 'installation' | 'organization'; assignable: boolean; permissions: Permission[] };
export type RoleCatalog = { state: 'ready' | 'unavailable'; data: Role[] };

/** Nome do papel; um id que o catálogo não conhece aparece como veio (nunca some). */
export function roleName(roles: Role[], id: string): string {
  return roles.find((role) => role.id === id)?.name ?? id;
}

/** Papéis que um vínculo aceita (o SERVER diz quais com `assignable`). */
export function assignableRoles(roles: Role[]): Role[] {
  return roles.filter((role) => role.assignable);
}

/** Rótulo de uma permissão/capacidade (ex.: `terminal.open`) tirado do catálogo. */
export function permissionLabel(roles: Role[], id: string): string {
  for (const role of roles) {
    const found = role.permissions.find((permission) => permission.id === id);
    if (found) return found.label;
  }
  return id;
}

/** Capacidades que só valem com concessão explícita (escopo e validade): as `grant_required` de qualquer papel, sem repetição. */
export function grantableCapabilities(roles: Role[]): Permission[] {
  const seen = new Map<string, Permission>();
  for (const role of roles) {
    for (const permission of role.permissions) {
      if (permission.access === 'grant_required' && !seen.has(permission.id)) seen.set(permission.id, permission);
    }
  }
  return [...seen.values()];
}

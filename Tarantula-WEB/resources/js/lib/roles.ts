// Papéis fixos da v1 (DEC-066/069/073/074/075) e a matriz-base aprovada de docs/arquitetura/CONTRATO-OND-01.md §6.
// "pending" = ainda sem decisão (TBD): nunca é apresentado como concedido. A autorização final é sempre do SERVER.
export type RoleKey = 'global' | 'organization_administrator' | 'operator' | 'reader';
export type PermissionState = 'yes' | 'no' | 'pending';
export type RolePermission = { label: string; state: PermissionState; note?: string };
export type RoleCard = { key: RoleKey; name: string; description: string; permissions: RolePermission[] };

export const ROLE_CARDS: RoleCard[] = [
  {
    key: 'global',
    name: 'Administrador global',
    description: 'Administra a instalação inteira; todo acesso entre organizações é auditado.',
    permissions: [
      { label: 'Gerencia organizações, usuários e vínculos', state: 'yes' },
      { label: 'Gerencia o inventário de qualquer organização', state: 'yes' },
      { label: 'Acessa dados operacionais de qualquer organização', state: 'yes', note: 'com auditoria' },
      { label: 'Administra políticas e agendas', state: 'yes', note: 'com auditoria' },
    ],
  },
  {
    key: 'organization_administrator',
    name: 'Administrador da organização',
    description: 'Gerencia membros e inventário somente na organização à qual está vinculado.',
    permissions: [
      { label: 'Gerencia membros e atribui papéis locais', state: 'yes' },
      { label: 'Gerencia o inventário da organização', state: 'yes' },
      { label: 'Cria ou suspende organizações e altera identidades globais', state: 'no' },
      { label: 'Gerencia políticas e agendas', state: 'pending', note: 'a definir' },
    ],
  },
  {
    key: 'operator',
    name: 'Operador',
    description: 'Opera coletas e ações manuais dentro do escopo concedido.',
    permissions: [
      { label: 'Consulta, cria e edita ativos no escopo', state: 'yes' },
      { label: 'Executa coletas, terminal e descoberta', state: 'yes', note: 'com permissão explícita, escopo e validade' },
      { label: 'Exclui ativos', state: 'no', note: 'exige permissão separada' },
      { label: 'Configura políticas ou automações', state: 'no' },
    ],
  },
  {
    key: 'reader',
    name: 'Leitor',
    description: 'Somente consulta; nenhuma alteração.',
    permissions: [
      { label: 'Consulta dados e cadastros autorizados', state: 'yes' },
      { label: 'Altera cadastros ou configurações', state: 'no' },
      { label: 'Executa coletas, terminal ou descoberta', state: 'no' },
      { label: 'Gerencia membros', state: 'no' },
    ],
  },
];

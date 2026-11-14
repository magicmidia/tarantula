// ROLE: o SERVER informa em `shell.capabilities` o que o papel da pessoa permite na organização ativa (a mesma matriz que decide
// cada requisição, `GET /organizations`). Aqui só se diz de QUAL nome cada item de menu depende; nenhuma regra de papel mora na WEB.
// É conveniência: item escondido não protege nada, a rota digitada continua respondendo 403/404 do SERVER.

/** Itens (chave do menu principal ou de Configurações) que o SERVER só mostra a quem tem a capacidade. Fora daqui: todo membro vê. */
export const MENU_NEEDS: Readonly<Record<string, string>> = {
  credentials: 'credential.read',
  'service-accounts': 'service_account.read',
  'git-export': 'git_export.read',
  'credential-policy': 'credential_policy.manage',
  terminal: 'terminal_policy.manage',
  activity: 'audit.read',
  agents: 'agent.manage',
};

/**
 * Mostra o item? `capabilities` nulo (sem organização ativa, ou o SERVER não informou) não esconde nada: o SERVER recusa o que for
 * proibido e a tela mostra o `403` dele. Informado, o item some se a capacidade que ele exige não está na lista.
 */
export function menuAllows(capabilities: readonly string[] | null | undefined, key: string): boolean {
  const needed = MENU_NEEDS[key];
  return needed === undefined || !capabilities || capabilities.includes(needed);
}

/** O atalho que leva à gestão de AGENTs (inscrição) só aparece a quem a gere. */
export const canManageAgents = (capabilities: readonly string[] | null | undefined): boolean => menuAllows(capabilities, 'agents');

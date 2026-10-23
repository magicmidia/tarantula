// Resposta de GET /password-check do SERVER (DEC-108) como a WEB a repassa à tela.
export type PasswordCheckSettings = {
  endpoint: string | null; effective_endpoint: string; timeout_ms: number | null; effective_timeout_ms: number; revision: number;
};

// DEC-111: ligar não derruba sessões abertas; as contas com senha nunca verificada trocam no PRÓXIMO login. O número é do SERVER.
export function confirmEnable(affected: number | null | undefined): string {
  const effect = typeof affected !== 'number' ? '- Não foi possível calcular quantas contas serão obrigadas a trocar a senha no próximo login.\n'
    : affected === 0 ? ''
      : `- ${affected === 1 ? '1 conta será obrigada' : `${affected} contas serão obrigadas`} a trocar a senha no próximo login.\n`;
  return 'Ligar a consulta remota de senhas nesta organização?\n\n' + effect
    + '- Sessões já abertas continuam; a troca é exigida no próximo login.\n'
    + '- Se o serviço de consulta estiver indisponível, cadastro e troca de senha ficam bloqueados até ele voltar ou até alguém desligar a consulta.';
}

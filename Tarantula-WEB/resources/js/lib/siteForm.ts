// Corpo do formulário de site (W2). Funções puras, rodadas no Node pelos testes de contrato (só sintaxe apagável).
export type SiteRecord = { id: string; organization_id: string; name: string; description: string | null; cidrs: string[]; revision: number };

/** Redes digitadas, uma por linha (vírgula, ponto e vírgula e espaço também separam). Formato e bits de host são do SERVER. */
export function splitCidrs(text: string): string[] {
  return text.split(/[\s,;]+/).filter(Boolean);
}

/** O que o Inertia envia: `cidrs` como lista (vazia limpa as redes do site). */
export function sitePayload<T extends { cidrs: string }>(data: T): Omit<T, 'cidrs'> & { cidrs: string[] } {
  return { ...data, cidrs: splitCidrs(data.cidrs) };
}

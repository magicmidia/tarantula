// Corpo do formulário de dispositivo (W2). Funções puras: o teste de contrato roda este módulo no Node e entrega o corpo
// REAL ao PHP, para um formulário que mude de forma quebrar o teste e não só o navegador. Só sintaxe apagável (Node 24 remove os tipos).
export type Site = { id: string; name: string };
export type Asset = {
  id: string; hostname: string; display_name: string; management_ip: string | null; management_port: number | null; vendor: string | null;
  platform: string | null; model: string | null; serial_number: string | null; os_version: string | null;
  site: string | null; site_id: string | null; rack: string | null; tenant: string | null; asset_role: string | null;
  environment: string | null; criticality: string | null; status: string; observed_status: string; tags: string[];
  custom_fields: Record<string, unknown>; revision: number; deleted_at_unix_seconds: number | null;
};

export function formatUnix(seconds: number): string {
  return new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' }).format(new Date(seconds * 1000));
}

/** Tags digitadas separadas por vírgula; vazias saem. O limite e o formato de cada tag são do SERVER. */
export function splitTags(text: string): string[] {
  return text.split(',').map((tag) => tag.trim()).filter(Boolean);
}

/** `custom_fields` precisa ser um objeto JSON (nunca lista, texto ou null). */
export function parseCustomFields(text: string): { value: Record<string, unknown> } | { error: string } {
  let parsed: unknown;
  try { parsed = JSON.parse(text || '{}'); } catch { return { error: 'Informe um objeto JSON válido.' }; }
  if (parsed === null || Array.isArray(parsed) || typeof parsed !== 'object') return { error: 'Os campos adicionais devem ser um objeto JSON.' };
  return { value: parsed as Record<string, unknown> };
}

/** O que o Inertia envia: os campos do formulário, com `tags` como lista e `custom_fields` como objeto. */
export function assetPayload<T extends { tags: string }>(data: T, customFields: Record<string, unknown>): Omit<T, 'tags'> & { tags: string[]; custom_fields: Record<string, unknown> } {
  return { ...data, tags: splitTags(data.tags), custom_fields: customFields };
}

/** Lista de sites para o seletor: os reais da organização e, se o ativo aponta para um que não coube na lista, o dele. */
export function siteOptions(sites: Site[], current: { site_id?: string | null; site?: string | null } | null): Site[] {
  const list = [...sites];
  if (current?.site_id && !list.some((site) => site.id === current.site_id)) list.push({ id: current.site_id, name: current.site ?? current.site_id });
  return list;
}

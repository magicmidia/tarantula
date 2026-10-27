// Retenção do histórico de configurações (03-T16, DEC-027): só apresentação e a decisão "isto exige confirmação?". O SERVER
// decide o que sai (idade E quantidade, protegidas e referenciadas ficam) e conta a carência de 24 h; a WEB não calcula
// nada disso. Funções puras (o teste Node as executa; só sintaxe apagável).
export type RetentionPolicy = { organization_id: string; enabled: boolean; max_age_days: number | null; keep_versions: number | null; revision: number };
export type RetentionEstimate = { organization_id: string; enabled: boolean; policy_revision: number; versions: number; logical_bytes: number; assets: number; pending_files: number };
export type RetentionRun = {
  organization_id: string; versions: number; logical_bytes: number; collections: number; artifacts: number; artifact_bytes: number;
  assets: number; files_removed: number; files_failed: number; tombstones_removed: number; complete: boolean;
};
export type PolicyDraft = { enabled: boolean; max_age_days: string; keep_versions: string };

const UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];

/** Bytes lógicos legíveis (base 1024). Não é uso de disco: os artefatos são deduplicados. */
export function formatBytes(bytes: number): string {
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < UNITS.length - 1) { value /= 1024; unit += 1; }
  const text = unit === 0 ? String(Math.round(value)) : value.toLocaleString('pt-BR', { maximumFractionDigits: value < 10 ? 1 : 0 });
  return `${text} ${UNITS[unit]}`;
}

/** Texto de um critério inteiro; vazio ou fora do formato = sem critério (o SERVER confere as faixas). */
export function criterion(text: string): number | null {
  return /^[1-9]\d{0,9}$/.test(text.trim()) ? Number(text.trim()) : null;
}

export function draftOf(policy: Pick<RetentionPolicy, 'enabled' | 'max_age_days' | 'keep_versions'> | null): PolicyDraft {
  return { enabled: policy?.enabled ?? false, max_age_days: policy?.max_age_days == null ? '' : String(policy.max_age_days), keep_versions: policy?.keep_versions == null ? '' : String(policy.keep_versions) };
}

export function draftChanged(policy: RetentionPolicy | null, draft: PolicyDraft): boolean {
  const before = draftOf(policy);
  return before.enabled !== draft.enabled || before.max_age_days !== draft.max_age_days.trim() || before.keep_versions !== draft.keep_versions.trim();
}

/** Corpo do PUT: todos os campos, critério ausente = null. */
export function policyBody(draft: PolicyDraft): { enabled: boolean; max_age_days: number | null; keep_versions: number | null } {
  return { enabled: draft.enabled, max_age_days: criterion(draft.max_age_days), keep_versions: criterion(draft.keep_versions) };
}

/**
 * A mudança liga a purga ou pode deixá-la mais severa (sair mais versões)? Então a tela exige confirmação com a estimativa
 * antes de gravar. Com idade E quantidade uma versão só sai se as duas condições valem; com uma só, basta essa. Por isso
 * soltar um critério AUMENTA o que sai e acrescentar um DIMINUI. Só não pede confirmação o que é provadamente igual ou mais
 * brando (conjunto removido contido no anterior); o resto pede, na dúvida. Desligar nunca pede.
 */
export function tightens(policy: RetentionPolicy | null, draft: PolicyDraft): boolean {
  if (!draft.enabled) return false;
  if (!policy?.enabled) return true;
  const age = criterion(draft.max_age_days);
  const keep = criterion(draft.keep_versions);
  const { max_age_days: oldAge, keep_versions: oldKeep } = policy;
  const ageNotStricter = oldAge === null || (age !== null && age >= oldAge); // vale quando o antigo tinha o critério
  const keepNotStricter = oldKeep === null || (keep !== null && keep >= oldKeep);
  if (oldAge !== null && oldKeep !== null) return !(age !== null && keep !== null && ageNotStricter && keepNotStricter);
  if (oldAge !== null) return !(age !== null && ageNotStricter); // o antigo só tinha idade: com idade igual ou maior (e talvez quantidade) sai menos
  if (oldKeep !== null) return !(keep !== null && keepNotStricter);
  return true; // antigo sem critério (o SERVER não grava ligada sem critério): confirmar
}

export function policySentence(policy: Pick<RetentionPolicy, 'enabled' | 'max_age_days' | 'keep_versions'>): string {
  if (!policy.enabled) return 'Desligada: nenhuma versão é removida.';
  const parts: string[] = [];
  if (policy.max_age_days !== null) parts.push(`mais antigas que ${policy.max_age_days} ${policy.max_age_days === 1 ? 'dia' : 'dias'} (contados da confirmação no SERVER)`);
  if (policy.keep_versions !== null) parts.push(`fora das ${policy.keep_versions} mais novas de cada dispositivo`);
  return `Ligada: remove as versões ${parts.join(' e ')}.`;
}

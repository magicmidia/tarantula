// Configurações > Escrita (04-T7, DEC-020/035): texto e decisões de APRESENTAÇÃO da política de escrita offline e da lista de autorizações de escrita.
// Quem decide é o SERVER (papel, prova fresca, teto, revogação): aqui só se traduz o que ele respondeu e se evita enviar o que a tela já sabe errado.
// Nada é guardado (nem a prova): os valores vivem no estado do componente.
import { problemText, type Failure } from './compliance.ts';
import type { Tone } from './labels';

export type WriteType = 'manual' | 'restore' | 'remediation';
export const TYPES: WriteType[] = ['manual', 'restore', 'remediation'];
export const TYPE_LABEL: Record<WriteType, string> = { manual: 'Correção manual', restore: 'Restauração', remediation: 'Correção automática' };

export type WritePolicy = {
  offline_write_enabled: boolean; ceilings: Record<WriteType, number | null>; effective_ceilings: Record<WriteType, number>; max_ceiling_seconds: number; row_version: number; updated_by: string | null;
};
export type WriteAuthorization = {
  id: string; change_id: string; asset_id: string; agent_id: string; origin: 'manual' | 'approval' | 'automatic'; authorized_by: string; action_type: WriteType; offline_ok: boolean;
  state: 'issued' | 'used' | 'revoked' | 'expired'; issued_at_unix_seconds: number; not_before_unix_seconds: number; valid_until_unix_seconds: number;
  revoked_at_unix_seconds: number | null; revoked_code: string | null; row_version: number;
};
export type Revoked = WriteAuthorization & { cancel: 'done' | 'requested' };
export type PolicyForm = { enabled: boolean; ceilings: Record<WriteType, string> };

export const MIN_CEILING = 900;
export const STATE_LABEL: Record<WriteAuthorization['state'], { label: string; tone: Tone }> = {
  issued: { label: 'Ativa', tone: 'ok' }, used: { label: 'Usada', tone: 'info' }, revoked: { label: 'Revogada', tone: 'neutral' }, expired: { label: 'Expirada', tone: 'neutral' },
};
export const ORIGIN_LABEL: Record<WriteAuthorization['origin'], string> = { manual: 'Confirmação manual', approval: 'Aprovação', automatic: 'Regra automática' };
export const REVOKED_LABEL: Record<string, string> = { cancelled: 'mudança cancelada', change_closed: 'mudança encerrada', agent_revoked: 'AGENT revogado', restored: 'restauração do SERVER' };

/** Teto em minutos para a tela (o SERVER guarda segundos); vazio = padrão provisório da instalação. */
export const ceilingText = (seconds: number | null): string => (seconds === null ? '' : String(seconds / 60));

export function formOf(policy: WritePolicy): PolicyForm {
  return { enabled: policy.offline_write_enabled, ceilings: { manual: ceilingText(policy.ceilings.manual), restore: ceilingText(policy.ceilings.restore), remediation: ceilingText(policy.ceilings.remediation) } };
}

/** Segundos do campo: vazio = `null` (padrão), `NaN` = inválido (a tela mostra `ceilingError`). */
export function ceilingSeconds(text: string): number | null {
  const trimmed = text.trim();
  if (trimmed === '') return null;
  return /^[0-9]{1,6}$/.test(trimmed) ? Number(trimmed) * 60 : Number.NaN;
}

export function ceilingError(label: string, text: string, max: number): string | null {
  const seconds = ceilingSeconds(text);
  if (seconds === null) return null;
  if (Number.isNaN(seconds)) return `${label}: informe um número inteiro de minutos.`;
  if (seconds !== 0 && (seconds < MIN_CEILING || seconds > max)) return `${label}: 0 (sem escrita offline) ou de ${MIN_CEILING / 60} a ${max / 60} minutos.`;
  return null;
}

/**
 * A mudança precisa de prova fresca? Ligar a escrita offline, ou, ligada, ampliar um teto em vigor (o padrão conta; de 0 a mais é ampliar).
 * Voltar um teto ao padrão conta como ampliar: o valor do padrão não vem na leitura, e o SERVER decide (o pior caso é pedir a prova sem precisar).
 */
export function needsProof(current: WritePolicy, next: PolicyForm): boolean {
  if (!next.enabled) return false;
  if (!current.offline_write_enabled) return true;
  return TYPES.some((type) => {
    const seconds = ceilingSeconds(next.ceilings[type]);
    return seconds === null ? current.ceilings[type] !== null : seconds > current.effective_ceilings[type];
  });
}

export const changed = (current: WritePolicy, next: PolicyForm): boolean => {
  const before = formOf(current);
  return before.enabled !== next.enabled || TYPES.some((type) => ceilingSeconds(before.ceilings[type]) !== ceilingSeconds(next.ceilings[type]));
};

/** O documento inteiro (`ceilings` é obrigatório; teto omitido = padrão). A prova só vai quando a mudança a exige. */
export function policyBody(current: WritePolicy, next: PolicyForm, proof: string, factorOn = true): Record<string, unknown> {
  const ceilings: Record<string, number> = {};
  for (const type of TYPES) {
    const seconds = ceilingSeconds(next.ceilings[type]);
    if (seconds !== null) ceilings[type] = seconds;
  }
  const body: Record<string, unknown> = { offline_write_enabled: next.enabled, ceilings, revision: current.row_version };
  if (needsProof(current, next) && proof !== '') body[factorOn ? 'totp_code' : 'current_password'] = proof;
  return body;
}

/** Só uma autorização ainda não usada pode ser revogada; quem decide é o SERVER (`authorization_final`, `change_in_progress`). */
export const revocable = (authorization: Pick<WriteAuthorization, 'state'>): boolean => authorization.state === 'issued';

export function durationText(seconds: number): string {
  if (seconds === 0) return 'sem escrita offline';
  if (seconds % 86400 === 0) return `${seconds / 86400} d`;
  if (seconds % 3600 === 0) return `${seconds / 3600} h`;
  return `${Math.round(seconds / 60)} min`;
}

const CODES: Record<string, string> = {
  reauthentication_failed: 'A prova não foi aceita (código do autenticador ou senha atual). O código muda a cada 30 s e não pode ser reutilizado. Nada foi alterado.',
  reauthentication_locked: 'Provas erradas demais: o SERVER bloqueou novas tentativas por um tempo. Nada foi alterado.',
  change_in_progress: 'A mudança desta autorização já começou no equipamento: o que foi escrito não se desfaz e a autorização não pode mais ser revogada.',
  authorization_final: 'Esta autorização já foi usada ou revogada: nada a revogar. A lista foi relida.',
};

/** Texto do problema: os códigos desta tela primeiro; o resto (412, 429, 5xx, incerto…) é o texto comum das telas administrativas. */
export function writeProblemText(failure: Failure): string {
  const known = failure.code ? CODES[failure.code] : undefined;
  return known && failure.state === 'refused' ? known : problemText(failure);
}

/** Erro de campo do 400 do SERVER (campo => código curto) para o campo da tela. */
export function writeFieldError(field: string, failure: Failure): string | null {
  const code = failure.errors?.[field];
  if (code === undefined) return null;
  if (field === 'totp_code') return 'O código do autenticador deve ter 6 dígitos.';
  if (field === 'current_password') return 'Informe a sua senha atual.';
  if (field.startsWith('ceilings')) return 'O SERVER recusou este teto: 0 ou de 15 minutos a 7 dias.';
  return `O SERVER recusou este campo (${String(code)}).`;
}

export const revokeResultText = (cancel: Revoked['cancel']): string => (cancel === 'done'
  ? 'Autorização revogada e mudança cancelada pelo SERVER (nada foi escrito).'
  : 'Cancelamento pedido: o AGENT fica impedido de começar e a mudança fecha com a prova de que nada foi escrito.');

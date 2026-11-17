// Configurações > Manutenção (07-T17): tipos das leituras do SERVER (admin.openapi.yaml: MaintenanceState, RestoreHoldState) e as
// regras puras da tela. A decisão (papel, TOTP, mudança pendente) é do SERVER; aqui só se evita enviar o que ele recusaria por forma.
export type Panel<T> = { state: 'ready' | 'forbidden' | 'unavailable'; data: T | null };

export type MaintenanceState = {
  enabled: boolean; retry_after_seconds: number; min_agent_protocol_minor: number; server_protocol_minor: number;
  revision: number; updated_at_unix_seconds: number; updated_by: string | null;
};

export type HoldSummary = {
  jobs: Record<string, number>; changes_to_cancel: number | null; outbox_pending: number | null; last_receipt_at: number | null; last_audit_at: number | null;
  sessions_revoked: number | null; service_tokens_revoked: number | null; write_authorizations_revoked: number | null; change_grants_revoked: number | null; terminal_grants_revoked: number | null;
};
export type HoldState = {
  state: 'held' | 'live'; backup_id: string | null; held_at_unix_seconds: number | null; released_at_unix_seconds: number | null;
  released_by: string | null; restart_required: boolean; summary: HoldSummary | null;
};

/**
 * O que foi revogado (resumo gravado na liberação). No caso normal a restauração já revogou sessões e credenciais e estes membros nem existem;
 * só se a tabela da cerca estava vazia a liberação revoga (inclusive a sessão de quem liberou). Membro ausente não aparece.
 */
export const REVOKED_LABELS: { key: 'sessions_revoked' | 'service_tokens_revoked' | 'write_authorizations_revoked' | 'change_grants_revoked' | 'terminal_grants_revoked'; label: string }[] = [
  { key: 'sessions_revoked', label: 'Sessões revogadas' },
  { key: 'service_tokens_revoked', label: 'Tokens de serviço revogados' },
  { key: 'write_authorizations_revoked', label: 'Autorizações de escrita revogadas' },
  { key: 'change_grants_revoked', label: 'Permissões de mudança revogadas' },
  { key: 'terminal_grants_revoked', label: 'Permissões de terminal revogadas' },
];

export const jobCount = (count: number, one: string, many: string): string => `${count} ${count === 1 ? one : many}`;

/** Forma do formulário de liberação (o mesmo que a WEB valida antes de chamar o SERVER): LIBERAR exato, observação, código de 6 dígitos. */
export function releaseReady(confirmation: string, note: string, code: string): boolean {
  return confirmation === 'LIBERAR' && note.trim() !== '' && note.trim().length <= 500 && !noteHasControl(note) && /^[0-9]{6}$/.test(code);
}

/** O SERVER (e a WEB) recusam caractere de controle na observação, inclusive a quebra de linha que um campo de várias linhas aceitaria. */
export const noteHasControl = (note: string): boolean => /\p{Cc}/u.test(note.trim());

/** A palavra digitada que confirma a direção (a mesma que o SERVER exige): `LIGAR` para ligar, `DESLIGAR` para desligar. */
export const toggleWord = (enable: boolean): string => (enable ? 'LIGAR' : 'DESLIGAR');

/** Forma do diálogo de ligar/desligar: a palavra da direção e a prova já com a forma que serve ao fator da conta (`reauthValid`). */
export const toggleReady = (enable: boolean, confirmation: string, proofValid: boolean): boolean => confirmation === toggleWord(enable) && proofValid;

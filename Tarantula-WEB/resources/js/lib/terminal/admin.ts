// Administração do terminal na WEB (05-T7/T9, DEC-022/024): texto e decisões de APRESENTAÇÃO das telas "Configurações > Terminal" e "declaração da
// credencial somente-leitura". Quem decide é o SERVER (papel, TOTP, revisão presa ao perfil, disjunção com a coleta): aqui só se traduz o que ele
// respondeu e se evita enviar o que a própria tela já sabe incompleto. Nada é guardado (nem o TOTP): os valores vivem no estado do componente.
import { problemText, type Failure } from '../compliance.ts';
import type { PanelRead } from './view';

export type TerminalSettings = { telnet_enabled: boolean; recording_enabled: boolean; idle_seconds: number; max_seconds: number; revision: number; recording_available: boolean };
export type ReadCredential = { credential_id: string; name: string; kind: 'ssh_password' | 'ssh_key' | 'telnet_password'; priority: number; declared_by: string; declared_at_unix_seconds: number };
export type ReadCredentialsProp = { state: PanelRead; data: ReadCredential[]; revision: number | null };
export type Profile = { id: string; name: string; type: ReadCredential['kind']; username: string | null; expired: boolean; in_collection: boolean | null };
export type Candidates = { profiles: Profile[]; truncated: boolean; links_known: boolean };

export const KIND_LABEL: Record<ReadCredential['kind'], string> = { ssh_password: 'SSH com senha', ssh_key: 'SSH com chave', telnet_password: 'Telnet com senha' };

/** Texto fixo da declaração (05-T1 H1): o rótulo que a tela repete antes e depois de declarar. */
export const DECLARATION_LABEL = 'leitura declarada pelo administrador';
export const DECLARATION_NOTICE = 'Leitura declarada pelo administrador: o SERVER não verifica o privilégio no equipamento. Quem impõe a leitura é o próprio equipamento, e o usuário desta credencial precisa ter lá apenas privilégio de leitura.';

export const IDLE_RANGE = { min: 60, max: 600 } as const;
export const MAX_RANGE = { min: 300, max: 14400 } as const;

export const totpValid = (code: string): boolean => /^[0-9]{6}$/.test(code);

/** Quais interruptores a mudança LIGA (desligado ⇒ ligado): são os que o SERVER confirma com TOTP e a tela confirma com texto de risco. */
export function turnsOn(current: Pick<TerminalSettings, 'telnet_enabled' | 'recording_enabled'>, next: Pick<TerminalSettings, 'telnet_enabled' | 'recording_enabled'>): ('telnet' | 'recording')[] {
  const on: ('telnet' | 'recording')[] = [];
  if (!current.telnet_enabled && next.telnet_enabled) on.push('telnet');
  if (!current.recording_enabled && next.recording_enabled) on.push('recording');
  return on;
}

/** Só o que mudou vai ao SERVER (o TOTP, só quando algo liga). A revisão e a chave de operação são do chamador. */
export function settingsBody(current: TerminalSettings, next: Pick<TerminalSettings, 'telnet_enabled' | 'recording_enabled' | 'idle_seconds' | 'max_seconds'>, totp: string, factorOn = true): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  for (const key of ['telnet_enabled', 'recording_enabled', 'idle_seconds', 'max_seconds'] as const) if (next[key] !== current[key]) body[key] = next[key];
  // DEC-139: com o segundo fator desligado a prova é a senha atual.
  if (turnsOn(current, next).length > 0) body[factorOn ? 'totp_code' : 'current_password'] = totp;
  return body;
}

/** Erro de campo de uma duração, em minutos (a tela edita minutos; o SERVER guarda segundos). */
export function secondsError(label: string, minutes: number, range: { min: number; max: number }): string | null {
  if (!Number.isInteger(minutes)) return `${label}: informe um número inteiro de minutos.`;
  const seconds = minutes * 60;
  if (seconds < range.min || seconds > range.max) return `${label}: de ${range.min / 60} a ${range.max / 60} minutos.`;
  return null;
}

export function durationText(seconds: number): string {
  if (seconds % 3600 === 0) return `${seconds / 3600} h`;
  if (seconds % 60 === 0) return `${seconds / 60} min`;
  return `${seconds} s`;
}

const CODES: Record<string, string> = {
  credential_not_disjoint: 'Este perfil já é usado em coleta/escrita de algum ativo da organização (por exemplo uma conta compartilhada, como as do TACACS): o SERVER não deixa o mesmo perfil nas duas listas, em nenhum ativo da organização. Crie um perfil dedicado de leitura. Nada foi declarado.',
  terminal_no_read_credential: 'Não há credencial de leitura declarada para este ativo (ou a declaração venceu porque o perfil mudou). Declare de novo, com o código do autenticador.',
  no_read_credential: 'Não há credencial de leitura declarada para este ativo (ou a declaração venceu porque o perfil mudou). Declare de novo, com o código do autenticador.',
  recording_unavailable: 'Esta instalação não tem a chave de gravação: a gravação não pode ser ligada. Nada foi alterado. Peça a quem opera o SERVER.',
  reauthentication_failed: 'O código do autenticador não foi aceito. Confira o código (ele muda a cada 30 s e não pode ser reutilizado) e tente de novo. Nada foi alterado.',
};

/** Texto do problema: os códigos do terminal primeiro; o resto (412, 429, 5xx, incerto…) é o texto comum das telas administrativas. */
export function adminProblemText(failure: Failure): string {
  const known = failure.code ? CODES[failure.code] : undefined;
  if (known && failure.state === 'refused') return known;
  return problemText(failure);
}

/** Erro de campo do 400 do SERVER (campo ⇒ código curto) para o campo da tela; código desconhecido mostra o próprio código. */
export function adminFieldError(field: string, failure: Failure): string | null {
  const code = failure.errors?.[field];
  if (code === undefined) return null;
  if (field === 'idle_seconds' || field === 'max_seconds') return 'O SERVER recusou este prazo: ele só pode ser reduzido dentro dos limites, nunca ampliado.';
  if (field === 'totp_code') return 'O código do autenticador deve ter 6 dígitos.';
  if (field === 'current_password') return 'Informe a sua senha atual.';
  if (field === 'credential_ids') return code === 'not_allowed' ? 'Este perfil não serve como credencial de leitura (finalidade ou tipo não permitidos).' : `O SERVER recusou a escolha (${String(code)}).`;
  return `O SERVER recusou este campo (${String(code)}).`;
}

/**
 * A declaração pode ter vencido: há credenciais declaradas mas o SERVER diz que não há credencial de leitura utilizável. O contrato ainda não
 * traz um campo "vencida" (dívida do 05-T7): é a única pista, dita como possibilidade ("pode"), nunca como fato.
 */
export function declarationMayBeStale(readCredentials: ReadCredentialsProp, readReason: string | null | undefined): boolean {
  return readCredentials.state === 'ready' && readCredentials.data.length > 0 && readReason === 'no_read_credential';
}

/** Data e hora local curtas da declaração (instante do SERVER, mostrado no fuso do navegador). */
export function declaredAtText(unixSeconds: number, locale = 'pt-BR'): string {
  return new Date(unixSeconds * 1000).toLocaleString(locale, { dateStyle: 'short', timeStyle: 'short' });
}

/**
 * Quais perfis a tela deixa marcar: máximo 2, nunca os que já servem à coleta DESTE ativo (`in_collection`; a lista não vê os outros ativos: o SERVER recusa por organização, e decide) nem
 * os vencidos. Devolve o motivo do bloqueio, ou `null` se pode marcar.
 */
export function blockedReason(profile: Profile, selected: readonly string[]): string | null {
  if (profile.in_collection === true) return 'Já é usado em coleta/escrita deste dispositivo: o SERVER não aceita o mesmo perfil nas duas listas.';
  if (profile.expired) return 'Perfil vencido.';
  if (!selected.includes(profile.id) && selected.length >= 2) return 'No máximo 2 credenciais de leitura por ativo.';
  return null;
}

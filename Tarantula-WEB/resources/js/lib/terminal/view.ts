// Texto e decisão de apresentação da aba Terminal (05-T9): o que a tela diz em cada estado. Quem decide é o SERVER; aqui só se traduz o
// que ele respondeu (disponibilidade, recusa do pedido) em português, com vocabulário fechado: código desconhecido vira texto genérico.

import type { ReadCredential } from './admin';

export type AvailabilityData = { agentOnline: boolean; telnetAvailable: boolean; readAvailable: boolean; readReason: string | null };
export type PanelRead = 'ready' | 'forbidden' | 'not_found' | 'unavailable';
export type TerminalSessionRow = {
  id: string; user_id: string; transport: 'ssh' | 'telnet'; reason: string; state: 'pending' | 'connecting' | 'active' | 'closed' | 'refused' | 'expired';
  close_reason: string | null; recording: boolean; bytes_in: number; bytes_out: number;
  created_at_unix_seconds: number; opened_at_unix_seconds: number | null; ended_at_unix_seconds: number | null;
};
export type TerminalProp = {
  availability: { state: PanelRead; data: AvailabilityData | null };
  sessions: { state: PanelRead; data: TerminalSessionRow[]; nextCursor: string | null };
  /** As credenciais de leitura declaradas (só quem tem `credential.manage` as lê: para os demais o estado é `forbidden` e a tela esconde o painel). */
  readCredentials: { state: PanelRead; data: ReadCredential[]; revision: number | null };
};
export type Ticket = {
  id: string; asset_id: string; mode: 'read'; transport: 'ssh' | 'telnet'; ticket: string | null; ws_path: string; subprotocol: string;
  idle_seconds: number; max_seconds: number; recording: boolean;
};

export type Unavailable = { key: string; title: string; text: string };

const REASONS: Record<string, [string, string]> = {
  agent_offline: ['AGENT offline', 'O AGENT deste ativo está offline; o terminal precisa dele conectado.'],
  asset_not_served: ['AGENT offline', 'O AGENT deste ativo está offline; o terminal precisa dele conectado.'],
  agent_outdated: ['AGENT desatualizado', 'O AGENT deste ativo precisa ser atualizado para oferecer o terminal.'],
  no_permission: ['Sem permissão de terminal', 'Você não tem uma permissão de terminal válida para este dispositivo. Quem concede é um administrador da organização.'],
  no_read_credential: ['Leitura indisponível', 'Não há credencial somente-leitura para este ativo.'],
  not_eligible: ['Dispositivo não elegível', 'O cadastro deste dispositivo não permite abrir o terminal agora (ele precisa estar ativo ou em manutenção, com um AGENT que o atenda).'],
  telnet_not_allowed: ['Telnet não habilitado', 'O Telnet não está habilitado para este dispositivo: ele precisa estar ligado na organização e no dispositivo.'],
  host_key_unapproved: ['Chave de host não aprovada', 'A chave SSH deste dispositivo ainda não foi aprovada por um administrador (aba Segurança).'],
};

/** O motivo pelo qual não se pode abrir o terminal, ou `null` quando a tela pode oferecer "Abrir terminal". */
export function unavailableView(availability: TerminalProp['availability']): Unavailable | null {
  switch (availability.state) {
    case 'forbidden': return { key: 'no_permission', title: 'Sem permissão', text: 'O SERVER não permitiu esta consulta para a sua conta nesta organização.' };
    case 'not_found': return { key: 'not_found', title: 'Dispositivo não encontrado', text: 'O dispositivo não existe ou não está visível para a sua conta.' };
    case 'unavailable': return { key: 'unavailable', title: 'Terminal indisponível', text: 'Não foi possível consultar o SERVER. Nada foi aberto; tente de novo.' };
    default: break;
  }
  const data = availability.data;
  if (data === null) return { key: 'unavailable', title: 'Terminal indisponível', text: 'Não foi possível consultar o SERVER. Nada foi aberto; tente de novo.' };
  if (data.readAvailable) return null;
  const known = data.readReason ? REASONS[data.readReason] : undefined;
  if (known) return { key: data.readReason as string, title: known[0], text: known[1] };
  return { key: 'unknown', title: 'Terminal indisponível', text: data.agentOnline ? 'O SERVER não oferece o terminal para este dispositivo agora.' : REASONS.agent_offline[1] };
}

type Failure = { state: string; status?: number; code?: string | null; errors?: Record<string, string | number>; retry_after?: number | null };

const REFUSALS: Record<string, string> = {
  terminal_agent_offline: 'O AGENT deste dispositivo está offline: o terminal nunca fica na fila. Nada foi aberto.',
  terminal_agent_outdated: 'O AGENT deste dispositivo precisa ser atualizado para oferecer o terminal. Nada foi aberto.',
  terminal_no_read_credential: 'Não há credencial somente-leitura para este dispositivo. Nada foi aberto.',
  terminal_telnet_not_allowed: 'O Telnet não está habilitado para este dispositivo. Escolha SSH ou peça a um administrador.',
  terminal_host_key_unapproved: 'A chave SSH deste dispositivo ainda não foi aprovada por um administrador (aba Segurança).',
  asset_not_served: 'Nenhum AGENT atende este dispositivo agora. Nada foi aberto.',
  asset_agent_ambiguous: 'Mais de um AGENT atende este dispositivo; o SERVER não escolhe um. Nada foi aberto.',
  asset_not_terminal_eligible: 'O cadastro deste dispositivo não permite abrir o terminal (precisa estar ativo ou em manutenção, com IP de gerenciamento).',
  terminal_mode_unsupported: 'Esta versão do terminal é somente leitura.',
  terminal_limit_reached: 'Limite de sessões de terminal atingido (por pessoa, dispositivo, AGENT ou organização). Encerre uma sessão ou tente depois.',
  recording_unavailable: 'A organização grava as sessões, mas esta instalação não tem a chave de gravação. Nada foi aberto.',
  terminal_unavailable: 'O SERVER ainda não oferece o terminal nesta instalação. Nada foi aberto.',
  terminal_transport_unavailable: 'O SERVER ainda não oferece o terminal nesta instalação. Nada foi aberto.',
  reauthentication_failed: 'O código de verificação não foi aceito.',
};

/** Estados em que a tela mostra "indisponível" (e não um erro): o SERVER disse que, nesta instalação ou para este AGENT, não há terminal. */
const UNAVAILABLE_CODES = new Set(['terminal_unavailable', 'terminal_transport_unavailable', 'terminal_agent_outdated', 'terminal_agent_offline', 'asset_not_served']);

/** Recusa (ou falha) do pedido de abertura em português; `uncertain` nunca diz "não foi aberto": o SERVER pode ter criado a sessão. */
export function openFailureText(failure: Failure): { text: string; unavailable: boolean; field: string | null } {
  if (failure.state === 'uncertain') return { text: 'Não foi possível confirmar o resultado do pedido: o SERVER pode ter criado a sessão (ela expira sozinha em 60 s se ninguém a abrir). Aguarde e tente de novo.', unavailable: false, field: null };
  if (failure.state === 'unavailable') return { text: 'Não foi possível abrir o terminal.', unavailable: false, field: null };
  if (failure.state === 'unauthorized') return { text: 'A sessão terminou. Entre de novo.', unavailable: false, field: null };
  if (failure.errors && Object.keys(failure.errors).length > 0) return { text: 'O SERVER recusou o pedido: revise o motivo (de 10 a 500 caracteres, sem caracteres de controle).', unavailable: false, field: 'reason' };
  const code = failure.code ?? '';
  const retry = failure.retry_after ? ` Tente de novo em cerca de ${failure.retry_after} s.` : '';
  if (REFUSALS[code]) return { text: REFUSALS[code] + (code === 'terminal_limit_reached' ? retry : ''), unavailable: UNAVAILABLE_CODES.has(code), field: null };
  if (failure.status === 403) return { text: 'Sem permissão para abrir o terminal neste dispositivo. Nada foi aberto.', unavailable: false, field: null };
  if (failure.status === 404) return { text: 'O dispositivo não foi encontrado (pode ter sido excluído). Nada foi aberto.', unavailable: false, field: null };
  if (failure.status === 429) return { text: `Muitos pedidos de terminal em pouco tempo.${retry || ' Aguarde um instante.'}`, unavailable: false, field: null };
  return { text: 'O SERVER recusou o pedido. Nada foi aberto.', unavailable: false, field: null };
}

/** `HH:MM:SS` (ou `MM:SS` abaixo de uma hora). */
export function clock(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const two = (n: number) => String(n).padStart(2, '0');
  return h > 0 ? `${two(h)}:${two(m)}:${two(s % 60)}` : `${two(m)}:${two(s % 60)}`;
}

/** Anúncio do tempo restante só a 5 min e a 1 min (nunca a cada segundo): devolve o texto quando o limiar acabou de ser cruzado. */
export function remainingAnnouncement(previousLeft: number, left: number): string | null {
  for (const [limit, text] of [[300, 'Restam 5 minutos para o fim da sessão.'], [60, 'Resta 1 minuto para o fim da sessão.']] as const) {
    if (previousLeft > limit && left <= limit) return text;
  }
  return null;
}

export const STATE_LABEL: Record<TerminalSessionRow['state'], string> = {
  pending: 'Aguardando abertura', connecting: 'Conectando', active: 'Ativa', closed: 'Encerrada', refused: 'Recusada', expired: 'Expirada',
};

export const TRANSPORT_LABEL = { ssh: 'SSH', telnet: 'Telnet' } as const;

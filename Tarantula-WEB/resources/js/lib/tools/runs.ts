// Ferramentas (05-T10): estados da varredura (descoberta) e do verificador de portas, motivos de espera, textos dos erros do SERVER e o
// acompanhamento por consulta. A WEB não decide escopo, grant, limite, papel nem correspondência com o inventário: só mostra o que o SERVER
// devolve (e sempre o erro dele). Estado nunca só por cor: todo selo leva texto. Só sintaxe apagável de tipos (roda no Node).
// Importa com extensão .ts: o teste Node resolve o arquivo real (tsconfig: allowImportingTsExtensions).
import { problemText, type Failure } from '../compliance.ts';
import { startPolling, type PollEnv, type PollOutcome } from '../polling.ts';
import type { Tone } from '../labels.ts';

export const RUN_FINAL: readonly string[] = ['completed', 'partial', 'failed', 'cancelled', 'expired'];
export const isFinal = (state: string): boolean => RUN_FINAL.includes(state);

export const RUN_STATE: Record<string, { label: string; tone: Tone; text: string }> = {
  queued: { label: 'Na fila', tone: 'info', text: 'O pedido foi aceito pelo SERVER e espera o AGENT.' },
  running: { label: 'Em andamento', tone: 'info', text: 'O AGENT está sondando os endereços.' },
  completed: { label: 'Concluída', tone: 'ok', text: 'A varredura terminou.' },
  partial: { label: 'Parcial', tone: 'warn', text: 'A varredura parou antes do fim; o que foi visto até lá está nos candidatos.' },
  failed: { label: 'Falhou', tone: 'err', text: 'A varredura falhou.' },
  cancelled: { label: 'Cancelada', tone: 'neutral', text: 'A varredura foi cancelada; o que o AGENT já enviou foi mantido.' },
  expired: { label: 'Expirada', tone: 'neutral', text: 'O AGENT não pegou o pedido a tempo e ele expirou.' },
};
export const CHECK_STATE: Record<string, { label: string; tone: Tone; text: string }> = {
  ...RUN_STATE,
  completed: { label: 'Concluída', tone: 'ok', text: 'A verificação terminou.' },
  failed: { label: 'Falhou', tone: 'err', text: 'A verificação falhou.' },
  cancelled: { label: 'Cancelada', tone: 'neutral', text: 'A verificação foi cancelada.' },
  expired: { label: 'Expirada', tone: 'neutral', text: 'O AGENT não pegou o pedido em 10 minutos e ele expirou.' },
};
export const stateInfo = (map: Record<string, { label: string; tone: Tone; text: string }>, state: string) => map[state] ?? { label: state, tone: 'neutral' as Tone, text: `Estado: ${state}.` };

export const WAIT_REASONS: Record<string, string> = {
  agent_outdated: 'O AGENT está desatualizado e não negociou o protocolo desta ferramenta: atualize-o.',
  waiting_agent: 'Aguardando o AGENT se conectar.',
  waiting_package: 'Aguardando o AGENT receber o pacote de operação com este escopo.',
  waiting_window: 'Aguardando a janela do escopo abrir.',
  waiting_slot: 'Aguardando uma vaga de execução no AGENT.',
  organization_suspended: 'A organização está suspensa; o pedido espera.',
};
export const waitText = (reason: string | null): string | null => (reason ? (WAIT_REASONS[reason] ?? `Aguardando (${reason}).`) : null);

export const FAILURE_CODES: Record<string, string> = {
  agent_lost: 'o AGENT perdeu a conexão durante a operação',
  agent_out_of_scope: 'o AGENT recusou: algum alvo estava fora do escopo do pacote dele',
  scope_changed: 'o escopo mudou depois do pedido; refaça a operação',
  authorization_expired: 'a autorização (grant) venceu antes de a operação começar',
  report_rejected: 'o SERVER recusou o relatório do AGENT',
  storage_full: 'o volume do AGENT está cheio: a operação não começou e nada foi sondado; libere espaço no AGENT e repita', // 03-T5c (DEC-138)
};
export const STOPPED_REASONS: Record<string, string> = { window_closed: 'a janela do escopo fechou', deadline: 'o prazo da execução acabou', agent_limit: 'o AGENT passou de um limite (lotes recusados)' };
export const failureText = (code: string | null): string | null => (code ? (FAILURE_CODES[code] ?? `código ${code}`) : null);
export const stoppedText = (reason: string | null): string | null => (reason ? (STOPPED_REASONS[reason] ?? `motivo ${reason}`) : null);

export const PORT_RESULT: Record<string, { label: string; tone: Tone }> = {
  open: { label: 'Aberta', tone: 'ok' }, closed: { label: 'Fechada', tone: 'neutral' }, filtered: { label: 'Filtrada', tone: 'warn' }, unreachable: { label: 'Inalcançável', tone: 'err' },
};
export const portResult = (state: string): { label: string; tone: Tone } => PORT_RESULT[state] ?? { label: state, tone: 'neutral' };
export const countPorts = (results: { state: string }[]) => ({
  open: results.filter((r) => r.state === 'open').length, closed: results.filter((r) => r.state === 'closed').length,
  filtered: results.filter((r) => r.state === 'filtered').length, unreachable: results.filter((r) => r.state === 'unreachable').length,
});

/** Textos do erro do SERVER das ferramentas (código estável); o resto cai no texto geral (status e código sempre aparecem). */
export const TOOL_CODES: Record<string, string> = {
  target_out_of_scope: 'O alvo está fora do escopo escolhido: cada faixa deve ficar DENTRO de uma faixa permitida do escopo (vizinha, mãe ou parte não vale).',
  asset_outside_discovery_scope: 'O endereço do ativo não está dentro de um escopo de descoberta do AGENT que o atende (ou o escopo é de outro site).',
  range_not_private: 'Só faixas privadas são aceitas (RFC 1918 e 100.64.0.0/10).',
  range_denied: 'A faixa cruza a lista fixa de endereços proibidos (loopback, link-local, multicast, reservados).',
  ipv6_unsupported: 'IPv6 não é suportado nesta versão.',
  cidr_invalid: 'Faixa inválida: use a.b.c.d/p.',
  asset_without_address: 'O ativo não tem endereço de gestão cadastrado.',
  over_host_limit: 'A faixa tem mais endereços efetivos que o limite do escopo.',
  no_effective_hosts: 'Todos os endereços da faixa estão excluídos pelo escopo.',
  scope_without_tcp: 'O escopo não inclui o protocolo TCP.',
  scope_window_closed: 'A janela do escopo está fechada agora.',
  scope_disabled: 'O escopo está desligado.',
  scope_removed: 'O escopo foi removido.',
  discovery_limit_reached: 'Já há varreduras abertas demais (duas por organização, uma por escopo). Aguarde uma terminar.',
  port_check_limit_reached: 'Há verificações demais (duas abertas por organização, seis por minuto por pessoa). Aguarde.',
  too_many_ports: 'Portas demais (no máximo 16).',
  port_invalid: 'Porta inválida (1 a 65535).',
  duplicate_port: 'Porta repetida.',
  protocol_invalid: 'Protocolo inválido para o escopo.',
  window_invalid: 'Janela inválida.',
  too_many_entries: 'Entradas demais (64 faixas permitidas, 256 exclusões, 16 portas, 3 credenciais, 16 escopos por AGENT).',
  limit_over_ceiling: 'Limite acima do teto da instalação (4.096 endereços, 50 por segundo, 64 sondas simultâneas).',
  credential_not_allowed: 'Credencial recusada: só perfis de finalidade "descoberta"; SNMP v3, ou v2c com "permitir v2c".',
  agent_not_bound: 'O AGENT escolhido não tem vínculo ativo com a organização.',
  site_not_found: 'O site escolhido não existe nesta organização.',
  scope_name_taken: 'Já existe um escopo com este nome.',
  candidate_registered: 'O candidato já foi registrado: o registro é definitivo.',
  candidate_ignored: 'O candidato está ignorado: restaure-o antes de registrar.',
  already_known: 'O candidato já corresponde a um ativo por serial/chassi: vincule-o em vez de criar.',
  ambiguity_not_acknowledged: 'Há mais de um ativo possível: confirme que entende a ambiguidade para criar um novo.',
  hostname_taken: 'Já existe um ativo com este nome (hostname) na organização.',
  asset_not_matched: 'O ativo escolhido não está entre os que a correspondência indicou.',
};
export function toolProblemText(failure: Failure): string {
  const known = failure.code ? TOOL_CODES[failure.code] : undefined;
  return known ? `${known}${failure.retry_after ? ` Tente de novo em cerca de ${failure.retry_after} s.` : ''}` : problemText(failure);
}

// ----- Dica local de faixa (NUNCA a barreira: o SERVER decide e o erro dele sempre é mostrado)
const ip = (text: string): number | null => {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!m || m.slice(1).some((p) => Number(p) > 255)) return null;
  return ((Number(m[1]) << 24) | (Number(m[2]) << 16) | (Number(m[3]) << 8) | Number(m[4])) >>> 0;
};
function range(cidr: string): [number, number] | null {
  const m = /^([\d.]+)\/(\d{1,2})$/.exec(cidr.trim());
  const address = m ? ip(m[1]) : null;
  if (!m || address === null || Number(m[2]) > 32) return null;
  const size = 2 ** (32 - Number(m[2]));
  const start = Math.floor(address / size) * size;
  return [start, start + size - 1];
}
/** Dica: a faixa digitada cabe numa das faixas permitidas do escopo? `null` = não deu para avaliar (forma inválida); a decisão é do SERVER. */
export function fitsScope(target: string, allow: string[]): boolean | null {
  const t = range(target);
  if (!t) return null;
  return allow.some((entry) => { const r = range(entry); return r !== null && t[0] >= r[0] && t[1] <= r[1]; });
}

/** Portas digitadas à mão: lista de inteiros 1–65535 sem repetição, até 16; qualquer outra coisa é erro de forma (retorno rápido, o SERVER decide). */
export function parsePorts(text: string): { ports: number[] } | { error: string } {
  const parts = text.split(/[\s,;]+/).filter(Boolean);
  if (parts.length === 0) return { error: 'Informe ao menos uma porta.' };
  const ports: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,5}$/.test(part) || Number(part) < 1 || Number(part) > 65535) return { error: `Porta inválida: ${part.slice(0, 12)} (use 1 a 65535).` };
    if (!ports.includes(Number(part))) ports.push(Number(part));
  }
  return ports.length > 16 ? { error: 'No máximo 16 portas por verificação.' } : { ports };
}

// ----- Acompanhamento
/**
 * Consulta a operação a cada `baseMs` (padrão 2 s, com recuo em falha/429 pelo polling.ts) e PARA: no estado final, em 404 (sumiu / sem acesso),
 * quando a tela sai (`stop()`), com a aba oculta ou sem interação (polling.ts). Nunca consulta sem fim.
 */
export function trackUntilFinal<T extends { state: string }>(opts: {
  read: () => Promise<{ ok: true; data: T } | Failure>; onUpdate: (value: T) => void; onGone: () => void; onStale?: (stale: boolean) => void; baseMs?: number; env?: PollEnv;
}): () => void {
  let stop: () => void = () => {};
  stop = startPolling({
    baseMs: opts.baseMs ?? 2000, env: opts.env, onState: (s) => opts.onStale?.(s.stale),
    tick: async (): Promise<PollOutcome> => {
      const reply = await opts.read();
      if (reply.ok) {
        opts.onUpdate(reply.data);
        if (isFinal(reply.data.state)) { stop(); }
        return { ok: true };
      }
      if (reply.state === 'refused' && reply.status === 404) { stop(); opts.onGone(); return { ok: true }; }
      return { ok: false, retryAfter: reply.retry_after ?? null };
    },
  });
  return () => stop();
}

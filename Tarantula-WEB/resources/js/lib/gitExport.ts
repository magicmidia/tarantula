// Exportação Git (03-T17): só apresentação e a forma do formulário. O SERVER decide URL, lista de hosts, divergência e o que
// sai (só o texto sanitizado); a WEB nunca vê a credencial nem o texto de erro do remoto, apenas códigos fixos. Funções puras
// (o teste Node as executa; só sintaxe apagável).
import type { CredentialType } from './credentials';
import type { Tone } from './labels';

export type GitState = 'idle' | 'ok' | 'retrying' | 'diverged' | 'git_unavailable';
export type GitStatus = {
  state: GitState; stalled: boolean; last_error_code: string | null; consecutive_failures: number;
  next_attempt_at_unix_seconds: number | null; last_attempt_at_unix_seconds: number | null; last_success_at_unix_seconds: number | null;
  diverged_at_unix_seconds: number | null; lag_seconds: number | null; last_exported_commit: string | null;
  pending: number; exported: number; unchanged: number; refused: number; gone: number;
};
export type GitDestination = {
  id: string; name: string; enabled: boolean; url: string; branch: string; base_dir: string; author_name: string; author_email: string;
  revision: number; credential_id: string | null; ssh_host_key: string | null; ssh_host_key_fingerprint: string | null;
  export_since_unix_seconds: number | null; status: GitStatus;
};
export type GitProfile = { id: string; name: string; type: CredentialType; purpose: 'git_export'; state: 'active' | 'expired' };
export type GitItemState = 'pending' | 'exported' | 'unchanged' | 'refused' | 'gone';
export type GitExportItem = {
  sequence: number; version_id: string; state: GitItemState; attempts: number; error_code: string | null; commit: string | null;
  queued_at_unix_seconds: number; finished_at_unix_seconds: number | null;
};
export type GitRun = { destination_id: string; result: 'done' | 'idle' | 'failed'; queued: number; exported: number; unchanged: number; refused: number; error_code: string | null; diverged: boolean };
export type GitTest = { destination_id: string; ok: boolean; error_code: string | null; branch_exists: boolean | null };
export type DestinationDraft = {
  name: string; url: string; branch: string; base_dir: string; author_name: string; author_email: string; credential_id: string; ssh_host_key: string;
};

export const MAX_DESTINATIONS = 4; // limite do SERVER por organização

export function urlScheme(url: string): 'ssh' | 'https' | '' {
  const text = url.trim().toLowerCase();
  return text.startsWith('ssh://') ? 'ssh' : text.startsWith('https://') ? 'https' : '';
}

export const STATES: Record<GitState, { label: string; tone: Tone }> = {
  idle: { label: 'Aguardando', tone: 'neutral' },
  ok: { label: 'Em dia', tone: 'ok' },
  retrying: { label: 'Tentando de novo', tone: 'warn' },
  diverged: { label: 'Divergente: parado', tone: 'err' },
  git_unavailable: { label: 'Sem git no SERVER', tone: 'err' },
};

export const ITEM_STATES: Record<GitItemState, { label: string; tone: Tone }> = {
  pending: { label: 'Aguardando', tone: 'info' },
  exported: { label: 'Exportada', tone: 'ok' },
  unchanged: { label: 'Sem mudança', tone: 'neutral' },
  refused: { label: 'Recusada', tone: 'err' },
  gone: { label: 'Removida pela retenção', tone: 'neutral' },
};

// Códigos fixos do SERVER (status do destino, resultado de execução e teste, item recusado). Código novo aparece sem descrição.
const ERRORS: Record<string, string> = {
  diverged: 'O repositório remoto não contém mais o último commit que o SERVER enviou (histórico reescrito, ramo trocado ou apagado). A exportação parou até alguém reconhecer a divergência.',
  remote_unreachable: 'O remoto não respondeu ou recusou: rede, chave de host ou credencial (o SERVER não distingue de propósito).',
  host_key_rejected: 'A chave do servidor não confere com a fixada: nada foi enviado.',
  authentication_failed: 'O remoto recusou a credencial.',
  remote_error: 'O remoto respondeu com um erro.',
  remote_moved: 'O remoto mudou durante o envio; a próxima execução tenta de novo.',
  timeout: 'Tempo esgotado falando com o remoto.',
  local_error: 'Erro local no SERVER ao preparar a cópia de trabalho do repositório.',
  git_unavailable: 'O SERVER não encontrou o programa git.',
  host_allowlist_required: 'A instalação não definiu a lista de hosts permitidos: nenhum destino é alcançável.',
  host_not_allowed: 'O host do destino não está na lista de hosts permitidos da instalação.',
  url_not_allowed: 'O endereço do destino não é aceito.',
  credential_unavailable: 'A credencial do destino não está disponível (apagada, expirada ou de outra finalidade).',
  credential_key_missing: 'O SERVER está sem a chave de cifra de credenciais.',
  credential_unsupported: 'A credencial não serve a este destino (chave SSH com frase-senha não é suportada).',
  secret_detected: 'O texto sanitizado ainda parecia conter um segredo: a versão não foi exportada (as demais seguem).',
  busy: 'O SERVER estava com todas as vagas de trabalho Git ocupadas.',
  rate_limited: 'Testes demais em pouco tempo.',
};

/** Descrição de um código fixo; sem código, "sem código informado"; código desconhecido nunca é omitido. */
export function errorMessage(code: string | null | undefined): string {
  if (!code) return 'Sem código informado.';
  return ERRORS[code] ?? `Código ${code} (sem descrição nesta versão da tela).`;
}

export function shortCommit(sha: string | null | undefined): string {
  return sha ? sha.slice(0, 10) : '—';
}

export function draftOf(destination: GitDestination | null): DestinationDraft {
  return {
    name: destination?.name ?? '', url: destination?.url ?? '', branch: destination?.branch ?? 'main', base_dir: destination?.base_dir ?? '',
    author_name: destination?.author_name ?? 'Tarântula', author_email: destination?.author_email ?? '', credential_id: destination?.credential_id ?? '', ssh_host_key: '',
  };
}

/**
 * O que o PATCH leva: só os campos que mudaram (o SERVER mantém o omitido e valida o resultado inteiro). A chave do host só vai se
 * foi digitada uma nova (a atual nunca é reenviada) e só para ssh://. `base_dir` vazio é a raiz do repositório e conta como mudança.
 */
export function changedFields(original: GitDestination, draft: DestinationDraft): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of ['name', 'url', 'branch', 'base_dir', 'author_name', 'author_email'] as const) {
    const value = draft[key].trim();
    if (value !== original[key]) out[key] = value;
  }
  if (draft.credential_id !== '' && draft.credential_id !== (original.credential_id ?? '')) out.credential_id = draft.credential_id;
  const key = draft.ssh_host_key.trim();
  if (key !== '' && urlScheme(draft.url) === 'ssh') out.ssh_host_key = key;
  return out;
}

/** Corpo da criação: tudo trimado; chave de host só em ssh:// e só se informada. */
export function createBody(draft: DestinationDraft): Record<string, string> {
  const body: Record<string, string> = {
    name: draft.name.trim(), url: draft.url.trim(), branch: draft.branch.trim(), base_dir: draft.base_dir.trim(),
    author_name: draft.author_name.trim(), author_email: draft.author_email.trim(), credential_id: draft.credential_id,
  };
  const key = draft.ssh_host_key.trim();
  if (key !== '' && urlScheme(draft.url) === 'ssh') body.ssh_host_key = key;
  return body;
}

/** Atraso da versão mais antiga na fila, em linguagem natural. */
export function lagText(seconds: number | null | undefined): string {
  if (seconds == null || seconds <= 0) return 'nada aguardando';
  if (seconds < 120) return `${seconds} s`;
  if (seconds < 7200) return `${Math.floor(seconds / 60)} min`;
  if (seconds < 172800) return `${Math.floor(seconds / 3600)} h`;
  return `${Math.floor(seconds / 86400)} dias`;
}

/** Resumo de uma execução manual; `failed` nunca se apresenta como sucesso. */
export function runSummary(run: GitRun): { tone: Tone; text: string } {
  if (run.result === 'failed') {
    return { tone: 'err', text: `A execução falhou: ${errorMessage(run.error_code)}${run.diverged ? ' O destino parou por divergência.' : ''} O SERVER registrou a falha e tenta de novo com intervalo crescente.` };
  }
  if (run.result === 'idle') return { tone: 'neutral', text: 'Nada a exportar agora: não há versão sanitizada aguardando.' };
  const parts = [`${run.exported} ${run.exported === 1 ? 'exportada' : 'exportadas'}`, `${run.unchanged} sem mudança`];
  if (run.refused > 0) parts.push(`${run.refused} ${run.refused === 1 ? 'recusada' : 'recusadas'} (veja a lista abaixo)`);
  return { tone: run.refused > 0 ? 'warn' : 'ok', text: `Execução concluída pelo SERVER: ${parts.join(', ')}.` };
}

export function testSummary(test: GitTest): { tone: Tone; text: string } {
  if (!test.ok) return { tone: 'err', text: `A conexão não foi estabelecida: ${errorMessage(test.error_code)}` };
  if (test.branch_exists === false) return { tone: 'warn', text: 'Conexão ok, mas o ramo ainda não existe no remoto: a primeira exportação o cria.' };
  return { tone: 'ok', text: 'Conexão ok e o ramo existe no remoto. Nada foi clonado nem gravado.' };
}

export const WARNINGS: Record<string, string> = {
  base_dir_changed_previous_files_remain: 'O diretório-base mudou: os arquivos já exportados continuam no diretório antigo do repositório (nada foi movido nem removido) e as próximas versões vão para o novo.',
};

// Operações do detalhe do dispositivo (03-T20/T21): tipos das leituras do SERVER (admin.openapi.yaml: Collection, AssetHostKey,
// AssetRestTrust, AssetTransportPolicy, AssetCredential) e os textos de cada estado. Funções puras (o teste Node as executa); só
// sintaxe apagável. Conteúdo do SERVER é DADO: nada aqui devolve HTML. Segredo nenhum passa por estes tipos.
import type { Tone } from './labels';
import type { Panel } from './configView';

export type Model = { model_sha256: string; model_id: string; version: number; vendor: string; platform: string; title: string | null };
export type JobState = 'accepted' | 'dispatched' | 'running' | 'completed' | 'failed' | 'uncertain' | 'cancelled';
export type Job = {
  id: string; state: JobState; attempt: number; progress: number; cancel_requested: boolean; failure_code: string | null;
  closed_reason: string | null; waiting_reason: string | null; accepted_at_unix_seconds: number | null; started_at_unix_seconds: number | null;
  finished_at_unix_seconds: number | null; authorized_until_unix_seconds: number | null;
  result: { outcome: 'changed' | 'unchanged' | 'failed' | null; version_id: string | null; error_code: string | null; observed_skewed: boolean } | null;
};
export type CollectionRow = {
  id: string; mode: 'asset' | 'batch'; requested_by: string; asset_count: number; created_at_unix_seconds: number | null;
  model_sha256: string | null; flow: string | null; job: Job;
};
export type Recent = { state: 'ready' | 'forbidden' | 'not_found' | 'unavailable' | 'invalid'; data: CollectionRow[]; nextCursor: string | null; scanned: number };
export type CollectOps = { models: Panel<Model[]> & { truncated: boolean }; preferredModel: string | null; recent: Recent };

export type HostKey = {
  id: string; asset_id: string; algorithm: string; fingerprint: string; state: 'candidate' | 'approved' | 'revoked';
  approved_at_unix_seconds: number | null; revoked_at_unix_seconds: number | null; first_seen_at_unix_seconds: number; last_seen_at_unix_seconds: number;
  seen_count: number; revision: number;
};
export type RestTrust = {
  asset_id: string; certificate_sha256: string; state: 'approved' | 'revoked'; bound_ip: string; approved_at_unix_seconds: number;
  revoked_reason: 'administrator' | 'management_ip_changed' | null; revoked_at_unix_seconds: number | null; revision: number;
};
export type OrgTransport = { organization_id: string; telnet_enabled: boolean; revision: number };
export type AssetTransport = { asset_id: string; telnet_enabled: boolean; organization_telnet_enabled: boolean; telnet_allowed: boolean; revision: number };
export type CredentialType = 'ssh_password' | 'ssh_key' | 'telnet_password' | 'snmp_v2c' | 'snmp_v3' | 'https_token' | 'https_basic';
export type LinkedCredential = {
  asset_id: string; credential_id: string; priority: number; revision: number; name: string; type: CredentialType; state: 'active' | 'expired';
  expires_at_unix_seconds: number | null;
};
export type CredentialProfile = { id: string; name: string; type: CredentialType; state: 'active' | 'expired'; expires_at_unix_seconds: number | null };
export type SecurityOps = {
  isAdministrator: boolean; orgTransport: Panel<OrgTransport | null>; assetTransport: Panel<AssetTransport | null>;
  hostKeys: Panel<HostKey[]> | null; restTrust: Panel<RestTrust | null> | null;
  credentials: { links: Panel<LinkedCredential[]>; profiles: Panel<CredentialProfile[]> & { truncated: boolean } } | null;
};
export type Operations = { collect: CollectOps | null; security: SecurityOps | null };

export const JOB_STATES: Record<string, { label: string; tone: Tone }> = {
  accepted: { label: 'Aceita, aguardando', tone: 'info' },
  dispatched: { label: 'Enviada ao AGENT', tone: 'info' },
  running: { label: 'Em execução', tone: 'info' },
  completed: { label: 'Concluída', tone: 'ok' },
  failed: { label: 'Falhou', tone: 'err' },
  uncertain: { label: 'Resultado incerto', tone: 'warn' },
  cancelled: { label: 'Cancelada', tone: 'neutral' },
};
export function jobState(job: Pick<Job, 'state' | 'cancel_requested'>): { label: string; tone: Tone } {
  if (job.cancel_requested && ['accepted', 'dispatched', 'running'].includes(job.state)) return { label: 'Cancelamento pedido', tone: 'warn' };
  return JOB_STATES[job.state] ?? { label: job.state, tone: 'neutral' };
}

/** A tarefa ainda anda sozinha (o SERVER ou o AGENT vão mudá-la): é o que a tela renova. `uncertain` espera uma pessoa. */
export function jobOpen(job: Pick<Job, 'state'>): boolean {
  return job.state === 'accepted' || job.state === 'dispatched' || job.state === 'running';
}
/** Só tarefa aberta e sem cancelamento já pedido oferece "Cancelar". */
export function jobCancellable(job: Pick<Job, 'state' | 'cancel_requested'>): boolean {
  return jobOpen(job) && !job.cancel_requested;
}
export function openIds(rows: CollectionRow[]): string[] {
  return rows.filter((row) => jobOpen(row.job)).map((row) => row.id);
}

const WAITING: Record<string, string> = {
  no_agent_assigned: 'Nenhum AGENT atende este dispositivo: a coleta fica esperando até um AGENT ser atribuído.',
  agent_offline: 'O AGENT deste dispositivo está offline: a coleta começa quando ele voltar.',
  awaiting_agent: 'Aguardando o AGENT buscar a tarefa.',
  organization_suspended: 'A organização está suspensa: a tarefa aceita espera, e a suspensão não a cancela.',
  asset_unavailable: 'O dispositivo está indisponível (descomissionado ou sem IP de gerenciamento).',
  needs_decision: 'Aguardando decisão manual. O AGENT sumiu durante a execução e o SERVER não repete a coleta sozinho; esta tela ainda não oferece a decisão, e o equipamento pode ter sido tocado.',
};
export function waitingText(reason: string | null | undefined): string | null {
  if (!reason) return null;
  return WAITING[reason] ?? `Espera registrada pelo SERVER (${reason}).`;
}

const CLOSED: Record<string, string> = {
  authorization_expired: 'A permissão de coleta venceu antes de a tarefa começar; o SERVER a encerrou sem executar.',
  cancel_unanswered: 'O cancelamento foi pedido e o AGENT não respondeu antes de a tarefa expirar.',
};
export function closedText(reason: string | null | undefined): string | null {
  return reason ? (CLOSED[reason] ?? `Encerrada pelo SERVER (${reason}).`) : null;
}

/** Motivo de uma tarefa que falhou: código do resultado, depois o da tarefa; sempre com o código à mostra. */
const FAILURES: Record<string, string> = {
  rest_trust_missing: 'O dispositivo não tem âncora TLS aprovada (aba Segurança): nenhuma credencial foi enviada.',
  operator_resolved: 'Uma pessoa encerrou a tarefa como falha depois da decisão manual.',
};
export function failureText(job: Pick<Job, 'failure_code' | 'result'>, describe: (code: string | null) => string): { text: string; code: string | null } {
  const code = job.result?.error_code ?? job.failure_code ?? null;
  return { text: code && FAILURES[code] ? FAILURES[code] : describe(code), code };
}

export function outcomeText(job: Pick<Job, 'result' | 'state'>): string | null {
  const outcome = job.result?.outcome;
  if (job.state !== 'completed' && outcome !== 'failed') return null;
  if (outcome === 'changed') return 'Gerou uma nova versão da configuração.';
  if (outcome === 'unchanged') return 'Configuração igual à versão atual; nenhuma versão nova.';
  if (outcome === 'failed') return 'O AGENT terminou, mas a coleta não trouxe a configuração.';
  return null;
}

/** Texto da etapa para leitores de tela e para o rótulo da barra (a cor nunca é a única informação). */
export function progressText(job: Pick<Job, 'state' | 'progress'>): string {
  if (job.state === 'completed') return '100%';
  return jobOpen(job) ? `${Math.max(0, Math.min(100, job.progress))}%` : '—';
}

export function modelLabel(model: Model): string {
  return `${model.title || model.model_id} · v${model.version} · ${model.vendor}/${model.platform}`;
}

/** Preferido (o modelo da última versão coletada) se ainda está na lista; senão nada: a pessoa escolhe. */
export function initialModel(models: Model[], preferred: string | null): string {
  return preferred && models.some((model) => model.model_sha256 === preferred) ? preferred : '';
}

export const ALGORITHMS: Record<string, string> = {
  'ssh-ed25519': 'Ed25519', 'ecdsa-sha2-nistp256': 'ECDSA P-256', 'ecdsa-sha2-nistp384': 'ECDSA P-384', 'ecdsa-sha2-nistp521': 'ECDSA P-521', 'ssh-rsa': 'RSA',
};
export const HOST_KEY_STATES: Record<string, { label: string; tone: Tone }> = {
  approved: { label: 'Aprovada', tone: 'ok' }, candidate: { label: 'Candidata (não confiável)', tone: 'warn' }, revoked: { label: 'Revogada', tone: 'neutral' },
};
/** Aprovada, depois candidatas, depois revogadas: o SERVER já entrega assim; a tela só não depende disso para o resumo. */
export function hostKeyGroups(keys: HostKey[]): { approved: HostKey[]; candidates: HostKey[]; revoked: HostKey[] } {
  return {
    approved: keys.filter((key) => key.state === 'approved'),
    candidates: keys.filter((key) => key.state === 'candidate'),
    revoked: keys.filter((key) => key.state === 'revoked'),
  };
}
/** Já existe uma aprovada do mesmo algoritmo: aprovar a candidata a revoga na mesma transação. */
export function replacedBy(keys: HostKey[], candidate: HostKey): HostKey | null {
  return keys.find((key) => key.state === 'approved' && key.algorithm === candidate.algorithm && key.id !== candidate.id) ?? null;
}

export const CREDENTIAL_TYPES: Record<CredentialType, string> = {
  ssh_password: 'SSH com senha', ssh_key: 'SSH com chave', telnet_password: 'Telnet com senha', snmp_v2c: 'SNMP v2c', snmp_v3: 'SNMP v3',
  https_token: 'HTTPS com token', https_basic: 'HTTPS básico',
};
export function credentialTypeLabel(type: string): string {
  return CREDENTIAL_TYPES[type as CredentialType] ?? type;
}
/** Próxima prioridade livre (as ligações são no máximo 8; a prioridade vai de 1 a 100). */
export function nextPriority(links: LinkedCredential[]): number {
  return Math.min(100, links.reduce((highest, link) => Math.max(highest, link.priority), 0) + 1);
}

export const REST_TRUST_REASONS: Record<string, string> = {
  administrator: 'revogada por um administrador',
  management_ip_changed: 'revogada porque o IP de gerenciamento do dispositivo mudou',
};

export const SHA256_HEX = /^[0-9a-f]{64}$/;
export const HOST_FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
/** Normaliza o que se cola (espaços e maiúsculas) antes de validar; o SERVER valida de novo. */
export function cleanHash(value: string): string {
  return value.replace(/\s+/g, '').toLowerCase();
}

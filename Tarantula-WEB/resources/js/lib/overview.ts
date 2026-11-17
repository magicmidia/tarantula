// Visão geral operacional (03-T21): coletas e AGENTs como o SERVER os entrega. Só soma e agrupa o que veio; nenhum número é
// inventado e nada aqui decide autorização. Funções puras (o teste Node as executa; só sintaxe apagável).
import { subjectText, typeLabel } from './alerts.ts';
import type { Tone } from './labels';

export type CollectionCounts = { accepted: number; dispatched: number; running: number; completed: number; failed: number; uncertain: number; cancelled: number };
export type CollectionItem = { id: string; mode: 'asset' | 'batch'; requested_by: string; asset_count: number; created_at_unix_seconds: number; counts: CollectionCounts };
export type AgentStorage = { level: 'ok' | 'low' | 'full'; free_mib: number; collection_paused: boolean; reported_at_unix_seconds: number };
export type AgentRow = {
  id: string; label: string | null; binding_status: 'active' | 'revoked' | 'suspended'; identity_status: 'active' | 'revoked';
  presence: { state: 'online' | 'delayed' | 'offline'; last_seen_at_unix_seconds: number | null };
  reported: { version: string | null; platform: string | null; reported_at_unix_seconds: number | null };
  /** Último estado do volume que o próprio AGENT relatou (REQ-019, DEC-025); null enquanto nunca relatou. */
  storage: AgentStorage | null;
};
export type Bucket = { start: number; completed: number; failed: number; uncertain: number; open: number; cancelled: number };

export const HOUR = 3600;
export const WINDOW_HOURS = 24;

const ZERO: CollectionCounts = { accepted: 0, dispatched: 0, running: 0, completed: 0, failed: 0, uncertain: 0, cancelled: 0 };

export function sumCounts(items: Pick<CollectionItem, 'counts'>[]): CollectionCounts {
  const total = { ...ZERO };
  for (const item of items) for (const key of Object.keys(ZERO) as (keyof CollectionCounts)[]) total[key] += item.counts[key] ?? 0;
  return total;
}

/** Trabalhos ainda sem desfecho (aceito, entregue ao AGENT ou em execução). */
export const openJobs = (counts: CollectionCounts): number => counts.accepted + counts.dispatched + counts.running;

/** Trabalhos com desfecho (concluído, falhou, incerto ou cancelado). */
export const closedJobs = (counts: CollectionCounts): number => counts.completed + counts.failed + counts.uncertain + counts.cancelled;

/** Pedidos criados dentro da janela (as últimas 24 h até `nowSeconds`). */
export function withinWindow<T extends Pick<CollectionItem, 'created_at_unix_seconds'>>(items: T[], nowSeconds: number, hours = WINDOW_HOURS): T[] {
  return items.filter((item) => item.created_at_unix_seconds <= nowSeconds && nowSeconds - item.created_at_unix_seconds < hours * HOUR);
}

/**
 * Uma barra por hora, da mais antiga à mais nova (a última termina em `nowSeconds`), pela hora em que o pedido foi ACEITO
 * no SERVER; os trabalhos de cada pedido entram pelo estado em que estão. Pedido fora da janela não conta.
 */
export function hourlyBuckets(items: CollectionItem[], nowSeconds: number, hours = WINDOW_HOURS): Bucket[] {
  const buckets: Bucket[] = Array.from({ length: hours }, (_, i) => ({ start: nowSeconds - (hours - i) * HOUR, completed: 0, failed: 0, uncertain: 0, open: 0, cancelled: 0 }));
  for (const item of withinWindow(items, nowSeconds, hours)) {
    const index = hours - 1 - Math.floor((nowSeconds - item.created_at_unix_seconds) / HOUR);
    const bucket = buckets[index];
    if (!bucket) continue;
    bucket.completed += item.counts.completed;
    bucket.failed += item.counts.failed;
    bucket.uncertain += item.counts.uncertain;
    bucket.cancelled += item.counts.cancelled;
    bucket.open += openJobs(item.counts);
  }
  return buckets;
}

export const bucketTotal = (bucket: Bucket): number => bucket.completed + bucket.failed + bucket.uncertain + bucket.open + bucket.cancelled;

export const PRESENCE: Record<string, { label: string; tone: Tone }> = {
  online: { label: 'Conectado', tone: 'ok' },
  delayed: { label: 'Atrasado', tone: 'warn' },
  offline: { label: 'Sem contato', tone: 'err' },
};

/** Selo do AGENT: vínculo que não está ativo é histórico e vem antes da presença (que o SERVER já força para offline). */
export function agentPill(agent: Pick<AgentRow, 'binding_status' | 'identity_status' | 'presence'>): { label: string; tone: Tone } {
  if (agent.identity_status === 'revoked') return { label: 'Identidade revogada', tone: 'neutral' };
  if (agent.binding_status === 'revoked') return { label: 'Vínculo revogado', tone: 'neutral' };
  if (agent.binding_status === 'suspended') return { label: 'Vínculo suspenso', tone: 'neutral' };
  return PRESENCE[agent.presence.state] ?? { label: agent.presence.state, tone: 'neutral' };
}

export const STORAGE: Record<AgentStorage['level'], { label: string; tone: Tone }> = {
  ok: { label: 'ok', tone: 'ok' },
  low: { label: 'baixo', tone: 'warn' },
  full: { label: 'cheio', tone: 'err' },
};

/** "Armazenamento: cheio/baixo/ok" do AGENT (o que ele mesmo relatou; não é medição do SERVER); sem relato = null. */
export function storagePill(storage: AgentStorage | null): { label: string; tone: Tone } | null {
  const known = storage ? STORAGE[storage.level] : undefined;
  return known ? { label: `Armazenamento: ${known.label}`, tone: known.tone } : null;
}

/** Só os AGENTs com vínculo e identidade ativos entram na contagem de "conectados". */
export function agentCounts(agents: AgentRow[]): { active: number; online: number; delayed: number; offline: number; history: number } {
  const out = { active: 0, online: 0, delayed: 0, offline: 0, history: 0 };
  for (const agent of agents) {
    if (agent.binding_status !== 'active' || agent.identity_status !== 'active') { out.history += 1; continue; }
    out.active += 1;
    out[agent.presence.state] += 1;
  }
  return out;
}

/** "há 3 min" a partir de segundos Unix; sem contato registrado = null. */
export function ago(seconds: number | null, nowSeconds: number): string | null {
  if (seconds === null) return null;
  const delta = Math.max(0, nowSeconds - seconds);
  if (delta < 60) return 'há instantes';
  if (delta < HOUR) return `há ${Math.floor(delta / 60)} min`;
  if (delta < 86400) return `há ${Math.floor(delta / HOUR)} h`;
  return `há ${Math.floor(delta / 86400)} d`;
}

// --- Visão geral (03-T21): o bloco `operational` que o OverviewController monta, e o que dele se conclui. ---
type Failed = { state: 'forbidden' | 'unavailable' };
export type Operational = {
  state: 'ready' | 'not_loaded';
  jobs: ({ state: 'ready'; items: CollectionItem[]; truncated: boolean } | Failed) | null;
  agents: ({ state: 'ready'; items: AgentRow[]; truncated: boolean } | Failed) | null;
  credentials: ({ state: 'ready'; expired: number; soon: number; first: { id: string; name: string; state: 'active' | 'expired'; expires_at_unix_seconds: number | null }[]; truncated: boolean } | Failed) | null;
  retention: ({ state: 'ready'; enabled: boolean; max_age_days: number | null; keep_versions: number | null } | Failed) | null;
  compliance: ({ state: 'ready'; totals: ComplianceTotals } | Failed) | null;
  alerts: ({ state: 'ready'; open_critical: number; open_total: number; first: AlertBrief[] } | Failed) | null;
  changes: ({ state: 'ready'; items: ChangeItem[]; truncated: boolean } | Failed) | null;
};

// --- KPIs "Em conformidade", "Alertas críticos" e "Mudanças de config": só leem o que o SERVER devolveu. ---
export type ComplianceTotals = { compliant: number; violation: number; not_applicable: number; insufficient_data: number; error: number; percent_compliant: number | null };
export type AlertBrief = { id: string; type: string; subject: { kind: string; id: string; hostname: string | null } };
export type ChangeItem = { id: string; asset_id: string; origin: string; state: string; requested_by: string | null; created_at_unix_seconds: number };

/** Texto do KPI quando a fonte não está pronta; `null` quando está. Nenhum caso vira zero. */
export function kpiProblem(organizationChosen: boolean, op: { state: string } | null | undefined, source: { state: string } | null | undefined, what: string): string | null {
  if (!organizationChosen) return 'escolha uma organização';
  if (!op || op.state === 'not_loaded') return 'carregue os dados detalhados';
  if (source?.state === 'forbidden') return `sem permissão para ver ${what}`;
  return source?.state === 'ready' ? null : 'SERVER não respondeu';
}

/**
 * Percentual como o SERVER calculou (`compliant / (compliant + violation)`); a barra divide os resultados que contam (sem "não se
 * aplica"): conforme, sem dados suficientes e violação/erro. Nada decidido = sem percentual, e o texto diz.
 */
export function complianceKpi(totals: ComplianceTotals): { value: string | null; bar: { ok: number; warn: number; err: number } | null; note: string } {
  const base = totals.compliant + totals.violation + totals.insufficient_data + totals.error;
  const bar = base === 0 ? null : { ok: (totals.compliant / base) * 100, warn: (totals.insufficient_data / base) * 100, err: ((totals.violation + totals.error) / base) * 100 };
  const note = base === 0 ? 'nenhuma regra avaliada ainda' : `${totals.violation} divergentes · ${totals.error} falhas · ${totals.insufficient_data} sem dados`;
  return { value: totals.percent_compliant === null ? null : totals.percent_compliant.toFixed(1).replace('.', ','), bar, note };
}

/** Críticos abertos "de N abertos", os tipos distintos e os dispositivos (ou o que o SERVER apontou) dos primeiros críticos. */
export function alertsKpi(alerts: { open_critical: number; open_total: number; first: AlertBrief[] }): { value: number; of: number; note: string; subjects: string[] } {
  const types = [...new Set(alerts.first.map((alert) => typeLabel(alert.type)))];
  return { value: alerts.open_critical, of: alerts.open_total, note: alerts.open_critical === 0 ? 'nenhum alerta crítico aberto' : types.join(' · '), subjects: alerts.first.map((alert) => subjectText(alert.subject)) };
}

/** Mudanças aceitas nas últimas 24 h: falhas e incertas à parte; dispositivos e solicitantes distintos (a automática não tem pessoa). */
export function changesWindow(items: ChangeItem[], nowSeconds: number): { count: number; problems: number; devices: number; authors: number } {
  const inside = withinWindow(items, nowSeconds);
  return {
    count: inside.length,
    problems: inside.filter((item) => item.state === 'failed' || item.state === 'uncertain').length,
    devices: new Set(inside.map((item) => item.asset_id)).size,
    authors: new Set(inside.flatMap((item) => (item.requested_by ? [item.requested_by] : []))).size,
  };
}

/** Pedidos da janela de 24 h e a soma dos estados dos seus trabalhos. */
export function jobsWindow(items: CollectionItem[], nowSeconds: number): { requests: number; counts: CollectionCounts; jobs: number } {
  const inside = withinWindow(items, nowSeconds);
  const counts = sumCounts(inside);
  return { requests: inside.length, counts, jobs: openJobs(counts) + closedJobs(counts) };
}

export type Attention = { key: string; tone: Tone; title: string; detail: string; href: string | null };
const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** Pontos de atenção calculados dos dados reais acima (não há mecanismo de alertas ainda): vazio = nada a apontar. */
export function attentionItems(op: Operational, nowSeconds: number, organizationBase: string, canManageAgents = true): Attention[] {
  const items: Attention[] = [];
  const credentials = op.credentials;
  if (credentials?.state === 'ready') {
    if (credentials.expired > 0) items.push({ key: 'cred-expired', tone: 'err', title: plural(credentials.expired, 'credencial expirada', 'credenciais expiradas'), detail: 'O SERVER não usa perfis expirados: renove a validade ou rotacione o segredo.', href: `${organizationBase}/credentials` });
    if (credentials.soon > 0) items.push({ key: 'cred-soon', tone: 'warn', title: `${plural(credentials.soon, 'credencial vence', 'credenciais vencem')} em 7 dias`, detail: credentials.first.filter((c) => c.state === 'active').map((c) => c.name).join(', '), href: `${organizationBase}/credentials` });
  }
  const agents = op.agents;
  if (agents?.state === 'ready') {
    const counts = agentCounts(agents.items);
    if (counts.offline > 0) items.push({ key: 'agent-offline', tone: 'err', title: `${plural(counts.offline, 'AGENT sem contato', 'AGENTs sem contato')} com o SERVER`, detail: 'Um AGENT sem contato pode estar coletando isolado; o que ele guarda chega quando voltar.', href: canManageAgents ? `${organizationBase}/agent-enrollment-grants` : null });
    const active = agents.items.filter((agent) => agent.binding_status === 'active' && agent.identity_status === 'active');
    const full = active.filter((agent) => agent.storage?.level === 'full').length;
    const low = active.filter((agent) => agent.storage?.level === 'low').length;
    if (full > 0) items.push({ key: 'agent-storage-full', tone: 'err', title: `${plural(full, 'AGENT com o armazenamento cheio', 'AGENTs com o armazenamento cheio')}`, detail: 'As novas coletas estão pausadas e descoberta, teste de porta e mudança falham com storage_full; o que já foi guardado não é descartado. Libere espaço no volume do AGENT.', href: null });
    if (low > 0) items.push({ key: 'agent-storage-low', tone: 'warn', title: plural(low, 'AGENT com pouco armazenamento', 'AGENTs com pouco armazenamento'), detail: 'O volume está abaixo do limiar de retomada: ao passar do limite de pausa as novas coletas param.', href: null });
    if (counts.delayed > 0) items.push({ key: 'agent-delayed', tone: 'warn', title: plural(counts.delayed, 'AGENT atrasado', 'AGENTs atrasados'), detail: 'O último contato está mais antigo que o esperado.', href: canManageAgents ? `${organizationBase}/agent-enrollment-grants` : null });
  }
  const jobs = op.jobs;
  if (jobs?.state === 'ready') {
    const { counts } = jobsWindow(jobs.items, nowSeconds);
    if (counts.failed > 0) items.push({ key: 'jobs-failed', tone: 'err', title: `${plural(counts.failed, 'trabalho de coleta falhou', 'trabalhos de coleta falharam')} nas últimas 24 h`, detail: 'Abra o dispositivo para ver o motivo da falha.', href: null });
    if (counts.uncertain > 0) items.push({ key: 'jobs-uncertain', tone: 'warn', title: `${plural(counts.uncertain, 'trabalho incerto', 'trabalhos incertos')} nas últimas 24 h`, detail: 'O AGENT sumiu durante a execução: o SERVER não repete sozinho, uma pessoa decide.', href: null });
  }
  const retention = op.retention;
  if (retention?.state === 'ready' && !retention.enabled) items.push({ key: 'retention-off', tone: 'info', title: 'Retenção do histórico desligada', detail: 'Nenhuma versão é removida: o histórico cresce até alguém ligar a retenção.', href: `${organizationBase}/retention` });
  return items;
}

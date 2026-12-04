// Agendamentos e janelas (03-T14/04-T12/04-T14): só apresentação. Próxima execução, validade da autorização, estado efetivo e quem pode
// são calculados pelo SERVER; aqui ficam rótulos, tons e o que o botão oferece (o SERVER recusa o resto). Funções puras (teste Node).
import type { Tone } from './labels';

export type Schedule = {
  id: string; kind: string; name: string; state: string; effective_state: string | null; revision: number | null; model_sha256: string | null; flow: string | null;
  target: { asset_id?: string | null; policy_id?: string | null; filter?: Record<string, string | null> } | null;
  cadence: { type?: string; expression?: string | null; time_zone?: string | null; seconds?: number | null } | null;
  starts_at_unix_seconds: number | null; ends_at_unix_seconds: number | null;
  authorization: { authorized_by?: string | null; authorized_until_unix_seconds?: number; in_force?: boolean } | null;
  next_run_at_unix_seconds: number | null; managed_by: string | null;
};
export type Execution = {
  id: string; source: string | null; kind: string | null; internal: boolean | null; asset_id: string | null; state: string | null; failure_code: string | null; closed_reason: string | null;
  absorbed_slots: number | null; scheduled_at_unix_seconds: number | null; recorded_at_unix_seconds: number | null; started_at_unix_seconds: number | null; finished_at_unix_seconds: number | null;
  planned: number | null; done: number | null; failed: number | null; result: { outcome?: string } | null;
};
export type ChangeWindow = {
  id: string; name: string; state: string; enabled: boolean; revision: number; scope: { kind?: string; values?: string[] }; cron: string; time_zone: string; duration_minutes: number;
  valid_from_unix_seconds: number | null; valid_until_unix_seconds: number | null;
};

export const KINDS: Record<string, string> = { config: 'Coleta de configuração', facts: 'Coleta de fatos', policy_evaluation: 'Avaliação de política', status: 'Status (legado)', retention_purge: 'Limpeza diária do histórico de status' };
export const EFFECTIVE: Record<string, { label: string; tone: Tone }> = {
  running: { label: 'Ativa', tone: 'ok' }, paused: { label: 'Pausada', tone: 'neutral' }, removed: { label: 'Removida', tone: 'neutral' },
  authorization_expired: { label: 'Autorização vencida', tone: 'err' }, ended: { label: 'Encerrada', tone: 'neutral' }, not_started: { label: 'Ainda não começou', tone: 'info' },
};
export const effectiveOf = (schedule: Pick<Schedule, 'effective_state' | 'state'>) => EFFECTIVE[schedule.effective_state ?? schedule.state] ?? { label: schedule.effective_state ?? schedule.state, tone: 'neutral' as Tone };

export const EXECUTION_STATES: Record<string, { label: string; tone: Tone }> = {
  pending: { label: 'Aguardando', tone: 'neutral' }, running: { label: 'Em execução', tone: 'info' }, cancel_requested: { label: 'Cancelamento pedido', tone: 'warn' }, completed: { label: 'Concluída', tone: 'ok' },
  succeeded: { label: 'Concluída', tone: 'ok' }, failed: { label: 'Falhou', tone: 'err' }, cancelled: { label: 'Cancelada', tone: 'neutral' },
};
export const executionState = (state: string | null) => (state ? EXECUTION_STATES[state] ?? { label: state, tone: 'neutral' as Tone } : { label: 'Registrada', tone: 'neutral' as Tone });
const TERMINAL = new Set(['completed', 'succeeded', 'failed', 'cancelled', 'expired', 'closed', 'rejected', 'superseded']);
/** Só oferece "Cancelar" a uma execução que ainda não terminou; o SERVER responde `execution_finished` se já tiver terminado. */
export const cancellable = (execution: Pick<Execution, 'state' | 'finished_at_unix_seconds'>): boolean =>
  execution.finished_at_unix_seconds === null && !(execution.state && TERMINAL.has(execution.state)) && execution.state !== 'cancel_requested';

export function cadenceText(cadence: Schedule['cadence']): string {
  if (!cadence) return '—';
  if (cadence.type === 'cron') return `cron ${cadence.expression ?? ''} (${cadence.time_zone ?? ''})`;
  if (cadence.type === 'interval' && cadence.seconds) return `a cada ${intervalText(cadence.seconds)}`;
  return '—';
}
export function intervalText(seconds: number): string {
  if (seconds % 86400 === 0) return `${seconds / 86400} d`;
  if (seconds % 3600 === 0) return `${seconds / 3600} h`;
  if (seconds % 60 === 0) return `${seconds / 60} min`;
  return `${seconds} s`;
}

/** Alvo: dispositivo, filtro ou política (nome vindo do SERVER por id; sem o nome, o id). */
export function targetText(schedule: Pick<Schedule, 'kind' | 'target'>, names: Record<string, string> = {}): string {
  const target = schedule.target;
  if (schedule.kind === 'policy_evaluation') return target?.policy_id ? `política ${names[target.policy_id] ?? target.policy_id}` : 'todas as políticas ativas';
  if (target?.asset_id) return `dispositivo ${names[target.asset_id] ?? target.asset_id}`;
  const filter = Object.entries(target?.filter ?? {}).filter(([, v]) => v).map(([k, v]) => `${{ site_id: 'site', tag: 'etiqueta', model: 'modelo' }[k] ?? k} ${v}`);
  return filter.length ? `filtro: ${filter.join(', ')}` : '—';
}

/** O que a linha oferece. O SERVER decide cada ato; `managed_by: policy` só pausa/retoma (editar e excluir dão 409); o status legado é só leitura. */
export function scheduleActions(schedule: Pick<Schedule, 'kind' | 'state' | 'managed_by' | 'revision'>, isAdmin: boolean) {
  const readonly = schedule.kind === 'status' || schedule.managed_by === 'status_schedules' || schedule.revision === null;
  const removed = schedule.state === 'removed';
  const live = isAdmin && !readonly && !removed;
  return {
    pause: live && schedule.state === 'active', resume: live && schedule.state === 'paused', run: live && schedule.state === 'active',
    edit: live && schedule.managed_by !== 'policy', remove: live && schedule.managed_by !== 'policy', history: !readonly && schedule.kind !== 'status', readonly,
  };
}

export const SCOPES: Record<string, string> = { all: 'Todos os dispositivos', tags_any: 'Etiquetas (qualquer uma)', sites: 'Sites', assets: 'Dispositivos' };
export const scopeText = (scope: ChangeWindow['scope']): string => `${SCOPES[scope.kind ?? ''] ?? scope.kind ?? '—'}${scope.values?.length ? `: ${scope.values.join(', ')}` : ''}`;
export const durationText = (minutes: number): string => (minutes % 1440 === 0 ? `${minutes / 1440} d` : minutes % 60 === 0 ? `${minutes / 60} h` : `${minutes} min`);

export const AUTH_DAYS = [1, 7, 30, 90, 180, 365];
export function windowDraft(window: ChangeWindow | null) {
  return {
    name: window?.name ?? '', enabled: window?.enabled ?? true, scope_kind: window?.scope.kind ?? 'all', scope_values: (window?.scope.values ?? []).join('\n'), cron: window?.cron ?? '0 2 * * *',
    time_zone: window?.time_zone ?? 'UTC', duration_minutes: window?.duration_minutes ?? 120, revision: window?.revision ?? 1,
  };
}

/** Formulário do diálogo de agenda: vazio (nova) ou preenchido com a definição atual (editar = `replaceSchedule`; o tipo não muda). A validade é sempre uma NOVA autorização. */
export function scheduleDraft(schedule: Schedule | null, zone: string) {
  const target = schedule?.target ?? null;
  const filter = target?.filter ?? {};
  return {
    name: schedule?.name ?? '', kind: schedule?.kind ?? 'config', model_sha256: schedule?.model_sha256 ?? '', policy_id: target?.policy_id ?? '',
    target_kind: !target?.asset_id && Object.keys(filter).length > 0 ? 'filter' : 'asset', asset_id: target?.asset_id ?? '', site_id: filter.site_id ?? '', tag: filter.tag ?? '', model: filter.model ?? '',
    cadence_type: schedule?.cadence?.type === 'interval' ? 'interval' : 'cron', expression: schedule?.cadence?.expression ?? '0 2 * * *', time_zone: schedule?.cadence?.time_zone ?? zone,
    seconds: schedule?.cadence?.seconds ?? 3600, valid_days: 30, revision: schedule?.revision ?? 1, schedule: '',
  };
}

type Picker<T> = { state: string; data: T[]; truncated: boolean };
export type Pickers = {
  assets: Picker<{ id: string; hostname: string | null; display_name: string | null }>; sites: Picker<{ id: string; name: string }>;
  models: Picker<{ model_sha256: string; model_id: string; version: number; vendor: string | null; platform: string | null }>; policies: Picker<{ id: string; name: string }>;
};

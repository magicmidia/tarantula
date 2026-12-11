// Alertas (04-T8/T14): só apresentação. Quem decide estado, silêncio, teto de 7/30 dias, resolução e capacidade é o SERVER; aqui ficam
// rótulos, tons, as opções de duração do silêncio que a tela oferece e o texto dos tipos "indisponíveis". Funções puras (o teste Node
// as executa); só sintaxe apagável de tipos.
import type { Tone } from './labels';

export type Severity = 'critical' | 'medium' | 'low';
export type AlertState = 'open' | 'acknowledged' | 'resolved';
export type Caps = { admin: boolean; operate: boolean; global: boolean };
export type AlertSubject = { kind: string; id: string; hostname: string | null };
export type Alert = {
  id: string; type: string; severity: Severity; state: AlertState; subject: AlertSubject; detail: Record<string, string | number | boolean | null>;
  first_seen_at_unix_seconds: number; last_seen_at_unix_seconds: number; occurrences: number; acknowledged_by: string | null; acknowledged_at_unix_seconds: number | null;
  silenced_until_unix_seconds: number | null; silenced_by: string | null; resolved_at_unix_seconds: number | null; resolution: 'auto' | 'manual' | null;
  resolved_by: string | null; recurrence_of: string | null; resolution_mode: 'auto' | 'manual'; revision: number;
};

export type AlertCounts = Record<AlertState, { critical: number; medium: number; low: number; total: number }> & { silenced: number };
/** Contador de uma aba (estado) e, se pedido, de uma severidade dentro dela: os números são do SERVER; nunca se soma outro estado (resolvidos não entram nos abertos). */
export function countFor(counts: AlertCounts | null, state: AlertState, severity: Severity | null): number | null {
  if (!counts) return null;
  return severity ? counts[state][severity] : counts[state].total;
}

export const SEVERITIES: Record<Severity, { label: string; tone: Tone; order: number }> = {
  critical: { label: 'Crítico', tone: 'err', order: 0 },
  medium: { label: 'Médio', tone: 'warn', order: 1 },
  low: { label: 'Baixo', tone: 'info', order: 2 },
};
export const STATES: Record<AlertState, { label: string; tone: Tone }> = {
  open: { label: 'Aberto', tone: 'err' },
  acknowledged: { label: 'Reconhecido', tone: 'info' },
  resolved: { label: 'Resolvido', tone: 'ok' },
};

// Catálogo de tipos (04-T8). Código desconhecido aparece como veio: nunca some.
export const TYPES: Record<string, string> = {
  agent_offline: 'AGENT sem sessão', collection_failing: 'Coleta falhando', auth_failure: 'Falha de autenticação', host_key_changed: 'Chave de host mudou', snmp_engine_id_changed: 'Engine ID SNMPv3 mudou',
  credential_expiring: 'Credencial perto de vencer', agent_certificate_expiring: 'Certificado do AGENT perto de vencer', agent_disk_full: 'Disco do AGENT cheio',
  time_untrusted: 'Relógio não comprovado', critical_violation: 'Violação crítica de política', evaluation_error: 'Erro na avaliação de política',
  change_outside_window: 'Mudança fora da janela', git_export_failed: 'Exportação Git parada', retention_error: 'Erro na retenção', package_expiring: 'Pacote de operação perto de vencer',
  artifact_backend_unavailable: 'Armazenamento de artefatos indisponível', change_failed: 'Mudança falhou', change_uncertain: 'Mudança com resultado incerto',
  remediation_cycle_exhausted: 'Correção automática bloqueada', change_offline_unverified: 'Mudança offline sem verificação',
  agent_disk_low: 'Disco do AGENT baixo', automation_skipped: 'Correção automática não executada', change_organization_suspended: 'Mudança parada: organização suspensa',
};
export const typeLabel = (code: string): string => TYPES[code] ?? code;

export const SUBJECT_KINDS: Record<string, string> = {
  asset: 'Dispositivo', agent: 'AGENT', credential: 'Credencial', destination: 'Destino', organization: 'Organização', change: 'Mudança',
};
export function subjectText(subject: AlertSubject): string {
  return subject.kind === 'asset' && subject.hostname ? subject.hostname : (subject.id === '' ? SUBJECT_KINDS[subject.kind] ?? subject.kind : subject.id);
}

const UNAVAILABLE: Record<string, string> = {
  agent_does_not_report_storage: 'O AGENT ainda não informa o espaço em disco ao SERVER.',
  agent_does_not_report_time_trust: 'O AGENT ainda não informa a confiança no relógio ao SERVER.',
  no_consecutive_evaluation_counter: 'O SERVER não conta avaliações seguidas com o mesmo erro.',
  no_storage_health_signal: 'O SERVER ainda não tem sinal de saúde do armazenamento de artefatos.',
};
export const unavailableText = (code: string | null): string => (code ? UNAVAILABLE[code] ?? `Sem fonte no SERVER (${code}).` : 'Sem fonte no SERVER.');

/** Opções de duração do silêncio. A tela só oferece até o teto do papel; o `400` do SERVER vale (relógio central). */
export const SILENCE_OPTIONS = [
  { hours: 1, label: '1 hora' }, { hours: 4, label: '4 horas' }, { hours: 24, label: '24 horas' }, { hours: 72, label: '3 dias' },
  { hours: 168, label: '7 dias' }, { hours: 336, label: '14 dias' }, { hours: 720, label: '30 dias' },
];
export const silenceCeilingHours = (caps: Pick<Caps, 'admin'>): number => (caps.admin ? 720 : 168);
export const silenceOptionsFor = (caps: Pick<Caps, 'admin'>) => SILENCE_OPTIONS.filter((option) => option.hours <= silenceCeilingHours(caps));

export const isSilenced = (alert: Pick<Alert, 'silenced_until_unix_seconds' | 'state'>, nowSeconds: number): boolean =>
  alert.state !== 'resolved' && alert.silenced_until_unix_seconds !== null && alert.silenced_until_unix_seconds > nowSeconds;

/** Quem pode fazer o quê com ESTE alerta; só mostra o botão (o SERVER decide). */
export function actionsFor(alert: Pick<Alert, 'state' | 'resolution_mode'>, caps: Pick<Caps, 'operate'>): { acknowledge: boolean; silence: boolean; resolve: boolean } {
  const live = alert.state !== 'resolved';
  return { acknowledge: caps.operate && alert.state === 'open', silence: caps.operate && live, resolve: caps.operate && live && alert.resolution_mode === 'manual' };
}

/** "há 5 min" a partir de segundos Unix. Futuro vira "em …". */
export function ago(seconds: number, nowSeconds: number): string {
  const diff = nowSeconds - seconds;
  const abs = Math.abs(diff);
  const unit = abs < 60 ? `${abs} s` : abs < 3600 ? `${Math.floor(abs / 60)} min` : abs < 86400 ? `${Math.floor(abs / 3600)} h` : `${Math.floor(abs / 86400)} d`;
  return diff >= 0 ? `há ${unit}` : `em ${unit}`;
}

const DETAIL_LABELS: Record<string, string> = {
  threshold: 'Limiar', minutes: 'Minutos', failures: 'Falhas seguidas', days: 'Dias', code: 'Código', error_code: 'Código do erro', policy_id: 'Política', rule_id: 'Regra',
  asset_id: 'Dispositivo', agent_id: 'AGENT', change_id: 'Mudança', count: 'Quantidade', seconds: 'Segundos',
};
/** `detail` (códigos e números) como pares legíveis; o valor sai por interpolação, nunca como HTML. */
export function detailPairs(detail: Record<string, string | number | boolean | null>): { key: string; label: string; value: string }[] {
  return Object.entries(detail).map(([key, value]) => ({ key, label: DETAIL_LABELS[key] ?? key, value: value === null ? '—' : typeof value === 'boolean' ? (value ? 'sim' : 'não') : String(value) }));
}

export const EVENTS: Record<string, string> = {
  opened: 'Aberto', recurred: 'Condição voltou a ocorrer', escalated: 'Agravado', acknowledged: 'Reconhecido', silenced: 'Silenciado', silence_expired: 'Silêncio terminou',
  resolved_auto: 'Resolvido sozinho (a condição passou)', resolved_manual: 'Resolvido à mão',
};

export type AlertSetting = {
  type: string; severity: Severity; resolution: 'auto' | 'manual'; never_disabled: boolean; enabled: boolean; unit: string | null; threshold: number | null;
  default_threshold: number | null; min_threshold: number | null; max_threshold: number | null; availability: 'available' | 'unavailable'; unavailable_reason: string | null;
};
export const UNITS: Record<string, string> = { minutes: 'minutos', days: 'dias', failures: 'falhas', evaluations: 'avaliações' };

/** Só o que mudou, no formato do PUT (`threshold: null` volta ao padrão). Tipo sem fonte nunca é enviado. */
export function settingChanges(settings: AlertSetting[], draft: Record<string, { enabled: boolean; threshold: string }>): { type: string; enabled?: boolean; threshold?: number | null }[] {
  const changes: { type: string; enabled?: boolean; threshold?: number | null }[] = [];
  for (const setting of settings) {
    const next = draft[setting.type];
    if (!next || setting.availability === 'unavailable') continue;
    const change: { type: string; enabled?: boolean; threshold?: number | null } = { type: setting.type };
    if (!setting.never_disabled && next.enabled !== setting.enabled) change.enabled = next.enabled;
    if (setting.unit !== null) {
      const value = next.threshold.trim() === '' ? setting.default_threshold : Number(next.threshold);
      const current = setting.threshold;
      if (value !== null && Number.isFinite(value) && value !== current) change.threshold = value === setting.default_threshold ? null : value;
    }
    if (Object.keys(change).length > 1) changes.push(change);
  }
  return changes;
}

// Notificações (04-T9/T10/T14): só apresentação do sino, dos canais, das regras e das entregas. O SERVER decide quem recebe, o que é
// alcançável e o estado de cada entrega; nada aqui aparece como "enviado" sem o SERVER dizer. Funções puras (teste Node); só tipos apagáveis.
import type { Tone } from './labels';
import type { Severity } from './alerts';

export type BellItem = {
  id: string; kind: string; code: string; severity: Severity; alert_id: string | null; subject: { kind: string; id: string; label: string | null };
  codes: Record<string, string | number | boolean | null>; created_at_unix_seconds: number; read: boolean;
};
export type BellCount = { state: string; unread: { critical: number; medium: number; low: number; total: number } | null; overflow: number | null };

const KINDS: Record<string, string> = {
  'alert.opened': 'Alerta aberto', 'alert.escalated': 'Alerta agravado', 'alert.silence_expired': 'Silêncio terminou', 'alert.resolved': 'Alerta resolvido',
  'notification.dead_letter': 'Entrega de notificação falhou',
};
export const kindLabel = (kind: string): string => KINDS[kind] ?? kind;

/** Contador do ícone: "99+" a partir de 100; nunca um número que o SERVER não deu. */
export function badgeText(total: number | null): string | null {
  if (total === null || total <= 0) return null;
  return total > 99 ? '99+' : String(total);
}

/** Link da notificação: o alerta que a originou (a linha não o substitui); sem alerta, a lista de entregas (dead letter). */
export function bellHref(organizationId: string, item: Pick<BellItem, 'alert_id' | 'kind'>): string | null {
  const base = `/organizations/${encodeURIComponent(organizationId)}`;
  if (item.alert_id) return `${base}/alerts/${encodeURIComponent(item.alert_id)}`;
  return item.kind === 'notification.dead_letter' ? `${base}/settings/notifications?state=dead` : null;
}

export const DELIVERY_STATES: Record<string, { label: string; tone: Tone }> = {
  pending: { label: 'Aguardando', tone: 'neutral' }, sending: { label: 'Enviando', tone: 'info' }, retry: { label: 'Nova tentativa', tone: 'warn' },
  delivered: { label: 'Entregue', tone: 'ok' }, dead: { label: 'Falhou (esgotou)', tone: 'err' }, suppressed: { label: 'Suprimida', tone: 'neutral' },
};
export const EVENTS: Record<string, string> = { opened: 'Alerta aberto', escalated: 'Alerta agravado', silence_expired: 'Silêncio terminou', resolved: 'Alerta resolvido', digest: 'Resumo diário' };

const ERRORS: Record<string, string> = {
  silenced: 'alerta silenciado', superseded: 'substituída por uma revisão mais nova do alerta', alert_resolved: 'o alerta já foi resolvido', start_not_delivered: 'o início do alerta nunca saiu',
  nothing_to_report: 'resumo de um dia sem nada a informar', channel_disabled: 'canal desligado', organization_suspended: 'organização suspensa', rate_limited: 'limite anti-spam da hora',
  destination_not_allowed: 'host fora da lista de destinos da instalação', credential_unavailable: 'perfil de credencial indisponível', remote_unreachable: 'destino inalcançável ou recusou',
  smtp_not_configured: 'e-mail (SMTP) não configurado no SERVER',
};
export const errorText = (code: string | null): string => (code ? ERRORS[code] ?? code : '');

export const FORMATS: Record<string, string> = { generic: 'Webhook genérico (assinatura HMAC)', slack_text: 'Slack (texto)' };
export const MODES: Record<string, string> = { immediate: 'Imediato', daily_digest: 'Resumo diário (08:00 UTC)' };

export type Channel = {
  id: string; name: string; enabled: boolean; kind: 'webhook' | 'email'; revision: number;
  webhook: { host: string | null; format: string | null; credential_profile_id: string | null } | null; email: { to: string[]; subject_prefix: string } | null;
};
export type Rule = { id: string; name: string; channel_ids: string[]; alert_types: 'all' | string[]; min_severity: Severity; mode: 'immediate' | 'daily_digest'; enabled: boolean; revision: number };

/** O webhook só mostra o host (o caminho pode ser o segredo do Slack): o campo do endereço começa VAZIO na edição (o PHP reaproveita o do SERVER se vier vazio). */
export function channelDraft(channel: Channel | null) {
  const webhook = channel?.webhook;
  return {
    name: channel?.name ?? '', enabled: channel?.enabled ?? true, kind: channel?.kind ?? 'email' as 'webhook' | 'email', url: '',
    format: webhook?.format ?? 'generic', credential_profile_id: webhook?.credential_profile_id ?? '', to: channel?.email?.to.join('\n') ?? '', subject_prefix: channel?.email?.subject_prefix ?? '',
    revision: channel?.revision ?? 1,
  };
}

export function ruleDraft(rule: Rule | null) {
  return {
    name: rule?.name ?? '', enabled: rule?.enabled ?? true, channel_ids: [...(rule?.channel_ids ?? [])], all_types: rule ? rule.alert_types === 'all' : true,
    alert_types: rule && rule.alert_types !== 'all' ? [...rule.alert_types] : [] as string[], min_severity: rule?.min_severity ?? 'low', mode: rule?.mode ?? 'immediate', revision: rule?.revision ?? 1,
  };
}

/** Resumo de uma regra para a lista: "todos os tipos" ou "N tipos", a partir da severidade X. */
export const ruleScope = (rule: Pick<Rule, 'alert_types' | 'min_severity'>, severityLabel: string): string =>
  `${rule.alert_types === 'all' ? 'Todos os tipos' : `${rule.alert_types.length} ${rule.alert_types.length === 1 ? 'tipo' : 'tipos'}`} · a partir de ${severityLabel}`;

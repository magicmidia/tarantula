// Correção automática (07-T18, P-47): textos, opções e conferências de forma do painel. A WEB só traduz e esconde o que o SERVER negaria: quem pode,
// o teto de validade, a conformidade da regra e o código do autenticador são decididos por ele. Código desconhecido NUNCA some. O estado nunca depende
// só da cor. Só sintaxe apagável (o teste Node roda este arquivo).
import { problemText, type Failure } from './compliance.ts';
import type { Tone } from './labels';
import type { PolicyDoc, Rule } from './policyDocument';

export type ScopeKind = 'organization' | 'site' | 'tag' | 'asset';
export type Scope = { kind: string; site_id?: string | null; tag?: string | null; asset_id?: string | null };
export type Run = { outcome: string; code: string; change_id?: string | null; outside_window: boolean | null; at_unix_seconds: number };
export type Authorization = {
  id: string; revision: number; state: string; policy_id: string; policy_name: string | null; rule_id: string; action: string; policy_revision?: number | null; renewal_reason?: string | null; scope: Scope; allow_offline: boolean;
  authorized_by: string; authorized_at_unix_seconds: number; valid_until_unix_seconds: number; inactive_owner: boolean; last_run: Run | null; cancelled_changes?: number | null;
};
export type Settings = { enabled: boolean; offline_write_enabled: boolean; max_valid_for_seconds: number; row_version: number; updated_by: string | null };
export type Form = { rule_id: string; kind: string; site_id: string; tag: string; asset_id: string; allow_offline: boolean; valid_for_seconds: number };

export const SCOPE_KINDS: { kind: ScopeKind; label: string }[] = [
  { kind: 'organization', label: 'Toda a organização' }, { kind: 'site', label: 'Um site' }, { kind: 'tag', label: 'Uma tag' }, { kind: 'asset', label: 'Um dispositivo' },
];
export const STATES: Record<string, { label: string; tone: Tone }> = {
  active: { label: 'Em vigor', tone: 'ok' }, expired: { label: 'Vencida', tone: 'warn' }, removed: { label: 'Revogada', tone: 'neutral' },
};
const MIN_SECONDS = 60;
const SHORTCUTS = [3_600, 14_400, 43_200, 86_400, 259_200, 604_800];

/** Regras que aceitam autorização: só da revisão vigente de uma política ativa no modo automático, com `auto` e correção declaradas (opt-in por regra). */
export function eligibleRules(doc: Pick<PolicyDoc, 'mode' | 'rules'> | null | undefined, status: string): Rule[] {
  if (!doc || status !== 'active' || doc.mode !== 'fix_automatically') return [];
  return doc.rules.filter((rule) => rule.auto === true && !!rule.remediation);
}

export function durationLabel(seconds: number): string {
  if (seconds % 86_400 === 0 && seconds >= 2 * 86_400) return `${seconds / 86_400} dias`;
  if (seconds % 3_600 === 0) return `${seconds / 3_600} ${seconds === 3_600 ? 'hora' : 'horas'}`;
  if (seconds % 60 === 0) return `${seconds / 60} minutos`;
  return `${seconds} segundos`;
}
/** Validades oferecidas: atalhos curtos até o teto informado pelo SERVER; o próprio teto entra se não for um atalho. Nunca acima dele. */
export function durationOptions(max: number): { seconds: number; label: string }[] {
  const seconds = new Set(SHORTCUTS.filter((s) => s <= max));
  if (max >= MIN_SECONDS) seconds.add(max);
  return [...seconds].sort((a, b) => a - b).map((s) => ({ seconds: s, label: durationLabel(s) }));
}

/** Escrita offline só se a organização a habilitou (o SERVER ainda confere o teto): sem leitura confirmada, não se oferece. */
export const offlineOffered = (settings: Pick<Settings, 'offline_write_enabled'> | null): boolean => settings?.offline_write_enabled === true;

/** O corpo como o SERVER espera: só o identificador do escopo escolhido; `allow_offline` nunca vai verdadeiro sem a organização habilitar. */
export function authorizationBody(policyId: string, form: Form, settings: Pick<Settings, 'offline_write_enabled'> | null) {
  const scope = form.kind === 'site' ? { kind: 'site', site_id: form.site_id.trim() } : form.kind === 'tag' ? { kind: 'tag', tag: form.tag.trim() }
    : form.kind === 'asset' ? { kind: 'asset', asset_id: form.asset_id.trim() } : { kind: 'organization' };
  return { policy_id: policyId, rule_id: form.rule_id, scope, allow_offline: form.allow_offline && offlineOffered(settings), valid_for_seconds: form.valid_for_seconds };
}

/** Avisos antes do envio (o SERVER recusa de qualquer forma): regra, escopo, validade dentro do teto e offline só com a organização habilitada. */
export function formIssues(form: Form, settings: Pick<Settings, 'max_valid_for_seconds' | 'offline_write_enabled'>): string[] {
  const issues: string[] = [];
  if (!form.rule_id) issues.push('Escolha a regra que será corrigida.');
  if (form.kind === 'site' && form.site_id.trim() === '') issues.push('Informe o identificador do site.');
  if (form.kind === 'tag' && form.tag.trim() === '') issues.push('Informe a tag.');
  if (form.kind === 'asset' && form.asset_id.trim() === '') issues.push('Informe o identificador do dispositivo.');
  if (!Number.isInteger(form.valid_for_seconds) || form.valid_for_seconds < MIN_SECONDS || form.valid_for_seconds > settings.max_valid_for_seconds) {
    issues.push(`A validade deve ficar entre 1 minuto e ${durationLabel(settings.max_valid_for_seconds)} (o teto da organização).`);
  }
  if (form.allow_offline && !offlineOffered(settings)) issues.push('A organização não habilitou a escrita offline: desmarque a opção.');
  return issues;
}

/** O código não é repetido na mensagem (o valor digitado nunca vira texto da tela). */
export const totpIssue = (code: string): string | null => (/^[0-9]{6}$/.test(code) ? null : 'Informe o código de 6 dígitos do autenticador.');

/** Estado para o selo: o do SERVER, só que mais conservador (o que o relógio já venceu não é mostrado "em vigor"); a decisão real continua no SERVER a cada disparo. */
export function shownState(auth: Pick<Authorization, 'state' | 'valid_until_unix_seconds'>, now = Math.floor(Date.now() / 1000)): string {
  return auth.state === 'active' && auth.valid_until_unix_seconds <= now ? 'expired' : auth.state;
}

function span(seconds: number): string {
  if (seconds < 60) return 'menos de 1 min';
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return minutes % 60 ? `${hours} h ${minutes % 60} min` : `${hours} h`;
  const days = Math.floor(hours / 24);
  return `${days} ${days === 1 ? 'dia' : 'dias'}${hours % 24 ? ` ${hours % 24} h` : ''}`;
}
export function remainingText(validUntil: number, now = Math.floor(Date.now() / 1000)): string {
  const left = validUntil - now;
  if (left > 0) return `vence em ${span(left)}`;
  return left === 0 ? 'venceu' : `venceu há ${span(-left)}`;
}

const SKIPPED: Record<string, string> = {
  blocked: 'o SERVER bloqueou a mudança (por exemplo, a ação não é gravável no modelo do equipamento).',
  cycle_blocked: 'o ciclo de correção da regra neste dispositivo estourou (a 4ª mudança não manual em 24 h); só um administrador libera o bloqueio.',
  asset_not_served: 'nenhum AGENT atende este dispositivo.',
  asset_agent_ambiguous: 'mais de um AGENT atende este dispositivo; o SERVER não escolhe por conta própria.',
  rule_changed: 'a regra ou a ação da correção mudou depois da autorização. Renove a autorização para valer a ação atual.',
  remediation_changed: 'a política agora diz outros parâmetros para a correção (ou a autorização é anterior a esta conferência). Nada foi gravado em nome de quem autorizou: renove a autorização para valer o que a política diz hoje.',
  owner_inactive: 'quem autorizou deixou de ser administrador da organização.',
  precondition_changed: 'a configuração do dispositivo mudou desde a avaliação; a próxima avaliação decide de novo.',
};
/** Última decisão do motor em português. `outside_window` só sinaliza (P-41): nunca bloqueia. Código novo aparece com o próprio código. */
export function runText(run: Run): string {
  const base = run.outcome === 'applied'
    ? 'Correção solicitada: a mudança automática foi criada; só “Concluída” na lista de mudanças prova que foi aplicada.'
    : `Pulada: ${SKIPPED[run.code] ?? `motivo ${run.code}.`}`;
  return run.outside_window === true ? `${base} Fora da janela de mudança (apenas um sinal, não bloqueia).` : base;
}

export function scopeText(scope: Scope): string {
  if (scope.kind === 'organization') return 'Toda a organização';
  if (scope.kind === 'site') return `Site ${scope.site_id ?? '—'}`;
  if (scope.kind === 'tag') return `Tag ${scope.tag ?? '—'}`;
  if (scope.kind === 'asset') return `Dispositivo ${scope.asset_id ?? '—'}`;
  return `Escopo ${scope.kind}`;
}

export const inactiveOwnerText = (): string => 'Quem autorizou deixou de ser administrador da organização: nada dispara até outro administrador renovar a autorização.';

/** Autorização em vigor que não cobre mais o que a política diz (outra ação ou outros parâmetros): nada dispara até um administrador renovar. Motivo novo aparece com o próprio código. */
export const renewalText = (reason: string): string => (reason === 'remediation_changed'
  ? 'A política agora diz outra ação ou outros parâmetros (ou deixou de corrigir esta regra automaticamente) em relação ao que foi autorizado: nada dispara até um administrador renovar a autorização.'
  : `Precisa renovar (${reason}).`);

/** Depois de revogar: quantas mudanças não entregues foram canceladas, e o limite honesto do que o AGENT já recebeu. */
export function cancelledText(count: number): string {
  const what = count === 0 ? 'Nenhuma mudança pendente precisou ser cancelada.'
    : `${count} ${count === 1 ? 'mudança ainda não entregue' : 'mudanças ainda não entregues'} ao AGENT ${count === 1 ? 'foi cancelada' : 'foram canceladas'}.`;
  return `${what} Nada já entregue ao AGENT é cancelado: só a validade o limita.`;
}

/** Texto do problema; a validade fora do intervalo diz qual é o limite. O resto é o texto comum da Conformidade (código novo nunca some). */
export function problemOf(failure: Failure): string {
  if (failure.errors?.valid_for_seconds === 'out_of_range') return 'A validade pedida está fora do aceito: de 1 minuto até o teto que a organização permite (mostrado no painel). Nada foi gravado.';
  return problemText(failure);
}

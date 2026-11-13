// Conformidade (04-T13): rótulos, tons e textos de problema. A WEB só traduz o que o SERVER devolve: não avalia política, não calcula
// percentual, não decide capacidade. O estado nunca depende só da cor (todo selo leva texto). Código desconhecido NUNCA some: aparece com o
// próprio código. Só sintaxe apagável (o teste Node roda este arquivo).
import type { Tone } from './labels';

export type Outcome = 'compliant' | 'violation' | 'not_applicable' | 'insufficient_data' | 'error';
export type Severity = 'critical' | 'medium' | 'low';
export type Mode = 'alert' | 'fix_with_approval' | 'fix_automatically';

export const OUTCOMES: Record<Outcome, { label: string; tone: Tone }> = {
  compliant: { label: 'Conforme', tone: 'ok' },
  violation: { label: 'Violação', tone: 'err' },
  not_applicable: { label: 'Não se aplica', tone: 'neutral' },
  insufficient_data: { label: 'Dados insuficientes', tone: 'warn' },
  error: { label: 'Erro de avaliação', tone: 'err' },
};
export const OUTCOME_ORDER: Outcome[] = ['compliant', 'violation', 'insufficient_data', 'error', 'not_applicable'];

export const SEVERITIES: Record<Severity, { label: string; tone: Tone }> = {
  critical: { label: 'Crítica', tone: 'err' },
  medium: { label: 'Média', tone: 'warn' },
  low: { label: 'Baixa', tone: 'neutral' },
};

export const MODES: Record<Mode, { label: string; short: string; hint: string; tone: Tone }> = {
  alert: { label: 'Somente alertar', short: 'Alertar', hint: 'Gera alerta e marca como divergente', tone: 'neutral' },
  fix_with_approval: { label: 'Corrigir com aprovação', short: 'Aprovação', hint: 'Propõe comandos; alguém com permissão confirma', tone: 'acc' },
  fix_automatically: { label: 'Corrigir automaticamente', short: 'Automático', hint: 'Só age se a organização e a regra também aderirem (04-T7)', tone: 'warn' },
};

export const RULE_KINDS: Record<string, string> = {
  lines_present: 'Linhas presentes', lines_absent: 'Linhas ausentes', block_present: 'Bloco presente', block_absent: 'Bloco ausente', count: 'Contagem', fact: 'Fato coletado',
};

export const FREQUENCIES: { seconds: number; label: string }[] = [
  { seconds: 300, label: 'A cada 5 minutos' }, { seconds: 900, label: 'A cada 15 minutos' }, { seconds: 1800, label: 'A cada 30 minutos' }, { seconds: 3600, label: 'A cada hora' },
  { seconds: 21600, label: 'A cada 6 horas' }, { seconds: 86400, label: 'Uma vez por dia' }, { seconds: 604800, label: 'Uma vez por semana' },
];

export const label = <T extends { label: string }>(map: Record<string, T>, key: string | null | undefined, fallback = '—'): string => (key ? (map[key]?.label ?? key) : fallback);
export const tone = (map: Record<string, { tone: Tone }>, key: string | null | undefined): Tone => (key ? (map[key]?.tone ?? 'neutral') : 'neutral');

export type Counts = { compliant: number; violation: number; not_applicable: number; insufficient_data: number; error: number; percent_compliant: number | null };

/** Percentual como o SERVER calculou (`compliant / (compliant + violation)`). Nunca é recalculado aqui; `null` = nada decidido, e isso é dito. */
export function percentText(counts: Pick<Counts, 'percent_compliant'>): string {
  return counts.percent_compliant === null ? '—' : `${counts.percent_compliant.toFixed(1).replace('.', ',')}%`;
}
/** Faixa visual do percentual (mesma leitura do mockup); sem percentual, neutro. */
export function percentTone(counts: Pick<Counts, 'percent_compliant'>): Tone {
  const p = counts.percent_compliant;
  return p === null ? 'neutral' : p >= 90 ? 'ok' : p >= 75 ? 'warn' : 'err';
}
/** Os contadores à parte do percentual: dados insuficientes e erros NUNCA entram no percentual nem somem. */
export function sideCounts(counts: Counts): string {
  const parts = [`${counts.compliant} conforme${counts.compliant === 1 ? '' : 's'}`, `${counts.violation} violaç${counts.violation === 1 ? 'ão' : 'ões'}`];
  if (counts.insufficient_data > 0) parts.push(`${counts.insufficient_data} sem dados suficientes`);
  if (counts.error > 0) parts.push(`${counts.error} com erro`);
  if (counts.not_applicable > 0) parts.push(`${counts.not_applicable} não se aplica${counts.not_applicable === 1 ? '' : 'm'}`);
  return parts.join(' · ');
}

export const REASONS: Record<string, string> = {
  excepted: 'Isenção em vigor: a regra não se aplica a este dispositivo por exceção, nunca conta como conforme.',
  empty_configuration: 'A configuração coletada veio vazia: a regra não pode ser considerada conforme.',
  no_version: 'Ainda não há versão coletada deste dispositivo: aguardando a primeira coleta.',
};
export function reasonText(reason: string | null | undefined): string | null {
  return reason ? (REASONS[reason] ?? `Motivo: ${reason}`) : null;
}

/** Explicação da evidência: o código do SERVER e seus parâmetros, como texto. Nada do equipamento vira instrução ou HTML. */
export function explanationText(explanation: { code: string; params: Record<string, string | number | boolean> }): string {
  const params = Object.entries(explanation.params).map(([key, value]) => `${key}=${String(value)}`).join(', ');
  return params ? `${explanation.code} (${params})` : explanation.code;
}

export type Evidence = { explanation: { code: string; params: Record<string, string | number | boolean> }; lines: { line_no: number; text: string }[]; omitted: number; redacted: number };
export type AssetComplianceRow = {
  policy_id: string; policy_name: string; policy_status: string; policy_revision: number; rule_id: string; outcome: string; severity: string; reason: string | null;
  since_unix_seconds: number | null; last_evaluated_at_unix_seconds: number | null; evidence: Evidence; fix: { action: string; params: Record<string, string> } | null;
};
export type ComplianceProp = { state: string; data: AssetComplianceRow[]; nextCursor: string | null; retryAfter: number | null; policy: string | null; access: { manage: boolean; apply: boolean } };
export const EVIDENCE_LINES_SHOWN = 5;

// ----- Problemas do SERVER (RFC 9457): texto por código; sem código conhecido, o status; sempre com o código quando há.
const CODES: Record<string, string> = {
  invalid_request: 'O pedido foi recusado por forma inválida. Confira os campos.',
  secret_suspected: 'Um valor parece um segredo (senha, chave, token). Segredos não entram em política, motivo ou parâmetro: remova-o.',
  unsupported_schema: 'O documento não é da versão tarantula.policy/v1.',
  name_immutable: 'O nome da política não pode mudar depois de criada.',
  policy_name_exists: 'Já existe uma política com este nome nesta organização (maiúsculas e minúsculas não diferenciam).',
  policy_quota_exceeded: 'A organização atingiu o limite de políticas, exceções ou revisões do SERVER.',
  policy_retired: 'A política foi retirada: retirada é definitiva e ela não aceita mais mudanças.',
  draft_exists: 'A política já tem um rascunho. Edite ou descarte o existente.',
  no_draft: 'A política não tem rascunho.',
  only_revision: 'A única revisão de uma política nunca publicada não pode ser descartada.',
  policy_draft_changed: 'O rascunho mudou depois que você o abriu e não foi publicado. Reabra o rascunho, revise e publique de novo.',
  policy_not_published: 'A política ainda não foi publicada: só uma política publicada aceita exceções.',
  model_not_found: 'Um dos modelos do escopo não está publicado.',
  remediation_action_unknown: 'A correção da regra cita uma ação que os modelos do escopo não têm.',
  remediation_params_mismatch: 'Os parâmetros da correção não são os que a ação declara.',
  remediation_param_invalid: 'Um parâmetro da correção tem valor que o tipo da ação recusa.',
  validity_out_of_range: 'A validade da exceção deve estar no futuro e em até 180 dias.',
  rule_not_found: 'A regra escolhida não existe na revisão vigente.',
  simulation_busy: 'Já há simulações demais em andamento (2 por organização, 1 por política). Aguarde uma terminar.',
  simulation_final: 'A simulação já terminou: não há o que cancelar.',
  no_version: 'O ativo não tem versão coletada.',
  version_gone: 'O artefato sanitizado dessa versão já foi removido.',
  diff_input_too_large: 'A comparação passa do limite do SERVER (2 MiB ou 50.000 linhas por lado).',
  diff_budget_exceeded: 'Os textos são diferentes demais para comparar no tempo reservado; nenhum resultado parcial é mostrado.',
  diff_busy: 'Há comparações demais em andamento. Tente de novo em instantes.',
  preview_stale: 'O estado do equipamento mudou desde a prévia. Gere uma nova prévia e confira de novo: nada foi enviado.',
  asset_busy: 'Este ativo já tem uma mudança em andamento (uma por ativo por vez). Acompanhe-a ou espere terminar.',
  reauthentication_failed: 'Não foi possível confirmar a sua identidade. Confira o código e tente de novo.',
  reauthentication_locked: 'Muitas tentativas erradas: a confirmação está bloqueada por um tempo.',
  offline_write_not_enabled: 'A organização não habilitou escrita offline: desmarque a opção ou peça a um administrador.',
  change_in_progress: 'A mudança já começou: cancelar não desfaz uma escrita. Aguarde o resultado.',
  change_closed: 'A mudança já terminou.',
  block_released: 'O bloqueio já foi liberado.',
  policy_not_automatic: 'A política não está no modo “Corrigir automaticamente”: só uma política desse modo aceita autorização de correção automática.',
  rule_not_automatic: 'A regra não tem a correção automática habilitada (auto) na revisão vigente da política.',
  policy_not_active: 'A política não está ativa (retirada ou ainda não publicada): ela não aceita autorização de correção automática.',
  automation_removed: 'Esta autorização foi revogada: revogar é definitivo. Crie outra autorização.',
  automation_quota_exceeded: 'A organização atingiu o limite de autorizações de correção automática em vigor (valor provisório). Revogue alguma e tente de novo.',
  password_change_required: 'A sua conta precisa trocar a senha antes de continuar.',
  artifact_storage_unavailable: 'O SERVER não tem armazenamento de artefatos configurado: nada foi gravado.',
  artifact_corrupt: 'O conteúdo guardado não passou na verificação de integridade e não é servido: nada foi gravado.',
};
const STATUS: Record<number, string> = {
  400: 'O SERVER recusou os dados enviados.', 403: 'O SERVER não permitiu esta operação para a sua conta nesta organização (ou ela está suspensa). Nada foi alterado.',
  404: 'Não encontrado nesta organização (pode ter sido removido).', 409: 'O estado mudou ou a chave de operação foi reutilizada com outros dados. Recarregue e confira.',
  412: 'Outra pessoa alterou isto depois que você abriu. Nada foi sobrescrito: recarregue e revise.', 413: 'O conteúdo passa do limite aceito pelo SERVER.',
  422: 'O SERVER recusou o pedido.', 428: 'O registro mudou: recarregue e tente de novo.', 429: 'Muitos pedidos em pouco tempo. Aguarde e tente de novo.', 503: 'O SERVER recusou antes de gravar (serviço de apoio indisponível). Nada foi alterado.',
};

export type Failure = { ok: false; state: string; status?: number; code?: string | null; errors?: Record<string, string | number>; retry_after?: number | null; limit?: number | null };

/** Texto do problema para a pessoa. `uncertain` nunca diz "não foi feito": o SERVER pode ter aplicado. */
export function problemText(failure: Failure): string {
  if (failure.state === 'uncertain') return 'Não foi possível confirmar o resultado: o SERVER pode ter aplicado a operação. Confira o estado antes de repetir (repetir com os mesmos dados usa a mesma chave de idempotência e não duplica).';
  if (failure.state === 'unavailable') return 'O SERVER não respondeu como esperado. Nada foi declarado como concluído.';
  if (failure.state === 'unauthorized') return 'A sessão terminou. Entre de novo.';
  const known = failure.code ? CODES[failure.code] : undefined;
  const base = known ?? (failure.status ? STATUS[failure.status] : undefined) ?? 'O SERVER recusou a operação.';
  const extras = [
    failure.code && !known ? `Código: ${failure.code}.` : '',
    failure.limit ? `Limite: ${failure.limit}.` : '',
    failure.retry_after ? `Tente de novo em cerca de ${failure.retry_after} s.` : '',
  ].filter(Boolean).join(' ');
  const doc = failure.errors?.document ? ` ${documentProblem(failure.errors)}` : '';
  return `${base}${doc}${extras ? ` ${extras}` : ''}`;
}

const DOCUMENT_CODES: Record<string, string> = {
  pattern_too_long: 'expressão regular longa demais', pattern_invalid: 'expressão regular inválida (sem lookaround nem referência)', pattern_matches_empty: 'a expressão casa com vazio',
  pattern_too_complex: 'expressão regular complexa demais', secret_suspected: 'parece conter um segredo', unsupported_schema: 'versão do documento não suportada',
};
/** `errors.document` do SERVER: código estável e, se for de regra, a posição dela (começando em 1 para a pessoa). */
export function documentProblem(errors: Record<string, string | number>): string {
  const code = String(errors.document ?? '');
  const what = DOCUMENT_CODES[code] ?? code;
  const index = typeof errors.rule_index === 'number' ? errors.rule_index : null;
  return `Documento recusado: ${what}${index !== null ? ` (regra ${index + 1})` : ''}.`;
}

/** Erro de campo do SERVER (`errors`: campo => código curto) como texto por campo. */
export function fieldErrors(errors: Record<string, string | number> | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [field, code] of Object.entries(errors ?? {})) {
    if (field === 'document' || field === 'rule_index' || field === 'site_index' || field === 'model_index') continue;
    out[field] = typeof code === 'string' ? (CODES[code] ?? `Valor recusado (${code}).`) : 'Valor recusado.';
  }
  return out;
}

/** Tempo relativo curto (pt-BR) para "há quanto tempo"; só apresentação. */
export function ago(unix: number | null | undefined, now = Math.floor(Date.now() / 1000)): string {
  if (!unix) return '—';
  const s = Math.max(0, now - unix);
  if (s < 90) return 'agora há pouco';
  if (s < 3600) return `há ${Math.round(s / 60)} min`;
  if (s < 172800) return `há ${Math.round(s / 3600)} h`;
  return `há ${Math.round(s / 86400)} dias`;
}

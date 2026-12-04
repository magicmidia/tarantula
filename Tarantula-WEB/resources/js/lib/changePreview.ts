// Mudanças em equipamento (04-T13): prévia -> confirmação -> acompanhamento. A WEB só mostra e envia o que o SERVER devolve: não decide
// capacidade, TOTP, estado da mudança nem expiração. Estados sempre em texto; "sucesso" só em `completed`; `uncertain` nunca vira "tente de
// novo". Só sintaxe apagável (o teste Node roda este arquivo).

export type ChangeState = 'requested' | 'authorized' | 'prepared' | 'started' | 'verifying' | 'completed' | 'failed' | 'uncertain' | 'cancelled';
export type Tone = 'ok' | 'warn' | 'err' | 'info' | 'acc' | 'neutral';

export const CHANGE_STATES: Record<string, { label: string; tone: Tone; hint: string }> = {
  requested: { label: 'Solicitada', tone: 'info', hint: 'Registrada no SERVER; ainda falta a confirmação. Nada chegou ao AGENT.' },
  authorized: { label: 'Autorizada', tone: 'info', hint: 'Confirmada e dentro da validade; aguardando o AGENT preparar a execução.' },
  prepared: { label: 'Preparada', tone: 'info', hint: 'Entregue ao AGENT; ainda não começou a escrever.' },
  started: { label: 'Em execução', tone: 'acc', hint: 'O AGENT está escrevendo no equipamento. Cancelar agora não desfaz uma escrita.' },
  verifying: { label: 'Verificando', tone: 'acc', hint: 'Escrita terminada; o AGENT confere o resultado.' },
  completed: { label: 'Concluída', tone: 'ok', hint: 'Escrita e verificação concluídas e confirmadas pelo SERVER.' },
  failed: { label: 'Falhou', tone: 'err', hint: 'A mudança não foi concluída. Confira se houve efeito parcial.' },
  uncertain: { label: 'Incerta', tone: 'warn', hint: 'Não se sabe se a escrita foi aplicada. Um administrador decide depois de conferir o equipamento; nada roda de novo.' },
  cancelled: { label: 'Cancelada', tone: 'neutral', hint: 'Cancelada antes de escrever.' },
};
export const stateLabel = (state: string): string => CHANGE_STATES[state]?.label ?? state;
export const stateTone = (state: string): Tone => CHANGE_STATES[state]?.tone ?? 'neutral';

/** Estados em que a tela para de acompanhar sozinha (terminais e `uncertain`; este só muda por relatório tardio, ao recarregar). */
export const POLL_STOPS = ['completed', 'failed', 'cancelled', 'uncertain'];
export const POLL_MS = 3000;
export const shouldPoll = (state: string, visible: boolean): boolean => visible && !POLL_STOPS.includes(state);

export const ORIGINS: Record<string, string> = { manual: 'Manual', approval: 'Com aprovação', automatic: 'Automática' };

type ChangeLike = { state: string; cancel_requested_at_unix_seconds?: number | null; partial_effect?: boolean | null };
/** Texto que acompanha o estado. `prepared` com cancelamento pedido NÃO é `cancelled`: o AGENT ainda precisa confirmar que nada foi escrito. */
export function stateNote(change: ChangeLike): string {
  if (change.state === 'prepared' && change.cancel_requested_at_unix_seconds) return 'Cancelamento solicitado, aguardando confirmação do AGENT: a mudança só fecha com a prova de que nada foi escrito.';
  if (change.partial_effect && change.state !== 'completed') return `${CHANGE_STATES[change.state]?.hint ?? ''} Há efeito parcial no equipamento: confira a configuração antes de qualquer outra ação.`.trim();
  return CHANGE_STATES[change.state]?.hint ?? `Estado ${change.state}.`;
}
export const isUncertain = (change: ChangeLike): boolean => change.state === 'uncertain';
/** Cancelar só se oferece antes do início; depois dele o SERVER recusa (`change_in_progress`). */
export const cancellable = (change: ChangeLike): boolean => ['requested', 'authorized', 'prepared'].includes(change.state) && !change.cancel_requested_at_unix_seconds;

/** Bloqueios da prévia explicados. Código desconhecido aparece com o próprio código (nunca some). */
const BLOCKED: Record<string, string> = {
  action_not_writable: 'O modelo do equipamento não declara como o equipamento recusa um comando e onde ele termina, então esta ação não é gravável (o SERVER falha fechado). Nada será escrito. A mudança não pode ser solicitada.',
  transport_not_writable: 'O transporte deste ativo não é liberado para escrita. Nada será escrito.',
  mixed_transports: 'Os passos precisariam de transportes diferentes no mesmo equipamento. Separe a mudança.',
  telnet_not_enabled: 'O Telnet não está habilitado para este ativo (precisa estar ligado na organização e no ativo). Nada será escrito.',
  precondition_unmet: 'Uma pré-condição do modelo não é atendida agora (veja a lista de pré-condições). Nada será escrito.',
  param_rejected: 'Um parâmetro tem valor que o tipo da ação recusa.',
  param_missing: 'Falta um parâmetro que a ação exige.',
  param_unknown: 'Foi informado um parâmetro que a ação não declara.',
  action_unknown: 'O modelo do equipamento não tem esta ação.',
  rule_unknown: 'A regra citada não existe na política vigente.',
  no_base_version: 'O ativo não tem uma versão coletada para servir de base: colete antes.',
  asset_unavailable: 'O ativo está descomissionado ou sem IP de gerenciamento.',
  already_current: 'Esta já é a versão atual do dispositivo: não há o que restaurar.',
  nothing_restorable: 'A diferença para esta versão não contém nada que o modelo do equipamento saiba escrever. Nada será enviado; veja abaixo o que não é restaurável.',
  too_many_steps: 'A restauração precisaria de mais de 20 passos e uma restauração parcial não existe. Restaure por etapas, de uma versão mais próxima da atual.',
  model_invalid: 'O modelo que coletou a versão atual não está disponível: colete de novo.',
};
/** O que a diferença para a versão alvo contém e o modelo não expressa (A2): o SERVER lista e NUNCA envia. */
export type NotRestorable = { kind: string; vlan?: string; added?: number; removed?: number; changed?: number };
export function notRestorableText(item: NotRestorable): string {
  const vlan = item.vlan ? `VLAN ${item.vlan}` : 'VLAN';
  switch (item.kind) {
    case 'vlan_removal': return `${vlan} existe agora e não existe na versão alvo: este modelo não tem ação para removê-la.`;
    case 'vlan_without_name': return `${vlan} está na versão alvo sem nome: o modelo só cria ou renomeia VLAN com nome.`;
    case 'vlan_sanitized': return `${vlan}: o nome casa com uma regra de ocultação do modelo; o texto guardado não é o que o equipamento tem e não é reescrito.`;
    case 'vlan_not_expressible': return `${vlan}: o modelo não aceita este número ou este nome.`;
    case 'other_lines': return `Outras linhas da configuração diferem (${item.added ?? 0} incluídas, ${item.removed ?? 0} removidas, ${item.changed ?? 0} alteradas): este modelo só escreve VLANs.`;
    default: return `Diferença sem ação no modelo (${item.kind}).`;
  }
}
export const blockedText = (code: string): string => BLOCKED[code] ?? `Bloqueio sem explicação nesta tela (código ${code}). Nada será escrito.`;

type PreviewLike = { blocked: string[]; preview: { id: string; digest: string; expires_at_unix_seconds: number } | null };
/** Só se confirma uma prévia SEM bloqueio, com `preview` e dentro da validade (o SERVER confere de novo: `preview_stale`). */
export function confirmable(preview: PreviewLike | null, now = Math.floor(Date.now() / 1000)): boolean {
  return preview !== null && preview.blocked.length === 0 && preview.preview !== null && preview.preview.expires_at_unix_seconds > now;
}

/** Passos de "Corrigir": uma regra por passo, na ordem recebida, até o teto de 20 do SERVER (o excedente é dito, nunca descartado em silêncio). */
export type Fixable = { policy_id: string; rule_id: string; fix: { action: string; params: Record<string, string> } | null };
export const MAX_STEPS = 20;
export function fixSteps(rows: Fixable[]): { steps: { action: string; params?: Record<string, string>; rule_id: string; policy_id: string }[]; omitted: number } {
  const fixable = rows.filter((row): row is Fixable & { fix: NonNullable<Fixable['fix']> } => row.fix !== null);
  const steps = fixable.slice(0, MAX_STEPS).map((row) => ({ action: row.fix.action, ...(Object.keys(row.fix.params).length ? { params: row.fix.params } : {}), rule_id: row.rule_id, policy_id: row.policy_id }));
  return { steps, omitted: Math.max(0, fixable.length - MAX_STEPS) };
}

/** A confirmação exige motivo de 3 a 300 caracteres e, se o SERVER pede, o código TOTP de 6 dígitos. Só forma: quem julga é o SERVER. */
export function confirmIssues(input: { reason: string; acknowledged: boolean; totp: string; totpRequired: boolean; factorOn?: boolean }): string[] {
  const issues: string[] = [];
  const reason = input.reason.trim();
  if (reason.length < 3) issues.push('Informe o motivo (de 3 a 300 caracteres).');
  if (reason.length > 300) issues.push('O motivo passa de 300 caracteres.');
  if (!input.acknowledged) issues.push('Marque que você entendeu o impacto no equipamento.');
  // `totpRequired` só é verdadeiro quando a organização é conhecida por exigir (administradores leem o ajuste); para os demais o campo é
  // opcional na tela e o SERVER recusa a confirmação sem código quando a organização o exige (o padrão é exigir, P-42).
  // DEC-139: com o segundo fator desligado a prova é a senha atual (qualquer texto não vazio; o SERVER julga), não um código.
  const proofOk = input.factorOn === false ? input.totp.length > 0 && input.totp.length <= 1024 : /^[0-9]{6}$/.test(input.totp);
  if ((input.totpRequired || input.totp !== '') && !proofOk) issues.push(input.factorOn === false ? 'Digite a sua senha atual.' : 'Digite o código de 6 dígitos do autenticador.');
  return issues;
}

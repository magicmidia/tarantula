// Documento `tarantula.policy/v1` no assistente (04-T13). A tela monta o JSON e o envia; a validação autoritativa é do SERVER (DEC-034):
// aqui só ficam construção, listas editáveis e limites óbvios de tamanho, para dar retorno antes do envio sem duplicar regra de negócio.
// Regras são objetos editados NO LUGAR: o que o editor não conhece (por exemplo `when`) é preservado ao salvar. Nunca emite objeto vazio
// nem texto vazio (o PHP converteria `{}` em lista e "" em null). Só sintaxe apagável (o teste Node roda este arquivo).

export type Line = { text: string; match: 'exact' | 'regex' };
export type Rule = {
  id: string; title: string; kind: string; severity?: string;
  lines?: Line[]; open?: string; extent?: { by: string; close?: string }; quantifier?: string; contains?: Line[]; forbids?: Line[];
  pattern?: string; min?: number; max?: number; fact?: string; op?: string; value?: unknown;
  when?: unknown[]; remediation?: { action: string; params?: Record<string, string> }; auto?: boolean;
};
export type PolicyDoc = {
  schema: 'tarantula.policy/v1'; name: string; description?: string; scope: { all?: boolean; tags_any?: string[]; sites?: string[]; models?: string[] };
  mode: string; frequency_seconds: number; default_severity: string; max_data_age_seconds?: number; rules: Rule[];
};

export const LIMITS = { name: 80, description: 500, title: 120, rules: 200, tags: 20, sites: 50, models: 20, lines: 50, idPattern: /^[a-z][a-z0-9_]{0,31}$/ };
export const KINDS = ['lines_present', 'lines_absent', 'block_present', 'block_absent', 'count', 'fact'] as const;
export const FACT_OPS = ['equals', 'not_equals', 'present', 'absent', 'in', 'matches', 'gte', 'lte'] as const;
/** Rótulos pt-BR dos operadores de fato. */
export const OP_LABELS: Record<string, string> = {
  equals: 'é igual a', not_equals: 'é diferente de', present: 'foi coletado', absent: 'não foi coletado', in: 'está entre', matches: 'casa com a expressão', gte: 'é maior ou igual a', lte: 'é menor ou igual a',
};

export function emptyDocument(): PolicyDoc {
  return { schema: 'tarantula.policy/v1', name: '', description: '', scope: {}, mode: 'alert', frequency_seconds: 1800, default_severity: 'medium', rules: [] };
}

/** Id de regra livre: `r1`, `r2`… (estável entre revisões depois de salvo). */
export function nextRuleId(rules: Rule[], prefix = 'r'): string {
  const used = new Set(rules.map((rule) => rule.id));
  for (let n = rules.length + 1; ; n++) if (!used.has(`${prefix}${n}`)) return `${prefix}${n}`;
}

export function newRule(kind: string, rules: Rule[]): Rule {
  return switchKind({ id: nextRuleId(rules), title: '', kind }, kind);
}

/** Troca o tipo da regra mantendo o que vale para todas (id, título, severidade, quando, correção) e descartando o que era do tipo anterior. */
export function switchKind(rule: Rule, kind: string): Rule {
  const keep: Rule = { id: rule.id, title: rule.title, kind };
  for (const key of ['severity', 'when', 'remediation', 'auto'] as const) if (rule[key] !== undefined) (keep as Record<string, unknown>)[key] = rule[key];
  if (kind === 'lines_present' || kind === 'lines_absent') keep.lines = [{ text: '', match: 'exact' }];
  else if (kind === 'block_present') Object.assign(keep, { open: '', extent: { by: 'indent' }, quantifier: 'all' });
  else if (kind === 'block_absent') Object.assign(keep, { open: '', extent: { by: 'indent' } });
  else if (kind === 'count') Object.assign(keep, { pattern: '', min: 1 });
  else if (kind === 'fact') Object.assign(keep, { fact: '', op: 'equals', value: '' });
  return keep;
}

/** Texto (uma linha por item) <-> linhas da regra. Linha em branco sai; o espaço das pontas também (a linha "exata" não os tem). */
export const linesToText = (lines: Line[] | undefined): string => (lines ?? []).map((line) => line.text).join('\n');
export function textToLines(text: string, match: 'exact' | 'regex'): Line[] {
  return text.split('\n').map((line) => line.trim()).filter((line) => line !== '').map((line) => ({ text: line, match }));
}
export const matchOf = (lines: Line[] | undefined): 'exact' | 'regex' => (lines?.some((line) => line.match === 'regex') ? 'regex' : 'exact');

/** Parâmetros da correção como `chave=valor` por linha (só texto, nunca comando: a regra REFERENCIA uma ação do modelo). */
export const paramsToText = (params: Record<string, string> | undefined): string => Object.entries(params ?? {}).map(([key, value]) => `${key}=${value}`).join('\n');
export function textToParams(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split('\n')) {
    const at = line.indexOf('=');
    if (at > 0 && line.slice(0, at).trim() !== '') out[line.slice(0, at).trim()] = line.slice(at + 1);
  }
  return out;
}

/** Valor de fato conforme o operador: `in` = lista separada por vírgula; números e booleanos viram o tipo certo; o resto é texto. */
export function factValue(op: string, raw: string): unknown {
  if (op === 'present' || op === 'absent') return undefined;
  const typed = (v: string): string | number | boolean => (/^-?\d{1,15}$/.test(v) ? Number(v) : v === 'true' ? true : v === 'false' ? false : v);
  if (op === 'in') return raw.split(',').map((v) => v.trim()).filter((v) => v !== '').map(typed);
  if (op === 'gte' || op === 'lte') return /^-?\d{1,15}$/.test(raw.trim()) ? Number(raw.trim()) : raw;
  if (op === 'matches') return raw;
  return typed(raw.trim());
}
export const factValueText = (value: unknown): string => (Array.isArray(value) ? value.map(String).join(', ') : value === undefined || value === null ? '' : String(value));

/** Documento pronto para o corpo: nada vazio (descrição, listas, `params`, `value` de present/absent). */
export function buildDocument(doc: PolicyDoc): PolicyDoc {
  const scope: PolicyDoc['scope'] = {};
  if (doc.scope.all) scope.all = true;
  else for (const key of ['tags_any', 'sites', 'models'] as const) if (doc.scope[key]?.length) scope[key] = [...(doc.scope[key] as string[])];
  const out: PolicyDoc = { ...doc, scope, rules: doc.rules.map(cleanRule) };
  if (!out.description?.trim()) delete out.description;
  else out.description = out.description.trim();
  out.name = out.name.trim();
  return out;
}
function cleanRule(rule: Rule): Rule {
  const out: Rule = { ...rule, title: rule.title.trim() };
  if (out.remediation) {
    const params = out.remediation.params ?? {};
    out.remediation = Object.keys(params).length ? { action: out.remediation.action.trim(), params } : { action: out.remediation.action.trim() };
    if (out.remediation.action === '') { delete out.remediation; delete out.auto; }
  }
  if (out.auto === false) delete out.auto;
  if (out.kind === 'fact' && (out.op === 'present' || out.op === 'absent')) delete out.value;
  for (const key of ['contains', 'forbids'] as const) if (out[key] && out[key]!.length === 0) delete out[key];
  if (out.severity === '') delete out.severity;
  return out;
}

/** Retorno rápido antes do envio (o SERVER repete e decide tudo). Lista de problemas em pt-BR; vazia = nada óbvio a corrigir. */
export function localIssues(doc: PolicyDoc): string[] {
  const issues: string[] = [];
  const name = doc.name.trim();
  if (name === '') issues.push('Informe o nome da política.');
  if (name.length > LIMITS.name) issues.push(`O nome passa de ${LIMITS.name} caracteres.`);
  if ((doc.description ?? '').length > LIMITS.description) issues.push(`A descrição passa de ${LIMITS.description} caracteres.`);
  const scope = doc.scope;
  if (!scope.all && !(scope.tags_any?.length || scope.sites?.length || scope.models?.length)) issues.push('Defina o escopo: o SERVER recusa escopo vazio (nunca "tudo" por omissão). Escolha tags, sites, modelos ou “todos os dispositivos”.');
  if (doc.rules.length === 0) issues.push('Inclua ao menos uma regra.');
  if (doc.rules.length > LIMITS.rules) issues.push(`O máximo é ${LIMITS.rules} regras.`);
  const seen = new Set<string>();
  doc.rules.forEach((rule, index) => {
    const at = `Regra ${index + 1}`;
    if (!LIMITS.idPattern.test(rule.id)) issues.push(`${at}: o identificador deve começar com letra minúscula e ter só a-z, 0-9 e _ (até 32).`);
    if (seen.has(rule.id)) issues.push(`${at}: identificador repetido (${rule.id}).`);
    seen.add(rule.id);
    if (rule.title.trim() === '') issues.push(`${at}: informe o título.`);
    if (rule.title.length > LIMITS.title) issues.push(`${at}: o título passa de ${LIMITS.title} caracteres.`);
    if ((rule.kind === 'lines_present' || rule.kind === 'lines_absent') && !(rule.lines?.length)) issues.push(`${at}: informe ao menos uma linha.`);
    if ((rule.lines?.length ?? 0) > LIMITS.lines) issues.push(`${at}: no máximo ${LIMITS.lines} linhas.`);
    if ((rule.kind === 'block_present' || rule.kind === 'block_absent') && !(rule.open ?? '').trim()) issues.push(`${at}: informe a expressão que abre o bloco.`);
    if (rule.kind === 'count' && !(rule.pattern ?? '').trim()) issues.push(`${at}: informe o padrão a contar.`);
    if (rule.kind === 'count' && rule.min === undefined && rule.max === undefined) issues.push(`${at}: informe o mínimo, o máximo ou os dois.`);
    if (rule.kind === 'fact' && !(rule.fact ?? '').trim()) issues.push(`${at}: informe o nome do fato.`);
  });
  return issues;
}

/**
 * Candidatos escolhidos (nunca vêm marcados) viram regras ao fim da lista. O id do candidato é regenerado quando já existe, e o título
 * é um texto fixo da tela: o conteúdo do equipamento só aparece nas linhas, que o SERVER já sanitizou.
 */
export function appendCandidates(rules: Rule[], chosen: { rule: Record<string, unknown> }[]): Rule[] {
  const out = [...rules];
  for (const { rule } of chosen) {
    const copy = JSON.parse(JSON.stringify(rule)) as Rule;
    delete (copy as Record<string, unknown>).remediation;
    delete (copy as Record<string, unknown>).auto;
    if (typeof copy.id !== 'string' || !LIMITS.idPattern.test(copy.id) || out.some((r) => r.id === copy.id)) copy.id = nextRuleId(out, 'c');
    if (typeof copy.title !== 'string' || copy.title.trim() === '') copy.title = `Regra importada ${copy.id}`;
    out.push(copy);
  }
  return out;
}

/** Resumo de uma regra em uma linha, para a lista e para o candidato (texto, nunca HTML). */
export function ruleSummary(rule: { kind?: string; lines?: { text: string }[]; open?: string; pattern?: string; fact?: string; op?: string }): string {
  if (rule.lines?.length) return rule.lines.slice(0, 3).map((line) => line.text).join(' · ') + (rule.lines.length > 3 ? ` · +${rule.lines.length - 3}` : '');
  if (rule.open) return rule.open;
  if (rule.pattern) return rule.pattern;
  if (rule.fact) return `${rule.fact} ${rule.op ?? ''}`.trim();
  return rule.kind ?? '';
}

/** Rótulo do escopo para o cartão: o que está definido, em texto. */
export function scopeText(scope: PolicyDoc['scope'] | undefined): string {
  if (!scope) return '—';
  if (scope.all) return 'Todos os dispositivos';
  const parts: string[] = [];
  if (scope.tags_any?.length) parts.push(`${scope.tags_any.length} tag${scope.tags_any.length === 1 ? '' : 's'}`);
  if (scope.sites?.length) parts.push(`${scope.sites.length} site${scope.sites.length === 1 ? '' : 's'}`);
  if (scope.models?.length) parts.push(`${scope.models.length} modelo${scope.models.length === 1 ? '' : 's'}`);
  return parts.join(' · ') || '—';
}

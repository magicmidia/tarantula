// Abas de configuração do dispositivo (03-T20): tipos das leituras do SERVER (admin.openapi.yaml, ConfigState/ConfigVersion/AssetFact),
// rótulos, busca e destaque simples do texto da configuração e a leitura tolerante de fatos (interfaces, vizinhos). Funções puras
// (o teste Node as executa). Só sintaxe apagável (Node 24 remove os tipos). Conteúdo de equipamento é DADO: nada aqui devolve HTML.
import type { Tone } from './labels';

export type PanelState = 'ready' | 'forbidden' | 'not_found' | 'unavailable' | 'invalid' | 'too_large' | 'busy' | 'budget' | 'not_text'
  | 'corrupt' | 'storage_unavailable' | 'no_version' | 'invalid_patterns';
export type Panel<T> = { state: PanelState; data: T; nextCursor: string | null; etag?: string | null };

export type ConfigState = {
  asset_id: string;
  current_version: { id: string; sequence_number: number; observed_at_unix_seconds: number } | null;
  versions_count: number;
  last_collected_at_unix_seconds: number | null;
  last_attempt: { observed_at_unix_seconds: number; ok: boolean; error_code: string | null } | null;
  last_collection: {
    id: string; outcome: 'changed' | 'unchanged' | 'failed'; observed_at_unix_seconds: number; received_at_unix_seconds: number;
    duration_ms: number | null; version_id: string | null; error_code: string | null; late: boolean;
  } | null;
};
export type ConfigVersion = {
  id: string; asset_id: string; sequence_number: number; observed_at_unix_seconds: number; created_at_unix_seconds: number;
  previous_version_id: string | null; current: boolean; device_model_sha256: string; sanitized_sha256: string;
  raw_sha256?: string; normalized_sha256?: string;
  /** Protegida da retenção por um administrador (DEC-027); o SERVER a informa na lista e no detalhe (07-T16). Ausente: SERVER antigo. */
  protected?: boolean;
};
export type AssetFact = { name: string; value: unknown; observed_at_unix_seconds: number };

export type Content = {
  state: PanelState; versionId: string | null; representation: 'sanitized' | 'normalized' | 'raw'; sha256: string | null;
  sizeBytes: number; text: string | null; version: ConfigVersion | null;
};
export type View = {
  version: string | null; representation: 'sanitized' | 'normalized' | 'raw'; cursor: string | null; left: string | null;
  right: string | null; context: number; volatile: boolean; patterns: string;
};

export const TABS = [
  { key: 'cadastro', label: 'Cadastro' }, { key: 'conformidade', label: 'Conformidade' }, { key: 'configuracao', label: 'Configuração' }, { key: 'historico', label: 'Histórico' },
  { key: 'diff', label: 'Diff' }, { key: 'informacoes', label: 'Informações' }, { key: 'interfaces', label: 'Interfaces' },
  { key: 'coleta', label: 'Coleta' }, { key: 'seguranca', label: 'Segurança' }, { key: 'terminal', label: 'Terminal' },
] as const;
export type TabKey = (typeof TABS)[number]['key'];

/** Texto de cada estado de leitura que não é "pronto"; nunca "vazio" para o que na verdade falhou. */
export function panelMessage(state: PanelState, what: string): { title: string; text: string } {
  switch (state) {
    case 'forbidden': return { title: 'Sem permissão para ver isto', text: `O SERVER não permitiu a leitura de ${what} para a sua conta nesta organização.` };
    case 'not_found': return { title: 'Não encontrado', text: `${what[0].toUpperCase()}${what.slice(1)} não existe ou não está visível para a sua conta (o dispositivo pode ter sido excluído).` };
    case 'too_large': return { title: 'Conteúdo grande demais', text: 'O texto passa do limite que o SERVER entrega ou compara (4 MiB para leitura; 2 MiB e 50.000 linhas por texto na comparação). Nada foi comparado.' };
    case 'budget': return { title: 'Comparação interrompida', text: 'Os textos são diferentes demais para comparar no tempo reservado. O SERVER não entrega diff parcial: nenhum resultado foi mostrado.' };
    case 'busy': return { title: 'SERVER ocupado', text: 'Há comparações demais em andamento. Nada foi comparado; tente de novo em instantes.' };
    case 'not_text': return { title: 'Conteúdo que não é texto', text: 'O SERVER guardou esta versão, mas ela não é texto UTF-8 e não pode ser exibida.' };
    case 'corrupt': return { title: 'Conteúdo inconsistente', text: 'O SERVER recusou entregar este conteúdo porque a verificação do resumo SHA-256 falhou. Avise um administrador.' };
    case 'storage_unavailable': return { title: 'Armazenamento de artefatos indisponível', text: 'O SERVER está sem armazenamento de artefatos configurado ou acessível. Os dados abaixo podem estar incompletos.' };
    case 'invalid': return { title: 'Consulta recusada', text: 'O SERVER recusou a consulta. Volte ao início da lista e tente de novo.' };
    case 'invalid_patterns': return { title: 'Padrões de linhas voláteis inválidos', text: 'O SERVER recusou algum padrão (até 64 expressões de 512 caracteres, sem lookaround nem referências) ou o contexto. Nada foi comparado.' };
    default: return { title: 'Não foi possível consultar o SERVER', text: `Os dados de ${what} não estão atualizados e nada foi declarado como concluído.` };
  }
}

export function shortHash(sha: string | null | undefined): string {
  return sha ? sha.slice(0, 7) : '—';
}

export function versionLabel(v: Pick<ConfigVersion, 'sequence_number' | 'sanitized_sha256'>): string {
  return `v${v.sequence_number} · ${shortHash(v.sanitized_sha256)}`;
}

const DATE = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' });
export function when(seconds: number | null | undefined): string {
  return typeof seconds === 'number' ? DATE.format(new Date(seconds * 1000)) : '—';
}

const RELATIVE = new Intl.RelativeTimeFormat('pt-BR', { numeric: 'auto' });
/** Idade em linguagem natural ("há 3 horas"); `now` em segundos (injetado para o teste). */
export function ago(seconds: number | null | undefined, now: number): string {
  if (typeof seconds !== 'number') return '—';
  const delta = seconds - now;
  const steps: [Intl.RelativeTimeFormatUnit, number][] = [['day', 86400], ['hour', 3600], ['minute', 60]];
  for (const [unit, size] of steps) if (Math.abs(delta) >= size) return RELATIVE.format(Math.trunc(delta / size), unit);
  return 'agora há pouco';
}

export const OUTCOMES: Record<string, { label: string; tone: Tone }> = {
  changed: { label: 'Nova versão', tone: 'ok' },
  unchanged: { label: 'Sem mudança', tone: 'info' },
  failed: { label: 'Falhou', tone: 'err' },
};

// Códigos que os coletores do AGENT usam em `error_code` (agent-coletor.md). Código fora da lista aparece como veio.
const COLLECTION_ERRORS: Record<string, string> = {
  auth_rejected: 'O equipamento recusou as credenciais.', auth_blocked: 'Tentativas bloqueadas depois de falhas de autenticação.',
  authentication_failed: 'Falha de autenticação.', auth_failed: 'Falha de autenticação.', missing_credential: 'Não há credencial para este dispositivo.',
  invalid_credential: 'A credencial cadastrada é inválida.', step_timeout: 'Um passo da coleta passou do tempo.', transport_timeout: 'A conexão com o equipamento expirou.',
  transport_closed: 'O equipamento fechou a conexão.', no_common_algorithm: 'Nenhum algoritmo SSH em comum com o equipamento.',
  limit_bytes: 'A saída passou do limite de bytes.', limit_lines: 'A saída passou do limite de linhas.', limit_pages: 'A paginação passou do limite.',
  limit_duration: 'A coleta passou do tempo máximo.', storage_full: 'O volume do AGENT está cheio: a coleta não rodou e o equipamento não foi tocado. Libere espaço no AGENT.', unsupported_transport: 'Transporte sem suporte no modelo.', unknown_flow: 'O modelo não tem o fluxo pedido.',
};
export function errorText(code: string | null | undefined): string {
  if (!code) return 'sem código informado';
  return COLLECTION_ERRORS[code] ?? 'Código do coletor sem descrição nesta versão da tela.';
}

/** Estado geral da coleta, para o aviso que nunca deixa uma degradação parecer sucesso. */
export function collectionHealth(state: ConfigState | null): { tone: Tone; label: string; detail: string } {
  if (!state || state.versions_count === 0 && !state.last_attempt) {
    return { tone: 'neutral', label: 'Aguardando a primeira coleta', detail: 'Nenhuma coleta de configuração chegou ao SERVER para este dispositivo.' };
  }
  if (state.last_attempt && !state.last_attempt.ok) {
    return { tone: 'err', label: 'Última tentativa falhou', detail: errorText(state.last_attempt.error_code) };
  }
  return { tone: 'ok', label: 'Última tentativa concluída', detail: 'A coleta mais recente terminou sem erro.' };
}

// --- Texto da configuração: busca e destaque simples ---

export type Segment = { text: string; mark?: boolean; redacted?: boolean };
export type LineKind = 'comment' | 'section' | 'plain';

export function splitLines(text: string): string[] {
  const lines = text.split(/\r\n|\n/);
  if (lines.length > 1 && lines[lines.length - 1] === '') lines.pop();
  return lines;
}

/** Comentário (`!`, `#`, `//`), linha de seção (sem recuo) ou comum. O destaque é dica de leitura, não análise da sintaxe. */
export function lineKind(line: string): LineKind {
  const trimmed = line.trimStart();
  if (/^(!|#|\/\/)/.test(trimmed)) return 'comment';
  return line.length > 0 && !/^\s/.test(line) ? 'section' : 'plain';
}

const REDACTION = /<[^<>\n]{0,40}redact[^<>\n]{0,40}>|\*{4,}/gi;

/** Trechos da linha: o que a sanitização marcou e as ocorrências da busca (sem diferenciar maiúsculas). */
export function segments(line: string, query: string): Segment[] {
  const parts: Segment[] = [];
  let last = 0;
  for (const match of line.matchAll(REDACTION)) {
    if (match.index > last) parts.push({ text: line.slice(last, match.index) });
    parts.push({ text: match[0], redacted: true });
    last = match.index + match[0].length;
  }
  if (last < line.length) parts.push({ text: line.slice(last) });
  const needle = query.toLowerCase();
  if (!needle) return parts.length ? parts : [{ text: '' }];
  const out: Segment[] = [];
  for (const part of parts) {
    const hay = part.text.toLowerCase();
    let from = 0;
    for (let at = hay.indexOf(needle); at !== -1; at = hay.indexOf(needle, from)) {
      if (at > from) out.push({ text: part.text.slice(from, at), redacted: part.redacted });
      out.push({ text: part.text.slice(at, at + needle.length), mark: true, redacted: part.redacted });
      from = at + needle.length;
    }
    if (from < part.text.length) out.push({ text: part.text.slice(from), redacted: part.redacted });
  }
  return out.length ? out : [{ text: '' }];
}

export const MAX_MATCHES = 5000;
/** Índices (base 0) das linhas com a busca; para em `MAX_MATCHES` (o chamador avisa que passou). */
export function matchingLines(lines: string[], query: string): number[] {
  const needle = query.toLowerCase();
  if (!needle) return [];
  const found: number[] = [];
  for (let i = 0; i < lines.length && found.length < MAX_MATCHES; i++) if (lines[i].toLowerCase().includes(needle)) found.push(i);
  return found;
}

// --- Fatos ---

export function factText(value: unknown): string {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'string') return value === '' ? '—' : value;
  if (typeof value === 'boolean') return value ? 'sim' : 'não';
  if (typeof value === 'number') return String(value);
  return JSON.stringify(value);
}

const FACT_LABELS: Record<string, string> = {
  hostname: 'Hostname', model: 'Modelo', firmware: 'Firmware', os_version: 'Versão do sistema', serial: 'Número de série',
  serial_number: 'Número de série', uptime: 'Tempo ligado', vendor: 'Fabricante', platform: 'Plataforma',
};
export function factLabel(name: string): string {
  return FACT_LABELS[name] ?? name;
}
/** Fatos de identidade primeiro (na ordem do mockup), o resto em ordem alfabética; `interfaces` e `neighbors` têm aba própria. */
const FIRST = ['hostname', 'model', 'serial', 'serial_number', 'firmware', 'os_version', 'uptime'];
export function generalFacts(facts: AssetFact[]): AssetFact[] {
  const rest = facts.filter((f) => f.name !== 'interfaces' && f.name !== 'neighbors');
  const rank = (name: string) => { const i = FIRST.indexOf(name); return i === -1 ? FIRST.length : i; };
  return [...rest].sort((a, b) => rank(a.name) - rank(b.name) || a.name.localeCompare(b.name));
}

export type FactTable = { columns: string[]; rows: string[][]; statusColumn: number | null };
const NAME_KEYS = ['name', 'ifname', 'interface', 'port', 'device', 'neighbor', 'local_port'];
const STATUS_KEYS = ['status', 'oper_status', 'state', 'oper'];
export const COLUMN_LABELS: Record<string, string> = {
  name: 'Nome', ifname: 'Nome', interface: 'Interface', port: 'Porta', description: 'Descrição', descr: 'Descrição', alias: 'Apelido',
  status: 'Estado', oper_status: 'Estado', admin_status: 'Estado administrativo', state: 'Estado', speed: 'Velocidade', mode: 'Modo',
  vlan: 'VLAN', mac: 'MAC', ip: 'IP', mtu: 'MTU', device: 'Vizinho', neighbor: 'Vizinho', local_port: 'Porta local',
  remote_port: 'Porta remota', remote_device: 'Vizinho', protocol: 'Protocolo', platform: 'Plataforma',
};
const MAX_COLUMNS = 8;

/**
 * Tabela de um fato em lista ou mapa. Contrato por modelo ainda não definido (03-T12 só limita o formato): lê lista de mapas
 * ou mapa nome -> mapa/valor, e cai em nome/valor para o resto. `null` = formato que não é tabela (aparece como texto).
 */
export function factTable(value: unknown): FactTable | null {
  const isRecord = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
  let records: { key: string | null; item: unknown }[];
  if (Array.isArray(value)) records = value.map((item) => ({ key: null, item }));
  else if (isRecord(value)) records = Object.entries(value).map(([key, item]) => ({ key, item }));
  else return null;
  if (records.length === 0) return { columns: [], rows: [], statusColumn: null };
  if (!records.every((r) => isRecord(r.item))) {
    const keyed = records[0].key !== null;
    return { columns: keyed ? ['name', 'value'] : ['value'], rows: records.map((r) => (keyed ? [r.key ?? '', factText(r.item)] : [factText(r.item)])), statusColumn: null };
  }
  const keys: string[] = [];
  for (const r of records) for (const k of Object.keys(r.item as Record<string, unknown>)) if (!keys.includes(k)) keys.push(k);
  const synthetic = records[0].key !== null && !keys.includes('name');
  const nameKey = NAME_KEYS.find((k) => keys.includes(k));
  const ordered = nameKey ? [nameKey, ...keys.filter((k) => k !== nameKey)] : keys;
  const columns = (synthetic ? ['name', ...ordered] : ordered).slice(0, MAX_COLUMNS);
  const rows = records.map((r) => columns.map((col) => (synthetic && col === 'name' ? (r.key ?? '') : factText((r.item as Record<string, unknown>)[col]))));
  const status = columns.findIndex((c) => STATUS_KEYS.includes(c));
  return { columns, rows, statusColumn: status === -1 ? null : status };
}

/** Consulta da URL de uma aba (`?tab=…`): a aba inicial não leva `tab`; valores vazios saem. */
export function tabQuery(tab: TabKey, extra: Record<string, string | number | boolean | null | undefined> = {}): Record<string, string> {
  const query: Record<string, string> = tab === 'cadastro' ? {} : { tab };
  for (const [key, value] of Object.entries(extra)) {
    if (value === null || value === undefined || value === '' || value === false) continue;
    query[key] = value === true ? '1' : String(value);
  }
  return query;
}

/** Selo do estado de uma interface; sempre com o texto ao lado (nunca só cor). */
export function linkTone(status: string): Tone {
  const s = status.toLowerCase();
  if (/^(up|connected|ok|active|ativo)$/.test(s)) return 'ok';
  if (/err|fail|falh/.test(s)) return 'err';
  return 'neutral';
}

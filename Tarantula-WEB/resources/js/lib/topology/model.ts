// Topologia (05-T6): modelo de apresentação do grafo que o SERVER devolve. A WEB NÃO reconcilia, não decide obsolescência, conflito, confiança nem
// vínculo: só traduz o que veio para estilo + TEXTO (o estado nunca depende só da cor, DEC-100) e filtra o que já está carregado. Vocabulário
// desconhecido (`inferred`, estado novo) nunca quebra a tela: aparece com o próprio código. Só sintaxe apagável de tipos (roda no Node).
export type EndKind = 'asset' | 'neighbor';
export type TopoEnd = { node_id: string; port: string; name: string | null; kind: EndKind | string; asset_id: string | null };
export type TopoLink = {
  id: string; a: TopoEnd; b: TopoEnd; source: string; protocol: string | null; confidence: string; state: string; stale: boolean;
  first_observed_at_unix_seconds: number | null; last_observed_at_unix_seconds: number | null; observed_by_a_unix_seconds: number | null; observed_by_b_unix_seconds: number | null;
  note: string | null; revision: number;
};
export type TopoNode = {
  id: string; kind: EndKind | string; asset_id: string | null; name: string | null; site_id: string | null; chassis_id: string | null; mgmt_address: string | null;
  bound_asset_id: string | null; suggested_asset_id: string | null; bound_by: string | null; unbound: boolean; last_seen_at_unix_seconds: number;
};
export type TopoCluster = { site_id: string | null; managed_nodes: number; unmanaged_nodes: number };
export type TopoGraph = {
  nodes: TopoNode[]; links: TopoLink[]; clusters: TopoCluster[]; grouped: boolean; node_count: number; link_count: number; truncated: boolean; omitted_nodes: number; omitted_links: number;
  generated_at_unix_seconds: number; latest_observation_at_unix_seconds: number | null; stale_after_seconds: number | null;
};

export const SOURCE_LABELS: Record<string, string> = { lldp: 'LLDP', cdp: 'CDP', snmp_lldp_mib: 'SNMP (LLDP-MIB)', manual: 'Manual', inferred: 'Inferido' };
export const CONFIDENCE_LABELS: Record<string, string> = { high: 'Alta', medium: 'Média', low: 'Baixa', asserted: 'Declarada' };
export const STATE_LABELS: Record<string, string> = { active: 'Ativo', conflict: 'Em conflito', rejected: 'Rejeitado', removed: 'Removido', replaced: 'Substituído' };
export const sourceLabel = (source: string): string => SOURCE_LABELS[source] ?? source;
export const confidenceLabel = (confidence: string): string => CONFIDENCE_LABELS[confidence] ?? confidence;

export type LinkKind = 'observed' | 'manual' | 'stale' | 'conflict';
export type LinkStyle = { kind: LinkKind; dash: string; width: number; label: string; double: boolean; key: string };

/** Só `active` e `conflict` entram no desenho (o SERVER já não manda os demais no grafo; na lista aparecem com o próprio estado). */
export const drawable = (link: Pick<TopoLink, 'state'>): boolean => link.state === 'active' || link.state === 'conflict';

/**
 * Estilo e texto do enlace. Prioridade: conflito > obsoleto > manual > observado (o que exige decisão aparece primeiro). Observado = linha contínua;
 * manual = tracejada longa; obsoleto = pontilhada; conflito = traço duplo. A espessura vem da confiança (alta mais grossa) e SEMPRE há texto.
 */
export function linkStyle(link: Pick<TopoLink, 'state' | 'stale' | 'source' | 'confidence'>): LinkStyle {
  const width = link.confidence === 'high' ? 2.75 : link.confidence === 'low' ? 1.25 : 1.75;
  let kind: LinkKind = 'observed';
  if (link.state === 'conflict') kind = 'conflict';
  else if (link.stale) kind = 'stale';
  else if (link.source === 'manual') kind = 'manual';
  const dash = kind === 'manual' ? '10 6' : kind === 'stale' ? '1.5 5' : '';
  const label = { observed: 'Observado', manual: 'Manual', stale: 'Obsoleto', conflict: 'Em conflito' }[kind];
  return { kind, dash, width, label, double: kind === 'conflict', key: `${kind}:${width}` };
}

export type LinkFilters = { source: string | null; state: string | null; confidence: string | null; hideStale: boolean };
export const NO_FILTERS: LinkFilters = { source: null, state: null, confidence: null, hideStale: false };

/** Estado de exibição derivado (o que o filtro "estado" escolhe): `stale` é o campo do SERVER, nunca recalculado aqui. */
export function displayState(link: Pick<TopoLink, 'state' | 'stale'>): 'conflict' | 'stale' | 'active' | string {
  return link.state === 'conflict' ? 'conflict' : link.state === 'active' && link.stale ? 'stale' : link.state;
}

export function matchesFilters(link: TopoLink, f: LinkFilters): boolean {
  if (f.source && link.source !== f.source) return false;
  if (f.confidence && link.confidence !== f.confidence) return false;
  if (f.hideStale && link.stale) return false;
  if (f.state && displayState(link) !== f.state) return false;
  return true;
}

export const nodeLabel = (node: Pick<TopoNode, 'name' | 'mgmt_address' | 'id'>): string => node.name || node.mgmt_address || node.id;

/** Busca só nos dados carregados: nome, endereço de gestão e porta de qualquer enlace do nó (texto, sem regex: o termo é do usuário). */
export function searchNodeIds(nodes: TopoNode[], links: TopoLink[], term: string): Set<string> {
  const q = term.trim().toLowerCase();
  const hit = new Set<string>();
  if (q === '') return hit;
  for (const node of nodes) if ((node.name ?? '').toLowerCase().includes(q) || (node.mgmt_address ?? '').toLowerCase().includes(q)) hit.add(node.id);
  for (const link of links) {
    if (link.a.port.toLowerCase().includes(q)) hit.add(link.a.node_id);
    if (link.b.port.toLowerCase().includes(q)) hit.add(link.b.node_id);
  }
  return hit;
}

export type View = { nodes: TopoNode[]; links: TopoLink[]; hidden: number };

/** Aplica os filtros de enlace; nós sem nenhum enlace visível ficam (o filtro é sobre enlaces, não esconde equipamento). `hidden` = enlaces filtrados. */
export function applyFilters(graph: Pick<TopoGraph, 'nodes' | 'links'>, filters: LinkFilters): View {
  const nodeIds = new Set(graph.nodes.map((node) => node.id));
  const links = graph.links.filter((link) => drawable(link) && nodeIds.has(link.a.node_id) && nodeIds.has(link.b.node_id) && link.a.node_id !== link.b.node_id);
  const kept = links.filter((link) => matchesFilters(link, filters));
  return { nodes: graph.nodes, links: kept, hidden: links.length - kept.length };
}

export function degrees(links: Pick<TopoLink, 'a' | 'b'>[]): Map<string, number> {
  const map = new Map<string, number>();
  for (const link of links) for (const id of [link.a.node_id, link.b.node_id]) map.set(id, (map.get(id) ?? 0) + 1);
  return map;
}

/** Enlaces do nó (de qualquer ponta), na ordem em que vieram. */
export const linksOf = (links: TopoLink[], nodeId: string): TopoLink[] => links.filter((link) => link.a.node_id === nodeId || link.b.node_id === nodeId);

/** Enlaces agrupados por estilo: um único `<path>` por grupo (reduz o DOM em grafos grandes). */
export function groupByStyle(links: TopoLink[]): Map<string, { style: LinkStyle; links: TopoLink[] }> {
  const groups = new Map<string, { style: LinkStyle; links: TopoLink[] }>();
  for (const link of links) {
    const style = linkStyle(link);
    const group = groups.get(style.key) ?? { style, links: [] };
    group.links.push(link);
    groups.set(style.key, group);
  }
  return groups;
}

/** Idade do dado como o SERVER informou (`latest_observation_at`); sem observação a frase diz isso, nunca um número inventado. */
export function summaryText(graph: Pick<TopoGraph, 'node_count' | 'link_count' | 'latest_observation_at_unix_seconds' | 'grouped'>, ago: (unix: number) => string): string {
  const base = `${graph.node_count} nó${graph.node_count === 1 ? '' : 's'} · ${graph.link_count} enlace${graph.link_count === 1 ? '' : 's'}`;
  const last = graph.latest_observation_at_unix_seconds;
  return last ? `${base} · última coleta de vizinhos ${ago(last)}` : `${base} · ainda não há coleta de vizinhos`;
}

/** Dados atrasados: a última observação é mais velha que o limite de obsolescência da organização (informado pelo SERVER). */
export function dataIsLate(graph: Pick<TopoGraph, 'latest_observation_at_unix_seconds' | 'stale_after_seconds' | 'generated_at_unix_seconds'>): boolean {
  const last = graph.latest_observation_at_unix_seconds;
  return last !== null && graph.stale_after_seconds !== null && graph.generated_at_unix_seconds - last > graph.stale_after_seconds;
}

/** Cluster => valor de `expand` ("unassigned" é o que o SERVER usa para nós sem site). */
export const expandKey = (cluster: Pick<TopoCluster, 'site_id'>): string => cluster.site_id ?? 'unassigned';

/** Motivos do `refresh` recusados por ativo (texto da tela; código novo aparece com o próprio código). */
export const REFUSED_REASONS: Record<string, string> = {
  not_authorized: 'sem permissão de coleta (grant) para este ativo',
  not_served: 'nenhum AGENT atende este ativo (ou está desconectado)',
  model_without_neighbors: 'o modelo escolhido não coleta vizinhos',
  agent_outdated: 'AGENT desatualizado: atualize-o para coletar vizinhos',
  already_running: 'já existe uma coleta de vizinhos em andamento',
};
export const refusedText = (reason: string): string => REFUSED_REASONS[reason] ?? `recusado (${reason})`;

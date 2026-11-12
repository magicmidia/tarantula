// Candidatos da descoberta (05-T10). A correspondência com o inventário é do SERVER (recalculada sob trava no registro); aqui só se decide o que a
// tela OFERECE por estado, para nunca sugerir o que o SERVER recusaria: `known` não oferece "criar"; `ambiguous` nunca oferece vínculo automático
// (a pessoa escolhe o ativo e confirma a ambiguidade); `ignored` só restaura; `registered` é definitivo. O SERVER recusa o resto. Só sintaxe apagável de tipos.
import type { Tone } from '../labels';

export type Candidate = {
  id: string; ip: string; scope_id: string; site_id: string | null; state: string; match_kind: string | null; matched_asset_ids: string[]; registered_asset_id: string | null;
  registered_resolution: string | null; first_seen_at_unix_seconds: number; last_seen_at_unix_seconds: number; seen_count: number; evidence: Evidence; identity_changed_at_unix_seconds: number | null; revision: number;
};
export type Evidence = {
  ip?: string | null; via?: string | null; latency_ms?: number | null; ports?: number[]; ssh_banner?: string | null; telnet_banner?: string | null;
  snmp?: { sys_object_id?: string | null; sys_descr?: string | null; sys_name?: string | null; serial?: string | null; chassis_id?: string | null } | null;
  mac?: string | null; mac_source?: string | null; oui_vendor?: string | null;
};

export const CANDIDATE_STATE: Record<string, { label: string; tone: Tone; icon: string }> = {
  new: { label: 'Novo', tone: 'info', icon: '+' }, known: { label: 'Conhecido', tone: 'ok', icon: '✓' }, ambiguous: { label: 'Ambíguo', tone: 'warn', icon: '?' },
  ignored: { label: 'Ignorado', tone: 'neutral', icon: '–' }, registered: { label: 'Cadastrado', tone: 'ok', icon: '●' },
};
export const candidateState = (state: string) => CANDIDATE_STATE[state] ?? { label: state, tone: 'neutral' as Tone, icon: '·' };

export const MATCH_KINDS: Record<string, string> = { serial: 'serial', chassis: 'chassi', serial_chassis: 'serial e chassi', ip_only: 'só o endereço (não identifica)', multiple: 'vários ativos', conflict: 'regras em conflito' };
export const matchText = (kind: string | null): string => (kind ? (MATCH_KINDS[kind] ?? kind) : '—');

export type Actions = { create: boolean; link: boolean; ignore: boolean; restore: boolean; needsAcknowledgement: boolean };
/** `can` = dica de papel (operador ou administrador: `discovery.triage` + `asset.create`/`asset.update`); o SERVER decide cada ação. */
export function candidateActions(candidate: Pick<Candidate, 'state' | 'matched_asset_ids'>, can: boolean): Actions {
  const none: Actions = { create: false, link: false, ignore: false, restore: false, needsAcknowledgement: false };
  if (!can) return none;
  switch (candidate.state) {
    case 'new': return { ...none, create: true, ignore: true };
    case 'known': return { ...none, link: candidate.matched_asset_ids.length > 0, ignore: true };
    case 'ambiguous': return { ...none, create: true, link: candidate.matched_asset_ids.length > 0, ignore: true, needsAcknowledgement: true };
    case 'ignored': return { ...none, restore: true };
    default: return none; // registered (final) ou estado desconhecido: nenhuma ação
  }
}

/** Valores sugeridos do diálogo "criar" (do que o SERVER devolveu na evidência; a pessoa revisa). O endereço NÃO é digitável (é o do candidato). */
export function draftFrom(candidate: Pick<Candidate, 'evidence' | 'site_id' | 'ip'>): { hostname: string; display_name: string; site_id: string | null; serial: string | null } {
  const snmp = candidate.evidence?.snmp ?? null;
  const raw = (snmp?.sys_name ?? '').trim();
  return { hostname: raw, display_name: raw, site_id: candidate.site_id, serial: snmp?.serial?.trim() || null };
}

/** Evidência como lista de linhas texto (rótulo, valor); NUNCA HTML. MAC, fabricante (OUI) e identidade fraca saem rotulados "não verificado". */
export function evidenceRows(evidence: Evidence): { label: string; value: string; unverified?: boolean }[] {
  const rows: { label: string; value: string; unverified?: boolean }[] = [];
  const add = (label: string, value: unknown, unverified = false) => { if (value !== null && value !== undefined && value !== '') rows.push({ label, value: String(value), unverified }); };
  add('Detectado por', evidence.via);
  add('Latência', evidence.latency_ms === null || evidence.latency_ms === undefined ? null : `${evidence.latency_ms} ms`);
  add('Portas abertas', evidence.ports?.length ? evidence.ports.join(', ') : null);
  add('Banner SSH', evidence.ssh_banner);
  add('Banner Telnet', evidence.telnet_banner);
  add('sysName', evidence.snmp?.sys_name);
  add('sysDescr', evidence.snmp?.sys_descr);
  add('sysObjectID', evidence.snmp?.sys_object_id);
  add('Serial (informado pelo equipamento)', evidence.snmp?.serial, true);
  add('Chassi (informado pelo equipamento)', evidence.snmp?.chassis_id, true);
  add('MAC (do cache de vizinhos do SO)', evidence.mac, true);
  add('Fabricante (OUI)', evidence.oui_vendor, true);
  return rows;
}

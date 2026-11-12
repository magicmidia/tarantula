// Chamadas das Ferramentas à própria WEB (que só repassa ao SERVER). Tipos dos corpos que a WEB entrega (já reduzidos aos campos conhecidos).
export const toolsBase = (organizationId: string): string => `/organizations/${encodeURIComponent(organizationId)}/tools/api`;

export type Scope = {
  id: string; revision: number; state: string; name: string; site_id: string | null; agent_id: string; allow: string[]; exclude: string[]; tcp_ports: number[]; protocols: string[];
  snmp_credentials: string[]; allow_snmp_v2c: boolean; window: { days_mask: number; start_minute_utc: number; end_minute_utc: number } | null; max_hosts: number; rate_hosts_per_second: number; concurrency: number;
};
export type RunSummary = { received_hosts?: number; batches?: number; sanitized_fields?: number; probed?: number; alive?: number; icmp_unavailable?: number; refused?: number; rejected_batches?: number };
export type Run = {
  id: string; scope_id: string; scope_revision: number; scope_name: string | null; state: string; wait_reason: string | null; progress: number; cancel_requested: boolean; targets: string[]; tcp_ports: number[];
  protocols: string[]; effective_hosts: number; summary: RunSummary; failure_code: string | null; stopped_reason: string | null; created_at_unix_seconds: number; started_at_unix_seconds: number | null;
  finished_at_unix_seconds: number | null; authorized_until_unix_seconds: number | null; revision: number;
};
export type Check = {
  id: string; mode: string; scope_id: string; asset_id: string | null; ip: string; ports: number[]; state: string; wait_reason: string | null; failure_code: string | null;
  results: { port: number; state: string; latency_ms: number | null }[]; created_at_unix_seconds: number; started_at_unix_seconds: number | null; finished_at_unix_seconds: number | null; authorized_until_unix_seconds: number | null; revision: number;
};
export type Choice = { id: string; name?: string; hostname?: string; label?: string | null; display_name?: string | null; management_ip?: string | null; binding_status?: string | null };

export const PROTOCOL_LABELS: Record<string, string> = { icmp: 'ICMP', tcp: 'Conexão TCP', ssh_banner: 'Banner SSH', telnet_banner: 'Banner Telnet', snmp: 'SNMP (sysDescr/sysName)' };
/** Protocolos e portas do escopo como TEXTO (a v1 faz conexão TCP e ICMP sem privilégio: nada de "TCP SYN"). */
export const scopeMethods = (scope: { protocols: string[]; tcp_ports: number[] }): string[] => [...scope.protocols.map((p) => PROTOCOL_LABELS[p] ?? p), ...(scope.protocols.includes('tcp') && scope.tcp_ports.length ? [`portas ${scope.tcp_ports.join('/')}`] : [])];

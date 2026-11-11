//! A coleta de vizinhos (05-T0; o registro canonico e de 05-T5): o prefixo do relatorio e os tetos. O
//! relatorio viaja em `JobFinish.report` (`TARANTULA_AGENT_NEIGHBORS_V1\n` + JSON), um por ativo e coleta, e
//! `JobAssignment.kind = "neighbors.collect"` nao tem campo proprio (usa o fluxo e o modelo do ativo).

pub const REPORT_PREFIX: &[u8] = b"TARANTULA_AGENT_NEIGHBORS_V1\n";
/// Ate 512 vizinhos e 128 KiB por relatorio; acima disso o AGENT falha o job com `neighbors_over_limit`
/// (nunca corta em silencio, LICOES 6).
pub const MAX_NEIGHBORS: usize = 512;
pub const MAX_REPORT_BYTES: usize = 128 * 1024;
/// As fontes do registro canonico.
pub const SOURCES: [&str; 3] = ["snmp_lldp_mib", "session_lldp", "session_cdp"];

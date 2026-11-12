//! O verificador de portas (05-T0; o conteudo e de 05-T4): o prefixo do resultado, os tetos e a checagem de
//! forma do pedido. O resultado viaja em `JobFinish.report` (`TARANTULA_AGENT_PORTCHECK_V1\n` + JSON).

pub const REPORT_PREFIX: &[u8] = b"TARANTULA_AGENT_PORTCHECK_V1\n";
/// Ate 16 portas por verificacao (P-51; 05-T4).
pub const MAX_PORTS: usize = 16;
/// O resultado: ate 16 itens, cada um com porta, estado e latencia.
pub const MAX_REPORT_BYTES: usize = 8 * 1024;
pub const MAX_ID_CHARS: usize = 64;
/// As duas formas de alvo e o vocabulario fechado dos estados.
pub const MODES: [&str; 2] = ["scope", "asset"];
pub const PORT_STATES: [&str; 4] = ["open", "closed", "filtered", "unreachable"];

#[cfg(not(feature = "proto-gen"))]
pub use checks::*;

#[cfg(not(feature = "proto-gen"))]
mod checks {
    use super::*;
    use crate::agent_session::PortCheckAssignment;

    /// O pedido do SERVER ao AGENT. As DUAS formas levam `scope_id` e `scope_revision` (L5/H4: o AGENT confere a
    /// contencao num escopo do pacote); a forma `asset` leva tambem o ativo.
    pub fn check_assignment(assignment: &PortCheckAssignment) -> Result<(), &'static str> {
        if assignment.check_id.is_empty() || assignment.check_id.len() > MAX_ID_CHARS {
            return Err("check_id");
        }
        if !MODES.contains(&assignment.mode.as_str()) {
            return Err("mode");
        }
        if assignment.scope_id.is_empty() || assignment.scope_id.len() > MAX_ID_CHARS {
            return Err("scope_id");
        }
        if assignment.mode == "asset"
            && (assignment.asset_id.is_empty() || assignment.asset_id.len() > MAX_ID_CHARS)
        {
            return Err("asset_id");
        }
        if assignment.mode == "scope" && !assignment.asset_id.is_empty() {
            return Err("asset_id");
        }
        if assignment.ip.parse::<std::net::Ipv4Addr>().is_err() {
            return Err("ip");
        }
        if assignment.ports.is_empty()
            || assignment.ports.len() > MAX_PORTS
            || assignment
                .ports
                .iter()
                .any(|port| !(1..=65_535).contains(port))
        {
            return Err("ports");
        }
        // B5: a port asked twice is a malformed request (the report names each port once).
        if has_duplicate(&assignment.ports) {
            return Err("duplicate_port");
        }
        Ok(())
    }
}

/// Se algum item aparece duas vezes.
pub fn has_duplicate<T: Ord + Copy>(items: &[T]) -> bool {
    let mut sorted = items.to_vec();
    sorted.sort_unstable();
    sorted.windows(2).any(|pair| pair[0] == pair[1])
}

#[cfg(all(test, not(feature = "proto-gen")))]
mod tests {
    use super::*;
    use crate::agent_session::PortCheckAssignment;

    fn request(ports: &[u32]) -> PortCheckAssignment {
        PortCheckAssignment {
            check_id: "check-1".into(),
            mode: "scope".into(),
            scope_id: "scope-1".into(),
            ip: "10.0.0.5".into(),
            ports: ports.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn a_port_asked_twice_is_refused_and_distinct_ports_are_not() {
        assert_eq!(check_assignment(&request(&[22, 80, 443])), Ok(()));
        assert_eq!(
            check_assignment(&request(&[22, 80, 22])),
            Err("duplicate_port")
        );
        assert!(has_duplicate(&[3_i64, 1, 3]) && !has_duplicate(&[3_i64, 1, 2]));
    }
}

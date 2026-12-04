//! O vocabulario de `JobAssignment.kind` e as versoes menores do protocolo da OND-05 (05-T0, achados H2/M10 do
//! Senior). Fonte unica para o SERVER (que so despacha um tipo a quem negociou o minor dele) e para o AGENT
//! (que fecha um tipo que nao conhece com `unknown_kind`, nunca como coleta de configuracao).
//!
//! **Escolha registrada (05-T0):** o protocolo foi a 1.5 e nao reaproveitou a 1.4. Um AGENT compilado antes
//! do T0 (laboratorio, desenvolvimento) ja anuncia 1.4 com outro significado: com 1.4 reaproveitada ele
//! negociaria "minor suficiente" e receberia `discovery.run` sem conhecer. Na 1.5 o minor negociado
//! distingue quem sabe de quem nao sabe, e o teste de "AGENT antigo" tem um AGENT antigo de verdade (o de 1.4
//! ainda consegue pedir jobs).

/// A coleta de uma configuracao (o vazio legado significa o mesmo).
pub const CONFIG_COLLECT: &str = "config.collect";
pub const FACTS_COLLECT: &str = "facts.collect";
pub const CHANGE_APPLY: &str = "change.apply";
/// Tipos da OND-05 (protocolo 1.5): so existem para quem negociou o minor do grupo.
pub const DISCOVERY_RUN: &str = "discovery.run";
pub const PORT_CHECK: &str = "port.check";
pub const NEIGHBORS_COLLECT: &str = "neighbors.collect";

/// A versao menor mais nova que o SERVER fala e o AGENT anuncia (cada release aditivo sobe este numero).
/// 1.6 (A6): o AGENT relata chaves de host vistas (`HostKeyReport`, `host_key_report`); 1.5 = tipos da OND-05 e terminal.
pub const LATEST_MINOR: u32 = 6;
/// Menor versao menor em que cada grupo existe. Hoje sao iguais (nasceram juntos); ficam separadas para que
/// um grupo futuro suba sem arrastar os outros.
pub const DISCOVERY_MIN_MINOR: u32 = 5;
pub const PORTCHECK_MIN_MINOR: u32 = 5;
pub const NEIGHBORS_MIN_MINOR: u32 = 5;
pub const TERMINAL_MIN_MINOR: u32 = 5;

const _: () = assert!(
    DISCOVERY_MIN_MINOR <= LATEST_MINOR
        && PORTCHECK_MIN_MINOR <= LATEST_MINOR
        && NEIGHBORS_MIN_MINOR <= LATEST_MINOR
        && TERMINAL_MIN_MINOR <= LATEST_MINOR
);

/// O que um `kind` e para quem o le.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KindClass {
    /// O vazio legado, `config.collect`, `facts.collect` e `change.apply`: nenhum minor alem do dos jobs.
    Established,
    /// Tipo da OND-05: vale so com o minor negociado >= `min_minor`.
    Ond05 { min_minor: u32 },
    /// Qualquer outro valor: nunca vira coleta, nunca e despachado.
    Unknown,
}

pub fn classify(kind: &str) -> KindClass {
    match kind {
        "" | CONFIG_COLLECT | FACTS_COLLECT | CHANGE_APPLY => KindClass::Established,
        DISCOVERY_RUN => KindClass::Ond05 {
            min_minor: DISCOVERY_MIN_MINOR,
        },
        PORT_CHECK => KindClass::Ond05 {
            min_minor: PORTCHECK_MIN_MINOR,
        },
        NEIGHBORS_COLLECT => KindClass::Ond05 {
            min_minor: NEIGHBORS_MIN_MINOR,
        },
        _ => KindClass::Unknown,
    }
}

/// O portao do despacho: o SERVER so entrega o tipo a uma sessao cujo minor NEGOCIADO o inclui. Um tipo
/// desconhecido nunca e entregue.
pub fn deliverable(kind: &str, negotiated_minor: u32) -> bool {
    match classify(kind) {
        KindClass::Established => true,
        KindClass::Ond05 { min_minor } => negotiated_minor >= min_minor,
        KindClass::Unknown => false,
    }
}

/// O portao do terminal: quadros `Terminal*` so vao a (e so vem de) uma sessao que negociou o minor do grupo.
pub fn terminal_supported(negotiated_minor: u32) -> bool {
    negotiated_minor >= TERMINAL_MIN_MINOR
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_established_kinds_need_nothing_more_and_the_new_ones_need_their_minor() {
        for kind in ["", CONFIG_COLLECT, FACTS_COLLECT, CHANGE_APPLY] {
            assert_eq!(classify(kind), KindClass::Established, "{kind:?}");
            // Established: gated only by the minor of the jobs, which is not decided here.
            assert!(deliverable(kind, 0), "{kind:?}");
        }
        for (kind, minimum) in [
            (DISCOVERY_RUN, DISCOVERY_MIN_MINOR),
            (PORT_CHECK, PORTCHECK_MIN_MINOR),
            (NEIGHBORS_COLLECT, NEIGHBORS_MIN_MINOR),
        ] {
            assert_eq!(classify(kind), KindClass::Ond05 { min_minor: minimum });
            assert!(!deliverable(kind, minimum - 1), "{kind}: below the minor");
            assert!(deliverable(kind, minimum), "{kind}: at the minor");
            assert!(deliverable(kind, minimum + 1), "{kind}: above the minor");
        }
        assert!(!terminal_supported(TERMINAL_MIN_MINOR - 1));
        assert!(terminal_supported(TERMINAL_MIN_MINOR));
    }

    #[test]
    fn what_is_not_in_the_vocabulary_is_never_delivered_and_never_a_collection() {
        for kind in [
            "x.novo",
            "Discovery.Run",
            "discovery.run ",
            "discovery",
            "config.collect\n",
        ] {
            assert_eq!(classify(kind), KindClass::Unknown, "{kind:?}");
            assert!(!deliverable(kind, LATEST_MINOR), "{kind:?}");
        }
    }
}

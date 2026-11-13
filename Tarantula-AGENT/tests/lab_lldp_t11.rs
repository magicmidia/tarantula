//! Aceite de LABORATORIO da OND-05 (05-T11) e LAB2 (13/11/2026): a coleta de vizinhos do AGENT (`neighbors::read`, o
//! cliente SNMP do produto) contra o `snmpd` REAL (Net-SNMP) das personas SNMP, que publicam a `lldpRemTable` das
//! fixtures `snmp*/lldp.json`. E3: "validado em simulador"; nada de equipamento (DEC-113).
//!
//! HISTORICO. Na LAB (13/11/2026) a persona publicava so as colunas 5, 7, 8 e 9 (sem `lldpRemChassisIdSubtype` e
//! `lldpRemPortIdSubtype`), e o AGENT, que nao inventa o subtipo, devolvia 0 vizinhos, `skipped = 2`, `complete = false`
//! (fail-closed). Na LAB2 `personas/snmp_passpersist.py` passou a publicar as colunas 4 e 6 (subtipo `local` para o chassi
//! e `interfaceName` para a porta, porque o `pass_persist` so serve texto) e estes testes provam o caminho POSITIVO:
//! vizinhos canonicos a partir de uma persona e, com o par `snmp-lldp-a`/`snmp-lldp-b`, um enlace BILATERAL (A ve B e B ve
//! A). O fail-closed continua provado (os testes de `neighbors.rs` e o controle abaixo: uma persona que nao responde NAO
//! vira "sem vizinhos").
//!
//! `#[ignore]`: o UDP publicado pelo Podman nao alcanca o host Windows (README do lab-sim), entao os testes so rodam
//! DENTRO da rede interna `tarantula-sim-net`, no contêiner Rust (procedimento em
//! `docs/desenvolvimento/homologacao/laboratorio-2-13-11-2026.md`): `cargo test --test lab_lldp_t11 -- --ignored` com
//! `TARANTULA_TEST_SNMP_TARGET=<ip da persona snmp-v2c>:161` / `TARANTULA_TEST_SNMP_V2C=<comunidade>` e, para o par,
//! `TARANTULA_TEST_SNMP_TARGET_A|B` / `TARANTULA_TEST_SNMP_V2C_A|B`. Sem as variaveis eles FALHAM (nao passam vazios).

use std::time::Duration;

use tarantula_agent::{
    collector::snmp::{
        Limits, Policy, Profile, SnmpClient, WalkLimits, ber::Oid, pdu::Value, walk,
    },
    neighbors::{self, Read},
};
use tarantula_contracts::neighbors as contract;

fn env(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} ausente (a persona SNMP pela rede interna)"))
}

async fn client(target: &str, community: &str, timeout: Duration) -> SnmpClient {
    let address = std::net::ToSocketAddrs::to_socket_addrs(target)
        .expect("host:porta")
        .next()
        .expect("endereco");
    let policy = Policy {
        allow_v2c: true,
        ..Policy::default()
    };
    let limits = Limits {
        timeout,
        retries: 1,
        ..Limits::default()
    };
    SnmpClient::connect(
        address,
        Profile::v2c(community).expect("perfil v2c"),
        policy,
        limits,
    )
    .await
    .expect("conexao")
}

async fn read_of(target: &str, community: &str) -> Read {
    let mut client = client(target, community, Duration::from_secs(3)).await;
    neighbors::read(&mut client, &WalkLimits::default())
        .await
        .expect("a LLDP-MIB da persona e lida")
}

/// O que o SERVER faz com o relatorio do AGENT: o PARSER do SERVER o aceita (e nao o toma por outra coisa).
fn through_the_server(asset: &str, read: Read) -> contract::Report {
    let payload =
        neighbors::report(asset, "job-lab2", 1, 1_800_000_000, read).expect("dentro dos tetos");
    contract::parse(&payload)
        .expect("o SERVER aceita o que o AGENT escreve")
        .report
}

#[tokio::test]
#[ignore = "exige o snmpd da persona pela rede interna do Podman; ver laboratorio-2-13-11-2026.md"]
async fn the_persona_lldp_table_with_subtypes_yields_canonical_neighbors() {
    let target = env("TARANTULA_TEST_SNMP_TARGET");
    let community = env("TARANTULA_TEST_SNMP_V2C");
    // O `snmpd` serve os dois vizinhos pelo passeio de `lldpRemSysName`...
    let mut raw = client(&target, &community, Duration::from_secs(3)).await;
    let root = Oid::parse("1.0.8802.1.1.2.1.4.1.1.9").expect("oid");
    let rows = walk(&mut raw, &root, &WalkLimits::default())
        .await
        .expect("passeio");
    let mut names: Vec<String> = rows
        .iter()
        .filter_map(|row| match &row.value {
            Value::OctetString(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
            _ => None,
        })
        .collect();
    names.sort();
    assert_eq!(names, ["SIM-CORE-01", "SIM-SRV-01"]);
    // ... e agora, com os subtipos publicados, o registro canonico SE FORMA: dois vizinhos, tabela inteira, nada pulado.
    let read = read_of(&target, &community).await;
    assert_eq!(read.skipped, 0, "{read:?}");
    assert!(read.complete, "{read:?}");
    assert_eq!(read.neighbors.len(), 2, "{read:?}");
    let core = read
        .neighbors
        .iter()
        .find(|n| n.remote_sysname.as_deref() == Some("SIM-CORE-01"))
        .expect("o vizinho SIM-CORE-01");
    assert_eq!(core.remote_chassis_id.as_deref(), Some("0000.5e00.5399"));
    assert_eq!(core.remote_chassis_subtype.as_deref(), Some("local"));
    assert_eq!(core.remote_port_id, "Gi0/1");
    assert_eq!(core.remote_port_desc.as_deref(), Some("uplink-sim"));
    assert_eq!(core.protocol, "lldp");
    let server = read
        .neighbors
        .iter()
        .find(|n| n.remote_sysname.as_deref() == Some("SIM-SRV-01"))
        .expect("o vizinho SIM-SRV-01");
    assert_eq!(server.remote_chassis_id.as_deref(), Some("0000.5e00.5400"));
    assert_eq!(server.remote_port_id, "eth1");
    assert_ne!(
        core.local_port, server.local_port,
        "portas locais diferentes"
    );
    let report = through_the_server("asset-1", read);
    assert_eq!(report.neighbors.len(), 2);
    assert!(report.complete);
    eprintln!("vizinhos canonicos: {}", report.neighbors.len());
}

/// O par `snmp-lldp-a` / `snmp-lldp-b`: A ve B e B ve A (o enlace BILATERAL que o SERVER precisa para `high`). A
/// confianca do enlace no grafo (o vinculo ao ativo, `high` so com as duas pontas) e do SERVER com banco (E2) e NAO e
/// reexecutada aqui: este teste prova que o AGENT produz, a partir de duas personas reais, as DUAS observacoes.
#[tokio::test]
#[ignore = "exige os snmpd das personas pela rede interna do Podman; ver laboratorio-2-13-11-2026.md"]
async fn two_personas_that_see_each_other_produce_the_two_sides_of_a_bilateral_link() {
    let (a, b) = (
        env("TARANTULA_TEST_SNMP_TARGET_A"),
        env("TARANTULA_TEST_SNMP_TARGET_B"),
    );
    let (community_a, community_b) = (
        env("TARANTULA_TEST_SNMP_V2C_A"),
        env("TARANTULA_TEST_SNMP_V2C_B"),
    );
    let read_a = read_of(&a, &community_a).await;
    let read_b = read_of(&b, &community_b).await;
    for (who, read) in [("A", &read_a), ("B", &read_b)] {
        assert!(read.complete, "{who}: {read:?}");
        assert_eq!(
            (read.neighbors.len(), read.skipped),
            (1, 0),
            "{who}: {read:?}"
        );
    }
    let (seen_by_a, seen_by_b) = (&read_a.neighbors[0], &read_b.neighbors[0]);
    // A diz ver B e B diz ver A: cada ponta nomeia a outra, e a porta de uma e a porta que a outra anuncia
    assert_eq!(seen_by_a.remote_sysname.as_deref(), Some("LAB-LLDP-B"));
    assert_eq!(seen_by_b.remote_sysname.as_deref(), Some("LAB-LLDP-A"));
    assert_eq!(seen_by_a.remote_chassis_id.as_deref(), Some("lab-lldp-b"));
    assert_eq!(seen_by_b.remote_chassis_id.as_deref(), Some("lab-lldp-a"));
    assert_eq!(seen_by_a.remote_port_id, seen_by_b.remote_port_id);
    assert_eq!(seen_by_a.local_port, seen_by_b.local_port);
    // controle negativo do par: uma persona NAO ve a si mesma (o vizinho de A nao e A)
    assert_ne!(seen_by_a.remote_sysname, seen_by_b.remote_sysname);
    // as duas observacoes passam pelo PARSER do SERVER, cada uma como relatorio de um ativo distinto
    let report_a = through_the_server("asset-a", read_a);
    let report_b = through_the_server("asset-b", read_b);
    assert_ne!(report_a.asset_id, report_b.asset_id);
    assert!(report_a.complete && report_b.complete);
}

/// Controle negativo (fail-closed): comunidade errada nao e "sem vizinhos", e uma FALHA do job (nada e inventado).
#[tokio::test]
#[ignore = "exige o snmpd da persona pela rede interna do Podman; ver laboratorio-2-13-11-2026.md"]
async fn a_persona_that_does_not_answer_is_a_failure_never_an_empty_neighbor_list() {
    let target = env("TARANTULA_TEST_SNMP_TARGET");
    let mut client = client(&target, "comunidade-errada-lab2", Duration::from_secs(2)).await;
    let failure = neighbors::read(&mut client, &WalkLimits::default()).await;
    assert!(failure.is_err(), "{failure:?}");
}

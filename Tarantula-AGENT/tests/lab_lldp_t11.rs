//! Aceite de LABORATORIO da OND-05 (05-T11, 13/11/2026): a coleta de vizinhos do AGENT (`neighbors::read`, o cliente SNMP
//! do produto) contra o `snmpd` REAL (Net-SNMP) da persona `snmp-v2c`, que publica a `lldpRemTable` da fixture
//! `snmp/lldp.json`. E3: "validado em simulador"; nada de equipamento (DEC-113).
//!
//! RESULTADO REAL (13/11/2026): a persona publica so as colunas 5, 7, 8 e 9 da `lldpRemTable` (chassis, porta, descricao
//! e nome), SEM `lldpRemChassisIdSubtype` (4) nem `lldpRemPortIdSubtype` (6), que um equipamento real sempre traz. O AGENT
//! nao inventa o subtipo: nenhum vizinho entra, `skipped` conta os dois e `complete` fica falso (fail-closed, "nao se
//! conclui nada pela ausencia"). Este teste fixa esse comportamento; o caminho positivo (vizinho canonico a partir de uma
//! persona) NAO esta provado em laboratorio e depende de a persona publicar as colunas 4 e 6 (lacuna do laboratorio).
//!
//! `#[ignore]`: o UDP publicado pelo Podman nao alcanca o host Windows (README do lab-sim), entao o teste so roda
//! DENTRO da rede interna `tarantula-sim-net`, no contêiner Rust (procedimento em
//! `docs/desenvolvimento/homologacao/laboratorio-13-11-2026.md`): `cargo test --test lab_lldp_t11 -- --ignored` com
//! `TARANTULA_TEST_SNMP_TARGET=<ip da persona>:161` e `TARANTULA_TEST_SNMP_V2C=<comunidade da persona>`. Sem as
//! variaveis ele FALHA (nao passa vazio).

use std::time::Duration;

use tarantula_agent::{
    collector::snmp::{
        Limits, Policy, Profile, SnmpClient, WalkLimits, ber::Oid, pdu::Value, walk,
    },
    neighbors,
};
use tarantula_contracts::neighbors as contract;

#[tokio::test]
#[ignore = "exige o snmpd da persona pela rede interna do Podman; ver laboratorio-13-11-2026.md"]
async fn the_persona_lldp_table_without_subtypes_enters_no_neighbor_and_says_so() {
    let target = std::env::var("TARANTULA_TEST_SNMP_TARGET")
        .expect("TARANTULA_TEST_SNMP_TARGET ausente (a persona SNMP pela rede interna)");
    let community =
        std::env::var("TARANTULA_TEST_SNMP_V2C").expect("TARANTULA_TEST_SNMP_V2C ausente");
    let address = std::net::ToSocketAddrs::to_socket_addrs(&target)
        .expect("host:porta")
        .next()
        .expect("endereco");
    let policy = Policy {
        allow_v2c: true,
        ..Policy::default()
    };
    let limits = Limits {
        timeout: Duration::from_secs(3),
        retries: 1,
        ..Limits::default()
    };
    let mut client = SnmpClient::connect(
        address,
        Profile::v2c(&community).expect("perfil v2c"),
        policy,
        limits,
    )
    .await
    .expect("conexao");
    // O `snmpd` serve os dois vizinhos (o cliente do AGENT os le pelo passeio de `lldpRemSysName`)...
    let root = Oid::parse("1.0.8802.1.1.2.1.4.1.1.9").expect("oid");
    let rows = walk(&mut client, &root, &WalkLimits::default())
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

    // ... mas sem os subtipos o registro canonico nao se forma: nada entra, e a falta e VISIVEL (nunca um vizinho
    // inventado, nunca "tabela completa").
    let read = neighbors::read(&mut client, &WalkLimits::default())
        .await
        .expect("a LLDP-MIB da persona e lida");
    assert!(read.neighbors.is_empty(), "{read:?}");
    assert_eq!(read.skipped, 2, "{read:?}");
    assert!(!read.complete, "{read:?}");
    eprintln!("vizinhos canonicos: 0; pulados: {}", read.skipped);

    // O relatorio (vazio e incompleto) passa pelo PARSER do SERVER, que nao o toma por "sem vizinhos".
    let payload =
        neighbors::report("asset-1", "job-lab", 1, 1_800_000_000, read).expect("dentro dos tetos");
    let parsed = contract::parse(&payload).expect("o SERVER aceita o que o AGENT escreve");
    assert!(parsed.report.neighbors.is_empty());
    assert!(!parsed.report.complete);
}

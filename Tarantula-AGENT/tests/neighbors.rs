//! 05-T5 (AGENT): a tabela de vizinhos lida da LLDP-MIB por SNMP vira o registro canonico, e so ele. Contra o agente SNMP
//! simulado (loopback, sem equipamento): o registro canonico (MAC normalizado, subtipos, nome da porta local), o
//! passeio cortado (`complete = false`), os tetos (513 vizinhos e 128 KiB falham o job, nunca cortam), o conteudo
//! hostil do vizinho (controle, campo acima do teto, MAC mal formado), a falha de SNMP e, sempre, que o relatorio do
//! AGENT passa pelo PARSER do SERVER (o mesmo codec).
//!
//! **Nao coberto aqui:** o job `neighbors.collect` de ponta a ponta (despacho do SERVER, credencial `snmp_v2c` do cofre,
//! `JobFinish`): o AGENT continua anunciando 1.4 ate a OND-05 fechar, e o SERVER so entrega o tipo a quem negociou 1.5.

mod collector_snmp_support;

use std::{collections::BTreeMap, time::Duration};

use collector_snmp_support::{FakeAgent, Security, oid};
use tarantula_agent::{
    collector::snmp::{Limits, Policy, Profile, SnmpClient, WalkLimits, ber::Oid, pdu::Value},
    neighbors,
};
use tarantula_contracts::neighbors as contract;

const COMMUNITY: &str = "comunidade-do-lab";

type Mib = BTreeMap<Oid, Value>;

fn text(value: &str) -> Value {
    Value::OctetString(value.as_bytes().to_vec())
}

/// Uma linha de `lldpRemTable` (chave `timeMark.localPort.index`).
struct Row<'a> {
    local: u32,
    index: u32,
    chassis_subtype: i64,
    chassis: Vec<u8>,
    port_subtype: i64,
    port: Vec<u8>,
    desc: Option<&'a str>,
    name: Option<Vec<u8>>,
    capabilities: Option<u8>,
}

fn add(mib: &mut Mib, row: &Row) {
    let key = format!("0.{}.{}", row.local, row.index);
    let column = |number: u32| oid(&format!("1.0.8802.1.1.2.1.4.1.1.{number}.{key}"));
    mib.insert(column(4), Value::Integer(row.chassis_subtype));
    mib.insert(column(5), Value::OctetString(row.chassis.clone()));
    mib.insert(column(6), Value::Integer(row.port_subtype));
    mib.insert(column(7), Value::OctetString(row.port.clone()));
    if let Some(desc) = row.desc {
        mib.insert(column(8), text(desc));
    }
    if let Some(name) = &row.name {
        mib.insert(column(9), Value::OctetString(name.clone()));
    }
    if let Some(bits) = row.capabilities {
        mib.insert(column(12), Value::OctetString(vec![bits]));
    }
}

fn mac_row(local: u32, index: u32, last: u8, name: &str) -> Row<'static> {
    Row {
        local,
        index,
        chassis_subtype: 4,
        chassis: vec![0x00, 0x00, 0x5e, 0x00, 0x53, last],
        port_subtype: 5,
        port: format!("Gi0/{local}").into_bytes(),
        desc: Some("uplink"),
        name: Some(name.as_bytes().to_vec()),
        capabilities: Some(0b0010_1000),
    }
}

/// As portas locais: `lldpLocPortTable` (subtipo 5 = interfaceName) para as portas 1..=`count`.
fn add_local_ports(mib: &mut Mib, count: u32) {
    for port in 1..=count {
        mib.insert(
            oid(&format!("1.0.8802.1.1.2.1.3.7.1.2.{port}")),
            Value::Integer(5),
        );
        mib.insert(
            oid(&format!("1.0.8802.1.1.2.1.3.7.1.3.{port}")),
            text(&format!("Eth{port}")),
        );
    }
}

fn fast() -> Limits {
    Limits {
        timeout: Duration::from_millis(400),
        retries: 0,
        ..Limits::default()
    }
}

async fn read_with(mib: Mib, limits: WalkLimits) -> Result<neighbors::Read, &'static str> {
    let agent = FakeAgent::start(Security::V2c(COMMUNITY.into()), mib).await;
    let policy = Policy {
        allow_v2c: true,
        ..Policy::default()
    };
    let mut client =
        SnmpClient::connect(agent.addr, Profile::v2c(COMMUNITY).unwrap(), policy, fast())
            .await
            .unwrap();
    neighbors::read(&mut client, &limits).await
}

async fn read(mib: Mib) -> Result<neighbors::Read, &'static str> {
    read_with(mib, WalkLimits::default()).await
}

#[tokio::test]
async fn the_lldp_table_becomes_the_canonical_record_and_the_servers_parser_accepts_it() {
    let mut mib = Mib::new();
    add_local_ports(&mut mib, 3);
    add(&mut mib, &mac_row(1, 1, 0x99, "SIM-CORE-01"));
    add(
        &mut mib,
        &Row {
            local: 2,
            index: 1,
            chassis_subtype: 5,
            chassis: vec![1, 10, 0, 0, 9],
            port_subtype: 3,
            port: vec![0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x22],
            desc: None,
            name: None,
            capabilities: None,
        },
    );
    let read = read(mib).await.expect("the table is read");
    assert!(read.complete, "every column was read whole");
    assert_eq!(read.skipped, 0);
    assert_eq!(read.neighbors.len(), 2);
    let first = &read.neighbors[0];
    assert_eq!(
        first.local_port, "Eth1",
        "the name of the local port, not its number"
    );
    assert_eq!(
        first.remote_chassis_id.as_deref(),
        Some("00:00:5e:00:53:99"),
        "the MAC is normalized"
    );
    assert_eq!(first.remote_chassis_subtype.as_deref(), Some("mac_address"));
    assert_eq!(first.remote_port_id, "Gi0/1");
    assert_eq!(first.remote_sysname.as_deref(), Some("SIM-CORE-01"));
    assert_eq!(first.remote_port_desc.as_deref(), Some("uplink"));
    assert_eq!(
        first.capabilities,
        vec!["bridge".to_owned(), "router".to_owned()]
    );
    assert_eq!(first.protocol, "lldp");
    let second = &read.neighbors[1];
    assert_eq!(
        second.remote_chassis_id.as_deref(),
        Some("10.0.0.9"),
        "a network address is the dotted text"
    );
    assert_eq!(
        second.remote_chassis_subtype.as_deref(),
        Some("network_address")
    );
    assert_eq!(
        second.remote_port_id, "aa:bb:cc:00:11:22",
        "a port id that is an address is normalized too"
    );
    assert!(second.remote_sysname.is_none());
    // O relatorio do AGENT e o que o PARSER ESTRITO do SERVER le, sem recusa e sem controle removido.
    let payload =
        neighbors::report("asset-1", "job-1", 1, 1_800_000_000, read).expect("within the ceilings");
    let parsed = contract::parse(&payload).expect("the SERVER accepts what the AGENT writes");
    assert_eq!(parsed.report.neighbors.len(), 2);
    assert_eq!(parsed.controls_removed, 0);
    assert_eq!(parsed.report.report_id, "job-1:1");
    assert_eq!(parsed.report.source, "snmp_lldp_mib");
    assert!(parsed.report.complete);
}

#[tokio::test]
async fn a_walk_cut_by_a_limit_is_reported_incomplete_never_as_the_whole_table() {
    let mut mib = Mib::new();
    add_local_ports(&mut mib, 8);
    for port in 1..=8_u32 {
        add(
            &mut mib,
            &mac_row(port, 1, port as u8, &format!("sw-{port}")),
        );
    }
    let tight = WalkLimits {
        max_varbinds: 5,
        ..WalkLimits::default()
    };
    let read = read_with(mib.clone(), tight)
        .await
        .expect("a cut walk keeps what it read");
    assert!(
        !read.complete,
        "a walk cut by the limit is NOT the whole table"
    );
    assert!(read.neighbors.len() < 8, "{}", read.neighbors.len());
    // Controle positivo: sem o corte, a tabela inteira.
    let whole = read_with(mib, WalkLimits::default())
        .await
        .expect("the whole table");
    assert!(whole.complete);
    assert_eq!(whole.neighbors.len(), 8);
}

#[tokio::test]
async fn a_table_over_five_hundred_twelve_neighbors_fails_the_job_and_five_hundred_twelve_passes() {
    let build = |count: u32| {
        let mut mib = Mib::new();
        add_local_ports(&mut mib, 1);
        for n in 0..count {
            add(
                &mut mib,
                &Row {
                    local: 1,
                    index: n + 1,
                    chassis_subtype: 4,
                    chassis: vec![0, 0, 0, (n >> 8) as u8, n as u8, 1],
                    port_subtype: 5,
                    port: b"p".to_vec(),
                    desc: None,
                    name: None,
                    capabilities: None,
                },
            );
        }
        mib
    };
    let at = read(build(512)).await.expect("512 are accepted");
    assert_eq!(at.neighbors.len(), 512);
    assert!(at.complete);
    assert_eq!(
        read(build(513)).await,
        Err(neighbors::OVER_LIMIT),
        "513 fail the job: nothing is cut to 512"
    );
}

#[tokio::test]
async fn a_report_over_one_hundred_twenty_eight_kib_fails_instead_of_being_cut() {
    let big = neighbors::Read {
        neighbors: (0..512)
            .map(|n| contract::Neighbor {
                local_port: "p".repeat(64),
                protocol: "lldp".into(),
                remote_chassis_id: Some(format!("{n:0>64}")),
                remote_chassis_subtype: Some("local".into()),
                remote_port_id: "q".repeat(64),
                remote_port_desc: Some("d".repeat(128)),
                remote_sysname: Some("n".repeat(128)),
                remote_mgmt_address: None,
                capabilities: vec![],
            })
            .collect(),
        complete: true,
        skipped: 0,
    };
    assert_eq!(
        neighbors::report("a", "j", 1, 1, big),
        Err(neighbors::OVER_LIMIT)
    );
}

#[tokio::test]
async fn hostile_neighbor_content_is_data_a_field_that_does_not_fit_leaves_the_neighbor_out_visibly()
 {
    let mut mib = Mib::new();
    add_local_ports(&mut mib, 6);
    add(&mut mib, &mac_row(1, 1, 1, "fine"));
    // Nome com controle (ESC): o AGENT nao o repassa (o vizinho entra sem nome).
    let mut escaped = mac_row(2, 1, 2, "x");
    escaped.name = Some(b"sw\x1b[31mred".to_vec());
    add(&mut mib, &escaped);
    // Nome acima do teto do campo: o vizinho fica de fora, contado, e a tabela nao e `complete`.
    let mut huge = mac_row(3, 1, 3, "x");
    huge.name = Some(vec![b'n'; 10 * 1024]);
    add(&mut mib, &huge);
    // MAC que nao tem 6 octetos e subtipo que nao existe: fora.
    let mut short_mac = mac_row(4, 1, 4, "x");
    short_mac.chassis = vec![1, 2, 3];
    add(&mut mib, &short_mac);
    let mut unknown_subtype = mac_row(5, 1, 5, "x");
    unknown_subtype.chassis_subtype = 99;
    add(&mut mib, &unknown_subtype);
    let read = read(mib)
        .await
        .expect("one hostile neighbor does not fail the collection of the others");
    let names: Vec<Option<&str>> = read
        .neighbors
        .iter()
        .map(|n| n.remote_sysname.as_deref())
        .collect();
    assert_eq!(names, vec![Some("fine"), None], "{names:?}");
    assert_eq!(
        read.skipped, 3,
        "the three that do not fit are counted, not silent"
    );
    assert!(
        !read.complete,
        "an absence must not be read as 'it is gone'"
    );
    // O que sobrou passa pelo parser do SERVER.
    let payload = neighbors::report("a", "j", 1, 1_800_000_000, read).unwrap();
    assert!(contract::parse(&payload).is_ok());
}

#[tokio::test]
async fn an_agent_that_does_not_answer_fails_with_a_closed_code() {
    let agent = FakeAgent::start(Security::V2c(COMMUNITY.into()), Mib::new()).await;
    agent
        .knobs
        .drop_all
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let policy = Policy {
        allow_v2c: true,
        ..Policy::default()
    };
    let mut client =
        SnmpClient::connect(agent.addr, Profile::v2c(COMMUNITY).unwrap(), policy, fast())
            .await
            .unwrap();
    assert_eq!(
        neighbors::read(&mut client, &WalkLimits::default()).await,
        Err("snmp_timeout")
    );
    // O contrato: um equipamento sem LLDP (tabela vazia) NAO e falha: devolve 0 vizinhos, completo.
    let quiet = read(Mib::new()).await.expect("an empty table is a table");
    assert!(quiet.neighbors.is_empty() && quiet.complete);
}

#[tokio::test]
async fn the_legacy_version_needs_the_opt_in_and_the_client_has_no_way_to_write() {
    // v2c e legado: o cliente o recusa sem a politica (o job so a liga quando o MODELO lista `v2c`).
    let agent = FakeAgent::start(Security::V2c(COMMUNITY.into()), Mib::new()).await;
    let refused = SnmpClient::connect(
        agent.addr,
        Profile::v2c(COMMUNITY).unwrap(),
        Policy::default(),
        fast(),
    )
    .await;
    assert!(refused.is_err(), "v2c without the opt-in is refused");
    // Somente leitura: o que a coleta emite sao GETBULK (um por pagina de cada coluna) e nada mais; o cliente expoe
    // `get`, `get_next` e `get_bulk` e nenhum `set` (ver `SnmpClient`).
    let mut mib = Mib::new();
    add_local_ports(&mut mib, 1);
    add(&mut mib, &mac_row(1, 1, 1, "ro"));
    let agent = FakeAgent::start(Security::V2c(COMMUNITY.into()), mib).await;
    let policy = Policy {
        allow_v2c: true,
        ..Policy::default()
    };
    let mut client =
        SnmpClient::connect(agent.addr, Profile::v2c(COMMUNITY).unwrap(), policy, fast())
            .await
            .unwrap();
    assert_eq!(
        neighbors::read(&mut client, &WalkLimits::default())
            .await
            .unwrap()
            .neighbors
            .len(),
        1
    );
    assert!(
        agent
            .knobs
            .requests
            .load(std::sync::atomic::Ordering::SeqCst)
            > 0
    );
}

// ---------------------------------------------------------------- B7: engine ID SNMPv3 fixado por ativo

mod pinned_engine {
    use std::sync::atomic::Ordering::SeqCst;

    use collector_snmp_support::{ENGINE_ID, OTHER_ENGINE_ID, V3Config};
    use tarantula_agent::{
        collector::snmp::usm::{AuthProto, SecurityLevel, UsmCredentials},
        snmp_engines::{pinned, report_batch},
        spool::{OrganizationId, OrganizationStore},
    };
    use zeroize::Zeroizing;

    use super::*;

    const ASSET: &str = "asset-v3";

    async fn store(dir: &std::path::Path) -> OrganizationStore {
        OrganizationStore::open(
            dir,
            OrganizationId::new("org-a").unwrap(),
            Zeroizing::new([9; 32]),
        )
        .await
        .unwrap()
    }

    async fn agent() -> FakeAgent {
        let mut mib = Mib::new();
        add_local_ports(&mut mib, 2);
        FakeAgent::start(
            Security::V3(V3Config {
                user: "tester".into(),
                proto: AuthProto::Sha256,
                auth_pw: "senha-de-autenticacao".into(),
                priv_pw: "senha-de-privacidade".into(),
                level: SecurityLevel::AuthPriv,
            }),
            mib,
        )
        .await
    }

    async fn collect(
        agent: &FakeAgent,
        store: &OrganizationStore,
        package_pin: Option<&[u8]>,
    ) -> Result<neighbors::Read, &'static str> {
        let profile = Profile::V3(
            UsmCredentials::auth_priv(
                "tester",
                AuthProto::Sha256,
                "senha-de-autenticacao",
                "senha-de-privacidade",
            )
            .unwrap(),
        );
        neighbors::collect(
            store,
            package_pin,
            ASSET,
            agent.addr,
            profile,
            Policy::default(),
            fast(),
            &WalkLimits::default(),
        )
        .await
    }

    #[tokio::test]
    async fn the_first_authenticated_engine_is_learned_then_required_and_a_different_one_is_refused_unauthenticated()
     {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path()).await;
        let agent = agent().await;
        // First contact, nothing pinned: the collection runs and the confirmed engine is learned (and queued to report).
        assert!(collect(&agent, &store, None).await.is_ok());
        assert_eq!(
            pinned(&store, None, ASSET).await.unwrap(),
            Some(ENGINE_ID.to_vec())
        );
        assert_eq!(
            report_batch(&store, 8).await.unwrap(),
            vec![(ASSET.to_owned(), ENGINE_ID.to_vec(), true)],
            "the learned engine goes as authenticated"
        );
        // The pinned engine (control): it still passes.
        assert!(collect(&agent, &store, None).await.is_ok());
        // The package pins ANOTHER engine (a replaced or impostor device): refused, closed, before an authenticated message.
        agent.knobs.requests.store(0, SeqCst);
        assert_eq!(
            collect(&agent, &store, Some(&OTHER_ENGINE_ID)).await,
            Err("snmp_engine_id_changed")
        );
        assert_eq!(
            agent.knobs.requests.load(SeqCst),
            1,
            "only the unauthenticated discovery reached the device"
        );
        // The pinned engine did not move.
        assert_eq!(
            pinned(&store, None, ASSET).await.unwrap(),
            Some(ENGINE_ID.to_vec())
        );
    }

    #[tokio::test]
    async fn the_package_pin_that_matches_passes_and_one_that_differs_records_the_presented_engine()
    {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path()).await;
        let agent = agent().await;
        assert!(collect(&agent, &store, Some(&ENGINE_ID)).await.is_ok());
        assert!(
            report_batch(&store, 8).await.unwrap().is_empty(),
            "a pin from the SERVER is not learned again"
        );
        assert_eq!(
            collect(&agent, &store, Some(&OTHER_ENGINE_ID)).await,
            Err("snmp_engine_id_changed")
        );
        assert_eq!(
            report_batch(&store, 8).await.unwrap(),
            vec![(ASSET.to_owned(), ENGINE_ID.to_vec(), false)],
            "the engine the device presented is queued for the SERVER, NOT authenticated"
        );
    }

    #[tokio::test]
    async fn v2c_has_no_engine_cycle() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path()).await;
        let agent = FakeAgent::start(Security::V2c(COMMUNITY.into()), Mib::new()).await;
        let policy = Policy {
            allow_v2c: true,
            ..Policy::default()
        };
        let read = neighbors::collect(
            &store,
            Some(&OTHER_ENGINE_ID),
            ASSET,
            agent.addr,
            Profile::v2c(COMMUNITY).unwrap(),
            policy,
            fast(),
            &WalkLimits::default(),
        )
        .await;
        assert!(read.is_ok(), "a v2c collection ignores an engine pin");
        assert!(report_batch(&store, 8).await.unwrap().is_empty());
    }
}

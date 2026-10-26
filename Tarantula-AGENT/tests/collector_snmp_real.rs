//! Interoperabilidade com um `snmpd` REAL (Net-SNMP), so quando as variaveis abaixo existem; sem
//! elas cada teste termina sem fazer nada (o host Windows nao alcanca o UDP publicado pelo
//! Podman). Roda dentro da rede interna do Podman (procedimento em `docs/desenvolvimento/agent-snmp.md`); `TARANTULA_TEST_REQUIRE_SNMP=1` faz a
//! ausencia das variaveis falhar em vez de passar vazio.
//!
//! * `TARANTULA_TEST_SNMP_TARGET`  = `host:porta` do snmpd de laboratorio
//! * `TARANTULA_TEST_SNMP_V2C`     = comunidade de teste (so leitura)
//! * `TARANTULA_TEST_SNMP_V3_USER` / `_AUTH` / `_PRIV` = usuario authPriv SHA/AES de teste
//! * `TARANTULA_TEST_SNMP_V3_SHA256_USER` / `_AUTH` / `_PRIV` = usuario authPriv SHA-256/AES de teste
//!
//! Os valores sao de teste, gerados na hora e nunca impressos.

use std::{net::ToSocketAddrs, time::Duration};

use tarantula_agent::collector::snmp::{
    self, Limits, Policy, Profile, SnmpClient, WalkLimits,
    ber::Oid,
    pdu::Value,
    usm::{AuthProto, UsmCredentials},
    walk,
};

/// Sem as variaveis o teste nao prova nada: `TARANTULA_TEST_REQUIRE_SNMP=1` transforma isso em falha.
fn skipped() {
    assert!(
        std::env::var_os("TARANTULA_TEST_REQUIRE_SNMP").is_none(),
        "variaveis do snmpd real ausentes"
    );
    eprintln!("snmpd real: NAO executado (sem variaveis de ambiente)");
}

fn var(name: &str) -> Option<String> {
    std::env::var(format!("TARANTULA_TEST_SNMP_{name}"))
        .ok()
        .filter(|v| !v.is_empty())
}

fn target() -> Option<std::net::SocketAddr> {
    var("TARGET")?.to_socket_addrs().ok()?.next()
}

fn limits() -> Limits {
    Limits {
        timeout: Duration::from_secs(3),
        retries: 1,
        ..Limits::default()
    }
}

async fn v3(proto: AuthProto, prefix: &str) -> Option<SnmpClient> {
    let (user, auth, privacy) = (
        var(&format!("{prefix}USER"))?,
        var(&format!("{prefix}AUTH"))?,
        var(&format!("{prefix}PRIV"))?,
    );
    let credentials = UsmCredentials::auth_priv(&user, proto, &auth, &privacy).unwrap();
    Some(
        SnmpClient::connect(
            target()?,
            Profile::V3(credentials),
            Policy::default(),
            limits(),
        )
        .await
        .unwrap(),
    )
}

async fn exercise(client: &mut SnmpClient) {
    let facts = snmp::system_facts(client).await.unwrap();
    eprintln!(
        "snmpd real: executado; sysDescr={:?} sysObjectID={:?}",
        facts.sys_descr, facts.sys_object_id
    );
    assert!(
        facts.sys_descr.is_some()
            && facts.sys_object_id.is_some()
            && facts.sys_uptime_ticks.is_some()
    );
    let interfaces = snmp::interface_facts(client, &WalkLimits::default())
        .await
        .unwrap();
    assert!(!interfaces.is_empty() && interfaces.iter().all(|i| i.descr.is_some()));
    let root = Oid::parse("1.3.6.1.2.1.2.2.1.2").unwrap();
    let rows = walk(client, &root, &WalkLimits::default()).await.unwrap();
    assert_eq!(rows.len(), interfaces.len());
    let missing = client
        .get(&[Oid::parse("1.3.6.1.2.1.1.1.99").unwrap()])
        .await
        .unwrap();
    assert!(matches!(
        missing[0].value,
        Value::NoSuchInstance | Value::NoSuchObject
    ));
}

#[tokio::test]
async fn real_snmpd_v2c() {
    let (Some(addr), Some(community)) = (target(), var("V2C")) else {
        return skipped();
    };
    let policy = Policy {
        allow_v2c: true,
        ..Policy::default()
    };
    let mut client = SnmpClient::connect(addr, Profile::v2c(&community).unwrap(), policy, limits())
        .await
        .unwrap();
    exercise(&mut client).await;
}

#[tokio::test]
async fn real_snmpd_v3_auth_priv_sha1_aes() {
    let Some(mut client) = v3(AuthProto::Sha1, "V3_").await else {
        return skipped();
    };
    exercise(&mut client).await;
}

#[tokio::test]
async fn real_snmpd_v3_auth_priv_sha256_aes() {
    let Some(mut client) = v3(AuthProto::Sha256, "V3_SHA256_").await else {
        return skipped();
    };
    exercise(&mut client).await;
}

#[tokio::test]
async fn real_snmpd_v3_wrong_password_is_rejected() {
    let (Some(addr), Some(user), Some(privacy)) = (target(), var("V3_USER"), var("V3_PRIV")) else {
        return skipped();
    };
    let credentials =
        UsmCredentials::auth_priv(&user, AuthProto::Sha1, "senha-errada-xyz", &privacy).unwrap();
    let mut client =
        SnmpClient::connect(addr, Profile::V3(credentials), Policy::default(), limits())
            .await
            .unwrap();
    let error = client
        .get(&[Oid::parse("1.3.6.1.2.1.1.5.0").unwrap()])
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            snmp::SnmpError::WrongDigest | snmp::SnmpError::Timeout
        ),
        "{error}"
    );
}

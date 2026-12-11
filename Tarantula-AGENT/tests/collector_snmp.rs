//! Cliente SNMP (03-T8) contra o agente simulado: politica de opt-in, protecoes do cliente
//! (ID de requisicao, origem, tamanho, MAC, janela de tempo, rebaixamento), USM (engine discovery,
//! reajuste de tempo, erros tipados), walk com limites e fatos. Tudo em loopback, sem rede real.

mod collector_snmp_support;

use std::{sync::atomic::Ordering::SeqCst, time::Duration};

use collector_snmp_support::*;
use tarantula_agent::collector::snmp::{
    self, Limits, Policy, Profile, SnmpClient, SnmpError, WalkError, WalkLimits,
    ber::Oid,
    client::MIN_DATAGRAM,
    pdu::Value,
    usm::{AuthProto, SecurityLevel, UsmCredentials, UsmError},
    walk,
};

const COMMUNITY: &str = "comunidade-secreta-xyz";
const AUTH_PW: &str = "senha-auth-0123";
const PRIV_PW: &str = "senha-priv-4567";

fn fast() -> Limits {
    Limits {
        timeout: Duration::from_millis(400),
        retries: 0,
        ..Limits::default()
    }
}

fn open() -> Policy {
    Policy {
        allow_v2c: true,
        allow_v3_auth_no_priv: true,
        allow_v3_no_auth_no_priv: true,
    }
}

async fn v2c_agent() -> FakeAgent {
    FakeAgent::start(Security::V2c(COMMUNITY.into()), lab_mib()).await
}

async fn v2c_client(agent: &FakeAgent, limits: Limits) -> SnmpClient {
    SnmpClient::connect(agent.addr, Profile::v2c(COMMUNITY).unwrap(), open(), limits)
        .await
        .unwrap()
}

fn v3_config(level: SecurityLevel, proto: AuthProto) -> V3Config {
    V3Config {
        user: "tester".into(),
        proto,
        auth_pw: AUTH_PW.into(),
        priv_pw: PRIV_PW.into(),
        level,
    }
}

async fn v3_agent(level: SecurityLevel, proto: AuthProto) -> FakeAgent {
    FakeAgent::start(Security::V3(v3_config(level, proto)), lab_mib()).await
}

fn creds(level: SecurityLevel, proto: AuthProto) -> UsmCredentials {
    match level {
        SecurityLevel::AuthPriv => {
            UsmCredentials::auth_priv("tester", proto, AUTH_PW, PRIV_PW).unwrap()
        }
        SecurityLevel::AuthNoPriv => {
            UsmCredentials::auth_no_priv("tester", proto, AUTH_PW).unwrap()
        }
        SecurityLevel::NoAuthNoPriv => UsmCredentials::no_auth_no_priv("tester").unwrap(),
    }
}

async fn v3_client(agent: &FakeAgent, credentials: UsmCredentials, limits: Limits) -> SnmpClient {
    SnmpClient::connect(agent.addr, Profile::V3(credentials), open(), limits)
        .await
        .unwrap()
}

async fn sys_name(client: &mut SnmpClient) -> Result<Value, SnmpError> {
    Ok(client
        .get(&[oid("1.3.6.1.2.1.1.5.0")])
        .await?
        .remove(0)
        .value)
}

fn name_value() -> Value {
    Value::OctetString(b"SIM-IOS-01".to_vec())
}

// ---------------------------------------------------------------- politica e segredos

#[tokio::test]
async fn policy_denies_v2c_and_low_security_v3_by_default() {
    let target = "127.0.0.1:9".parse().unwrap();
    let denied = |profile: Profile| async move {
        SnmpClient::connect(target, profile, Policy::default(), Limits::default())
            .await
            .err()
    };
    assert_eq!(
        denied(Profile::v2c(COMMUNITY).unwrap()).await,
        Some(SnmpError::Denied("v2c_legacy_disabled"))
    );
    assert_eq!(
        denied(Profile::V3(creds(
            SecurityLevel::AuthNoPriv,
            AuthProto::Sha1
        )))
        .await,
        Some(SnmpError::Denied("v3_auth_no_priv_disabled"))
    );
    assert_eq!(
        denied(Profile::V3(creds(
            SecurityLevel::NoAuthNoPriv,
            AuthProto::Sha1
        )))
        .await,
        Some(SnmpError::Denied("v3_no_auth_no_priv_disabled"))
    );
    // authPriv e o padrao: nao precisa de opt-in
    assert_eq!(
        denied(Profile::V3(creds(SecurityLevel::AuthPriv, AuthProto::Sha1))).await,
        None
    );
}

#[tokio::test]
async fn each_opt_in_is_independent() {
    let target = "127.0.0.1:9".parse().unwrap();
    let only_v2c = Policy {
        allow_v2c: true,
        ..Policy::default()
    };
    assert!(
        SnmpClient::connect(
            target,
            Profile::v2c(COMMUNITY).unwrap(),
            only_v2c,
            Limits::default()
        )
        .await
        .is_ok()
    );
    let low = Profile::V3(creds(SecurityLevel::AuthNoPriv, AuthProto::Sha1));
    assert!(
        SnmpClient::connect(target, low, only_v2c, Limits::default())
            .await
            .is_err()
    );
}

#[test]
fn short_secrets_and_empty_community_are_refused() {
    assert_eq!(
        UsmCredentials::auth_priv("u", AuthProto::Sha256, "1234567", PRIV_PW).unwrap_err(),
        UsmError::PasswordTooShort
    );
    assert_eq!(
        UsmCredentials::auth_no_priv("u", AuthProto::Sha1, "curta").unwrap_err(),
        UsmError::PasswordTooShort
    );
    assert_eq!(
        UsmCredentials::auth_priv("", AuthProto::Sha1, AUTH_PW, PRIV_PW).unwrap_err(),
        UsmError::EmptyUser
    );
    assert!(Profile::v2c("").is_err());
}

#[tokio::test]
async fn secrets_never_appear_in_debug_or_errors() {
    let agent = v3_agent(SecurityLevel::AuthPriv, AuthProto::Sha1).await;
    let wrong =
        UsmCredentials::auth_priv("tester", AuthProto::Sha1, "outra-senha-777", PRIV_PW).unwrap();
    let mut client = v3_client(&agent, wrong, fast()).await;
    let error = sys_name(&mut client).await.unwrap_err();
    let profile = Profile::v2c(COMMUNITY).unwrap();
    let shown = format!(
        "{error} {error:?} {profile:?} {:?} {:?}",
        creds(SecurityLevel::AuthPriv, AuthProto::Sha1),
        Limits::default()
    );
    for secret in [COMMUNITY, AUTH_PW, PRIV_PW, "outra-senha-777"] {
        assert!(!shown.contains(secret), "segredo vazou em: {shown}");
        // `Debug` de Vec<u8>/Zeroizing mostraria os bytes como lista de numeros
        assert!(
            !shown.contains(&format!("{:?}", secret.as_bytes())),
            "bytes do segredo vazaram em: {shown}"
        );
    }
}

// ---------------------------------------------------------------- v2c

#[tokio::test]
async fn v2c_get_getnext_getbulk() {
    let agent = v2c_agent().await;
    let mut client = v2c_client(&agent, fast()).await;
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());

    let next = client.get_next(&[oid("1.3.6.1.2.1.1.5")]).await.unwrap();
    assert_eq!(next[0].oid, oid("1.3.6.1.2.1.1.5.0"));

    let bulk = client
        .get_bulk(&[oid("1.3.6.1.2.1.2.2.1.2")], 3)
        .await
        .unwrap();
    assert_eq!(bulk.len(), 3);
    assert_eq!(bulk[2].oid, oid("1.3.6.1.2.1.2.2.1.2.3"));

    // objeto inexistente nao e erro de transporte: o valor diz noSuchInstance
    let missing = client.get(&[oid("1.3.6.1.2.1.1.9.0")]).await.unwrap();
    assert_eq!(missing[0].value, Value::NoSuchInstance);
}

#[tokio::test]
async fn request_limits_are_enforced() {
    let agent = v2c_agent().await;
    let mut client = v2c_client(
        &agent,
        Limits {
            max_repetitions: 10,
            ..fast()
        },
    )
    .await;
    let base = oid("1.3.6.1.2.1.2.2.1.2");
    assert_eq!(
        client
            .get_bulk(std::slice::from_ref(&base), 11)
            .await
            .unwrap_err(),
        SnmpError::InvalidRequest("max_repetitions")
    );
    assert_eq!(
        client
            .get_bulk(std::slice::from_ref(&base), 0)
            .await
            .unwrap_err(),
        SnmpError::InvalidRequest("max_repetitions")
    );
    assert_eq!(
        client.get(&[]).await.unwrap_err(),
        SnmpError::InvalidRequest("oid_count")
    );
    assert_eq!(
        client.get(&vec![base; 17]).await.unwrap_err(),
        SnmpError::InvalidRequest("oid_count")
    );
    assert_eq!(
        agent.knobs.requests.load(SeqCst),
        0,
        "pedido invalido nao pode sair do cliente"
    );
}

#[tokio::test]
async fn mismatched_request_id_is_ignored_not_accepted() {
    let agent = v2c_agent().await;
    agent.knobs.bad_request_id.store(true, SeqCst);
    let mut client = v2c_client(&agent, fast()).await;
    assert_eq!(sys_name(&mut client).await.unwrap_err(), SnmpError::Timeout);
}

#[tokio::test]
async fn response_with_other_community_is_ignored() {
    let agent = v2c_agent().await;
    agent.knobs.bad_community.store(true, SeqCst);
    let mut client = v2c_client(&agent, fast()).await;
    assert_eq!(sys_name(&mut client).await.unwrap_err(), SnmpError::Timeout);
}

#[tokio::test]
async fn response_from_another_address_or_port_is_ignored() {
    let agent = v2c_agent().await;
    agent.knobs.other_source.store(true, SeqCst);
    let mut client = v2c_client(&agent, fast()).await;
    assert_eq!(sys_name(&mut client).await.unwrap_err(), SnmpError::Timeout);
}

#[tokio::test]
async fn oversized_datagram_is_refused_not_truncated() {
    let agent = v2c_agent().await;
    agent.knobs.pad_bytes.store(3000, SeqCst);
    let mut client = v2c_client(
        &agent,
        Limits {
            max_datagram: 2048,
            ..fast()
        },
    )
    .await;
    assert_eq!(
        sys_name(&mut client).await.unwrap_err(),
        SnmpError::ResponseTooLarge
    );
}

#[tokio::test]
async fn datagram_one_byte_over_the_limit_is_refused() {
    let agent = v2c_agent().await;
    agent.knobs.pad_to.store(MIN_DATAGRAM + 1, SeqCst);
    let mut client = v2c_client(
        &agent,
        Limits {
            max_datagram: MIN_DATAGRAM,
            ..fast()
        },
    )
    .await;
    assert_eq!(
        sys_name(&mut client).await.unwrap_err(),
        SnmpError::ResponseTooLarge
    );
}

#[tokio::test]
async fn lost_request_is_retried_a_bounded_number_of_times() {
    let agent = v2c_agent().await;
    agent.knobs.drop_next.store(1, SeqCst);
    let mut client = v2c_client(
        &agent,
        Limits {
            retries: 1,
            ..fast()
        },
    )
    .await;
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
    assert_eq!(agent.knobs.requests.load(SeqCst), 2);

    agent.knobs.drop_all.store(true, SeqCst);
    agent.knobs.requests.store(0, SeqCst);
    assert_eq!(sys_name(&mut client).await.unwrap_err(), SnmpError::Timeout);
    assert_eq!(
        agent.knobs.requests.load(SeqCst),
        2,
        "1 tentativa + 1 retransmissao, nao mais"
    );
}

// ---------------------------------------------------------------- v3

#[tokio::test]
async fn v3_auth_priv_sha1_and_sha256_with_cached_engine_discovery() {
    for proto in [AuthProto::Sha1, AuthProto::Sha256] {
        let agent = v3_agent(SecurityLevel::AuthPriv, proto).await;
        let mut client = v3_client(&agent, creds(SecurityLevel::AuthPriv, proto), fast()).await;
        assert_eq!(
            sys_name(&mut client).await.unwrap(),
            name_value(),
            "{proto:?}"
        );
        assert_eq!(agent.knobs.requests.load(SeqCst), 2, "descoberta + pedido");
        assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
        assert_eq!(
            agent.knobs.requests.load(SeqCst),
            3,
            "engine ID descoberto uma vez so"
        );
    }
}

#[tokio::test]
async fn v3_low_security_levels_work_when_opted_in() {
    for level in [SecurityLevel::AuthNoPriv, SecurityLevel::NoAuthNoPriv] {
        let agent = v3_agent(level, AuthProto::Sha1).await;
        let mut client = v3_client(&agent, creds(level, AuthProto::Sha1), fast()).await;
        assert_eq!(
            sys_name(&mut client).await.unwrap(),
            name_value(),
            "{level:?}"
        );
    }
}

#[tokio::test]
async fn wrong_passwords_and_user_surface_typed_usm_errors() {
    let agent = v3_agent(SecurityLevel::AuthPriv, AuthProto::Sha1).await;
    let probe = |credentials: UsmCredentials| {
        let addr = agent.addr;
        async move {
            let mut client = SnmpClient::connect(addr, Profile::V3(credentials), open(), fast())
                .await
                .unwrap();
            sys_name(&mut client).await.unwrap_err()
        }
    };
    let wrong_auth =
        UsmCredentials::auth_priv("tester", AuthProto::Sha1, "senha-errada-1", PRIV_PW).unwrap();
    assert_eq!(probe(wrong_auth).await, SnmpError::WrongDigest);
    let wrong_priv =
        UsmCredentials::auth_priv("tester", AuthProto::Sha1, AUTH_PW, "priv-errada-9").unwrap();
    assert_eq!(probe(wrong_priv).await, SnmpError::DecryptionError);
    let wrong_user =
        UsmCredentials::auth_priv("intruso", AuthProto::Sha1, AUTH_PW, PRIV_PW).unwrap();
    assert_eq!(probe(wrong_user).await, SnmpError::UnknownUserName);
    // agente espera authPriv e o cliente (opt-in) pede authNoPriv
    let low = UsmCredentials::auth_no_priv("tester", AuthProto::Sha1, AUTH_PW).unwrap();
    assert_eq!(probe(low).await, SnmpError::UnsupportedSecurityLevel);
}

#[tokio::test]
async fn response_with_invalid_mac_is_ignored() {
    let agent = v3_agent(SecurityLevel::AuthPriv, AuthProto::Sha1).await;
    let mut client = v3_client(
        &agent,
        creds(SecurityLevel::AuthPriv, AuthProto::Sha1),
        fast(),
    )
    .await;
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
    agent.knobs.bad_mac.store(true, SeqCst);
    assert_eq!(sys_name(&mut client).await.unwrap_err(), SnmpError::Timeout);
}

#[tokio::test]
async fn authentic_response_with_wrong_request_id_is_ignored() {
    let agent = v3_agent(SecurityLevel::AuthPriv, AuthProto::Sha256).await;
    let mut client = v3_client(
        &agent,
        creds(SecurityLevel::AuthPriv, AuthProto::Sha256),
        fast(),
    )
    .await;
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
    agent.knobs.bad_request_id.store(true, SeqCst);
    assert_eq!(sys_name(&mut client).await.unwrap_err(), SnmpError::Timeout);
}

#[tokio::test]
async fn unauthenticated_response_to_auth_priv_request_is_a_downgrade_and_ignored() {
    let agent = v3_agent(SecurityLevel::AuthPriv, AuthProto::Sha1).await;
    let mut client = v3_client(
        &agent,
        creds(SecurityLevel::AuthPriv, AuthProto::Sha1),
        fast(),
    )
    .await;
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
    agent.knobs.downgrade.store(true, SeqCst);
    assert_eq!(sys_name(&mut client).await.unwrap_err(), SnmpError::Timeout);
}

#[tokio::test]
async fn authenticated_but_unencrypted_response_to_auth_priv_request_is_ignored() {
    let agent = v3_agent(SecurityLevel::AuthPriv, AuthProto::Sha1).await;
    let mut client = v3_client(
        &agent,
        creds(SecurityLevel::AuthPriv, AuthProto::Sha1),
        fast(),
    )
    .await;
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
    agent.knobs.downgrade_privacy.store(true, SeqCst);
    assert_eq!(sys_name(&mut client).await.unwrap_err(), SnmpError::Timeout);
}

/// authPriv/SHA-1 com UM pedido autenticado ja feito (engine fixado, estado sincronizado).
async fn synced_v3() -> (FakeAgent, SnmpClient) {
    let agent = v3_agent(SecurityLevel::AuthPriv, AuthProto::Sha1).await;
    let mut client = v3_client(
        &agent,
        creds(SecurityLevel::AuthPriv, AuthProto::Sha1),
        fast(),
    )
    .await;
    assert_eq!(
        client.engine_id(),
        None,
        "nada descoberto antes do primeiro pedido"
    );
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
    assert_eq!(client.engine_id(), Some(&ENGINE_ID[..]));
    (agent, client)
}

#[tokio::test]
async fn unauthenticated_not_in_time_window_report_is_ignored_and_changes_no_state() {
    let (agent, mut client) = synced_v3().await;
    agent.knobs.forge.store(1, SeqCst); // boots 99 / tempo 50 000, sem MAC
    assert_eq!(sys_name(&mut client).await.unwrap_err(), SnmpError::Timeout);
    agent.knobs.forge.store(0, SeqCst);
    agent.knobs.requests.store(0, SeqCst);
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
    assert_eq!(
        agent.knobs.requests.load(SeqCst),
        1,
        "estado intacto: nenhum reajuste necessario"
    );
}

#[tokio::test]
async fn unauthenticated_report_with_another_engine_id_cannot_replace_the_pinned_engine() {
    let (agent, mut client) = synced_v3().await;
    agent.knobs.forge.store(2, SeqCst);
    assert_eq!(
        sys_name(&mut client).await.unwrap_err(),
        SnmpError::UnknownEngineId
    );
    assert_eq!(client.engine_id(), Some(&ENGINE_ID[..]));
    agent.knobs.forge.store(0, SeqCst);
    agent.knobs.requests.store(0, SeqCst);
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
    assert_eq!(agent.knobs.requests.load(SeqCst), 1);
}

// B7: o engine ID FIXADO para o ativo. A descoberta nao e autenticada: um engine diferente do fixado falha fechado ANTES de
// qualquer mensagem autenticada (a credencial nao e usada contra o impostor).
#[tokio::test]
async fn a_pinned_engine_id_is_accepted_and_a_different_one_is_refused_before_authenticating() {
    let agent = v3_agent(SecurityLevel::AuthPriv, AuthProto::Sha1).await;
    let mut other = v3_client(
        &agent,
        creds(SecurityLevel::AuthPriv, AuthProto::Sha1),
        fast(),
    )
    .await;
    other.expect_engine_id(Some(vec![0xAA; 8]));
    assert_eq!(
        sys_name(&mut other).await.unwrap_err(),
        SnmpError::EngineIdChanged
    );
    assert_eq!(
        other.confirmed_engine_id(),
        None,
        "nenhum engine confirmado"
    );
    assert_eq!(
        agent.knobs.requests.load(SeqCst),
        1,
        "so a descoberta (sem MAC) chegou ao equipamento; nenhum pedido autenticado"
    );
    // controle positivo: o MESMO cenario com o engine certo fixado passa e o engine e confirmado (MAC valido).
    let mut same = v3_client(
        &agent,
        creds(SecurityLevel::AuthPriv, AuthProto::Sha1),
        fast(),
    )
    .await;
    same.expect_engine_id(Some(ENGINE_ID.to_vec()));
    assert_eq!(sys_name(&mut same).await.unwrap(), name_value());
    assert_eq!(same.confirmed_engine_id(), Some(&ENGINE_ID[..]));
}

// B7: noAuthNoPriv marca o engine como `pinned` ao aceitar dado sem MAC; isso NAO e autenticacao: nunca confirma um engine.
#[tokio::test]
async fn no_auth_no_priv_never_confirms_an_engine_id() {
    let agent = v3_agent(SecurityLevel::NoAuthNoPriv, AuthProto::Sha1).await;
    let mut client = v3_client(
        &agent,
        creds(SecurityLevel::NoAuthNoPriv, AuthProto::Sha1),
        fast(),
    )
    .await;
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
    assert_eq!(client.engine_id(), Some(&ENGINE_ID[..]));
    assert_eq!(client.confirmed_engine_id(), None);
}

#[tokio::test]
async fn resync_is_bounded_when_the_agent_never_accepts_our_time() {
    let (agent, mut client) = synced_v3().await;
    agent.knobs.always_resync.store(true, SeqCst);
    agent.knobs.requests.store(0, SeqCst);
    assert_eq!(
        sys_name(&mut client).await.unwrap_err(),
        SnmpError::NotInTimeWindow
    );
    assert_eq!(
        agent.knobs.requests.load(SeqCst),
        3,
        "pedido + 2 reajustes, nao mais"
    );
}

#[tokio::test]
async fn authentic_response_claiming_another_engine_or_user_is_ignored() {
    for other_engine in [true, false] {
        let (agent, mut client) = synced_v3().await;
        if other_engine {
            agent.knobs.claim_other_engine.store(true, SeqCst);
        } else {
            agent.knobs.reply_user.store(true, SeqCst);
        }
        assert_eq!(
            sys_name(&mut client).await.unwrap_err(),
            SnmpError::Timeout,
            "outro engine: {other_engine}"
        );
    }
}

#[tokio::test]
async fn icmp_port_unreachable_is_not_an_io_error_just_no_answer() {
    let closed = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = closed.local_addr().unwrap();
    drop(closed);
    let mut client = SnmpClient::connect(addr, Profile::v2c(COMMUNITY).unwrap(), open(), fast())
        .await
        .unwrap();
    assert_eq!(sys_name(&mut client).await.unwrap_err(), SnmpError::Timeout);
}

#[tokio::test]
async fn extreme_durations_are_clamped_without_panic() {
    let agent = FakeAgent::start(Security::V2c(COMMUNITY.into()), long_mib(3)).await;
    let mut client = v2c_client(
        &agent,
        Limits {
            timeout: Duration::MAX,
            ..fast()
        },
    )
    .await;
    assert_eq!(client.limits().timeout, Duration::from_secs(60));
    let limits = WalkLimits {
        deadline: Duration::MAX,
        ..WalkLimits::default()
    };
    assert_eq!(
        walk(&mut client, &oid("1.3.6.1.4.1.99999.1"), &limits)
            .await
            .unwrap()
            .len(),
        3
    );
}

#[tokio::test]
async fn v2c_session_has_no_engine_id() {
    let agent = v2c_agent().await;
    let mut client = v2c_client(&agent, fast()).await;
    sys_name(&mut client).await.unwrap();
    assert_eq!(client.engine_id(), None);
}

#[tokio::test]
async fn response_outside_the_150s_window_is_refused_inside_is_accepted() {
    let agent = v3_agent(SecurityLevel::AuthPriv, AuthProto::Sha1).await;
    let mut client = v3_client(
        &agent,
        creds(SecurityLevel::AuthPriv, AuthProto::Sha1),
        fast(),
    )
    .await;
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
    agent.knobs.reply_skew.store(-140, SeqCst);
    assert_eq!(
        sys_name(&mut client).await.unwrap(),
        name_value(),
        "140 s atras ainda esta na janela"
    );
    agent.knobs.reply_skew.store(-160, SeqCst);
    assert_eq!(
        sys_name(&mut client).await.unwrap_err(),
        SnmpError::NotInTimeWindow
    );
}

#[tokio::test]
async fn response_with_lower_engine_boots_is_refused() {
    let agent = v3_agent(SecurityLevel::AuthPriv, AuthProto::Sha1).await;
    let mut client = v3_client(
        &agent,
        creds(SecurityLevel::AuthPriv, AuthProto::Sha1),
        fast(),
    )
    .await;
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
    agent.knobs.reply_boots_delta.store(-1, SeqCst); // resposta autentica de um "passado" (boots 6 < 7)
    assert_eq!(
        sys_name(&mut client).await.unwrap_err(),
        SnmpError::NotInTimeWindow
    );
}

#[tokio::test]
async fn agent_reboot_is_resynchronised_once() {
    let agent = v3_agent(SecurityLevel::AuthPriv, AuthProto::Sha1).await;
    let mut client = v3_client(
        &agent,
        creds(SecurityLevel::AuthPriv, AuthProto::Sha1),
        fast(),
    )
    .await;
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
    agent.reboot();
    agent.knobs.requests.store(0, SeqCst);
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
    assert_eq!(
        agent.knobs.requests.load(SeqCst),
        2,
        "pedido recusado + repetido"
    );
    agent.knobs.requests.store(0, SeqCst);
    assert_eq!(sys_name(&mut client).await.unwrap(), name_value());
    assert_eq!(
        agent.knobs.requests.load(SeqCst),
        1,
        "estado reajustado vale para os seguintes"
    );
}

// ---------------------------------------------------------------- walk e fatos

#[tokio::test]
async fn walk_collects_a_subtree_across_bulk_batches_and_stops_at_its_end() {
    let agent = FakeAgent::start(Security::V2c(COMMUNITY.into()), long_mib(60)).await;
    let mut client = v2c_client(&agent, fast()).await;
    let limits = WalkLimits {
        max_repetitions: 7,
        ..WalkLimits::default()
    };
    let rows = walk(&mut client, &oid("1.3.6.1.4.1.99999.1"), &limits)
        .await
        .unwrap();
    assert_eq!(rows.len(), 60);
    assert!(rows.windows(2).all(|pair| pair[0].oid < pair[1].oid));
}

#[tokio::test]
async fn walk_stops_at_the_subtree_boundary() {
    let agent = v2c_agent().await;
    let mut client = v2c_client(&agent, fast()).await;
    let rows = walk(
        &mut client,
        &oid("1.3.6.1.2.1.2.2.1.2"),
        &WalkLimits::default(),
    )
    .await
    .unwrap();
    assert_eq!(rows.len(), 3, "so ifDescr; nao vaza para ifAdminStatus");
}

#[tokio::test]
async fn walk_varbind_limit_is_an_error_with_the_partial_result() {
    let agent = FakeAgent::start(Security::V2c(COMMUNITY.into()), long_mib(60)).await;
    let mut client = v2c_client(&agent, fast()).await;
    let limits = WalkLimits {
        max_varbinds: 20,
        ..WalkLimits::default()
    };
    let failure = walk(&mut client, &oid("1.3.6.1.4.1.99999.1"), &limits)
        .await
        .unwrap_err();
    assert_eq!(failure.error, WalkError::VarbindLimit);
    assert_eq!(failure.partial.len(), 20);
}

#[tokio::test]
async fn walk_iteration_limit_is_an_error() {
    let agent = FakeAgent::start(Security::V2c(COMMUNITY.into()), long_mib(60)).await;
    let mut client = v2c_client(&agent, fast()).await;
    let limits = WalkLimits {
        max_iterations: 2,
        max_repetitions: 5,
        ..WalkLimits::default()
    };
    let failure = walk(&mut client, &oid("1.3.6.1.4.1.99999.1"), &limits)
        .await
        .unwrap_err();
    assert_eq!(failure.error, WalkError::IterationLimit);
    assert_eq!(failure.partial.len(), 10);
}

#[tokio::test]
async fn walk_detects_an_oid_loop() {
    let agent = FakeAgent::start(Security::V2c(COMMUNITY.into()), long_mib(5)).await;
    agent.knobs.loop_mode.store(true, SeqCst);
    let mut client = v2c_client(&agent, fast()).await;
    let failure = walk(
        &mut client,
        &oid("1.3.6.1.4.1.99999.1"),
        &WalkLimits::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(failure.error, WalkError::OidNotIncreasing);
    assert!(failure.partial.is_empty());
}

#[tokio::test]
async fn walk_has_a_total_deadline() {
    let agent = FakeAgent::start(Security::V2c(COMMUNITY.into()), long_mib(5)).await;
    agent.knobs.drop_all.store(true, SeqCst);
    let mut client = v2c_client(
        &agent,
        Limits {
            timeout: Duration::from_secs(5),
            retries: 3,
            ..fast()
        },
    )
    .await;
    let limits = WalkLimits {
        deadline: Duration::from_millis(300),
        ..WalkLimits::default()
    };
    let started = std::time::Instant::now();
    let failure = walk(&mut client, &oid("1.3.6.1.4.1.99999.1"), &limits)
        .await
        .unwrap_err();
    assert_eq!(failure.error, WalkError::Deadline);
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn facts_cover_system_interfaces_and_lldp_over_v3() {
    let agent = v3_agent(SecurityLevel::AuthPriv, AuthProto::Sha1).await;
    let mut client = v3_client(
        &agent,
        creds(SecurityLevel::AuthPriv, AuthProto::Sha1),
        fast(),
    )
    .await;

    let system = snmp::system_facts(&mut client).await.unwrap();
    assert_eq!(system.sys_name.as_deref(), Some("SIM-IOS-01"));
    assert_eq!(
        system.sys_object_id.as_deref(),
        Some("1.3.6.1.4.1.9.1.2290")
    );
    assert!(system.sys_descr.unwrap().contains("Cisco IOS XE"));
    assert_eq!(system.sys_uptime_ticks, Some(123_456));

    let interfaces = snmp::interface_facts(&mut client, &WalkLimits::default())
        .await
        .unwrap();
    assert_eq!(interfaces.len(), 3);
    assert_eq!(interfaces[1].descr.as_deref(), Some("GigabitEthernet0/0/1"));
    assert_eq!(interfaces[1].name.as_deref(), Some("Gi0/0/1"));
    assert_eq!(
        (interfaces[1].admin_status, interfaces[1].oper_status),
        (Some(2), Some(2))
    );

    let neighbors = snmp::lldp_neighbors(&mut client, &WalkLimits::default())
        .await
        .unwrap();
    assert_eq!(neighbors.len(), 2);
    assert_eq!(neighbors[0].sys_name.as_deref(), Some("SIM-CORE-01"));
    assert_eq!(
        neighbors[0].chassis_id.as_deref(),
        Some("00:00:5e:00:53:99")
    );
    assert_eq!(
        (neighbors[1].local_port, neighbors[1].port_id.as_deref()),
        (3, Some("eth1"))
    );
}

#[test]
fn fact_lines_match_the_engine_oid_extractor_format() {
    use snmp::pdu::VarBind;
    let line = |value| {
        snmp::fact_line(&VarBind {
            oid: oid("1.3.6.1.2.1.1.5.0"),
            value,
        })
    };
    assert_eq!(
        line(Value::OctetString(b"SW1".to_vec())).as_deref(),
        Some("1.3.6.1.2.1.1.5.0 = SW1")
    );
    // controle/quebra de linha viram hex: uma linha so, nunca injeta outra linha de fato
    assert_eq!(
        line(Value::OctetString(b"a\nb".to_vec())).as_deref(),
        Some("1.3.6.1.2.1.1.5.0 = 61:0a:62")
    );
    assert_eq!(line(Value::NoSuchObject), None);
    assert_eq!(
        line(Value::OctetString(vec![b'x'; 300])),
        None,
        "acima de 256 caracteres"
    );
    assert!(Oid::parse("1.3.6.1.2.1.1.5.0").is_ok());
}

//! 02-T13: o pacote de operacao assinado no AGENT, sem rede e sem banco central. Um "SERVER" de teste
//! monta e assina pacotes com Ed25519 (`ring`) e os bytes canonicos de `tarantula-contracts`; o AGENT
//! verifica e instala de verdade num SQLite por organizacao. O que prova: adulterado, expirado, de
//! outra organizacao, de outro AGENT, revisao regressiva ou repetida, tempo nao comprovado ou
//! regressivo, instalacao atomica (falha no meio nao troca o pacote valido), chaves de host sem
//! reversao por linha antiga, politica de expiracao DEC-026 nos dois modos e suspensao sem tocar
//! resultados.

mod common;
mod vault_support;

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use ring::signature::{Ed25519KeyPair, KeyPair};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tarantula_agent::{
    collector::host_keys::{
        Fingerprint, HostKeyPolicy, HostKeyReject, KeyState, SeenKey, check, install,
    },
    package::{
        PackageError, PackageVerifier, SampledClock, Suspension, accept, gate, held_revision,
        load_view, run_suspension_monitor,
    },
    protocol::{
        AssetAssignment, CredentialReference, ExpirationPolicy, HostKeyEntry, OperationPackage,
        OperationPackageBody, StatusScheduleAssignment,
    },
    spool::{EventOrigin, OrganizationId, OrganizationStore},
    status_scheduler::run_due_tcp_statuses,
    trusted_time::TimeEvidence,
};
use tarantula_contracts::operation_package::{MAX_BODY_BYTES, codec::encode_body, signing_input};
use tokio::net::TcpListener;
use vault_support::{NOW, at, no_time, trusted};
use zeroize::Zeroizing;

const AGENT: [u8; 16] = [0xa1; 16];
const ORG: &str = "org-a";
const DAY: i64 = 86_400;

fn signer(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("signer")
}

fn public(seed: u8) -> [u8; 32] {
    signer(seed).public_key().as_ref().try_into().unwrap()
}

fn verifier() -> PackageVerifier {
    PackageVerifier::new(public(1), AGENT)
}

fn fp(seed: char) -> Fingerprint {
    Fingerprint::parse(&format!("SHA256:{}", seed.to_string().repeat(43))).expect("fp")
}

/// What the test SERVER puts in a package; everything can be changed to build the adverse case.
#[derive(Clone)]
struct Spec {
    seed: u8,
    agent: [u8; 16],
    organization: String,
    revision: u64,
    issued: i64,
    valid_until: i64,
    policy: i32,
    telnet_org: bool,
    assets: Vec<AssetAssignment>,
    schedules: Vec<StatusScheduleAssignment>,
    keys: Vec<HostKeyEntry>,
    credentials: Vec<CredentialReference>,
}

fn asset(id: &str) -> AssetAssignment {
    AssetAssignment {
        asset_id: id.into(),
        site_id: String::new(),
        telnet_asset_enabled: false,
    }
}

fn schedule(
    id: &str,
    revision: u64,
    asset: &str,
    endpoint: SocketAddr,
    expires: i64,
) -> StatusScheduleAssignment {
    StatusScheduleAssignment {
        organization_id: ORG.as_bytes().to_vec(),
        schedule_id: id.into(),
        revision,
        asset_id: asset.into(),
        host: endpoint.ip().to_string(),
        port: u32::from(endpoint.port()),
        interval_seconds: 60,
        next_due_at_unix_seconds: NOW - 10,
        expires_at_unix_seconds: expires,
        timeout_millis: 1000,
        status: "active".into(),
    }
}

fn key(asset: &str, seed: char, state: &str, revision: u64) -> HostKeyEntry {
    HostKeyEntry {
        asset_id: asset.into(),
        algorithm: "ssh-ed25519".into(),
        fingerprint: fp(seed).as_str().to_owned(),
        state: state.into(),
        revision,
    }
}

fn reference(asset: &str, id: &str, expires: i64) -> CredentialReference {
    CredentialReference {
        asset_id: asset.into(),
        credential_id: id.into(),
        priority: 1,
        secret_revision: 1,
        expires_at_unix_seconds: expires,
    }
}

impl Spec {
    fn new(revision: u64) -> Self {
        Self {
            seed: 1,
            agent: AGENT,
            organization: ORG.into(),
            revision,
            issued: NOW - 10,
            valid_until: NOW + 30 * DAY,
            policy: ExpirationPolicy::AffectedOperations as i32,
            telnet_org: false,
            assets: vec![asset("asset-1")],
            schedules: Vec::new(),
            keys: Vec::new(),
            credentials: Vec::new(),
        }
    }

    fn body(&self) -> Vec<u8> {
        encode_body(&OperationPackageBody {
            agent_instance_id: self.agent.to_vec(),
            organization_id: self.organization.as_bytes().to_vec(),
            package_revision: self.revision,
            binding_revision: 1,
            issued_at_unix_seconds: self.issued,
            valid_until_unix_seconds: self.valid_until,
            expiration_policy: self.policy,
            telnet_organization_enabled: self.telnet_org,
            assets: self.assets.clone(),
            status_schedules: self.schedules.clone(),
            host_keys: self.keys.clone(),
            credentials: self.credentials.clone(),
        })
    }

    fn sign(&self) -> OperationPackage {
        let body = self.body();
        let signature = signer(self.seed)
            .sign(&signing_input(&body))
            .as_ref()
            .to_vec();
        OperationPackage { body, signature }
    }
}

async fn store(root: &std::path::Path, organization: &str) -> OrganizationStore {
    OrganizationStore::open(
        root,
        OrganizationId::new(organization).unwrap(),
        Zeroizing::new([7; 32]),
    )
    .await
    .expect("store")
}

/// A separate connection to the file (what a local attacker with disk access would have).
async fn raw(store: &OrganizationStore) -> sqlx::SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(store.directory().join("state.sqlite")))
        .await
        .expect("raw connection")
}

async fn deliver(store: &OrganizationStore, spec: &Spec) -> Result<(), PackageError> {
    deliver_at(store, spec, NOW).await
}

async fn deliver_at(store: &OrganizationStore, spec: &Spec, now: i64) -> Result<(), PackageError> {
    let time = at(trusted(now, now));
    let (ack, outcome) = accept(store, &verifier(), &spec.sign(), &time).await;
    // The ACK always names the revision and carries the closed reason code of a rejection.
    let ack = ack.expect("an ack");
    assert_eq!(ack.package_revision, spec.revision);
    assert_eq!(ack.stored, outcome.is_ok());
    assert_eq!(
        ack.reason_code,
        outcome.as_ref().err().map(|e| e.code()).unwrap_or("")
    );
    outcome.map(|_| ())
}

async fn verdict(store: &OrganizationStore, asset: &str, seed: char) -> Result<(), HostKeyReject> {
    check(
        store,
        asset,
        SeenKey {
            algorithm: "ssh-ed25519".to_owned(),
            fingerprint: fp(seed),
        },
        HostKeyPolicy::Deny,
        NOW,
    )
    .await
}

fn origin() -> EventOrigin {
    EventOrigin::new([8; 16], 1).unwrap()
}

#[tokio::test]
async fn a_valid_package_installs_the_schedules_keys_policy_and_references_together() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), ORG).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut spec = Spec::new(1);
    spec.telnet_org = true;
    spec.assets = vec![
        AssetAssignment {
            asset_id: "asset-1".into(),
            site_id: "site-1".into(),
            telnet_asset_enabled: true,
        },
        asset("asset-2"),
    ];
    spec.schedules = vec![schedule("sched-1", 1, "asset-1", endpoint, NOW + 30 * DAY)];
    spec.keys = vec![
        key("asset-1", 'a', "approved", 4),
        key("asset-1", 'b', "revoked", 3),
    ];
    spec.credentials = vec![reference("asset-1", "cred-1", 0)];
    assert_eq!(held_revision(&store).await.unwrap(), 0);
    deliver(&store, &spec).await.expect("installed");
    assert_eq!(held_revision(&store).await.unwrap(), 1);

    // The schedule comes from the package and runs (the scheduler claims it).
    let events = run_due_tcp_statuses(&store, trusted(NOW, NOW), origin())
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    // The approved key is trusted, the revoked one is not, an unknown one is refused.
    assert_eq!(verdict(&store, "asset-1", 'a').await, Ok(()));
    assert_eq!(
        verdict(&store, "asset-1", 'b').await,
        Err(HostKeyReject::Revoked)
    );
    assert!(verdict(&store, "asset-1", 'c').await.is_err());
    // Policy, assignment and references for the consumers.
    let view = load_view(&store).await.unwrap().expect("a package");
    assert!(
        view.is_assigned("asset-1") && view.is_assigned("asset-2") && !view.is_assigned("asset-3")
    );
    assert_eq!(view.site_of("asset-1"), Some("site-1"));
    assert!(view.transport_policy("asset-1").telnet_allowed());
    assert!(
        !view.transport_policy("asset-2").telnet_allowed(),
        "the asset switch is separate"
    );
    assert!(
        !view.transport_policy("asset-3").telnet_allowed(),
        "an unassigned asset allows nothing"
    );
    assert_eq!(view.credential_references("asset-1").len(), 1);
    assert_eq!(
        view.credential_references("asset-1")[0].credential_id,
        "cred-1"
    );
    // The same package again is idempotent (same revision, same bytes).
    deliver(&store, &spec).await.expect("idempotent");
    assert_eq!(held_revision(&store).await.unwrap(), 1);
}

#[tokio::test]
async fn an_altered_unsigned_or_wrongly_signed_package_installs_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), ORG).await;
    let mut spec = Spec::new(1);
    spec.keys = vec![key("asset-1", 'a', "approved", 2)];
    let good = spec.sign();
    let time = at(trusted(NOW, NOW));
    let reject = |package: OperationPackage| {
        let (store, time) = (&store, &time);
        async move { accept(store, &verifier(), &package, time).await.1 }
    };
    for index in [0, good.body.len() / 2, good.body.len() - 1] {
        let mut tampered = good.clone();
        tampered.body[index] ^= 0x01;
        assert_eq!(
            reject(tampered).await.err(),
            Some(PackageError::BadSignature),
            "body byte {index}"
        );
    }
    let mut tampered = good.clone();
    tampered.signature[10] ^= 0x01;
    assert_eq!(
        reject(tampered).await.err(),
        Some(PackageError::BadSignature)
    );
    // A signature of another key (a different SERVER, or a forger) does not verify.
    let mut forged = spec.clone();
    forged.seed = 2;
    assert_eq!(
        reject(forged.sign()).await.err(),
        Some(PackageError::BadSignature)
    );
    // Signature of the right key over the right bytes WITHOUT the domain label: refused.
    let unlabelled = OperationPackage {
        signature: signer(1).sign(&good.body).as_ref().to_vec(),
        body: good.body.clone(),
    };
    assert_eq!(
        reject(unlabelled).await.err(),
        Some(PackageError::BadSignature)
    );
    // Malformed envelopes: no signature, a short one, no body, a body over the ceiling.
    for malformed in [
        OperationPackage {
            body: good.body.clone(),
            signature: Vec::new(),
        },
        OperationPackage {
            body: good.body.clone(),
            signature: vec![0; 63],
        },
        OperationPackage {
            body: Vec::new(),
            signature: good.signature.clone(),
        },
        OperationPackage {
            body: vec![0; MAX_BODY_BYTES + 1],
            signature: good.signature.clone(),
        },
    ] {
        assert_eq!(reject(malformed).await.err(), Some(PackageError::Malformed));
    }
    assert_eq!(held_revision(&store).await.unwrap(), 0);
    assert!(
        verdict(&store, "asset-1", 'a').await.is_err(),
        "nothing was installed"
    );
    assert!(load_view(&store).await.unwrap().is_none());
}

#[tokio::test]
async fn a_package_for_another_organization_or_another_agent_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store_a = store(dir.path(), ORG).await;
    let store_b = store(dir.path(), "org-b").await;
    // A package signed for organization B cannot be installed in organization A's store, even
    // though the signature is perfect.
    let mut for_b = Spec::new(1);
    for_b.organization = "org-b".into();
    assert_eq!(
        deliver(&store_a, &for_b).await,
        Err(PackageError::WrongDestination)
    );
    assert_eq!(held_revision(&store_a).await.unwrap(), 0);
    deliver(&store_b, &for_b)
        .await
        .expect("its own store accepts it");
    // A package for ANOTHER AGENT of the same installation (same SERVER key, same organization).
    let mut other_agent = Spec::new(1);
    other_agent.agent = [0xb2; 16];
    assert_eq!(
        deliver(&store_a, &other_agent).await,
        Err(PackageError::WrongDestination)
    );
    assert_eq!(held_revision(&store_a).await.unwrap(), 0);
    // Shared AGENT with two organizations: each package lands only in its own store.
    assert_eq!(held_revision(&store_b).await.unwrap(), 1);
    deliver(&store_a, &Spec::new(7))
        .await
        .expect("organization A's own package");
    assert_eq!(held_revision(&store_a).await.unwrap(), 7);
    assert_eq!(
        held_revision(&store_b).await.unwrap(),
        1,
        "B keeps its own floor"
    );
}

#[tokio::test]
async fn expiry_and_unproven_or_regressive_time_install_nothing_and_never_extend_a_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), ORG).await;
    let mut expired = Spec::new(1);
    expired.issued = NOW - 100;
    expired.valid_until = NOW; // the first second WITHOUT validity
    assert_eq!(deliver(&store, &expired).await, Err(PackageError::Expired));
    expired.valid_until = NOW - 1;
    assert_eq!(deliver(&store, &expired).await, Err(PackageError::Expired));
    // One second before the deadline it is still valid.
    expired.valid_until = NOW + 1;
    deliver(&store, &expired)
        .await
        .expect("valid for one more second");

    // Issued in the future of the proven time (beyond the tolerance): refused.
    let future = Spec {
        issued: NOW + 10_000,
        valid_until: NOW + 10_000 + DAY,
        ..Spec::new(2)
    };
    assert_eq!(
        deliver(&store, &future).await,
        Err(PackageError::NotYetValid)
    );
    // Lifetime out of bounds (zero, negative, over the ceiling) is malformed.
    for (issued, valid_until) in [(NOW, NOW), (NOW, NOW - 5), (NOW - 10, NOW + 401 * DAY)] {
        let spec = Spec {
            issued,
            valid_until,
            ..Spec::new(2)
        };
        assert_eq!(
            deliver(&store, &spec).await,
            Err(PackageError::Malformed),
            "{issued} {valid_until}"
        );
    }
    // No trusted time: the validity is not provable, so nothing is installed (DEC-036).
    let spec = Spec::new(2);
    let (ack, outcome) = accept(&store, &verifier(), &spec.sign(), &no_time()).await;
    assert_eq!(outcome.err(), Some(PackageError::TimeUnproven));
    assert_eq!(ack.unwrap().reason_code, "time_unproven");
    // An interval of proven time that straddles the deadline proves nothing either.
    let straddling = at(trusted(NOW + 29 * DAY, NOW + 31 * DAY));
    let spec = Spec {
        valid_until: NOW + 30 * DAY,
        ..Spec::new(2)
    };
    assert_eq!(
        accept(&store, &verifier(), &spec.sign(), &straddling)
            .await
            .1
            .err(),
        Some(PackageError::TimeUnproven)
    );
    assert_eq!(
        held_revision(&store).await.unwrap(),
        1,
        "only the first, valid package was installed"
    );

    // The clock that feeds the verifier: a sample that regresses (or goes stale) proves nothing.
    let clock = SampledClock::new("boot-x").unwrap();
    let sample = |earliest: i64, age: Duration| {
        TimeEvidence::authenticated_sample(
            earliest * 1_000,
            earliest * 1_000,
            "boot-x",
            Instant::now() - age,
        )
    };
    use tarantula_agent::vault::TimeSource;
    assert!(clock.now().is_none(), "no sample yet");
    clock.offer(sample(NOW, Duration::ZERO));
    assert!(clock.now().is_some());
    clock.offer(sample(NOW - 100, Duration::ZERO));
    assert!(
        clock.now().is_none(),
        "time that goes backwards is not trusted"
    );
    assert_eq!(
        accept(&store, &verifier(), &Spec::new(2).sign(), &clock)
            .await
            .1
            .err(),
        Some(PackageError::TimeUnproven)
    );
    clock.offer(sample(NOW + 5, Duration::from_secs(31)));
    assert!(clock.now().is_none(), "a stale sample proves nothing");
    clock.offer(sample(NOW + 5, Duration::ZERO));
    assert!(clock.now().is_some());
    // A boot other than the clock's own is refused too.
    clock.offer(TimeEvidence::authenticated_sample(
        NOW * 1_000,
        NOW * 1_000,
        "boot-y",
        Instant::now(),
    ));
    assert!(clock.now().is_none());
}

#[tokio::test]
async fn a_package_with_a_lower_or_repeated_revision_is_refused_and_the_floor_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut first = Spec::new(5);
    first.keys = vec![key("asset-1", 'a', "approved", 2)];
    {
        let store = store(dir.path(), ORG).await;
        deliver(&store, &first).await.expect("revision 5");
        store.close().await;
    }
    let store = store(dir.path(), ORG).await;
    assert_eq!(
        held_revision(&store).await.unwrap(),
        5,
        "the floor was persisted"
    );
    // Replay of an older package (validly signed), and a reordering to a lower revision.
    let mut older = Spec::new(3);
    older.keys = vec![key("asset-1", 'z', "approved", 9)];
    assert_eq!(deliver(&store, &older).await, Err(PackageError::Stale));
    assert_eq!(
        deliver(&store, &Spec::new(4)).await,
        Err(PackageError::Stale)
    );
    // The same revision with another content is not a replay but a conflict: refused.
    let mut conflicting = Spec::new(5);
    conflicting.keys = vec![key("asset-1", 'z', "approved", 9)];
    assert_eq!(
        deliver(&store, &conflicting).await,
        Err(PackageError::Stale)
    );
    assert_eq!(
        verdict(&store, "asset-1", 'a').await,
        Ok(()),
        "the installed package still rules"
    );
    assert!(verdict(&store, "asset-1", 'z').await.is_err());
    // The same bytes again are fine; a higher revision replaces it.
    deliver(&store, &first).await.expect("idempotent");
    deliver(&store, &Spec::new(6)).await.expect("revision 6");
    assert_eq!(held_revision(&store).await.unwrap(), 6);
    assert!(
        verdict(&store, "asset-1", 'a').await.is_err(),
        "revision 6 lists no approved key"
    );
}

#[tokio::test]
async fn a_failure_in_the_middle_of_a_replacement_keeps_the_previous_valid_package() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), ORG).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut first = Spec::new(1);
    first.schedules = vec![schedule("sched-1", 3, "asset-1", endpoint, NOW + 30 * DAY)];
    first.keys = vec![key("asset-1", 'a', "approved", 2)];
    deliver(&store, &first).await.expect("revision 1");
    // Revision 2 swaps the approved key (applied BEFORE the schedules) and then lists the schedule
    // at a revision LOWER than the one the AGENT already holds: the schedule step fails after the
    // host keys were already rewritten inside the transaction. Everything must roll back.
    let mut second = Spec::new(2);
    second.schedules = vec![schedule("sched-1", 2, "asset-1", endpoint, NOW + 30 * DAY)];
    second.keys = vec![key("asset-1", 'b', "approved", 5)];
    assert_eq!(deliver(&store, &second).await, Err(PackageError::Malformed));
    assert_eq!(held_revision(&store).await.unwrap(), 1);
    assert_eq!(
        verdict(&store, "asset-1", 'a').await,
        Ok(()),
        "the old approved key is still trusted"
    );
    assert!(
        verdict(&store, "asset-1", 'b').await.is_err(),
        "the new one never became trusted"
    );
    let events = run_due_tcp_statuses(&store, trusted(NOW, NOW), origin())
        .await
        .unwrap();
    assert_eq!(events.len(), 1, "the old schedule still runs");
    // A package that does not even pass verification (an entry for an asset it does not assign)
    // changes nothing either.
    let mut bad = Spec::new(3);
    bad.keys = vec![key("asset-9", 'c', "approved", 1)];
    assert_eq!(deliver(&store, &bad).await, Err(PackageError::Malformed));
    assert_eq!(held_revision(&store).await.unwrap(), 1);
}

#[tokio::test]
async fn malformed_content_inside_a_valid_signature_is_refused_whole() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), ORG).await;
    let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let cases: Vec<(&str, Spec)> = vec![
        (
            "unspecified policy",
            Spec {
                policy: 0,
                ..Spec::new(1)
            },
        ),
        (
            "unknown policy",
            Spec {
                policy: 77,
                ..Spec::new(1)
            },
        ),
        (
            "duplicate asset",
            Spec {
                assets: vec![asset("asset-1"), asset("asset-1")],
                ..Spec::new(1)
            },
        ),
        (
            "bad asset id",
            Spec {
                assets: vec![asset("asset 1")],
                ..Spec::new(1)
            },
        ),
        (
            "schedule for an unassigned asset",
            Spec {
                schedules: vec![schedule("s", 1, "asset-9", addr, NOW + DAY)],
                ..Spec::new(1)
            },
        ),
        (
            "schedule of another organization",
            Spec {
                schedules: vec![StatusScheduleAssignment {
                    organization_id: b"org-b".to_vec(),
                    ..schedule("s", 1, "asset-1", addr, NOW + DAY)
                }],
                ..Spec::new(1)
            },
        ),
        (
            "schedule with a hostname",
            Spec {
                schedules: vec![StatusScheduleAssignment {
                    host: "device.example.test".into(),
                    ..schedule("s", 1, "asset-1", addr, NOW + DAY)
                }],
                ..Spec::new(1)
            },
        ),
        (
            "duplicate schedule",
            Spec {
                schedules: vec![
                    schedule("s", 1, "asset-1", addr, NOW + DAY),
                    schedule("s", 2, "asset-1", addr, NOW + DAY),
                ],
                ..Spec::new(1)
            },
        ),
        (
            "a signature algorithm as key type",
            Spec {
                keys: vec![HostKeyEntry {
                    algorithm: "rsa-sha2-512".into(),
                    ..key("asset-1", 'a', "approved", 1)
                }],
                ..Spec::new(1)
            },
        ),
        (
            "a candidate key",
            Spec {
                keys: vec![key("asset-1", 'a', "candidate", 1)],
                ..Spec::new(1)
            },
        ),
        (
            "two approved keys of one algorithm",
            Spec {
                keys: vec![
                    key("asset-1", 'a', "approved", 1),
                    key("asset-1", 'b', "approved", 1),
                ],
                ..Spec::new(1)
            },
        ),
        (
            "a fingerprint of the wrong shape",
            Spec {
                keys: vec![HostKeyEntry {
                    fingerprint: "SHA256:short".into(),
                    ..key("asset-1", 'a', "approved", 1)
                }],
                ..Spec::new(1)
            },
        ),
        (
            "key revision zero",
            Spec {
                keys: vec![key("asset-1", 'a', "approved", 0)],
                ..Spec::new(1)
            },
        ),
        (
            "credential priority zero",
            Spec {
                credentials: vec![CredentialReference {
                    priority: 0,
                    ..reference("asset-1", "c", 0)
                }],
                ..Spec::new(1)
            },
        ),
        (
            "credential for an unassigned asset",
            Spec {
                credentials: vec![reference("asset-9", "c", 0)],
                ..Spec::new(1)
            },
        ),
        (
            "duplicate credential link",
            Spec {
                credentials: vec![reference("asset-1", "c", 0), reference("asset-1", "c", 0)],
                ..Spec::new(1)
            },
        ),
        (
            "too many revoked keys on one asset",
            Spec {
                keys: "abcdefghi"
                    .chars()
                    .map(|seed| key("asset-1", seed, "revoked", 1))
                    .collect(),
                ..Spec::new(1)
            },
        ),
    ];
    for (name, spec) in cases {
        assert_eq!(
            deliver(&store, &spec).await,
            Err(PackageError::Malformed),
            "{name}"
        );
    }
    // Revision zero is refused too; there is no revision to acknowledge.
    let (ack, outcome) = accept(
        &store,
        &verifier(),
        &Spec::new(0).sign(),
        &at(trusted(NOW, NOW)),
    )
    .await;
    assert_eq!((ack, outcome.err()), (None, Some(PackageError::Malformed)));
    assert_eq!(held_revision(&store).await.unwrap(), 0);
}

#[tokio::test]
async fn a_key_row_put_back_from_an_older_state_never_regains_trust() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), ORG).await;
    let mut first = Spec::new(1);
    first.keys = vec![key("asset-1", 'a', "approved", 2)];
    deliver(&store, &first)
        .await
        .expect("revision 1: the key is approved");
    assert_eq!(verdict(&store, "asset-1", 'a').await, Ok(()));
    // The attacker copies the row (state, seal, revisions) while it is approved...
    let raw = raw(&store).await;
    let (state, sealed, server_revision, package_revision): (String, Vec<u8>, i64, i64) = sqlx::query_as(
        "SELECT state, sealed, server_revision, package_revision FROM host_keys WHERE fingerprint = ?",
    )
    .bind(fp('a').as_str())
    .fetch_one(&raw)
    .await
    .unwrap();
    assert_eq!(
        (state.as_str(), server_revision, package_revision),
        ("approved", 2, 1)
    );
    // ...the SERVER revokes it (revision 3, package 2)...
    let mut second = Spec::new(2);
    second.keys = vec![key("asset-1", 'a', "revoked", 3)];
    deliver(&store, &second)
        .await
        .expect("revision 2: the key is revoked");
    assert_eq!(
        verdict(&store, "asset-1", 'a').await,
        Err(HostKeyReject::Revoked)
    );
    // ...and puts the old, validly sealed row back, in every way an attacker could try.
    let attempts: [(&str, i64, i64); 3] = [
        ("the old row as it was", server_revision, package_revision),
        ("old seal with the revisions edited to look current", 3, 2),
        (
            "old seal with only the package revision edited",
            server_revision,
            2,
        ),
    ];
    for (name, server, package) in attempts {
        sqlx::query("UPDATE host_keys SET state = 'approved', sealed = ?, server_revision = ?, package_revision = ? WHERE fingerprint = ?")
            .bind(&sealed)
            .bind(server)
            .bind(package)
            .bind(fp('a').as_str())
            .execute(&raw)
            .await
            .unwrap();
        assert!(verdict(&store, "asset-1", 'a').await.is_err(), "{name}");
        assert_ne!(verdict(&store, "asset-1", 'a').await, Ok(()), "{name}");
    }
    // The next package rewrites the row for good.
    let mut third = Spec::new(3);
    third.keys = vec![key("asset-1", 'a', "approved", 4)];
    deliver(&store, &third)
        .await
        .expect("revision 3: approved again, newer");
    assert_eq!(verdict(&store, "asset-1", 'a').await, Ok(()));
    // A lab install (the interim door) is tied to the CURRENT package too, and the next package
    // replaces whatever the local door wrote.
    install(
        &store,
        "asset-1",
        "ssh-ed25519",
        &fp('l'),
        KeyState::Approved,
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(verdict(&store, "asset-1", 'l').await, Ok(()));
    deliver(&store, &Spec::new(4)).await.expect("revision 4");
    assert!(
        verdict(&store, "asset-1", 'l').await.is_err(),
        "a package is the whole picture"
    );
    assert!(verdict(&store, "asset-1", 'a').await.is_err());
}

#[tokio::test]
async fn expired_items_suspend_by_policy_without_touching_results_and_time_never_extends_a_deadline()
 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let build = |policy: ExpirationPolicy| {
        let mut spec = Spec::new(1);
        spec.policy = policy as i32;
        spec.valid_until = NOW + 10 * DAY;
        spec.assets = vec![asset("a1"), asset("a2")];
        spec.schedules = vec![schedule("s1", 1, "a1", endpoint, NOW + 1_000)];
        spec.credentials = vec![reference("a1", "c1", NOW + 500), reference("a2", "c2", 0)];
        spec
    };
    for (policy, org_wide) in [
        (ExpirationPolicy::AffectedOperations, false),
        (ExpirationPolicy::Organization, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path(), ORG).await;
        // A result the AGENT collected before anything expired (waiting for synchronization).
        store
            .enqueue(b"collected result", NOW, origin())
            .await
            .unwrap();
        deliver(&store, &build(policy)).await.expect("install");
        let view = load_view(&store).await.unwrap().unwrap();

        // Everything valid: nothing is suspended.
        let fresh = Some(trusted(NOW, NOW));
        assert_eq!(gate(&store, fresh).await, Ok(()));
        assert_eq!(view.authorize("a1", fresh), Ok(()));
        assert_eq!(view.authorize("a2", fresh), Ok(()));

        // c1 expired (no renewal), the package and the schedule are still valid.
        let later = Some(trusted(NOW + 600, NOW + 600));
        if org_wide {
            // DEC-026 alternative: ONE expired item suspends every operation of the organization.
            assert_eq!(
                gate(&store, later).await,
                Err(Suspension::OrganizationSuspended)
            );
            assert_eq!(
                view.authorize("a1", later),
                Err(Suspension::OrganizationSuspended)
            );
            assert_eq!(
                view.authorize("a2", later),
                Err(Suspension::OrganizationSuspended)
            );
        } else {
            // DEC-026 default: only what depends on the expired item stops; the rest goes on.
            assert_eq!(gate(&store, later).await, Ok(()));
            assert_eq!(
                view.authorize("a1", later),
                Err(Suspension::CredentialExpired)
            );
            assert_eq!(view.authorize("a2", later), Ok(()));
        }
        // An asset the package does not assign is never authorized.
        assert_eq!(view.authorize("a9", fresh), Err(Suspension::NotAssigned));

        // The proven interval straddles the credential's deadline: unproven, so suspended (DEC-036).
        let straddling = Some(trusted(NOW + 499, NOW + 501));
        assert_eq!(
            view.authorize("a1", straddling),
            Err(Suspension::TimeUnproven)
        );
        // No trusted time at all: every dependent operation stops, in both modes.
        assert_eq!(gate(&store, None).await, Err(Suspension::TimeUnproven));
        assert_eq!(view.authorize("a2", None), Err(Suspension::TimeUnproven));
        // The package itself expired: everything of the organization stops, in both modes.
        let after = Some(trusted(NOW + 10 * DAY, NOW + 10 * DAY));
        assert_eq!(gate(&store, after).await, Err(Suspension::PackageExpired));
        assert_eq!(view.authorize("a2", after), Err(Suspension::PackageExpired));
        // Resuming needs a package that PROVES more validity: time going back does not give the
        // expired package new life (the first verified instant after expiry still expires it).
        assert_eq!(
            gate(
                &store,
                Some(trusted(NOW + 10 * DAY + 1, NOW + 10 * DAY + 1))
            )
            .await,
            Err(Suspension::PackageExpired)
        );

        // Results already collected are never touched by a suspension.
        assert_eq!(store.pending().await.unwrap().len(), 1);
        // Renewal: a newer package (new deadline, schedule renewed) resumes the organization.
        let mut renewed = build(policy);
        renewed.revision = 2;
        renewed.valid_until = NOW + 40 * DAY;
        renewed.schedules = vec![schedule("s1", 2, "a1", endpoint, NOW + 20 * DAY)];
        renewed.credentials = vec![
            reference("a1", "c1", NOW + 30 * DAY),
            reference("a2", "c2", 0),
        ];
        deliver_at(&store, &renewed, NOW + 600)
            .await
            .expect("renewal");
        let view = load_view(&store).await.unwrap().unwrap();
        assert_eq!(gate(&store, later).await, Ok(()));
        assert_eq!(view.authorize("a1", later), Ok(()));
    }
}

#[tokio::test]
async fn the_status_scheduler_claims_nothing_while_the_package_suspends_the_organization() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), ORG).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut spec = Spec::new(1);
    spec.valid_until = NOW + 10 * DAY;
    // The schedule outlives the package: only the package's own deadline can stop it.
    spec.schedules = vec![schedule("s1", 1, "asset-1", endpoint, NOW + 30 * DAY)];
    deliver(&store, &spec).await.expect("install");
    store
        .enqueue(b"collected result", NOW, origin())
        .await
        .unwrap();

    // Package expired (the schedule alone would still be valid): nothing is claimed or run...
    let expired = trusted(NOW + 11 * DAY, NOW + 11 * DAY);
    assert!(
        run_due_tcp_statuses(&store, expired, origin())
            .await
            .unwrap()
            .is_empty()
    );
    // ...and the result that was already collected is untouched.
    assert_eq!(store.pending().await.unwrap().len(), 1);
    // The deferred occurrence was not consumed: with valid time the schedule runs.
    let events = run_due_tcp_statuses(&store, trusted(NOW, NOW), origin())
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
}

#[tokio::test]
async fn schedules_the_package_no_longer_lists_stop_and_a_tombstone_cancels_the_local_copy() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), ORG).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut first = Spec::new(1);
    first.schedules = vec![
        schedule("s1", 1, "asset-1", endpoint, NOW + 30 * DAY),
        schedule("s2", 1, "asset-1", endpoint, NOW + 30 * DAY),
    ];
    deliver(&store, &first).await.expect("two schedules");
    // The SERVER revoked s1 (tombstone, newer revision) and no longer mentions s2 (binding changed).
    let mut second = Spec::new(2);
    second.schedules = vec![StatusScheduleAssignment {
        status: "revoked".into(),
        revision: 2,
        host: String::new(),
        port: 0,
        interval_seconds: 0,
        next_due_at_unix_seconds: 0,
        expires_at_unix_seconds: 0,
        timeout_millis: 0,
        asset_id: String::new(),
        ..schedule("s1", 2, "asset-1", endpoint, 0)
    }];
    deliver(&store, &second).await.expect("replacement");
    assert!(
        run_due_tcp_statuses(&store, trusted(NOW, NOW), origin())
            .await
            .unwrap()
            .is_empty()
    );
    // s2 can come back (the SERVER assigns it again at the same revision); s1 only with a newer one.
    let mut third = Spec::new(3);
    third.schedules = vec![schedule("s2", 1, "asset-1", endpoint, NOW + 30 * DAY)];
    deliver(&store, &third).await.expect("s2 is assigned again");
    assert_eq!(
        run_due_tcp_statuses(&store, trusted(NOW, NOW), origin())
            .await
            .unwrap()
            .len(),
        1
    );
    let mut stale = Spec::new(4);
    stale.schedules = vec![schedule("s1", 2, "asset-1", endpoint, NOW + 30 * DAY)];
    assert_eq!(
        deliver(&store, &stale).await,
        Err(PackageError::Malformed),
        "a tombstone blocks the same revision"
    );
}

#[tokio::test]
async fn the_monitor_logs_a_suspension_and_its_reason_only_when_it_changes() {
    let dir = tempfile::tempdir().unwrap();
    let store = std::sync::Arc::new(store(dir.path(), ORG).await);
    deliver(&store, &Spec::new(1)).await.expect("install");
    let clock = std::sync::Arc::new(SampledClock::new("boot-m").unwrap());
    let (log, buffer) = tarantula_agent::log::Logger::memory();
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let monitor = tokio::spawn(run_suspension_monitor(
        std::sync::Arc::clone(&store),
        std::sync::Arc::clone(&clock),
        log,
        Duration::from_millis(10),
        shutdown,
    ));
    let fresh = |seconds: i64| {
        TimeEvidence::authenticated_sample(
            seconds * 1_000,
            seconds * 1_000,
            "boot-m",
            Instant::now(),
        )
    };
    let wait_for = |needle: &'static str| {
        let buffer = std::sync::Arc::clone(&buffer);
        async move {
            for _ in 0..200 {
                if String::from_utf8_lossy(&buffer.lock().unwrap()).contains(needle) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!(
                "never logged {needle}: {}",
                String::from_utf8_lossy(&buffer.lock().unwrap())
            );
        }
    };
    // No trusted time yet: suspended (DEC-036), with the reason.
    wait_for("package_time_unproven").await;
    clock.offer(fresh(NOW));
    wait_for("operations_resumed").await;
    clock.offer(fresh(NOW + 31 * DAY));
    wait_for("package_expired").await;
    // Repeating the same state does not repeat the line.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let text = String::from_utf8_lossy(&buffer.lock().unwrap()).into_owned();
    assert_eq!(text.matches("operations_suspended").count(), 2, "{text}");
    assert_eq!(text.matches("operations_resumed").count(), 1, "{text}");
    stop.send(true).unwrap();
    monitor.await.unwrap();
}

//! 05-T8: the gate of the terminal in the AGENT (steps 1 to 9 of the fixed order). Every refusal sits next to its
//! control (the same scene, the well-formed authorization, is admitted), and every refusal of steps 1 to 9 is proven by
//! a SPY: the test SSH server counts the TCP connections it accepted and there are ZERO (the first socket of the flow
//! is the one of step 10). The SERVER of the test signs with any label, so a body that is intact but signed with the
//! wrong label (the package's, the write authorization's) is refused: the signature is of THIS authorization only.

mod terminal_support;

use std::time::Duration;

use tarantula_agent::{
    log::Logger,
    protocol::{TerminalMode, TerminalOpen, TerminalTransport, server_frame},
    terminal::Limits,
    terminal_gate::{Admitted, Code, TargetPolicy, code},
};
use terminal_support::*;

const WAIT: Duration = Duration::from_secs(8);
/// A port nobody listens on: the tests of the gate alone never dial it.
const PORT: u16 = 4040;

async fn admit(world: &World, policy: TargetPolicy, open: &TerminalOpen) -> Result<Admitted, Code> {
    gate(policy).admit(&world.store, &*world.clock, open).await
}

/// An open for session `n` with the body changed by `change`.
fn changed(
    n: u8,
    change: impl FnOnce(&mut tarantula_agent::protocol::TerminalAuthorizationBody),
) -> TerminalOpen {
    let mut b = body(session_id(n), PORT);
    change(&mut b);
    open_of(session_id(n), sign(&b), 80, 24)
}

fn flipped(
    mut authorization: tarantula_agent::protocol::TerminalAuthorization,
    part: &str,
) -> tarantula_agent::protocol::TerminalAuthorization {
    match part {
        "signature" => authorization.signature[0] ^= 1,
        "body" => authorization.body[2] ^= 1,
        _ => unreachable!(),
    }
    authorization
}

#[tokio::test]
async fn the_control_is_admitted_with_everything_the_server_signed_and_nothing_else() {
    let world = World::new(&PackageSpec::new(None)).await;
    let admitted = admit(
        &world,
        TargetPolicy::lab_loopback(),
        &open(session_id(1), PORT),
    )
    .await
    .expect("the well-formed authorization is admitted");
    assert_eq!(admitted.address.to_string(), format!("127.0.0.1:{PORT}"));
    assert_eq!(admitted.asset_id, ASSET);
    assert_eq!(admitted.credential_id, READ_CREDENTIAL);
    assert_eq!(admitted.idle, Duration::from_secs(600));
    assert_eq!(admitted.max, Duration::from_secs(3600));
    assert_eq!(admitted.session_id, session_id(1));
}

#[tokio::test]
async fn every_step_of_the_gate_refuses_with_its_own_code() {
    let world = World::new(&PackageSpec::new(None)).await;
    let lab = TargetPolicy::lab_loopback;
    let refused = |n: u8, open: TerminalOpen, expected: Code| {
        let world = &world;
        async move {
            assert_eq!(
                admit(world, lab(), &open).await.map(|_| ()),
                Err(expected),
                "case {n}"
            );
        }
    };

    // 2. The signature: one byte of the signature, one byte of the body, the label of the PACKAGE, the label of the
    //    WRITE authorization (intact bodies signed with the wrong label), a key that is not trusted (revoked), and the
    //    absence of the authorization.
    let good = body(session_id(10), PORT);
    refused(
        10,
        open_of(session_id(10), flipped(sign(&good), "signature"), 80, 24),
        code::REFUSED_SIGNATURE,
    )
    .await;
    refused(
        11,
        open_of(session_id(10), flipped(sign(&good), "body"), 80, 24),
        code::REFUSED_SIGNATURE,
    )
    .await;
    refused(
        12,
        open_of(session_id(10), sign_with(&good, 1, PACKAGE_LABEL), 80, 24),
        code::REFUSED_SIGNATURE,
    )
    .await;
    refused(
        13,
        open_of(session_id(10), sign_with(&good, 1, WRITE_LABEL), 80, 24),
        code::REFUSED_SIGNATURE,
    )
    .await;
    refused(
        14,
        open_of(session_id(10), sign_with(&good, 2, TERMINAL_LABEL), 80, 24),
        code::REFUSED_SIGNATURE,
    )
    .await;
    let mut bare = open_of(session_id(10), sign(&good), 80, 24);
    bare.authorization = None;
    refused(15, bare, code::REFUSED_SIGNATURE).await;
    let mut bloated = sign(&good);
    bloated.body.extend(vec![0; 3000]);
    refused(
        16,
        open_of(session_id(10), bloated, 80, 24),
        code::REFUSED_SIGNATURE,
    )
    .await;
    // The control of the same scene: the SAME body, signed the right way, passes (nothing above consumed it).
    assert!(
        admit(&world, lab(), &open_of(session_id(10), sign(&good), 80, 24))
            .await
            .is_ok()
    );

    // 3. The scope: organization, AGENT, session and asset of the body against the frame, this AGENT and the package.
    refused(
        20,
        changed(20, |b| b.organization_id = b"org-x".to_vec()),
        code::REFUSED_SCOPE,
    )
    .await;
    refused(
        21,
        changed(21, |b| b.agent_instance_id = vec![1; 16]),
        code::REFUSED_SCOPE,
    )
    .await;
    let mut other_session = body(session_id(99), PORT);
    other_session.id = vec![7; 16];
    refused(
        22,
        open_of(session_id(22), sign(&other_session), 80, 24),
        code::REFUSED_SCOPE,
    )
    .await;
    let mut foreign_frame = open(session_id(23), PORT);
    foreign_frame.organization_id = b"org-x".to_vec();
    refused(23, foreign_frame, code::REFUSED_SCOPE).await;
    refused(
        24,
        changed(24, |b| b.asset_id = "asset-9".to_owned()),
        code::REFUSED_SCOPE,
    )
    .await;

    // 4. The window, by proven time.
    refused(
        30,
        changed(30, |b| b.valid_until_unix_seconds = NOW),
        code::REFUSED_EXPIRED,
    )
    .await;
    refused(
        31,
        // Beyond the explicit tolerance of the start (60 s, see the test of the clock behind the SERVER).
        changed(31, |b| {
            b.issued_at_unix_seconds = NOW + 61;
            b.not_before_unix_seconds = NOW + 61;
            b.valid_until_unix_seconds = NOW + 121;
        }),
        code::REFUSED_EXPIRED,
    )
    .await;
    refused(
        32,
        changed(32, |b| {
            b.issued_at_unix_seconds = NOW - 61;
            b.not_before_unix_seconds = NOW - 61;
        }),
        code::REFUSED_EXPIRED,
    )
    .await;
    // The boundary is exact: a window of 120 seconds is allowed.
    let edge = changed(33, |b| {
        b.issued_at_unix_seconds = NOW - 60;
        b.not_before_unix_seconds = NOW - 60;
    });
    assert!(
        admit(&world, lab(), &edge).await.is_ok(),
        "120 s is the ceiling, not beyond"
    );
    world.clock.prove(false);
    assert_eq!(
        admit(&world, lab(), &open(session_id(34), PORT))
            .await
            .map(|_| ()),
        Err(code::TIME_UNPROVEN),
        "no proven time: an immediate refusal, a terminal is never deferred"
    );
    world.clock.prove(true);
    world.clock.set(NOW + 61);
    refused(35, open(session_id(35), PORT), code::REFUSED_EXPIRED).await;
    world.clock.set(NOW - 100);
    refused(36, open(session_id(36), PORT), code::REFUSED_EXPIRED).await;
    world.clock.set(NOW);
    assert!(
        admit(&world, lab(), &open(session_id(37), PORT))
            .await
            .is_ok(),
        "the clock back: admitted"
    );

    // 6. The address: not the one of the package.
    refused(
        40,
        changed(40, |b| b.host = "127.0.0.2".to_owned()),
        code::REFUSED_ADDRESS,
    )
    .await;
    refused(
        41,
        changed(41, |b| b.host = "not an address".to_owned()),
        code::REFUSED_ADDRESS,
    )
    .await;
    refused(42, changed(42, |b| b.port = 0), code::REFUSED_ADDRESS).await;
    refused(43, changed(43, |b| b.port = 70_000), code::REFUSED_ADDRESS).await;

    // 7. The transport: SSH only in this delivery; Telnet is not carried, an unspecified one is malformed.
    refused(
        50,
        changed(50, |b| b.transport = TerminalTransport::Telnet as i32),
        code::TRANSPORT_NOT_ALLOWED,
    )
    .await;
    refused(
        51,
        changed(51, |b| b.transport = TerminalTransport::Unspecified as i32),
        code::REFUSED_SCOPE,
    )
    .await;

    // 8. The mode, even with a valid signature, and the credential.
    refused(
        60,
        changed(60, |b| b.mode = TerminalMode::Write as i32),
        code::MODE_UNSUPPORTED,
    )
    .await;
    refused(
        61,
        changed(61, |b| b.mode = TerminalMode::Unspecified as i32),
        code::MODE_UNSUPPORTED,
    )
    .await;
    refused(
        62,
        changed(62, |b| b.credential_id = "cred-other".to_owned()),
        code::REFUSED_CREDENTIAL,
    )
    .await;
    refused(
        63,
        changed(63, |b| b.credential_id = WRITE_CREDENTIAL.to_owned()),
        code::REFUSED_CREDENTIAL,
    )
    .await;
}

#[tokio::test]
async fn a_used_authorization_is_never_used_again_not_even_after_a_restart_or_a_later_refusal() {
    let world = World::new(&PackageSpec::new(None)).await;
    let lab = TargetPolicy::lab_loopback;
    let first = open(session_id(1), PORT);
    assert!(
        admit(&world, lab(), &first).await.is_ok(),
        "control: the first use"
    );
    assert_eq!(
        admit(&world, lab(), &first).await.map(|_| ()),
        Err(code::REFUSED_REPLAY)
    );
    // The restart does not erase the record: the same file opened again still refuses it.
    let restarted = world.reopen().await;
    assert_eq!(
        gate(lab())
            .admit(&restarted, &*world.clock, &first)
            .await
            .map(|_| ()),
        Err(code::REFUSED_REPLAY),
        "the single use survives the restart"
    );
    // The use is consumed at step 5, BEFORE the later steps: a refusal at step 6 burns it too.
    let wrong_host = changed(2, |b| b.host = "127.0.0.9".to_owned());
    assert_eq!(
        admit(&world, lab(), &wrong_host).await.map(|_| ()),
        Err(code::REFUSED_ADDRESS)
    );
    assert_eq!(
        admit(&world, lab(), &wrong_host).await.map(|_| ()),
        Err(code::REFUSED_REPLAY)
    );
    // Another organization's file does not know it (the table is per organization).
    let other = World::new(&PackageSpec::new(None)).await;
    assert!(admit(&other, lab(), &first).await.is_ok());
}

#[tokio::test]
async fn the_deny_list_is_exact_the_neighbours_of_the_metadata_address_are_not_denied_and_the_port_does_not_open_the_deny_list()
 {
    let world = World::new(&PackageSpec::new(None)).await;
    let mut revision = 1;
    let mut n = 0_u8;
    let mut try_address = |address: &'static str, port: u16| {
        n += 1;
        revision += 1;
        let (world, spec_revision, session) = (&world, revision, n);
        async move {
            let mut spec = PackageSpec::new(None);
            spec.management_address = address.to_owned();
            world.install(&spec, spec_revision).await;
            let mut b = body(session_id(session), port);
            b.host = address.to_owned();
            admit(
                world,
                TargetPolicy::production(),
                &open_of(session_id(session), sign(&b), 80, 24),
            )
            .await
            .map(|_| ())
        }
    };
    for denied in [
        "127.0.0.1",
        "169.254.169.254",
        "100.100.100.200",
        "224.0.0.5",
        "0.0.0.0",
        "255.255.255.255",
        "240.0.0.1",
    ] {
        assert_eq!(
            try_address(denied, 22).await,
            Err(code::REFUSED_ADDRESS),
            "{denied}"
        );
    }
    // The controls: the neighbours of 100.100.100.200 inside 100.64.0.0/10, and private ranges, are admitted.
    for allowed in [
        "100.100.100.199",
        "100.100.100.201",
        "100.64.0.1",
        "10.20.30.40",
        "192.168.1.1",
    ] {
        assert_eq!(try_address(allowed, 22).await, Ok(()), "{allowed}");
    }
    // The port is the one signed by the SERVER (the management port of the asset): any valid port is dialled...
    for port in [22, 2222, 23, 8022, 1, 65_535] {
        assert_eq!(
            try_address("10.20.30.40", port).await,
            Ok(()),
            "port {port}"
        );
    }
    // ...but it never opens what the deny list closes, whatever the port.
    for port in [22, 2222] {
        assert_eq!(
            try_address("127.0.0.1", port).await,
            Err(code::REFUSED_ADDRESS),
            "loopback on port {port}"
        );
    }
}

#[tokio::test]
async fn this_very_host_is_not_a_target() {
    let world = World::new(&PackageSpec::new(None)).await;
    // The laboratory policy dials loopback (the control) and the one that also refuses this host does not.
    let plain = open(session_id(1), PORT);
    assert!(
        admit(&world, TargetPolicy::lab_loopback(), &plain)
            .await
            .is_ok()
    );
    assert_eq!(
        admit(
            &world,
            TargetPolicy::lab_loopback().lab_loopback_refusing_own_host(),
            &open(session_id(2), PORT)
        )
        .await
        .map(|_| ()),
        Err(code::REFUSED_ADDRESS)
    );
}

#[tokio::test]
async fn a_read_session_never_uses_a_credential_that_can_write_nor_one_that_expired() {
    // H1, third layer: the same credential in the read list AND in the collection/writing list of the asset.
    let mut both = PackageSpec::new(None);
    both.writing = vec![WRITE_CREDENTIAL, READ_CREDENTIAL];
    let world = World::new(&both).await;
    assert_eq!(
        admit(
            &world,
            TargetPolicy::lab_loopback(),
            &open(session_id(1), PORT)
        )
        .await
        .map(|_| ()),
        Err(code::REFUSED_CREDENTIAL),
        "valid signature, credential also in the writing list"
    );
    // The disjunction is per ORGANIZATION (05-T8, TAG2): the read profile that another asset of the organization uses
    // to collect is refused too (the SERVER keeps it so since 0451). The control is the same scene with another profile.
    let mut elsewhere = PackageSpec::new(None);
    elsewhere.writing_elsewhere = vec![READ_CREDENTIAL];
    let world = World::new(&elsewhere).await;
    assert_eq!(
        admit(
            &world,
            TargetPolicy::lab_loopback(),
            &open(session_id(1), PORT)
        )
        .await
        .map(|_| ()),
        Err(code::REFUSED_CREDENTIAL),
        "the profile collects on another asset of the organization"
    );
    let mut unrelated = PackageSpec::new(None);
    unrelated.writing_elsewhere = vec!["cred-other"];
    let world = World::new(&unrelated).await;
    assert!(
        admit(
            &world,
            TargetPolicy::lab_loopback(),
            &open(session_id(1), PORT)
        )
        .await
        .is_ok(),
        "another profile, listed for another asset, does not matter"
    );
    // The control: the same scene with disjoint lists.
    let disjoint = World::new(&PackageSpec::new(None)).await;
    assert!(
        admit(
            &disjoint,
            TargetPolicy::lab_loopback(),
            &open(session_id(1), PORT)
        )
        .await
        .is_ok()
    );
    // A credential that expired in the package is unavailable; one that expires later is fine.
    let mut expired = PackageSpec::new(None);
    expired.read_expires = NOW - 1;
    let world = World::new(&expired).await;
    assert_eq!(
        admit(
            &world,
            TargetPolicy::lab_loopback(),
            &open(session_id(1), PORT)
        )
        .await
        .map(|_| ()),
        Err(code::CREDENTIAL_UNAVAILABLE)
    );
    let mut later = PackageSpec::new(None);
    later.read_expires = NOW + 1_000;
    let world = World::new(&later).await;
    assert!(
        admit(
            &world,
            TargetPolicy::lab_loopback(),
            &open(session_id(1), PORT)
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn an_empty_an_expired_or_missing_package_opens_nothing() {
    let lab = TargetPolicy::lab_loopback;
    // Suspension of the organization: the SERVER sends an EMPTY package (the declared exception to DEC-071).
    let mut empty = PackageSpec::new(None);
    empty.empty = true;
    let suspended = World::new(&empty).await;
    assert_eq!(
        admit(&suspended, lab(), &open(session_id(1), PORT))
            .await
            .map(|_| ()),
        Err(code::PACKAGE_UNAVAILABLE)
    );
    // No package was ever installed.
    let bare = World::without_package().await;
    assert_eq!(
        admit(&bare, lab(), &open(session_id(1), PORT))
            .await
            .map(|_| ()),
        Err(code::PACKAGE_UNAVAILABLE)
    );
    // The package expired (DEC-026): 40 days later.
    let aged = World::new(&PackageSpec::new(None)).await;
    aged.clock.set(NOW + 40 * 86_400);
    assert_eq!(
        admit(&aged, lab(), &open(session_id(1), PORT))
            .await
            .map(|_| ()),
        Err(code::PACKAGE_UNAVAILABLE)
    );
    // The control: the same file with the clock where it was.
    aged.clock.set(NOW);
    assert!(
        admit(&aged, lab(), &open(session_id(2), PORT))
            .await
            .is_ok()
    );
}

// ---- through the hub: the spy proves ZERO sockets -----------------------------------------------------------

fn close_of(n: u8, reason: &str) -> tarantula_agent::protocol::TerminalClose {
    tarantula_agent::protocol::TerminalClose {
        session_id: session_id(n).to_vec(),
        organization_id: ORG.as_bytes().to_vec(),
        reason: reason.to_owned(),
    }
}

/// Waits until the hub has `live` sessions.
async fn settle(hub: &tarantula_agent::terminal::Hub, live: usize) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while hub.live() != live {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the hub never reached {live} sessions"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn result_of(flow: &mut Flow) -> (bool, String) {
    flow.open_result(WAIT).await.expect("a TerminalOpenResult")
}

#[tokio::test]
async fn every_refusal_before_step_10_opens_zero_sockets_and_the_control_opens_one() {
    let persona = Persona::start(PersonaSpec::default()).await;
    let world = World::new(&PackageSpec::new(Some(&persona))).await;
    let terminal = terminal(&world, fast_limits(), Logger::memory().0);
    let (tx, mut flow) = flow();
    let hub = terminal.hub(tx);
    let port = persona.addr.port();

    let refuse = |n: u8, open: TerminalOpen, expected: &'static str| {
        hub.route(server_frame::Body::TerminalOpen(open));
        (n, expected)
    };
    let cases = vec![
        refuse(
            1,
            open_of(
                session_id(1),
                sign_with(&body(session_id(1), port), 1, PACKAGE_LABEL),
                80,
                24,
            ),
            code::REFUSED_SIGNATURE,
        ),
        refuse(
            2,
            open_of(
                session_id(2),
                sign_with(&body(session_id(2), port), 1, WRITE_LABEL),
                80,
                24,
            ),
            code::REFUSED_SIGNATURE,
        ),
        refuse(
            3,
            {
                let mut b = body(session_id(3), port);
                b.asset_id = "asset-9".into();
                open_of(session_id(3), sign(&b), 80, 24)
            },
            code::REFUSED_SCOPE,
        ),
        refuse(
            4,
            {
                let mut b = body(session_id(4), port);
                b.valid_until_unix_seconds = NOW;
                open_of(session_id(4), sign(&b), 80, 24)
            },
            code::REFUSED_EXPIRED,
        ),
        refuse(
            5,
            {
                let mut b = body(session_id(5), port);
                b.host = "127.0.0.2".into();
                open_of(session_id(5), sign(&b), 80, 24)
            },
            code::REFUSED_ADDRESS,
        ),
        refuse(
            6,
            {
                let mut b = body(session_id(6), port);
                b.mode = TerminalMode::Write as i32;
                open_of(session_id(6), sign(&b), 80, 24)
            },
            code::MODE_UNSUPPORTED,
        ),
        refuse(
            7,
            {
                let mut b = body(session_id(7), port);
                b.credential_id = WRITE_CREDENTIAL.into();
                open_of(session_id(7), sign(&b), 80, 24)
            },
            code::REFUSED_CREDENTIAL,
        ),
        refuse(
            8,
            {
                let mut b = body(session_id(8), port);
                b.transport = TerminalTransport::Telnet as i32;
                open_of(session_id(8), sign(&b), 80, 24)
            },
            code::TRANSPORT_NOT_ALLOWED,
        ),
    ];
    for (n, expected) in cases {
        let (ok, got) = result_of(&mut flow).await;
        assert!(!ok, "case {n}");
        assert_eq!(got, expected, "case {n}");
    }
    assert_eq!(
        persona.accepted(),
        0,
        "no refusal of steps 1 to 9 opened a socket"
    );
    assert_eq!(hub.live(), 0, "nothing was left open");

    // The control: the same scene, the well-formed open, connects (one socket) and the SERVER is told `ok`.
    let opened = open(session_id(9), port);
    hub.route(server_frame::Body::TerminalOpen(opened.clone()));
    assert_eq!(result_of(&mut flow).await, (true, "ok".to_owned()));
    assert_eq!(persona.accepted(), 1);
    // The very same frame again, once the session is gone: refused as a replay and still one socket.
    hub.route(server_frame::Body::TerminalClose(close_of(
        9,
        "user_closed",
    )));
    settle(&hub, 0).await;
    hub.route(server_frame::Body::TerminalOpen(opened));
    assert_eq!(
        result_of(&mut flow).await,
        (false, "refused_replay".to_owned())
    );
    assert_eq!(persona.accepted(), 1);
}

#[tokio::test]
async fn a_write_credential_used_as_a_read_one_never_reaches_the_equipment() {
    let persona = Persona::start(PersonaSpec::default()).await;
    let mut both = PackageSpec::new(Some(&persona));
    both.writing = vec![READ_CREDENTIAL];
    let world = World::new(&both).await;
    let terminal = terminal(&world, fast_limits(), Logger::memory().0);
    let (tx, mut flow) = flow();
    let hub = terminal.hub(tx);
    hub.route(server_frame::Body::TerminalOpen(open(
        session_id(1),
        persona.addr.port(),
    )));
    assert_eq!(
        result_of(&mut flow).await,
        (false, "refused_credential".to_owned())
    );
    assert_eq!((persona.accepted(), persona.passwords()), (0, 0));
}

#[tokio::test]
async fn the_host_key_is_checked_before_any_credential_and_a_changed_key_refuses() {
    // The package approves key B; the equipment presents key A: the connection ends at the key, the password never
    // reaches the persona.
    let persona = Persona::start(PersonaSpec::default()).await;
    let mut pinned_to_b = PackageSpec::new(Some(&persona));
    pinned_to_b.host_key = Some(fingerprint(HOST_KEY_B));
    let world = World::new(&pinned_to_b).await;
    let terminal = terminal(&world, fast_limits(), Logger::memory().0);
    let (tx, mut flow) = flow();
    let hub = terminal.hub(tx);
    hub.route(server_frame::Body::TerminalOpen(open(
        session_id(1),
        persona.addr.port(),
    )));
    assert_eq!(
        result_of(&mut flow).await,
        (false, "host_key_unapproved".to_owned())
    );
    assert_eq!(
        persona.accepted(),
        1,
        "the TCP connection happened: the key is only seen there"
    );
    assert_eq!(
        persona.passwords(),
        0,
        "the persona never received the password"
    );
    assert!(
        !persona
            .events()
            .iter()
            .any(|event| event == "auth_password")
    );

    // No host key at all for the asset: refused the same way (no trust on first use).
    let mut none = PackageSpec::new(Some(&persona));
    none.host_key = None;
    let world = World::new(&none).await;
    let (tx, mut flow2) = self::flow();
    let hub = terminal_support::terminal(&world, fast_limits(), Logger::memory().0).hub(tx);
    hub.route(server_frame::Body::TerminalOpen(open(
        session_id(2),
        persona.addr.port(),
    )));
    assert_eq!(
        result_of(&mut flow2).await,
        (false, "host_key_unapproved".to_owned())
    );
    assert_eq!(persona.passwords(), 0);

    // A key that was approved and then REPLACED by the equipment (the persona now has key B but the package says A).
    let swapped = Persona::start(PersonaSpec {
        host_key: HOST_KEY_B,
        ..PersonaSpec::default()
    })
    .await;
    let world = World::new(&PackageSpec::new(Some(&swapped))).await; // approves key A
    let (tx, mut flow3) = self::flow();
    let hub = terminal_support::terminal(&world, fast_limits(), Logger::memory().0).hub(tx);
    hub.route(server_frame::Body::TerminalOpen(open(
        session_id(3),
        swapped.addr.port(),
    )));
    assert_eq!(
        result_of(&mut flow3).await,
        (false, "host_key_unapproved".to_owned())
    );
    assert_eq!(swapped.passwords(), 0);

    // The control: key A approved and presented: the credential goes out ONCE and the session opens.
    let good = Persona::start(PersonaSpec::default()).await;
    let world = World::new(&PackageSpec::new(Some(&good))).await;
    let (tx, mut flow4) = self::flow();
    let hub = terminal_support::terminal(&world, fast_limits(), Logger::memory().0).hub(tx);
    hub.route(server_frame::Body::TerminalOpen(open(
        session_id(4),
        good.addr.port(),
    )));
    assert_eq!(result_of(&mut flow4).await, (true, "ok".to_owned()));
    assert_eq!(good.passwords(), 1);
}

#[tokio::test]
async fn the_limits_of_sessions_are_enforced_per_agent_and_per_asset() {
    // The numbers of the contract (provisional): 32 per AGENT, 2 per asset.
    let defaults = Limits::default();
    assert_eq!((defaults.max_sessions, defaults.per_asset), (32, 2));

    let persona = Persona::start(PersonaSpec::default()).await;
    let world = World::new(&PackageSpec::new(Some(&persona))).await;
    let terminal = terminal(&world, fast_limits(), Logger::memory().0);
    let (tx, mut flow) = flow();
    let hub = terminal.hub(tx);
    let port = persona.addr.port();
    for n in 1..=2 {
        hub.route(server_frame::Body::TerminalOpen(open(session_id(n), port)));
        assert_eq!(
            result_of(&mut flow).await,
            (true, "ok".to_owned()),
            "session {n}"
        );
    }
    hub.route(server_frame::Body::TerminalOpen(open(session_id(3), port)));
    assert_eq!(
        result_of(&mut flow).await,
        (false, "agent_busy".to_owned()),
        "the third of the asset"
    );
    assert_eq!(persona.accepted(), 2, "the refused one dialled nothing");
    // The control: a place that is freed is taken again.
    hub.route(server_frame::Body::TerminalClose(close_of(
        1,
        "user_closed",
    )));
    settle(&hub, 1).await;
    hub.route(server_frame::Body::TerminalOpen(open(session_id(4), port)));
    assert_eq!(result_of(&mut flow).await, (true, "ok".to_owned()));

    // The limit of the AGENT as a whole (here lowered so the test needs no 32 assets).
    let limits = Limits {
        max_sessions: 2,
        per_asset: 9,
        ..fast_limits()
    };
    let world = World::new(&PackageSpec::new(Some(&persona))).await;
    let (tx, mut flow) = self::flow();
    let hub = terminal_support::terminal(&world, limits, Logger::memory().0).hub(tx);
    for n in 1..=2 {
        hub.route(server_frame::Body::TerminalOpen(open(session_id(n), port)));
        assert!(result_of(&mut flow).await.0);
    }
    hub.route(server_frame::Body::TerminalOpen(open(session_id(3), port)));
    assert_eq!(result_of(&mut flow).await, (false, "agent_busy".to_owned()));
}

#[tokio::test]
async fn a_shared_agent_never_opens_for_the_organization_that_has_no_package() {
    let persona = Persona::start(PersonaSpec::default()).await;
    let world = World::new(&PackageSpec::new(Some(&persona))).await;
    // The second organization of the same AGENT has no package and no vault entry.
    let dir = tempfile::tempdir().unwrap();
    let org_b = std::sync::Arc::new(
        tarantula_agent::spool::OrganizationStore::open(
            dir.path(),
            tarantula_agent::spool::OrganizationId::new("org-b").unwrap(),
            zeroize::Zeroizing::new([5; 32]),
        )
        .await
        .unwrap(),
    );
    let vault = tarantula_agent::vault::LocalVault::open(
        dir.path(),
        tarantula_agent::spool::OrganizationId::new("org-b").unwrap(),
        &zeroize::Zeroizing::new([5; 32]),
    )
    .await
    .unwrap();
    let credentials = std::sync::Arc::new(
        tarantula_agent::vault::CredentialSource::new(
            tarantula_agent::vault::OrganizationVaultPolicy {
                mode: tarantula_agent::vault::VaultMode::LocalOnly,
                expiration: tarantula_agent::vault::ExpirationScope::AffectedOperations,
            },
            Some(vault),
            None,
        )
        .unwrap(),
    );
    let runtime = tarantula_agent::terminal::Terminal::new(
        tarantula_agent::terminal::TerminalConfig {
            gate: gate(TargetPolicy::lab_loopback()),
            limits: fast_limits(),
            standby: Duration::ZERO,
        },
        vec![
            world.org(),
            tarantula_agent::terminal::Org {
                store: org_b,
                credentials,
            },
        ],
        world.clock.clone(),
        Logger::memory().0,
    );
    let (tx, mut flow) = flow();
    let hub = runtime.hub(tx);
    // An authorization of org-term, framed as org-b: the other organization's package does not exist.
    let mut forged = open(session_id(1), persona.addr.port());
    forged.organization_id = b"org-b".to_vec();
    hub.route(server_frame::Body::TerminalOpen(forged));
    assert!(!result_of(&mut flow).await.0);
    // An organization this AGENT does not serve at all.
    let mut stranger = open(session_id(2), persona.addr.port());
    stranger.organization_id = b"org-zzz".to_vec();
    hub.route(server_frame::Body::TerminalOpen(stranger));
    assert_eq!(
        result_of(&mut flow).await,
        (false, "refused_scope".to_owned())
    );
    assert_eq!(persona.accepted(), 0);
    // The control: the organization that has the package opens.
    hub.route(server_frame::Body::TerminalOpen(open(
        session_id(3),
        persona.addr.port(),
    )));
    assert_eq!(result_of(&mut flow).await, (true, "ok".to_owned()));
}

#[tokio::test]
async fn a_clock_that_cannot_tell_which_side_of_the_end_of_the_window_it_is_on_proves_nothing() {
    // The proven interval [NOW+55, NOW+65] straddles `valid_until` (NOW+60): neither valid nor expired is PROVEN, so the
    // answer is `time_unproven`, never a guess (DEC-036). The package (30 days) and the credential are not affected.
    let world = World::new(&PackageSpec::new(None)).await;
    world.clock.set(NOW + 55);
    world.clock.spread(10);
    assert_eq!(
        admit(
            &world,
            TargetPolicy::lab_loopback(),
            &open(session_id(1), PORT)
        )
        .await
        .map(|_| ()),
        Err(code::TIME_UNPROVEN)
    );
    // The control: the same instant with an exact clock is simply valid, and one that is exactly past is expired.
    world.clock.spread(0);
    assert!(
        admit(
            &world,
            TargetPolicy::lab_loopback(),
            &open(session_id(2), PORT)
        )
        .await
        .is_ok()
    );
    world.clock.set(NOW + 60);
    assert_eq!(
        admit(
            &world,
            TargetPolicy::lab_loopback(),
            &open(session_id(3), PORT)
        )
        .await
        .map(|_| ()),
        Err(code::REFUSED_EXPIRED)
    );
}

/// Achado 1 of the laboratory (tolerance widened to 60 s by TOL): the SERVER signs `issued_at = not_before = (its now)` at the `hello`, and the proven time of the AGENT is a
/// sample of the PAST (reused for up to 15 s) that can also be a little behind the clock of the SERVER. The start of the
/// window is therefore judged with the explicit tolerance `NOT_BEFORE_TOLERANCE_SECONDS`, and ONLY the start: the end
/// (`valid_until`) and the proof of the time itself have no tolerance at all.
#[tokio::test]
async fn a_clock_a_little_behind_the_server_opens_the_terminal_but_only_at_the_start_of_the_window()
{
    let world = World::new(&PackageSpec::new(None)).await;
    let lab = TargetPolicy::lab_loopback;
    // The shape the SERVER really signs (migrations/0450_terminal.sql): the window starts the very second of the issue.
    let server_shaped = |n: u8| {
        let mut b = body(session_id(n), PORT);
        b.issued_at_unix_seconds = NOW;
        b.not_before_unix_seconds = NOW;
        b.valid_until_unix_seconds = NOW + 60;
        open_of(session_id(n), sign(&b), 80, 24)
    };
    let tolerance = tarantula_agent::terminal_gate::NOT_BEFORE_TOLERANCE_SECONDS;
    assert_eq!(tolerance, 60, "the documented, short, explicit tolerance");

    // The control: an exact clock at the start of the window is admitted (it was before the change too).
    world.clock.set(NOW);
    assert!(admit(&world, lab(), &server_shaped(1)).await.is_ok());
    // Behind by 1, 5, 59 and exactly 60 s (the edge is inside): admitted.
    for (n, lag) in [(2_u8, 1_i64), (3, 5), (4, tolerance - 1), (5, tolerance)] {
        world.clock.set(NOW - lag);
        assert!(
            admit(&world, lab(), &server_shaped(n)).await.is_ok(),
            "{lag} s behind must open"
        );
    }
    // A sample that is itself up to 15 s old and widened by the reuse (the real shape of the proven interval).
    world.clock.set(NOW - 17);
    world.clock.spread(15);
    assert!(admit(&world, lab(), &server_shaped(6)).await.is_ok());
    world.clock.spread(0);
    // The real worst case (Senior review): a cached NTS sample about 25 s old keeps its `earliest` while the clock of
    // the database is about 20 s ahead of the NTS one, so the proven interval sits 45 s behind `not_before` and is
    // widened by the age of the sample.
    world.clock.set(NOW - 45);
    world.clock.spread(25);
    assert!(
        admit(&world, lab(), &server_shaped(14)).await.is_ok(),
        "a 25 s old sample with a database clock 20 s ahead must open"
    );
    world.clock.spread(0);
    // 61 s behind: the start is still ahead for certain: refused (the closed code of the window, not a new one).
    world.clock.set(NOW - tolerance - 1);
    assert_eq!(
        admit(&world, lab(), &server_shaped(7)).await.map(|_| ()),
        Err(code::REFUSED_EXPIRED)
    );
    // An interval that straddles the tolerated start proves nothing: `time_unproven`.
    world.clock.set(NOW - tolerance - 5);
    world.clock.spread(10);
    assert_eq!(
        admit(&world, lab(), &server_shaped(8)).await.map(|_| ()),
        Err(code::TIME_UNPROVEN)
    );
    world.clock.spread(0);
    // No proven time: refused whatever the tolerance (DEC-036 still asks for a trusted reference).
    world.clock.set(NOW - 1);
    world.clock.prove(false);
    assert_eq!(
        admit(&world, lab(), &server_shaped(9)).await.map(|_| ()),
        Err(code::TIME_UNPROVEN)
    );
    world.clock.prove(true);
    // The END has no tolerance: the last second is valid, the first second without validity is expired, and a clock
    // inside the tolerance of the END is still expired.
    world.clock.set(NOW + 59);
    assert!(admit(&world, lab(), &server_shaped(10)).await.is_ok());
    for (n, ahead) in [(11_u8, 60_i64), (12, 61), (13, 60 + tolerance - 1)] {
        world.clock.set(NOW + ahead);
        assert_eq!(
            admit(&world, lab(), &server_shaped(n)).await.map(|_| ()),
            Err(code::REFUSED_EXPIRED),
            "{ahead} s: expired, no tolerance"
        );
    }
}

#[tokio::test]
async fn a_package_above_the_ceiling_of_read_credentials_is_unavailable_and_at_the_ceiling_it_is_not()
 {
    // The ceiling of `check_ond05_sections` (the references of collection: 2 per asset of 5 000). The SERVER keeps what
    // does not fit out of the package (never above it); the AGENT does not trust the other side and treats a package that
    // got here with more as unavailable. At the value and one above.
    let lab = TargetPolicy::lab_loopback;
    let ceiling = tarantula_contracts::operation_package::MAX_TERMINAL_READ_CREDENTIALS;
    let mut at_ceiling = PackageSpec::new(None);
    at_ceiling.reading = vec![READ_CREDENTIAL; ceiling];
    let world = World::new(&at_ceiling).await;
    assert!(
        admit(&world, lab(), &open(session_id(1), PORT))
            .await
            .is_ok()
    );
    let mut above = PackageSpec::new(None);
    above.reading = vec![READ_CREDENTIAL; ceiling + 1];
    let world = World::new(&above).await;
    assert_eq!(
        admit(&world, lab(), &open(session_id(1), PORT))
            .await
            .map(|_| ()),
        Err(code::PACKAGE_UNAVAILABLE)
    );
}

#[tokio::test]
async fn a_session_that_the_limits_refuse_never_asks_the_vault_for_the_credential() {
    // 05-T8 (TAG2): the limits (step 9) come BEFORE the vault. The second credential of the package has no copy in the
    // vault, so asking the vault for it would answer `credential_unavailable`: the answer `agent_busy` proves the vault
    // was not asked. The control (the place freed) is the same open and DOES ask it.
    let persona = Persona::start(PersonaSpec::default()).await;
    let mut spec = PackageSpec::new(Some(&persona));
    spec.reading = vec![READ_CREDENTIAL, "cred-read-2"];
    let world = World::new(&spec).await;
    let limits = Limits {
        per_asset: 1,
        ..fast_limits()
    };
    let terminal = terminal(&world, limits, Logger::memory().0);
    let (tx, mut flow) = flow();
    let hub = terminal.hub(tx);
    let port = persona.addr.port();
    let without_a_copy = |n: u8| {
        let mut b = body(session_id(n), port);
        b.credential_id = "cred-read-2".into();
        open_of(session_id(n), sign(&b), 80, 24)
    };
    hub.route(server_frame::Body::TerminalOpen(open(session_id(1), port)));
    assert_eq!(result_of(&mut flow).await, (true, "ok".to_owned()));
    hub.route(server_frame::Body::TerminalOpen(without_a_copy(2)));
    assert_eq!(
        result_of(&mut flow).await,
        (false, "agent_busy".to_owned()),
        "the limit answered before the vault was asked"
    );
    hub.route(server_frame::Body::TerminalClose(close_of(
        1,
        "user_closed",
    )));
    settle(&hub, 0).await;
    hub.route(server_frame::Body::TerminalOpen(without_a_copy(3)));
    assert_eq!(
        result_of(&mut flow).await,
        (false, "credential_unavailable".to_owned()),
        "control: with a free place the vault IS asked, and it has no copy"
    );
}

#[tokio::test]
async fn the_end_of_the_flow_stops_an_opening_session_before_it_dials_and_before_it_says_ok() {
    // (a) The flow ends right after the open arrived: the session never dials (no socket, no credential).
    let persona = Persona::start(PersonaSpec::default()).await;
    let world = World::new(&PackageSpec::new(Some(&persona))).await;
    let terminal = terminal(&world, fast_limits(), Logger::memory().0);
    let (tx, mut flow) = flow();
    let hub = terminal.hub(tx);
    let port = persona.addr.port();
    hub.route(server_frame::Body::TerminalOpen(open(session_id(1), port)));
    hub.close_all();
    assert_eq!(
        result_of(&mut flow).await,
        (false, "shutdown".to_owned()),
        "the flow ended: nothing is opened"
    );
    assert_eq!((persona.accepted(), persona.passwords()), (0, 0));
    assert_eq!(hub.live(), 0);
    // The control: the same open on a flow that did not end connects and sends the credential once.
    let (tx, mut live_flow) = self::flow();
    let alive = terminal_support::terminal(&world, fast_limits(), Logger::memory().0).hub(tx);
    alive.route(server_frame::Body::TerminalOpen(open(session_id(2), port)));
    assert_eq!(result_of(&mut live_flow).await, (true, "ok".to_owned()));
    assert_eq!((persona.accepted(), persona.passwords()), (1, 1));

    // (b) The flow ends while the equipment is still answering the credential: the connection is dropped and the SERVER
    // is never told `ok` (a refusal `shutdown` is the only answer of that session).
    let slow = Persona::start(PersonaSpec {
        auth_delay: Duration::from_secs(3),
        ..PersonaSpec::default()
    })
    .await;
    let world = World::new(&PackageSpec::new(Some(&slow))).await;
    let (tx, mut flow) = self::flow();
    let hub = terminal_support::terminal(&world, fast_limits(), Logger::memory().0).hub(tx);
    hub.route(server_frame::Body::TerminalOpen(open(
        session_id(3),
        slow.addr.port(),
    )));
    let deadline = tokio::time::Instant::now() + WAIT;
    while slow.passwords() == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the credential never went out"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    hub.close_all();
    assert_eq!(
        result_of(&mut flow).await,
        (false, "shutdown".to_owned()),
        "never `ok` after the end of the flow"
    );
    assert!(flow.next(Duration::from_millis(300)).await.is_none());
    settle(&hub, 0).await;
}

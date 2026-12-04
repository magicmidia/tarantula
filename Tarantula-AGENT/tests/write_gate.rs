//! 04-T6/04-T7: o portao de toda escrita no AGENT, sem rede e sem banco. Um "SERVER" de teste assina
//! `WriteAuthorization` com Ed25519 (`ring`) e os bytes canonicos de `tarantula-contracts`; o AGENT
//! verifica e decide de verdade. Cada recusa tem o controle positivo no mesmo cenario (a autorizacao
//! certa passa) e cada adiamento prova que NAO e recusa: a autorizacao nao ganha prazo e nao e gasta.

mod change_support;
mod collector_support;

use change_support::{AGENT, AuthSpec, NOW, public, trusted};
use prost::Message;
use tarantula_agent::{
    package::Suspension,
    trusted_time::TrustedTime,
    write_gate::{Authorization, Decision, Facts, PackageState, WriteVerifier, decide},
};
use tarantula_contracts::write_authorization::{
    MAX_WRITE_AUTH_SECONDS, WriteAuthorizationEnvelope,
};
use tarantula_device_model::model::TransportKind;

const ORG: &str = "org-a";
const ASSET: &str = "asset-1";
const CHANGE: &str = "change-1";
const MODEL: [u8; 32] = [7; 32];
const DIGEST: [u8; 32] = [8; 32];

fn verifier() -> WriteVerifier {
    WriteVerifier::with_keys(&[public(1)], AGENT).expect("verifier")
}

fn spec() -> AuthSpec {
    let mut spec = AuthSpec::new(ORG, ASSET, CHANGE);
    spec.model = MODEL;
    spec.digest = DIGEST;
    spec.base = [9; 32];
    spec
}

fn verified(spec: &AuthSpec) -> Authorization {
    verifier()
        .verify(&spec.sign())
        .expect("a valid authorization")
}

fn code(spec: &AuthSpec) -> &'static str {
    verifier()
        .verify(&spec.sign())
        .expect_err("must be refused")
}

struct Case {
    organization: &'static str,
    asset: &'static str,
    change: &'static str,
    attempt: u32,
    model: [u8; 32],
    digest: [u8; 32],
    transport: TransportKind,
    package: PackageState,
    used: bool,
    session: bool,
    time: Option<TrustedTime>,
    paused: bool,
}

impl Case {
    fn ok() -> Self {
        Self {
            organization: ORG,
            asset: ASSET,
            change: CHANGE,
            attempt: 1,
            model: MODEL,
            digest: DIGEST,
            transport: TransportKind::Ssh,
            package: PackageState::Assigned {
                telnet_organization_enabled: false,
                telnet_asset_enabled: false,
            },
            used: false,
            session: true,
            time: Some(trusted(NOW, NOW)),
            paused: false,
        }
    }

    fn decide(&self, authorization: &Authorization) -> Decision {
        decide(
            authorization,
            &Facts {
                organization_id: self.organization,
                asset_id: self.asset,
                change_id: self.change,
                attempt: self.attempt,
                model_sha256: &self.model,
                action_digest: &self.digest,
                transport: self.transport,
                package: self.package,
                already_used: self.used,
                session: self.session,
                time: self.time,
                storage_paused: self.paused,
            },
        )
    }
}

// ---- a assinatura e a forma ---------------------------------------------------------------------

#[test]
fn a_valid_signed_authorization_is_read_and_everything_below_refuses_with_its_positive_control() {
    let authorization = verified(&spec());
    assert_eq!(authorization.id(), [0x11; 16]);
    assert_eq!(authorization.expected_base(), [9; 32]);
    assert_eq!(Case::ok().decide(&authorization), Decision::Go);
}

#[test]
fn a_package_signature_is_not_a_write_authorization_even_over_a_valid_body() {
    // O corpo e integro e valido; so o ROTULO de dominio e o do pacote. Um corpo qualquer falharia na
    // decodificacao e esconderia a mutacao do rotulo.
    let spec = spec();
    assert!(verifier().verify(&spec.sign()).is_ok(), "controle positivo");
    assert_eq!(
        verifier()
            .verify(&spec.sign_with_package_label())
            .unwrap_err(),
        "not_authorized"
    );
}

#[test]
fn a_body_altered_by_one_byte_or_an_unknown_key_never_verifies() {
    let spec = spec();
    let mut envelope = WriteAuthorizationEnvelope::decode(spec.sign().as_slice()).unwrap();
    let signed = envelope.clone();
    envelope.body[3] ^= 1;
    assert_eq!(
        verifier().verify(&envelope.encode_to_vec()).unwrap_err(),
        "not_authorized"
    );
    assert!(
        verifier().verify(&signed.encode_to_vec()).is_ok(),
        "controle positivo"
    );
    // outra chave do SERVER (nao configurada): o `key_id` so escolhe, quem valida e a assinatura
    let mut other = spec.clone();
    other.seed = 2;
    assert_eq!(code(&other), "not_authorized");
    // o `key_id` de uma chave configurada com a assinatura de outra
    let mut swapped = signed;
    swapped.signature = WriteAuthorizationEnvelope::decode(other.sign().as_slice())
        .unwrap()
        .signature;
    assert_eq!(
        verifier().verify(&swapped.encode_to_vec()).unwrap_err(),
        "not_authorized"
    );
}

#[test]
fn garbage_truncated_and_oversized_envelopes_are_refused_before_any_field_is_read() {
    let good = spec().sign();
    assert!(verifier().verify(&good).is_ok());
    for bad in [
        Vec::new(),
        good[..good.len() / 2].to_vec(),
        vec![0xff; 64],
        vec![0; 9 * 1024],
    ] {
        assert_eq!(verifier().verify(&bad).unwrap_err(), "not_authorized");
    }
}

#[test]
fn an_authorization_for_another_agent_or_above_the_installation_ceiling_does_not_run() {
    let mut other_agent = spec();
    other_agent.agent = [0xb2; 16];
    assert_eq!(code(&other_agent), "scope");
    // Acima do teto de instalacao (DEC-035), com assinatura valida: o AGENT recusa por conta propria.
    let mut long = spec();
    long.valid_until = long.issued_at + MAX_WRITE_AUTH_SECONDS + 1;
    assert_eq!(code(&long), "not_authorized");
    let mut at_ceiling = spec();
    at_ceiling.valid_until = at_ceiling.issued_at + MAX_WRITE_AUTH_SECONDS;
    assert!(
        verifier().verify(&at_ceiling.sign()).is_ok(),
        "no teto passa"
    );
    // intervalo vazio ou invertido
    let mut empty = spec();
    empty.valid_until = empty.issued_at;
    assert_eq!(code(&empty), "not_authorized");
    let mut inverted = spec();
    inverted.not_before = inverted.valid_until;
    assert_eq!(code(&inverted), "not_authorized");
}

/// Revisao L1: a janela nao abre antes de a autorizacao ser emitida (um `not_before` anterior a `issued_at` e um
/// corpo que o SERVER nao produz: nao e confiavel). Com `not_before == issued_at` (o caso normal) e depois dele passa.
#[test]
fn the_window_never_opens_before_the_authorization_was_issued() {
    let mut early = spec();
    early.not_before = early.issued_at - 1;
    assert_eq!(code(&early), "not_authorized");
    let mut same = spec();
    same.not_before = same.issued_at;
    assert!(verifier().verify(&same.sign()).is_ok(), "controle positivo");
    let mut later = spec();
    later.not_before = later.issued_at + 60;
    assert!(
        verifier().verify(&later.sign()).is_ok(),
        "uma janela que abre depois e valida"
    );
}

#[test]
fn only_a_delivered_change_may_trigger_a_write_and_the_vocabulary_is_closed() {
    let mut reserved = spec();
    reserved.trigger = "rule_violation".to_owned();
    assert_eq!(code(&reserved), "not_authorized");
    let mut transport = spec();
    transport.transport = "rest".to_owned();
    assert_eq!(code(&transport), "not_authorized");
    assert!(
        verifier().verify(&spec().sign()).is_ok(),
        "controle positivo"
    );
}

#[test]
fn the_verifier_takes_one_or_two_keys_and_a_rotated_key_is_accepted() {
    assert!(WriteVerifier::with_keys(&[], AGENT).is_none());
    assert!(WriteVerifier::with_keys(&[public(1), public(2), public(3)], AGENT).is_none());
    let rotating = WriteVerifier::with_keys(&[public(1), public(2)], AGENT).unwrap();
    let mut next = spec();
    next.seed = 2;
    assert!(rotating.verify(&next.sign()).is_ok());
    assert!(rotating.verify(&spec().sign()).is_ok());
}

// ---- a decisao ----------------------------------------------------------------------------------

#[test]
fn scope_is_this_organization_asset_change_and_attempt() {
    let authorization = verified(&spec());
    assert_eq!(Case::ok().decide(&authorization), Decision::Go);
    for case in [
        Case {
            organization: "org-b",
            ..Case::ok()
        },
        Case {
            asset: "asset-2",
            ..Case::ok()
        },
        Case {
            change: "change-2",
            ..Case::ok()
        },
        Case {
            attempt: 2,
            ..Case::ok()
        },
    ] {
        assert_eq!(case.decide(&authorization), Decision::Refuse("scope"));
    }
}

#[test]
fn model_and_commands_are_exactly_what_the_server_signed() {
    let authorization = verified(&spec());
    assert_eq!(
        Case {
            model: [1; 32],
            ..Case::ok()
        }
        .decide(&authorization),
        Decision::Refuse("model_mismatch")
    );
    assert_eq!(
        Case {
            digest: [1; 32],
            ..Case::ok()
        }
        .decide(&authorization),
        Decision::Refuse("digest_mismatch")
    );
    assert_eq!(Case::ok().decide(&authorization), Decision::Go);
}

#[test]
fn an_authorization_is_spent_once() {
    let authorization = verified(&spec());
    assert_eq!(
        Case {
            used: true,
            ..Case::ok()
        }
        .decide(&authorization),
        Decision::Refuse("replay")
    );
    assert_eq!(Case::ok().decide(&authorization), Decision::Go);
}

#[test]
fn telnet_needs_both_switches_in_the_package_and_in_the_authorization() {
    let mut both = spec();
    both.transport = "telnet".to_owned();
    both.telnet_org = true;
    both.telnet_asset = true;
    let package = |org, asset| PackageState::Assigned {
        telnet_organization_enabled: org,
        telnet_asset_enabled: asset,
    };
    let telnet = |package| Case {
        transport: TransportKind::Telnet,
        package,
        ..Case::ok()
    };
    // controle positivo: as quatro chaves ligadas
    assert_eq!(
        telnet(package(true, true)).decide(&verified(&both)),
        Decision::Go
    );
    // uma so chave do pacote, ou do ativo, ou da autorizacao: recusa
    for (org, asset) in [(true, false), (false, true), (false, false)] {
        assert_eq!(
            telnet(package(org, asset)).decide(&verified(&both)),
            Decision::Refuse("telnet_not_enabled"),
            "pacote {org}/{asset}"
        );
    }
    for (org, asset) in [(true, false), (false, true), (false, false)] {
        let mut signed = both.clone();
        signed.telnet_org = org;
        signed.telnet_asset = asset;
        assert_eq!(
            telnet(package(true, true)).decide(&verified(&signed)),
            Decision::Refuse("telnet_not_enabled"),
            "autorizacao {org}/{asset}"
        );
    }
    // a autorizacao de SSH nao vale para Telnet e vice-versa
    assert_eq!(
        telnet(package(true, true)).decide(&verified(&spec())),
        Decision::Refuse("scope")
    );
    // SSH nao exige as chaves do Telnet
    assert_eq!(Case::ok().decide(&verified(&spec())), Decision::Go);
}

#[test]
fn offline_writing_is_blocked_unless_the_authorization_allows_it() {
    let offline = Case {
        session: false,
        ..Case::ok()
    };
    assert_eq!(
        offline.decide(&verified(&spec())),
        Decision::Refuse("offline_not_allowed")
    );
    let mut allowed = spec();
    allowed.offline_ok = true;
    assert_eq!(offline.decide(&verified(&allowed)), Decision::Go);
    // com sessao nao precisa de offline_ok
    assert_eq!(Case::ok().decide(&verified(&spec())), Decision::Go);
}

#[test]
fn the_package_decides_assignment_and_expiry_and_an_unproven_time_defers() {
    let authorization = verified(&spec());
    for (package, expected) in [
        (PackageState::Missing, Decision::Refuse("scope")),
        (
            PackageState::Suspended(Suspension::NotAssigned),
            Decision::Refuse("scope"),
        ),
        (
            PackageState::Suspended(Suspension::PackageExpired),
            Decision::Refuse("organization_expired"),
        ),
        (
            PackageState::Suspended(Suspension::OrganizationSuspended),
            Decision::Refuse("organization_expired"),
        ),
        (
            PackageState::Suspended(Suspension::CredentialExpired),
            Decision::Refuse("credential_unavailable"),
        ),
        (
            PackageState::Suspended(Suspension::PackageUnreadable),
            Decision::Refuse("not_authorized"),
        ),
        (
            PackageState::Suspended(Suspension::TimeUnproven),
            Decision::Defer("time_untrusted"),
        ),
    ] {
        assert_eq!(
            Case {
                package,
                ..Case::ok()
            }
            .decide(&authorization),
            expected
        );
    }
    assert_eq!(Case::ok().decide(&authorization), Decision::Go);
}

/// 04-T6/T7 (DEC-070/071/020): the organization suspended by the SERVER executes NO write, `offline_ok` included, with or
/// without a session; it WAITS (the job is not ended) and the original validity keeps limiting it. Controls: the same
/// authorization with the package assigning the asset runs (reactivation), and the expired one is refused.
#[test]
fn an_organization_suspended_by_the_server_defers_every_write_and_the_validity_still_limits_it() {
    let mut allowed = spec();
    allowed.offline_ok = true;
    allowed.not_before = NOW - 10;
    allowed.valid_until = NOW + 100;
    let authorization = verified(&allowed);
    let suspended = |session, time| Case {
        session,
        time: Some(time),
        package: PackageState::Suspended(Suspension::OrganizationSuspendedByServer),
        ..Case::ok()
    };
    for session in [false, true] {
        // Reactivated (an active package assigning the asset), inside the validity: runs.
        let ok = Case {
            session,
            ..Case::ok()
        };
        assert_eq!(
            ok.decide(&authorization),
            Decision::Go,
            "controle, session={session}"
        );
        // Suspended, inside the validity: waits, with the reason.
        assert_eq!(
            suspended(session, trusted(NOW, NOW)).decide(&authorization),
            Decision::Defer("organization_suspended"),
            "session={session}"
        );
        // Suspended and the validity ended: refused as expired, never kept forever.
        assert_eq!(
            suspended(session, trusted(NOW + 100, NOW + 100)).decide(&authorization),
            Decision::Refuse("expired"),
            "session={session}"
        );
    }
    // The time that cannot be proven keeps waiting (it never refuses and never lengthens the validity).
    let unproven = Case {
        time: None,
        package: PackageState::Suspended(Suspension::OrganizationSuspendedByServer),
        ..Case::ok()
    };
    assert_eq!(
        unproven.decide(&authorization),
        Decision::Defer("organization_suspended")
    );
}

#[test]
fn an_expired_authorization_is_refused_and_one_inside_its_window_runs() {
    let mut window = spec();
    window.not_before = NOW - 10;
    window.valid_until = NOW + 100;
    let authorization = verified(&window);
    let at = |earliest, latest| Case {
        time: Some(trusted(earliest, latest)),
        ..Case::ok()
    };
    // dentro da janela: controle positivo
    assert_eq!(at(NOW, NOW).decide(&authorization), Decision::Go);
    // `valid_until` e o primeiro segundo SEM validade
    assert_eq!(
        at(NOW + 100, NOW + 100).decide(&authorization),
        Decision::Refuse("expired")
    );
    assert_eq!(
        at(NOW + 5_000, NOW + 5_000).decide(&authorization),
        Decision::Refuse("expired")
    );
    assert_eq!(at(NOW + 99, NOW + 99).decide(&authorization), Decision::Go);
}

#[test]
fn an_unproven_clock_defers_and_never_refuses_nor_lengthens_the_window() {
    let mut window = spec();
    window.valid_until = NOW + 100;
    let authorization = verified(&window);
    // sem relogio comprovado: adia (nao e recusa, nao gasta a autorizacao, nao vale "provavelmente")
    let untrusted = Case {
        time: None,
        ..Case::ok()
    };
    assert_eq!(
        untrusted.decide(&authorization),
        Decision::Defer("time_untrusted")
    );
    // intervalo de incerteza que atravessa `valid_until`: tambem adia
    let straddling = Case {
        time: Some(trusted(NOW + 99, NOW + 101)),
        ..Case::ok()
    };
    assert_eq!(
        straddling.decide(&authorization),
        Decision::Defer("time_untrusted")
    );
    // A mesma autorizacao, quando a prova volta: dentro do prazo executa (controle positivo) ...
    assert_eq!(
        Case {
            time: Some(trusted(NOW + 10, NOW + 10)),
            ..Case::ok()
        }
        .decide(&authorization),
        Decision::Go
    );
    // ... e DEPOIS do prazo a recusa e `expired`: a espera nao ganhou tempo.
    assert_eq!(
        Case {
            time: Some(trusted(NOW + 500, NOW + 500)),
            ..Case::ok()
        }
        .decide(&authorization),
        Decision::Refuse("expired")
    );
}

#[test]
fn an_authorization_that_has_not_started_waits() {
    let mut future = spec();
    future.not_before = NOW + 300;
    future.valid_until = NOW + 900;
    let authorization = verified(&future);
    assert_eq!(
        Case::ok().decide(&authorization),
        Decision::Defer("not_yet_valid")
    );
    assert_eq!(
        Case {
            time: Some(trusted(NOW + 300, NOW + 300)),
            ..Case::ok()
        }
        .decide(&authorization),
        Decision::Go
    );
}

#[test]
fn a_paused_disk_refuses_with_storage_full_and_a_freed_one_runs() {
    // 03-T5c: a paused volume is a TERMINAL refusal the SERVER sees (it was a silent deferral before).
    let authorization = verified(&spec());
    assert_eq!(
        Case {
            paused: true,
            ..Case::ok()
        }
        .decide(&authorization),
        Decision::Refuse("storage_full")
    );
    assert_eq!(Case::ok().decide(&authorization), Decision::Go);
    // Uma recusa terminal vem antes do adiamento: disco pausado nao esconde um escopo errado.
    assert_eq!(
        Case {
            paused: true,
            asset: "asset-2",
            ..Case::ok()
        }
        .decide(&authorization),
        Decision::Refuse("scope")
    );
}

/// 03-T5c: o disco pausado e julgado DEPOIS do tempo (passo 8 depois do 7): tempo nao comprovado adia, vencida recusa
/// `expired` e janela futura adia, mesmo com o disco pausado; cada uma com o controle positivo (disco livre, mesmo caso).
#[test]
fn a_paused_disk_is_judged_after_the_time_and_never_hides_it() {
    let authorization = verified(&spec());
    let mut future = spec();
    future.not_before = NOW + 300;
    future.valid_until = NOW + 900;
    let not_yet = verified(&future);
    let cases: [(&str, Case, &Authorization, Decision, Decision); 3] = [
        (
            "time not proven",
            Case {
                time: None,
                ..Case::ok()
            },
            &authorization,
            Decision::Defer("time_untrusted"),
            Decision::Defer("time_untrusted"),
        ),
        (
            "expired",
            Case {
                time: Some(trusted(NOW + 5_000, NOW + 5_000)),
                ..Case::ok()
            },
            &authorization,
            Decision::Refuse("expired"),
            Decision::Refuse("expired"),
        ),
        (
            "not yet valid",
            Case::ok(),
            &not_yet,
            Decision::Defer("not_yet_valid"),
            Decision::Defer("not_yet_valid"),
        ),
    ];
    for (label, case, authorization, free, paused) in cases {
        assert_eq!(case.decide(authorization), free, "{label}: disk free");
        assert_eq!(
            Case {
                paused: true,
                ..case
            }
            .decide(authorization),
            paused,
            "{label}: disk paused"
        );
    }
}

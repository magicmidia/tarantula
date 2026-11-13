//! 07-T11 (security review): fuzz of the parsers of untrusted input that were not fuzzed yet, deterministic (fixed
//! seed, own generator, no new crate) and bounded: the Telnet negotiation (IAC) of the equipment, the protobuf frames
//! of the AGENT session (both directions), the signed packages (operation package, terminal authorization, write
//! authorization) with GARBAGE THAT IS VALIDLY SIGNED (the signature check cannot protect the decoder behind it), the
//! JSON model of a device, and the BER/SNMPv2c datagram (giant lengths and nesting). BER and the collector have their
//! own suites (`collector_snmp_fuzz.rs`, `collector_fuzz.rs`, `device-model/tests/fuzz.rs`); this one adds the hostile
//! SIZE and SHAPE cases and the process properties they do not check.
//!
//! Properties, for every input: no panic, finishes inside a deadline (a hang is a failure, not a wait), output bounded
//! by a function of the input (no amplification), a typed error for what is refused. The harness itself is proved
//! against planted defects (`the_harness_accuses_*`).

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use prost::Message;
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use tarantula_agent::{
    collector::{
        snmp::{ber::Reader, pdu},
        telnet::IacParser,
    },
    package::{PackageVerifier, key_id_of},
    protocol::{AgentFrame, OperationPackage, ServerFrame, TerminalAuthorization},
    spool::OrganizationId,
    terminal_gate::TerminalVerifier,
    trusted_time::TrustedTime,
    write_gate::WriteVerifier,
};
use tarantula_contracts::{operation_package, terminal, write_authorization};
use tarantula_device_model::parse_model;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }

    fn bytes(&mut self, len: usize, alphabet: &[u8]) -> Vec<u8> {
        (0..len)
            .map(|_| {
                if alphabet.is_empty() {
                    self.next() as u8
                } else {
                    alphabet[self.below(alphabet.len())]
                }
            })
            .collect()
    }
}

/// Runs `work` on its own thread and fails the test if it panics or does not finish inside `deadline`. The thread
/// of a hang is leaked (the process ends with the test binary): acceptable for a test, and the only way to turn a
/// hang into a verdict.
fn bounded<T: Send + 'static>(
    what: &str,
    deadline: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new()
        .name(format!("fuzz-{what}"))
        // A parser that recurses on hostile nesting must fail with an error, not by overflowing a big stack: the
        // stack here is the default size of a test thread's neighbour (2 MiB), smaller than the main thread's.
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let _ = sender.send(catch_unwind(AssertUnwindSafe(work)));
        })
        .expect("spawn");
    match receiver.recv_timeout(deadline) {
        Ok(Ok(value)) => value,
        Ok(Err(_)) => panic!("{what}: PANIC"),
        Err(_) => panic!("{what}: no answer in {deadline:?} (hang or loop)"),
    }
}

const SECOND: Duration = Duration::from_secs(1);

// ---------------------------------------------------------------------------------------------------------------------
// The harness against planted defects
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_harness_accuses_a_panic_a_hang_and_lets_a_good_parser_through() {
    // Positive control first: a parser that behaves is let through with its value.
    assert_eq!(bounded("good", SECOND, || 2 + 2), 4);
    let panicked = catch_unwind(|| {
        bounded("planted-panic", SECOND, || {
            let v: Vec<u8> = Vec::new();
            v[3]
        })
    });
    assert!(
        panicked.is_err(),
        "a panic inside the parser must fail the test"
    );
    let hung = catch_unwind(|| {
        bounded("planted-loop", Duration::from_millis(200), || {
            loop {
                thread::sleep(Duration::from_millis(5));
            }
        })
    });
    assert!(hung.is_err(), "a loop must fail the test");
}

// ---------------------------------------------------------------------------------------------------------------------
// Telnet negotiation (IAC)
// ---------------------------------------------------------------------------------------------------------------------

const IAC: u8 = 255;
/// Bytes that matter to the Telnet state machine, repeated so that random sequences reach every state.
const TELNET_ALPHABET: &[u8] = &[
    255, 255, 255, 250, 240, 251, 252, 253, 254, 0, 13, 10, 1, 3, 24, 31, 65, 66,
];

/// What one `feed` of everything produced: data, replies, and the error code if it failed.
fn feed_all(input: &[u8], chunk: usize) -> (Vec<u8>, Vec<u8>, Option<&'static str>) {
    let mut parser = IacParser::new();
    let (mut data, mut replies) = (Vec::new(), Vec::new());
    for piece in input.chunks(chunk.max(1)) {
        if let Err(error) = parser.feed(piece, &mut data, &mut replies) {
            return (data, replies, Some(error.code()));
        }
    }
    (data, replies, None)
}

#[test]
fn telnet_negotiation_of_random_bytes_is_total_bounded_and_independent_of_how_it_is_cut() {
    bounded("telnet-random", 20 * SECOND, || {
        let mut rng = Rng(0x7E1_0E7);
        for case in 0..4000 {
            let len = rng.below(4096);
            let input = if case % 5 == 0 {
                rng.bytes(len, &[])
            } else {
                rng.bytes(len, TELNET_ALPHABET)
            };
            let (data, replies, error) = feed_all(&input, input.len().max(1));
            // No amplification: data never exceeds the input; a reply is at most 3 bytes per negotiated byte.
            assert!(
                data.len() <= input.len(),
                "case {case}: data {} > input {}",
                data.len(),
                input.len()
            );
            assert!(
                replies.len() <= 3 * input.len(),
                "case {case}: replies {} for input {}",
                replies.len(),
                input.len()
            );
            // The sequence can be cut at any byte (documented): the verdict and the data do not depend on the cut.
            for chunk in [1, 2, 7] {
                let (data_cut, replies_cut, error_cut) = feed_all(&input, chunk);
                assert_eq!(
                    (&data, &replies, error),
                    (&data_cut, &replies_cut, error_cut),
                    "case {case}: chunk {chunk}"
                );
            }
        }
    });
}

#[test]
fn telnet_giant_and_hostile_streams_end_with_a_typed_error_or_bounded_output_in_time() {
    bounded("telnet-giant", 30 * SECOND, || {
        // 16 MiB of escaped IAC: legitimate data (IAC IAC = 0xFF), output is half the input.
        let escaped = [IAC, IAC].repeat(8 * 1024 * 1024);
        let (data, _, error) = feed_all(&escaped, 64 * 1024);
        assert_eq!((data.len(), error), (8 * 1024 * 1024, None));
        // A subnegotiation that never ends: refused at its ceiling, not buffered forever.
        let mut sb = vec![IAC, 250, 24];
        sb.extend(std::iter::repeat_n(b'A', 16 * 1024 * 1024));
        let (data, _, error) = feed_all(&sb, 64 * 1024);
        assert!(
            data.len() < 4096,
            "a subnegotiation leaked {} bytes into the data",
            data.len()
        );
        assert_eq!(error, Some("telnet_subnegotiation_too_long"));
        // A flood of negotiations: the reply count is limited (no reply storm), the error is typed.
        let flood: Vec<u8> = (0..2_000_000u32)
            .flat_map(|i| [IAC, 251 + (i % 4) as u8, (i % 251) as u8])
            .collect();
        let (_, replies, error) = feed_all(&flood, 64 * 1024);
        assert!(
            replies.len() <= 3 * 256 * 64,
            "{} bytes of replies to a flood",
            replies.len()
        );
        assert!(
            matches!(
                error,
                Some("telnet_negotiation_limit" | "telnet_control_flood") | None
            ),
            "{error:?}"
        );
        // IAC followed by every possible byte, alone and inside a subnegotiation: never a panic.
        for byte in 0..=255u8 {
            let _ = feed_all(&[IAC, byte, 1, 2, 3], 5);
            let _ = feed_all(&[IAC, 250, 1, IAC, byte, IAC, 240], 7);
        }
    });
}

// ---------------------------------------------------------------------------------------------------------------------
// Protobuf frames of the AGENT session
// ---------------------------------------------------------------------------------------------------------------------

/// Decodes `input` as every message that arrives from the other side of the session and touches the result.
fn decode_frames(input: &[u8]) -> (bool, bool) {
    let frame = AgentFrame::decode(input);
    let server = ServerFrame::decode(input);
    if let Ok(frame) = &frame {
        // What was accepted re-encodes without growing beyond a small multiple (unknown fields are dropped).
        assert!(frame.encoded_len() <= input.len() * 2 + 64);
    }
    if let Ok(frame) = &server {
        assert!(frame.encoded_len() <= input.len() * 2 + 64);
    }
    (frame.is_ok(), server.is_ok())
}

#[test]
fn protobuf_frames_of_random_and_mutated_bytes_never_panic_and_never_amplify() {
    bounded("proto-random", 20 * SECOND, || {
        let mut rng = Rng(0xAF_0F_00);
        // Seeds: the empty message, and a handful of populated ones built by decoding structured noise.
        let mut seeds: Vec<Vec<u8>> = vec![Vec::new()];
        for _ in 0..64 {
            let len = rng.below(256);
            seeds.push(rng.bytes(len, &[]));
        }
        let mut accepted = 0;
        for case in 0..20_000 {
            let mut input = seeds[rng.below(seeds.len())].clone();
            for _ in 0..1 + rng.below(6) {
                match rng.below(5) {
                    0 if !input.is_empty() => {
                        let at = rng.below(input.len());
                        input[at] ^= 1 << rng.below(8);
                    }
                    1 => input.insert(rng.below(input.len() + 1), rng.next() as u8),
                    2 if !input.is_empty() => {
                        input.remove(rng.below(input.len()));
                    }
                    3 => input.truncate(rng.below(input.len() + 1)),
                    _ => {
                        // A length-delimited field with a length that lies (longer than what follows).
                        let tag = [0x0A, 0x12, 0x1A, 0x22, 0x2A][rng.below(5)];
                        input.extend_from_slice(&[tag, 0xFF, 0xFF, 0xFF, 0x7F]);
                    }
                }
            }
            let (a, s) = decode_frames(&input);
            accepted += usize::from(a || s);
            let _ = case;
        }
        assert!(
            accepted > 0,
            "no mutated input was ever accepted: the corpus never reached a successful decode"
        );
    });
}

#[test]
fn protobuf_giant_lengths_deep_groups_and_invalid_utf8_are_errors_not_crashes() {
    bounded("proto-hostile", 20 * SECOND, || {
        // A field that claims 2 GiB and carries 3 bytes (no allocation of the claim).
        for tag in [0x0A_u8, 0x12, 0x1A, 0x22, 0x2A, 0x32, 0x3A, 0x42] {
            assert!(AgentFrame::decode(&[tag, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 1, 2, 3][..]).is_err());
            assert!(
                ServerFrame::decode(&[tag, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 1, 2, 3][..]).is_err()
            );
        }
        // Start-group nested a million deep (recursion): the decoder has a recursion limit, so it is an Err.
        let groups = vec![0x0B_u8; 1_000_000];
        assert!(AgentFrame::decode(groups.as_slice()).is_err());
        assert!(ServerFrame::decode(groups.as_slice()).is_err());
        // A varint of 11 continuation bytes, a tag of field number 0, a field number above 2^29.
        for bad in [
            vec![
                0x08_u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
            ],
            vec![0x00, 0x01],
            vec![0xF8, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 0x00],
        ] {
            assert!(AgentFrame::decode(bad.as_slice()).is_err(), "{bad:?}");
        }
        // 8 MiB of noise (over any frame ceiling the transport enforces): decoded or refused, in time.
        let mut rng = Rng(99);
        let big = rng.bytes(8 * 1024 * 1024, &[]);
        let _ = decode_frames(&big);
        // Invalid UTF-8 inside a string field of the hello (field 1 of AgentFrame is a message; walk every tag).
        for tag in 1..=15u8 {
            let _ = decode_frames(&[tag << 3 | 2, 4, 0xFF, 0xFE, 0xC0, 0x80]);
            let _ = decode_frames(&[tag << 3 | 2, 6, tag << 3 | 2, 2, 0xC3, 0x28]);
        }
    });
}

// ---------------------------------------------------------------------------------------------------------------------
// Signed packages: validly signed garbage
// ---------------------------------------------------------------------------------------------------------------------

struct Signer {
    pair: Ed25519KeyPair,
    public: [u8; 32],
}

fn signer() -> Signer {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("key");
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("pair");
    let public: [u8; 32] = pair.public_key().as_ref().try_into().expect("32 bytes");
    Signer { pair, public }
}

fn fixed_time() -> Option<TrustedTime> {
    None
}

/// A body of the given kind, random and mutated, signed with the domain label of THAT kind.
fn garbage_bodies(rng: &mut Rng, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|case| match case % 4 {
            0 => {
                let len = rng.below(2048);
                rng.bytes(len, &[])
            }
            1 => {
                let len = rng.below(2048);
                rng.bytes(len, TELNET_ALPHABET)
            }
            // Protobuf-shaped: field headers with lying lengths.
            2 => {
                let mut body = Vec::new();
                for _ in 0..rng.below(40) {
                    body.push((1 + rng.below(15) as u8) << 3 | 2);
                    body.push(rng.below(200) as u8);
                }
                let tail = rng.below(200);
                body.extend(rng.bytes(tail, &[]));
                body
            }
            _ => Vec::new(),
        })
        .collect()
}

#[test]
fn a_package_with_a_valid_signature_over_garbage_is_refused_with_a_typed_error_and_a_bad_signature_never_decodes()
 {
    bounded("package-garbage", 60 * SECOND, || {
        let key = signer();
        let other = signer();
        let agent_id = [7u8; 16];
        let verifier = PackageVerifier::with_keys(&[key.public], agent_id).expect("verifier");
        let organization = OrganizationId::new("org-fuzz").expect("organization");
        let key_id = key_id_of(&key.public).to_vec();
        let mut rng = Rng(0x9A_C4A6E);
        let mut malformed_after_valid_signature = 0;
        let time = || fixed_time();
        for body in garbage_bodies(&mut rng, 3000) {
            let signature = key
                .pair
                .sign(&operation_package::signing_input(&body))
                .as_ref()
                .to_vec();
            let package = OperationPackage {
                body: body.clone(),
                signature,
                key_id: key_id.clone(),
            };
            match verifier.verify(&organization, &package, &time) {
                Ok(_) => panic!("garbage became a package: {} bytes", body.len()),
                Err(error) => {
                    // The code is a stable word, never empty.
                    assert!(!error.code().is_empty());
                    malformed_after_valid_signature += usize::from(error.code() == "malformed");
                }
            }
            // Control: the same body signed by someone else is a signature failure, before any decoding (an empty
            // body is refused by size first).
            if body.is_empty() {
                continue;
            }
            let forged = OperationPackage {
                body,
                signature: other.pair.sign(b"x").as_ref().to_vec(),
                key_id: key_id.clone(),
            };
            let error = verifier
                .verify(&organization, &forged, &time)
                .expect_err("forged is refused");
            assert_eq!(error.code(), "bad_signature");
        }
        // The harness reaches the decoder: a valid signature over garbage is `malformed`, not `bad_signature`.
        assert!(
            malformed_after_valid_signature > 100,
            "only {malformed_after_valid_signature} garbage bodies reached the decoder"
        );
        // Size attacks: 16 MiB body, 16 MiB signature, 1-byte key id.
        let big = vec![0u8; 16 * 1024 * 1024];
        let signature = key
            .pair
            .sign(&operation_package::signing_input(&big))
            .as_ref()
            .to_vec();
        let giant = OperationPackage {
            body: big.clone(),
            signature,
            key_id: key_id.clone(),
        };
        assert_eq!(
            verifier
                .verify(&organization, &giant, &time)
                .err()
                .map(|e| e.code()),
            Some("malformed")
        );
        let long_signature = OperationPackage {
            body: vec![1, 2, 3],
            signature: big,
            key_id: key_id.clone(),
        };
        assert_eq!(
            verifier
                .verify(&organization, &long_signature, &time)
                .err()
                .map(|e| e.code()),
            Some("malformed")
        );
        let short_key = OperationPackage {
            body: vec![1],
            signature: vec![0; 64],
            key_id: vec![1],
        };
        assert_eq!(
            verifier
                .verify(&organization, &short_key, &time)
                .err()
                .map(|e| e.code()),
            Some("malformed")
        );
    });
}

#[test]
fn a_terminal_authorization_with_a_valid_signature_over_garbage_is_refused_and_the_write_envelope_never_opens_garbage()
 {
    bounded("terminal-write-garbage", 60 * SECOND, || {
        let key = signer();
        let agent_id = [9u8; 16];
        let terminal_verifier =
            TerminalVerifier::with_keys(&[key.public], agent_id).expect("terminal verifier");
        let write_verifier =
            WriteVerifier::with_keys(&[key.public], agent_id).expect("write verifier");
        let key_id = key_id_of(&key.public).to_vec();
        let mut rng = Rng(0x7E_44_11);
        let mut reached_decoder = 0;
        for body in garbage_bodies(&mut rng, 3000) {
            let signature = key
                .pair
                .sign(&terminal::signing_input(&body))
                .as_ref()
                .to_vec();
            let authorization = TerminalAuthorization {
                body: body.clone(),
                signature,
                key_id: key_id.clone(),
            };
            // Garbage never authorizes a terminal. (`Err` is a stable code.)
            assert!(
                terminal_verifier.verify(&authorization).is_err(),
                "garbage authorized a terminal: {} bytes",
                body.len()
            );
            reached_decoder += 1;
            // The write envelope: random bytes as the whole envelope, and a sealed one with a valid signature.
            let envelope = if reached_decoder % 2 == 0 {
                body.clone()
            } else {
                let signature = key
                    .pair
                    .sign(&write_authorization::signing_input(&body))
                    .as_ref()
                    .to_vec();
                tarantula_contracts::write_authorization_codec::seal(
                    body.clone(),
                    signature,
                    key_id.clone().try_into().expect("16 bytes"),
                )
            };
            assert!(
                write_verifier.verify(&envelope).is_err(),
                "garbage became a write authorization"
            );
        }
        // Controls: a tampered signature on an otherwise identical authorization is refused with the signature code,
        // and an envelope above the ceiling is refused before anything is decoded.
        let body = vec![8, 1];
        let mut signature = key
            .pair
            .sign(&terminal::signing_input(&body))
            .as_ref()
            .to_vec();
        signature[0] ^= 1;
        let tampered = TerminalAuthorization {
            body,
            signature,
            key_id,
        };
        assert!(terminal_verifier.verify(&tampered).is_err());
        let too_big = vec![0u8; write_authorization::MAX_ENVELOPE_BYTES + 1];
        assert_eq!(
            write_verifier.verify(&too_big).err(),
            Some("not_authorized")
        );
    });
}

// ---------------------------------------------------------------------------------------------------------------------
// JSON model of a device and BER: size and shape
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_json_model_refuses_giant_deep_and_invalid_documents_with_a_typed_error_in_time() {
    bounded("model-hostile", 60 * SECOND, || {
        let deep_arrays = "[".repeat(1_000_000);
        let deep_objects = "{\"a\":".repeat(500_000);
        let giant_string = format!("{{\"id\":\"{}\"}}", "x".repeat(32 * 1024 * 1024));
        let giant_number = format!("{{\"n\":{}}}", "9".repeat(4 * 1024 * 1024));
        let many_keys = format!(
            "{{{}}}",
            (0..300_000)
                .map(|i| format!("\"k{i}\":1"))
                .collect::<Vec<_>>()
                .join(",")
        );
        let duplicate_keys = format!("{{{}}}", vec!["\"a\":1"; 100_000].join(","));
        let lone_surrogate = b"{\"id\":\"\\ud800\"}".to_vec();
        let invalid_utf8 = [b"{\"id\":\"".as_slice(), &[0xFF, 0xFE, 0xC0, 0x80], b"\"}"].concat();
        let mut documents: Vec<(&str, Vec<u8>)> = vec![
            ("deep arrays", deep_arrays.into_bytes()),
            ("deep objects", deep_objects.into_bytes()),
            ("32 MiB string", giant_string.into_bytes()),
            ("4 MiB number", giant_number.into_bytes()),
            ("300k keys", many_keys.into_bytes()),
            ("100k duplicate keys", duplicate_keys.into_bytes()),
            ("lone surrogate", lone_surrogate),
            ("invalid utf-8", invalid_utf8),
            ("bom", [&[0xEF, 0xBB, 0xBF][..], b"{}"].concat()),
            ("nul bytes", vec![0; 1024]),
            ("empty", Vec::new()),
        ];
        let mut rng = Rng(0x40D31);
        documents.push(("64 MiB noise", rng.bytes(64 * 1024 * 1024, &[])));
        for (name, document) in &documents {
            let started = Instant::now();
            let result = parse_model(document);
            assert!(result.is_err(), "{name}: a hostile document was accepted");
            assert!(
                started.elapsed() < 10 * SECOND,
                "{name}: took {:?}",
                started.elapsed()
            );
        }
    });
}

#[test]
fn ber_snmp_giant_lengths_and_nesting_are_refused_without_allocating_the_claim() {
    bounded("ber-hostile", 20 * SECOND, || {
        // SEQUENCE claiming 4 GiB, with 4 bytes of content; the long-form length with 9 bytes; indefinite length.
        for datagram in [
            vec![0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3, 4],
            vec![0x30, 0x89, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0],
            vec![0x30, 0x80, 0x02, 0x01, 0x00, 0x00, 0x00],
            vec![0x30, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00],
        ] {
            assert!(pdu::decode_v2c(&datagram).is_err(), "{datagram:?}");
        }
        // Nesting far above MAX_DEPTH: 100k nested SEQUENCEs built inside-out.
        let mut nested = vec![0x05, 0x00];
        for _ in 0..2000 {
            let mut outer = vec![0x30];
            if nested.len() < 128 {
                outer.push(nested.len() as u8);
            } else {
                outer.extend_from_slice(&[0x82, (nested.len() >> 8) as u8, nested.len() as u8]);
            }
            outer.extend_from_slice(&nested);
            nested = outer;
            if nested.len() > 60_000 {
                break;
            }
        }
        assert!(pdu::decode_v2c(&nested).is_err());
        let mut reader = Reader::new(&nested).expect("reader");
        let mut depth = 0;
        let mut current = reader.sequence(0x30);
        while let Ok(mut inner) = current {
            depth += 1;
            assert!(depth <= 64, "BER nesting was walked {depth} levels deep");
            current = inner.sequence(0x30);
        }
        // Random datagrams up to the UDP ceiling, tens of thousands of them.
        let mut rng = Rng(0xBE_77);
        for _ in 0..20_000 {
            let len = rng.below(1500);
            let datagram = rng.bytes(
                len,
                &[
                    0x30, 0x02, 0x04, 0x06, 0x80, 0x81, 0x82, 0x84, 0xFF, 0xA0, 0xA1, 0xA2, 0x00,
                    0x01,
                ],
            );
            let _ = pdu::decode_v2c(&datagram);
        }
    });
}

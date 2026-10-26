//! Fuzz deterministico (semente fixa, gerador proprio: nenhuma crate nova) do motor e da
//! normalizacao. Propriedades: nunca entra em panico, nunca fica em laco infinito, memoria dentro
//! dos tetos, nunca devolve controle nem segredo, e o que completa e coerente (hashes, ponto fixo).

mod collector_support;

use std::time::Duration;

use collector_support::*;
use regex::Regex;
use serde_json::json;
use tarantula_agent::collector::{Event, Status, normalize_text};
use tarantula_device_model::sha256;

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
        (self.next() % bound as u64) as usize
    }
}

const TOKENS: [&[u8]; 22] = [
    b"--More--",
    b"SIM-IOS-01# ",
    b"SW1#",
    b"\r\n",
    b"\n",
    b"\r",
    b"\x08",
    b"\x1b[",
    b"\x1b[31m",
    b"\x1b]0;title\x07",
    b"\x1b]0;unterminated",
    b"\x1b",
    b"\x07",
    b"\xff\xfe",
    b"enable secret 9 TOPSECRET\r\n",
    b"snmp-server community abc\r\n",
    b"! Last configuration change at now\r\n",
    b"pw-S3cr3t-Alpha",
    b"en-S3cr3t-Beta",
    b"pw-\x1b[0mS3cr3t-Alpha",
    b"show x",
    b"line of ordinary text ",
];

fn random_bytes(rng: &mut Rng, max_tokens: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..rng.below(max_tokens) + 1 {
        match rng.below(5) {
            0 => out.extend((0..rng.below(8)).map(|_| rng.next() as u8)),
            _ => out.extend_from_slice(TOKENS[rng.below(TOKENS.len())]),
        }
    }
    out
}

fn random_script(rng: &mut Rng) -> Vec<Event> {
    let mut script = vec![Event::Data(b"show x\r\n".to_vec())];
    for _ in 0..rng.below(12) {
        script.push(match rng.below(100) {
            0..=69 => Event::Data(random_bytes(rng, 10)),
            70..=84 => Event::Quiet,
            85..=86 => Event::Eof,
            87 => Event::EarlyTimeout,
            88..=92 => Event::Endless(random_bytes(rng, 3)),
            _ => Event::AfterSends(rng.below(4)),
        });
    }
    if rng.below(100) < 35 {
        script.extend(screen(PROMPT));
    }
    script
}

#[tokio::test(start_paused = true)]
async fn random_device_output_never_hangs_overruns_or_leaks() {
    let published = single(
        json!({"max_bytes": 20000, "max_lines": 400,
               "paginate": {"pattern": "--More--", "send": " ", "max_pages": 4}}),
        limits(json!({"max_bytes": 40000, "max_duration_ms": 10000, "step_timeout_ms": 5000})),
    );
    let volatile: Vec<Regex> = published
        .model
        .normalization
        .volatile_lines
        .iter()
        .map(|source| Regex::new(source).expect("regex"))
        .collect();
    let mut rng = Rng(0x007A_4A6E_7475_6C61);
    let (mut completed, mut failed) = (0_u32, 0_u32);
    for round in 0..600 {
        let script = random_script(&mut rng);
        let outcome = tokio::time::timeout(Duration::from_secs(20), run(&published, script, "run"))
            .await
            .unwrap_or_else(|_| panic!("rodada {round}: a coleta nao terminou"))
            .0;
        let (captures, shown) = match outcome {
            Ok(outcome) => {
                completed += 1;
                assert_eq!(outcome.status, Status::Complete, "rodada {round}");
                assert!(outcome.captures.iter().all(|c| c.complete));
                let capture = &outcome.captures[0];
                assert_eq!(
                    normalize_text(capture.normalized.as_bytes(), &volatile),
                    capture.normalized
                );
                (outcome.captures.clone(), format!("{outcome:?}"))
            }
            Err(failure) => {
                failed += 1;
                assert!(
                    matches!(failure.partial.status, Status::Partial(_)),
                    "rodada {round}"
                );
                assert!(failure.partial.captures.iter().all(|c| !c.complete));
                (
                    failure.partial.captures.clone(),
                    format!("{failure:?} {failure}"),
                )
            }
        };
        assert_no_secret("Debug", &shown);
        for capture in &captures {
            assert!(
                capture.raw.len() <= 20_100,
                "rodada {round}: {} bytes",
                capture.raw.len()
            );
            for text in [&capture.normalized, &capture.sanitized] {
                assert!(
                    text.chars()
                        .all(|c| c == '\n' || c == '\t' || !c.is_control()),
                    "rodada {round}: controle na representacao"
                );
                assert!(text.is_empty() || text.ends_with('\n'));
                assert_no_secret("representacao", text);
            }
            assert_no_secret("bruta", &String::from_utf8_lossy(&capture.raw));
            assert_eq!(capture.hashes.raw, sha256(&capture.raw));
            assert_eq!(
                capture.hashes.normalized,
                sha256(capture.normalized.as_bytes())
            );
            assert_eq!(
                capture.hashes.sanitized,
                sha256(capture.sanitized.as_bytes())
            );
        }
    }
    assert!(
        completed >= 20 && failed >= 20,
        "cobertura: {completed} ok, {failed} falhas"
    );
}

#[test]
fn normalization_of_arbitrary_bytes_is_total_idempotent_and_control_free() {
    let mut rng = Rng(0x0DD5_EED5_0001_0000);
    let volatile = [Regex::new("^! Last configuration change").expect("regex")];
    for round in 0..3000 {
        let bytes = random_bytes(&mut rng, 40);
        let once = normalize_text(&bytes, &volatile);
        assert_eq!(
            normalize_text(once.as_bytes(), &volatile),
            once,
            "rodada {round}"
        );
        assert!(
            once.chars()
                .all(|c| c == '\n' || c == '\t' || !c.is_control()),
            "rodada {round}"
        );
        assert!(!once.contains('\r') && !once.contains('\u{1b}'));
        let first = once.lines().next();
        assert!(
            first.is_none_or(|line| !line.is_empty()),
            "sem linha em branco na ponta"
        );
    }
}

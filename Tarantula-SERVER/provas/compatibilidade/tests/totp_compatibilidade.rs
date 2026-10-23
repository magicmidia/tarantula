use rusqlite::Connection;
use std::{
    fs::OpenOptions,
    path::PathBuf,
    sync::{Arc, Barrier},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use totp_rs::{Algorithm, Builder, Totp};

const RFC6238_SHA1_SECRET: &[u8] = b"12345678901234567890";

fn totp(digits: u8) -> Totp {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(digits)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(RFC6238_SHA1_SECRET.to_vec())
        .with_issuer(Some("Tarantula Test"))
        .with_account_name("discardable@example.invalid")
        .build()
        .expect("RFC-compatible TOTP configuration")
}

#[test]
fn six_digit_codes_match_independent_rfc6238_fixtures() {
    let totp = totp(6);
    let vectors = [
        (59, "287082"),
        (1_111_111_109, "081804"),
        (1_111_111_111, "050471"),
        (1_234_567_890, "005924"),
        (2_000_000_000, "279037"),
        (20_000_000_000, "353130"),
    ];

    for (timestamp, expected) in vectors {
        assert_eq!(totp.generate(timestamp).to_string(), expected);
    }
}

#[test]
fn eight_digit_codes_match_published_rfc6238_sha1_vectors() {
    let totp = totp(8);
    let vectors = [
        (59, "94287082"),
        (1_111_111_109, "07081804"),
        (1_111_111_111, "14050471"),
        (1_234_567_890, "89005924"),
        (2_000_000_000, "69279037"),
        (20_000_000_000, "65353130"),
    ];

    for (timestamp, expected) in vectors {
        assert_eq!(totp.generate(timestamp).to_string(), expected);
    }
}

#[test]
fn configured_profile_is_six_digit_sha1_thirty_second_steps_and_one_step_skew() {
    let totp = totp(6);

    assert_eq!(totp.algorithm(), Algorithm::SHA1);
    assert_eq!(totp.digits(), 6);
    assert_eq!(totp.step(), 30);
    assert_eq!(totp.skew(), 1);
}

#[test]
fn verifier_accepts_only_current_and_adjacent_steps() {
    let totp = totp(6);
    let current_timestamp = 300;

    assert_eq!(
        totp.check(&totp.generate(270).to_string(), current_timestamp),
        Some(9)
    );
    assert_eq!(
        totp.check(&totp.generate(300).to_string(), current_timestamp),
        Some(10)
    );
    assert_eq!(
        totp.check(&totp.generate(330).to_string(), current_timestamp),
        Some(11)
    );
    assert_eq!(
        totp.check(&totp.generate(240).to_string(), current_timestamp),
        None
    );
    assert_eq!(
        totp.check(&totp.generate(360).to_string(), current_timestamp),
        None
    );
}

#[test]
fn generated_otp_uri_round_trips_the_approved_profile() {
    let original = totp(6);
    let uri = original.to_url().expect("test-only provisioning URI");
    let parsed = Totp::from_url(uri).expect("generated URI should parse");

    assert_eq!(parsed.algorithm(), Algorithm::SHA1);
    assert_eq!(parsed.digits(), 6);
    assert_eq!(parsed.step(), 30);
}

#[test]
fn replay_prevention_is_caller_managed_by_candidate_library() {
    let totp = totp(6);
    let code = totp.generate(300).to_string();

    assert_eq!(totp.check(&code, 300), Some(10));
    assert_eq!(totp.check(&code, 300), Some(10));
}

// Disposable SQL proof only: this is not the SERVER authentication schema.
struct ReplayDatabase(PathBuf);

impl ReplayDatabase {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "tarantula-totp-replay-{}-{nonce}.sqlite",
            std::process::id()
        ));
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let database = Self(path);
        database
            .open()
            .execute_batch(
                "CREATE TABLE consumed_totp (
                organization TEXT NOT NULL,
                identity TEXT NOT NULL,
                last_step INTEGER NOT NULL CHECK(last_step >= 0),
                PRIMARY KEY (organization, identity)
            );",
            )
            .unwrap();
        database
    }

    fn open(&self) -> Connection {
        let connection = Connection::open(&self.0).unwrap();
        connection.busy_timeout(Duration::from_secs(5)).unwrap();
        connection
    }
}

impl Drop for ReplayDatabase {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).expect("remove disposable SQLite file");
    }
}

fn consume_totp(
    connection: &Connection,
    organization: &str,
    identity: &str,
    code: &str,
    now: u64,
) -> rusqlite::Result<bool> {
    let Some(step) = totp(6).check(code, now) else {
        return Ok(false);
    };
    let step = i64::try_from(step).expect("30-second TOTP step fits SQLite signed integer");
    // Grant success only after this atomic statement commits; never read then write.
    let changed = connection.execute(
        "INSERT INTO consumed_totp (organization, identity, last_step) VALUES (?1, ?2, ?3)
         ON CONFLICT (organization, identity) DO UPDATE SET last_step = excluded.last_step
         WHERE excluded.last_step > consumed_totp.last_step",
        rusqlite::params![organization, identity, step],
    )?;
    Ok(changed == 1)
}

#[test]
fn consumed_step_remains_rejected_after_closing_and_reopening_sqlite() {
    let database = ReplayDatabase::new();
    let connection = database.open();
    let code = totp(6).generate(300).to_string();
    assert!(consume_totp(&connection, "org-a", "alice", &code, 300).unwrap());
    connection.close().unwrap();

    let reopened = database.open();
    assert!(!consume_totp(&reopened, "org-a", "alice", &code, 300).unwrap());
    assert!(
        !consume_totp(
            &reopened,
            "org-a",
            "alice",
            &totp(6).generate(270).to_string(),
            300
        )
        .unwrap()
    );
    assert!(
        consume_totp(
            &reopened,
            "org-a",
            "alice",
            &totp(6).generate(330).to_string(),
            330
        )
        .unwrap()
    );
    assert!(!consume_totp(&reopened, "org-a", "alice", &code, 330).unwrap());
}

#[test]
fn invalid_tokens_do_not_consume_steps_and_identities_are_independent() {
    let database = ReplayDatabase::new();
    let connection = database.open();
    assert!(!consume_totp(&connection, "org-a", "alice", "invalid", 300).unwrap());
    let rows: i64 = connection
        .query_row("SELECT count(*) FROM consumed_totp", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);

    let code = totp(6).generate(300).to_string();
    assert!(consume_totp(&connection, "org-a", "alice", &code, 300).unwrap());
    assert!(consume_totp(&connection, "org-b", "alice", &code, 300).unwrap());
    assert!(consume_totp(&connection, "org-a", "bob", &code, 300).unwrap());
    assert!(!consume_totp(&connection, "org-a", "alice", &code, 300).unwrap());
}

#[test]
fn concurrent_connections_can_consume_the_same_step_only_once() {
    let database = ReplayDatabase::new();
    assert!(
        consume_totp(
            &database.open(),
            "org-a",
            "alice",
            &totp(6).generate(270).to_string(),
            270
        )
        .unwrap()
    );
    let start = Arc::new(Barrier::new(2));
    let workers: Vec<_> = (0..2)
        .map(|_| {
            let connection = database.open();
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                let code = totp(6).generate(300).to_string();
                start.wait();
                consume_totp(&connection, "org-a", "alice", &code, 300).unwrap()
            })
        })
        .collect();
    let accepted = workers
        .into_iter()
        .filter_map(|worker| worker.join().unwrap().then_some(()))
        .count();
    assert_eq!(accepted, 1);
    let stored: i64 = database.open().query_row(
        "SELECT last_step FROM consumed_totp WHERE organization = 'org-a' AND identity = 'alice'",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(stored, 10);
}

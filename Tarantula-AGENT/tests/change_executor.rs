//! 04-T6: o executor de mudancas contra um "equipamento" de laboratorio que conta o que recebe e falha, cala,
//! trava ou fecha onde o teste manda, com o SQLite real por organizacao. As fronteiras de queda sao provadas
//! COM TRANSPORTE FALSO (sem laboratorio): o equipamento trava depois de RECEBER o comando `i`, o teste mata a
//! tarefa (a "queda do processo"), reabre a partida e confere que ficou `uncertain` e que NADA foi reenviado.
//! Cada recusa tem o controle positivo no mesmo cenario.

mod change_support;
mod collector_support;

use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
    time::Duration,
};

use change_support::{NOW, Shared, SimTransport, device, model, model_with, trusted};
use collector_support::{PASSWORD, config, credentials};
use serde_json::json;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tarantula_agent::{
    change_executor::{Job, Plan, Stop, recover, report_of, run, seal},
    collector::Collector,
    intent_log::{self, NewIntent, State},
    spool::{OrganizationId, OrganizationStore},
};
use tarantula_contracts::change::{ChangeResult, Outcome, REPORT_PREFIX, TimeProof, parse_report};
use tarantula_device_model::{Published, hex, sha256};
use zeroize::Zeroizing;

type Steps = Vec<(String, BTreeMap<String, String>)>;

fn clock() -> impl Fn() -> Option<tarantula_agent::trusted_time::TrustedTime> + Sync {
    let now = trusted(NOW, NOW);
    move || Some(now)
}

fn steps(list: &[(&str, &[(&str, &str)])]) -> Steps {
    list.iter()
        .map(|(action, params)| {
            (
                (*action).to_owned(),
                params
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
            )
        })
        .collect()
}

fn vlan10() -> Steps {
    steps(&[("set_vlan", &[("id", "10")])])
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

/// The hash the SERVER would have put in `expected_base_sha256`: the normalized configuration of the device now.
async fn base_of(published: &Published, device: &Shared) -> [u8; 32] {
    let mut collector = Collector::new(
        published,
        SimTransport::new(device),
        credentials(),
        config(),
    )
    .expect("collector");
    let outcome = collector.run_flow("config").await.expect("config flow");
    sha256(outcome.captures[0].normalized.as_bytes())
}

struct World {
    _dir: tempfile::TempDir,
    root: std::path::PathBuf,
    store: Arc<OrganizationStore>,
    device: Shared,
    published: Arc<Published>,
}

async fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    World {
        store: Arc::new(store(&root, "org-a").await),
        _dir: dir,
        root,
        device: device(),
        published: Arc::new(model(true)),
    }
}

fn job<'a>(change: &'a str, job_id: &'a str, auth: u8, base: [u8; 32]) -> Job<'a> {
    Job {
        change_id: change,
        job_id,
        attempt: 1,
        fencing_token: 5,
        authorization_id: [auth; 16],
        asset_id: "asset-1",
        expected_base: base,
        config_flow: "config",
        offline: false,
        verify_read: true,
        valid_until: NOW + 900,
    }
}

impl World {
    async fn execute(&self, steps: &Steps, job: &Job<'_>) -> Result<(), Stop> {
        self.execute_at(steps, job, &clock()).await
    }

    async fn execute_at(
        &self,
        steps: &Steps,
        job: &Job<'_>,
        time: &dyn tarantula_agent::vault::TimeSource,
    ) -> Result<(), Stop> {
        let plan = Plan::build(&self.published, steps).expect("plan");
        let mut collector = Collector::new(
            &self.published,
            SimTransport::new(&self.device),
            credentials(),
            config(),
        )
        .expect("collector");
        run(
            &self.store,
            &mut collector,
            &self.published,
            &plan,
            job,
            time,
        )
        .await
    }

    async fn base(&self) -> [u8; 32] {
        base_of(&self.published, &self.device).await
    }

    /// The lines that are WRITES (the device counts the others as reads).
    fn writes(&self) -> Vec<String> {
        self.device
            .lock()
            .unwrap()
            .received
            .iter()
            .filter(|line| !line.starts_with("show "))
            .cloned()
            .collect()
    }

    fn knobs(&self, change: impl FnOnce(&mut change_support::Knobs)) {
        change(&mut self.device.lock().unwrap().knobs);
    }

    async fn result(&self, change: &str) -> ChangeResult {
        let intent = intent_log::get(&self.store, change)
            .await
            .unwrap()
            .expect("intent");
        parse_report(intent.report.as_deref().expect("a report is kept"))
            .expect("the SERVER's parser accepts it")
    }
}

// ---- o caminho feliz ----------------------------------------------------------------------------

#[tokio::test]
async fn a_change_is_read_written_in_order_read_again_and_reported_with_counters_and_hashes_only() {
    let world = world().await;
    let base = world.base().await;
    world
        .execute(&vlan10(), &job("c1", "j1", 1, base))
        .await
        .expect("applied");
    assert_eq!(
        world.writes(),
        ["configure terminal", "vlan 10", "name v10", "end"]
    );
    let reads: Vec<String> = world
        .device
        .lock()
        .unwrap()
        .received
        .iter()
        .filter(|line| line.starts_with("show "))
        .cloned()
        .collect();
    // read before: the configuration and the fact of the precondition; read after: the configuration
    assert_eq!(
        reads,
        [
            "show running-config", // the evaluation of the base (this test's, before the change)
            "show running-config",
            "show version",
            "show running-config"
        ]
    );
    let result = world.result("c1").await;
    assert_eq!(result.outcome, Outcome::Applied);
    assert_eq!((result.steps_total, result.steps_applied), (1, 1));
    assert_eq!(
        (
            result.commands_total,
            result.commands_attempted,
            result.commands_acked
        ),
        (4, 4, 4)
    );
    assert_eq!(result.base_sha256.as_deref(), Some(hex(&base).as_str()));
    // the device changed: the hash after is another one
    let post = result.post_sha256.clone().expect("verify read");
    assert_ne!(post, hex(&base));
    assert_eq!(post, hex(&world.base().await));
    assert_eq!(result.time_proof, TimeProof::Trusted);
    assert_eq!(result.output, "", "no text of the equipment ever leaves");
    assert_eq!(result.authorization_id, hex(&[1; 16]));
    assert!(!result.offline);
    let intent = intent_log::get(&world.store, "c1").await.unwrap().unwrap();
    assert_eq!(
        (intent.state, intent.report_state.as_str()),
        (State::Done, "pending")
    );
}

#[tokio::test]
async fn two_steps_count_their_own_commands() {
    let world = world().await;
    let base = world.base().await;
    let two = steps(&[("set_vlan", &[("id", "10")]), ("set_vlan", &[("id", "20")])]);
    world
        .execute(&two, &job("c1", "j1", 1, base))
        .await
        .expect("applied");
    assert_eq!(world.writes().len(), 8);
    let result = world.result("c1").await;
    assert_eq!(
        (
            result.steps_total,
            result.steps_applied,
            result.commands_total
        ),
        (2, 2, 8)
    );
}

// ---- a recusa do equipamento --------------------------------------------------------------------

#[tokio::test]
async fn the_first_refused_command_stops_the_change_and_the_report_says_partial_or_rejected_by_the_index()
 {
    // refused at the 2nd command: one command had effect -> partial, and nothing after is sent
    let world = world().await;
    let base = world.base().await;
    world.knobs(|knobs| knobs.fail_on = Some("vlan 10".into()));
    world
        .execute(&vlan10(), &job("c1", "j1", 1, base))
        .await
        .expect("final");
    assert_eq!(world.writes(), ["configure terminal", "vlan 10"]);
    let result = world.result("c1").await;
    assert_eq!(result.outcome, Outcome::Partial);
    assert_eq!(result.first_failed_index, Some(1));
    assert_eq!(
        (
            result.commands_attempted,
            result.commands_acked,
            result.steps_applied
        ),
        (2, 1, 0)
    );
    assert_eq!(result.post_sha256, None, "no read after a failed write");
    assert_eq!(result.output, "");
    assert!(
        !String::from_utf8_lossy(
            &intent_log::get(&world.store, "c1")
                .await
                .unwrap()
                .unwrap()
                .report
                .unwrap()
        )
        .contains("Invalid")
    );
    // refused at the 1st command: NO command had effect -> rejected
    let other = tempfile::tempdir().unwrap();
    let second = store(other.path(), "org-a").await;
    let dev = device();
    dev.lock().unwrap().knobs.fail_on = Some("configure terminal".into());
    let published = model(true);
    let base = base_of(&published, &dev).await;
    let plan = Plan::build(&published, &vlan10()).unwrap();
    let mut collector =
        Collector::new(&published, SimTransport::new(&dev), credentials(), config()).unwrap();
    run(
        &second,
        &mut collector,
        &published,
        &plan,
        &job("c2", "j2", 2, base),
        &clock(),
    )
    .await
    .expect("final");
    let intent = intent_log::get(&second, "c2").await.unwrap().unwrap();
    let result = parse_report(intent.report.as_deref().unwrap()).unwrap();
    assert_eq!(result.outcome, Outcome::Rejected);
    assert_eq!(
        (result.first_failed_index, result.commands_acked),
        (Some(0), 0)
    );
}

#[tokio::test]
async fn an_answer_that_is_not_a_prompt_or_a_closed_session_is_uncertain_never_rejected() {
    // Controle positivo: o mesmo cenario sem a falha aplica.
    let world = world().await;
    let base = world.base().await;
    world
        .execute(&vlan10(), &job("ok", "jok", 9, base))
        .await
        .unwrap();
    assert_eq!(world.result("ok").await.outcome, Outcome::Applied);
    // a 3rd command answered without a prompt: ambiguous
    let silent = tokio::time::timeout(Duration::from_secs(20), async {
        let world = world_with_knobs(|knobs| knobs.silent_on_write = Some(2)).await;
        let base = world.base().await;
        world
            .execute(&vlan10(), &job("c1", "j1", 1, base))
            .await
            .unwrap();
        (world.writes(), world.result("c1").await)
    })
    .await
    .expect("the executor ends");
    assert_eq!(silent.0.len(), 3, "nothing after the doubt is sent");
    assert_eq!(silent.1.outcome, Outcome::Uncertain);
    assert_eq!(
        (
            silent.1.commands_attempted,
            silent.1.commands_acked,
            silent.1.first_failed_index
        ),
        (3, 2, Some(2))
    );
    // the session closes after the 2nd command arrived
    let world = world_with_knobs(|knobs| knobs.close_on_write = Some(1)).await;
    let base = world.base().await;
    world
        .execute(&vlan10(), &job("c1", "j1", 1, base))
        .await
        .unwrap();
    assert_eq!(world.writes().len(), 2);
    let result = world.result("c1").await;
    assert_eq!(result.outcome, Outcome::Uncertain);
    assert_eq!((result.commands_attempted, result.commands_acked), (2, 1));
}

async fn world_with_knobs(change: impl FnOnce(&mut change_support::Knobs)) -> World {
    let world = world().await;
    world.knobs(change);
    world
}

// ---- a queda do processo ------------------------------------------------------------------------

/// Runs the change in a task, waits until the device has RECEIVED command `index` (and hangs), then kills the task
/// where it stands: the death of the process. Returns the world with the intent as the dead process left it.
async fn crash_after_receiving(index: usize) -> World {
    let world = world_with_knobs(|knobs| knobs.hang_on_write = Some(index)).await;
    let base = world.base().await;
    let (store, device, published) = (
        Arc::clone(&world.store),
        Arc::clone(&world.device),
        Arc::clone(&world.published),
    );
    let task = tokio::spawn(async move {
        let plan = Plan::build(&published, &vlan10()).unwrap();
        let mut collector = Collector::new(
            &published,
            SimTransport::new(&device),
            credentials(),
            config(),
        )
        .unwrap();
        let _ = run(
            &store,
            &mut collector,
            &published,
            &plan,
            &job("c1", "j1", 1, base),
            &clock(),
        )
        .await;
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while world.device.lock().unwrap().writes <= index {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the device receives the command");
    task.abort();
    let _ = task.await;
    world
}

#[tokio::test]
async fn a_crash_after_a_command_left_is_uncertain_on_restart_and_nothing_is_sent_again_at_every_boundary()
 {
    // the 1st command, a middle one and the LAST (before its acknowledgement)
    for index in [0_usize, 1, 3] {
        let world = crash_after_receiving(index).await;
        // what the dead process left: `sending(index)` durable BEFORE the byte (the device already has it)
        let intent = intent_log::get(&world.store, "c1").await.unwrap().unwrap();
        assert_eq!(intent.state, State::Sending, "index {index}");
        assert_eq!(
            (intent.commands_attempted, intent.commands_acked),
            (index as u32 + 1, index as u32),
            "index {index}"
        );
        assert_eq!(intent.report, None);
        let before = world.writes();
        assert_eq!(before.len(), index + 1);
        // the next start: every intent that is not final becomes `uncertain`, with its report
        let closed = recover(&world.store, &clock(), &HashSet::new()).await;
        assert_eq!(closed, 1);
        let intent = intent_log::get(&world.store, "c1").await.unwrap().unwrap();
        assert_eq!(intent.state, State::Uncertain);
        assert_eq!(intent.first_failed_index, Some(index as u32));
        let result = world.result("c1").await;
        assert_eq!(result.outcome, Outcome::Uncertain);
        assert_eq!(result.commands_attempted, index as u32 + 1);
        assert_eq!(result.commands_acked, index as u32);
        // ZERO resend: the device received nothing after the crash and the recovery
        assert_eq!(world.writes(), before, "index {index}");
        // a second start is a no-op
        assert_eq!(recover(&world.store, &clock(), &HashSet::new()).await, 0);
        // and a second delivery of the same change is never started (the intent is unique)
        let base = world.base().await;
        let again = world.execute(&vlan10(), &job("c1", "j1", 1, base)).await;
        assert_eq!(again, Err(Stop::Refused("replay")));
        assert_eq!(
            world.writes(),
            before,
            "no write after the re-delivery either"
        );
    }
}

#[tokio::test]
async fn every_state_a_dead_process_can_leave_becomes_uncertain_and_the_executor_never_resumes() {
    for (label, sent, acked, expected_attempted) in [
        // intent durable, no byte left
        ("intent_recorded", 0_u32, 0_u32, 0_u32),
        // `sending(0)` durable, the byte may or may not have left
        ("sending", 1, 0, 1),
        // every command acknowledged but `done` never written: not "applied" by omission
        ("acked_all", 4, 4, 4),
    ] {
        let world = world().await;
        let id = [3_u8; 16];
        intent_log::record(
            &world.store,
            &NewIntent {
                change_id: "c1",
                job_id: "j1",
                attempt: 1,
                fencing_token: 5,
                authorization_id: &id,
                asset_id: "asset-1",
                step_commands: &[4],
                base_sha256: None,
                offline: false,
                now_unix: NOW,
            },
        )
        .await
        .unwrap();
        for index in 0..sent {
            intent_log::sending(&world.store, "c1", index, NOW)
                .await
                .unwrap();
            if index < acked {
                intent_log::acked(&world.store, "c1", index, NOW)
                    .await
                    .unwrap();
            }
        }
        assert_eq!(
            recover(&world.store, &clock(), &HashSet::new()).await,
            1,
            "{label}"
        );
        let result = world.result("c1").await;
        assert_eq!(result.outcome, Outcome::Uncertain, "{label}");
        assert_eq!(result.commands_attempted, expected_attempted, "{label}");
        assert_eq!(result.commands_acked, acked, "{label}");
        assert_eq!(
            world.writes(),
            Vec::<String>::new(),
            "{label}: nothing was sent"
        );
    }
}

#[tokio::test]
async fn recovery_does_not_touch_what_an_executor_of_this_process_is_running() {
    let world = world().await;
    let id = [3_u8; 16];
    intent_log::record(
        &world.store,
        &NewIntent {
            change_id: "c1",
            job_id: "j1",
            attempt: 1,
            fencing_token: 5,
            authorization_id: &id,
            asset_id: "asset-1",
            step_commands: &[4],
            base_sha256: None,
            offline: false,
            now_unix: NOW,
        },
    )
    .await
    .unwrap();
    let alive = HashSet::from(["c1".to_owned()]);
    assert_eq!(
        recover(&world.store, &clock(), &alive).await,
        0,
        "alive: untouched"
    );
    let intent = intent_log::get(&world.store, "c1").await.unwrap().unwrap();
    assert_eq!(intent.state, State::IntentRecorded);
    // controle positivo: sem o executor vivo, vira incerta
    assert_eq!(recover(&world.store, &clock(), &HashSet::new()).await, 1);
}

// ---- antes de escrever --------------------------------------------------------------------------

#[tokio::test]
async fn a_base_that_is_not_the_one_the_server_evaluated_writes_nothing() {
    let world = world().await;
    let base = world.base().await;
    // someone changed the device after the evaluation
    world.device.lock().unwrap().vlans.insert(99);
    assert_eq!(
        world.execute(&vlan10(), &job("c1", "j1", 1, base)).await,
        Err(Stop::Refused("precondition_failed"))
    );
    assert_eq!(world.writes(), Vec::<String>::new());
    assert!(
        intent_log::get(&world.store, "c1").await.unwrap().is_none(),
        "no intent, no use"
    );
    // controle positivo: com a base de agora, escreve
    let now = world.base().await;
    world
        .execute(&vlan10(), &job("c2", "j2", 2, now))
        .await
        .expect("applied");
    assert_eq!(world.writes().len(), 4);
}

#[tokio::test]
async fn a_precondition_of_the_action_that_does_not_hold_or_cannot_be_read_writes_nothing() {
    let world = world().await;
    let base = world.base().await;
    // the fact `firmware` cannot be found: not proof of anything
    world.device.lock().unwrap().firmware = String::new();
    assert_eq!(
        world.execute(&vlan10(), &job("c1", "j1", 1, base)).await,
        Err(Stop::Refused("precondition_failed"))
    );
    assert_eq!(world.writes(), Vec::<String>::new());
    world.device.lock().unwrap().firmware = "15.2".to_owned();
    world.device.lock().unwrap().received.clear();
    world
        .execute(&vlan10(), &job("c1", "j1", 1, base))
        .await
        .expect("controle positivo");
    assert_eq!(world.writes().len(), 4);
}

// ---- unicidade ----------------------------------------------------------------------------------

#[tokio::test]
async fn a_change_an_authorization_and_an_asset_are_each_used_once() {
    let world = world().await;
    let base = world.base().await;
    world
        .execute(&vlan10(), &job("c1", "j1", 1, base))
        .await
        .unwrap();
    let writes = world.writes().len();
    let base = world.base().await;
    // the same change again, even with a fresh authorization
    assert_eq!(
        world.execute(&vlan10(), &job("c1", "j9", 8, base)).await,
        Err(Stop::Refused("replay"))
    );
    // the same authorization for another change
    assert_eq!(
        world.execute(&vlan10(), &job("c2", "j2", 1, base)).await,
        Err(Stop::Refused("replay"))
    );
    assert_eq!(world.writes().len(), writes, "nothing was written");
    // an asset whose earlier change is not final is busy ...
    let id = [5_u8; 16];
    intent_log::record(
        &world.store,
        &NewIntent {
            change_id: "open",
            job_id: "jopen",
            attempt: 1,
            fencing_token: 1,
            authorization_id: &id,
            asset_id: "asset-1",
            step_commands: &[1],
            base_sha256: None,
            offline: false,
            now_unix: NOW,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        world.execute(&vlan10(), &job("c3", "j3", 3, base)).await,
        Err(Stop::Refused("busy"))
    );
    assert_eq!(world.writes().len(), writes);
    // ... and free again once it is final (controle positivo)
    intent_log::uncertain(&world.store, "open", NOW)
        .await
        .unwrap();
    world
        .execute(&vlan10(), &job("c3", "j3", 3, base))
        .await
        .unwrap();
    assert_eq!(world.writes().len(), writes + 4);
}

// ---- segredo e injecao --------------------------------------------------------------------------

/// Every text column of the local state, as text, with the blobs as text too (a secret anywhere shows up).
async fn dump(store: &OrganizationStore) -> String {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(store.directory().join("state.sqlite")))
        .await
        .unwrap();
    let mut text = String::new();
    for table in ["change_intents", "write_authorization_uses"] {
        for row in sqlx::query(sqlx::AssertSqlSafe(format!("SELECT * FROM {table}")))
            .fetch_all(&pool)
            .await
            .unwrap()
        {
            use sqlx::{Column, Row};
            for column in row.columns() {
                let name = column.name();
                if let Ok(value) = row.try_get::<String, _>(name) {
                    text.push_str(&value);
                } else if let Ok(value) = row.try_get::<Vec<u8>, _>(name) {
                    text.push_str(&String::from_utf8_lossy(&value));
                }
                text.push('|');
            }
        }
    }
    text
}

#[tokio::test]
async fn a_secret_in_the_answer_of_the_equipment_reaches_no_row_and_no_report_and_the_scan_finds_a_planted_one()
 {
    let world = world().await;
    let base = world.base().await;
    // the device echoes the password of the session in its error text
    world.knobs(|knobs| {
        knobs.fail_on = Some("vlan 10".into());
        knobs.error_text = format!("tried password {PASSWORD}");
    });
    world
        .execute(&vlan10(), &job("c1", "j1", 1, base))
        .await
        .unwrap();
    let rows = dump(&world.store).await;
    assert!(
        rows.contains("change-") || rows.contains("c1"),
        "the dump reads the rows"
    );
    assert!(!rows.contains(PASSWORD), "no row holds the secret");
    // controle: a planted secret IS found by the same scan
    intent_log::record(
        &world.store,
        &NewIntent {
            change_id: PASSWORD,
            job_id: "j-plant",
            attempt: 1,
            fencing_token: 1,
            authorization_id: &[6; 16],
            asset_id: "asset-2",
            step_commands: &[1],
            base_sha256: None,
            offline: false,
            now_unix: NOW,
        },
    )
    .await
    .unwrap();
    assert!(
        dump(&world.store).await.contains(PASSWORD),
        "the scan finds what is planted"
    );
}

#[tokio::test]
async fn a_parameter_that_looks_like_a_placeholder_is_sent_as_text_and_never_receives_a_credential()
{
    let world = world().await;
    let base = world.base().await;
    let plan = steps(&[("describe", &[("text", "{{password}}")])]);
    world
        .execute(&plan, &job("c1", "j1", 1, base))
        .await
        .unwrap();
    let writes = world.writes();
    assert_eq!(
        writes[1], "description {{password}}",
        "the value is literal text"
    );
    assert!(writes.iter().all(|line| !line.contains(PASSWORD)));
    assert_eq!(world.result("c1").await.outcome, Outcome::Applied);
}

// ---- o plano ------------------------------------------------------------------------------------

#[test]
fn the_plan_is_rendered_from_the_signed_model_and_a_model_without_error_patterns_is_not_writable() {
    let writable = model(true);
    let plan = Plan::build(&writable, &vlan10()).expect("writable");
    assert_eq!(
        plan.steps[0].commands,
        ["configure terminal", "vlan 10", "name v10", "end"]
    );
    assert_eq!(
        plan.digest(),
        tarantula_contracts::write_authorization::action_digest(&[vec![
            "configure terminal".into(),
            "vlan 10".into(),
            "name v10".into(),
            "end".into()
        ]])
    );
    // the same model without `error_patterns`: fail closed
    assert_eq!(
        Plan::build(&model(false), &vlan10()).err(),
        Some("action_not_writable")
    );
    assert_eq!(
        Plan::build(&writable, &steps(&[("ghost", &[])])).err(),
        Some("action_not_writable")
    );
    // a value the model does not accept yields no commands: the digest cannot match
    assert_eq!(
        Plan::build(&writable, &steps(&[("set_vlan", &[("id", "0")])])).err(),
        Some("digest_mismatch")
    );
    assert_eq!(
        Plan::build(&writable, &steps(&[("set_vlan", &[])])).err(),
        Some("digest_mismatch")
    );
    // 1 to 20 steps; one transport
    assert_eq!(Plan::build(&writable, &Vec::new()).err(), Some("scope"));
    let many = (0..21).map(|_| vlan10().remove(0)).collect::<Steps>();
    assert_eq!(Plan::build(&writable, &many).err(), Some("scope"));
    assert!(Plan::build(&writable, &many[..20]).is_ok());
    let mixed = steps(&[
        ("set_vlan", &[("id", "10")]),
        ("via_telnet", &[("id", "10")]),
    ]);
    assert_eq!(Plan::build(&writable, &mixed).err(), Some("scope"));
}

// ---- a validade julgada de novo (revisao M2) ----------------------------------------------------------

/// O tempo comprovado "vira" `late` depois que `ran_out(device)` diz que a hora passou (a leitura previa demorou, ou
/// o primeiro passo ja foi escrito): o equipamento de laboratorio e o relogio do teste.
fn clock_that_runs_out(
    device: &Shared,
    ran_out: impl Fn(&change_support::Device) -> bool + Sync + 'static,
) -> impl Fn() -> Option<tarantula_agent::trusted_time::TrustedTime> + Sync {
    let device = Arc::clone(device);
    let (before, late) = (trusted(NOW, NOW), trusted(NOW + 1_000, NOW + 1_000));
    move || {
        Some(if ran_out(&device.lock().unwrap()) {
            late
        } else {
            before
        })
    }
}

#[tokio::test]
async fn an_authorization_that_ran_out_during_a_slow_read_before_is_refused_without_a_byte_or_a_use()
 {
    let world = world().await;
    let base = world.base().await;
    let reads_before = world.device.lock().unwrap().received.len();
    // The read before takes two lines ("show running-config", "show version"): after them the hour has passed.
    let slow = clock_that_runs_out(&world.device, move |device| {
        device.received.len() >= reads_before + 2
    });
    let outcome = world
        .execute_at(&vlan10(), &job("c1", "j1", 1, base), &slow)
        .await;
    assert_eq!(outcome, Err(Stop::Refused("expired")));
    assert!(world.writes().is_empty(), "not a byte of a write");
    assert!(
        intent_log::get(&world.store, "c1").await.unwrap().is_none(),
        "no intent"
    );
    assert!(
        !intent_log::authorization_used(&world.store, &[1; 16]).await,
        "the authorization is not spent"
    );
    // controle positivo: o MESMO pedido com o relogio que nao vira escreve
    world
        .execute(&vlan10(), &job("c1", "j1", 1, base))
        .await
        .expect("applied");
    assert_eq!(world.result("c1").await.outcome, Outcome::Applied);
}

#[tokio::test]
async fn no_step_starts_after_the_authorization_ran_out_and_what_was_written_stays_in_doubt() {
    let world = world().await;
    let base = world.base().await;
    let two = steps(&[("set_vlan", &[("id", "10")]), ("set_vlan", &[("id", "20")])]);
    // the hour passes when the 4 commands of the first step are on the equipment
    let late = clock_that_runs_out(&world.device, |device| device.writes >= 4);
    world
        .execute_at(&two, &job("c1", "j1", 1, base), &late)
        .await
        .expect("final");
    assert_eq!(
        world.writes(),
        ["configure terminal", "vlan 10", "name v10", "end"],
        "the second step never left"
    );
    let intent = intent_log::get(&world.store, "c1").await.unwrap().unwrap();
    assert_eq!(intent.state, State::Uncertain);
    assert_eq!((intent.commands_attempted, intent.commands_acked), (4, 4));
    let result = world.result("c1").await;
    assert_eq!(result.outcome, Outcome::Uncertain);
    assert_eq!((result.steps_applied, result.steps_total), (1, 2));
}

// ---- o que casa com `error_patterns` (revisao L2/L3) ---------------------------------------------------

/// A resposta de um comando aceito e, as vezes, so o proprio eco (nada mais a mostrar), e o motor nao tira um eco
/// que e a unica linha; um eco "quebrado" (a linha nao termina no comando) tambem fica. Um valor de parametro que
/// parece erro entra por ai. Ancorado no inicio da linha (`(?m)^% ...`) o mesmo valor NAO e erro e o erro de
/// verdade do equipamento continua sendo; sem ancora o AGENT le um comando aceito como recusado (documentado em
/// 03-T3: o modelo tem de ancorar).
#[tokio::test]
async fn a_parameter_value_that_looks_like_an_error_is_an_error_only_for_a_pattern_that_is_not_anchored()
 {
    let look_alike = steps(&[("describe", &[("text", "% Invalid input")])]);
    for (patterns, broken_echo, outcome) in [
        // anchored: the echo `description % Invalid input` does not begin with `%`, applied, with or without a broken echo
        (&["(?m)^% Invalid input"][..], "", Outcome::Applied),
        (&["(?m)^% Invalid input"][..], " <-", Outcome::Applied),
        // not anchored: an accepted command is read as refused (the hazard the guidance is about)
        (&["% Invalid input"][..], "", Outcome::Partial),
        (&["% Invalid input"][..], " <-", Outcome::Partial),
    ] {
        let mut world = world().await;
        world.published = Arc::new(model_with(Some(patterns)));
        world.knobs(|knobs| knobs.echo_suffix = broken_echo.to_owned());
        let base = world.base().await;
        world
            .execute(&look_alike, &job("c1", "j1", 1, base))
            .await
            .expect("final");
        assert_eq!(
            world.result("c1").await.outcome,
            outcome,
            "{patterns:?} echo {broken_echo:?}"
        );
    }
    // the real error of the equipment (at the start of its line) is still an error with the anchored pattern
    let mut world = world().await;
    world.published = Arc::new(model_with(Some(&["(?m)^% Invalid input"])));
    world.knobs(|knobs| knobs.fail_on = Some("description % Invalid input".into()));
    let base = world.base().await;
    world
        .execute(&look_alike, &job("c1", "j1", 1, base))
        .await
        .expect("final");
    assert_eq!(world.result("c1").await.outcome, Outcome::Partial);
}

// ---- paridade dos comandos e do digest com o SERVER (revisao M5) -------------------------------------

/// Um modelo com os tres tipos de parametro que mais divergem entre dois renderizadores: inteiro, enum e texto
/// com chaves (inclusive `{{vlan}}` DENTRO do valor, que nunca pode ser expandido de novo).
fn golden_model() -> Published {
    let mut base = collector_support::without_init(collector_support::base_model());
    base["transports"] =
        json!([{"kind": "ssh", "port": 22}, {"kind": "snmp", "snmp_versions": ["v3"]}]);
    let action = json!({
        "transport": "ssh",
        "params": {
            "vlan": {"type": "integer", "min": 1, "max": 4094},
            "mode": {"type": "enum", "values": ["access", "trunk"]},
            "label": {"type": "string", "pattern": "^[A-Za-z0-9{} _.-]+$", "max_len": 40}
        },
        "commands": [
            "interface vlan {{vlan}}",
            "switchport mode {{mode}}",
            "description {{label}}",
            "! {{label}} {{vlan}}"
        ],
        "error_patterns": ["(?m)^% Invalid input"],
        "prompt": change_support::WRITE_PROMPT
    });
    collector_support::publish(&collector_support::with(
        base,
        json!({"actions": {"golden": action}, "capabilities": ["config.collect", "facts.collect"]}),
    ))
}

const GOLDEN_COMMANDS: [&str; 4] = [
    "interface vlan 10",
    "switchport mode trunk",
    "description x{{vlan}}y {}",
    "! x{{vlan}}y {} 10",
];
/// Calculado FORA do Rust (SHA-256 de `tarantula/change-commands/v1` e dos quatro comandos acima, cada campo com
/// prefixo de tamanho de 8 bytes): o literal nao vem de nenhuma das duas implementacoes.
const GOLDEN_DIGEST: &str = "d684f722d839c465d310977c9ca5702036754822bc0c774763ec78ddabc4917e";

fn golden_values(vlan: &str, mode: &str) -> BTreeMap<String, String> {
    [("vlan", vlan), ("mode", mode), ("label", "x{{vlan}}y {}")]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

/// O SERVER renderiza com `render_commands` (o que `changes::render_for` chama, passo a passo) e assina o
/// `action_digest`; o AGENT renderiza com `render_action_command` (via `Plan`) e recalcula. Aqui os dois, com o
/// mesmo modelo e os mesmos parametros, tem de dar os MESMOS comandos e o MESMO digest, fixados em literais: se um
/// lado mudar sozinho, toda autorizacao legitima vira `digest_mismatch`.
#[test]
fn both_sides_render_the_same_commands_and_the_same_digest_for_integer_enum_and_braces() {
    let published = golden_model();
    let action = &published.model.actions["golden"];
    let values = golden_values("10", "trunk");
    let server = tarantula_contracts::change::render_commands(action, &values).expect("server");
    let plan = Plan::build(&published, &[("golden".to_owned(), values)]).expect("agent");
    assert_eq!(server, GOLDEN_COMMANDS);
    assert_eq!(plan.steps[0].commands, GOLDEN_COMMANDS);
    let digest = tarantula_contracts::write_authorization::action_digest(&[server]);
    assert_eq!(hex(&digest), GOLDEN_DIGEST, "the SERVER's digest");
    assert_eq!(hex(&plan.digest()), GOLDEN_DIGEST, "the AGENT's digest");
    // what one side refuses the other refuses too (a value the type does not accept never becomes a command)
    for (vlan, mode) in [("010", "trunk"), ("10", "TRUNK"), ("4095", "access")] {
        let values = golden_values(vlan, mode);
        assert!(
            tarantula_contracts::change::render_commands(action, &values).is_err(),
            "{vlan}/{mode} (server)"
        );
        assert_eq!(
            Plan::build(&published, &[("golden".to_owned(), values)]).err(),
            Some("digest_mismatch"),
            "{vlan}/{mode} (agent)"
        );
    }
}

// ---- o relatorio e o estado local ---------------------------------------------------------------

#[tokio::test]
async fn the_report_is_written_before_it_is_sent_kept_until_the_receipt_and_never_rewritten() {
    let world = world().await;
    let base = world.base().await;
    world
        .execute(&vlan10(), &job("c1", "j1", 1, base))
        .await
        .unwrap();
    let pending = intent_log::pending_reports(&world.store).await.unwrap();
    assert_eq!(pending.len(), 1);
    let first = pending[0].report.clone().unwrap();
    assert!(first.starts_with(REPORT_PREFIX));
    // sealing again (a restart in between) keeps the report as it was
    seal(&world.store, "c1", &clock()).await.unwrap();
    assert_eq!(
        intent_log::get(&world.store, "c1")
            .await
            .unwrap()
            .unwrap()
            .report
            .unwrap(),
        first
    );
    // the receipt: no longer pending, the row is kept
    intent_log::receipted(&world.store, "c1", NOW)
        .await
        .unwrap();
    assert!(
        intent_log::pending_reports(&world.store)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        intent_log::get(&world.store, "c1")
            .await
            .unwrap()
            .unwrap()
            .report_state,
        "receipted"
    );
    // a report the SERVER declined for good is kept and never offered again
    let id = [7_u8; 16];
    let _ = intent_log::record(
        &world.store,
        &NewIntent {
            change_id: "c2",
            job_id: "j2",
            attempt: 1,
            fencing_token: 1,
            authorization_id: &id,
            asset_id: "asset-1",
            step_commands: &[1],
            base_sha256: None,
            offline: true,
            now_unix: NOW,
        },
    )
    .await;
    intent_log::uncertain(&world.store, "c2", NOW)
        .await
        .unwrap();
    seal(&world.store, "c2", &clock()).await.unwrap();
    assert!(world.result("c2").await.offline);
    intent_log::declined(&world.store, "c2", NOW).await.unwrap();
    assert!(
        intent_log::pending_reports(&world.store)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn an_unproven_clock_still_reports_but_says_so() {
    let world = world().await;
    let id = [4_u8; 16];
    intent_log::record(
        &world.store,
        &NewIntent {
            change_id: "c1",
            job_id: "j1",
            attempt: 1,
            fencing_token: 1,
            authorization_id: &id,
            asset_id: "asset-1",
            step_commands: &[2],
            base_sha256: None,
            offline: false,
            now_unix: NOW,
        },
    )
    .await
    .unwrap();
    intent_log::uncertain(&world.store, "c1", NOW)
        .await
        .unwrap();
    let intent = intent_log::get(&world.store, "c1").await.unwrap().unwrap();
    let untrusted = report_of(&intent, NOW + 5, TimeProof::Untrusted).unwrap();
    assert_eq!(
        parse_report(&untrusted).unwrap().time_proof,
        TimeProof::Untrusted
    );
    let trusted = report_of(&intent, NOW + 5, TimeProof::Trusted).unwrap();
    assert_eq!(
        parse_report(&trusted).unwrap().time_proof,
        TimeProof::Trusted
    );
    // the instants are evidence, never earlier than the start
    assert!(
        parse_report(&report_of(&intent, NOW - 1_000, TimeProof::Trusted).unwrap())
            .unwrap()
            .finished_at_unix
            >= NOW
    );
}

#[tokio::test]
async fn the_database_refuses_what_the_code_never_does() {
    let world = world().await;
    let base = world.base().await;
    world
        .execute(&vlan10(), &job("c1", "j1", 1, base))
        .await
        .unwrap();
    // a separate connection to the file: what a local attacker (or a bug) would have
    let raw = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new().filename(world.store.directory().join("state.sqlite")),
        )
        .await
        .unwrap();
    // a final state never changes
    let back = sqlx::query("UPDATE change_intents SET state='sending' WHERE change_id='c1'")
        .execute(&raw)
        .await;
    assert!(back.is_err(), "done -> sending must be refused");
    // counters never go back
    let counter = sqlx::query("UPDATE change_intents SET commands_acked=0 WHERE change_id='c1'")
        .execute(&raw)
        .await;
    assert!(counter.is_err());
    // no delete before the receipt (DEC-025) ...
    let early = sqlx::query("DELETE FROM change_intents WHERE change_id='c1'")
        .execute(&raw)
        .await;
    assert!(
        early.is_err(),
        "a result is kept until the SERVER receipts it"
    );
    // ... and the row can go after it (controle positivo)
    intent_log::receipted(&world.store, "c1", NOW)
        .await
        .unwrap();
    sqlx::query("DELETE FROM change_intents WHERE change_id='c1'")
        .execute(&raw)
        .await
        .expect("receipted rows may be purged");
}

/// 04-T6 review L7 (DEC-025): the local retention purges the results the SERVER receipted, after the common
/// period and never before the 7 days an authorization can live, and NEVER a result the SERVER has not taken
/// (`pending`) or declined: without the purge the table grows by one row per change forever.
#[tokio::test]
async fn the_retention_purges_only_old_receipted_changes_and_keeps_every_result_not_synchronized() {
    const DAY: i64 = 86_400;
    let world = world().await;
    let store = &world.store;
    // (change, authorization, the day it was used, what the SERVER did with the report, the day it did it)
    let rows: [(&str, u8, i64, &str, i64); 5] = [
        ("old-receipted", 1, 9, "receipted", 8),
        ("recent-receipted", 2, 4, "receipted", 3),
        ("old-pending", 3, 9, "pending", 0),
        ("old-declined", 4, 9, "declined", 8),
        ("old-receipted-2", 5, 12, "receipted", 10),
    ];
    for (index, (change, auth, used, state, answered)) in rows.iter().enumerate() {
        let (job_id, authorization) = (format!("j{index}"), [*auth; 16]);
        intent_log::record(
            store,
            &NewIntent {
                change_id: change,
                job_id: &job_id,
                attempt: 1,
                fencing_token: 1,
                authorization_id: &authorization,
                asset_id: "asset-1",
                step_commands: &[1],
                base_sha256: None,
                offline: false,
                now_unix: NOW - used * DAY,
            },
        )
        .await
        .unwrap();
        intent_log::uncertain(store, change, NOW - used * DAY)
            .await
            .unwrap();
        seal(store, change, &clock()).await.unwrap();
        let at = NOW - answered * DAY;
        match *state {
            "receipted" => intent_log::receipted(store, change, at).await.unwrap(),
            "declined" => intent_log::declined(store, change, at).await.unwrap(),
            _ => {}
        }
    }
    // a retention SHORTER than the ceiling of an authorization (1 hour) does not go below it: 7 days
    let report = store.purge_confirmed(3_600, NOW).await.unwrap();
    assert_eq!(
        report.changes, 2,
        "the two receipted ones older than 7 days"
    );
    for (change, kept) in [
        ("old-receipted", false),
        ("old-receipted-2", false),
        ("recent-receipted", true),
        ("old-pending", true),
        ("old-declined", true),
    ] {
        assert_eq!(
            intent_log::get(store, change).await.unwrap().is_some(),
            kept,
            "{change}"
        );
    }
    // the use of an authorization goes with its intent; the ones whose intent stays keep theirs (replay)
    for (auth, used) in [(1, false), (5, false), (2, true), (3, true), (4, true)] {
        assert_eq!(
            intent_log::authorization_used(store, &[auth; 16]).await,
            used,
            "authorization {auth}"
        );
    }
    // a second pass has nothing left to purge, and the result not synchronized is still offered
    assert_eq!(store.purge_confirmed(3_600, NOW).await.unwrap().changes, 0);
    let pending: Vec<_> = intent_log::pending_reports(store)
        .await
        .unwrap()
        .into_iter()
        .map(|intent| intent.change_id)
        .collect();
    assert_eq!(pending, ["old-pending"]);
    // later the recent one ages too (controle positivo: it was kept for its age, not by accident)
    let later = store.purge_confirmed(3_600, NOW + 5 * DAY).await.unwrap();
    assert_eq!(later.changes, 1);
    assert!(
        intent_log::get(store, "recent-receipted")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        intent_log::get(store, "old-pending")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        intent_log::get(store, "old-declined")
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn two_organizations_in_one_agent_keep_their_changes_apart() {
    let world = world().await;
    let other = store(&world.root, "org-b").await;
    let base = world.base().await;
    world
        .execute(&vlan10(), &job("c1", "j1", 1, base))
        .await
        .unwrap();
    assert!(intent_log::get(&world.store, "c1").await.unwrap().is_some());
    assert!(
        intent_log::get(&other, "c1").await.unwrap().is_none(),
        "another database"
    );
    assert!(
        intent_log::pending_reports(&other)
            .await
            .unwrap()
            .is_empty()
    );
    // the same change id and the same authorization id are free in the other organization (controle positivo)
    let dev = device();
    let published = model(true);
    let base_b = base_of(&published, &dev).await;
    let plan = Plan::build(&published, &vlan10()).unwrap();
    let mut collector =
        Collector::new(&published, SimTransport::new(&dev), credentials(), config()).unwrap();
    run(
        &other,
        &mut collector,
        &published,
        &plan,
        &job("c1", "j1", 1, base_b),
        &clock(),
    )
    .await
    .expect("applied in org-b");
    assert_eq!(
        intent_log::get(&other, "c1").await.unwrap().unwrap().state,
        State::Done
    );
}

#[test]
fn a_failure_before_any_write_is_reported_with_the_closed_code_that_names_its_cause() {
    use tarantula_agent::change_executor::refusal_of;
    use tarantula_contracts::change::REFUSAL_CODES;
    // Every error code the transports and the flow engine can raise BEFORE a write, each with the closed code
    // it is reported with (04-T7 debt: `unreachable`). The four causes stay apart: a host key that is not the
    // approved one, a credential that does not open, an equipment that does not answer, and what the read could
    // not prove. A code nobody listed is `precondition_failed` (fail closed, never a "network" accusation).
    let table: &[(&str, &str)] = &[
        // the host key (SshError::HostKey): the store failing is not a key that changed
        ("host_key_changed", "host_key_changed"),
        ("host_key_unapproved", "host_key_changed"),
        ("host_key_pending_approval", "host_key_changed"),
        ("host_key_revoked", "host_key_changed"),
        ("host_key_unsupported", "host_key_changed"),
        ("host_key_store_unavailable", "precondition_failed"),
        // the credential
        ("auth_rejected", "credential_unavailable"),
        ("auth_blocked", "credential_unavailable"),
        ("authentication_failed", "credential_unavailable"),
        ("missing_credential", "credential_unavailable"),
        ("invalid_credential", "credential_unavailable"),
        ("credential_unavailable", "credential_unavailable"),
        // this AGENT's own Telnet switch
        ("telnet_not_allowed", "telnet_not_enabled"),
        // the equipment did not answer, or the session fell (connection, handshake, channel, read)
        ("connect_timeout", "unreachable"),
        ("connect_refused", "unreachable"),
        ("connect_io", "unreachable"),
        ("handshake_io", "unreachable"),
        ("handshake_disconnected", "unreachable"),
        ("handshake_timeout", "unreachable"),
        ("handshake_protocol", "unreachable"),
        ("auth_timeout", "unreachable"),
        ("channel_open_failed", "unreachable"),
        ("channel_timeout", "unreachable"),
        ("shell_closed", "unreachable"),
        ("shell_timeout", "unreachable"),
        ("telnet_connect_failed", "unreachable"),
        ("telnet_io", "unreachable"),
        ("telnet_write_timeout", "unreachable"),
        ("transport_closed", "unreachable"),
        ("transport_timeout", "unreachable"),
        // what the read could not prove: the flow, a limit, a refused shell, a key that cannot be used
        ("step_timeout", "precondition_failed"),
        ("unknown_flow", "precondition_failed"),
        ("limit_bytes", "precondition_failed"),
        ("limit_duration", "precondition_failed"),
        ("empty_read", "precondition_failed"),
        ("oversized_read", "precondition_failed"),
        ("no_common_algorithm", "precondition_failed"),
        ("bad_server_signature", "precondition_failed"),
        ("shell_denied", "precondition_failed"),
        ("shell_flood", "precondition_failed"),
        ("ssh_store_error", "precondition_failed"),
        ("telnet_protocol_violation", "precondition_failed"),
        // never heard of: not blamed on the network
        ("a_code_nobody_listed", "precondition_failed"),
        ("", "precondition_failed"),
    ];
    for (raw, code) in table {
        assert_eq!(refusal_of(raw), *code, "{raw}");
        assert!(
            REFUSAL_CODES.contains(code),
            "{code} is in the closed list the SERVER accepts"
        );
    }
    // every code the function can answer with is exercised by the table
    let answered: HashSet<&str> = table.iter().map(|(_, code)| *code).collect();
    assert_eq!(
        answered,
        HashSet::from([
            "host_key_changed",
            "credential_unavailable",
            "telnet_not_enabled",
            "unreachable",
            "precondition_failed"
        ])
    );
}

//! The executor of a change written to equipment (04-T6; DEC-019/020/021/025/036/038/071; ARQUITETURA:
//! "registro local de inicio precede efeito externo. Queda apos envio nao prova falha nem permite repetir
//! automaticamente"). Generic over the transport (`Collector<T>`): the tests drive it with a transport that
//! counts the bytes it receives and dies at the point they choose; the real SSH/Telnet transports are plugged
//! by `jobs::change`.
//!
//! The order is fixed and each stage closes failing:
//!
//! 1. **Read before** (same session): the model's `config.collect` flow and the facts the actions' preconditions
//!    cite. The hash of the NORMALIZED configuration must equal `expected_base_sha256` of the authorization and
//!    every precondition must hold, else `refused(precondition_failed)`: **never overwrites blindly**.
//! 2. **Intent** (`intent_log::record`): durable before the first byte, together with the use of the
//!    authorization (one use) and the hold on the asset (one open change per asset).
//! 3. **Send**, command by command: `sending(i)` is durable BEFORE the command leaves; the answer is classified
//!    with the `error_patterns` of the signed model (an error pattern ⇒ `rejected`; the prompt with none ⇒
//!    `acked`; a timeout, a closed session or anything else ⇒ `uncertain`, **never** `rejected`). It stops at
//!    the first command that is not provably applied and NEVER sends anything again.
//! 4. **Read after**, only when everything was applied and the authorization allows it: the hash of the new
//!    configuration, for the SERVER's verification (the AGENT never evaluates the effect).
//! 5. **Report** `TARANTULA_AGENT_CHANGE_RESULT_V1`, written BEFORE it is sent (`intent_log::set_report`) and
//!    kept until the SERVER's receipt. Only identifiers, counters, hashes of the normalized configuration and
//!    closed codes: **no command, no value, no credential and no answer of the equipment** (`output` is empty:
//!    the equipment's text is data and never leaves in a result).
//!
//! A process that dies at any point leaves the intent where it was; [`recover`] turns every open intent into
//! `uncertain` on the next start and seals its report. Nothing is sent again.

use std::{collections::BTreeMap, collections::HashSet};

use regex::Regex;
use tarantula_contracts::{
    change::{ChangeResult, MAX_STEPS, Outcome, REPORT_PREFIX, TimeProof, parse_report},
    write_authorization::{ID_LEN, action_digest},
};
use tarantula_device_model::{
    Published, hex,
    model::{PreconditionOp, TransportKind},
    pattern, sha256,
};

use crate::{
    collector::{CollectionOutcome, Collector, Transport, render_action_command},
    intent_log::{self, Intent, IntentError, NewIntent, State},
    jobs::combine,
    spool::OrganizationStore,
    vault::{TimeSource, Validity, judge},
    write_gate::Code,
};

/// One step of the change, rendered by the AGENT from the signed model (never from the SERVER's text).
pub struct PlannedStep {
    pub action: String,
    pub commands: Vec<String>,
    prompt: String,
    errors: Vec<Regex>,
}

pub struct Plan {
    pub steps: Vec<PlannedStep>,
    transport: TransportKind,
}

impl Plan {
    /// Renders every step. `Err` is the report's code: an action that the SIGNED model does not declare as
    /// writable (`error_patterns` and `prompt`) is `action_not_writable` (fail closed); a parameter the model
    /// does not accept cannot yield the commands the authorization digests, so `digest_mismatch`; mixed
    /// transports or a list outside 1..=20 steps is `scope`.
    pub fn build(
        published: &Published,
        steps: &[(String, BTreeMap<String, String>)],
    ) -> Result<Self, Code> {
        if steps.is_empty() || steps.len() > MAX_STEPS {
            return Err("scope");
        }
        let mut planned = Vec::with_capacity(steps.len());
        let mut transport = None;
        for (name, values) in steps {
            let action = published
                .model
                .actions
                .get(name)
                .filter(|action| action.is_writable())
                .ok_or("action_not_writable")?;
            if *transport.get_or_insert(action.transport) != action.transport {
                return Err("scope");
            }
            let prompt = action.prompt.clone().ok_or("action_not_writable")?;
            let errors = action
                .error_patterns
                .iter()
                .map(|source| pattern::compile(source).map_err(|_| "action_not_writable"))
                .collect::<Result<Vec<_>, _>>()?;
            let commands = action
                .commands
                .iter()
                .map(|template| render_action_command(template, &action.params, values))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "digest_mismatch")?;
            planned.push(PlannedStep {
                action: name.clone(),
                commands,
                prompt,
                errors,
            });
        }
        Ok(Self {
            steps: planned,
            transport: transport.ok_or("scope")?,
        })
    }

    pub fn transport(&self) -> TransportKind {
        self.transport
    }

    /// What the authorization's `action_digest` must equal.
    pub fn digest(&self) -> [u8; 32] {
        action_digest(
            &self
                .steps
                .iter()
                .map(|step| step.commands.clone())
                .collect::<Vec<_>>(),
        )
    }

    pub fn step_commands(&self) -> Vec<u32> {
        self.steps
            .iter()
            .map(|step| u32::try_from(step.commands.len()).unwrap_or(u32::MAX))
            .collect()
    }
}

/// Who and what is being changed.
pub struct Job<'a> {
    pub change_id: &'a str,
    pub job_id: &'a str,
    pub attempt: u32,
    pub fencing_token: u64,
    pub authorization_id: [u8; ID_LEN],
    pub asset_id: &'a str,
    pub expected_base: [u8; 32],
    /// The model's `config.collect` flow for the transport of the actions.
    pub config_flow: &'a str,
    /// Started without a `JobStart` accepted by the SERVER (offline write, DEC-020).
    pub offline: bool,
    /// The authorization allows the read after the write.
    pub verify_read: bool,
    /// First second WITHOUT validity of the authorization (`WriteAuthorization.valid_until`): judged again after
    /// the read before and before every step after the first (04-T6, review M2).
    pub valid_until: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stop {
    /// Nothing was written and no intent exists: the terminal refusal to report.
    Refused(Code),
    /// The local state cannot be written: nothing was sent, no report can be kept.
    Storage,
}

/// The code a failed connection or read BEFORE any write is refused with (nothing was written). Four
/// causes, kept apart so the SERVER and the person see the right one:
/// the key of the host is not the approved one (`host_key_changed`), the credential does not open
/// (`credential_unavailable`), the equipment did not answer on the network or the session fell
/// (`unreachable`), and anything else the read could not prove (`precondition_failed`). The error codes are
/// those of `SshError::code`, `CollectError::code` and the Telnet transport.
pub fn refusal_of(error_code: &str) -> Code {
    match error_code {
        // The local store that decides on the key failed: that is not a key that changed.
        "host_key_store_unavailable" => "precondition_failed",
        code if code.starts_with("host_key_") => "host_key_changed",
        "auth_rejected"
        | "auth_blocked"
        | "authentication_failed"
        | "missing_credential"
        | "invalid_credential"
        | "credential_unavailable" => "credential_unavailable",
        // The transport was refused by this AGENT's own switch (the gate checks it first; this is the second layer).
        "telnet_not_allowed" => "telnet_not_enabled",
        "connect_timeout"
        | "connect_refused"
        | "connect_io"
        | "telnet_connect_failed"
        | "auth_timeout"
        | "channel_open_failed"
        | "channel_timeout"
        | "shell_closed"
        | "shell_timeout"
        | "transport_closed"
        | "transport_timeout"
        | "telnet_io"
        | "telnet_write_timeout" => "unreachable",
        code if code.starts_with("handshake_") => "unreachable",
        _ => "precondition_failed",
    }
}

fn clock(time: &dyn TimeSource) -> (i64, TimeProof) {
    match time.now() {
        Some(trusted) => (trusted.earliest_unix_seconds(), TimeProof::Trusted),
        None => (
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
                .unwrap_or(0),
            TimeProof::Untrusted,
        ),
    }
}

fn precondition_met(op: PreconditionOp, current: Option<&String>, wanted: Option<&String>) -> bool {
    match (op, current, wanted) {
        (PreconditionOp::Present, current, _) => current.is_some(),
        (PreconditionOp::Equals, Some(current), Some(wanted)) => current == wanted,
        (PreconditionOp::NotEquals, Some(current), Some(wanted)) => current != wanted,
        // A fact that was not found is not proof of anything: fail closed.
        _ => false,
    }
}

fn normalized_hash(outcome: &CollectionOutcome) -> Option<[u8; 32]> {
    combine(outcome).map(|(_, normalized, _)| sha256(&normalized))
}

/// The read before: the base hash and the preconditions. `Err` is a terminal refusal; nothing was written.
async fn read_before<T: Transport>(
    collector: &mut Collector<'_, T>,
    published: &Published,
    plan: &Plan,
    job: &Job<'_>,
) -> Result<String, Code> {
    let config = collector
        .run_flow(job.config_flow)
        .await
        .map_err(|failure| refusal_of(failure.error.code()))?;
    let base = normalized_hash(&config).ok_or("precondition_failed")?;
    if base != job.expected_base {
        return Err("precondition_failed");
    }
    // The facts the preconditions cite, from the flow each one comes from (the config flow's are in hand).
    let mut facts: BTreeMap<String, String> = config.facts.clone();
    let mut flows = HashSet::from([job.config_flow.to_owned()]);
    for step in &plan.steps {
        let Some(action) = published.model.actions.get(&step.action) else {
            return Err("action_not_writable");
        };
        for precondition in &action.preconditions {
            let Some(fact) = published.model.facts.get(&precondition.fact) else {
                return Err("precondition_failed");
            };
            let flow = fact.from.split_once('.').map_or("", |(flow, _)| flow);
            if flows.insert(flow.to_owned()) {
                let read = collector
                    .run_flow(flow)
                    .await
                    .map_err(|failure| refusal_of(failure.error.code()))?;
                facts.extend(read.facts);
            }
        }
    }
    for step in &plan.steps {
        let Some(action) = published.model.actions.get(&step.action) else {
            return Err("action_not_writable");
        };
        for precondition in &action.preconditions {
            if !precondition_met(
                precondition.op,
                facts.get(&precondition.fact),
                precondition.value.as_ref(),
            ) {
                return Err("precondition_failed");
            }
        }
    }
    Ok(hex(&base))
}

/// What a failure to record the intent means (nothing was written to the equipment yet).
fn stop_of_intent_error(error: IntentError) -> Stop {
    match error {
        IntentError::Replay => Stop::Refused("replay"),
        IntentError::Busy => Stop::Refused("busy"),
        // The volume filled after the gate: no intent exists and no byte was written, so it is a certain failure the
        // SERVER must be told (03-T5c), not a silent stop that would leave the job open until the lease lapses
        // (and then `uncertain`, with an alert, for a write that never happened).
        IntentError::StorageFull => Stop::Refused("storage_full"),
        IntentError::NotInState | IntentError::Storage => Stop::Storage,
    }
}

/// Runs the change. `Ok(())`: the intent is final and its report is written (waiting for a session).
pub async fn run<T: Transport>(
    store: &OrganizationStore,
    collector: &mut Collector<'_, T>,
    published: &Published,
    plan: &Plan,
    job: &Job<'_>,
    time: &dyn TimeSource,
) -> Result<(), Stop> {
    let base_hex = read_before(collector, published, plan, job)
        .await
        .map_err(Stop::Refused)?;
    // The read before may have been slow: the authorization is judged again with the time of NOW, right before
    // the intent (which spends it). Not provably valid is not valid: nothing is spent and nothing is written.
    if !matches!(judge(job.valid_until, time.now()), Validity::Valid) {
        return Err(Stop::Refused("expired"));
    }
    let sizes = plan.step_commands();
    let (started, _) = clock(time);
    intent_log::record(
        store,
        &NewIntent {
            change_id: job.change_id,
            job_id: job.job_id,
            attempt: job.attempt,
            fencing_token: job.fencing_token,
            authorization_id: &job.authorization_id,
            asset_id: job.asset_id,
            step_commands: &sizes,
            base_sha256: Some(&base_hex),
            offline: job.offline,
            now_unix: started,
        },
    )
    .await
    .map_err(stop_of_intent_error)?;
    // From here on the equipment may change: every outcome is a state of the intent, never a refusal.
    let id = job.change_id;
    let mut index: u32 = 0;
    let mut finished = true;
    'steps: for (position, step) in plan.steps.iter().enumerate() {
        // No step starts after `valid_until` (a step is never cut in the middle: its commands leave the
        // equipment in a configuration mode). The first step is covered by the check before the intent. What
        // already left stays in doubt: `uncertain` with the counters, for the SERVER (or a person) to resolve.
        if position > 0 && !matches!(judge(job.valid_until, time.now()), Validity::Valid) {
            let _ = intent_log::uncertain(store, id, clock(time).0).await;
            finished = false;
            break 'steps;
        }
        for command in &step.commands {
            if intent_log::sending(store, id, index, clock(time).0)
                .await
                .is_err()
            {
                // Nothing was sent for this command, but the record cannot be trusted: stop, in doubt.
                let _ = intent_log::uncertain(store, id, clock(time).0).await;
                finished = false;
                break 'steps;
            }
            match collector.run_command(command, &step.prompt, None).await {
                Ok(capture)
                    if step
                        .errors
                        .iter()
                        .any(|pattern| pattern.is_match(&capture.normalized)) =>
                {
                    if intent_log::rejected(store, id, index, clock(time).0)
                        .await
                        .is_err()
                    {
                        let _ = intent_log::uncertain(store, id, clock(time).0).await;
                    }
                    finished = false;
                    break 'steps;
                }
                Ok(_) => {
                    if intent_log::acked(store, id, index, clock(time).0)
                        .await
                        .is_err()
                    {
                        let _ = intent_log::uncertain(store, id, clock(time).0).await;
                        finished = false;
                        break 'steps;
                    }
                }
                // A timeout, a closed session, a limit, anything but a prompt: the command may have been
                // applied. In doubt, never rejected.
                Err(_) => {
                    let _ = intent_log::uncertain(store, id, clock(time).0).await;
                    finished = false;
                    break 'steps;
                }
            }
            index += 1;
        }
    }
    if finished && intent_log::done(store, id, clock(time).0).await.is_ok() {
        if job.verify_read
            && let Ok(after) = collector.run_flow(job.config_flow).await
            && let Some(hash) = normalized_hash(&after)
        {
            let _ = intent_log::set_post_hash(store, id, &hex(&hash)).await;
        }
    } else if finished {
        let _ = intent_log::uncertain(store, id, clock(time).0).await;
    }
    seal(store, id, time).await.map_err(|_| Stop::Storage)
}

/// The report of a refusal that happened before any byte (no intent exists): final, to be sent.
pub fn refusal_report(
    job: &Job<'_>,
    steps_total: u32,
    code: Code,
    time: &dyn TimeSource,
) -> Vec<u8> {
    let (now, proof) = clock(time);
    payload(&ChangeResult {
        v: 1,
        job_id: job.job_id.to_owned(),
        change_id: job.change_id.to_owned(),
        attempt: job.attempt,
        authorization_id: hex(&job.authorization_id),
        asset_id: job.asset_id.to_owned(),
        outcome: Outcome::Refused,
        refusal_code: Some(code.to_owned()),
        steps_total: steps_total.clamp(1, u32::try_from(MAX_STEPS).unwrap_or(20)),
        steps_applied: 0,
        commands_total: 0,
        commands_attempted: 0,
        commands_acked: 0,
        first_failed_index: None,
        base_sha256: None,
        post_sha256: None,
        time_proof: proof,
        started_at_unix: now,
        finished_at_unix: now,
        output: String::new(),
        offline: job.offline,
    })
}

fn payload(result: &ChangeResult) -> Vec<u8> {
    let mut out = REPORT_PREFIX.to_vec();
    out.extend_from_slice(&serde_json::to_vec(result).unwrap_or_default());
    out
}

/// The report of a final intent. `partial` when at least one command was acknowledged and the run stopped
/// before the end; `rejected` only when NO command had a proven effect; doubt is `uncertain`.
pub fn report_of(intent: &Intent, now_unix: i64, proof: TimeProof) -> Option<Vec<u8>> {
    let outcome = match intent.state {
        State::Done => Outcome::Applied,
        State::Rejected if intent.commands_acked == 0 => Outcome::Rejected,
        State::Rejected => Outcome::Partial,
        State::Uncertain => Outcome::Uncertain,
        State::Refused => Outcome::Refused,
        _ => return None,
    };
    let result = ChangeResult {
        v: 1,
        job_id: intent.job_id.clone(),
        change_id: intent.change_id.clone(),
        attempt: intent.attempt,
        authorization_id: intent.authorization_id.clone(),
        asset_id: intent.asset_id.clone(),
        outcome,
        refusal_code: intent.refusal_code.clone(),
        steps_total: intent.steps_total,
        steps_applied: intent.steps_applied(),
        commands_total: intent.commands_total,
        commands_attempted: intent.commands_attempted,
        commands_acked: intent.commands_acked,
        first_failed_index: intent.first_failed_index,
        base_sha256: intent.base_sha256.clone(),
        post_sha256: intent.post_sha256.clone(),
        time_proof: proof,
        started_at_unix: intent.started_at_unix,
        finished_at_unix: now_unix.max(intent.started_at_unix),
        output: String::new(),
        offline: intent.offline,
    };
    let bytes = payload(&result);
    // The SERVER's own parser must accept what leaves: a report it would refuse is a bug here.
    parse_report(&bytes).ok().map(|_| bytes)
}

/// Writes the report of a final intent (once). Idempotent: the report already kept is not rewritten.
pub async fn seal(
    store: &OrganizationStore,
    change_id: &str,
    time: &dyn TimeSource,
) -> Result<(), IntentError> {
    let Some(intent) = intent_log::get(store, change_id).await? else {
        return Err(IntentError::NotInState);
    };
    if intent.report.is_some() {
        return Ok(());
    }
    let (now, proof) = clock(time);
    let report = report_of(&intent, now, proof).ok_or(IntentError::NotInState)?;
    intent_log::set_report(store, change_id, &report, now).await
}

/// On start (and whenever no executor is alive for an open intent): every intent that is not final becomes
/// `uncertain` (a crash after the bytes left proves neither failure nor success; the AGENT NEVER sends the
/// commands again) and every final intent without a report gets one. `alive` are the changes an executor of
/// this process is running right now: they are not touched. Returns how many intents were closed in doubt.
pub async fn recover(
    store: &OrganizationStore,
    time: &dyn TimeSource,
    alive: &HashSet<String>,
) -> usize {
    let mut closed = 0;
    for intent in intent_log::open_intents(store).await.unwrap_or_default() {
        if alive.contains(&intent.change_id) {
            continue;
        }
        if intent_log::uncertain(store, &intent.change_id, clock(time).0)
            .await
            .is_ok()
        {
            closed += 1;
        }
    }
    for intent in intent_log::without_report(store).await.unwrap_or_default() {
        if !alive.contains(&intent.change_id) {
            let _ = seal(store, &intent.change_id, time).await;
        }
    }
    closed
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 03-T5c: a volume that filled before the intent was written is a CERTAIN failure (a refusal with a code the
    /// SERVER accepts), whereas any other storage failure says nothing and stays a silent stop. Each arm has its
    /// positive control in the others.
    #[test]
    fn a_full_volume_at_the_intent_is_a_refusal_and_other_storage_errors_are_not() {
        use tarantula_contracts::change::REFUSAL_CODES;
        assert_eq!(
            stop_of_intent_error(IntentError::StorageFull),
            Stop::Refused("storage_full")
        );
        assert!(REFUSAL_CODES.contains(&"storage_full"));
        assert_eq!(
            stop_of_intent_error(IntentError::Replay),
            Stop::Refused("replay")
        );
        assert_eq!(
            stop_of_intent_error(IntentError::Busy),
            Stop::Refused("busy")
        );
        for other in [IntentError::Storage, IntentError::NotInState] {
            assert_eq!(stop_of_intent_error(other), Stop::Storage, "{other:?}");
        }
    }
}

//! The jobs `change.apply` of the `JobSync` (04-T6): a change to equipment, handed out by the SERVER with the
//! steps and the signed `WriteAuthorization`. The AGENT decides by itself (`write_gate`), renders the commands
//! from the model it verified, writes them with the executor (`change_executor`: read before, intent, send,
//! read after, report) and reports with the closed codes of `TARANTULA_AGENT_CHANGE_RESULT_V1`.
//!
//! What differs from a collection (and why):
//!
//! * **Refusal is terminal, deferral is not.** A refusal (`refused` + code, nothing opened on the equipment) is
//!   recorded and reported. A paused volume is one (`storage_full`, 03-T5c, DEC-025): the SERVER sees the change
//!   fail; a refusal decided inside the task (after `JobStart`) is written with the reserve of the storage guard
//!   (`intent_log::record_refusal_with_reserve`), the gate's (before `JobStart`) as an ordinary write.
//!   `time_untrusted` and `not_yet_valid` are NOT refusals (DEC-036):
//!   the job waits here (`Inner.deferred`), is decided again at every session and every scheduler
//!   tick, and the authorization gains no time. The wait is also persisted (`change_deferrals`, review M4): a
//!   restart reads it back and the gate judges it again (validity, replay), so an `offline_ok` change does not
//!   depend on the process that deferred it.
//! * **Never repeated.** The intent of a change is unique (`change_intents`); a second delivery of the same
//!   change, or the same authorization, is never started. A restart in the middle leaves `uncertain` and the
//!   AGENT does not send anything again.
//! * **Result kept.** The report is written BEFORE it is sent and kept until the SERVER's receipt; a lease lost
//!   in the middle does not drop it (DEC-025), it is reported late and the SERVER decides what it is worth.
//! * **Online or offline.** With a session the AGENT asks `JobStart` first (the SERVER recalculates state and
//!   grant now); only a job whose authorization carries `offline_ok` may run without it (DEC-020).

use std::collections::HashSet;

use prost::Message;
use tokio::net::TcpStream;

use tarantula_contracts::change::MAX_STEPS;

use super::*;
use crate::{
    change_executor::{self, Job as ChangeJob, Plan, Stop, refusal_of},
    collector::TransportError,
    intent_log::{self, NewIntent, State as IntentState},
    write_gate::{Authorization, Code, Decision, Facts, PackageState, decide},
};

type Session<'a> = Option<(Out<'a>, In<'a>)>;

/// A change running in this process.
pub(super) struct RunningChange {
    job_id: String,
    fencing_token: u64,
    running: Running,
}

/// A change whose gate said to wait.
pub(super) struct Deferred {
    organization: String,
    assignment: crate::protocol::JobAssignment,
}

const MAX_DEFERRED: usize = 64;

/// Takes a change out of the running set when its task ends, however it ends.
struct Forget {
    inner: Arc<Inner>,
    key: (String, String),
}

impl Drop for Forget {
    fn drop(&mut self) {
        if let Ok(mut changes) = self.inner.changes.lock() {
            changes.remove(&self.key);
        }
    }
}

/// The organizations a session is driving (see `Inner.sessions`); the count goes back when the pass ends.
pub(super) struct Driving {
    inner: Arc<Inner>,
    organizations: Vec<String>,
}

impl Drop for Driving {
    fn drop(&mut self) {
        if let Ok(mut sessions) = self.inner.sessions.lock() {
            for organization in &self.organizations {
                if let Some(count) = sessions.get_mut(organization) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        sessions.remove(organization);
                    }
                }
            }
        }
    }
}

/// What the SERVER's answer to `JobStart` means for a change (04-T6, review H1). `None` is NO answer (the
/// transport or the session failed); a code the SERVER answered with is never read as "no answer", and what
/// is not known is not "try again": the write is a one-way door, so only a clear OK (or, for an authorization
/// that allows offline writing, the absence of an answer) opens it.
#[derive(Debug, Eq, PartialEq)]
enum Start {
    /// Accepted: run under this lease.
    Run(u32),
    /// Run without the SERVER (DEC-020): only for an authorization with `offline_ok`.
    Offline,
    /// Not started and not refused: decided again at the next session.
    Wait,
    /// Not started: a terminal refusal with this code.
    Refuse(Code),
}

fn start_answer(answer: Option<Verdict>, offline_ok: bool) -> Start {
    match answer {
        Some(Verdict::Ok { lease_seconds }) if lease_seconds > 0 => Start::Run(lease_seconds),
        // A transient failure is "no answer", and only an authorization that allows it goes on without one.
        None | Some(Verdict::Unavailable) if offline_ok => Start::Offline,
        None | Some(Verdict::Unavailable) => Start::Wait,
        Some(Verdict::CancelRequested | Verdict::Stale) => Start::Refuse("revoked"),
        Some(Verdict::Expired) => Start::Refuse("expired"),
        // Refused, rejected, pending (a start is never pending), an OK without a lease, a code never seen.
        Some(_) => Start::Refuse("not_authorized"),
    }
}

fn reborrow<'s, 'a: 's>(session: &'s mut Session<'a>) -> Session<'s> {
    session.as_mut().map(|(out, input)| (*out, &mut **input))
}

/// The transport a change writes over: the same two as a collection, behind one type.
enum Link {
    Ssh(Box<SshTransport>),
    Telnet(Box<TelnetTransport<TcpStream>>),
}

impl Transport for Link {
    async fn send_line(&mut self, line: &str) -> Result<(), TransportError> {
        match self {
            Self::Ssh(transport) => transport.send_line(line).await,
            Self::Telnet(transport) => transport.send_line(line).await,
        }
    }

    async fn send_key(&mut self, key: &str) -> Result<(), TransportError> {
        match self {
            Self::Ssh(transport) => transport.send_key(key).await,
            Self::Telnet(transport) => transport.send_key(key).await,
        }
    }

    async fn read_chunk(
        &mut self,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        match self {
            Self::Ssh(transport) => transport.read_chunk(max_bytes, timeout).await,
            Self::Telnet(transport) => transport.read_chunk(max_bytes, timeout).await,
        }
    }

    async fn close(&mut self) {
        match self {
            Self::Ssh(transport) => transport.close().await,
            Self::Telnet(transport) => transport.close().await,
        }
    }
}

/// What the gate and the preparation decided.
enum Judged {
    Go(Box<Ready>),
    /// A terminal refusal, with the id of the authorization when it was verified.
    Refuse(Code, Option<[u8; 16]>),
    Defer(&'static str),
}

struct Ready {
    authorization: Authorization,
    plan: Plan,
    task: Task,
}

/// The refusal a failure of the preparation (target, credential) is reported with.
fn preparation_refusal(code: &str) -> Code {
    match code {
        "telnet_not_allowed" => "telnet_not_enabled",
        "invalid_target" => "scope",
        _ => "credential_unavailable",
    }
}

impl JobSync {
    // ---- the gate -----------------------------------------------------------------------------

    async fn judge_change(
        &self,
        jobs: &OrgJobs,
        assignment: &crate::protocol::JobAssignment,
        mut session: Session<'_>,
    ) -> Result<Judged, AgentSyncError> {
        let organization = jobs.store.organization_id();
        let time = &self.inner.time;
        // 1. The authorization, verified before any field of it is read.
        let Some(verifier) = self.inner.write_verifier.as_ref() else {
            return Ok(Judged::Refuse("not_authorized", None));
        };
        let authorization = match verifier.verify(&assignment.write_authorization) {
            Ok(authorization) => authorization,
            Err(code) => return Ok(Judged::Refuse(code, None)),
        };
        let id = Some(authorization.id());
        let refuse = |code: Code| Ok(Judged::Refuse(code, id));
        // 2. The model the SERVER named, as published, and the commands rendered from IT.
        let Ok(model_hash) = <[u8; 32]>::try_from(assignment.model_sha256.as_slice()) else {
            return refuse("model_mismatch");
        };
        let Ok(published) = Published::open(&assignment.model, &model_hash) else {
            return refuse("model_mismatch");
        };
        let steps: Vec<(String, BTreeMap<String, String>)> = assignment
            .change_steps
            .iter()
            .take(MAX_STEPS + 1)
            .map(|step| {
                (
                    step.action.clone(),
                    step.params
                        .iter()
                        .map(|param| (param.name.clone(), param.value.clone()))
                        .collect(),
                )
            })
            .collect();
        let plan = match Plan::build(&published, &steps) {
            Ok(plan) => plan,
            Err(code) => return refuse(code),
        };
        // 3. The window the job was accepted with (DEC-071), judged against trusted time.
        match judge(assignment.authorized_until_unix_seconds, time.now()) {
            Validity::Valid => {}
            Validity::Expired => return refuse("expired"),
            Validity::Unproven => return Ok(Judged::Defer("time_untrusted")),
        }
        // 4. The signed package (DEC-026/036) and what this AGENT knows locally.
        let (package_state, view) = match package::load_view(&jobs.store).await {
            Ok(Some(view)) => match view.authorize(&assignment.asset_id, time.now()) {
                Ok(()) => {
                    let policy = view.transport_policy(&assignment.asset_id);
                    (
                        PackageState::Assigned {
                            telnet_organization_enabled: policy.telnet_organization_enabled,
                            telnet_asset_enabled: policy.telnet_asset_enabled,
                        },
                        Some(view),
                    )
                }
                Err(suspension) => (PackageState::Suspended(suspension), None),
            },
            Ok(None) => (PackageState::Missing, None),
            Err(suspension) => (PackageState::Suspended(suspension), None),
        };
        let used = intent_log::authorization_used(&jobs.store, &authorization.id()).await
            || intent_log::get(&jobs.store, &assignment.change_id)
                .await
                .map_or(true, |known| known.is_some());
        let digest = plan.digest();
        let facts = Facts {
            organization_id: organization,
            asset_id: &assignment.asset_id,
            change_id: &assignment.change_id,
            attempt: assignment.attempt,
            model_sha256: &model_hash,
            action_digest: &digest,
            transport: plan.transport(),
            package: package_state,
            already_used: used,
            session: session.is_some(),
            time: time.now(),
            storage_paused: jobs
                .store
                .storage_guard()
                .is_some_and(|guard| !guard.allows_new_work()),
        };
        match decide(&authorization, &facts) {
            Decision::Go => {}
            Decision::Refuse(code) => return refuse(code),
            Decision::Defer(why) => return Ok(Judged::Defer(why)),
        }
        // 5. The target and the credential (only now: a refusal opens no socket and asks no credential).
        let Some(view) = view else {
            return refuse("scope");
        };
        let Some(config_flow) = published
            .model
            .flows
            .iter()
            .find(|(_, flow)| {
                flow.transport == plan.transport()
                    && flow.capability == ModelCapability::ConfigCollect
            })
            .map(|(name, _)| name.clone())
        else {
            // No way to read the configuration back: the base cannot be proven, so nothing is written.
            return refuse("precondition_failed");
        };
        let transport = plan.transport();
        let task = match self
            .prepare_target(
                jobs,
                assignment,
                (published, transport, config_flow, schedule::Kind::Config),
                &view,
                reborrow(&mut session),
            )
            .await?
        {
            Ok(task) => task,
            Err(Refusal::Fail(code)) => return refuse(preparation_refusal(&code)),
            Err(Refusal::Wait(_)) => return Ok(Judged::Defer("target_unavailable")),
        };
        Ok(Judged::Go(Box::new(Ready {
            authorization,
            plan,
            task,
        })))
    }

    // ---- entry points -------------------------------------------------------------------------

    /// A change handed out in a session (`poll`) or decided again after a deferral.
    pub(super) async fn take_change(
        &self,
        jobs: &OrgJobs,
        assignment: crate::protocol::JobAssignment,
        session: Session<'_>,
    ) -> Result<(), AgentSyncError> {
        // Never twice: a change with an intent is done, running or waiting for its report. A store that cannot
        // answer is not an answer: fail closed.
        match intent_log::get(&jobs.store, &assignment.change_id).await {
            Ok(None) => {}
            Ok(Some(_)) | Err(_) => {
                self.inner.log.warn(
                    "change_not_started",
                    &[
                        ("organization", Field::Str(jobs.store.organization_id())),
                        ("job", Field::Str(&assignment.job_id)),
                        ("reason", Field::Str("change_already_held")),
                    ],
                );
                return Ok(());
            }
        }
        self.dispatch_change(jobs, assignment, session, false).await
    }

    async fn dispatch_change(
        &self,
        jobs: &OrgJobs,
        assignment: crate::protocol::JobAssignment,
        mut session: Session<'_>,
        retrying: bool,
    ) -> Result<(), AgentSyncError> {
        match self
            .judge_change(jobs, &assignment, reborrow(&mut session))
            .await?
        {
            Judged::Go(ready) => self.start_change(jobs, assignment, *ready, session).await,
            // Without a session a retry cannot tell `offline_ok`: the job keeps waiting for one.
            Judged::Refuse("offline_not_allowed", _) if retrying && session.is_none() => {
                self.defer(jobs, assignment, "waiting_for_session").await;
                Ok(())
            }
            Judged::Refuse(code, id) => {
                self.refuse_change(jobs, &assignment, code, id, session)
                    .await
            }
            Judged::Defer(why) => {
                self.defer(jobs, assignment, why).await;
                Ok(())
            }
        }
    }

    /// The change waits: in memory for the next decision and in the local state, so that a restart does not lose
    /// it (04-T6 review M4; only an authorization with `offline_ok` can be decided again without a session).
    async fn defer(
        &self,
        jobs: &OrgJobs,
        assignment: crate::protocol::JobAssignment,
        why: &'static str,
    ) {
        self.inner.log.warn(
            "change_deferred",
            &[
                ("organization", Field::Str(jobs.store.organization_id())),
                ("job", Field::Str(&assignment.job_id)),
                ("reason", Field::Str(why)),
            ],
        );
        let organization = jobs.store.organization_id();
        let kept = {
            let Ok(mut deferred) = self.inner.deferred.lock() else {
                return;
            };
            if deferred.iter().any(|held| {
                held.organization == organization
                    && held.assignment.change_id == assignment.change_id
            }) {
                return;
            }
            if deferred.len() >= MAX_DEFERRED {
                // Not kept: nothing was written and the SERVER's window closes the job, but it is said (review M4).
                self.inner.log.warn(
                    "change_deferral_dropped",
                    &[
                        ("organization", Field::Str(organization)),
                        ("job", Field::Str(&assignment.job_id)),
                        ("reason", Field::Str(why)),
                    ],
                );
                return;
            }
            let kept = (assignment.change_id.clone(), assignment.encode_to_vec());
            deferred.push(Deferred {
                organization: organization.to_owned(),
                assignment,
            });
            kept
        };
        if intent_log::defer(
            &jobs.store,
            &kept.0,
            &kept.1,
            observed_now(&*self.inner.time),
        )
        .await
        .is_err()
        {
            // Still waits in memory (as before the persistence existed), but a restart would lose it: said.
            self.inner.log.error(
                "change_deferral_not_persisted",
                &[("organization", Field::Str(organization))],
            );
        }
    }

    /// The change is not waiting any more (it started, was refused or was dropped): its row goes away.
    async fn settle(&self, jobs: &OrgJobs, change_id: &str) {
        let organization = jobs.store.organization_id();
        // An unreadable list is "still waiting": the row stays, which is the safe side.
        let waiting = self.inner.deferred.lock().map_or(true, |deferred| {
            deferred.iter().any(|held| {
                held.organization == organization && held.assignment.change_id == change_id
            })
        });
        if !waiting {
            let _ = intent_log::undefer(&jobs.store, change_id).await;
        }
    }

    /// Reads back, once per process and organization, the changes that were waiting when the previous process
    /// stopped. A change that already has an intent is NOT resumed (the intent decides: a doubt stays `uncertain`,
    /// a final one is final); what does not decode, or does not fit the list, is dropped, said in the log. What
    /// stays waits for the same decision as any other: the gate judges the validity again.
    async fn reload_deferred(&self, jobs: &OrgJobs) {
        let organization = jobs.store.organization_id();
        let first = self
            .inner
            .reloaded
            .lock()
            .is_ok_and(|mut reloaded| reloaded.insert(organization.to_owned()));
        if !first {
            return;
        }
        let rows = match intent_log::deferrals(&jobs.store).await {
            Ok(rows) => rows,
            Err(_) => {
                // Try again at the next pass: a change that waits is never forgotten for want of one read.
                if let Ok(mut reloaded) = self.inner.reloaded.lock() {
                    reloaded.remove(organization);
                }
                self.inner.log.error(
                    "change_deferrals_not_loaded",
                    &[("organization", Field::Str(organization))],
                );
                return;
            }
        };
        for row in rows {
            let assignment = crate::protocol::JobAssignment::decode(row.assignment.as_slice())
                .ok()
                .filter(|assignment| assignment.change_id == row.change_id);
            let decided = !matches!(intent_log::get(&jobs.store, &row.change_id).await, Ok(None));
            let (Some(assignment), false) = (assignment, decided) else {
                self.inner.log.warn(
                    "change_deferral_dropped",
                    &[
                        ("organization", Field::Str(organization)),
                        ("change", Field::Str(&row.change_id)),
                        ("reason", Field::Str("unreadable_or_already_held")),
                    ],
                );
                let _ = intent_log::undefer(&jobs.store, &row.change_id).await;
                continue;
            };
            let kept = self.inner.deferred.lock().is_ok_and(|mut deferred| {
                // Waiting already (it was offered again before this read): one entry, one row.
                if deferred.iter().any(|held| {
                    held.organization == organization
                        && held.assignment.change_id == assignment.change_id
                }) {
                    return true;
                }
                if deferred.len() >= MAX_DEFERRED {
                    return false;
                }
                deferred.push(Deferred {
                    organization: organization.to_owned(),
                    assignment: assignment.clone(),
                });
                true
            });
            if !kept {
                self.inner.log.warn(
                    "change_deferral_dropped",
                    &[
                        ("organization", Field::Str(organization)),
                        ("job", Field::Str(&assignment.job_id)),
                        ("reason", Field::Str("deferred_list_full")),
                    ],
                );
                let _ = intent_log::undefer(&jobs.store, &row.change_id).await;
            }
        }
    }

    /// Marks the organizations a session is about to drive until the guard is dropped.
    pub(super) fn driving(&self, organizations: &[String]) -> Driving {
        if let Ok(mut sessions) = self.inner.sessions.lock() {
            for organization in organizations {
                *sessions.entry(organization.clone()).or_insert(0) += 1;
            }
        }
        Driving {
            inner: Arc::clone(&self.inner),
            organizations: organizations.to_vec(),
        }
    }

    fn session_active(&self, organization: &str) -> bool {
        // An unreadable flag is "a session is active": the safe side is NOT to retry without one.
        self.inner
            .sessions
            .lock()
            .map_or(true, |sessions| sessions.contains_key(organization))
    }

    /// Test hook (feature `diagnostics`): the organization is driven by a session until the guard drops.
    #[cfg(feature = "diagnostics")]
    pub fn diagnostics_hold_session(&self, organization: &str) -> impl Drop + use<> {
        self.driving(&[organization.to_owned()])
    }

    /// Test hook (feature `diagnostics`): whether a session is driving the organization now.
    #[cfg(feature = "diagnostics")]
    pub fn diagnostics_session_active(&self, organization: &str) -> bool {
        self.session_active(organization)
    }

    /// Decides again the changes of this organization that were waiting (time proven, a session). A change that was waiting from an older process and finds the volume paused is refused `storage_full` here.
    pub(super) async fn retry_deferred(
        &self,
        jobs: &OrgJobs,
        mut session: Session<'_>,
    ) -> Result<(), AgentSyncError> {
        let organization = jobs.store.organization_id();
        let waiting: Vec<Deferred> = match self.inner.deferred.lock() {
            Ok(mut deferred) => {
                let (mine, others): (Vec<_>, Vec<_>) = std::mem::take(&mut *deferred)
                    .into_iter()
                    .partition(|held| held.organization == organization);
                *deferred = others;
                mine
            }
            Err(_) => return Ok(()),
        };
        let mut waiting = waiting.into_iter();
        while let Some(held) = waiting.next() {
            let change_id = held.assignment.change_id.clone();
            let result = self
                .dispatch_change(jobs, held.assignment, reborrow(&mut session), true)
                .await;
            // Decided (or waiting again, which `defer` kept): either way the row says the truth.
            self.settle(jobs, &change_id).await;
            if let Err(error) = result {
                // The session failed: the ones not reached keep waiting (their rows are still here).
                if let Ok(mut deferred) = self.inner.deferred.lock() {
                    deferred.extend(waiting);
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// Test hook (feature `diagnostics`): hands a change to the AGENT outside a session, as an offline start
    /// after a delivery would. Without a session only an authorization with `offline_ok` writes.
    #[cfg(feature = "diagnostics")]
    pub async fn diagnostics_take_change(
        &self,
        organization: &str,
        assignment: crate::protocol::JobAssignment,
    ) {
        if let Some(jobs) = self.inner.organizations.get(organization) {
            let _ = self.take_change(jobs, assignment, None).await;
        }
    }

    /// The scheduler's tick of an organization (no session needed): closes in doubt what died with the
    /// previous process and decides again what was waiting. Only a job whose authorization carries
    /// `offline_ok` can start here (DEC-020), and only while NO session drives the organization: with one, the
    /// session decides again (`retry_deferred(Some(..))`, which can ask the SERVER first), review M1.
    pub async fn run_deferred_changes(&self, organization: &str) {
        let Some(jobs) = self.inner.organizations.get(organization) else {
            return;
        };
        self.recover_changes(jobs).await;
        if !self.session_active(organization) {
            let _ = self.retry_deferred(jobs, None).await;
        }
    }

    // ---- refusal ------------------------------------------------------------------------------

    async fn refuse_change(
        &self,
        jobs: &OrgJobs,
        assignment: &crate::protocol::JobAssignment,
        code: Code,
        authorization_id: Option<[u8; 16]>,
        session: Session<'_>,
    ) -> Result<(), AgentSyncError> {
        let offline = session.is_none();
        if record_refusal(
            &jobs.store,
            &self.inner.time,
            assignment,
            code,
            authorization_id,
            offline,
        )
        .await
        .is_err()
        {
            self.inner.log.error(
                "change_refusal_not_recorded",
                &[
                    ("organization", Field::Str(jobs.store.organization_id())),
                    ("job", Field::Str(&assignment.job_id)),
                    ("reason", Field::Str(code)),
                ],
            );
        }
        self.inner.log.warn(
            "change_refused",
            &[
                ("organization", Field::Str(jobs.store.organization_id())),
                ("job", Field::Str(&assignment.job_id)),
                ("reason", Field::Str(code)),
            ],
        );
        if let Some((out, input)) = session {
            self.flush_changes(jobs, out, input).await?;
        }
        Ok(())
    }

    // ---- start ---------------------------------------------------------------------------------

    async fn start_change(
        &self,
        jobs: &OrgJobs,
        assignment: crate::protocol::JobAssignment,
        ready: Ready,
        mut session: Session<'_>,
    ) -> Result<(), AgentSyncError> {
        let organization = jobs.store.organization_id();
        let log = &self.inner.log;
        let token = assignment.fencing_token;
        let authorization_id = ready.authorization.id();
        // The validity is judged ONE MORE time right before the start: the credential and the package took
        // their time since the gate, and a change is never started after the authorization it was given.
        match judge(ready.authorization.valid_until(), self.inner.time.now()) {
            Validity::Valid => {}
            Validity::Expired => {
                return self
                    .refuse_change(
                        jobs,
                        &assignment,
                        "expired",
                        Some(authorization_id),
                        session,
                    )
                    .await;
            }
            Validity::Unproven => {
                self.defer(jobs, assignment, "time_untrusted").await;
                return Ok(());
            }
        }
        // The lease is renewed once per session: one shorter than the interval plus the margin would stop the
        // write by itself before the first renewal. Refused before anything is opened (review M3), as a
        // collection fails with `sync_interval_exceeds_lease` (the closed list of codes has no better one).
        if session.is_some()
            && Duration::from_secs(u64::from(assignment.lease_seconds))
                < self.inner.sync_interval + self.inner.margin
        {
            log.warn(
                "change_lease_too_short",
                &[
                    ("organization", Field::Str(organization)),
                    ("job", Field::Str(&assignment.job_id)),
                ],
            );
            return self
                .refuse_change(
                    jobs,
                    &assignment,
                    "precondition_failed",
                    Some(authorization_id),
                    session,
                )
                .await;
        }
        let offline_ok = ready.authorization.offline_ok();
        let sent = Instant::now();
        // What came back: `None` is NO answer (a failed transport or a session the SERVER ended). A session that
        // failed is not used again; the error is returned at the end so the pass stops.
        let mut broken = None;
        let mut answer = None;
        if let Some((out, input)) = session.as_mut() {
            match job_call(
                out,
                input,
                organization,
                &assignment.job_id,
                token,
                agent_frame::Body::JobStart(JobStart {
                    organization_id: organization.as_bytes().to_vec(),
                    job_id: assignment.job_id.clone(),
                    fencing_token: token,
                }),
            )
            .await
            {
                Ok(verdict) => answer = Some(verdict),
                // The SERVER ended the session saying no: that is an answer.
                Err(error @ AgentSyncError::Rejected { .. }) => {
                    answer = Some(Verdict::Refused);
                    broken = Some(error);
                }
                Err(error) => broken = Some(error),
            }
        } else if !offline_ok {
            // Defensive: the gate already refuses this (`offline_not_allowed`).
            return Ok(());
        }
        let session = if broken.is_some() { None } else { session };
        let mut lease_seconds = 0;
        let stop = match start_answer(answer, offline_ok) {
            Start::Run(lease) => {
                lease_seconds = lease;
                false
            }
            Start::Offline => false,
            Start::Wait => {
                self.defer(jobs, assignment.clone(), "start_unanswered")
                    .await;
                true
            }
            Start::Refuse(code) => {
                self.refuse_change(jobs, &assignment, code, Some(authorization_id), session)
                    .await?;
                true
            }
        };
        if stop {
            return broken.map_or(Ok(()), Err);
        }
        let offline = lease_seconds == 0;
        let (deadline_tx, deadline_rx) = watch::channel(if offline {
            Instant::now() + Duration::from_secs(schedule::MAX_RUN_SECONDS)
        } else {
            deadline(sent, lease_seconds, self.inner.margin)
        });
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let progress = Arc::new(AtomicU32::new(0));
        let stopped = Arc::new(AtomicBool::new(false));
        let key = (organization.to_owned(), assignment.change_id.clone());
        if let Ok(mut changes) = self.inner.changes.lock() {
            changes.insert(
                key.clone(),
                RunningChange {
                    job_id: assignment.job_id.clone(),
                    fencing_token: token,
                    running: Running {
                        deadline: deadline_tx,
                        cancel: cancel_tx,
                        progress: Arc::clone(&progress),
                        stopped,
                        lease_seconds,
                    },
                },
            );
        }
        let mut task = ready.task;
        task.deadline = deadline_rx;
        task.cancel = cancel_rx;
        task.progress = progress;
        let forget = Forget {
            inner: Arc::clone(&self.inner),
            key,
        };
        let change_id = assignment.change_id.clone();
        tokio::spawn(async move {
            // Even a panic of the executor takes the change out of the running set (the intent is then closed
            // in doubt by `recover_changes`, never left "alive" forever).
            let _forget = forget;
            execute_change(
                task,
                ready.plan,
                ready.authorization,
                &change_id,
                token,
                offline,
            )
            .await;
        });
        broken.map_or(Ok(()), Err)
    }

    // ---- results ------------------------------------------------------------------------------

    pub(super) fn running_changes(&self) -> usize {
        self.inner.changes.lock().map_or(0, |changes| changes.len())
    }

    /// Whatever no executor of this process is running is closed in doubt and gets its report.
    pub(super) async fn recover_changes(&self, jobs: &OrgJobs) {
        // Only the changes of THIS organization are alive for it: another one may use the same change id (L6).
        let organization = jobs.store.organization_id();
        let alive: HashSet<String> = self
            .inner
            .changes
            .lock()
            .map(|changes| {
                changes
                    .keys()
                    .filter(|(owner, _)| owner == organization)
                    .map(|(_, change_id)| change_id.clone())
                    .collect()
            })
            .unwrap_or_default();
        let closed = change_executor::recover(&jobs.store, &*self.inner.time, &alive).await;
        // After the doubts are closed: a waiting change whose intent exists is never resumed.
        self.reload_deferred(jobs).await;
        if closed > 0 {
            self.inner.log.warn(
                "changes_closed_in_doubt",
                &[
                    ("organization", Field::Str(jobs.store.organization_id())),
                    ("changes", Field::Num(closed as u64)),
                ],
            );
        }
    }

    /// Sends the report of every change that has one waiting for the SERVER's receipt.
    pub(super) async fn flush_changes(
        &self,
        jobs: &OrgJobs,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<(), AgentSyncError> {
        let organization = jobs.store.organization_id();
        for intent in intent_log::pending_reports(&jobs.store)
            .await
            .unwrap_or_default()
        {
            let Some(report) = intent.report.clone() else {
                continue;
            };
            let (kind, code) = match intent.state {
                IntentState::Done => (JobOutcome::Completed, "applied".to_owned()),
                IntentState::Rejected if intent.commands_acked > 0 => {
                    (JobOutcome::Failed, "partial".to_owned())
                }
                IntentState::Rejected => (JobOutcome::Failed, "rejected".to_owned()),
                IntentState::Refused => (
                    JobOutcome::Failed,
                    safe_code(intent.refusal_code.as_deref().unwrap_or("refused")),
                ),
                IntentState::Uncertain => (JobOutcome::Uncertain, "uncertain".to_owned()),
                _ => continue,
            };
            let verdict = job_call(
                out,
                input,
                organization,
                &intent.job_id,
                intent.fencing_token,
                agent_frame::Body::JobFinish(JobFinish {
                    organization_id: organization.as_bytes().to_vec(),
                    job_id: intent.job_id.clone(),
                    fencing_token: intent.fencing_token,
                    outcome: kind as i32,
                    code,
                    report,
                }),
            )
            .await?;
            let now = observed_now(&*self.inner.time);
            match verdict {
                Verdict::Ok { .. } => {
                    let _ = intent_log::receipted(&jobs.store, &intent.change_id, now).await;
                    self.inner.log.info(
                        "change_reported",
                        &[
                            ("organization", Field::Str(organization)),
                            ("job", Field::Str(&intent.job_id)),
                        ],
                    );
                }
                // The SERVER said no for good (another AGENT, an old token): the result stays here.
                Verdict::Stale | Verdict::Expired | Verdict::Rejected => {
                    let _ = intent_log::declined(&jobs.store, &intent.change_id, now).await;
                    self.inner.log.warn(
                        "change_report_declined",
                        &[
                            ("organization", Field::Str(organization)),
                            ("job", Field::Str(&intent.job_id)),
                        ],
                    );
                }
                Verdict::Pending
                | Verdict::Unavailable
                | Verdict::Refused
                | Verdict::Unknown
                | Verdict::CancelRequested => {}
            }
        }
        Ok(())
    }

    /// Renews the lease of the changes running here (the AGENT stops by itself when it lapses).
    pub(super) async fn renew_changes(
        &self,
        jobs: &OrgJobs,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<(), AgentSyncError> {
        let organization = jobs.store.organization_id();
        let running: Vec<(String, String, u64, u32, u32)> = match self.inner.changes.lock() {
            Ok(changes) => changes
                .iter()
                .filter(|((owner, _), held)| {
                    owner == organization && held.running.lease_seconds > 0
                })
                .map(|((_, change_id), held)| {
                    (
                        change_id.clone(),
                        held.job_id.clone(),
                        held.fencing_token,
                        held.running.progress.load(Ordering::SeqCst),
                        held.running.lease_seconds,
                    )
                })
                .collect(),
            Err(_) => return Ok(()),
        };
        for (change_id, job_id, token, progress, lease_seconds) in running {
            let sent = Instant::now();
            let verdict = job_call(
                out,
                input,
                organization,
                &job_id,
                token,
                agent_frame::Body::JobProgress(JobProgress {
                    organization_id: organization.as_bytes().to_vec(),
                    job_id: job_id.clone(),
                    fencing_token: token,
                    percent: progress.min(99),
                }),
            )
            .await?;
            let Ok(changes) = self.inner.changes.lock() else {
                continue;
            };
            let Some(held) = changes.get(&(organization.to_owned(), change_id)) else {
                continue;
            };
            match verdict {
                // Nothing cancels a write that started: the lease is refreshed either way.
                Verdict::Ok { lease_seconds } => {
                    let _ = held.running.deadline.send(deadline(
                        sent,
                        lease_seconds,
                        self.inner.margin,
                    ));
                }
                Verdict::CancelRequested => {
                    let _ = held.running.deadline.send(deadline(
                        sent,
                        lease_seconds,
                        self.inner.margin,
                    ));
                }
                // The lease is gone: stop sending (the result stays, it is reported late).
                Verdict::Stale | Verdict::Expired | Verdict::Rejected => {
                    held.running.stopped.store(true, Ordering::SeqCst);
                    let _ = held.running.cancel.send(true);
                }
                Verdict::Pending | Verdict::Unavailable | Verdict::Refused | Verdict::Unknown => {}
            }
        }
        Ok(())
    }
}

/// A refusal that needs no intent: written final, with its report, for the next session to send.
async fn record_refusal(
    store: &OrganizationStore,
    time: &Arc<dyn TimeSource + Send>,
    assignment: &crate::protocol::JobAssignment,
    code: Code,
    authorization_id: Option<[u8; 16]>,
    offline: bool,
) -> Result<(), intent_log::IntentError> {
    let steps = u32::try_from(assignment.change_steps.len())
        .unwrap_or(u32::MAX)
        .clamp(1, u32::try_from(MAX_STEPS).unwrap_or(20));
    let sizes = vec![0_u32; steps as usize];
    let authorization_id = authorization_id.unwrap_or([0; 16]);
    let job = ChangeJob {
        change_id: &assignment.change_id,
        job_id: &assignment.job_id,
        attempt: assignment.attempt,
        fencing_token: assignment.fencing_token,
        authorization_id,
        asset_id: &assignment.asset_id,
        expected_base: [0; 32],
        config_flow: "",
        offline,
        verify_read: false,
        valid_until: 0,
    };
    let report = change_executor::refusal_report(&job, steps, code, &**time);
    intent_log::record_refusal(
        store,
        &NewIntent {
            change_id: &assignment.change_id,
            job_id: &assignment.job_id,
            attempt: assignment.attempt,
            fencing_token: assignment.fencing_token,
            authorization_id: &authorization_id,
            asset_id: &assignment.asset_id,
            step_commands: &sizes,
            base_sha256: None,
            offline,
            now_unix: observed_now(&**time),
        },
        code,
        &report,
    )
    .await
}

/// The connection of a change: the same two transports as a collection (a REST change does not exist).
async fn connect(task: &Task, access: Access) -> Result<Link, &'static str> {
    match access {
        Access::Ssh(auth) => {
            let mut config = SshConfig::new(task.address);
            let binding = HostKeyBinding::new(
                Arc::clone(&task.store),
                &task.asset_id,
                HostKeyPolicy::Deny,
                observed_now(&*task.time),
            )
            .map_err(|error| error.code())?;
            config.known_host_key_algorithms =
                binding.approved_algorithms().await.unwrap_or_default();
            let attempts = AuthAttempts {
                store: &task.store,
                asset_id: &task.asset_id,
                credential_ref: &task.credential_ref,
                max_failures: SSH_MAX_FAILURES,
                cooldown_secs: SSH_COOLDOWN_SECONDS,
                now_unix: observed_now(&*task.time),
            };
            SshTransport::connect(&config, &auth, Box::new(binding), &attempts)
                .await
                .map(|transport| Link::Ssh(Box::new(transport)))
                .map_err(|error| error.code())
        }
        Access::Telnet => TelnetTransport::connect(
            task.address,
            &task.policy,
            &task.log,
            TelnetConfig::default(),
        )
        .await
        .map(|transport| Link::Telnet(Box::new(transport)))
        .map_err(|error| CollectError::Transport(error).code()),
        Access::Rest(_) | Access::Snmp(_) => Err("transport_unsupported"),
    }
}

enum Interrupted {
    /// The lease lapsed or was taken back: the work future was dropped where it stood.
    Stopped,
}

/// Runs one change to its end and leaves the result (a final intent and its report) in the local state.
async fn execute_change(
    mut task: Task,
    plan: Plan,
    authorization: Authorization,
    change_id: &str,
    fencing_token: u64,
    offline: bool,
) {
    let credentials = std::mem::take(&mut task.credentials);
    let access = std::mem::replace(&mut task.access, Access::Telnet);
    task.progress.store(10, Ordering::SeqCst);
    let deadline = deadline_passed(task.deadline.clone());
    let stop = cancelled(task.cancel.clone());
    let task = &task;
    let job = ChangeJob {
        change_id,
        job_id: &task.job_id,
        attempt: task.attempt,
        fencing_token,
        authorization_id: authorization.id(),
        asset_id: &task.asset_id,
        expected_base: authorization.expected_base(),
        config_flow: &task.flow,
        offline,
        verify_read: authorization.body().verify_read,
        valid_until: authorization.valid_until(),
    };
    let work = async {
        let link = connect(task, access)
            .await
            .map_err(|code| Stop::Refused(refusal_of(code)))?;
        task.progress.store(50, Ordering::SeqCst);
        let mut collector = Collector::new(&task.published, link, credentials, task.engine)
            .map_err(|_| Stop::Refused("action_not_writable"))?;
        let result = change_executor::run(
            &task.store,
            &mut collector,
            &task.published,
            &plan,
            &job,
            &*task.time,
        )
        .await;
        collector.close().await;
        result
    };
    tokio::pin!(work, deadline, stop);
    let ended = tokio::select! {
        biased;
        () = &mut deadline => Err(Interrupted::Stopped),
        () = &mut stop => Err(Interrupted::Stopped),
        result = &mut work => Ok(result),
    };
    task.progress.store(90, Ordering::SeqCst);
    let state = match ended {
        Ok(Ok(())) => "finished",
        Ok(Err(Stop::Refused(code))) => {
            refuse_in_task(task, &job, plan.step_commands().len(), code).await;
            "refused"
        }
        Ok(Err(Stop::Storage)) => "storage_failed",
        // The future was dropped wherever it stood: an intent that is not final is in doubt (never repeated),
        // and no intent means no byte was written.
        Err(Interrupted::Stopped) => {
            match intent_log::get(&task.store, change_id).await {
                Ok(Some(_)) => {
                    let _ =
                        intent_log::uncertain(&task.store, change_id, observed_now(&*task.time))
                            .await;
                    let _ = change_executor::seal(&task.store, change_id, &*task.time).await;
                }
                Ok(None) => {
                    refuse_in_task(
                        task,
                        &job,
                        plan.step_commands().len(),
                        "precondition_failed",
                    )
                    .await;
                }
                Err(_) => {}
            }
            "interrupted"
        }
    };
    task.log.info(
        "change_executed",
        &[
            ("organization", Field::Str(&task.organization)),
            ("job", Field::Str(&task.job_id)),
            ("state", Field::Str(state)),
        ],
    );
}

/// A terminal refusal decided inside the task (the read before, the connection): no intent exists.
async fn refuse_in_task(task: &Task, job: &ChangeJob<'_>, steps: usize, code: Code) {
    let steps = u32::try_from(steps)
        .unwrap_or(u32::MAX)
        .clamp(1, u32::try_from(MAX_STEPS).unwrap_or(20));
    let report = change_executor::refusal_report(job, steps, code, &*task.time);
    let sizes = vec![0_u32; steps as usize];
    // After the SERVER confirmed `JobStart` (online) a lost refusal reads as `uncertain` at the lease: it is the write
    // worth the reserve of the storage guard (the gate's refusals are written without it).
    let recorded = intent_log::record_refusal_with_reserve(
        &task.store,
        &NewIntent {
            change_id: job.change_id,
            job_id: job.job_id,
            attempt: job.attempt,
            fencing_token: job.fencing_token,
            authorization_id: &job.authorization_id,
            asset_id: job.asset_id,
            step_commands: &sizes,
            base_sha256: None,
            offline: job.offline,
            now_unix: observed_now(&*task.time),
        },
        code,
        &report,
    )
    .await;
    // The refusal says the volume is full (the intent could not be written), or its own write found it full: the guard
    // may not know yet, so it learns now (as the discovery does) and the next jobs fail at the gate instead of each one
    // finding the volume full for itself.
    if (code == "storage_full" || recorded == Err(intent_log::IntentError::StorageFull))
        && let Some(guard) = task.store.storage_guard()
    {
        guard.evaluate();
    }
    if recorded.is_err() {
        task.log.error(
            "change_refusal_not_recorded",
            &[
                ("organization", Field::Str(&task.organization)),
                ("job", Field::Str(&task.job_id)),
                ("reason", Field::Str(code)),
            ],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: Verdict = Verdict::Ok { lease_seconds: 60 };

    /// Every answer of the SERVER to `JobStart` (review H1): only a clear OK, or the absence of an answer for an
    /// authorization that allows offline writing, opens the write. Each refusal has its positive control: the
    /// same authorization starts with an OK.
    #[test]
    fn only_a_clear_ok_or_no_answer_with_offline_ok_starts_a_write() {
        for offline_ok in [false, true] {
            assert_eq!(start_answer(Some(OK), offline_ok), Start::Run(60));
            for (answer, code) in [
                (Verdict::Refused, "not_authorized"),
                (Verdict::Rejected, "not_authorized"),
                (Verdict::Pending, "not_authorized"),
                (Verdict::Unknown, "not_authorized"),
                (Verdict::Stale, "revoked"),
                (Verdict::CancelRequested, "revoked"),
                (Verdict::Expired, "expired"),
                // an OK that carries no lease is not an OK
                (Verdict::Ok { lease_seconds: 0 }, "not_authorized"),
            ] {
                assert_eq!(
                    start_answer(Some(answer), offline_ok),
                    Start::Refuse(code),
                    "{answer:?} offline_ok={offline_ok}"
                );
            }
        }
        // no answer (a failed transport) and a transient `Unavailable`: offline only with the permission
        for answer in [None, Some(Verdict::Unavailable)] {
            assert_eq!(start_answer(answer, true), Start::Offline);
            assert_eq!(start_answer(answer, false), Start::Wait);
        }
    }

    /// The code a SERVER sends that this AGENT does not know (or the unspecified one) is "unknown", never
    /// "unavailable, try again": the wire mapping behind the table above.
    #[test]
    fn a_reply_code_that_is_not_known_is_not_read_as_try_again() {
        assert_eq!(verdict(999, 60), Verdict::Unknown);
        assert_eq!(verdict(0, 60), Verdict::Unknown);
        assert_eq!(verdict(8, 60), Verdict::Refused);
        assert_eq!(verdict(7, 60), Verdict::Expired);
        assert_eq!(verdict(6, 60), Verdict::Unavailable);
        assert_eq!(verdict(1, 60), OK);
        assert_eq!(
            start_answer(Some(verdict(999, 60)), true),
            Start::Refuse("not_authorized")
        );
    }
}

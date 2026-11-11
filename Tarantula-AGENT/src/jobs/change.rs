//! The jobs `change.apply` of the `JobSync` (04-T6): a change to equipment, handed out by the SERVER with the
//! steps and the signed `WriteAuthorization`. The AGENT decides by itself (`write_gate`), renders the commands
//! from the model it verified, writes them with the executor (`change_executor`: read before, intent, send,
//! read after, report) and reports with the closed codes of `TARANTULA_AGENT_CHANGE_RESULT_V1`.
//!
//! What differs from a collection (and why):
//!
//! * **Refusal is terminal, deferral is not.** A refusal (`refused` + code, nothing opened on the equipment) is
//!   recorded and reported. `time_untrusted`, `not_yet_valid` and `storage_paused` are NOT refusals (DEC-036,
//!   DEC-025): the job waits here (`Inner.deferred`), is decided again at every session and every scheduler
//!   tick, and the authorization gains no time. A deferred job is not persisted: a restart loses the wait, and
//!   the SERVER's own window closes it (nothing was written, so nothing is lost but the attempt).
//! * **Never repeated.** The intent of a change is unique (`change_intents`); a second delivery of the same
//!   change, or the same authorization, is never started. A restart in the middle leaves `uncertain` and the
//!   AGENT does not send anything again.
//! * **Result kept.** The report is written BEFORE it is sent and kept until the SERVER's receipt; a lease lost
//!   in the middle does not drop it (DEC-025), it is reported late and the SERVER decides what it is worth.
//! * **Online or offline.** With a session the AGENT asks `JobStart` first (the SERVER recalculates state and
//!   grant now); only a job whose authorization carries `offline_ok` may run without it (DEC-020).

use std::collections::HashSet;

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
    organization: String,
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
    change_id: String,
}

impl Drop for Forget {
    fn drop(&mut self) {
        if let Ok(mut changes) = self.inner.changes.lock() {
            changes.remove(&self.change_id);
        }
    }
}

fn reborrow<'s, 'a: 's>(session: &'s mut Session<'a>) -> Session<'s> {
    session.as_mut().map(|(out, input)| (*out, &mut **input))
}

/// The transport a change writes over: the same two as a collection, behind one type.
enum Link {
    Ssh(SshTransport),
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
                self.defer(jobs, assignment, "waiting_for_session");
                Ok(())
            }
            Judged::Refuse(code, id) => {
                self.refuse_change(jobs, &assignment, code, id, session)
                    .await
            }
            Judged::Defer(why) => {
                self.defer(jobs, assignment, why);
                Ok(())
            }
        }
    }

    fn defer(&self, jobs: &OrgJobs, assignment: crate::protocol::JobAssignment, why: &'static str) {
        self.inner.log.warn(
            "change_deferred",
            &[
                ("organization", Field::Str(jobs.store.organization_id())),
                ("job", Field::Str(&assignment.job_id)),
                ("reason", Field::Str(why)),
            ],
        );
        if let Ok(mut deferred) = self.inner.deferred.lock()
            && deferred.len() < MAX_DEFERRED
            && !deferred
                .iter()
                .any(|held| held.assignment.change_id == assignment.change_id)
        {
            deferred.push(Deferred {
                organization: jobs.store.organization_id().to_owned(),
                assignment,
            });
        }
    }

    /// Decides again the changes of this organization that were waiting (time proven, disk free, a session).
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
        for held in waiting {
            self.dispatch_change(jobs, held.assignment, reborrow(&mut session), true)
                .await?;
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
    /// `offline_ok` can start here (DEC-020).
    pub async fn run_deferred_changes(&self, organization: &str) {
        let Some(jobs) = self.inner.organizations.get(organization) else {
            return;
        };
        self.recover_changes(jobs).await;
        let _ = self.retry_deferred(jobs, None).await;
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
        record_refusal(
            &jobs.store,
            &self.inner.time,
            assignment,
            code,
            authorization_id,
            offline,
        )
        .await;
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
                self.defer(jobs, assignment, "time_untrusted");
                return Ok(());
            }
        }
        let sent = Instant::now();
        let mut lease_seconds = 0;
        if let Some((out, input)) = session.as_mut() {
            let verdict = job_call(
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
            .await?;
            match verdict {
                Verdict::Ok {
                    lease_seconds: lease,
                } if lease > 0 => lease_seconds = lease,
                // The SERVER asked to cancel (it revoked the authorization): nothing is written.
                Verdict::CancelRequested => {
                    return self
                        .refuse_change(
                            jobs,
                            &assignment,
                            "revoked",
                            Some(authorization_id),
                            session,
                        )
                        .await;
                }
                // The SERVER cannot answer: only an authorization that allows offline writing goes on.
                Verdict::Pending | Verdict::Unavailable if ready.authorization.offline_ok() => {}
                _ => {
                    log.warn(
                        "change_not_started",
                        &[
                            ("organization", Field::Str(organization)),
                            ("job", Field::Str(&assignment.job_id)),
                            ("reason", Field::Str("start_refused")),
                        ],
                    );
                    return Ok(());
                }
            }
        } else if !ready.authorization.offline_ok() {
            // Defensive: the gate already refuses this (`offline_not_allowed`).
            return Ok(());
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
        if let Ok(mut changes) = self.inner.changes.lock() {
            changes.insert(
                assignment.change_id.clone(),
                RunningChange {
                    organization: organization.to_owned(),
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
            change_id: assignment.change_id.clone(),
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
        Ok(())
    }

    // ---- results ------------------------------------------------------------------------------

    pub(super) fn running_changes(&self) -> usize {
        self.inner.changes.lock().map_or(0, |changes| changes.len())
    }

    /// Whatever no executor of this process is running is closed in doubt and gets its report.
    pub(super) async fn recover_changes(&self, jobs: &OrgJobs) {
        let alive: HashSet<String> = self
            .inner
            .changes
            .lock()
            .map(|changes| changes.keys().cloned().collect())
            .unwrap_or_default();
        let closed = change_executor::recover(&jobs.store, &*self.inner.time, &alive).await;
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
                Verdict::Stale | Verdict::Rejected => {
                    let _ = intent_log::declined(&jobs.store, &intent.change_id, now).await;
                    self.inner.log.warn(
                        "change_report_declined",
                        &[
                            ("organization", Field::Str(organization)),
                            ("job", Field::Str(&intent.job_id)),
                        ],
                    );
                }
                Verdict::Pending | Verdict::Unavailable | Verdict::CancelRequested => {}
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
                .filter(|(_, held)| {
                    held.organization == organization && held.running.lease_seconds > 0
                })
                .map(|(change_id, held)| {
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
            let Some(held) = changes.get(&change_id) else {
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
                Verdict::Stale | Verdict::Rejected => {
                    held.running.stopped.store(true, Ordering::SeqCst);
                    let _ = held.running.cancel.send(true);
                }
                Verdict::Pending | Verdict::Unavailable => {}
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
) {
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
    };
    let report = change_executor::refusal_report(&job, steps, code, &**time);
    let _ = intent_log::record_refusal(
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
    .await;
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
                .map(Link::Ssh)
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
        Access::Rest(_) => Err("transport_unsupported"),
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
    let _ = intent_log::record_refusal(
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
}

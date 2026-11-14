//! The jobs `port.check` of the `JobSync` (05-T4): a TCP `connect()` to up to 16 ports of ONE address, inside a
//! discovery scope of the signed package (see `crate::port_check` for the gate).
//!
//! It is a short, interactive tool: the check runs INSIDE the session (at most a few seconds: 2 s per port, four at
//! a time) and its result goes in the `JobFinish` that closes it, with nothing kept locally. A check interrupted by
//! the loss of the session is `failed(agent_lost)` at the SERVER and redoing it is harmless (a connect reads
//! nothing). Same order as discovery: authorization (trusted time), disk, package and scope, and only then
//! `JobStart` and the sockets. A paused volume fails the check with `storage_full` (03-T5c).

use super::*;
use crate::{
    discovery::SystemNet,
    discovery_scope::{WindowState, window_state},
    port_check,
};

use super::discovery::proven;

impl JobSync {
    pub(super) async fn take_port_check(
        &self,
        jobs: &OrgJobs,
        assignment: crate::protocol::JobAssignment,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<(), AgentSyncError> {
        let organization = jobs.store.organization_id();
        let job_id = assignment.job_id.clone();
        let token = assignment.fencing_token;
        let log = &self.inner.log;
        let waits = |why: &'static str| {
            log.warn(
                "job_not_started",
                &[
                    ("organization", Field::Str(organization)),
                    ("job", Field::Str(&job_id)),
                    ("reason", Field::Str(why)),
                ],
            );
        };
        let refuse = |code: &str| {
            log.warn(
                "port_check_refused",
                &[
                    ("organization", Field::Str(organization)),
                    ("job", Field::Str(&job_id)),
                    ("reason", Field::Str(code)),
                ],
            );
        };
        let finish = |outcome: JobOutcome, code: &str, report: Vec<u8>| {
            agent_frame::Body::JobFinish(JobFinish {
                organization_id: organization.as_bytes().to_vec(),
                job_id: job_id.clone(),
                fencing_token: token,
                outcome: outcome as i32,
                code: safe_code(code),
                report,
            })
        };
        let time = &self.inner.time;
        let Some(request) = assignment.port_check.as_ref() else {
            refuse("agent_out_of_scope");
            job_call(
                out,
                input,
                organization,
                &job_id,
                token,
                finish(JobOutcome::Failed, "agent_out_of_scope", Vec::new()),
            )
            .await?;
            return Ok(());
        };
        match judge(assignment.authorized_until_unix_seconds, time.now()) {
            Validity::Valid => {}
            Validity::Expired => {
                refuse("authorization_expired");
                job_call(
                    out,
                    input,
                    organization,
                    &job_id,
                    token,
                    finish(JobOutcome::Failed, "authorization_expired", Vec::new()),
                )
                .await?;
                return Ok(());
            }
            Validity::Unproven => {
                waits("time_unproven");
                return Ok(());
            }
        }
        // A paused volume fails the check with `storage_full` (03-T5c), before any socket: it keeps nothing locally,
        // but it is new work and the answer must be visible, not a wait with no conclusion.
        if storage_refusal(&jobs.store).is_some() {
            refuse(STORAGE_FULL);
            job_call(
                out,
                input,
                organization,
                &job_id,
                token,
                finish(JobOutcome::Failed, STORAGE_FULL, Vec::new()),
            )
            .await?;
            return Ok(());
        }
        if let Err(suspension) = package::gate(&jobs.store, time.now()).await {
            waits(suspension.code());
            return Ok(());
        }
        let view = match package::load_view(&jobs.store).await {
            Ok(Some(view)) => Some(view),
            Ok(None) => None,
            Err(suspension) => {
                waits(suspension.code());
                return Ok(());
            }
        };
        let entry = view.as_ref().and_then(|view| {
            view.body()
                .discovery_scopes
                .iter()
                .find(|scope| scope.scope_id == request.scope_id)
        });
        let approved = view.as_ref().and_then(|view| {
            view.body()
                .assets
                .iter()
                .find(|asset| asset.asset_id == request.asset_id)
                .map(|asset| asset.management_address.as_str())
                .filter(|address| !address.is_empty())
        });
        let admitted = match port_check::admit(request, entry, approved, &self.inner.scope_policy) {
            Ok(admitted) => admitted,
            Err(refusal) => {
                let code = refusal.code();
                refuse(code);
                job_call(
                    out,
                    input,
                    organization,
                    &job_id,
                    token,
                    finish(JobOutcome::Failed, code, Vec::new()),
                )
                .await?;
                return Ok(());
            }
        };
        // B4: the window of the scope, by PROVEN time. Not proven does not start (the lease lapses and the check
        // returns to the queue); outside the window refuses.
        if let Some(window) = &admitted.window {
            match window_state(window, proven(&**time)) {
                WindowState::Open => {}
                WindowState::Unproven => {
                    waits("time_unproven");
                    return Ok(());
                }
                WindowState::Closed => {
                    refuse("window_closed");
                    job_call(
                        out,
                        input,
                        organization,
                        &job_id,
                        token,
                        finish(JobOutcome::Failed, "window_closed", Vec::new()),
                    )
                    .await?;
                    return Ok(());
                }
            }
        }
        // The start: judged once more right before the SERVER is asked.
        match judge(assignment.authorized_until_unix_seconds, time.now()) {
            Validity::Valid => {}
            Validity::Expired | Validity::Unproven => {
                waits("authorization_not_provable");
                return Ok(());
            }
        }
        let started = job_call(
            out,
            input,
            organization,
            &job_id,
            token,
            agent_frame::Body::JobStart(JobStart {
                organization_id: organization.as_bytes().to_vec(),
                job_id: job_id.clone(),
                fencing_token: token,
            }),
        )
        .await?;
        match started {
            Verdict::Ok { .. } => {}
            Verdict::CancelRequested => {
                job_call(
                    out,
                    input,
                    organization,
                    &job_id,
                    token,
                    finish(JobOutcome::Cancelled, "cancelled", Vec::new()),
                )
                .await?;
                return Ok(());
            }
            _ => {
                waits("start_refused");
                return Ok(());
            }
        }
        let net = Arc::new(SystemNet::new());
        let closing =
            match port_check::run(&net, &self.inner.probes, &admitted, &request.check_id).await {
                Some(report) => finish(JobOutcome::Completed, "checked", report),
                None => finish(JobOutcome::Failed, "internal_error", Vec::new()),
            };
        // Nothing is kept: a closing that is not accepted is a check to redo.
        job_call(out, input, organization, &job_id, token, closing).await?;
        Ok(())
    }
}

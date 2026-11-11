//! Operations of the `schedules` area.
#![allow(clippy::too_many_arguments)]

use crate::{
    client::{Call, Client},
    error::Result,
    idempotency::Revision,
    models::*,
    operations,
    page::{Accepted, Versioned},
};

impl Client {
    /// The schedules of an organization, every kind in one listing (03-T14).
    pub async fn list_schedules(
        &self,
        organization_id: &str,
        query: &ListSchedulesQuery,
    ) -> Result<SchedulePage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_SCHEDULES)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Create a schedule of collection (administrators; 03-T14, P-40).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_schedule(
        &self,
        organization_id: &str,
        body: &ScheduleInput,
    ) -> Result<Versioned<Schedule>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_SCHEDULE)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// Read one schedule (any kind) with its authorization and next run (03-T14).
    pub async fn get_schedule(
        &self,
        organization_id: &str,
        schedule_id: &str,
    ) -> Result<Versioned<Schedule>> {
        let path = [organization_id, schedule_id];
        let call = Call::new(&operations::GET_SCHEDULE).path(&path);
        self.versioned(call).await
    }

    /// Replace the definition and renew the authorization (administrators; 03-T14).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn replace_schedule(
        &self,
        organization_id: &str,
        schedule_id: &str,
        revision: &Revision,
        body: &ScheduleInput,
    ) -> Result<Versioned<Schedule>> {
        let path = [organization_id, schedule_id];
        let call = Call::new(&operations::REPLACE_SCHEDULE)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Remove a schedule with a final tombstone revision (administrators; 03-T14).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn remove_schedule(
        &self,
        organization_id: &str,
        schedule_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<Schedule>> {
        let path = [organization_id, schedule_id];
        let call = Call::new(&operations::REMOVE_SCHEDULE)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// Pause a schedule with a new revision that keeps the authorization (administrators; 03-T14).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn pause_schedule(
        &self,
        organization_id: &str,
        schedule_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<Schedule>> {
        let path = [organization_id, schedule_id];
        let call = Call::new(&operations::PAUSE_SCHEDULE)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// Resume a paused schedule, optionally renewing its authorization (administrators; 03-T14).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn resume_schedule(
        &self,
        organization_id: &str,
        schedule_id: &str,
        revision: &Revision,
        body: &ScheduleResumeInput,
    ) -> Result<Versioned<Schedule>> {
        let path = [organization_id, schedule_id];
        let call = Call::new(&operations::RESUME_SCHEDULE)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Run a schedule now, one collection job per target asset (administrators; 03-T14).
    ///
    /// `202`: the work was accepted, not done.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn run_schedule(
        &self,
        organization_id: &str,
        schedule_id: &str,
    ) -> Result<Accepted<RunScheduleResponse>> {
        let path = [organization_id, schedule_id];
        let call = Call::new(&operations::RUN_SCHEDULE).path(&path);
        self.accepted(call).await
    }

    /// The executions of a schedule, newest first (03-T14).
    pub async fn list_schedule_executions(
        &self,
        organization_id: &str,
        schedule_id: &str,
        query: &ListScheduleExecutionsQuery,
    ) -> Result<ScheduleExecutionPage> {
        let path = [organization_id, schedule_id];
        let call = Call::new(&operations::LIST_SCHEDULE_EXECUTIONS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Cancel an execution in progress (administrators; 04-T12).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn cancel_schedule_execution(
        &self,
        organization_id: &str,
        schedule_id: &str,
        execution_id: &str,
    ) -> Result<ScheduleExecutionCancel> {
        let path = [organization_id, schedule_id, execution_id];
        let call = Call::new(&operations::CANCEL_SCHEDULE_EXECUTION).path(&path);
        self.json(call).await
    }

    /// Every execution the SERVER made itself, newest first (04-T12).
    pub async fn list_server_runs(
        &self,
        organization_id: &str,
        query: &ListServerRunsQuery,
    ) -> Result<ServerRunPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_SERVER_RUNS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// The change windows of an organization (04-T12, P-41).
    pub async fn list_change_windows(
        &self,
        organization_id: &str,
        query: &ListChangeWindowsQuery,
    ) -> Result<ChangeWindowPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_CHANGE_WINDOWS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Create a change window (administrators; 04-T12, P-40/P-41).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_change_window(
        &self,
        organization_id: &str,
        body: &ChangeWindowInput,
    ) -> Result<Versioned<ChangeWindow>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_CHANGE_WINDOW)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// Does an instant fall inside a change window of an asset? (04-T12, diagnostic).
    pub async fn evaluate_change_windows(
        &self,
        organization_id: &str,
        query: &EvaluateChangeWindowsQuery,
    ) -> Result<ChangeWindowEvaluation> {
        let path = [organization_id];
        let call = Call::new(&operations::EVALUATE_CHANGE_WINDOWS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Read one change window (04-T12).
    pub async fn get_change_window(
        &self,
        organization_id: &str,
        window_id: &str,
    ) -> Result<Versioned<ChangeWindow>> {
        let path = [organization_id, window_id];
        let call = Call::new(&operations::GET_CHANGE_WINDOW).path(&path);
        self.versioned(call).await
    }

    /// Replace a change window with a new revision (administrators; 04-T12).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn replace_change_window(
        &self,
        organization_id: &str,
        window_id: &str,
        revision: &Revision,
        body: &ChangeWindowInput,
    ) -> Result<Versioned<ChangeWindow>> {
        let path = [organization_id, window_id];
        let call = Call::new(&operations::REPLACE_CHANGE_WINDOW)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Remove a change window with a final tombstone revision (administrators; 04-T12).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn remove_change_window(
        &self,
        organization_id: &str,
        window_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<ChangeWindow>> {
        let path = [organization_id, window_id];
        let call = Call::new(&operations::REMOVE_CHANGE_WINDOW)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// The longest authorization an administrator may give a schedule (03-T14).
    pub async fn get_schedule_policy(
        &self,
        organization_id: &str,
    ) -> Result<Versioned<SchedulePolicy>> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_SCHEDULE_POLICY).path(&path);
        self.versioned(call).await
    }

    /// Set the longest authorization of a schedule (administrators; 03-T14).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_schedule_policy(
        &self,
        organization_id: &str,
        revision: &Revision,
        body: &SchedulePolicyInput,
    ) -> Result<Versioned<SchedulePolicy>> {
        let path = [organization_id];
        let call = Call::new(&operations::UPDATE_SCHEDULE_POLICY)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }
}

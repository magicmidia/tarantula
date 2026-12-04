//! Operations of the `agents` area.
#![allow(clippy::too_many_arguments)]

use crate::{
    client::{Call, Client, Download},
    error::Result,
    idempotency::Revision,
    models::*,
    operations,
    page::{Page, PageQuery, Versioned},
};

impl Client {
    /// List status schedules for an organization.
    pub async fn list_status_schedules(
        &self,
        organization_id: &str,
        query: &PageQuery,
    ) -> Result<StatusSchedulePage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_STATUS_SCHEDULES)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Create an authorized TCP status schedule.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_status_schedule(
        &self,
        organization_id: &str,
        body: &CreateStatusScheduleRequest,
    ) -> Result<StatusSchedule> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_STATUS_SCHEDULE)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }

    /// List enrollment grants without returning their secrets.
    pub async fn list_agent_enrollment_grants(
        &self,
        organization_id: &str,
        query: &PageQuery,
    ) -> Result<Page<AgentEnrollmentGrant>> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_AGENT_ENROLLMENT_GRANTS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Issue a one-time enrollment grant.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn issue_agent_enrollment_grant(
        &self,
        organization_id: &str,
        body: &IssueAgentEnrollmentGrantRequest,
    ) -> Result<AgentEnrollmentGrantIssue> {
        let path = [organization_id];
        let call = Call::new(&operations::ISSUE_AGENT_ENROLLMENT_GRANT)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }

    /// Revoke an unused enrollment grant.
    pub async fn revoke_agent_enrollment_grant(
        &self,
        organization_id: &str,
        grant_id: &str,
    ) -> Result<()> {
        let path = [organization_id, grant_id];
        let call = Call::new(&operations::REVOKE_AGENT_ENROLLMENT_GRANT).path(&path);
        self.nothing(call).await
    }

    /// List active agents that can receive status schedules.
    pub async fn list_status_agents(
        &self,
        organization_id: &str,
        query: &PageQuery,
    ) -> Result<StatusAgentPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_STATUS_AGENTS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Update or reactivate a status schedule.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_status_schedule(
        &self,
        organization_id: &str,
        schedule_id: &str,
        revision: &Revision,
        body: &UpdateStatusScheduleRequest,
    ) -> Result<StatusSchedule> {
        let path = [organization_id, schedule_id];
        let call = Call::new(&operations::UPDATE_STATUS_SCHEDULE)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.json(call).await
    }

    /// Revoke a status schedule.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn revoke_status_schedule(
        &self,
        organization_id: &str,
        schedule_id: &str,
        revision: &Revision,
    ) -> Result<StatusSchedule> {
        let path = [organization_id, schedule_id];
        let call = Call::new(&operations::REVOKE_STATUS_SCHEDULE)
            .path(&path)
            .if_match(revision);
        self.json(call).await
    }

    /// List the AGENTs bound to an organization, with presence (02-T16).
    pub async fn list_agents(&self, organization_id: &str, query: &PageQuery) -> Result<AgentPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_AGENTS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Read one AGENT of the organization.
    pub async fn get_agent(
        &self,
        organization_id: &str,
        agent_id: &str,
    ) -> Result<Versioned<Agent>> {
        let path = [organization_id, agent_id];
        let call = Call::new(&operations::GET_AGENT).path(&path);
        self.versioned(call).await
    }

    /// Set or clear the label the organization gives the AGENT.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_agent(
        &self,
        organization_id: &str,
        agent_id: &str,
        revision: &Revision,
        body: &AgentPatch,
    ) -> Result<Versioned<Agent>> {
        let path = [organization_id, agent_id];
        let call = Call::new(&operations::UPDATE_AGENT)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Revoke the vinculo of the AGENT with this organization.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn revoke_agent_binding(
        &self,
        organization_id: &str,
        agent_id: &str,
        revision: &Revision,
        body: &AgentProof,
    ) -> Result<Versioned<Agent>> {
        let path = [organization_id, agent_id];
        let call = Call::new(&operations::REVOKE_AGENT_BINDING)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Revoke the whole identity of the AGENT (global administrator).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn revoke_agent_identity(
        &self,
        organization_id: &str,
        agent_id: &str,
        revision: &Revision,
        body: &AgentProof,
    ) -> Result<Versioned<Agent>> {
        let path = [organization_id, agent_id];
        let call = Call::new(&operations::REVOKE_AGENT_IDENTITY)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Reconfirm a suspended vinculo of the AGENT.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn reconfirm_agent_binding(
        &self,
        organization_id: &str,
        agent_id: &str,
        revision: &Revision,
        body: &AgentProof,
    ) -> Result<Versioned<Agent>> {
        let path = [organization_id, agent_id];
        let call = Call::new(&operations::RECONFIRM_AGENT_BINDING)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Issue the grant that re-enrolls the AGENT with a new key pair.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn issue_agent_reenrollment_grant(
        &self,
        organization_id: &str,
        agent_id: &str,
        body: &AgentReenrollmentInput,
    ) -> Result<AgentEnrollmentGrantIssue> {
        let path = [organization_id, agent_id];
        let call = Call::new(&operations::ISSUE_AGENT_REENROLLMENT_GRANT)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }

    /// The vinculo of the AGENT with this organization.
    pub async fn get_agent_bindings(
        &self,
        organization_id: &str,
        agent_id: &str,
    ) -> Result<AgentBindingPage> {
        let path = [organization_id, agent_id];
        let call = Call::new(&operations::GET_AGENT_BINDINGS).path(&path);
        self.json(call).await
    }

    /// Read the structured log an AGENT sent (04-T11).
    pub async fn get_agent_logs(
        &self,
        organization_id: &str,
        agent_id: &str,
        query: &GetAgentLogsQuery,
    ) -> Result<AgentLogPage> {
        let path = [organization_id, agent_id];
        let call = Call::new(&operations::GET_AGENT_LOGS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Download the log of an AGENT as NDJSON (04-T11).
    pub async fn download_agent_logs(
        &self,
        organization_id: &str,
        agent_id: &str,
        query: &DownloadAgentLogsQuery,
    ) -> Result<Download> {
        let path = [organization_id, agent_id];
        let call = Call::new(&operations::DOWNLOAD_AGENT_LOGS)
            .path(&path)
            .query(query.pairs());
        self.open(call).await
    }
}

//! Operations of the `discovery` area (05-T2).
#![allow(clippy::too_many_arguments)]

use crate::{
    client::{Call, Client},
    error::Result,
    idempotency::Revision,
    models::*,
    operations,
    page::{Accepted, PageQuery, Versioned},
};

impl Client {
    /// List the discovery scopes of an organization (the current revision of each one that is not removed).
    pub async fn list_discovery_scopes(
        &self,
        organization_id: &str,
        query: &PageQuery,
    ) -> Result<DiscoveryScopePage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_DISCOVERY_SCOPES)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Create a discovery scope (revision 1).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_discovery_scope(
        &self,
        organization_id: &str,
        body: &DiscoveryScopeInput,
    ) -> Result<Versioned<DiscoveryScope>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_DISCOVERY_SCOPE)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// Read one discovery scope (its current revision; a removed scope is still readable).
    pub async fn get_discovery_scope(
        &self,
        organization_id: &str,
        scope_id: &str,
    ) -> Result<Versioned<DiscoveryScope>> {
        let path = [organization_id, scope_id];
        let call = Call::new(&operations::GET_DISCOVERY_SCOPE).path(&path);
        self.versioned(call).await
    }

    /// Write the next revision of a discovery scope; the body is the WHOLE scope.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_discovery_scope(
        &self,
        organization_id: &str,
        scope_id: &str,
        revision: &Revision,
        body: &DiscoveryScopeInput,
    ) -> Result<Versioned<DiscoveryScope>> {
        let path = [organization_id, scope_id];
        let call = Call::new(&operations::UPDATE_DISCOVERY_SCOPE)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Remove a discovery scope (a tombstone revision; the id is never reused).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn remove_discovery_scope(
        &self,
        organization_id: &str,
        scope_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<DiscoveryScope>> {
        let path = [organization_id, scope_id];
        let call = Call::new(&operations::REMOVE_DISCOVERY_SCOPE)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// List the discovery runs of an organization, newest first.
    pub async fn list_discovery_runs(
        &self,
        organization_id: &str,
        query: &ListDiscoveryRunsQuery,
    ) -> Result<DiscoveryRunPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_DISCOVERY_RUNS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Ask for a discovery run over targets inside a scope (needs an explicit grant, for every role).
    ///
    /// `202`: the run was accepted, not done; nothing is probed here.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_discovery_run(
        &self,
        organization_id: &str,
        body: &DiscoveryRunRequest,
    ) -> Result<Accepted<DiscoveryRunReceipt>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_DISCOVERY_RUN)
            .path(&path)
            .json(body)?;
        self.accepted(call).await
    }

    /// Read one discovery run.
    pub async fn get_discovery_run(
        &self,
        organization_id: &str,
        run_id: &str,
    ) -> Result<Versioned<DiscoveryRun>> {
        let path = [organization_id, run_id];
        let call = Call::new(&operations::GET_DISCOVERY_RUN).path(&path);
        self.versioned(call).await
    }

    /// Cancel a discovery run (one the AGENT holds is only asked to stop).
    pub async fn cancel_discovery_run(
        &self,
        organization_id: &str,
        run_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<DiscoveryRun>> {
        let path = [organization_id, run_id];
        let call = Call::new(&operations::CANCEL_DISCOVERY_RUN)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// List the candidates a run saw, in the order of their address.
    pub async fn list_discovery_run_candidates(
        &self,
        organization_id: &str,
        run_id: &str,
        query: &ListDiscoveryRunCandidatesQuery,
    ) -> Result<DiscoveryCandidatePage> {
        let path = [organization_id, run_id];
        let call = Call::new(&operations::LIST_DISCOVERY_RUN_CANDIDATES)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// List the candidates of an organization, in the order of their address.
    pub async fn list_discovery_candidates(
        &self,
        organization_id: &str,
        query: &ListDiscoveryCandidatesQuery,
    ) -> Result<DiscoveryCandidatePage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_DISCOVERY_CANDIDATES)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Read one candidate with its last observations (network DATA: show it as text).
    pub async fn get_discovery_candidate(
        &self,
        organization_id: &str,
        candidate_id: &str,
    ) -> Result<Versioned<DiscoveryCandidate>> {
        let path = [organization_id, candidate_id];
        let call = Call::new(&operations::GET_DISCOVERY_CANDIDATE).path(&path);
        self.versioned(call).await
    }

    /// Ignore a candidate.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn ignore_discovery_candidate(
        &self,
        organization_id: &str,
        candidate_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<DiscoveryCandidate>> {
        let path = [organization_id, candidate_id];
        let call = Call::new(&operations::IGNORE_DISCOVERY_CANDIDATE)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// Restore an ignored candidate.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn restore_discovery_candidate(
        &self,
        organization_id: &str,
        candidate_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<DiscoveryCandidate>> {
        let path = [organization_id, candidate_id];
        let call = Call::new(&operations::RESTORE_DISCOVERY_CANDIDATE)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// Register a candidate in the inventory (create an asset or link one); `201` creates, `200` links or
    /// repeats an earlier registration.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn register_discovery_candidate(
        &self,
        organization_id: &str,
        candidate_id: &str,
        revision: &Revision,
        body: &DiscoveryRegisterInput,
    ) -> Result<Versioned<DiscoveryRegisterResult>> {
        let path = [organization_id, candidate_id];
        let call = Call::new(&operations::REGISTER_DISCOVERY_CANDIDATE)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }
}

impl Client {
    /// List the port checks of an organization, newest first.
    pub async fn list_port_checks(
        &self,
        organization_id: &str,
        query: &ListPortChecksQuery,
    ) -> Result<PortCheckPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_PORT_CHECKS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Check up to 16 TCP ports of ONE address inside a discovery scope (needs an explicit grant, for every role).
    ///
    /// `202`: the check was accepted, not done; nothing is probed here.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_port_check(
        &self,
        organization_id: &str,
        body: &PortCheckRequest,
    ) -> Result<Accepted<PortCheckReceipt>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_PORT_CHECK)
            .path(&path)
            .json(body)?;
        self.accepted(call).await
    }

    /// Read one port check.
    pub async fn get_port_check(
        &self,
        organization_id: &str,
        check_id: &str,
    ) -> Result<Versioned<PortCheck>> {
        let path = [organization_id, check_id];
        let call = Call::new(&operations::GET_PORT_CHECK).path(&path);
        self.versioned(call).await
    }

    /// Cancel a port check (idempotent by nature: a final check answers unchanged).
    pub async fn cancel_port_check(
        &self,
        organization_id: &str,
        check_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<PortCheck>> {
        let path = [organization_id, check_id];
        let call = Call::new(&operations::CANCEL_PORT_CHECK)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }
}

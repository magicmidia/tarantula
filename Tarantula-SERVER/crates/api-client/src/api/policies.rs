//! Operations of the `policies` area.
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
    /// The policies of an organization (04-T2).
    pub async fn list_policies(
        &self,
        organization_id: &str,
        query: &ListPoliciesQuery,
    ) -> Result<PolicyPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_POLICIES)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Create a policy with its first draft (administrators; 04-T2, P-40).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_policy(
        &self,
        organization_id: &str,
        body: &PolicyDocument,
    ) -> Result<Versioned<Policy>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_POLICY)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// One policy with its current revision and its draft (04-T2).
    pub async fn get_policy(
        &self,
        organization_id: &str,
        policy_id: &str,
    ) -> Result<Versioned<Policy>> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::GET_POLICY).path(&path);
        self.versioned(call).await
    }

    /// The published revisions of a policy, newest first (04-T2).
    pub async fn list_policy_revisions(
        &self,
        organization_id: &str,
        policy_id: &str,
        query: &PageQuery,
    ) -> Result<PolicyRevisionPage> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::LIST_POLICY_REVISIONS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// A text diff between two revisions of a policy (04-T2).
    pub async fn compare_policy_revisions(
        &self,
        organization_id: &str,
        policy_id: &str,
        query: &ComparePolicyRevisionsQuery,
    ) -> Result<PolicyDiff> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::COMPARE_POLICY_REVISIONS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// One published revision of a policy with its document (04-T2).
    pub async fn get_policy_revision(
        &self,
        organization_id: &str,
        policy_id: &str,
        revision: &str,
    ) -> Result<Versioned<PolicyRevision>> {
        let path = [organization_id, policy_id, revision];
        let call = Call::new(&operations::GET_POLICY_REVISION).path(&path);
        self.versioned(call).await
    }

    /// Replace the draft of a policy (administrators; 04-T2).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_policy_draft(
        &self,
        organization_id: &str,
        policy_id: &str,
        revision: &Revision,
        body: &PolicyDocument,
    ) -> Result<Versioned<Policy>> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::UPDATE_POLICY_DRAFT)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Restore a published revision as a new draft (administrators; 04-T2).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn restore_policy_draft(
        &self,
        organization_id: &str,
        policy_id: &str,
        body: &PolicyRestoreInput,
    ) -> Result<Versioned<Policy>> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::RESTORE_POLICY_DRAFT)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// Discard the draft of a policy (administrators; 04-T2).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn discard_policy_draft(
        &self,
        organization_id: &str,
        policy_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<Policy>> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::DISCARD_POLICY_DRAFT)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// Publish the draft as the next revision (administrators; 04-T2).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn publish_policy(
        &self,
        organization_id: &str,
        policy_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<Policy>> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::PUBLISH_POLICY)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// Retire a policy for good (administrators; 04-T2).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn retire_policy(
        &self,
        organization_id: &str,
        policy_id: &str,
    ) -> Result<Versioned<Policy>> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::RETIRE_POLICY).path(&path);
        self.versioned(call).await
    }

    /// Copy a policy into a new one, as a draft (administrators; 04-T2).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn duplicate_policy(
        &self,
        organization_id: &str,
        policy_id: &str,
        body: &PolicyDuplicateInput,
    ) -> Result<Versioned<Policy>> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::DUPLICATE_POLICY)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// Ask for the simulation of a draft or of a published revision of a policy (administrators; 04-T4).
    ///
    /// `202`: the work was accepted, not done.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn simulate_policy(
        &self,
        organization_id: &str,
        policy_id: &str,
        body: &PolicySimulationInput,
    ) -> Result<Accepted<PolicySimulation>> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::SIMULATE_POLICY)
            .path(&path)
            .json(body)?;
        self.accepted(call).await
    }

    /// The state and the counts of a simulation (administrators; 04-T4).
    pub async fn get_policy_simulation(
        &self,
        organization_id: &str,
        policy_id: &str,
        simulation_id: &str,
    ) -> Result<PolicySimulation> {
        let path = [organization_id, policy_id, simulation_id];
        let call = Call::new(&operations::GET_POLICY_SIMULATION).path(&path);
        self.json(call).await
    }

    /// The (rule, asset) pairs of a simulation that need attention (administrators; 04-T4).
    pub async fn list_policy_simulation_affected(
        &self,
        organization_id: &str,
        policy_id: &str,
        simulation_id: &str,
        query: &ListPolicySimulationAffectedQuery,
    ) -> Result<PolicySimulationHitPage> {
        let path = [organization_id, policy_id, simulation_id];
        let call = Call::new(&operations::LIST_POLICY_SIMULATION_AFFECTED)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Cancel a simulation (administrators; 04-T4).
    pub async fn cancel_policy_simulation(
        &self,
        organization_id: &str,
        policy_id: &str,
        simulation_id: &str,
    ) -> Result<PolicySimulation> {
        let path = [organization_id, policy_id, simulation_id];
        let call = Call::new(&operations::CANCEL_POLICY_SIMULATION).path(&path);
        self.json(call).await
    }

    /// Candidates of rules from the configuration of an asset (administrators; 04-T4).
    pub async fn import_policy_reference(
        &self,
        organization_id: &str,
        policy_id: &str,
        body: &PolicyImportInput,
    ) -> Result<PolicyCandidates> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::IMPORT_POLICY_REFERENCE)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }

    /// Candidates of rules from the difference of two versions of an asset (administrators; 04-T4).
    pub async fn generate_policy_from_diff(
        &self,
        organization_id: &str,
        policy_id: &str,
        body: &PolicyDiffInput,
    ) -> Result<PolicyCandidates> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::GENERATE_POLICY_FROM_DIFF)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }

    /// The exceptions of a policy (04-T2).
    pub async fn list_policy_exceptions(
        &self,
        organization_id: &str,
        policy_id: &str,
        query: &ListPolicyExceptionsQuery,
    ) -> Result<PolicyExceptionPage> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::LIST_POLICY_EXCEPTIONS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Exempt an asset from a rule or from the whole policy, until an explicit instant (administrators; 04-T2).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_policy_exception(
        &self,
        organization_id: &str,
        policy_id: &str,
        body: &PolicyExceptionInput,
    ) -> Result<PolicyException> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::CREATE_POLICY_EXCEPTION)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }

    /// Revoke an exception (administrators; 04-T2).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn revoke_policy_exception(
        &self,
        organization_id: &str,
        policy_id: &str,
        exception_id: &str,
    ) -> Result<PolicyException> {
        let path = [organization_id, policy_id, exception_id];
        let call = Call::new(&operations::REVOKE_POLICY_EXCEPTION).path(&path);
        self.json(call).await
    }

    /// The results of the current revision of a policy, by asset and rule (04-T3).
    pub async fn list_policy_results(
        &self,
        organization_id: &str,
        policy_id: &str,
        query: &ListPolicyResultsQuery,
    ) -> Result<PolicyResultPage> {
        let path = [organization_id, policy_id];
        let call = Call::new(&operations::LIST_POLICY_RESULTS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Counts of the current results, by outcome, severity, policy and site (04-T3).
    pub async fn get_compliance_summary(
        &self,
        organization_id: &str,
        query: &GetComplianceSummaryQuery,
    ) -> Result<ComplianceSummary> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_COMPLIANCE_SUMMARY)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// The recent divergences, newest first (04-T3).
    pub async fn list_compliance_changes(
        &self,
        organization_id: &str,
        query: &ListComplianceChangesQuery,
    ) -> Result<ComplianceChangePage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_COMPLIANCE_CHANGES)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }
}

//! Operations of the `retention` area.
#![allow(clippy::too_many_arguments)]

use crate::{
    client::{Call, Client},
    error::Result,
    idempotency::Revision,
    models::*,
    operations,
    page::{PageQuery, Versioned},
};

impl Client {
    /// Read the transport switches of an organization (Telnet).
    pub async fn get_organization_transport_policy(
        &self,
        organization_id: &str,
    ) -> Result<Versioned<OrganizationTransportPolicy>> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_ORGANIZATION_TRANSPORT_POLICY).path(&path);
        self.versioned(call).await
    }

    /// Switch Telnet on or off for the organization (administrators).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn put_organization_transport_policy(
        &self,
        organization_id: &str,
        revision: &Revision,
        body: &TransportPolicyInput,
    ) -> Result<Versioned<OrganizationTransportPolicy>> {
        let path = [organization_id];
        let call = Call::new(&operations::PUT_ORGANIZATION_TRANSPORT_POLICY)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Read the retention policy of the configuration history (03-T16).
    pub async fn get_retention_policy(
        &self,
        organization_id: &str,
    ) -> Result<Versioned<RetentionPolicy>> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_RETENTION_POLICY).path(&path);
        self.versioned(call).await
    }

    /// Set the retention policy (administrators).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn put_retention_policy(
        &self,
        organization_id: &str,
        revision: &Revision,
        body: &RetentionPolicyInput,
    ) -> Result<Versioned<RetentionPolicy>> {
        let path = [organization_id];
        let call = Call::new(&operations::PUT_RETENTION_POLICY)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// What the retention would remove right now, without removing anything (administrators).
    pub async fn get_retention_estimate(&self, organization_id: &str) -> Result<RetentionEstimate> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_RETENTION_ESTIMATE).path(&path);
        self.json(call).await
    }

    /// What a CANDIDATE retention policy would remove, protect and hold back, without saving or applying it (administrators).
    pub async fn what_if_retention(
        &self,
        organization_id: &str,
        query: &PageQuery,
        body: &RetentionWhatIfInput,
    ) -> Result<RetentionWhatIf> {
        let path = [organization_id];
        let call = Call::new(&operations::WHAT_IF_RETENTION)
            .path(&path)
            .query(query.pairs())
            .json(body)?;
        self.json(call).await
    }

    /// Apply the retention now (administrators).
    pub async fn run_retention(&self, organization_id: &str) -> Result<RetentionRun> {
        let path = [organization_id];
        let call = Call::new(&operations::RUN_RETENTION).path(&path);
        self.json(call).await
    }
}

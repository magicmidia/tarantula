//! Operations of the `grants` area.
#![allow(clippy::too_many_arguments)]

use crate::{
    client::{Call, Client},
    error::Result,
    idempotency::Revision,
    models::*,
    operations,
    page::Versioned,
};

impl Client {
    /// List the operator grants of an organization.
    pub async fn list_operator_grants(
        &self,
        organization_id: &str,
        query: &ListOperatorGrantsQuery,
    ) -> Result<OperatorGrantPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_OPERATOR_GRANTS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Give an operator an explicit, scoped, time-boxed permission.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_operator_grant(
        &self,
        organization_id: &str,
        body: &OperatorGrantInput,
    ) -> Result<Versioned<OperatorGrant>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_OPERATOR_GRANT)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// Read one operator grant.
    pub async fn get_operator_grant(
        &self,
        organization_id: &str,
        grant_id: &str,
    ) -> Result<Versioned<OperatorGrant>> {
        let path = [organization_id, grant_id];
        let call = Call::new(&operations::GET_OPERATOR_GRANT).path(&path);
        self.versioned(call).await
    }

    /// Change the end or the reason of an unrevoked grant.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_operator_grant(
        &self,
        organization_id: &str,
        grant_id: &str,
        revision: &Revision,
        body: &OperatorGrantPatch,
    ) -> Result<Versioned<OperatorGrant>> {
        let path = [organization_id, grant_id];
        let call = Call::new(&operations::UPDATE_OPERATOR_GRANT)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Revoke a grant (immediate and final).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn revoke_operator_grant(
        &self,
        organization_id: &str,
        grant_id: &str,
        revision: &Revision,
    ) -> Result<OperatorGrant> {
        let path = [organization_id, grant_id];
        let call = Call::new(&operations::REVOKE_OPERATOR_GRANT)
            .path(&path)
            .if_match(revision);
        self.json(call).await
    }

    /// Ceilings and defaults of operator grants for the five capabilities.
    pub async fn list_operator_grant_limits(
        &self,
        organization_id: &str,
    ) -> Result<ListOperatorGrantLimitsResponse> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_OPERATOR_GRANT_LIMITS).path(&path);
        self.json(call).await
    }

    /// Lower (or restore) the organization's ceiling for one capability.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn set_operator_grant_limit(
        &self,
        organization_id: &str,
        capability: &str,
        body: &SetOperatorGrantLimitRequest,
    ) -> Result<OperatorGrantLimit> {
        let path = [organization_id, capability];
        let call = Call::new(&operations::SET_OPERATOR_GRANT_LIMIT)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }
}

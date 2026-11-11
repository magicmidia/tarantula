//! Operations of the `service_accounts` area.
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
    /// List the service accounts of an organization (administrators).
    pub async fn list_service_accounts(
        &self,
        organization_id: &str,
        query: &ListServiceAccountsQuery,
    ) -> Result<ServiceAccountPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_SERVICE_ACCOUNTS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Create a service account (administrator with a vinculo).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_service_account(
        &self,
        organization_id: &str,
        body: &ServiceAccountInput,
    ) -> Result<Versioned<ServiceAccount>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_SERVICE_ACCOUNT)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// Read one service account.
    pub async fn get_service_account(
        &self,
        organization_id: &str,
        service_account_id: &str,
    ) -> Result<Versioned<ServiceAccount>> {
        let path = [organization_id, service_account_id];
        let call = Call::new(&operations::GET_SERVICE_ACCOUNT).path(&path);
        self.versioned(call).await
    }

    /// Rename a service account, describe it or REDUCE its scopes.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_service_account(
        &self,
        organization_id: &str,
        service_account_id: &str,
        revision: &Revision,
        body: &ServiceAccountPatch,
    ) -> Result<Versioned<ServiceAccount>> {
        let path = [organization_id, service_account_id];
        let call = Call::new(&operations::UPDATE_SERVICE_ACCOUNT)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Revoke a service account and every token of it.
    pub async fn revoke_service_account(
        &self,
        organization_id: &str,
        service_account_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<ServiceAccount>> {
        let path = [organization_id, service_account_id];
        let call = Call::new(&operations::REVOKE_SERVICE_ACCOUNT)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// Become the owner of a service account.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn adopt_service_account(
        &self,
        organization_id: &str,
        service_account_id: &str,
        revision: &Revision,
        body: &ServiceAccountAdopt,
    ) -> Result<Versioned<ServiceAccount>> {
        let path = [organization_id, service_account_id];
        let call = Call::new(&operations::ADOPT_SERVICE_ACCOUNT)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// List the tokens of a service account (metadata only).
    pub async fn list_service_account_tokens(
        &self,
        organization_id: &str,
        service_account_id: &str,
        query: &PageQuery,
    ) -> Result<ServiceTokenPage> {
        let path = [organization_id, service_account_id];
        let call = Call::new(&operations::LIST_SERVICE_ACCOUNT_TOKENS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Issue a token (the only response that carries its value).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn issue_service_account_token(
        &self,
        organization_id: &str,
        service_account_id: &str,
        body: &ServiceTokenIssue,
    ) -> Result<ServiceTokenIssued> {
        let path = [organization_id, service_account_id];
        let call = Call::new(&operations::ISSUE_SERVICE_ACCOUNT_TOKEN)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }

    /// Revoke one token.
    pub async fn revoke_service_account_token(
        &self,
        organization_id: &str,
        service_account_id: &str,
        token_id: &str,
    ) -> Result<ServiceToken> {
        let path = [organization_id, service_account_id, token_id];
        let call = Call::new(&operations::REVOKE_SERVICE_ACCOUNT_TOKEN).path(&path);
        self.json(call).await
    }
}

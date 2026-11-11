//! Operations of the `credentials` area.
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
    /// List the credential profiles of an organization (administrators).
    pub async fn list_credentials(
        &self,
        organization_id: &str,
        query: &ListCredentialsQuery,
    ) -> Result<CredentialPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_CREDENTIALS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Create a credential profile with its secret (administrators).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_credential(
        &self,
        organization_id: &str,
        body: &CredentialInput,
    ) -> Result<Versioned<Credential>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_CREDENTIAL)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// Read one credential profile (metadata only).
    pub async fn get_credential(
        &self,
        organization_id: &str,
        credential_id: &str,
    ) -> Result<Versioned<Credential>> {
        let path = [organization_id, credential_id];
        let call = Call::new(&operations::GET_CREDENTIAL).path(&path);
        self.versioned(call).await
    }

    /// Change the metadata of a credential profile (not the secret, not the type).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_credential(
        &self,
        organization_id: &str,
        credential_id: &str,
        revision: &Revision,
        body: &CredentialPatch,
    ) -> Result<Versioned<Credential>> {
        let path = [organization_id, credential_id];
        let call = Call::new(&operations::UPDATE_CREDENTIAL)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Delete a credential profile that no asset uses (logical deletion).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn delete_credential(
        &self,
        organization_id: &str,
        credential_id: &str,
        revision: &Revision,
    ) -> Result<Credential> {
        let path = [organization_id, credential_id];
        let call = Call::new(&operations::DELETE_CREDENTIAL)
            .path(&path)
            .if_match(revision);
        self.json(call).await
    }

    /// Replace the secret of a credential profile (rotation).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn replace_credential_secret(
        &self,
        organization_id: &str,
        credential_id: &str,
        revision: &Revision,
        body: &CredentialSecretReplacement,
    ) -> Result<Versioned<Credential>> {
        let path = [organization_id, credential_id];
        let call = Call::new(&operations::REPLACE_CREDENTIAL_SECRET)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Read whether the SERVER may deliver a local copy of the credentials to the AGENTs.
    pub async fn get_credential_delivery_policy(
        &self,
        organization_id: &str,
    ) -> Result<Versioned<CredentialDeliveryPolicy>> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_CREDENTIAL_DELIVERY_POLICY).path(&path);
        self.versioned(call).await
    }

    /// Authorize or forbid the delivery of a local copy of the credentials (administrators).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn put_credential_delivery_policy(
        &self,
        organization_id: &str,
        revision: &Revision,
        body: &CredentialDeliveryPolicyInput,
    ) -> Result<Versioned<CredentialDeliveryPolicy>> {
        let path = [organization_id];
        let call = Call::new(&operations::PUT_CREDENTIAL_DELIVERY_POLICY)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }
}

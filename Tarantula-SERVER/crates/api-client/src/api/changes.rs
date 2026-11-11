//! Operations of the `changes` area.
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
    /// The preview of new steps on an asset (04-T5).
    pub async fn preview_change(
        &self,
        organization_id: &str,
        body: &ChangePreviewInput,
    ) -> Result<ChangePreview> {
        let path = [organization_id];
        let call = Call::new(&operations::PREVIEW_CHANGE)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }

    /// The changes of the organization (04-T5).
    pub async fn list_changes(
        &self,
        organization_id: &str,
        query: &ListChangesQuery,
    ) -> Result<ChangePage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_CHANGES)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Request a manual change from a saved preview (04-T5).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_change(
        &self,
        organization_id: &str,
        body: &ChangeCreateInput,
    ) -> Result<ChangeRef> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_CHANGE)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }

    /// A change with its steps, commands and history (04-T5).
    pub async fn get_change(
        &self,
        organization_id: &str,
        change_id: &str,
    ) -> Result<Versioned<Change>> {
        let path = [organization_id, change_id];
        let call = Call::new(&operations::GET_CHANGE).path(&path);
        self.versioned(call).await
    }

    /// A new preview of the frozen steps of a requested change (04-T5).
    pub async fn preview_existing_change(
        &self,
        organization_id: &str,
        change_id: &str,
    ) -> Result<ChangePreview> {
        let path = [organization_id, change_id];
        let call = Call::new(&operations::PREVIEW_EXISTING_CHANGE).path(&path);
        self.json(call).await
    }

    /// Confirm a change (the accept, 04-T5).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn confirm_change(
        &self,
        organization_id: &str,
        change_id: &str,
        revision: &Revision,
        body: &ChangeConfirmInput,
    ) -> Result<Versioned<ChangeConfirmed>> {
        let path = [organization_id, change_id];
        let call = Call::new(&operations::CONFIRM_CHANGE)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Cancel a change that has not started (04-T5).
    pub async fn cancel_change(
        &self,
        organization_id: &str,
        change_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<ChangeCancelled>> {
        let path = [organization_id, change_id];
        let call = Call::new(&operations::CANCEL_CHANGE)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// Decide an uncertain change (04-T5).
    pub async fn resolve_change(
        &self,
        organization_id: &str,
        change_id: &str,
        revision: &Revision,
        body: &ChangeResolveInput,
    ) -> Result<Versioned<ChangeCancelled>> {
        let path = [organization_id, change_id];
        let call = Call::new(&operations::RESOLVE_CHANGE)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// The rules blocked by the cycle of corrections (04-T5).
    pub async fn list_change_cycle_blocks(
        &self,
        organization_id: &str,
        query: &ListChangeCycleBlocksQuery,
    ) -> Result<ChangeCycleBlockList> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_CHANGE_CYCLE_BLOCKS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Release the block of a correction cycle (04-T5).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn release_change_cycle_block(
        &self,
        organization_id: &str,
        block_id: &str,
        revision: &Revision,
        body: &ChangeCycleReleaseInput,
    ) -> Result<Versioned<ChangeCycleBlockReleased>> {
        let path = [organization_id, block_id];
        let call = Call::new(&operations::RELEASE_CHANGE_CYCLE_BLOCK)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// The settings of writing to equipment (04-T5).
    pub async fn get_change_settings(
        &self,
        organization_id: &str,
    ) -> Result<Versioned<ChangeSettings>> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_CHANGE_SETTINGS).path(&path);
        self.versioned(call).await
    }

    /// Turn the TOTP of the confirmation on or off (04-T5).
    pub async fn put_change_settings(
        &self,
        organization_id: &str,
        revision: &Revision,
        body: &ChangeSettingsInput,
    ) -> Result<Versioned<ChangeSettings>> {
        let path = [organization_id];
        let call = Call::new(&operations::PUT_CHANGE_SETTINGS)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// The policy of writing to equipment and its ceilings of validity (04-T7).
    pub async fn get_write_policy(&self, organization_id: &str) -> Result<Versioned<WritePolicy>> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_WRITE_POLICY).path(&path);
        self.versioned(call).await
    }

    /// Set the policy of writing offline and the ceilings (04-T7).
    pub async fn put_write_policy(
        &self,
        organization_id: &str,
        revision: &Revision,
        body: &WritePolicyInput,
    ) -> Result<Versioned<WritePolicy>> {
        let path = [organization_id];
        let call = Call::new(&operations::PUT_WRITE_POLICY)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// The authorizations of write issued by the SERVER (04-T7).
    pub async fn list_write_authorizations(
        &self,
        organization_id: &str,
        query: &ListWriteAuthorizationsQuery,
    ) -> Result<WriteAuthorizationPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_WRITE_AUTHORIZATIONS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// One authorization of write (04-T7).
    pub async fn get_write_authorization(
        &self,
        organization_id: &str,
        authorization_id: &str,
    ) -> Result<Versioned<WriteAuthorization>> {
        let path = [organization_id, authorization_id];
        let call = Call::new(&operations::GET_WRITE_AUTHORIZATION).path(&path);
        self.versioned(call).await
    }

    /// Revoke an authorization that was not used (04-T7).
    pub async fn revoke_write_authorization(
        &self,
        organization_id: &str,
        authorization_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<WriteAuthorizationRevoked>> {
        let path = [organization_id, authorization_id];
        let call = Call::new(&operations::REVOKE_WRITE_AUTHORIZATION)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }
}

//! Operations of the `git` area.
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
    /// List the Git export destinations of the organization with their state (03-T17).
    pub async fn list_git_destinations(&self, organization_id: &str) -> Result<GitDestinationList> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_GIT_DESTINATIONS).path(&path);
        self.json(call).await
    }

    /// Create a Git export destination (off by default).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_git_destination(
        &self,
        organization_id: &str,
        body: &GitDestinationInput,
    ) -> Result<Versioned<GitDestination>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_GIT_DESTINATION)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// Read a Git export destination and its state.
    pub async fn get_git_destination(
        &self,
        organization_id: &str,
        destination_id: &str,
    ) -> Result<Versioned<GitDestination>> {
        let path = [organization_id, destination_id];
        let call = Call::new(&operations::GET_GIT_DESTINATION).path(&path);
        self.versioned(call).await
    }

    /// Change a Git export destination or turn it on or off.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_git_destination(
        &self,
        organization_id: &str,
        destination_id: &str,
        revision: &Revision,
        body: &GitDestinationPatch,
    ) -> Result<Versioned<GitDestination>> {
        let path = [organization_id, destination_id];
        let call = Call::new(&operations::UPDATE_GIT_DESTINATION)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Delete a Git export destination.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn delete_git_destination(
        &self,
        organization_id: &str,
        destination_id: &str,
        revision: &Revision,
    ) -> Result<()> {
        let path = [organization_id, destination_id];
        let call = Call::new(&operations::DELETE_GIT_DESTINATION)
            .path(&path)
            .if_match(revision);
        self.nothing(call).await
    }

    /// Test the connection to the remote of a destination.
    pub async fn test_git_destination(
        &self,
        organization_id: &str,
        destination_id: &str,
    ) -> Result<GitDestinationTest> {
        let path = [organization_id, destination_id];
        let call = Call::new(&operations::TEST_GIT_DESTINATION).path(&path);
        self.json(call).await
    }

    /// Export now (without waiting for the scheduler).
    pub async fn run_git_destination(
        &self,
        organization_id: &str,
        destination_id: &str,
    ) -> Result<GitDestinationRun> {
        let path = [organization_id, destination_id];
        let call = Call::new(&operations::RUN_GIT_DESTINATION).path(&path);
        self.json(call).await
    }

    /// Accept the remote as it is after a divergence.
    pub async fn acknowledge_git_destination_divergence(
        &self,
        organization_id: &str,
        destination_id: &str,
    ) -> Result<Versioned<GitDestination>> {
        let path = [organization_id, destination_id];
        let call = Call::new(&operations::ACKNOWLEDGE_GIT_DESTINATION_DIVERGENCE).path(&path);
        self.versioned(call).await
    }

    /// History of the export of each version, newest first.
    pub async fn list_git_destination_exports(
        &self,
        organization_id: &str,
        destination_id: &str,
        query: &ListGitDestinationExportsQuery,
    ) -> Result<GitExportPage> {
        let path = [organization_id, destination_id];
        let call = Call::new(&operations::LIST_GIT_DESTINATION_EXPORTS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }
}

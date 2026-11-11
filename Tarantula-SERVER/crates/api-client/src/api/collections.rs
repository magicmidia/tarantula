//! Operations of the `collections` area.
#![allow(clippy::too_many_arguments)]

use crate::{
    client::{Call, Client},
    error::Result,
    models::*,
    operations,
    page::Accepted,
};

impl Client {
    /// The collection requests of an organization, newest first (03-T13).
    pub async fn list_collections(
        &self,
        organization_id: &str,
        query: &ListCollectionsQuery,
    ) -> Result<CollectionPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_COLLECTIONS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Accept the collection of one asset or of a batch of assets (03-T13).
    ///
    /// `202`: the work was accepted, not done.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_collection(
        &self,
        organization_id: &str,
        body: &CollectionInput,
    ) -> Result<Accepted<CollectionReceipt>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_COLLECTION)
            .path(&path)
            .json(body)?;
        self.accepted(call).await
    }

    /// One collection request with the state and progress of each job (03-T13).
    pub async fn get_collection(
        &self,
        organization_id: &str,
        collection_id: &str,
    ) -> Result<Collection> {
        let path = [organization_id, collection_id];
        let call = Call::new(&operations::GET_COLLECTION).path(&path);
        self.json(call).await
    }

    /// Cancel what has not started and ask the AGENT to stop what runs (03-T13).
    pub async fn cancel_collection(
        &self,
        organization_id: &str,
        collection_id: &str,
    ) -> Result<Collection> {
        let path = [organization_id, collection_id];
        let call = Call::new(&operations::CANCEL_COLLECTION).path(&path);
        self.json(call).await
    }

    /// Decide a job whose result is uncertain, by repeating it as a new job or by discarding it (03-T13).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn resolve_uncertain_job(
        &self,
        organization_id: &str,
        collection_id: &str,
        job_id: &str,
        body: &CollectionJobResolutionInput,
    ) -> Result<CollectionJobResolution> {
        let path = [organization_id, collection_id, job_id];
        let call = Call::new(&operations::RESOLVE_UNCERTAIN_JOB)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }
}

//! Operations of the `sites` area.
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
    /// List the sites of an organization.
    pub async fn list_sites(
        &self,
        organization_id: &str,
        query: &ListSitesQuery,
    ) -> Result<SitePage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_SITES)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Create a site (global or organization administrator).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_site(
        &self,
        organization_id: &str,
        body: &SiteInput,
    ) -> Result<Versioned<Site>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_SITE).path(&path).json(body)?;
        self.versioned(call).await
    }

    /// Read one site.
    pub async fn get_site(&self, organization_id: &str, site_id: &str) -> Result<Versioned<Site>> {
        let path = [organization_id, site_id];
        let call = Call::new(&operations::GET_SITE).path(&path);
        self.versioned(call).await
    }

    /// Rename a site or change its description or networks.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_site(
        &self,
        organization_id: &str,
        site_id: &str,
        revision: &Revision,
        body: &SitePatch,
    ) -> Result<Versioned<Site>> {
        let path = [organization_id, site_id];
        let call = Call::new(&operations::UPDATE_SITE)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Delete a site that nothing uses.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn delete_site(
        &self,
        organization_id: &str,
        site_id: &str,
        revision: &Revision,
    ) -> Result<Site> {
        let path = [organization_id, site_id];
        let call = Call::new(&operations::DELETE_SITE)
            .path(&path)
            .if_match(revision);
        self.json(call).await
    }
}

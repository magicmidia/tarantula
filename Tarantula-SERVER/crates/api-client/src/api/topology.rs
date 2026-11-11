//! Operations of the `topology` area (05-T5): the graph, the links, the nodes, the refresh of the neighbors and the
//! staleness setting. The neighbors a device announces are DATA from the network: show them as text.
#![allow(clippy::too_many_arguments)]

use crate::{
    client::{Call, Client},
    error::Result,
    idempotency::Revision,
    models::*,
    operations,
    page::{Accepted, Versioned},
};

impl Client {
    /// The topology graph (limited to 500 nodes; grouped by site when large; `truncated` says what was left out).
    ///
    /// Its `ETag` is a cache validator of the graph, not a revision, so it is not read here.
    pub async fn get_topology_graph(
        &self,
        organization_id: &str,
        query: &GetTopologyGraphQuery,
    ) -> Result<TopologyGraph> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_TOPOLOGY_GRAPH)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// List the links of the topology.
    pub async fn list_topology_links(
        &self,
        organization_id: &str,
        query: &ListTopologyLinksQuery,
    ) -> Result<TopologyLinkPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_TOPOLOGY_LINKS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Create a manual link (administrator).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_topology_link(
        &self,
        organization_id: &str,
        body: &TopologyLinkInput,
    ) -> Result<Versioned<TopologyLink>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_TOPOLOGY_LINK)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// Read one link with its latest observations.
    pub async fn get_topology_link(
        &self,
        organization_id: &str,
        link_id: &str,
    ) -> Result<Versioned<TopologyLinkDetail>> {
        let path = [organization_id, link_id];
        let call = Call::new(&operations::GET_TOPOLOGY_LINK).path(&path);
        self.versioned(call).await
    }

    /// Change the note of a manual link.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_topology_link(
        &self,
        organization_id: &str,
        link_id: &str,
        revision: &Revision,
        body: &TopologyLinkPatch,
    ) -> Result<Versioned<TopologyLink>> {
        let path = [organization_id, link_id];
        let call = Call::new(&operations::UPDATE_TOPOLOGY_LINK)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Remove a manual link (the history stays).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn delete_topology_link(
        &self,
        organization_id: &str,
        link_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<TopologyLink>> {
        let path = [organization_id, link_id];
        let call = Call::new(&operations::DELETE_TOPOLOGY_LINK)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// Decide on a conflict or on an observed link (`accept` or `reject`).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn resolve_topology_link(
        &self,
        organization_id: &str,
        link_id: &str,
        revision: &Revision,
        body: &TopologyResolveInput,
    ) -> Result<Versioned<TopologyLink>> {
        let path = [organization_id, link_id];
        let call = Call::new(&operations::RESOLVE_TOPOLOGY_LINK)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// List the nodes of the topology (a Reader gets an unmanaged neighbor without address and chassis).
    pub async fn list_topology_nodes(
        &self,
        organization_id: &str,
        query: &ListTopologyNodesQuery,
    ) -> Result<TopologyNodePage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_TOPOLOGY_NODES)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Bind an unmanaged neighbor node to an asset (administrator).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn bind_topology_node(
        &self,
        organization_id: &str,
        node_id: &str,
        body: &TopologyBindInput,
    ) -> Result<TopologyBindResult> {
        let path = [organization_id, node_id];
        let call = Call::new(&operations::BIND_TOPOLOGY_NODE)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }

    /// Release the binding of a neighbor node (administrator).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn unbind_topology_node(
        &self,
        organization_id: &str,
        node_id: &str,
    ) -> Result<TopologyBindResult> {
        let path = [organization_id, node_id];
        let call = Call::new(&operations::UNBIND_TOPOLOGY_NODE).path(&path);
        self.json(call).await
    }

    /// Rediscover the neighbors: one `neighbors.collect` job per covered asset (a grant per asset, for every role).
    ///
    /// `202`: the jobs were accepted, not done; what did not enter is in `refused` with the reason. When nothing
    /// enters the SERVER answers `409` (a typed error).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn refresh_topology(
        &self,
        organization_id: &str,
        body: &TopologyRefreshInput,
    ) -> Result<Accepted<TopologyRefreshResult>> {
        let path = [organization_id];
        let call = Call::new(&operations::REFRESH_TOPOLOGY)
            .path(&path)
            .json(body)?;
        self.accepted(call).await
    }

    /// Read the staleness setting of the topology (administrator).
    pub async fn get_topology_settings(
        &self,
        organization_id: &str,
    ) -> Result<Versioned<TopologySettings>> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_TOPOLOGY_SETTINGS).path(&path);
        self.versioned(call).await
    }

    /// Set after how long an observed link is obsolete (administrator).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn put_topology_settings(
        &self,
        organization_id: &str,
        revision: &Revision,
        body: &TopologySettingsInput,
    ) -> Result<Versioned<TopologySettings>> {
        let path = [organization_id];
        let call = Call::new(&operations::PUT_TOPOLOGY_SETTINGS)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// The neighbors of an asset (the panel Vizinhos).
    pub async fn get_asset_neighbors(
        &self,
        organization_id: &str,
        asset_id: &str,
    ) -> Result<AssetNeighbors> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::GET_ASSET_NEIGHBORS).path(&path);
        self.json(call).await
    }
}

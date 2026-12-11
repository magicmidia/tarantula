//! Operations of the `assets` area.
#![allow(clippy::too_many_arguments)]

use crate::{
    client::{Call, Client, Download},
    error::Result,
    idempotency::Revision,
    models::*,
    operations,
    page::{PageQuery, Versioned},
};

impl Client {
    /// Inventory aggregates for the overview.
    pub async fn summarize_organization_assets(
        &self,
        organization_id: &str,
    ) -> Result<AssetSummary> {
        let path = [organization_id];
        let call = Call::new(&operations::SUMMARIZE_ORGANIZATION_ASSETS).path(&path);
        self.json(call).await
    }

    /// List assets using organization-scoped keyset pagination.
    pub async fn list_organization_assets(
        &self,
        organization_id: &str,
        query: &ListOrganizationAssetsQuery,
    ) -> Result<AssetPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_ORGANIZATION_ASSETS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Create an asset (global administrator, organization administrator, or operator).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_organization_asset(
        &self,
        organization_id: &str,
        body: &AssetInput,
    ) -> Result<Asset> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_ORGANIZATION_ASSET)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }

    /// Export the live assets as CSV (01R-T8).
    pub async fn export_organization_assets(
        &self,
        organization_id: &str,
        query: &ExportOrganizationAssetsQuery,
    ) -> Result<Download> {
        let path = [organization_id];
        let call = Call::new(&operations::EXPORT_ORGANIZATION_ASSETS)
            .path(&path)
            .query(query.pairs());
        self.open(call).await
    }

    /// Import assets from CSV, dry run or all-or-nothing commit (01R-T8).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn import_organization_assets(
        &self,
        organization_id: &str,
        query: &ImportOrganizationAssetsQuery,
        csv: &[u8],
    ) -> Result<ImportOrganizationAssetsResponse> {
        let path = [organization_id];
        let call = Call::new(&operations::IMPORT_ORGANIZATION_ASSETS)
            .path(&path)
            .query(query.pairs())
            .csv(csv)?;
        self.json(call).await
    }

    /// Read one asset.
    pub async fn get_organization_asset(
        &self,
        organization_id: &str,
        asset_id: &str,
    ) -> Result<Versioned<Asset>> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::GET_ORGANIZATION_ASSET).path(&path);
        self.versioned(call).await
    }

    /// Logically delete a decommissioned asset (DEC-075, P-11).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn delete_organization_asset(
        &self,
        organization_id: &str,
        asset_id: &str,
        revision: &Revision,
    ) -> Result<Asset> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::DELETE_ORGANIZATION_ASSET)
            .path(&path)
            .if_match(revision);
        self.json(call).await
    }

    /// Edit an asset with optimistic revision and idempotency checks.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_organization_asset(
        &self,
        organization_id: &str,
        asset_id: &str,
        revision: &Revision,
        body: &AssetPatch,
    ) -> Result<Asset> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::UPDATE_ORGANIZATION_ASSET)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.json(call).await
    }

    /// Undo a logical deletion.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn restore_organization_asset(
        &self,
        organization_id: &str,
        asset_id: &str,
        revision: &Revision,
    ) -> Result<Asset> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::RESTORE_ORGANIZATION_ASSET)
            .path(&path)
            .if_match(revision);
        self.json(call).await
    }

    /// The credential profiles an asset uses, in the order they are tried.
    pub async fn get_asset_credentials(
        &self,
        organization_id: &str,
        asset_id: &str,
    ) -> Result<GetAssetCredentialsResponse> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::GET_ASSET_CREDENTIALS).path(&path);
        self.json(call).await
    }

    /// Link a credential profile to an asset.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn link_asset_credential(
        &self,
        organization_id: &str,
        asset_id: &str,
        body: &AssetCredentialInput,
    ) -> Result<Versioned<AssetCredential>> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::LINK_ASSET_CREDENTIAL)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// Change the priority of a link.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_asset_credential(
        &self,
        organization_id: &str,
        asset_id: &str,
        credential_id: &str,
        revision: &Revision,
        body: &AssetCredentialPatch,
    ) -> Result<Versioned<AssetCredential>> {
        let path = [organization_id, asset_id, credential_id];
        let call = Call::new(&operations::UPDATE_ASSET_CREDENTIAL)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Remove the link between an asset and a credential profile.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn unlink_asset_credential(
        &self,
        organization_id: &str,
        asset_id: &str,
        credential_id: &str,
        revision: &Revision,
    ) -> Result<AssetCredential> {
        let path = [organization_id, asset_id, credential_id];
        let call = Call::new(&operations::UNLINK_ASSET_CREDENTIAL)
            .path(&path)
            .if_match(revision);
        self.json(call).await
    }

    /// The SSH host keys seen for an asset (03-T5).
    pub async fn list_asset_host_keys(
        &self,
        organization_id: &str,
        asset_id: &str,
        query: &ListAssetHostKeysQuery,
    ) -> Result<ListAssetHostKeysResponse> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::LIST_ASSET_HOST_KEYS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Register a host key seen on an asset as a candidate (03-T5).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn register_asset_host_key(
        &self,
        organization_id: &str,
        asset_id: &str,
        body: &AssetHostKeyInput,
    ) -> Result<Versioned<AssetHostKeyRegistered>> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::REGISTER_ASSET_HOST_KEY)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// Approve or revoke a host key (03-T5).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn decide_asset_host_key(
        &self,
        organization_id: &str,
        asset_id: &str,
        host_key_id: &str,
        revision: &Revision,
        body: &AssetHostKeyDecision,
    ) -> Result<Versioned<AssetHostKey>> {
        let path = [organization_id, asset_id, host_key_id];
        let call = Call::new(&operations::DECIDE_ASSET_HOST_KEY)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// The pinned SNMPv3 engine ID of an asset (B7).
    pub async fn get_asset_snmp_engine(
        &self,
        organization_id: &str,
        asset_id: &str,
    ) -> Result<Versioned<AssetSnmpEngine>> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::GET_ASSET_SNMP_ENGINE).path(&path);
        self.versioned(call).await
    }

    /// Accept the reported SNMPv3 engine ID or clear the pin (B7).
    pub async fn decide_asset_snmp_engine(
        &self,
        organization_id: &str,
        asset_id: &str,
        revision: &Revision,
        body: &AssetSnmpEngineDecision,
    ) -> Result<AssetSnmpEngine> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::DECIDE_ASSET_SNMP_ENGINE)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.json(call).await
    }

    /// The TLS anchor of a REST asset (03-T13).
    pub async fn get_asset_rest_trust(
        &self,
        organization_id: &str,
        asset_id: &str,
    ) -> Result<Versioned<AssetRestTrust>> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::GET_ASSET_REST_TRUST).path(&path);
        self.versioned(call).await
    }

    /// Approve the TLS anchor of a REST asset (03-T13).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn set_asset_rest_trust(
        &self,
        organization_id: &str,
        asset_id: &str,
        revision: &Revision,
        body: &AssetRestTrustInput,
    ) -> Result<Versioned<AssetRestTrust>> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::SET_ASSET_REST_TRUST)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Revoke the TLS anchor of a REST asset (03-T13).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn revoke_asset_rest_trust(
        &self,
        organization_id: &str,
        asset_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<AssetRestTrust>> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::REVOKE_ASSET_REST_TRUST)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// The configuration versions of an asset, newest first (03-T12).
    pub async fn list_asset_versions(
        &self,
        organization_id: &str,
        asset_id: &str,
        query: &PageQuery,
    ) -> Result<Versioned<ConfigVersionPage>> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::LIST_ASSET_VERSIONS)
            .path(&path)
            .query(query.pairs());
        self.versioned(call).await
    }

    /// One configuration version (03-T12).
    pub async fn get_asset_version(
        &self,
        organization_id: &str,
        asset_id: &str,
        version_id: &str,
    ) -> Result<Versioned<ConfigVersion>> {
        let path = [organization_id, asset_id, version_id];
        let call = Call::new(&operations::GET_ASSET_VERSION).path(&path);
        self.versioned(call).await
    }

    /// The text of one representation of a version (03-T12).
    pub async fn get_asset_version_content(
        &self,
        organization_id: &str,
        asset_id: &str,
        version_id: &str,
        query: &GetAssetVersionContentQuery,
    ) -> Result<ConfigVersionContent> {
        let path = [organization_id, asset_id, version_id];
        let call = Call::new(&operations::GET_ASSET_VERSION_CONTENT)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// The configuration state of an asset (03-T12).
    pub async fn get_asset_configuration(
        &self,
        organization_id: &str,
        asset_id: &str,
    ) -> Result<Versioned<ConfigState>> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::GET_ASSET_CONFIGURATION).path(&path);
        self.versioned(call).await
    }

    /// The latest observed facts of an asset (03-T12).
    pub async fn list_asset_facts(
        &self,
        organization_id: &str,
        asset_id: &str,
    ) -> Result<ListAssetFactsResponse> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::LIST_ASSET_FACTS).path(&path);
        self.json(call).await
    }

    /// Line diff of two texts sent in the body (no storage involved).
    pub async fn compare_texts(
        &self,
        organization_id: &str,
        body: &CompareTextsRequest,
    ) -> Result<TextDiff> {
        let path = [organization_id];
        let call = Call::new(&operations::COMPARE_TEXTS)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }

    /// Protect a version from the retention (administrators).
    pub async fn protect_config_version(
        &self,
        organization_id: &str,
        asset_id: &str,
        version_id: &str,
    ) -> Result<ConfigVersionProtection> {
        let path = [organization_id, asset_id, version_id];
        let call = Call::new(&operations::PROTECT_CONFIG_VERSION).path(&path);
        self.json(call).await
    }

    /// The preview of a change that restores a configuration version (A2, DEC-019).
    pub async fn restore_config_version(
        &self,
        organization_id: &str,
        asset_id: &str,
        version_id: &str,
    ) -> Result<ChangeRestorePreview> {
        let path = [organization_id, asset_id, version_id];
        let call = Call::new(&operations::RESTORE_CONFIG_VERSION).path(&path);
        self.json(call).await
    }

    /// Lift the protection of a version (administrators).
    pub async fn unprotect_config_version(
        &self,
        organization_id: &str,
        asset_id: &str,
        version_id: &str,
    ) -> Result<()> {
        let path = [organization_id, asset_id, version_id];
        let call = Call::new(&operations::UNPROTECT_CONFIG_VERSION).path(&path);
        self.nothing(call).await
    }

    /// Read the transport switch of an asset and whether Telnet is effectively allowed.
    pub async fn get_asset_transport_policy(
        &self,
        organization_id: &str,
        asset_id: &str,
    ) -> Result<Versioned<AssetTransportPolicy>> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::GET_ASSET_TRANSPORT_POLICY).path(&path);
        self.versioned(call).await
    }

    /// Switch Telnet on or off for one asset (administrators).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn patch_asset_transport_policy(
        &self,
        organization_id: &str,
        asset_id: &str,
        revision: &Revision,
        body: &TransportPolicyInput,
    ) -> Result<Versioned<AssetTransportPolicy>> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::PATCH_ASSET_TRANSPORT_POLICY)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// The current compliance results of an asset, by policy and rule (04-T3).
    pub async fn list_asset_compliance(
        &self,
        organization_id: &str,
        asset_id: &str,
        query: &ListAssetComplianceQuery,
    ) -> Result<AssetCompliancePage> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::LIST_ASSET_COMPLIANCE)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }
}

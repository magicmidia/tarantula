//! Operations of the `instance` area.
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
    /// Read the installation-wide general settings.
    pub async fn get_instance_settings(&self) -> Result<Versioned<InstanceSettings>> {
        let call = Call::new(&operations::GET_INSTANCE_SETTINGS);
        self.versioned(call).await
    }

    /// Change the general settings (global administrator only).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn change_instance_settings(
        &self,
        revision: &Revision,
        body: &InstanceSettingsPatch,
    ) -> Result<Versioned<InstanceSettings>> {
        let call = Call::new(&operations::CHANGE_INSTANCE_SETTINGS)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Read the maintenance mode and the minimum AGENT protocol version (global administrator only).
    pub async fn get_maintenance(&self) -> Result<Versioned<MaintenanceState>> {
        let call = Call::new(&operations::GET_MAINTENANCE);
        self.versioned(call).await
    }

    /// Switch the maintenance mode, or change its retry delay or the minimum AGENT protocol version (global
    /// administrator only).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn change_maintenance(
        &self,
        revision: &Revision,
        body: &MaintenancePatch,
    ) -> Result<Versioned<MaintenanceState>> {
        let call = Call::new(&operations::CHANGE_MAINTENANCE)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Read the installation settings of the remote password check (global administrator only).
    pub async fn get_password_check_settings(&self) -> Result<Versioned<PasswordCheckSettings>> {
        let call = Call::new(&operations::GET_PASSWORD_CHECK_SETTINGS);
        self.versioned(call).await
    }

    /// Change the endpoint and/or timeout of the remote password check (global administrator only).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn change_password_check_settings(
        &self,
        revision: &Revision,
        body: &PasswordCheckSettingsPatch,
    ) -> Result<Versioned<PasswordCheckSettings>> {
        let call = Call::new(&operations::CHANGE_PASSWORD_CHECK_SETTINGS)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Read whether the installation has an active recovery material (global administrator only).
    pub async fn get_recovery_material_state(&self) -> Result<Versioned<RecoveryMaterialState>> {
        let call = Call::new(&operations::GET_RECOVERY_MATERIAL_STATE);
        self.versioned(call).await
    }

    /// Read the restore fence of this database and what releasing it would meet (global administrator only).
    pub async fn get_restore_hold(&self) -> Result<RestoreHoldState> {
        let call = Call::new(&operations::GET_RESTORE_HOLD);
        self.json(call).await
    }

    /// Release the restore fence after reconciling the restored database (global administrator only).
    ///
    /// IRREVERSIBLE. Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn release_restore_hold(
        &self,
        body: &RestoreHoldRelease,
    ) -> Result<RestoreHoldState> {
        let call = Call::new(&operations::RELEASE_RESTORE_HOLD).json(body)?;
        self.json(call).await
    }

    /// Release notes of this build.
    pub async fn get_changelog(&self) -> Result<Changelog> {
        let call = Call::new(&operations::GET_CHANGELOG);
        self.json(call).await
    }

    /// List the published device models (any signed-in account).
    pub async fn list_device_models(
        &self,
        query: &ListDeviceModelsQuery,
    ) -> Result<DeviceModelPage> {
        let call = Call::new(&operations::LIST_DEVICE_MODELS).query(query.pairs());
        self.json(call).await
    }

    /// Read one immutable device model version by the SHA-256 of its canonical bytes.
    pub async fn get_device_model(&self, model_sha256: &str) -> Result<Versioned<DeviceModel>> {
        let path = [model_sha256];
        let call = Call::new(&operations::GET_DEVICE_MODEL).path(&path);
        self.versioned(call).await
    }
}

//! Operations of the `alerts` area.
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
    /// The alerts of an organization, newest first, and their counts (04-T8).
    pub async fn list_alerts(
        &self,
        organization_id: &str,
        query: &ListAlertsQuery,
    ) -> Result<AlertPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_ALERTS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// One alert with its trail (04-T8).
    pub async fn get_alert(
        &self,
        organization_id: &str,
        alert_id: &str,
    ) -> Result<Versioned<AlertDetail>> {
        let path = [organization_id, alert_id];
        let call = Call::new(&operations::GET_ALERT).path(&path);
        self.versioned(call).await
    }

    /// Acknowledge an open alert (04-T8).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn acknowledge_alert(
        &self,
        organization_id: &str,
        alert_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<Alert>> {
        let path = [organization_id, alert_id];
        let call = Call::new(&operations::ACKNOWLEDGE_ALERT)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// Silence an alert until an instant (04-T8).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn silence_alert(
        &self,
        organization_id: &str,
        alert_id: &str,
        revision: &Revision,
        body: &AlertSilenceInput,
    ) -> Result<Versioned<Alert>> {
        let path = [organization_id, alert_id];
        let call = Call::new(&operations::SILENCE_ALERT)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Resolve by hand an alert that resolves by hand (04-T8).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn resolve_alert(
        &self,
        organization_id: &str,
        alert_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<Alert>> {
        let path = [organization_id, alert_id];
        let call = Call::new(&operations::RESOLVE_ALERT)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }

    /// The alert types, their thresholds and whether the SERVER has a source for each (04-T8).
    pub async fn get_alert_settings(
        &self,
        organization_id: &str,
    ) -> Result<Versioned<AlertSettings>> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_ALERT_SETTINGS).path(&path);
        self.versioned(call).await
    }

    /// Turn alert types on or off and move their thresholds (04-T8).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn put_alert_settings(
        &self,
        organization_id: &str,
        revision: &Revision,
        body: &AlertSettingsInput,
    ) -> Result<Versioned<AlertSettings>> {
        let path = [organization_id];
        let call = Call::new(&operations::PUT_ALERT_SETTINGS)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }
}

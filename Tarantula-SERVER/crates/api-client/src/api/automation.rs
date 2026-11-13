//! Operations of the `automation` area (07-T18): the organization's switch and the authorizations of automatic
//! correction (P-47, DEC-130 #2).

use crate::{
    client::{Call, Client},
    error::Result,
    idempotency::Revision,
    models::*,
    operations,
    page::Versioned,
};

impl Client {
    /// Whether the organization allows automatic correction (07-T18).
    pub async fn get_automation_settings(
        &self,
        organization_id: &str,
    ) -> Result<Versioned<AutomationSettings>> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_AUTOMATION_SETTINGS).path(&path);
        self.versioned(call).await
    }

    /// Turn automatic correction on (needs a TOTP code) or off for the organization (07-T18).
    pub async fn put_automation_settings(
        &self,
        organization_id: &str,
        revision: &Revision,
        body: &AutomationSettingsInput,
    ) -> Result<Versioned<AutomationSettings>> {
        let path = [organization_id];
        let call = Call::new(&operations::PUT_AUTOMATION_SETTINGS)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// The authorizations of automatic correction (07-T18).
    pub async fn list_automation_authorizations(
        &self,
        organization_id: &str,
        query: &ListAutomationAuthorizationsQuery,
    ) -> Result<AutomationAuthorizationPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_AUTOMATION_AUTHORIZATIONS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Authorize the automatic correction of a rule (07-T18).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_automation_authorization(
        &self,
        organization_id: &str,
        body: &AutomationAuthorizationInput,
    ) -> Result<Versioned<AutomationAuthorization>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_AUTOMATION_AUTHORIZATION)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// One authorization of automatic correction (07-T18).
    pub async fn get_automation_authorization(
        &self,
        organization_id: &str,
        authorization_id: &str,
    ) -> Result<Versioned<AutomationAuthorization>> {
        let path = [organization_id, authorization_id];
        let call = Call::new(&operations::GET_AUTOMATION_AUTHORIZATION).path(&path);
        self.versioned(call).await
    }

    /// Renew or change an authorization: a new revision, a new act of the administrator (07-T18).
    pub async fn renew_automation_authorization(
        &self,
        organization_id: &str,
        authorization_id: &str,
        revision: &Revision,
        body: &AutomationAuthorizationInput,
    ) -> Result<Versioned<AutomationAuthorization>> {
        let path = [organization_id, authorization_id];
        let call = Call::new(&operations::RENEW_AUTOMATION_AUTHORIZATION)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Revoke an authorization of automatic correction (07-T18).
    pub async fn revoke_automation_authorization(
        &self,
        organization_id: &str,
        authorization_id: &str,
        revision: &Revision,
    ) -> Result<Versioned<AutomationAuthorization>> {
        let path = [organization_id, authorization_id];
        let call = Call::new(&operations::REVOKE_AUTOMATION_AUTHORIZATION)
            .path(&path)
            .if_match(revision);
        self.versioned(call).await
    }
}

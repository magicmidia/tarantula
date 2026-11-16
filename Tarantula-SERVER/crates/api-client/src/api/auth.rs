//! Operations of the `auth` area.
#![allow(clippy::too_many_arguments)]

use crate::{
    client::{Call, Client},
    error::Result,
    idempotency::Revision,
    models::*,
    operations,
    page::{PageQuery, Versioned},
};

impl Client {
    /// Authenticate with local password and TOTP.
    ///
    /// Needs no credential. `x_client_info` is informational text shown in the session list.
    pub async fn login(
        &self,
        x_client_info: Option<&str>,
        body: &LoginRequest,
    ) -> Result<LoginResponse> {
        let call = Call::new(&operations::LOGIN)
            .header("x-client-info", x_client_info)
            .json(body)?;
        self.json(call).await
    }

    /// Change the authenticated account password with current password and TOTP.
    pub async fn change_current_password(&self, body: &ChangeCurrentPasswordRequest) -> Result<()> {
        let call = Call::new(&operations::CHANGE_CURRENT_PASSWORD).json(body)?;
        self.nothing(call).await
    }

    /// Rotate the authenticated account TOTP after proving both factors.
    pub async fn rotate_current_totp(&self, body: &RotateCurrentTotpRequest) -> Result<()> {
        let call = Call::new(&operations::ROTATE_CURRENT_TOTP).json(body)?;
        self.nothing(call).await
    }

    /// Turn the authenticated account's second factor (TOTP) off.
    pub async fn disable_own_mfa(&self, body: &DisableOwnMfaRequest) -> Result<()> {
        let call = Call::new(&operations::DISABLE_OWN_MFA).json(body)?;
        self.nothing(call).await
    }

    /// Turn the authenticated account's second factor (TOTP) back on with a NEW secret.
    pub async fn enable_own_mfa(&self, body: &EnableOwnMfaRequest) -> Result<()> {
        let call = Call::new(&operations::ENABLE_OWN_MFA).json(body)?;
        self.nothing(call).await
    }

    /// Get current identity.
    pub async fn get_current_identity(&self) -> Result<Versioned<GetCurrentIdentityResponse>> {
        let call = Call::new(&operations::GET_CURRENT_IDENTITY);
        self.versioned(call).await
    }

    /// Edit the caller's own display name and e-mail (01R-T2).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_own_profile(
        &self,
        revision: &Revision,
        body: &UpdateOwnProfileRequest,
    ) -> Result<Versioned<AccountDetail>> {
        let call = Call::new(&operations::UPDATE_OWN_PROFILE)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Live sessions of the caller (01R-T3).
    pub async fn list_own_sessions(&self, query: &PageQuery) -> Result<SessionPage> {
        let call = Call::new(&operations::LIST_OWN_SESSIONS).query(query.pairs());
        self.json(call).await
    }

    /// End every other session of the caller, keeping the current one.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn revoke_other_sessions(&self) -> Result<()> {
        let call = Call::new(&operations::REVOKE_OTHER_SESSIONS);
        self.nothing(call).await
    }

    /// End one of the caller's sessions (the current one is a logout).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn revoke_own_session(&self, session_id: &str) -> Result<()> {
        let path = [session_id];
        let call = Call::new(&operations::REVOKE_OWN_SESSION).path(&path);
        self.nothing(call).await
    }

    /// Logout.
    pub async fn logout(&self) -> Result<()> {
        let call = Call::new(&operations::LOGOUT);
        self.nothing(call).await
    }

    /// The caller's own operator grants that can be used or will be.
    pub async fn list_my_operator_grants(&self, query: &PageQuery) -> Result<OperatorGrantPage> {
        let call = Call::new(&operations::LIST_MY_OPERATOR_GRANTS).query(query.pairs());
        self.json(call).await
    }

    /// What the service token that makes this call is.
    pub async fn get_own_service_token(&self) -> Result<OwnServiceToken> {
        let call = Call::new(&operations::GET_OWN_SERVICE_TOKEN);
        self.json(call).await
    }
}

//! Operations of the `users` area.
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
    /// List installation accounts (global administrator only).
    pub async fn list_users(&self, query: &PageQuery) -> Result<AccountPage> {
        let call = Call::new(&operations::LIST_USERS).query(query.pairs());
        self.json(call).await
    }

    /// Create an account after validating its password and initial TOTP (global administrator only).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_user(&self, body: &CreateUserRequest) -> Result<Account> {
        let call = Call::new(&operations::CREATE_USER).json(body)?;
        self.json(call).await
    }

    /// Read one account (global administrator only).
    pub async fn get_user(&self, user_id: &str) -> Result<Versioned<AccountDetail>> {
        let path = [user_id];
        let call = Call::new(&operations::GET_USER).path(&path);
        self.versioned(call).await
    }

    /// Edit an account's status, display name or e-mail (global administrator only).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_user(
        &self,
        user_id: &str,
        revision: &Revision,
        body: &UpdateUserRequest,
    ) -> Result<Versioned<AccountDetail>> {
        let path = [user_id];
        let call = Call::new(&operations::UPDATE_USER)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Memberships of one account across organizations (global administrator only).
    pub async fn list_user_memberships(
        &self,
        user_id: &str,
        query: &PageQuery,
    ) -> Result<AccountMembershipPage> {
        let path = [user_id];
        let call = Call::new(&operations::LIST_USER_MEMBERSHIPS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Live sessions of one account (global administrator only).
    pub async fn list_user_sessions(
        &self,
        user_id: &str,
        query: &PageQuery,
    ) -> Result<SessionPage> {
        let path = [user_id];
        let call = Call::new(&operations::LIST_USER_SESSIONS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// End every session of one account (global administrator only).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn revoke_user_sessions(&self, user_id: &str) -> Result<()> {
        let path = [user_id];
        let call = Call::new(&operations::REVOKE_USER_SESSIONS).path(&path);
        self.nothing(call).await
    }

    /// End one session of one account (global administrator only).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn revoke_user_session(&self, user_id: &str, session_id: &str) -> Result<()> {
        let path = [user_id, session_id];
        let call = Call::new(&operations::REVOKE_USER_SESSION).path(&path);
        self.nothing(call).await
    }

    /// The fixed role catalog with its permissions (any signed-in account).
    pub async fn get_role_catalog(&self) -> Result<RoleCatalog> {
        let call = Call::new(&operations::GET_ROLE_CATALOG);
        self.json(call).await
    }
}

//! Operations of the `organizations` area.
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
    /// Read the remote password check switch of an organization.
    pub async fn get_organization_password_check(
        &self,
        organization_id: &str,
    ) -> Result<Versioned<OrganizationPasswordCheck>> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_ORGANIZATION_PASSWORD_CHECK).path(&path);
        self.versioned(call).await
    }

    /// Switch the remote password check on or off for an organization.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn change_organization_password_check(
        &self,
        organization_id: &str,
        revision: &Revision,
        body: &ChangeOrganizationPasswordCheckRequest,
    ) -> Result<Versioned<OrganizationPasswordCheck>> {
        let path = [organization_id];
        let call = Call::new(&operations::CHANGE_ORGANIZATION_PASSWORD_CHECK)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Read whether the organization requires the second factor of its members (07-T21).
    pub async fn get_organization_second_factor_policy(
        &self,
        organization_id: &str,
    ) -> Result<Versioned<OrganizationSecondFactorPolicy>> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_ORGANIZATION_SECOND_FACTOR_POLICY).path(&path);
        self.versioned(call).await
    }

    /// Require (or stop requiring) the second factor of the members of an organization (07-T21).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn change_organization_second_factor_policy(
        &self,
        organization_id: &str,
        revision: &Revision,
        body: &ChangeOrganizationSecondFactorPolicyRequest,
    ) -> Result<Versioned<OrganizationSecondFactorPolicy>> {
        let path = [organization_id];
        let call = Call::new(&operations::CHANGE_ORGANIZATION_SECOND_FACTOR_POLICY)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// List organizations.
    pub async fn list_organizations(&self, query: &PageQuery) -> Result<OrganizationPage> {
        let call = Call::new(&operations::LIST_ORGANIZATIONS).query(query.pairs());
        self.json(call).await
    }

    /// Create an organization (global administrator only).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_organization(
        &self,
        body: &CreateOrganizationRequest,
    ) -> Result<Organization> {
        let call = Call::new(&operations::CREATE_ORGANIZATION).json(body)?;
        self.json(call).await
    }

    /// Read one organization (members and global administrators).
    pub async fn get_organization(&self, organization_id: &str) -> Result<Versioned<Organization>> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_ORGANIZATION).path(&path);
        self.versioned(call).await
    }

    /// Rename an organization and/or suspend or reactivate it (global administrator only).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_organization(
        &self,
        organization_id: &str,
        revision: &Revision,
        body: &UpdateOrganizationRequest,
    ) -> Result<Versioned<Organization>> {
        let path = [organization_id];
        let call = Call::new(&operations::UPDATE_ORGANIZATION)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// List members for a global or organization administrator.
    pub async fn list_organization_memberships(
        &self,
        organization_id: &str,
        query: &PageQuery,
    ) -> Result<MembershipPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_ORGANIZATION_MEMBERSHIPS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Link an existing active user and assign a local role.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_organization_membership(
        &self,
        organization_id: &str,
        body: &CreateOrganizationMembershipRequest,
    ) -> Result<Versioned<Membership>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_ORGANIZATION_MEMBERSHIP)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// Change a local role or revoke/reactivate a membership.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn update_organization_membership(
        &self,
        organization_id: &str,
        user_id: &str,
        revision: &Revision,
        body: &UpdateOrganizationMembershipRequest,
    ) -> Result<Versioned<Membership>> {
        let path = [organization_id, user_id];
        let call = Call::new(&operations::UPDATE_ORGANIZATION_MEMBERSHIP)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }
}

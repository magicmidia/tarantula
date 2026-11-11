//! Operations of the `audit` area.
#![allow(clippy::too_many_arguments)]

use crate::{
    client::{Call, Client},
    error::Result,
    models::*,
    operations,
};

impl Client {
    /// Read the audit trail of one organization.
    pub async fn list_organization_audit_events(
        &self,
        organization_id: &str,
        query: &ListOrganizationAuditEventsQuery,
    ) -> Result<AuditEventPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_ORGANIZATION_AUDIT_EVENTS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Read the audit trail of the whole installation (global administrator).
    pub async fn list_audit_events(&self, query: &ListAuditEventsQuery) -> Result<AuditEventPage> {
        let call = Call::new(&operations::LIST_AUDIT_EVENTS).query(query.pairs());
        self.json(call).await
    }
}

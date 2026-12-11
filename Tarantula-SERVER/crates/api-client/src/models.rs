//! Typed models of `protocol/admin.openapi.yaml` (06-T3). First written from the OpenAPI by a one-off
//! scaffold and maintained BY HAND since: there is no build-time generation, and the OpenAPI stays the only
//! description; `tests/coverage.rs` pins routes, methods and headers, while the fields are pinned by the
//! round-trip tests against the real SERVER.
//!
//! Reading is tolerant (DEC-064): unknown members are ignored and an unknown enum value is kept as
//! `Other(text)`; a required member that is absent is a `MalformedResponse`. Where the contract tells
//! "absent" from `null` in a request, the field is `Option<Option<T>>`: `None` leaves it out, `Some(None)`
//! sends `null`. Where a schema has `clear_fields` (the patches of assets, sites, credentials, agents, the
//! instance) THAT list is how a field is cleared (the SERVER reads a `null` there as absent, as `tests/live.rs`
//! proved), so those fields are a plain `Option<T>`. Passwords, TOTP codes and tokens are `Secret` (redacted
//! in `Debug`).
#![allow(clippy::large_enum_variant)]

use std::{collections::BTreeMap, fmt};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::{page::Page, secret::Secret};

/// `Some(None)` is an explicit `null`; `None` is "absent" (skipped when serializing).
pub(crate) mod double_option {
    use super::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn deserialize<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        Option::<T>::deserialize(deserializer).map(Some)
    }

    pub fn serialize<S, T>(value: &Option<Option<T>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Serialize,
    {
        match value {
            Some(inner) => inner.serialize(serializer),
            None => serializer.serialize_none(),
        }
    }
}

macro_rules! open_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $text:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Eq, Hash, PartialEq)]
        pub enum $name {
            $($variant,)+
            /// A value this client does not know, kept exactly as the SERVER sent it.
            Other(String),
        }

        impl $name {
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$variant => $text,)+
                    Self::Other(text) => text,
                }
            }
        }

        impl From<&str> for $name {
            fn from(text: &str) -> Self {
                match text {
                    $($text => Self::$variant,)+
                    other => Self::Other(other.to_owned()),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                // A value the client does not know is text of the SERVER: terminal-safe when shown (`as_str` and
                // the serialization keep it exactly as it came).
                formatter.write_str(&crate::error::sanitize_for_terminal(self.as_str()))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                String::deserialize(deserializer).map(|text| Self::from(text.as_str()))
            }
        }
    };
}

pub(crate) fn push<T: ToString>(
    pairs: &mut Vec<(&'static str, String)>,
    name: &'static str,
    value: &Option<T>,
) {
    if let Some(value) = value {
        pairs.push((name, value.to_string()));
    }
}

pub(crate) fn push_required<T: ToString>(
    pairs: &mut Vec<(&'static str, String)>,
    name: &'static str,
    value: &T,
) {
    pairs.push((name, value.to_string()));
}

open_enum! {
    /// OpenAPI `StatusScheduleStatus`; a value this client does not know is kept as `Other`.
    StatusScheduleStatus {
        Active = "active",
        Revoked = "revoked",
    }
}

/// OpenAPI `StatusSchedule`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct StatusSchedule {
    pub schedule_id: String,
    pub organization_id: String,
    pub agent_instance_id: String,
    pub asset_id: String,
    pub revision: i64,
    pub port: i64,
    pub interval_seconds: i64,
    pub next_due_at_unix_seconds: i64,
    pub expires_at_unix_seconds: i64,
    pub timeout_millis: i64,
    pub status: StatusScheduleStatus,
}

/// OpenAPI `ChangelogReleasesItemSectionsItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangelogReleasesItemSectionsItem {
    pub title: String,
    pub items: Vec<String>,
}

/// OpenAPI `ChangelogReleasesItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangelogReleasesItem {
    pub version: String,
    #[serde(default)]
    pub date: Option<String>,
    pub sections: Vec<ChangelogReleasesItemSectionsItem>,
}

/// OpenAPI `Changelog`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Changelog {
    pub version: String,
    pub releases: Vec<ChangelogReleasesItem>,
}

open_enum! {
    /// OpenAPI `AuditEventOutcome`; a value this client does not know is kept as `Other`.
    AuditEventOutcome {
        Accepted = "accepted",
        Denied = "denied",
        Completed = "completed",
        Failed = "failed",
    }
}

/// OpenAPI `AuditEvent`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AuditEvent {
    pub id: String,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(default)]
    pub actor_user_id: Option<String>,
    pub action: String,
    pub outcome: AuditEventOutcome,
    pub correlation_id: String,
    pub occurred_at_unix_seconds: i64,
    pub details: BTreeMap<String, Value>,
}

open_enum! {
    /// OpenAPI `AgentEnrollmentGrantStatus`; a value this client does not know is kept as `Other`.
    AgentEnrollmentGrantStatus {
        Issued = "issued",
        Consumed = "consumed",
        Revoked = "revoked",
        Expired = "expired",
    }
}

/// OpenAPI `AgentEnrollmentGrant`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AgentEnrollmentGrant {
    pub grant_id: String,
    pub status: AgentEnrollmentGrantStatus,
    pub issued_at_unix_seconds: i64,
    pub expires_at_unix_seconds: i64,
    #[serde(default)]
    pub consumed_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub revoked_at_unix_seconds: Option<i64>,
}

open_enum! {
    /// OpenAPI `AgentEnrollmentGrantIssueStatus`; a value this client does not know is kept as `Other`.
    AgentEnrollmentGrantIssueStatus {
        Issued = "issued",
        Consumed = "consumed",
        Revoked = "revoked",
        Expired = "expired",
    }
}

/// OpenAPI `AgentEnrollmentGrantIssue`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AgentEnrollmentGrantIssue {
    pub grant_id: String,
    pub status: AgentEnrollmentGrantIssueStatus,
    pub expires_at_unix_seconds: i64,
    #[serde(default)]
    pub enrollment_token: Option<Secret>,
}

open_enum! {
    /// OpenAPI `OrganizationStatus`; a value this client does not know is kept as `Other`.
    OrganizationStatus {
        Active = "active",
        Suspended = "suspended",
    }
}

/// OpenAPI `Organization`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Organization {
    pub id: String,
    pub name: String,
    pub status: OrganizationStatus,
    pub revision: i64,
    /// OpenAPI `OrganizationListItem` (ROLE): present in `GET /organizations` only; what the caller's role allows here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<String>>,
}

open_enum! {
    /// OpenAPI `AccountStatus`; a value this client does not know is kept as `Other`.
    AccountStatus {
        Active = "active",
        Suspended = "suspended",
    }
}

/// OpenAPI `Account`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Account {
    pub id: String,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub display_name: String,
    pub is_global_administrator: bool,
    pub status: AccountStatus,
    pub revision: i64,
}

open_enum! {
    /// OpenAPI `AccountDetailStatus`; a value this client does not know is kept as `Other`.
    AccountDetailStatus {
        Active = "active",
        Suspended = "suspended",
    }
}

/// OpenAPI `AccountDetail`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AccountDetail {
    pub id: String,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub display_name: String,
    pub is_global_administrator: bool,
    pub status: AccountDetailStatus,
    pub revision: i64,
    #[serde(default)]
    pub last_login_at_unix_seconds: Option<i64>,
}

open_enum! {
    /// OpenAPI `AccountMembershipOrganizationStatus`; a value this client does not know is kept as `Other`.
    AccountMembershipOrganizationStatus {
        Active = "active",
        Suspended = "suspended",
    }
}

open_enum! {
    /// OpenAPI `AccountMembershipStatus`; a value this client does not know is kept as `Other`.
    AccountMembershipStatus {
        Active = "active",
        Revoked = "revoked",
    }
}

/// OpenAPI `AccountMembership`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AccountMembership {
    pub organization_id: String,
    pub organization_name: String,
    pub organization_status: AccountMembershipOrganizationStatus,
    pub role: LocalRole,
    pub status: AccountMembershipStatus,
    pub revision: i64,
}

/// OpenAPI `Session`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Session {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<bool>,
    pub created_at_unix_seconds: i64,
    pub last_activity_at_unix_seconds: i64,
    pub expires_at_unix_seconds: i64,
    #[serde(default)]
    pub origin: Option<String>,
}

open_enum! {
    /// OpenAPI `PermissionAccess`; a value this client does not know is kept as `Other`.
    PermissionAccess {
        Allowed = "allowed",
        GrantRequired = "grant_required",
    }
}

/// OpenAPI `Permission`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Permission {
    pub id: String,
    pub label: String,
    pub access: PermissionAccess,
    pub audited: bool,
    pub service_eligible: bool,
}

open_enum! {
    /// OpenAPI `RoleId`; a value this client does not know is kept as `Other`.
    RoleId {
        GlobalAdministrator = "global_administrator",
        OrganizationAdministrator = "organization_administrator",
        Operator = "operator",
        Reader = "reader",
    }
}

open_enum! {
    /// OpenAPI `RoleScope`; a value this client does not know is kept as `Other`.
    RoleScope {
        Installation = "installation",
        Organization = "organization",
    }
}

/// OpenAPI `Role`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Role {
    pub id: RoleId,
    pub name: String,
    pub description: String,
    pub scope: RoleScope,
    pub assignable: bool,
    pub permissions: Vec<Permission>,
}

/// OpenAPI `RoleCatalog`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RoleCatalog {
    pub data: Vec<Role>,
}

open_enum! {
    /// OpenAPI `ServiceAccountRole`; a value this client does not know is kept as `Other`.
    ServiceAccountRole {
        Reader = "reader",
        Operator = "operator",
    }
}

open_enum! {
    /// OpenAPI `ServiceAccountState`; a value this client does not know is kept as `Other`.
    ServiceAccountState {
        Active = "active",
        Dormant = "dormant",
        Revoked = "revoked",
    }
}

/// OpenAPI `ServiceAccountOwner`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ServiceAccountOwner {
    pub id: String,
    #[serde(default)]
    pub username: Option<String>,
}

/// OpenAPI `ServiceAccount`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ServiceAccount {
    pub id: String,
    pub name: String,
    pub description: String,
    pub role: ServiceAccountRole,
    pub scopes: Vec<String>,
    pub state: ServiceAccountState,
    pub owner: ServiceAccountOwner,
    pub active_tokens: i64,
    pub revision: i64,
    pub created_at_unix_seconds: i64,
    pub updated_at_unix_seconds: i64,
    #[serde(default)]
    pub revoked_at_unix_seconds: Option<i64>,
}

open_enum! {
    /// OpenAPI `ServiceAccountInputRole`; a value this client does not know is kept as `Other`.
    ServiceAccountInputRole {
        Reader = "reader",
        Operator = "operator",
    }
}

/// OpenAPI `ServiceAccountInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ServiceAccountInput {
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub description: Option<Option<String>>,
    pub role: ServiceAccountInputRole,
    pub scopes: Vec<String>,
}

/// OpenAPI `ServiceAccountPatch`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ServiceAccountPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
}

/// OpenAPI `ServiceAccountAdopt`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ServiceAccountAdopt {
    pub totp_code: Secret,
}

open_enum! {
    /// OpenAPI `ServiceTokenState`; a value this client does not know is kept as `Other`.
    ServiceTokenState {
        Active = "active",
        Expired = "expired",
        Revoked = "revoked",
    }
}

/// OpenAPI `ServiceToken`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ServiceToken {
    pub id: String,
    pub service_account_id: String,
    pub hint: String,
    pub label: String,
    pub state: ServiceTokenState,
    pub created_at_unix_seconds: i64,
    pub expires_at_unix_seconds: i64,
    #[serde(default)]
    pub last_used_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub revoked_at_unix_seconds: Option<i64>,
}

/// OpenAPI `ServiceTokenIssue`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ServiceTokenIssue {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub label: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_seconds: Option<i64>,
    pub totp_code: Secret,
}

open_enum! {
    /// OpenAPI `ServiceTokenIssuedState`; a value this client does not know is kept as `Other`.
    ServiceTokenIssuedState {
        Active = "active",
        Expired = "expired",
        Revoked = "revoked",
    }
}

/// OpenAPI `ServiceTokenIssued`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ServiceTokenIssued {
    pub id: String,
    pub service_account_id: String,
    pub hint: String,
    pub label: String,
    pub state: ServiceTokenIssuedState,
    pub created_at_unix_seconds: i64,
    pub expires_at_unix_seconds: i64,
    #[serde(default)]
    pub last_used_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub revoked_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub token: Option<Secret>,
}

open_enum! {
    /// OpenAPI `OwnServiceTokenRole`; a value this client does not know is kept as `Other`.
    OwnServiceTokenRole {
        Reader = "reader",
        Operator = "operator",
    }
}

open_enum! {
    /// OpenAPI `OwnServiceTokenOwnerState`; a value this client does not know is kept as `Other`.
    OwnServiceTokenOwnerState {
        Active = "active",
    }
}

/// OpenAPI `OwnServiceToken`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct OwnServiceToken {
    pub service_account_id: String,
    pub name: String,
    pub organization_id: String,
    pub role: OwnServiceTokenRole,
    pub scopes: Vec<String>,
    pub token_id: String,
    pub hint: String,
    pub expires_at_unix_seconds: i64,
    pub owner_state: OwnServiceTokenOwnerState,
}

open_enum! {
    /// OpenAPI `LocalRole`; a value this client does not know is kept as `Other`.
    LocalRole {
        OrganizationAdministrator = "organization_administrator",
        Operator = "operator",
        Reader = "reader",
    }
}

open_enum! {
    /// OpenAPI `MembershipStatus`; a value this client does not know is kept as `Other`.
    MembershipStatus {
        Active = "active",
        Revoked = "revoked",
    }
}

/// OpenAPI `Membership`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Membership {
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub role: LocalRole,
    pub status: MembershipStatus,
    pub revision: i64,
}

open_enum! {
    /// OpenAPI `AssetStatus`; a value this client does not know is kept as `Other`.
    AssetStatus {
        Planned = "planned",
        Active = "active",
        Maintenance = "maintenance",
        Decommissioning = "decommissioning",
        Decommissioned = "decommissioned",
    }
}

open_enum! {
    /// OpenAPI `AssetObservedStatus`; a value this client does not know is kept as `Other`.
    AssetObservedStatus {
        Unknown = "unknown",
        Reachable = "reachable",
        Unreachable = "unreachable",
        Degraded = "degraded",
        AuthFailed = "auth_failed",
        CollectionFailed = "collection_failed",
    }
}

/// OpenAPI `Asset`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Asset {
    pub id: String,
    pub organization_id: String,
    pub hostname: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management_port: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rack: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub criticality: Option<String>,
    pub status: AssetStatus,
    pub observed_status: AssetObservedStatus,
    pub tags: Vec<String>,
    pub custom_fields: Value,
    pub revision: i64,
    #[serde(default)]
    pub deleted_at_unix_seconds: Option<i64>,
}

/// OpenAPI `AssetSummaryByStatus`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetSummaryByStatus {
    pub planned: i64,
    pub active: i64,
    pub maintenance: i64,
    pub decommissioning: i64,
    pub decommissioned: i64,
}

/// OpenAPI `AssetSummaryByObservedStatus`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetSummaryByObservedStatus {
    pub unknown: i64,
    pub reachable: i64,
    pub unreachable: i64,
    pub degraded: i64,
    pub auth_failed: i64,
    pub collection_failed: i64,
}

/// OpenAPI `AssetSummaryByVendorTopItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetSummaryByVendorTopItem {
    pub vendor: String,
    pub count: i64,
}

/// OpenAPI `AssetSummaryByVendor`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetSummaryByVendor {
    pub top: Vec<AssetSummaryByVendorTopItem>,
    pub other_count: i64,
    pub unspecified_count: i64,
}

/// OpenAPI `AssetSummary`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetSummary {
    pub total: i64,
    pub by_status: AssetSummaryByStatus,
    pub by_observed_status: AssetSummaryByObservedStatus,
    pub by_vendor: AssetSummaryByVendor,
}

open_enum! {
    /// OpenAPI `AssetImportRowAction`; a value this client does not know is kept as `Other`.
    AssetImportRowAction {
        Create = "create",
        Update = "update",
        Unchanged = "unchanged",
        Reject = "reject",
    }
}

/// OpenAPI `AssetImportRow`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetImportRow {
    pub line: i64,
    pub hostname: String,
    pub action: AssetImportRowAction,
    pub errors: BTreeMap<String, String>,
}

open_enum! {
    /// OpenAPI `AssetImportReportMode`; a value this client does not know is kept as `Other`.
    AssetImportReportMode {
        DryRun = "dry-run",
    }
}

/// OpenAPI `AssetImportReport`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetImportReport {
    pub mode: AssetImportReportMode,
    pub total: i64,
    pub create: i64,
    pub update: i64,
    pub unchanged: i64,
    pub reject: i64,
    pub rows: Vec<AssetImportRow>,
}

open_enum! {
    /// OpenAPI `AssetImportReceiptMode`; a value this client does not know is kept as `Other`.
    AssetImportReceiptMode {
        Commit = "commit",
    }
}

/// OpenAPI `AssetImportReceipt`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetImportReceipt {
    pub mode: AssetImportReceiptMode,
    pub total: i64,
    pub created: i64,
    pub updated: i64,
    pub unchanged: i64,
}

open_enum! {
    /// OpenAPI `AssetInputStatus`; a value this client does not know is kept as `Other`.
    AssetInputStatus {
        Planned = "planned",
        Active = "active",
        Maintenance = "maintenance",
        Decommissioning = "decommissioning",
        Decommissioned = "decommissioned",
    }
}

/// OpenAPI `AssetInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetInput {
    pub hostname: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub display_name: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub management_ip: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub management_port: Option<Option<i64>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub vendor: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub platform: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub model: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub serial_number: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub os_version: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub site: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub site_id: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub rack: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub tenant: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub asset_role: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub environment: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub criticality: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<AssetInputStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_fields: Option<Value>,
}

open_enum! {
    /// OpenAPI `AssetPatchStatus`; a value this client does not know is kept as `Other`.
    AssetPatchStatus {
        Planned = "planned",
        Active = "active",
        Maintenance = "maintenance",
        Decommissioning = "decommissioning",
        Decommissioned = "decommissioned",
    }
}

open_enum! {
    /// OpenAPI `AssetPatchClearFieldsItem`; a value this client does not know is kept as `Other`.
    AssetPatchClearFieldsItem {
        ManagementIp = "management_ip",
        ManagementPort = "management_port",
        Vendor = "vendor",
        Platform = "platform",
        Model = "model",
        SerialNumber = "serial_number",
        OsVersion = "os_version",
        Site = "site",
        SiteId = "site_id",
        Rack = "rack",
        Tenant = "tenant",
        AssetRole = "asset_role",
        Environment = "environment",
        Criticality = "criticality",
    }
}

/// OpenAPI `AssetPatch`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct AssetPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management_port: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rack: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub criticality: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<AssetPatchStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_fields: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_fields: Option<Vec<AssetPatchClearFieldsItem>>,
}

open_enum! {
    /// OpenAPI `InstanceSettingsLocale`; a value this client does not know is kept as `Other`.
    InstanceSettingsLocale {
        PtBR = "pt-BR",
    }
}

/// OpenAPI `InstanceSettings`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct InstanceSettings {
    pub instance_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    pub timezone: String,
    pub locale: InstanceSettingsLocale,
    pub revision: i64,
    pub updated_at_unix_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
}

/// OpenAPI `MaintenanceState`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct MaintenanceState {
    pub enabled: bool,
    pub retry_after_seconds: i64,
    pub min_agent_protocol_minor: i64,
    pub server_protocol_minor: i64,
    pub revision: i64,
    pub updated_at_unix_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
}

/// OpenAPI `MaintenancePatch`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct MaintenancePatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_agent_protocol_minor: Option<i64>,
    /// `LIGAR` / `DESLIGAR`: required with `enabled` (07-T18).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation: Option<String>,
    /// Fresh code of the person; required while the account's second factor is ON (DEC-139).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<Secret>,
    /// Current password; required while the account's second factor is OFF (DEC-139).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_password: Option<Secret>,
}

/// OpenAPI `PasswordCheckSettings`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PasswordCheckSettings {
    #[serde(default)]
    pub endpoint: Option<String>,
    pub effective_endpoint: String,
    #[serde(default)]
    pub timeout_ms: Option<i64>,
    pub effective_timeout_ms: i64,
    pub revision: i64,
    pub updated_at_unix_seconds: i64,
    #[serde(default)]
    pub updated_by: Option<String>,
}

/// OpenAPI `PasswordCheckSettingsPatch`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct PasswordCheckSettingsPatch {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub endpoint: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub timeout_ms: Option<Option<i64>>,
}

/// OpenAPI `OrganizationPasswordCheck`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct OrganizationPasswordCheck {
    pub organization_id: String,
    pub enabled: bool,
    pub revision: i64,
    pub updated_at_unix_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affected_accounts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
}

/// OpenAPI `OrganizationSecondFactorPolicy`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct OrganizationSecondFactorPolicy {
    pub organization_id: String,
    pub required: bool,
    pub revision: i64,
    pub updated_at_unix_seconds: i64,
    pub members_without_factor: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
}

open_enum! {
    /// OpenAPI `RecoveryMaterialStateState`; a value this client does not know is kept as `Other`.
    RecoveryMaterialStateState {
        None = "none",
        Active = "active",
    }
}

open_enum! {
    /// OpenAPI `RecoveryMaterialStateOrigin`; a value this client does not know is kept as `Other`.
    RecoveryMaterialStateOrigin {
        Bootstrap = "bootstrap",
        Rotation = "rotation",
        Recovery = "recovery",
    }
}

/// OpenAPI `RecoveryMaterialState`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RecoveryMaterialState {
    pub state: RecoveryMaterialStateState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<RecoveryMaterialStateOrigin>,
    pub revision: i64,
}

open_enum! {
    /// OpenAPI `RestoreHoldStateState`; a value this client does not know is kept as `Other`.
    RestoreHoldStateState {
        Held = "held",
        Live = "live",
    }
}

/// OpenAPI `RestoreHoldSummary`: numbers only; the members after `last_audit_at` exist only in the summary recorded at a release.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RestoreHoldSummary {
    pub jobs: BTreeMap<String, i64>,
    pub changes_to_cancel: i64,
    pub outbox_pending: i64,
    #[serde(default)]
    pub last_receipt_at: Option<i64>,
    #[serde(default)]
    pub last_audit_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions_revoked: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_tokens_revoked: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_authorizations_revoked: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_grants_revoked: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_grants_revoked: Option<i64>,
}

/// OpenAPI `RestoreHoldState`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RestoreHoldState {
    pub state: RestoreHoldStateState,
    #[serde(default)]
    pub backup_id: Option<String>,
    #[serde(default)]
    pub held_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub released_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub released_by: Option<String>,
    pub restart_required: bool,
    #[serde(default)]
    pub summary: Option<RestoreHoldSummary>,
}

/// OpenAPI `RestoreHoldRelease`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RestoreHoldRelease {
    /// The word `LIBERAR` (the console asks for it too): the explicit confirmation of an irreversible act.
    pub confirmation: String,
    pub note: String,
    pub totp_code: String,
}

open_enum! {
    /// OpenAPI `InstanceSettingsPatchLocale`; a value this client does not know is kept as `Other`.
    InstanceSettingsPatchLocale {
        PtBR = "pt-BR",
    }
}

open_enum! {
    /// OpenAPI `InstanceSettingsPatchClearFieldsItem`; a value this client does not know is kept as `Other`.
    InstanceSettingsPatchClearFieldsItem {
        PublicUrl = "public_url",
    }
}

/// OpenAPI `InstanceSettingsPatch`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct InstanceSettingsPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<InstanceSettingsPatchLocale>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_fields: Option<Vec<InstanceSettingsPatchClearFieldsItem>>,
}

open_enum! {
    /// OpenAPI `GrantCapability`; a value this client does not know is kept as `Other`.
    GrantCapability {
        AssetDelete = "asset.delete",
        CollectionRun = "collection.run",
        DiscoveryRun = "discovery.run",
        TerminalOpen = "terminal.open",
        ChangeApply = "change.apply",
    }
}

open_enum! {
    /// OpenAPI `GrantScopeKind`; a value this client does not know is kept as `Other`.
    GrantScopeKind {
        Organization = "organization",
        Site = "site",
        Tag = "tag",
        Asset = "asset",
    }
}

/// OpenAPI `GrantScope`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct GrantScope {
    pub kind: GrantScopeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
}

open_enum! {
    /// OpenAPI `OperatorGrantState`; a value this client does not know is kept as `Other`.
    OperatorGrantState {
        Scheduled = "scheduled",
        Active = "active",
        Expired = "expired",
        Revoked = "revoked",
    }
}

open_enum! {
    /// OpenAPI `OperatorGrantRevokedCause`; a value this client does not know is kept as `Other`.
    OperatorGrantRevokedCause {
        Administrator = "administrator",
        MembershipChanged = "membership_changed",
        Restored = "restored",
    }
}

/// OpenAPI `OperatorGrant`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct OperatorGrant {
    pub id: String,
    pub organization_id: String,
    pub user_id: String,
    pub username: String,
    pub capability: GrantCapability,
    pub scope: GrantScope,
    pub valid_from_unix_seconds: i64,
    pub valid_until_unix_seconds: i64,
    pub reason: String,
    pub granted_by: String,
    pub state: OperatorGrantState,
    #[serde(default)]
    pub revoked_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub revoked_cause: Option<OperatorGrantRevokedCause>,
    pub revision: i64,
}

/// OpenAPI `OperatorGrantInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct OperatorGrantInput {
    pub user_id: String,
    pub capability: GrantCapability,
    pub scope: GrantScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from_unix_seconds: Option<i64>,
    pub valid_until_unix_seconds: i64,
    pub reason: String,
}

/// OpenAPI `OperatorGrantPatch`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct OperatorGrantPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// OpenAPI `OperatorGrantLimit`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct OperatorGrantLimit {
    pub capability: GrantCapability,
    pub installation_max_seconds: i64,
    #[serde(default)]
    pub organization_max_seconds: Option<i64>,
    pub effective_max_seconds: i64,
    pub default_seconds: i64,
}

/// OpenAPI `Site`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Site {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub cidrs: Vec<String>,
    pub revision: i64,
}

/// OpenAPI `SiteInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SiteInput {
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub description: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidrs: Option<Vec<String>>,
}

open_enum! {
    /// OpenAPI `SitePatchClearFieldsItem`; a value this client does not know is kept as `Other`.
    SitePatchClearFieldsItem {
        Description = "description",
    }
}

/// OpenAPI `SitePatch`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct SitePatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidrs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_fields: Option<Vec<SitePatchClearFieldsItem>>,
}

open_enum! {
    /// OpenAPI `CredentialType`; a value this client does not know is kept as `Other`.
    CredentialType {
        SshPassword = "ssh_password",
        SshKey = "ssh_key",
        TelnetPassword = "telnet_password",
        SnmpV2c = "snmp_v2c",
        SnmpV3 = "snmp_v3",
        HttpsToken = "https_token",
        HttpsBasic = "https_basic",
    }
}

open_enum! {
    /// OpenAPI `CredentialPurpose`; a value this client does not know is kept as `Other`.
    CredentialPurpose {
        Asset = "asset",
        GitExport = "git_export",
    }
}

open_enum! {
    /// OpenAPI `CredentialState`; a value this client does not know is kept as `Other`.
    CredentialState {
        Active = "active",
        Expired = "expired",
    }
}

/// OpenAPI `Credential`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Credential {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    pub r#type: CredentialType,
    pub purpose: CredentialPurpose,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub expires_at_unix_seconds: Option<i64>,
    pub state: CredentialState,
    pub revision: i64,
    pub secret_revision: i64,
    pub created_at_unix_seconds: i64,
    pub updated_at_unix_seconds: i64,
}

/// OpenAPI `CredentialSecretInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct CredentialSecretInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_password: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priv_password: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_secret: Option<Secret>,
}

/// OpenAPI `CredentialInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CredentialInput {
    pub name: String,
    pub r#type: CredentialType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<CredentialPurpose>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub description: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub username: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub expires_at_unix_seconds: Option<Option<i64>>,
    pub secret: CredentialSecretInput,
}

open_enum! {
    /// OpenAPI `CredentialPatchClearFieldsItem`; a value this client does not know is kept as `Other`.
    CredentialPatchClearFieldsItem {
        Description = "description",
        Username = "username",
        ExpiresAtUnixSeconds = "expires_at_unix_seconds",
    }
}

/// OpenAPI `CredentialPatch`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct CredentialPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_fields: Option<Vec<CredentialPatchClearFieldsItem>>,
}

open_enum! {
    /// OpenAPI `CredentialSecretReplacementClearFieldsItem`; a value this client does not know is kept as `Other`.
    CredentialSecretReplacementClearFieldsItem {
        EnableSecret = "enable_secret",
    }
}

/// OpenAPI `CredentialSecretReplacement`. `clear_fields: [EnableSecret]` removes the elevation secret that a rotation
/// otherwise keeps.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CredentialSecretReplacement {
    pub secret: CredentialSecretInput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_fields: Option<Vec<CredentialSecretReplacementClearFieldsItem>>,
}

open_enum! {
    /// OpenAPI `AssetCredentialState`; a value this client does not know is kept as `Other`.
    AssetCredentialState {
        Active = "active",
        Expired = "expired",
    }
}

/// OpenAPI `AssetCredential`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetCredential {
    pub asset_id: String,
    pub credential_id: String,
    pub priority: i64,
    pub revision: i64,
    pub name: String,
    pub r#type: CredentialType,
    pub state: AssetCredentialState,
    #[serde(default)]
    pub expires_at_unix_seconds: Option<i64>,
}

/// OpenAPI `AssetCredentialInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetCredentialInput {
    pub credential_id: String,
    pub priority: i64,
}

/// OpenAPI `AssetCredentialPatch`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetCredentialPatch {
    pub priority: i64,
}

open_enum! {
    /// OpenAPI `AssetHostKeyAlgorithm`; a value this client does not know is kept as `Other`.
    AssetHostKeyAlgorithm {
        SshEd25519 = "ssh-ed25519",
        EcdsaSha2Nistp256 = "ecdsa-sha2-nistp256",
        EcdsaSha2Nistp384 = "ecdsa-sha2-nistp384",
        EcdsaSha2Nistp521 = "ecdsa-sha2-nistp521",
        SshRsa = "ssh-rsa",
    }
}

open_enum! {
    /// OpenAPI `AssetHostKeyState`; a value this client does not know is kept as `Other`.
    AssetHostKeyState {
        Candidate = "candidate",
        Approved = "approved",
        Revoked = "revoked",
    }
}

/// OpenAPI `AssetHostKey`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetHostKey {
    pub id: String,
    pub asset_id: String,
    pub algorithm: AssetHostKeyAlgorithm,
    pub fingerprint: String,
    pub state: AssetHostKeyState,
    #[serde(default)]
    pub approved_by: Option<String>,
    #[serde(default)]
    pub approved_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub revoked_by: Option<String>,
    #[serde(default)]
    pub revoked_at_unix_seconds: Option<i64>,
    pub first_seen_at_unix_seconds: i64,
    pub last_seen_at_unix_seconds: i64,
    pub seen_count: i64,
    pub revision: i64,
}

open_enum! {
    /// OpenAPI `AssetHostKeyRegisteredAlgorithm`; a value this client does not know is kept as `Other`.
    AssetHostKeyRegisteredAlgorithm {
        SshEd25519 = "ssh-ed25519",
        EcdsaSha2Nistp256 = "ecdsa-sha2-nistp256",
        EcdsaSha2Nistp384 = "ecdsa-sha2-nistp384",
        EcdsaSha2Nistp521 = "ecdsa-sha2-nistp521",
        SshRsa = "ssh-rsa",
    }
}

open_enum! {
    /// OpenAPI `AssetHostKeyRegisteredState`; a value this client does not know is kept as `Other`.
    AssetHostKeyRegisteredState {
        Candidate = "candidate",
        Approved = "approved",
        Revoked = "revoked",
    }
}

/// OpenAPI `AssetHostKeyRegistered`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetHostKeyRegistered {
    pub id: String,
    pub asset_id: String,
    pub algorithm: AssetHostKeyRegisteredAlgorithm,
    pub fingerprint: String,
    pub state: AssetHostKeyRegisteredState,
    #[serde(default)]
    pub approved_by: Option<String>,
    #[serde(default)]
    pub approved_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub revoked_by: Option<String>,
    #[serde(default)]
    pub revoked_at_unix_seconds: Option<i64>,
    pub first_seen_at_unix_seconds: i64,
    pub last_seen_at_unix_seconds: i64,
    pub seen_count: i64,
    pub revision: i64,
    #[serde(default)]
    pub changed_from: Option<String>,
}

open_enum! {
    /// OpenAPI `AssetHostKeyInputAlgorithm`; a value this client does not know is kept as `Other`.
    AssetHostKeyInputAlgorithm {
        SshEd25519 = "ssh-ed25519",
        EcdsaSha2Nistp256 = "ecdsa-sha2-nistp256",
        EcdsaSha2Nistp384 = "ecdsa-sha2-nistp384",
        EcdsaSha2Nistp521 = "ecdsa-sha2-nistp521",
        SshRsa = "ssh-rsa",
    }
}

/// OpenAPI `AssetHostKeyInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetHostKeyInput {
    pub algorithm: AssetHostKeyInputAlgorithm,
    pub fingerprint: String,
}

open_enum! {
    /// OpenAPI `AssetHostKeyDecisionState`; a value this client does not know is kept as `Other`.
    AssetHostKeyDecisionState {
        Approved = "approved",
        Revoked = "revoked",
    }
}

/// OpenAPI `AssetHostKeyDecision`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetHostKeyDecision {
    pub state: AssetHostKeyDecisionState,
}

/// OpenAPI `AssetSnmpEngine`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetSnmpEngine {
    pub asset_id: String,
    #[serde(default)]
    pub engine_id: Option<String>,
    #[serde(default)]
    pub pending_engine_id: Option<String>,
    #[serde(default)]
    pub learned_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub changed_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub revision: Option<i64>,
}

open_enum! {
    /// OpenAPI `AssetSnmpEngineDecisionAction`; a value this client does not know is kept as `Other`.
    AssetSnmpEngineDecisionAction {
        Accept = "accept",
        Clear = "clear",
    }
}

/// OpenAPI `AssetSnmpEngineDecision`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetSnmpEngineDecision {
    pub action: AssetSnmpEngineDecisionAction,
}

open_enum! {
    /// OpenAPI `AssetRestTrustState`; a value this client does not know is kept as `Other`.
    AssetRestTrustState {
        Approved = "approved",
        Revoked = "revoked",
    }
}

open_enum! {
    /// OpenAPI `AssetRestTrustRevokedReason`; a value this client does not know is kept as `Other`.
    AssetRestTrustRevokedReason {
        Administrator = "administrator",
        ManagementIpChanged = "management_ip_changed",
    }
}

/// OpenAPI `AssetRestTrust`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetRestTrust {
    pub asset_id: String,
    pub certificate_sha256: String,
    pub state: AssetRestTrustState,
    pub bound_ip: String,
    pub approved_by: String,
    pub approved_at_unix_seconds: i64,
    #[serde(default)]
    pub revoked_reason: Option<AssetRestTrustRevokedReason>,
    #[serde(default)]
    pub revoked_at_unix_seconds: Option<i64>,
    pub revision: i64,
}

/// OpenAPI `AssetRestTrustInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetRestTrustInput {
    pub certificate_sha256: String,
}

open_enum! {
    /// OpenAPI `AgentBindingStatus`; a value this client does not know is kept as `Other`.
    AgentBindingStatus {
        Active = "active",
        Revoked = "revoked",
        Suspended = "suspended",
    }
}

open_enum! {
    /// OpenAPI `AgentIdentityStatus`; a value this client does not know is kept as `Other`.
    AgentIdentityStatus {
        Active = "active",
        Revoked = "revoked",
    }
}

/// OpenAPI `Agent`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Agent {
    pub id: String,
    pub organization_id: String,
    #[serde(default)]
    pub label: Option<String>,
    pub binding_status: AgentBindingStatus,
    pub identity_status: AgentIdentityStatus,
    pub bound_at_unix_seconds: i64,
    #[serde(default)]
    pub binding_revoked_at_unix_seconds: Option<i64>,
    pub presence: AgentPresence,
    pub reported: AgentReported,
    /// The last volume state the AGENT reported (FIM-B); `None` while it never did. An older SERVER omits it.
    #[serde(default)]
    pub storage: Option<AgentStorage>,
    /// The validity of the active certificate when the SERVER knows it (managed PKI); `None` otherwise. An older SERVER omits it.
    #[serde(default)]
    pub certificate: Option<AgentCertificate>,
    pub revision: i64,
}

/// OpenAPI `AgentCertificate`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AgentCertificate {
    pub not_after_unix_seconds: i64,
}

open_enum! {
    /// OpenAPI `AgentStorageLevel`; a value this client does not know is kept as `Other`.
    AgentStorageLevel {
        Ok = "ok",
        Low = "low",
        Full = "full",
    }
}

/// OpenAPI `AgentStorage`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AgentStorage {
    pub level: AgentStorageLevel,
    pub free_mib: i64,
    pub collection_paused: bool,
    pub reported_at_unix_seconds: i64,
}

open_enum! {
    /// OpenAPI `AgentPresenceState`; a value this client does not know is kept as `Other`.
    AgentPresenceState {
        Online = "online",
        Delayed = "delayed",
        Offline = "offline",
    }
}

/// OpenAPI `AgentPresence`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AgentPresence {
    pub state: AgentPresenceState,
    #[serde(default)]
    pub last_seen_at_unix_seconds: Option<i64>,
}

/// OpenAPI `AgentReported`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct AgentReported {
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub reported_at_unix_seconds: Option<i64>,
}

open_enum! {
    /// OpenAPI `AgentPatchClearFieldsItem`; a value this client does not know is kept as `Other`.
    AgentPatchClearFieldsItem {
        Label = "label",
    }
}

/// OpenAPI `AgentPatch`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct AgentPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_fields: Option<Vec<AgentPatchClearFieldsItem>>,
}

/// OpenAPI `AgentProof`: the fresh proof of the person (DEC-139/140).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct AgentProof {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_password: Option<Secret>,
}

/// OpenAPI `AgentReenrollmentInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct AgentReenrollmentInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_password: Option<Secret>,
}

open_enum! {
    /// OpenAPI `AgentBindingStatus2`; a value this client does not know is kept as `Other`.
    AgentBindingStatus2 {
        Active = "active",
        Revoked = "revoked",
        Suspended = "suspended",
    }
}

/// OpenAPI `AgentBinding`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AgentBinding {
    pub organization_id: String,
    pub agent_id: String,
    pub status: AgentBindingStatus2,
    #[serde(default)]
    pub label: Option<String>,
    pub bound_at_unix_seconds: i64,
    #[serde(default)]
    pub revoked_at_unix_seconds: Option<i64>,
    pub revision: i64,
}

/// OpenAPI `AgentBindingPage`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AgentBindingPage {
    pub data: Vec<AgentBinding>,
    pub next_cursor: Value,
}

open_enum! {
    /// OpenAPI `AgentLogEntryLevel`; a value this client does not know is kept as `Other`.
    AgentLogEntryLevel {
        Error = "error",
        Warn = "warn",
        Info = "info",
    }
}

open_enum! {
    /// OpenAPI `AgentLogEntryComponent`; a value this client does not know is kept as `Other`.
    AgentLogEntryComponent {
        Session = "session",
        Collector = "collector",
        Scheduler = "scheduler",
        Vault = "vault",
        Storage = "storage",
        Time = "time",
        Package = "package",
        Change = "change",
    }
}

/// OpenAPI `AgentLogEntry`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AgentLogEntry {
    pub id: String,
    pub received_at_unix_seconds: i64,
    #[serde(default)]
    pub observed_at_unix_seconds: Option<i64>,
    pub level: AgentLogEntryLevel,
    pub component: AgentLogEntryComponent,
    pub code: String,
    pub fields: BTreeMap<String, String>,
}

/// OpenAPI `AgentLogCounters`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AgentLogCounters {
    pub stored: i64,
    pub dropped: i64,
    pub rejected_batches: i64,
    pub evicted: i64,
    #[serde(default)]
    pub last_batch_at_unix_seconds: Option<i64>,
}

/// OpenAPI `AgentLogPage`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AgentLogPage {
    pub data: Vec<AgentLogEntry>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    pub counters: AgentLogCounters,
}

/// OpenAPI `ProblemReportRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ProblemReportRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    pub screen: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

open_enum! {
    /// OpenAPI `ProblemReportState`; a value this client does not know is kept as `Other`.
    ProblemReportState {
        Ready = "ready",
    }
}

/// OpenAPI `ProblemReport`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ProblemReport {
    pub id: String,
    pub state: ProblemReportState,
    pub created_at_unix_seconds: i64,
    pub expires_at_unix_seconds: i64,
    pub size_bytes: i64,
    #[serde(default)]
    pub agent_id: Option<String>,
    pub mine: bool,
}

open_enum! {
    /// OpenAPI `ProblemReportPackageSchema`; a value this client does not know is kept as `Other`.
    ProblemReportPackageSchema {
        TarantulaProblemReportV1 = "tarantula.problem-report/v1",
    }
}

/// OpenAPI `ProblemReportPackage`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ProblemReportPackage {
    pub schema: ProblemReportPackageSchema,
    pub generated_at_unix_seconds: i64,
    pub versions: Value,
    pub readiness: Value,
    pub jobs_by_state: BTreeMap<String, i64>,
    #[serde(default)]
    pub agent: Option<Value>,
    pub report: Value,
    pub omitted: Vec<Value>,
}

open_enum! {
    /// OpenAPI `DeviceModelSummaryMaturityValue`; a value this client does not know is kept as `Other`.
    DeviceModelSummaryMaturityValue {
        Required = "required",
        InDevelopment = "in_development",
        ValidatedSimulator = "validated_simulator",
        ValidatedDevice = "validated_device",
        KnownFailure = "known_failure",
        NotApplicable = "not_applicable",
    }
}

/// OpenAPI `DeviceModelSummary`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DeviceModelSummary {
    pub model_sha256: String,
    pub model_id: String,
    pub version: i64,
    #[serde(default)]
    pub title: Option<String>,
    pub vendor: String,
    pub platform: String,
    pub family: String,
    pub published_at_unix_seconds: i64,
    pub maturity: BTreeMap<String, DeviceModelSummaryMaturityValue>,
}

/// OpenAPI `ConfigVersion`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ConfigVersion {
    pub id: String,
    pub asset_id: String,
    pub sequence_number: i64,
    pub observed_at_unix_seconds: i64,
    pub created_at_unix_seconds: i64,
    #[serde(default)]
    pub previous_version_id: Option<String>,
    pub current: bool,
    #[serde(default)]
    pub protected: bool,
    pub device_model_sha256: String,
    pub sanitized_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_sha256: Option<String>,
}

open_enum! {
    /// OpenAPI `ConfigVersionContentRepresentation`; a value this client does not know is kept as `Other`.
    ConfigVersionContentRepresentation {
        Sanitized = "sanitized",
        Normalized = "normalized",
        Raw = "raw",
    }
}

/// OpenAPI `ConfigVersionContent`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ConfigVersionContent {
    pub version_id: String,
    pub representation: ConfigVersionContentRepresentation,
    pub sha256: String,
    pub size_bytes: i64,
    pub text: String,
}

/// OpenAPI `ConfigStateCurrentVersion`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ConfigStateCurrentVersion {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence_number: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at_unix_seconds: Option<i64>,
}

/// OpenAPI `ConfigStateLastAttempt`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ConfigStateLastAttempt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

open_enum! {
    /// OpenAPI `ConfigStateLastCollectionOutcome`; a value this client does not know is kept as `Other`.
    ConfigStateLastCollectionOutcome {
        Changed = "changed",
        Unchanged = "unchanged",
        Failed = "failed",
    }
}

/// OpenAPI `ConfigStateLastCollection`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ConfigStateLastCollection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ConfigStateLastCollectionOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub late: Option<bool>,
}

/// OpenAPI `ConfigState`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ConfigState {
    pub asset_id: String,
    #[serde(default)]
    pub current_version: Option<ConfigStateCurrentVersion>,
    pub versions_count: i64,
    #[serde(default)]
    pub last_collected_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub last_attempt: Option<ConfigStateLastAttempt>,
    #[serde(default)]
    pub last_collection: Option<ConfigStateLastCollection>,
}

/// OpenAPI `AssetFact`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetFact {
    pub name: String,
    pub value: Value,
    pub observed_at_unix_seconds: i64,
}

open_enum! {
    /// OpenAPI `DeviceModelEvidenceKind`; a value this client does not know is kept as `Other`.
    DeviceModelEvidenceKind {
        Simulator = "simulator",
        Device = "device",
    }
}

open_enum! {
    /// OpenAPI `DeviceModelEvidenceOutcome`; a value this client does not know is kept as `Other`.
    DeviceModelEvidenceOutcome {
        Passed = "passed",
        Failed = "failed",
    }
}

/// OpenAPI `DeviceModelEvidence`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DeviceModelEvidence {
    pub id: i64,
    pub entry: String,
    pub kind: DeviceModelEvidenceKind,
    pub persona: String,
    #[serde(default)]
    pub image_digest: Option<String>,
    pub result_sha256: String,
    pub outcome: DeviceModelEvidenceOutcome,
    pub recorded_at_unix_seconds: i64,
}

open_enum! {
    /// OpenAPI `DeviceModelMaturityValue`; a value this client does not know is kept as `Other`.
    DeviceModelMaturityValue {
        Required = "required",
        InDevelopment = "in_development",
        ValidatedSimulator = "validated_simulator",
        ValidatedDevice = "validated_device",
        KnownFailure = "known_failure",
        NotApplicable = "not_applicable",
    }
}

/// OpenAPI `DeviceModel`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DeviceModel {
    pub model_sha256: String,
    pub model_id: String,
    pub version: i64,
    #[serde(default)]
    pub title: Option<String>,
    pub vendor: String,
    pub platform: String,
    pub family: String,
    pub published_at_unix_seconds: i64,
    pub maturity: BTreeMap<String, DeviceModelMaturityValue>,
    pub model: Value,
    pub evidence: Vec<DeviceModelEvidence>,
}

open_enum! {
    /// OpenAPI `TextDiffRepresentation`; a value this client does not know is kept as `Other`.
    TextDiffRepresentation {
        Normalized = "normalized",
        Sanitized = "sanitized",
    }
}

/// OpenAPI `TextDiffSummary`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TextDiffSummary {
    pub added: i64,
    pub removed: i64,
    pub changed: i64,
}

/// OpenAPI `TextDiffHidden`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TextDiffHidden {
    pub left: i64,
    pub right: i64,
}

open_enum! {
    /// OpenAPI `TextDiffLineEndingsLeft`; a value this client does not know is kept as `Other`.
    TextDiffLineEndingsLeft {
        None = "none",
        Lf = "lf",
        Crlf = "crlf",
        Mixed = "mixed",
    }
}

open_enum! {
    /// OpenAPI `TextDiffLineEndingsRight`; a value this client does not know is kept as `Other`.
    TextDiffLineEndingsRight {
        None = "none",
        Lf = "lf",
        Crlf = "crlf",
        Mixed = "mixed",
    }
}

/// OpenAPI `TextDiffLineEndings`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TextDiffLineEndings {
    pub left: TextDiffLineEndingsLeft,
    pub right: TextDiffLineEndingsRight,
}

open_enum! {
    /// OpenAPI `TextDiffHunksItemLinesItemKind`; a value this client does not know is kept as `Other`.
    TextDiffHunksItemLinesItemKind {
        Context = "context",
        Removed = "removed",
        Added = "added",
    }
}

/// OpenAPI `TextDiffHunksItemLinesItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TextDiffHunksItemLinesItem {
    pub kind: TextDiffHunksItemLinesItemKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_line: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_line: Option<i64>,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_newline: Option<bool>,
}

/// OpenAPI `TextDiffHunksItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TextDiffHunksItem {
    pub old_start: i64,
    pub old_lines: i64,
    pub new_start: i64,
    pub new_lines: i64,
    pub lines: Vec<TextDiffHunksItemLinesItem>,
}

/// OpenAPI `TextDiff`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TextDiff {
    pub representation: TextDiffRepresentation,
    pub identical: bool,
    pub summary: TextDiffSummary,
    pub hidden: TextDiffHidden,
    pub line_endings: TextDiffLineEndings,
    pub display_escaped: bool,
    pub hunks: Vec<TextDiffHunksItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<String>,
}

/// OpenAPI `TransportPolicyInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TransportPolicyInput {
    pub telnet_enabled: bool,
}

/// OpenAPI `OrganizationTransportPolicy`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct OrganizationTransportPolicy {
    pub organization_id: String,
    pub telnet_enabled: bool,
    pub revision: i64,
}

/// OpenAPI `CredentialDeliveryPolicyInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CredentialDeliveryPolicyInput {
    pub local_copy_allowed: bool,
}

/// OpenAPI `CredentialDeliveryPolicy`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CredentialDeliveryPolicy {
    pub organization_id: String,
    pub local_copy_allowed: bool,
    pub revision: i64,
}

/// OpenAPI `RetentionPolicyInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RetentionPolicyInput {
    pub enabled: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub max_age_days: Option<Option<i64>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub keep_versions: Option<Option<i64>>,
}

/// OpenAPI `RetentionWhatIfInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct RetentionWhatIfInput {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub max_age_days: Option<Option<i64>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub keep_versions: Option<Option<i64>>,
}

/// OpenAPI `RetentionWhatIfTotals`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RetentionWhatIfTotals {
    pub assets: i64,
    pub versions: i64,
    pub versions_in_grace: i64,
    pub versions_protected: i64,
    pub logical_bytes: i64,
    pub artifacts: i64,
    pub artifact_bytes: i64,
    pub assets_with_protected_versions: i64,
}

/// OpenAPI `RetentionWhatIfAsset`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RetentionWhatIfAsset {
    pub asset_id: String,
    pub asset_deleted: bool,
    pub versions: i64,
    pub versions_in_grace: i64,
    pub versions_protected: i64,
    pub logical_bytes: i64,
    pub artifacts: i64,
    pub artifact_bytes: i64,
}

/// OpenAPI `RetentionWhatIfCandidate`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct RetentionWhatIfCandidate {
    #[serde(default)]
    pub max_age_days: Option<i64>,
    #[serde(default)]
    pub keep_versions: Option<i64>,
}

/// OpenAPI `RetentionWhatIf`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RetentionWhatIf {
    pub organization_id: String,
    pub policy_revision: i64,
    pub candidate: RetentionWhatIfCandidate,
    pub totals: RetentionWhatIfTotals,
    pub data: Vec<RetentionWhatIfAsset>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// OpenAPI `RetentionPolicy`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RetentionPolicy {
    pub organization_id: String,
    pub enabled: bool,
    #[serde(default)]
    pub max_age_days: Option<i64>,
    #[serde(default)]
    pub keep_versions: Option<i64>,
    pub revision: i64,
}

/// OpenAPI `RetentionEstimate`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RetentionEstimate {
    pub organization_id: String,
    pub enabled: bool,
    pub policy_revision: i64,
    pub versions: i64,
    pub logical_bytes: i64,
    pub assets: i64,
    pub pending_files: i64,
}

/// OpenAPI `RetentionRun`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RetentionRun {
    pub organization_id: String,
    pub versions: i64,
    pub logical_bytes: i64,
    pub collections: i64,
    pub artifacts: i64,
    pub artifact_bytes: i64,
    pub assets: i64,
    pub files_removed: i64,
    pub files_failed: i64,
    pub tombstones_removed: i64,
    pub complete: bool,
}

/// OpenAPI `GitDestinationInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct GitDestinationInput {
    pub name: String,
    pub url: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_dir: Option<String>,
    pub author_name: String,
    pub author_email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_key: Option<String>,
}

/// OpenAPI `GitDestinationPatch`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct GitDestinationPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_key: Option<String>,
}

open_enum! {
    /// OpenAPI `GitDestinationStatusState`; a value this client does not know is kept as `Other`.
    GitDestinationStatusState {
        Idle = "idle",
        Ok = "ok",
        Retrying = "retrying",
        Diverged = "diverged",
        GitUnavailable = "git_unavailable",
    }
}

/// OpenAPI `GitDestinationStatus`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct GitDestinationStatus {
    pub state: GitDestinationStatusState,
    pub consecutive_failures: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_exported_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diverged_at_unix_seconds: Option<i64>,
    pub pending: i64,
    pub exported: i64,
    pub unchanged: i64,
    pub refused: i64,
    pub gone: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lag_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stalled: Option<bool>,
}

open_enum! {
    /// OpenAPI `GitDestinationWarningsItem`; a value this client does not know is kept as `Other`.
    GitDestinationWarningsItem {
        BaseDirChangedPreviousFilesRemain = "base_dir_changed_previous_files_remain",
    }
}

/// OpenAPI `GitDestination`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct GitDestination {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    pub enabled: bool,
    pub url: String,
    pub branch: String,
    pub base_dir: String,
    pub author_name: String,
    pub author_email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_key_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_since_unix_seconds: Option<i64>,
    pub revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_unix_seconds: Option<i64>,
    pub status: GitDestinationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<GitDestinationWarningsItem>>,
}

/// OpenAPI `GitDestinationList`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct GitDestinationList {
    pub data: Vec<GitDestination>,
    pub git_available: bool,
    pub export_configured: bool,
    pub host_allowlist_configured: bool,
    pub export_available: bool,
    pub protocols: Vec<String>,
}

/// OpenAPI `GitDestinationTest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct GitDestinationTest {
    pub destination_id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_exists: Option<bool>,
}

open_enum! {
    /// OpenAPI `GitDestinationRunResult`; a value this client does not know is kept as `Other`.
    GitDestinationRunResult {
        Done = "done",
        Idle = "idle",
        Failed = "failed",
    }
}

/// OpenAPI `GitDestinationRun`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct GitDestinationRun {
    pub destination_id: String,
    pub result: GitDestinationRunResult,
    pub queued: i64,
    pub exported: i64,
    pub unchanged: i64,
    pub refused: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub diverged: bool,
}

open_enum! {
    /// OpenAPI `GitExportItemState`; a value this client does not know is kept as `Other`.
    GitExportItemState {
        Pending = "pending",
        Exported = "exported",
        Unchanged = "unchanged",
        Refused = "refused",
        Gone = "gone",
    }
}

/// OpenAPI `GitExportItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct GitExportItem {
    pub sequence: i64,
    pub version_id: String,
    pub state: GitExportItemState,
    pub attempts: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub queued_at_unix_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_unix_seconds: Option<i64>,
}

/// OpenAPI `ConfigVersionProtection`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ConfigVersionProtection {
    pub version_id: String,
    pub protected: bool,
}

/// OpenAPI `AssetTransportPolicy`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetTransportPolicy {
    pub organization_id: String,
    pub asset_id: String,
    pub telnet_enabled: bool,
    pub organization_telnet_enabled: bool,
    pub telnet_allowed: bool,
    pub revision: i64,
}

/// OpenAPI `CollectionInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CollectionInput {
    pub model_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<CollectionFilter>,
}

open_enum! {
    /// OpenAPI `CollectionFilterStatus`; a value this client does not know is kept as `Other`.
    CollectionFilterStatus {
        Planned = "planned",
        Active = "active",
        Maintenance = "maintenance",
        Decommissioning = "decommissioning",
        Decommissioned = "decommissioned",
    }
}

/// OpenAPI `CollectionFilter`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct CollectionFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<CollectionFilterStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_ids: Option<Vec<String>>,
}

open_enum! {
    /// OpenAPI `CollectionJobReceiptState`; a value this client does not know is kept as `Other`.
    CollectionJobReceiptState {
        Accepted = "accepted",
    }
}

/// OpenAPI `CollectionJobReceipt`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CollectionJobReceipt {
    pub id: String,
    pub asset_id: String,
    pub state: CollectionJobReceiptState,
}

/// OpenAPI `CollectionExcluded`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CollectionExcluded {
    pub unavailable: i64,
    pub telnet_not_enabled: i64,
    pub in_progress: i64,
}

open_enum! {
    /// OpenAPI `CollectionReceiptMode`; a value this client does not know is kept as `Other`.
    CollectionReceiptMode {
        Asset = "asset",
        Batch = "batch",
    }
}

open_enum! {
    /// OpenAPI `CollectionReceiptTransport`; a value this client does not know is kept as `Other`.
    CollectionReceiptTransport {
        Ssh = "ssh",
        Telnet = "telnet",
        Rest = "rest",
    }
}

/// OpenAPI `CollectionReceipt`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CollectionReceipt {
    pub id: String,
    pub mode: CollectionReceiptMode,
    pub model_sha256: String,
    pub flow: String,
    pub transport: CollectionReceiptTransport,
    pub asset_count: i64,
    pub accepted_at_unix_seconds: i64,
    pub excluded: CollectionExcluded,
    pub jobs: Vec<CollectionJobReceipt>,
}

/// OpenAPI `CollectionCounts`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CollectionCounts {
    pub accepted: i64,
    pub dispatched: i64,
    pub running: i64,
    pub completed: i64,
    pub failed: i64,
    pub uncertain: i64,
    pub cancelled: i64,
}

open_enum! {
    /// OpenAPI `CollectionListItemMode`; a value this client does not know is kept as `Other`.
    CollectionListItemMode {
        Asset = "asset",
        Batch = "batch",
    }
}

/// OpenAPI `CollectionListItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CollectionListItem {
    pub id: String,
    pub mode: CollectionListItemMode,
    pub requested_by: String,
    pub asset_count: i64,
    pub created_at_unix_seconds: i64,
    pub counts: CollectionCounts,
}

open_enum! {
    /// OpenAPI `CollectionJobResolutionInputDecision`; a value this client does not know is kept as `Other`.
    CollectionJobResolutionInputDecision {
        Retry = "retry",
        Discard = "discard",
    }
}

/// OpenAPI `CollectionJobResolutionInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CollectionJobResolutionInput {
    pub decision: CollectionJobResolutionInputDecision,
    pub note: String,
    pub confirm: bool,
}

open_enum! {
    /// OpenAPI `CollectionJobResolutionDecision`; a value this client does not know is kept as `Other`.
    CollectionJobResolutionDecision {
        Retry = "retry",
        Discard = "discard",
    }
}

open_enum! {
    /// OpenAPI `CollectionJobResolutionJobClosedReason`; a value this client does not know is kept as `Other`.
    CollectionJobResolutionJobClosedReason {
        UncertainResolved = "uncertain_resolved",
        UncertainDiscarded = "uncertain_discarded",
    }
}

/// OpenAPI `CollectionJobResolutionJob`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CollectionJobResolutionJob {
    pub id: String,
    pub collection_id: String,
    pub asset_id: String,
    pub state: String,
    pub closed_reason: CollectionJobResolutionJobClosedReason,
}

/// OpenAPI `CollectionJobResolutionRetry`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CollectionJobResolutionRetry {
    pub collection_id: String,
    pub job_id: String,
    pub state: String,
    pub authorized_until_unix_seconds: i64,
}

/// OpenAPI `CollectionJobResolution`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CollectionJobResolution {
    pub decision: CollectionJobResolutionDecision,
    pub job: CollectionJobResolutionJob,
    #[serde(default)]
    pub retry: Option<CollectionJobResolutionRetry>,
}

open_enum! {
    /// OpenAPI `CollectionJobResultOutcome`; a value this client does not know is kept as `Other`.
    CollectionJobResultOutcome {
        Changed = "changed",
        Unchanged = "unchanged",
        Failed = "failed",
    }
}

/// OpenAPI `CollectionJobResult`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CollectionJobResult {
    pub outcome: CollectionJobResultOutcome,
    #[serde(default)]
    pub version_id: Option<String>,
    #[serde(default)]
    pub error_code: Option<String>,
    pub observed_skewed: bool,
}

open_enum! {
    /// OpenAPI `CollectionJobState`; a value this client does not know is kept as `Other`.
    CollectionJobState {
        Accepted = "accepted",
        Dispatched = "dispatched",
        Running = "running",
        Completed = "completed",
        Failed = "failed",
        Uncertain = "uncertain",
        Cancelled = "cancelled",
    }
}

open_enum! {
    /// OpenAPI `CollectionJobWaitingReason`; a value this client does not know is kept as `Other`.
    CollectionJobWaitingReason {
        NoAgentAssigned = "no_agent_assigned",
        AgentOffline = "agent_offline",
        AwaitingAgent = "awaiting_agent",
        OrganizationSuspended = "organization_suspended",
        AssetUnavailable = "asset_unavailable",
        NeedsDecision = "needs_decision",
    }
}

/// OpenAPI `CollectionJob`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CollectionJob {
    pub id: String,
    pub asset_id: String,
    pub state: CollectionJobState,
    pub attempt: i64,
    pub progress: i64,
    pub cancel_requested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_reason: Option<CollectionJobWaitingReason>,
    pub accepted_at_unix_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_unix_seconds: Option<i64>,
    pub authorized_until_unix_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
}

open_enum! {
    /// OpenAPI `CollectionMode`; a value this client does not know is kept as `Other`.
    CollectionMode {
        Asset = "asset",
        Batch = "batch",
    }
}

/// OpenAPI `Collection`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Collection {
    pub id: String,
    pub mode: CollectionMode,
    pub requested_by: String,
    pub model_sha256: String,
    pub flow: String,
    pub asset_count: i64,
    pub created_at_unix_seconds: i64,
    pub counts: CollectionCounts,
    pub jobs: Vec<CollectionJob>,
}

/// OpenAPI `ScheduleCadenceInput`: free-form (several shapes), kept as JSON.
pub type ScheduleCadenceInput = Value;

open_enum! {
    /// OpenAPI `ScheduleInputKind`; a value this client does not know is kept as `Other`.
    ScheduleInputKind {
        Config = "config",
        Facts = "facts",
        PolicyEvaluation = "policy_evaluation",
    }
}

/// OpenAPI `ScheduleInputFilter`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ScheduleInputFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// OpenAPI `ScheduleInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ScheduleInput {
    pub name: String,
    pub kind: ScheduleInputKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<ScheduleInputFilter>,
    pub cadence: ScheduleCadenceInput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at_unix_seconds: Option<i64>,
    pub valid_for_seconds: i64,
}

/// OpenAPI `ScheduleResumeInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ScheduleResumeInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_for_seconds: Option<i64>,
}

open_enum! {
    /// OpenAPI `ScheduleKind`; a value this client does not know is kept as `Other`.
    ScheduleKind {
        Config = "config",
        Facts = "facts",
        PolicyEvaluation = "policy_evaluation",
        Status = "status",
    }
}

open_enum! {
    /// OpenAPI `ScheduleState`; a value this client does not know is kept as `Other`.
    ScheduleState {
        Active = "active",
        Paused = "paused",
        Removed = "removed",
    }
}

open_enum! {
    /// OpenAPI `ScheduleEffectiveState`; a value this client does not know is kept as `Other`.
    ScheduleEffectiveState {
        Running = "running",
        Paused = "paused",
        Removed = "removed",
        AuthorizationExpired = "authorization_expired",
        Ended = "ended",
        NotStarted = "not_started",
    }
}

/// OpenAPI `ScheduleTargetFilter`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ScheduleTargetFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// OpenAPI `ScheduleTarget`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ScheduleTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<ScheduleTargetFilter>,
}

open_enum! {
    /// OpenAPI `ScheduleCadenceType`; a value this client does not know is kept as `Other`.
    ScheduleCadenceType {
        Cron = "cron",
        Interval = "interval",
    }
}

/// OpenAPI `ScheduleCadence`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ScheduleCadence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<ScheduleCadenceType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expression: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_unix_seconds: Option<i64>,
}

/// OpenAPI `ScheduleAuthorization`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ScheduleAuthorization {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_until_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_force: Option<bool>,
}

open_enum! {
    /// OpenAPI `ScheduleManagedBy`; a value this client does not know is kept as `Other`.
    ScheduleManagedBy {
        Schedules = "schedules",
        StatusSchedules = "status_schedules",
        Policy = "policy",
    }
}

/// OpenAPI `Schedule`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Schedule {
    pub id: String,
    pub kind: ScheduleKind,
    pub name: String,
    pub state: ScheduleState,
    pub effective_state: ScheduleEffectiveState,
    pub revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    pub target: ScheduleTarget,
    pub cadence: ScheduleCadence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at_unix_seconds: Option<i64>,
    pub authorization: ScheduleAuthorization,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_run_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_unix_seconds: Option<i64>,
    pub managed_by: ScheduleManagedBy,
}

open_enum! {
    /// OpenAPI `ScheduleRunReceiptKind`; a value this client does not know is kept as `Other`.
    ScheduleRunReceiptKind {
        Config = "config",
        Facts = "facts",
    }
}

/// OpenAPI `ScheduleRunReceiptExcluded`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ScheduleRunReceiptExcluded {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_progress: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telnet_not_enabled: Option<i64>,
}

/// OpenAPI `ScheduleRunReceiptJobsItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ScheduleRunReceiptJobsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

/// OpenAPI `ScheduleRunReceipt`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ScheduleRunReceipt {
    pub id: String,
    pub schedule_id: String,
    pub revision: i64,
    pub kind: ScheduleRunReceiptKind,
    pub asset_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excluded: Option<ScheduleRunReceiptExcluded>,
    pub jobs: Vec<ScheduleRunReceiptJobsItem>,
}

open_enum! {
    /// OpenAPI `ScheduleExecutionSource`; a value this client does not know is kept as `Other`.
    ScheduleExecutionSource {
        Scheduled = "scheduled",
        Manual = "manual",
    }
}

open_enum! {
    /// OpenAPI `ScheduleExecutionResultOutcome`; a value this client does not know is kept as `Other`.
    ScheduleExecutionResultOutcome {
        Changed = "changed",
        Unchanged = "unchanged",
        Failed = "failed",
    }
}

/// OpenAPI `ScheduleExecutionResult`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ScheduleExecutionResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ScheduleExecutionResultOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
}

/// OpenAPI `ScheduleExecution`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ScheduleExecution {
    pub id: String,
    pub job_id: String,
    pub asset_id: String,
    pub revision: i64,
    pub source: ScheduleExecutionSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduled_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absorbed_slots: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ScheduleExecutionResult>,
}

open_enum! {
    /// OpenAPI `ScheduleServerRunReceiptState`; a value this client does not know is kept as `Other`.
    ScheduleServerRunReceiptState {
        Pending = "pending",
    }
}

/// OpenAPI `ScheduleServerRunReceipt`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ScheduleServerRunReceipt {
    pub schedule_id: String,
    pub execution_id: String,
    pub state: ScheduleServerRunReceiptState,
}

open_enum! {
    /// OpenAPI `ScheduleExecutionCancelState`; a value this client does not know is kept as `Other`.
    ScheduleExecutionCancelState {
        Cancelled = "cancelled",
        CancelRequested = "cancel_requested",
    }
}

/// OpenAPI `ScheduleExecutionCancel`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ScheduleExecutionCancel {
    pub id: String,
    pub schedule_id: String,
    pub state: ScheduleExecutionCancelState,
}

open_enum! {
    /// OpenAPI `ServerRunKind`; a value this client does not know is kept as `Other`.
    ServerRunKind {
        PolicyEvaluation = "policy_evaluation",
        RetentionPurge = "retention_purge",
    }
}

open_enum! {
    /// OpenAPI `ServerRunSource`; a value this client does not know is kept as `Other`.
    ServerRunSource {
        Scheduled = "scheduled",
        Manual = "manual",
    }
}

open_enum! {
    /// OpenAPI `ServerRunState`; a value this client does not know is kept as `Other`.
    ServerRunState {
        Pending = "pending",
        Running = "running",
        CancelRequested = "cancel_requested",
        Completed = "completed",
        Failed = "failed",
        Cancelled = "cancelled",
    }
}

/// OpenAPI `ServerRun`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ServerRun {
    pub id: String,
    pub kind: ServerRunKind,
    pub internal: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    pub source: ServerRunSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduled_at_unix_seconds: Option<i64>,
    pub absorbed_slots: i64,
    pub state: ServerRunState,
    pub planned: i64,
    pub done: i64,
    pub failed: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_unix_seconds: Option<i64>,
}

open_enum! {
    /// OpenAPI `ChangeWindowScopeKind`; a value this client does not know is kept as `Other`.
    ChangeWindowScopeKind {
        All = "all",
        TagsAny = "tags_any",
        Sites = "sites",
        Assets = "assets",
    }
}

/// OpenAPI `ChangeWindowScope`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeWindowScope {
    pub kind: ChangeWindowScopeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
}

/// OpenAPI `ChangeWindowInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeWindowInput {
    pub name: String,
    pub scope: ChangeWindowScope,
    pub cron: String,
    pub time_zone: String,
    pub duration_minutes: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

open_enum! {
    /// OpenAPI `ChangeWindowState`; a value this client does not know is kept as `Other`.
    ChangeWindowState {
        Active = "active",
        Removed = "removed",
    }
}

open_enum! {
    /// OpenAPI `ChangeWindowScope2Kind`; a value this client does not know is kept as `Other`.
    ChangeWindowScope2Kind {
        All = "all",
        TagsAny = "tags_any",
        Sites = "sites",
        Assets = "assets",
    }
}

/// OpenAPI `ChangeWindowScope2`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ChangeWindowScope2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ChangeWindowScope2Kind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
}

/// OpenAPI `ChangeWindow`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeWindow {
    pub id: String,
    pub name: String,
    pub state: ChangeWindowState,
    pub enabled: bool,
    pub revision: i64,
    pub scope: ChangeWindowScope2,
    pub cron: String,
    pub time_zone: String,
    pub duration_minutes: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_unix_seconds: Option<i64>,
}

/// OpenAPI `ChangeWindowEvaluationWindowsItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ChangeWindowEvaluationWindowsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inside: Option<bool>,
}

/// OpenAPI `ChangeWindowEvaluation`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeWindowEvaluation {
    pub asset_id: String,
    pub at_unix_seconds: i64,
    pub applicable: bool,
    #[serde(default)]
    pub inside: Option<bool>,
    pub outside_all: bool,
    pub windows: Vec<ChangeWindowEvaluationWindowsItem>,
}

/// OpenAPI `SchedulePolicy`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SchedulePolicy {
    pub max_authorization_seconds: i64,
    pub default: bool,
    pub revision: i64,
}

/// OpenAPI `SchedulePolicyInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SchedulePolicyInput {
    pub max_authorization_seconds: i64,
}

open_enum! {
    /// OpenAPI `PolicyLineMatch`; a value this client does not know is kept as `Other`.
    PolicyLineMatch {
        Exact = "exact",
        Regex = "regex",
    }
}

/// OpenAPI `PolicyLine`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyLine {
    pub text: String,
    pub r#match: PolicyLineMatch,
}

open_enum! {
    /// OpenAPI `PolicyConditionOp`; a value this client does not know is kept as `Other`.
    PolicyConditionOp {
        Equals = "equals",
        NotEquals = "not_equals",
        Present = "present",
        Absent = "absent",
        In = "in",
        Matches = "matches",
        Gte = "gte",
        Lte = "lte",
    }
}

/// OpenAPI `PolicyCondition`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyCondition {
    pub fact: String,
    pub op: PolicyConditionOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

open_enum! {
    /// OpenAPI `PolicyRuleSeverity`; a value this client does not know is kept as `Other`.
    PolicyRuleSeverity {
        Critical = "critical",
        Medium = "medium",
        Low = "low",
    }
}

open_enum! {
    /// OpenAPI `PolicyRuleKind`; a value this client does not know is kept as `Other`.
    PolicyRuleKind {
        LinesPresent = "lines_present",
        LinesAbsent = "lines_absent",
        BlockPresent = "block_present",
        BlockAbsent = "block_absent",
        Count = "count",
        Fact = "fact",
    }
}

open_enum! {
    /// OpenAPI `PolicyRuleExtentBy`; a value this client does not know is kept as `Other`.
    PolicyRuleExtentBy {
        Indent = "indent",
        Delimiter = "delimiter",
    }
}

/// OpenAPI `PolicyRuleExtent`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyRuleExtent {
    pub by: PolicyRuleExtentBy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close: Option<String>,
}

open_enum! {
    /// OpenAPI `PolicyRuleQuantifier`; a value this client does not know is kept as `Other`.
    PolicyRuleQuantifier {
        Any = "any",
        All = "all",
    }
}

open_enum! {
    /// OpenAPI `PolicyRuleOp`; a value this client does not know is kept as `Other`.
    PolicyRuleOp {
        Equals = "equals",
        NotEquals = "not_equals",
        Present = "present",
        Absent = "absent",
        In = "in",
        Matches = "matches",
        Gte = "gte",
        Lte = "lte",
    }
}

/// OpenAPI `PolicyRuleRemediation`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyRuleRemediation {
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<BTreeMap<String, String>>,
}

/// OpenAPI `PolicyRule`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyRule {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<PolicyRuleSeverity>,
    pub kind: PolicyRuleKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<Vec<PolicyLine>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extent: Option<PolicyRuleExtent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantifier: Option<PolicyRuleQuantifier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<Vec<PolicyLine>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forbids: Option<Vec<PolicyLine>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<PolicyRuleOp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<Vec<PolicyCondition>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<PolicyRuleRemediation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto: Option<bool>,
}

open_enum! {
    /// OpenAPI `PolicyDocumentSchema`; a value this client does not know is kept as `Other`.
    PolicyDocumentSchema {
        TarantulaPolicyV1 = "tarantula.policy/v1",
    }
}

/// OpenAPI `PolicyDocumentScope`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct PolicyDocumentScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags_any: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sites: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models: Option<Vec<String>>,
}

open_enum! {
    /// OpenAPI `PolicyDocumentMode`; a value this client does not know is kept as `Other`.
    PolicyDocumentMode {
        Alert = "alert",
        FixWithApproval = "fix_with_approval",
        FixAutomatically = "fix_automatically",
    }
}

open_enum! {
    /// OpenAPI `PolicyDocumentDefaultSeverity`; a value this client does not know is kept as `Other`.
    PolicyDocumentDefaultSeverity {
        Critical = "critical",
        Medium = "medium",
        Low = "low",
    }
}

/// OpenAPI `PolicyDocument`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyDocument {
    pub schema: PolicyDocumentSchema,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub scope: PolicyDocumentScope,
    pub mode: PolicyDocumentMode,
    pub frequency_seconds: i64,
    pub default_severity: PolicyDocumentDefaultSeverity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_data_age_seconds: Option<i64>,
    pub rules: Vec<PolicyRule>,
}

open_enum! {
    /// OpenAPI `PolicyRevisionStatus`; a value this client does not know is kept as `Other`.
    PolicyRevisionStatus {
        Draft = "draft",
        Published = "published",
    }
}

open_enum! {
    /// OpenAPI `PolicyRevisionMode`; a value this client does not know is kept as `Other`.
    PolicyRevisionMode {
        Alert = "alert",
        FixWithApproval = "fix_with_approval",
        FixAutomatically = "fix_automatically",
    }
}

/// OpenAPI `PolicyRevision`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyRevision {
    pub revision: i64,
    pub status: PolicyRevisionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_version: Option<i64>,
    pub mode: PolicyRevisionMode,
    pub rule_count: i64,
    pub document_sha256: String,
    pub author_id: String,
    pub updated_at_unix_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<PolicyDocument>,
}

open_enum! {
    /// OpenAPI `PolicyStatus`; a value this client does not know is kept as `Other`.
    PolicyStatus {
        Active = "active",
        Retired = "retired",
    }
}

open_enum! {
    /// OpenAPI `PolicyMode`; a value this client does not know is kept as `Other`.
    PolicyMode {
        Alert = "alert",
        FixWithApproval = "fix_with_approval",
        FixAutomatically = "fix_automatically",
    }
}

/// OpenAPI `Policy`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Policy {
    pub id: String,
    pub name: String,
    pub status: PolicyStatus,
    pub mode: PolicyMode,
    pub rule_count: i64,
    #[serde(default)]
    pub current_revision: Option<i64>,
    pub current: Value,
    pub draft: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_by: Option<String>,
}

open_enum! {
    /// OpenAPI `PolicyListItemStatus`; a value this client does not know is kept as `Other`.
    PolicyListItemStatus {
        Active = "active",
        Retired = "retired",
    }
}

open_enum! {
    /// OpenAPI `PolicyListItemMode`; a value this client does not know is kept as `Other`.
    PolicyListItemMode {
        Alert = "alert",
        FixWithApproval = "fix_with_approval",
        FixAutomatically = "fix_automatically",
    }
}

/// OpenAPI `PolicyListItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyListItem {
    pub id: String,
    pub name: String,
    pub status: PolicyListItemStatus,
    pub mode: PolicyListItemMode,
    pub rule_count: i64,
    #[serde(default)]
    pub current_revision: Option<i64>,
    pub has_draft: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_unix_seconds: Option<i64>,
}

/// OpenAPI `PolicyDiffFrom`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct PolicyDiffFrom {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// OpenAPI `PolicyDiffTo`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct PolicyDiffTo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// OpenAPI `PolicyDiff`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyDiff {
    pub from: PolicyDiffFrom,
    pub to: PolicyDiffTo,
    pub diff: Value,
}

/// OpenAPI `PolicyRestoreInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyRestoreInput {
    pub from_revision: i64,
}

/// OpenAPI `PolicyDuplicateInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyDuplicateInput {
    pub name: String,
}

/// OpenAPI `PolicyExceptionInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyExceptionInput {
    pub asset_id: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub rule_id: Option<Option<String>>,
    pub reason: String,
    pub valid_until_unix_seconds: i64,
}

open_enum! {
    /// OpenAPI `PolicyExceptionState`; a value this client does not know is kept as `Other`.
    PolicyExceptionState {
        Active = "active",
        Expired = "expired",
        Revoked = "revoked",
    }
}

/// OpenAPI `PolicyException`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyException {
    pub id: String,
    pub policy_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub asset_id: String,
    pub reason: String,
    pub valid_until_unix_seconds: i64,
    pub state: PolicyExceptionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<String>,
}

/// OpenAPI `PolicySimulationInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicySimulationInput {
    pub source: Value,
}

/// OpenAPI `PolicySimulationRuleCounts`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicySimulationRuleCounts {
    pub compliant: i64,
    pub violation: i64,
    pub not_applicable: i64,
    pub insufficient_data: i64,
    pub error: i64,
}

/// OpenAPI `PolicySimulationRule`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicySimulationRule {
    pub rule_id: String,
    pub counts: PolicySimulationRuleCounts,
    pub affected: i64,
    pub kept: i64,
    pub truncated: bool,
}

/// OpenAPI `PolicySimulationIssue`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicySimulationIssue {
    pub pointer: String,
    pub code: String,
}

open_enum! {
    /// OpenAPI `PolicySimulationSource`; a value this client does not know is kept as `Other`.
    PolicySimulationSource {
        Draft = "draft",
        Revision = "revision",
    }
}

open_enum! {
    /// OpenAPI `PolicySimulationStatus`; a value this client does not know is kept as `Other`.
    PolicySimulationStatus {
        Running = "running",
        Completed = "completed",
        Failed = "failed",
        Cancelled = "cancelled",
    }
}

/// OpenAPI `PolicySimulation`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicySimulation {
    pub id: String,
    pub policy_id: String,
    pub source: PolicySimulationSource,
    pub source_revision: i64,
    pub document_sha256: String,
    pub status: PolicySimulationStatus,
    #[serde(default)]
    pub error_code: Option<String>,
    pub cancel_requested: bool,
    pub assets_in_scope: i64,
    pub assets_evaluated: i64,
    pub assets_errored: i64,
    pub assets_covered_elsewhere: i64,
    pub rules: Vec<PolicySimulationRule>,
    pub parse_errors: Vec<PolicySimulationIssue>,
    pub created_at_unix_seconds: i64,
    pub expires_at_unix_seconds: i64,
    #[serde(default)]
    pub finished_at_unix_seconds: Option<i64>,
}

open_enum! {
    /// OpenAPI `PolicySimulationHitOutcome`; a value this client does not know is kept as `Other`.
    PolicySimulationHitOutcome {
        Violation = "violation",
        InsufficientData = "insufficient_data",
        Error = "error",
    }
}

open_enum! {
    /// OpenAPI `PolicySimulationHitSeverity`; a value this client does not know is kept as `Other`.
    PolicySimulationHitSeverity {
        Critical = "critical",
        Medium = "medium",
        Low = "low",
    }
}

/// OpenAPI `PolicySimulationHit`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicySimulationHit {
    pub rule_id: String,
    pub asset_id: String,
    #[serde(default)]
    pub hostname: Option<String>,
    pub outcome: PolicySimulationHitOutcome,
    pub severity: PolicySimulationHitSeverity,
    #[serde(default)]
    pub reason: Option<String>,
    pub evidence: ComplianceEvidence,
}

/// OpenAPI `PolicyImportInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyImportInput {
    pub asset_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
}

/// OpenAPI `PolicyDiffInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyDiffInput {
    pub asset_id: String,
    pub from_version: String,
    pub to_version: String,
}

/// OpenAPI `PolicyCandidate`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyCandidate {
    pub selected: bool,
    pub line: i64,
    pub rule: BTreeMap<String, Value>,
}

/// OpenAPI `PolicyCandidates`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyCandidates {
    pub candidates: Vec<PolicyCandidate>,
    pub omitted: i64,
    pub skipped_sensitive: i64,
    pub skipped_volatile: i64,
    pub skipped_invalid: i64,
    pub policy_id: String,
    pub asset_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_version: Option<String>,
}

open_enum! {
    /// OpenAPI `ComplianceOutcome`; a value this client does not know is kept as `Other`.
    ComplianceOutcome {
        Compliant = "compliant",
        Violation = "violation",
        NotApplicable = "not_applicable",
        InsufficientData = "insufficient_data",
        Error = "error",
    }
}

/// OpenAPI `ComplianceEvidenceExplanation`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ComplianceEvidenceExplanation {
    pub code: String,
    pub params: BTreeMap<String, Value>,
}

/// OpenAPI `ComplianceEvidenceLinesItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ComplianceEvidenceLinesItem {
    pub line_no: i64,
    pub text: String,
}

/// OpenAPI `ComplianceEvidence`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ComplianceEvidence {
    pub explanation: ComplianceEvidenceExplanation,
    pub lines: Vec<ComplianceEvidenceLinesItem>,
    pub omitted: i64,
    pub redacted: i64,
}

open_enum! {
    /// OpenAPI `AssetComplianceResultPolicyStatus`; a value this client does not know is kept as `Other`.
    AssetComplianceResultPolicyStatus {
        Active = "active",
        Retired = "retired",
    }
}

open_enum! {
    /// OpenAPI `AssetComplianceResultSeverity`; a value this client does not know is kept as `Other`.
    AssetComplianceResultSeverity {
        Critical = "critical",
        Medium = "medium",
        Low = "low",
    }
}

/// OpenAPI `AssetComplianceResult`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetComplianceResult {
    pub policy_id: String,
    pub policy_name: String,
    pub policy_status: AssetComplianceResultPolicyStatus,
    pub policy_revision: i64,
    pub rule_id: String,
    pub outcome: ComplianceOutcome,
    pub severity: AssetComplianceResultSeverity,
    #[serde(default)]
    pub reason: Option<String>,
    pub since_unix_seconds: i64,
    pub last_evaluated_at_unix_seconds: i64,
    #[serde(default)]
    pub config_version_id: Option<String>,
    pub evidence: ComplianceEvidence,
}

open_enum! {
    /// OpenAPI `PolicyResultSeverity`; a value this client does not know is kept as `Other`.
    PolicyResultSeverity {
        Critical = "critical",
        Medium = "medium",
        Low = "low",
    }
}

/// OpenAPI `PolicyResult`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PolicyResult {
    pub asset_id: String,
    pub hostname: String,
    pub rule_id: String,
    pub outcome: ComplianceOutcome,
    pub severity: PolicyResultSeverity,
    #[serde(default)]
    pub reason: Option<String>,
    pub policy_revision: i64,
    pub since_unix_seconds: i64,
    #[serde(default)]
    pub config_version_id: Option<String>,
    pub evidence: ComplianceEvidence,
}

/// OpenAPI `ComplianceCounts`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ComplianceCounts {
    pub compliant: i64,
    pub violation: i64,
    pub not_applicable: i64,
    pub insufficient_data: i64,
    pub error: i64,
    #[serde(default)]
    pub percent_compliant: Option<f64>,
}

open_enum! {
    /// OpenAPI `ComplianceSummaryTimeZone`; a value this client does not know is kept as `Other`.
    ComplianceSummaryTimeZone {
        UTC = "UTC",
    }
}

/// OpenAPI `ComplianceSummaryByPolicyItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ComplianceSummaryByPolicyItem {
    pub compliant: i64,
    pub violation: i64,
    pub not_applicable: i64,
    pub insufficient_data: i64,
    pub error: i64,
    #[serde(default)]
    pub percent_compliant: Option<f64>,
    pub policy_id: String,
    pub name: String,
}

/// OpenAPI `ComplianceSummaryBySiteItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ComplianceSummaryBySiteItem {
    pub compliant: i64,
    pub violation: i64,
    pub not_applicable: i64,
    pub insufficient_data: i64,
    pub error: i64,
    #[serde(default)]
    pub percent_compliant: Option<f64>,
    #[serde(default)]
    pub site_id: Option<String>,
}

/// OpenAPI `ComplianceSummaryTrendItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ComplianceSummaryTrendItem {
    pub compliant: i64,
    pub violation: i64,
    pub not_applicable: i64,
    pub insufficient_data: i64,
    pub error: i64,
    #[serde(default)]
    pub percent_compliant: Option<f64>,
    pub day: String,
}

/// OpenAPI `ComplianceSummary`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ComplianceSummary {
    pub time_zone: ComplianceSummaryTimeZone,
    pub totals: ComplianceCounts,
    pub by_severity: BTreeMap<String, ComplianceCounts>,
    pub by_policy: Vec<ComplianceSummaryByPolicyItem>,
    pub by_site: Vec<ComplianceSummaryBySiteItem>,
    #[serde(default)]
    pub trend: Option<Vec<ComplianceSummaryTrendItem>>,
}

open_enum! {
    /// OpenAPI `ComplianceChangeFromOutcome`; a value this client does not know is kept as `Other`.
    ComplianceChangeFromOutcome {
        Compliant = "compliant",
        Violation = "violation",
        NotApplicable = "not_applicable",
        InsufficientData = "insufficient_data",
        Error = "error",
    }
}

open_enum! {
    /// OpenAPI `ComplianceChangeToOutcome`; a value this client does not know is kept as `Other`.
    ComplianceChangeToOutcome {
        Compliant = "compliant",
        Violation = "violation",
        NotApplicable = "not_applicable",
        InsufficientData = "insufficient_data",
        Error = "error",
        Removed = "removed",
    }
}

open_enum! {
    /// OpenAPI `ComplianceChangeSeverity`; a value this client does not know is kept as `Other`.
    ComplianceChangeSeverity {
        Critical = "critical",
        Medium = "medium",
        Low = "low",
    }
}

/// OpenAPI `ComplianceChange`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ComplianceChange {
    pub id: i64,
    pub asset_id: String,
    #[serde(default)]
    pub hostname: Option<String>,
    pub policy_id: String,
    pub policy_name: String,
    pub rule_id: String,
    #[serde(default)]
    pub from_outcome: Option<ComplianceChangeFromOutcome>,
    pub to_outcome: ComplianceChangeToOutcome,
    pub severity: ComplianceChangeSeverity,
    #[serde(default)]
    pub reason: Option<String>,
    pub policy_revision: i64,
    #[serde(default)]
    pub config_version_id: Option<String>,
    pub at_unix_seconds: i64,
}

open_enum! {
    /// OpenAPI `AlertSubjectKind`; a value this client does not know is kept as `Other`.
    AlertSubjectKind {
        Asset = "asset",
        Agent = "agent",
        Credential = "credential",
        Destination = "destination",
        Organization = "organization",
        Change = "change",
    }
}

/// OpenAPI `AlertSubject`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AlertSubject {
    pub kind: AlertSubjectKind,
    pub id: String,
    #[serde(default)]
    pub hostname: Option<String>,
}

open_enum! {
    /// OpenAPI `AlertSeverity`; a value this client does not know is kept as `Other`.
    AlertSeverity {
        Critical = "critical",
        Medium = "medium",
        Low = "low",
    }
}

open_enum! {
    /// OpenAPI `AlertState`; a value this client does not know is kept as `Other`.
    AlertState {
        Open = "open",
        Acknowledged = "acknowledged",
        Resolved = "resolved",
    }
}

open_enum! {
    /// OpenAPI `AlertResolution`; a value this client does not know is kept as `Other`.
    AlertResolution {
        Auto = "auto",
        Manual = "manual",
    }
}

open_enum! {
    /// OpenAPI `AlertResolutionMode`; a value this client does not know is kept as `Other`.
    AlertResolutionMode {
        Auto = "auto",
        Manual = "manual",
    }
}

/// OpenAPI `Alert`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Alert {
    pub id: String,
    pub r#type: String,
    pub severity: AlertSeverity,
    pub state: AlertState,
    pub subject: AlertSubject,
    pub detail: BTreeMap<String, Value>,
    pub first_seen_at_unix_seconds: i64,
    pub last_seen_at_unix_seconds: i64,
    pub occurrences: i64,
    #[serde(default)]
    pub acknowledged_by: Option<String>,
    #[serde(default)]
    pub acknowledged_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub silenced_until_unix_seconds: Option<i64>,
    #[serde(default)]
    pub silenced_by: Option<String>,
    #[serde(default)]
    pub resolved_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub resolution: Option<AlertResolution>,
    #[serde(default)]
    pub resolved_by: Option<String>,
    #[serde(default)]
    pub recurrence_of: Option<String>,
    pub resolution_mode: AlertResolutionMode,
    pub revision: i64,
}

open_enum! {
    /// OpenAPI `AlertEventEvent`; a value this client does not know is kept as `Other`.
    AlertEventEvent {
        Opened = "opened",
        Recurred = "recurred",
        Escalated = "escalated",
        Acknowledged = "acknowledged",
        Silenced = "silenced",
        SilenceExpired = "silence_expired",
        ResolvedAuto = "resolved_auto",
        ResolvedManual = "resolved_manual",
    }
}

/// OpenAPI `AlertEvent`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AlertEvent {
    pub id: i64,
    pub event: AlertEventEvent,
    #[serde(default)]
    pub actor_user_id: Option<String>,
    pub detail: BTreeMap<String, Value>,
    pub at_unix_seconds: i64,
}

open_enum! {
    /// OpenAPI `AlertDetailSeverity`; a value this client does not know is kept as `Other`.
    AlertDetailSeverity {
        Critical = "critical",
        Medium = "medium",
        Low = "low",
    }
}

open_enum! {
    /// OpenAPI `AlertDetailState`; a value this client does not know is kept as `Other`.
    AlertDetailState {
        Open = "open",
        Acknowledged = "acknowledged",
        Resolved = "resolved",
    }
}

open_enum! {
    /// OpenAPI `AlertDetailResolution`; a value this client does not know is kept as `Other`.
    AlertDetailResolution {
        Auto = "auto",
        Manual = "manual",
    }
}

open_enum! {
    /// OpenAPI `AlertDetailResolutionMode`; a value this client does not know is kept as `Other`.
    AlertDetailResolutionMode {
        Auto = "auto",
        Manual = "manual",
    }
}

/// OpenAPI `AlertDetail`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AlertDetail {
    pub id: String,
    pub r#type: String,
    pub severity: AlertDetailSeverity,
    pub state: AlertDetailState,
    pub subject: AlertSubject,
    pub detail: BTreeMap<String, Value>,
    pub first_seen_at_unix_seconds: i64,
    pub last_seen_at_unix_seconds: i64,
    pub occurrences: i64,
    #[serde(default)]
    pub acknowledged_by: Option<String>,
    #[serde(default)]
    pub acknowledged_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub silenced_until_unix_seconds: Option<i64>,
    #[serde(default)]
    pub silenced_by: Option<String>,
    #[serde(default)]
    pub resolved_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub resolution: Option<AlertDetailResolution>,
    #[serde(default)]
    pub resolved_by: Option<String>,
    #[serde(default)]
    pub recurrence_of: Option<String>,
    pub resolution_mode: AlertDetailResolutionMode,
    pub revision: i64,
    pub events: Vec<AlertEvent>,
}

/// OpenAPI `AlertSeverityCounts`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AlertSeverityCounts {
    pub critical: i64,
    pub medium: i64,
    pub low: i64,
    pub total: i64,
}

/// OpenAPI `AlertCounts`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AlertCounts {
    pub open: AlertSeverityCounts,
    pub acknowledged: AlertSeverityCounts,
    pub resolved: AlertSeverityCounts,
    pub silenced: i64,
}

/// OpenAPI `AlertPage`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AlertPage {
    pub data: Vec<Alert>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    pub counts: AlertCounts,
}

/// OpenAPI `AlertSilenceInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AlertSilenceInput {
    pub until_unix_seconds: i64,
}

open_enum! {
    /// OpenAPI `AlertSettingSeverity`; a value this client does not know is kept as `Other`.
    AlertSettingSeverity {
        Critical = "critical",
        Medium = "medium",
        Low = "low",
    }
}

open_enum! {
    /// OpenAPI `AlertSettingResolution`; a value this client does not know is kept as `Other`.
    AlertSettingResolution {
        Auto = "auto",
        Manual = "manual",
    }
}

open_enum! {
    /// OpenAPI `AlertSettingAvailability`; a value this client does not know is kept as `Other`.
    AlertSettingAvailability {
        Available = "available",
        Unavailable = "unavailable",
    }
}

/// OpenAPI `AlertSetting`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AlertSetting {
    pub r#type: String,
    pub severity: AlertSettingSeverity,
    pub resolution: AlertSettingResolution,
    pub never_disabled: bool,
    pub enabled: bool,
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub threshold: Option<i64>,
    #[serde(default)]
    pub default_threshold: Option<i64>,
    #[serde(default)]
    pub min_threshold: Option<i64>,
    #[serde(default)]
    pub max_threshold: Option<i64>,
    pub availability: AlertSettingAvailability,
    #[serde(default)]
    pub unavailable_reason: Option<String>,
}

/// OpenAPI `AlertSettings`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AlertSettings {
    pub revision: i64,
    pub settings: Vec<AlertSetting>,
}

/// OpenAPI `AlertSettingInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AlertSettingInput {
    pub r#type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub threshold: Option<Option<i64>>,
}

/// OpenAPI `AlertSettingsInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AlertSettingsInput {
    pub settings: Vec<AlertSettingInput>,
}

open_enum! {
    /// OpenAPI `NotificationChannelSchema`; a value this client does not know is kept as `Other`.
    NotificationChannelSchema {
        TarantulaChannelV1 = "tarantula.channel/v1",
    }
}

open_enum! {
    /// OpenAPI `NotificationChannelKind`; a value this client does not know is kept as `Other`.
    NotificationChannelKind {
        Webhook = "webhook",
        Email = "email",
    }
}

open_enum! {
    /// OpenAPI `NotificationChannelWebhookFormat`; a value this client does not know is kept as `Other`.
    NotificationChannelWebhookFormat {
        Generic = "generic",
        SlackText = "slack_text",
    }
}

/// OpenAPI `NotificationChannelWebhook`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct NotificationChannelWebhook {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<NotificationChannelWebhookFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_profile_id: Option<String>,
}

/// OpenAPI `NotificationChannelEmail`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct NotificationChannelEmail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_prefix: Option<String>,
}

/// OpenAPI `NotificationChannel`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct NotificationChannel {
    pub schema: NotificationChannelSchema,
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub kind: NotificationChannelKind,
    pub revision: i64,
    pub created_at_unix_seconds: i64,
    pub updated_at_unix_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook: Option<NotificationChannelWebhook>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<NotificationChannelEmail>,
}

open_enum! {
    /// OpenAPI `NotificationChannelInputSchema`; a value this client does not know is kept as `Other`.
    NotificationChannelInputSchema {
        TarantulaChannelV1 = "tarantula.channel/v1",
    }
}

open_enum! {
    /// OpenAPI `NotificationChannelInputKind`; a value this client does not know is kept as `Other`.
    NotificationChannelInputKind {
        Webhook = "webhook",
        Email = "email",
    }
}

open_enum! {
    /// OpenAPI `NotificationChannelInputWebhookFormat`; a value this client does not know is kept as `Other`.
    NotificationChannelInputWebhookFormat {
        Generic = "generic",
        SlackText = "slack_text",
    }
}

/// OpenAPI `NotificationChannelInputWebhook`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct NotificationChannelInputWebhook {
    pub url: String,
    pub format: NotificationChannelInputWebhookFormat,
    pub credential_profile_id: String,
}

/// OpenAPI `NotificationChannelInputEmail`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct NotificationChannelInputEmail {
    pub to: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_prefix: Option<String>,
}

/// OpenAPI `NotificationChannelInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct NotificationChannelInput {
    pub schema: NotificationChannelInputSchema,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    pub kind: NotificationChannelInputKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook: Option<NotificationChannelInputWebhook>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<NotificationChannelInputEmail>,
}

open_enum! {
    /// OpenAPI `NotificationRuleMinSeverity`; a value this client does not know is kept as `Other`.
    NotificationRuleMinSeverity {
        Critical = "critical",
        Medium = "medium",
        Low = "low",
    }
}

open_enum! {
    /// OpenAPI `NotificationRuleMode`; a value this client does not know is kept as `Other`.
    NotificationRuleMode {
        Immediate = "immediate",
        DailyDigest = "daily_digest",
    }
}

/// OpenAPI `NotificationRule`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct NotificationRule {
    pub id: String,
    pub name: String,
    pub channel_ids: Vec<String>,
    pub alert_types: Value,
    pub min_severity: NotificationRuleMinSeverity,
    pub mode: NotificationRuleMode,
    pub enabled: bool,
    pub revision: i64,
}

open_enum! {
    /// OpenAPI `NotificationRuleInputMinSeverity`; a value this client does not know is kept as `Other`.
    NotificationRuleInputMinSeverity {
        Critical = "critical",
        Medium = "medium",
        Low = "low",
    }
}

open_enum! {
    /// OpenAPI `NotificationRuleInputMode`; a value this client does not know is kept as `Other`.
    NotificationRuleInputMode {
        Immediate = "immediate",
        DailyDigest = "daily_digest",
    }
}

/// OpenAPI `NotificationRuleInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct NotificationRuleInput {
    pub name: String,
    pub channel_ids: Vec<String>,
    pub alert_types: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<NotificationRuleInputMinSeverity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<NotificationRuleInputMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

open_enum! {
    /// OpenAPI `NotificationDeliveryEvent`; a value this client does not know is kept as `Other`.
    NotificationDeliveryEvent {
        Opened = "opened",
        Escalated = "escalated",
        SilenceExpired = "silence_expired",
        Resolved = "resolved",
        Digest = "digest",
    }
}

open_enum! {
    /// OpenAPI `NotificationDeliveryState`; a value this client does not know is kept as `Other`.
    NotificationDeliveryState {
        Pending = "pending",
        Sending = "sending",
        Retry = "retry",
        Delivered = "delivered",
        Dead = "dead",
        Suppressed = "suppressed",
    }
}

/// OpenAPI `NotificationDelivery`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct NotificationDelivery {
    pub id: String,
    pub channel_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<String>,
    pub event: NotificationDeliveryEvent,
    pub state: NotificationDeliveryState,
    pub attempts: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_of: Option<String>,
    pub created_at_unix_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_at_unix_seconds: Option<i64>,
    pub next_attempt_at_unix_seconds: i64,
}

open_enum! {
    /// OpenAPI `UserNotificationKind`; a value this client does not know is kept as `Other`.
    UserNotificationKind {
        AlertOpened = "alert.opened",
        AlertEscalated = "alert.escalated",
        AlertSilenceExpired = "alert.silence_expired",
        AlertResolved = "alert.resolved",
        NotificationDeadLetter = "notification.dead_letter",
    }
}

open_enum! {
    /// OpenAPI `UserNotificationSeverity`; a value this client does not know is kept as `Other`.
    UserNotificationSeverity {
        Critical = "critical",
        Medium = "medium",
        Low = "low",
    }
}

/// OpenAPI `UserNotificationSubject`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct UserNotificationSubject {
    pub kind: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// OpenAPI `UserNotification`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct UserNotification {
    pub id: String,
    pub kind: UserNotificationKind,
    pub code: String,
    pub severity: UserNotificationSeverity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<String>,
    pub subject: UserNotificationSubject,
    pub codes: Value,
    pub created_at_unix_seconds: i64,
    pub read: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_at_unix_seconds: Option<i64>,
}

/// OpenAPI `UnreadNotificationCountUnread`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct UnreadNotificationCountUnread {
    pub critical: i64,
    pub medium: i64,
    pub low: i64,
    pub total: i64,
}

/// OpenAPI `UnreadNotificationCount`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct UnreadNotificationCount {
    pub unread: UnreadNotificationCountUnread,
    pub overflow: i64,
}

/// OpenAPI `ReadAllNotificationsInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ReadAllNotificationsInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_unix_seconds: Option<i64>,
}

/// OpenAPI `ReadAllNotificationsResult`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ReadAllNotificationsResult {
    pub marked: i64,
}

open_enum! {
    /// OpenAPI `NotificationDestinationKind`; a value this client does not know is kept as `Other`.
    NotificationDestinationKind {
        Webhook = "webhook",
    }
}

/// OpenAPI `NotificationDestination`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct NotificationDestination {
    pub id: String,
    pub kind: NotificationDestinationKind,
    pub host: String,
    pub port: i64,
    pub allow_private: bool,
    pub note: String,
    pub revision: i64,
    pub created_at_unix_seconds: i64,
}

open_enum! {
    /// OpenAPI `NotificationDestinationInputKind`; a value this client does not know is kept as `Other`.
    NotificationDestinationInputKind {
        Webhook = "webhook",
    }
}

/// OpenAPI `NotificationDestinationInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct NotificationDestinationInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<NotificationDestinationInputKind>,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_private: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// OpenAPI `ChangeStep`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeStep {
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<BTreeMap<String, String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub rule_id: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub policy_id: Option<Option<String>>,
}

/// OpenAPI `ChangePreviewInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangePreviewInput {
    pub asset_id: String,
    pub steps: Vec<ChangeStep>,
}

open_enum! {
    /// OpenAPI `ChangePreviewTransport`; a value this client does not know is kept as `Other`.
    ChangePreviewTransport {
        Ssh = "ssh",
        Telnet = "telnet",
    }
}

/// OpenAPI `ChangePreviewPreview`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ChangePreviewPreview {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_seconds: Option<i64>,
}

/// OpenAPI `ChangePreview`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangePreview {
    pub asset_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_version_id: Option<String>,
    pub steps: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preconditions: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<ChangePreviewTransport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration_ms: Option<i64>,
    pub blocked: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<ChangePreviewPreview>,
}

/// OpenAPI `ChangeRestorePreviewRestore`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeRestorePreviewRestore {
    pub version_id: String,
    pub predicted: Vec<Value>,
    pub not_restorable: Vec<Value>,
    #[serde(default)]
    pub not_restorable_total: i64,
}

/// OpenAPI `ChangeRestorePreview`: a `ChangePreview` and what the restore holds.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeRestorePreview {
    #[serde(flatten)]
    pub preview: ChangePreview,
    pub restore: ChangeRestorePreviewRestore,
}

/// OpenAPI `ChangeCreateInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeCreateInput {
    pub preview_id: String,
    pub digest: String,
    pub reason: String,
}

open_enum! {
    /// OpenAPI `ChangeRefState`; a value this client does not know is kept as `Other`.
    ChangeRefState {
        Requested = "requested",
    }
}

/// OpenAPI `ChangeRef`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeRef {
    pub id: String,
    pub asset_id: String,
    pub state: ChangeRefState,
    pub row_version: i64,
}

/// OpenAPI `ChangeConfirmInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeConfirmInput {
    pub digest: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<Secret>,
    /// DEC-139: the fresh proof of an account whose second factor is OFF (its current password).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_password: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_offline: Option<bool>,
}

open_enum! {
    /// OpenAPI `ChangeConfirmedState`; a value this client does not know is kept as `Other`.
    ChangeConfirmedState {
        Authorized = "authorized",
    }
}

/// OpenAPI `ChangeConfirmed`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeConfirmed {
    pub id: String,
    pub state: ChangeConfirmedState,
    pub row_version: i64,
    pub authorized_until_unix_seconds: i64,
    pub snapshot_collection_id: String,
    pub offline_ok: bool,
}

open_enum! {
    /// OpenAPI `ChangeCancelledCancel`; a value this client does not know is kept as `Other`.
    ChangeCancelledCancel {
        Done = "done",
        Requested = "requested",
    }
}

/// OpenAPI `ChangeCancelled`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeCancelled {
    pub id: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel: Option<ChangeCancelledCancel>,
    pub row_version: i64,
}

open_enum! {
    /// OpenAPI `ChangeResolveInputDecision`; a value this client does not know is kept as `Other`.
    ChangeResolveInputDecision {
        Completed = "completed",
        Failed = "failed",
    }
}

/// OpenAPI `ChangeResolveInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeResolveInput {
    pub decision: ChangeResolveInputDecision,
    pub note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<Secret>,
    /// DEC-139: the fresh proof of an account whose second factor is OFF (its current password).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_password: Option<Secret>,
}

open_enum! {
    /// OpenAPI `ChangeOrigin`; a value this client does not know is kept as `Other`.
    ChangeOrigin {
        Manual = "manual",
        Approval = "approval",
        Automatic = "automatic",
    }
}

open_enum! {
    /// OpenAPI `ChangeState`; a value this client does not know is kept as `Other`.
    ChangeState {
        Requested = "requested",
        Authorized = "authorized",
        Prepared = "prepared",
        Started = "started",
        Verifying = "verifying",
        Completed = "completed",
        Failed = "failed",
        Uncertain = "uncertain",
        Cancelled = "cancelled",
    }
}

open_enum! {
    /// OpenAPI `ChangeActionType`; a value this client does not know is kept as `Other`.
    ChangeActionType {
        Manual = "manual",
        Remediation = "remediation",
        Restore = "restore",
    }
}

/// OpenAPI `ChangeEvidence`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct ChangeEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_sha256: Option<String>,
}

/// OpenAPI `Change`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Change {
    pub id: String,
    pub asset_id: String,
    pub origin: ChangeOrigin,
    pub state: ChangeState,
    pub row_version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_type: Option<ChangeActionType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial_effect: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciled: Option<bool>,
    pub steps_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_until_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_requested_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_collection_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<ChangeEvidence>,
}

/// OpenAPI `ChangePage`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangePage {
    pub data: Vec<Change>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// OpenAPI `ChangeCycleBlock`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeCycleBlock {
    pub id: String,
    pub asset_id: String,
    pub policy_id: String,
    pub rule_id: String,
    pub blocked_at_unix_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_reason: Option<String>,
    pub row_version: i64,
}

/// OpenAPI `ChangeCycleBlockList`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeCycleBlockList {
    pub data: Vec<ChangeCycleBlock>,
}

/// OpenAPI `ChangeCycleReleaseInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeCycleReleaseInput {
    pub reason: String,
}

/// OpenAPI `ChangeCycleBlockReleased`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeCycleBlockReleased {
    pub id: String,
    pub released: bool,
    pub row_version: i64,
}

/// OpenAPI `ChangeSettings`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeSettings {
    pub totp_required: bool,
    pub row_version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
}

/// OpenAPI `ChangeSettingsInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeSettingsInput {
    pub totp_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<Secret>,
    /// DEC-139: the fresh proof of an account whose second factor is OFF (its current password).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_password: Option<Secret>,
}

/// OpenAPI `WritePolicyEffectiveCeilings`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct WritePolicyEffectiveCeilings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<i64>,
}

/// OpenAPI `WritePolicy`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct WritePolicy {
    pub offline_write_enabled: bool,
    pub ceilings: WriteCeilings,
    pub effective_ceilings: WritePolicyEffectiveCeilings,
    pub max_ceiling_seconds: i64,
    pub row_version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
}

/// OpenAPI `WriteCeilings`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct WriteCeilings {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub manual: Option<Option<i64>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub restore: Option<Option<i64>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub remediation: Option<Option<i64>>,
}

/// OpenAPI `WritePolicyInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct WritePolicyInput {
    pub offline_write_enabled: bool,
    pub ceilings: WriteCeilings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<Secret>,
    /// DEC-139: the fresh proof of an account whose second factor is OFF (its current password).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_password: Option<Secret>,
}

open_enum! {
    /// OpenAPI `WriteAuthorizationOrigin`; a value this client does not know is kept as `Other`.
    WriteAuthorizationOrigin {
        Manual = "manual",
        Approval = "approval",
        Automatic = "automatic",
    }
}

open_enum! {
    /// OpenAPI `WriteAuthorizationActionType`; a value this client does not know is kept as `Other`.
    WriteAuthorizationActionType {
        Manual = "manual",
        Remediation = "remediation",
        Restore = "restore",
    }
}

open_enum! {
    /// OpenAPI `WriteAuthorizationState`; a value this client does not know is kept as `Other`.
    WriteAuthorizationState {
        Issued = "issued",
        Used = "used",
        Revoked = "revoked",
        Expired = "expired",
    }
}

open_enum! {
    /// OpenAPI `WriteAuthorizationRevokedCode`; a value this client does not know is kept as `Other`.
    WriteAuthorizationRevokedCode {
        Cancelled = "cancelled",
        ChangeClosed = "change_closed",
        AgentRevoked = "agent_revoked",
        Restored = "restored",
    }
}

/// OpenAPI `WriteAuthorization`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct WriteAuthorization {
    pub id: String,
    pub change_id: String,
    pub asset_id: String,
    pub agent_id: String,
    pub origin: WriteAuthorizationOrigin,
    pub authorized_by: String,
    pub action_type: WriteAuthorizationActionType,
    pub offline_ok: bool,
    pub state: WriteAuthorizationState,
    pub issued_at_unix_seconds: i64,
    pub not_before_unix_seconds: i64,
    pub valid_until_unix_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_code: Option<WriteAuthorizationRevokedCode>,
    pub row_version: i64,
}

/// OpenAPI `WriteAuthorizationPage`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct WriteAuthorizationPage {
    pub data: Vec<WriteAuthorization>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

open_enum! {
    /// OpenAPI `WriteAuthorizationRevokedOrigin`; a value this client does not know is kept as `Other`.
    WriteAuthorizationRevokedOrigin {
        Manual = "manual",
        Approval = "approval",
        Automatic = "automatic",
    }
}

open_enum! {
    /// OpenAPI `WriteAuthorizationRevokedActionType`; a value this client does not know is kept as `Other`.
    WriteAuthorizationRevokedActionType {
        Manual = "manual",
        Remediation = "remediation",
        Restore = "restore",
    }
}

open_enum! {
    /// OpenAPI `WriteAuthorizationRevokedState`; a value this client does not know is kept as `Other`.
    WriteAuthorizationRevokedState {
        Issued = "issued",
        Used = "used",
        Revoked = "revoked",
        Expired = "expired",
    }
}

open_enum! {
    /// OpenAPI `WriteAuthorizationRevokedRevokedCode`; a value this client does not know is kept as `Other`.
    WriteAuthorizationRevokedRevokedCode {
        Cancelled = "cancelled",
        ChangeClosed = "change_closed",
        AgentRevoked = "agent_revoked",
        Restored = "restored",
    }
}

open_enum! {
    /// OpenAPI `WriteAuthorizationRevokedCancel`; a value this client does not know is kept as `Other`.
    WriteAuthorizationRevokedCancel {
        Done = "done",
        Requested = "requested",
    }
}

/// OpenAPI `WriteAuthorizationRevoked`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct WriteAuthorizationRevoked {
    pub id: String,
    pub change_id: String,
    pub asset_id: String,
    pub agent_id: String,
    pub origin: WriteAuthorizationRevokedOrigin,
    pub authorized_by: String,
    pub action_type: WriteAuthorizationRevokedActionType,
    pub offline_ok: bool,
    pub state: WriteAuthorizationRevokedState,
    pub issued_at_unix_seconds: i64,
    pub not_before_unix_seconds: i64,
    pub valid_until_unix_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_unix_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_code: Option<WriteAuthorizationRevokedRevokedCode>,
    pub row_version: i64,
    pub cancel: WriteAuthorizationRevokedCancel,
}

/// OpenAPI `StatusSchedulePage`: a page of a list.
pub type StatusSchedulePage = Page<StatusSchedule>;

/// OpenAPI `StatusAgentPageItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct StatusAgentPageItem {
    pub agent_instance_id: String,
    #[serde(default)]
    pub last_seen_at_unix_seconds: Option<i64>,
}

/// OpenAPI `DiscoveryWindow`: when a run may start (days as a bit mask, minutes of the UTC day).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DiscoveryWindow {
    pub days_mask: i64,
    pub start_minute_utc: i64,
    pub end_minute_utc: i64,
}

open_enum! {
    /// OpenAPI `DiscoveryScopeInputProtocolsItem`; a value this client does not know is kept as `Other`.
    DiscoveryScopeInputProtocolsItem {
        Icmp = "icmp",
        Tcp = "tcp",
        SshBanner = "ssh_banner",
        TelnetBanner = "telnet_banner",
        Snmp = "snmp",
    }
}

open_enum! {
    /// OpenAPI `DiscoveryScopeInputState`; a value this client does not know is kept as `Other`.
    DiscoveryScopeInputState {
        Enabled = "enabled",
        Disabled = "disabled",
    }
}

/// OpenAPI `DiscoveryScopeInput`: the WHOLE scope (a `PUT` writes the next revision from it).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DiscoveryScopeInput {
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub site_id: Option<Option<String>>,
    pub agent_id: String,
    pub allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_ports: Option<Vec<i64>>,
    pub protocols: Vec<DiscoveryScopeInputProtocolsItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snmp_credentials: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_snmp_v2c: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub window: Option<Option<DiscoveryWindow>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hosts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_hosts_per_second: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<DiscoveryScopeInputState>,
}

open_enum! {
    /// OpenAPI `DiscoveryScopeState`; a value this client does not know is kept as `Other`.
    DiscoveryScopeState {
        Enabled = "enabled",
        Disabled = "disabled",
        Removed = "removed",
    }
}

/// OpenAPI `DiscoveryScope`: one revision of a scope (the `revision` is also its `ETag`).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DiscoveryScope {
    pub id: String,
    pub revision: i64,
    pub state: DiscoveryScopeState,
    pub name: String,
    #[serde(default)]
    pub site_id: Option<String>,
    pub agent_id: String,
    pub allow: Vec<String>,
    pub exclude: Vec<String>,
    pub tcp_ports: Vec<i64>,
    pub protocols: Vec<String>,
    pub snmp_credentials: Vec<String>,
    pub allow_snmp_v2c: bool,
    #[serde(default)]
    pub window: Option<DiscoveryWindow>,
    pub max_hosts: i64,
    pub rate_hosts_per_second: i64,
    pub concurrency: i64,
    pub changed_by: String,
    pub created_at_unix_seconds: i64,
    pub updated_at_unix_seconds: i64,
}

/// OpenAPI `DiscoveryRunRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DiscoveryRunRequest {
    pub scope_id: String,
    pub targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_ports: Option<Vec<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocols: Option<Vec<String>>,
}

open_enum! {
    /// OpenAPI `DiscoveryRunReceiptState`; a value this client does not know is kept as `Other`.
    DiscoveryRunReceiptState {
        Queued = "queued",
    }
}

/// OpenAPI `DiscoveryRunReceipt`: the run was accepted (durable), not done.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DiscoveryRunReceipt {
    pub id: String,
    pub state: DiscoveryRunReceiptState,
    pub wait_reason: String,
    pub scope_id: String,
    pub scope_revision: i64,
    pub effective_hosts: i64,
    pub authorized_until_unix_seconds: i64,
    pub created_at_unix_seconds: i64,
}

open_enum! {
    /// OpenAPI `DiscoveryRunState`; a value this client does not know is kept as `Other`.
    DiscoveryRunState {
        Queued = "queued",
        Running = "running",
        Completed = "completed",
        Partial = "partial",
        Failed = "failed",
        Cancelled = "cancelled",
        Expired = "expired",
    }
}

open_enum! {
    /// OpenAPI `DiscoveryRunWaitReason`; a value this client does not know is kept as `Other`.
    DiscoveryRunWaitReason {
        AgentOutdated = "agent_outdated",
        WaitingAgent = "waiting_agent",
        WaitingPackage = "waiting_package",
        WaitingWindow = "waiting_window",
        WaitingSlot = "waiting_slot",
        OrganizationSuspended = "organization_suspended",
    }
}

open_enum! {
    /// OpenAPI `DiscoveryRunStoppedReason`; a value this client does not know is kept as `Other`.
    DiscoveryRunStoppedReason {
        WindowClosed = "window_closed",
        Deadline = "deadline",
        AgentLimit = "agent_limit",
    }
}

/// OpenAPI `DiscoveryRun`. `summary` has counts only (`received_hosts`, `batches`, `probed`, ...) and is kept
/// as the SERVER sent it.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DiscoveryRun {
    pub id: String,
    pub scope_id: String,
    pub scope_revision: i64,
    pub scope_name: String,
    pub state: DiscoveryRunState,
    #[serde(default)]
    pub wait_reason: Option<DiscoveryRunWaitReason>,
    pub progress: i64,
    pub cancel_requested: bool,
    pub targets: Vec<String>,
    pub tcp_ports: Vec<i64>,
    pub protocols: Vec<String>,
    pub effective_hosts: i64,
    pub summary: Value,
    #[serde(default)]
    pub failure_code: Option<String>,
    #[serde(default)]
    pub stopped_reason: Option<DiscoveryRunStoppedReason>,
    pub requested_by: String,
    pub authorized_until_unix_seconds: i64,
    pub created_at_unix_seconds: i64,
    #[serde(default)]
    pub started_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub finished_at_unix_seconds: Option<i64>,
    pub revision: i64,
}

open_enum! {
    /// OpenAPI `DiscoveryCandidateState`; a value this client does not know is kept as `Other`.
    DiscoveryCandidateState {
        New = "new",
        Known = "known",
        Ambiguous = "ambiguous",
        Ignored = "ignored",
        Registered = "registered",
    }
}

open_enum! {
    /// OpenAPI `DiscoveryCandidateMatchKind`; a value this client does not know is kept as `Other`.
    DiscoveryCandidateMatchKind {
        Serial = "serial",
        Chassis = "chassis",
        SerialChassis = "serial_chassis",
        IpOnly = "ip_only",
        Multiple = "multiple",
        Conflict = "conflict",
    }
}

open_enum! {
    /// OpenAPI `DiscoveryCandidateRegisteredResolution`; a value this client does not know is kept as `Other`.
    DiscoveryCandidateRegisteredResolution {
        Create = "create",
        Link = "link",
    }
}

/// OpenAPI `DiscoveryCandidate`. `evidence` and `observations` are DATA from the network, kept as the SERVER
/// sent them (free objects): the callers show them as text and never as instructions.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DiscoveryCandidate {
    pub id: String,
    pub ip: String,
    pub scope_id: String,
    #[serde(default)]
    pub site_id: Option<String>,
    pub state: DiscoveryCandidateState,
    #[serde(default)]
    pub match_kind: Option<DiscoveryCandidateMatchKind>,
    pub matched_asset_ids: Vec<String>,
    #[serde(default)]
    pub registered_asset_id: Option<String>,
    #[serde(default)]
    pub registered_resolution: Option<DiscoveryCandidateRegisteredResolution>,
    pub first_seen_at_unix_seconds: i64,
    pub last_seen_at_unix_seconds: i64,
    pub seen_count: i64,
    pub evidence: Value,
    #[serde(default)]
    pub identity_changed_at_unix_seconds: Option<i64>,
    pub revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observations: Option<Vec<Value>>,
}

/// OpenAPI `DiscoveryAssetDraft`: what a person types to create the asset of a candidate.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DiscoveryAssetDraft {
    pub hostname: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub display_name: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub vendor: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub platform: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub model: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub os_version: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub site_id: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub rack: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub tenant: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub asset_role: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub environment: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub criticality: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub status: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub tags: Option<Option<Vec<String>>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub custom_fields: Option<Option<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_serial: Option<bool>,
}

open_enum! {
    /// OpenAPI `DiscoveryRegisterInputResolution`; a value this client does not know is kept as `Other`.
    DiscoveryRegisterInputResolution {
        Create = "create",
        Link = "link",
    }
}

/// OpenAPI `DiscoveryRegisterInput`: `asset` for `create`, `asset_id` for `link`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DiscoveryRegisterInput {
    pub resolution: DiscoveryRegisterInputResolution,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub asset: Option<Option<DiscoveryAssetDraft>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub asset_id: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledge_ambiguity: Option<bool>,
}

open_enum! {
    /// OpenAPI `DiscoveryRegisterResultResolution`; a value this client does not know is kept as `Other`.
    DiscoveryRegisterResultResolution {
        Create = "create",
        Link = "link",
    }
}

open_enum! {
    /// OpenAPI `DiscoveryRegisterResultFilledItem`; a value this client does not know is kept as `Other`.
    DiscoveryRegisterResultFilledItem {
        SerialNumber = "serial_number",
        ManagementIp = "management_ip",
    }
}

/// OpenAPI `DiscoveryRegisterResult`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DiscoveryRegisterResult {
    pub candidate: DiscoveryCandidate,
    pub asset_id: String,
    pub resolution: DiscoveryRegisterResultResolution,
    pub filled: Vec<DiscoveryRegisterResultFilledItem>,
}

/// OpenAPI `StatusAgentPage`: a page of a list.
pub type StatusAgentPage = Page<StatusAgentPageItem>;

/// OpenAPI `AuditEventPage`: a page of a list.
pub type AuditEventPage = Page<AuditEvent>;

/// OpenAPI `OrganizationPage`: a page of a list.
pub type OrganizationPage = Page<Organization>;

/// OpenAPI `AccountPage`: a page of a list.
pub type AccountPage = Page<Account>;

open_enum! {
    /// OpenAPI `SearchResult.type`; a value this client does not know is kept as `Other`.
    SearchResultKind {
        Organization = "organization",
        Asset = "asset",
        User = "user",
    }
}

/// OpenAPI `SearchResult` (07-T15): one row of the global search.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SearchResult {
    pub r#type: SearchResultKind,
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub subtitle: Option<String>,
    pub status: String,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(default)]
    pub organization_name: Option<String>,
}

/// OpenAPI `SearchResultPage`: a page of a list.
pub type SearchResultPage = Page<SearchResult>;

/// OpenAPI `AccountMembershipPage`: a page of a list.
pub type AccountMembershipPage = Page<AccountMembership>;

/// OpenAPI `SessionPage`: a page of a list.
pub type SessionPage = Page<Session>;

/// OpenAPI `ServiceAccountPage`: a page of a list.
pub type ServiceAccountPage = Page<ServiceAccount>;

/// OpenAPI `ServiceTokenPage`: a page of a list.
pub type ServiceTokenPage = Page<ServiceToken>;

/// OpenAPI `MembershipPage`: a page of a list.
pub type MembershipPage = Page<Membership>;

/// OpenAPI `AssetPage`: a page of a list.
pub type AssetPage = Page<Asset>;

/// OpenAPI `OperatorGrantPage`: a page of a list.
pub type OperatorGrantPage = Page<OperatorGrant>;

/// OpenAPI `SitePage`: a page of a list.
pub type SitePage = Page<Site>;

/// OpenAPI `CredentialPage`: a page of a list.
pub type CredentialPage = Page<Credential>;

/// OpenAPI `AgentPage`: a page of a list.
pub type AgentPage = Page<Agent>;

/// OpenAPI `ProblemReportPage`: a page of a list.
pub type ProblemReportPage = Page<ProblemReport>;

/// OpenAPI `DeviceModelPage`: a page of a list.
pub type DeviceModelPage = Page<DeviceModelSummary>;

/// OpenAPI `ConfigVersionPage`: a page of a list.
pub type ConfigVersionPage = Page<ConfigVersion>;

/// OpenAPI `GitExportPage`: a page of a list.
pub type GitExportPage = Page<GitExportItem>;

/// OpenAPI `CollectionPage`: a page of a list.
pub type CollectionPage = Page<CollectionListItem>;

/// OpenAPI `SchedulePage`: a page of a list.
pub type SchedulePage = Page<Schedule>;

/// OpenAPI `ScheduleExecutionPage`: a page of a list.
pub type ScheduleExecutionPage = Page<Value>;

/// OpenAPI `ServerRunPage`: a page of a list.
pub type ServerRunPage = Page<ServerRun>;

/// OpenAPI `ChangeWindowPage`: a page of a list.
pub type ChangeWindowPage = Page<ChangeWindow>;

/// OpenAPI `PolicyPage`: a page of a list.
pub type PolicyPage = Page<PolicyListItem>;

/// OpenAPI `PolicyRevisionPage`: a page of a list.
pub type PolicyRevisionPage = Page<PolicyRevision>;

/// OpenAPI `PolicyExceptionPage`: a page of a list.
pub type PolicyExceptionPage = Page<PolicyException>;

/// OpenAPI `PolicySimulationHitPage`: a page of a list.
pub type PolicySimulationHitPage = Page<PolicySimulationHit>;

/// OpenAPI `AssetCompliancePage`: a page of a list.
pub type AssetCompliancePage = Page<AssetComplianceResult>;

/// OpenAPI `PolicyResultPage`: a page of a list.
pub type PolicyResultPage = Page<PolicyResult>;

/// OpenAPI `ComplianceChangePage`: a page of a list.
pub type ComplianceChangePage = Page<ComplianceChange>;

/// OpenAPI `NotificationChannelPage`: a page of a list.
pub type NotificationChannelPage = Page<NotificationChannel>;

/// OpenAPI `NotificationRulePage`: a page of a list.
pub type NotificationRulePage = Page<NotificationRule>;

/// OpenAPI `NotificationDeliveryPage`: a page of a list.
pub type NotificationDeliveryPage = Page<NotificationDelivery>;

/// OpenAPI `UserNotificationPage`: a page of a list.
pub type UserNotificationPage = Page<UserNotification>;

/// OpenAPI `NotificationDestinationPage`: a page of a list.
pub type NotificationDestinationPage = Page<NotificationDestination>;

/// OpenAPI `DiscoveryScopePage`: a page of a list.
pub type DiscoveryScopePage = Page<DiscoveryScope>;

/// OpenAPI `DiscoveryRunPage`: a page of a list.
pub type DiscoveryRunPage = Page<DiscoveryRun>;

open_enum! {
    /// OpenAPI `PortCheckMode`; a value this client does not know is kept as `Other`.
    PortCheckMode {
        Scope = "scope",
        Asset = "asset",
    }
}

/// OpenAPI `PortCheckRequest`: the `scope` form (`scope_id` and `ip`) or the `asset` form (`asset_id`).
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct PortCheckRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    pub ports: Vec<i64>,
}

open_enum! {
    /// OpenAPI `PortCheckReceiptState`; a value this client does not know is kept as `Other`.
    PortCheckReceiptState {
        Queued = "queued",
    }
}

/// OpenAPI `PortCheckReceipt`: the check was accepted (durable), not done.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PortCheckReceipt {
    pub id: String,
    pub state: PortCheckReceiptState,
    pub wait_reason: String,
    pub mode: PortCheckMode,
    pub scope_id: String,
    pub scope_revision: i64,
    pub authorized_until_unix_seconds: i64,
    pub created_at_unix_seconds: i64,
}

open_enum! {
    /// OpenAPI `PortCheckState`; a value this client does not know is kept as `Other`.
    PortCheckState {
        Queued = "queued",
        Running = "running",
        Completed = "completed",
        Failed = "failed",
        Cancelled = "cancelled",
        Expired = "expired",
    }
}

open_enum! {
    /// OpenAPI `PortCheckWaitReason`; a value this client does not know is kept as `Other`.
    PortCheckWaitReason {
        AgentOutdated = "agent_outdated",
        WaitingAgent = "waiting_agent",
        OrganizationSuspended = "organization_suspended",
    }
}

open_enum! {
    /// OpenAPI `PortCheckResultState`; a value this client does not know is kept as `Other`.
    PortCheckResultState {
        Open = "open",
        Closed = "closed",
        Filtered = "filtered",
        Unreachable = "unreachable",
    }
}

/// One port of the result of a check (`PortCheck.results`).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PortCheckResult {
    pub port: i64,
    pub state: PortCheckResultState,
    #[serde(default)]
    pub latency_ms: Option<i64>,
}

/// OpenAPI `PortCheck`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PortCheck {
    pub id: String,
    pub mode: PortCheckMode,
    pub scope_id: String,
    pub scope_revision: i64,
    #[serde(default)]
    pub asset_id: Option<String>,
    pub ip: String,
    pub ports: Vec<i64>,
    pub state: PortCheckState,
    #[serde(default)]
    pub wait_reason: Option<PortCheckWaitReason>,
    #[serde(default)]
    pub failure_code: Option<String>,
    pub results: Vec<PortCheckResult>,
    pub requested_by: String,
    pub authorized_until_unix_seconds: i64,
    pub created_at_unix_seconds: i64,
    #[serde(default)]
    pub started_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub finished_at_unix_seconds: Option<i64>,
    pub revision: i64,
}

/// OpenAPI `PortCheckPage`: a page of a list.
pub type PortCheckPage = Page<PortCheck>;

/// Query parameters of `listPortChecks`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListPortChecksQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
}

impl ListPortChecksQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "state", &self.state);
        pairs
    }
}

/// OpenAPI `DiscoveryCandidatePage`: a page of a list.
pub type DiscoveryCandidatePage = Page<DiscoveryCandidate>;

/// OpenAPI `LoginRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: Secret,
    /// Asked only while the account's second factor is ON (DEC-139); ignored while it is OFF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<Secret>,
}

/// OpenAPI `LoginResponse`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct LoginResponse {
    pub token: Secret,
    pub token_type: String,
    pub expires_in: i64,
    pub must_change_password: bool,
}

/// OpenAPI `ChangeCurrentPasswordRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeCurrentPasswordRequest {
    pub current_password: Secret,
    pub new_password: Secret,
    /// Required while the account's second factor is ON (DEC-139); ignored while it is OFF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<Secret>,
}

/// OpenAPI `RotateCurrentTotpRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RotateCurrentTotpRequest {
    pub current_password: Secret,
    pub current_totp: Secret,
    pub new_secret_base32: Secret,
    pub new_totp: Secret,
}

/// OpenAPI `DisableOwnMfaRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DisableOwnMfaRequest {
    pub current_password: Secret,
    pub totp: Secret,
}

/// OpenAPI `EnableOwnMfaRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct EnableOwnMfaRequest {
    pub current_password: Secret,
    pub new_secret_base32: Secret,
    pub new_totp: Secret,
}

/// OpenAPI `GetCurrentIdentityResponsePasswordCheckOrganizationsItem`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct GetCurrentIdentityResponsePasswordCheckOrganizationsItem {
    pub id: String,
    pub name: String,
}

/// OpenAPI `GetCurrentIdentityResponse`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct GetCurrentIdentityResponse {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub is_global_administrator: bool,
    #[serde(default)]
    pub email: Option<String>,
    pub revision: i64,
    #[serde(default)]
    pub last_login_at_unix_seconds: Option<i64>,
    pub must_change_password: bool,
    /// DEC-139: the account's second factor (TOTP) is on.
    pub mfa_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_check_organizations:
        Option<Vec<GetCurrentIdentityResponsePasswordCheckOrganizationsItem>>,
}

/// OpenAPI `UpdateOwnProfileRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct UpdateOwnProfileRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub email: Option<Option<String>>,
}

/// OpenAPI `CreateUserRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CreateUserRequest {
    pub username: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub email: Option<Option<String>>,
    pub display_name: String,
    pub password: Secret,
    pub totp_secret_base32: Secret,
    pub totp_code: Secret,
    pub is_global_administrator: bool,
}

open_enum! {
    /// OpenAPI `UpdateUserRequestStatus`; a value this client does not know is kept as `Other`.
    UpdateUserRequestStatus {
        Active = "active",
        Suspended = "suspended",
    }
}

/// OpenAPI `UpdateUserRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct UpdateUserRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<UpdateUserRequestStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub email: Option<Option<String>>,
}

/// OpenAPI `ChangeOrganizationPasswordCheckRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeOrganizationPasswordCheckRequest {
    pub enabled: bool,
}

/// OpenAPI `ChangeOrganizationSecondFactorPolicyRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ChangeOrganizationSecondFactorPolicyRequest {
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<Secret>,
    /// DEC-139: the fresh proof of an account whose second factor is OFF (only to turn the policy OFF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_password: Option<Secret>,
}

/// OpenAPI `CreateOrganizationRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CreateOrganizationRequest {
    pub name: String,
}

open_enum! {
    /// OpenAPI `UpdateOrganizationRequestStatus`; a value this client does not know is kept as `Other`.
    UpdateOrganizationRequestStatus {
        Active = "active",
        Suspended = "suspended",
    }
}

/// OpenAPI `UpdateOrganizationRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct UpdateOrganizationRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<UpdateOrganizationRequestStatus>,
}

/// OpenAPI `CreateOrganizationMembershipRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CreateOrganizationMembershipRequest {
    pub username: String,
    pub role: LocalRole,
}

open_enum! {
    /// OpenAPI `UpdateOrganizationMembershipRequestStatus`; a value this client does not know is kept as `Other`.
    UpdateOrganizationMembershipRequestStatus {
        Active = "active",
        Revoked = "revoked",
    }
}

/// OpenAPI `UpdateOrganizationMembershipRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct UpdateOrganizationMembershipRequest {
    pub role: LocalRole,
    pub status: UpdateOrganizationMembershipRequestStatus,
}

/// Answer of `importOrganizationAssets`: one of several shapes (the first that fits).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(untagged)]
pub enum ImportOrganizationAssetsResponse {
    AssetImportReport(AssetImportReport),
    AssetImportReceipt(AssetImportReceipt),
}

/// OpenAPI `CreateStatusScheduleRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CreateStatusScheduleRequest {
    pub agent_instance_id: String,
    pub asset_id: String,
    pub port: i64,
    pub interval_seconds: i64,
    pub next_due_at_unix_seconds: i64,
    pub expires_at_unix_seconds: i64,
    pub timeout_millis: i64,
}

open_enum! {
    /// OpenAPI `IssueAgentEnrollmentGrantRequestBindingMode`; a value this client does not know is kept as `Other`.
    IssueAgentEnrollmentGrantRequestBindingMode {
        Exclusive = "exclusive",
        Shared = "shared",
    }
}

/// OpenAPI `IssueAgentEnrollmentGrantRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Default)]
pub struct IssueAgentEnrollmentGrantRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_mode: Option<IssueAgentEnrollmentGrantRequestBindingMode>,
}

/// OpenAPI `UpdateStatusScheduleRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct UpdateStatusScheduleRequest {
    pub agent_instance_id: String,
    pub asset_id: String,
    pub port: i64,
    pub interval_seconds: i64,
    pub next_due_at_unix_seconds: i64,
    pub expires_at_unix_seconds: i64,
    pub timeout_millis: i64,
}

/// OpenAPI `ListOperatorGrantLimitsResponse`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ListOperatorGrantLimitsResponse {
    pub data: Vec<OperatorGrantLimit>,
}

/// OpenAPI `SetOperatorGrantLimitRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SetOperatorGrantLimitRequest {
    pub max_seconds: i64,
}

/// OpenAPI `GetAssetCredentialsResponse`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct GetAssetCredentialsResponse {
    pub data: Vec<AssetCredential>,
}

/// OpenAPI `ListAssetHostKeysResponse`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ListAssetHostKeysResponse {
    pub data: Vec<AssetHostKey>,
}

/// OpenAPI `ListAssetFactsResponse`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ListAssetFactsResponse {
    pub data: Vec<AssetFact>,
}

open_enum! {
    /// OpenAPI `CompareTextsRequestRepresentation`; a value this client does not know is kept as `Other`.
    CompareTextsRequestRepresentation {
        Normalized = "normalized",
        Sanitized = "sanitized",
        Raw = "raw",
    }
}

/// OpenAPI `CompareTextsRequest`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CompareTextsRequest {
    pub representation: CompareTextsRequestRepresentation,
    pub left: String,
    pub right: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volatile_patterns: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_patch: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_label: Option<String>,
}

/// Answer of `runSchedule`: one of several shapes (the first that fits).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(untagged)]
pub enum RunScheduleResponse {
    ScheduleRunReceipt(ScheduleRunReceipt),
    ScheduleServerRunReceipt(ScheduleServerRunReceipt),
}

open_enum! {
    /// OpenAPI `TestNotificationChannelResponseResult`; a value this client does not know is kept as `Other`.
    TestNotificationChannelResponseResult {
        Ok = "ok",
    }
}

/// OpenAPI `TestNotificationChannelResponse`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TestNotificationChannelResponse {
    pub result: TestNotificationChannelResponseResult,
}

// ---- query parameters -------------------------------------------------------------------------

/// Query parameters of `listOrganizationAssets`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListOrganizationAssetsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub q: Option<String>,
    pub status: Option<String>,
    pub observed_status: Option<String>,
    pub tag: Option<String>,
    pub site_id: Option<String>,
    pub vendor: Option<String>,
    pub sort: Option<String>,
    pub deleted: Option<String>,
}

impl ListOrganizationAssetsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "q", &self.q);
        push(&mut pairs, "status", &self.status);
        push(&mut pairs, "observed_status", &self.observed_status);
        push(&mut pairs, "tag", &self.tag);
        push(&mut pairs, "site_id", &self.site_id);
        push(&mut pairs, "vendor", &self.vendor);
        push(&mut pairs, "sort", &self.sort);
        push(&mut pairs, "deleted", &self.deleted);
        pairs
    }
}

/// Query parameters of `exportOrganizationAssets`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExportOrganizationAssetsQuery {
    pub q: Option<String>,
    pub status: Option<String>,
    pub observed_status: Option<String>,
    pub tag: Option<String>,
    pub site_id: Option<String>,
    pub vendor: Option<String>,
}

impl ExportOrganizationAssetsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "q", &self.q);
        push(&mut pairs, "status", &self.status);
        push(&mut pairs, "observed_status", &self.observed_status);
        push(&mut pairs, "tag", &self.tag);
        push(&mut pairs, "site_id", &self.site_id);
        push(&mut pairs, "vendor", &self.vendor);
        pairs
    }
}

/// Query parameters of `importOrganizationAssets`.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportOrganizationAssetsQuery {
    pub mode: String,
}

impl ImportOrganizationAssetsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push_required(&mut pairs, "mode", &self.mode);
        pairs
    }
}

/// Query parameters of `listOperatorGrants`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListOperatorGrantsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub user_id: Option<String>,
    pub capability: Option<String>,
    pub state: Option<String>,
}

impl ListOperatorGrantsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "user_id", &self.user_id);
        push(&mut pairs, "capability", &self.capability);
        push(&mut pairs, "state", &self.state);
        pairs
    }
}

/// Query parameters of `listSites`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListSitesQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub q: Option<String>,
}

impl ListSitesQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "q", &self.q);
        pairs
    }
}

/// Query parameters of `listCredentials`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListCredentialsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub q: Option<String>,
}

impl ListCredentialsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "q", &self.q);
        pairs
    }
}

/// Query parameters of `listAssetHostKeys`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListAssetHostKeysQuery {
    pub state: Option<String>,
}

impl ListAssetHostKeysQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "state", &self.state);
        pairs
    }
}

/// Query parameters of `getAgentLogs`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GetAgentLogsQuery {
    pub level: Option<String>,
    pub component: Option<String>,
    pub code: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub after: Option<String>,
    pub limit: Option<i64>,
}

impl GetAgentLogsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "level", &self.level);
        push(&mut pairs, "component", &self.component);
        push(&mut pairs, "code", &self.code);
        push(&mut pairs, "since", &self.since);
        push(&mut pairs, "until", &self.until);
        push(&mut pairs, "after", &self.after);
        push(&mut pairs, "limit", &self.limit);
        pairs
    }
}

/// Query parameters of `downloadAgentLogs`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DownloadAgentLogsQuery {
    pub level: Option<String>,
    pub component: Option<String>,
    pub code: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
}

impl DownloadAgentLogsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "level", &self.level);
        push(&mut pairs, "component", &self.component);
        push(&mut pairs, "code", &self.code);
        push(&mut pairs, "since", &self.since);
        push(&mut pairs, "until", &self.until);
        pairs
    }
}

/// Query parameters of `listOrganizationAuditEvents`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListOrganizationAuditEventsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub actor_id: Option<String>,
    pub action: Option<String>,
    pub outcome: Option<String>,
    pub from_unix_seconds: Option<i64>,
    pub to_unix_seconds: Option<i64>,
}

impl ListOrganizationAuditEventsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "actor_id", &self.actor_id);
        push(&mut pairs, "action", &self.action);
        push(&mut pairs, "outcome", &self.outcome);
        push(&mut pairs, "from_unix_seconds", &self.from_unix_seconds);
        push(&mut pairs, "to_unix_seconds", &self.to_unix_seconds);
        pairs
    }
}

/// Query parameters of `listAuditEvents`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListAuditEventsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub actor_id: Option<String>,
    pub action: Option<String>,
    pub outcome: Option<String>,
    pub from_unix_seconds: Option<i64>,
    pub to_unix_seconds: Option<i64>,
}

impl ListAuditEventsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "actor_id", &self.actor_id);
        push(&mut pairs, "action", &self.action);
        push(&mut pairs, "outcome", &self.outcome);
        push(&mut pairs, "from_unix_seconds", &self.from_unix_seconds);
        push(&mut pairs, "to_unix_seconds", &self.to_unix_seconds);
        pairs
    }
}

/// Query parameters of `searchGlobal`.
#[derive(Clone, Debug, PartialEq)]
pub struct SearchGlobalQuery {
    pub q: String,
    pub organization_id: Option<String>,
    pub r#type: Option<String>,
    pub cursor: Option<String>,
    pub limit: Option<i64>,
}

impl SearchGlobalQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push_required(&mut pairs, "q", &self.q);
        push(&mut pairs, "organization_id", &self.organization_id);
        push(&mut pairs, "type", &self.r#type);
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        pairs
    }
}

/// Query parameters of `listDeviceModels`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListDeviceModelsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub model_id: Option<String>,
}

impl ListDeviceModelsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "model_id", &self.model_id);
        pairs
    }
}

/// Query parameters of `getAssetVersionContent`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GetAssetVersionContentQuery {
    pub representation: Option<String>,
}

impl GetAssetVersionContentQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "representation", &self.representation);
        pairs
    }
}

/// Query parameters of `listCollections`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListCollectionsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub asset_id: Option<String>,
}

impl ListCollectionsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "asset_id", &self.asset_id);
        pairs
    }
}

/// Query parameters of `listGitDestinationExports`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListGitDestinationExportsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
}

impl ListGitDestinationExportsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "state", &self.state);
        pairs
    }
}

/// Query parameters of `listSchedules`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListSchedulesQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub kind: Option<String>,
    pub state: Option<String>,
    pub asset_id: Option<String>,
}

impl ListSchedulesQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "kind", &self.kind);
        push(&mut pairs, "state", &self.state);
        push(&mut pairs, "asset_id", &self.asset_id);
        pairs
    }
}

/// Query parameters of `listScheduleExecutions`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListScheduleExecutionsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub source: Option<String>,
}

impl ListScheduleExecutionsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "source", &self.source);
        pairs
    }
}

/// Query parameters of `listServerRuns`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListServerRunsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub kind: Option<String>,
    pub source: Option<String>,
}

impl ListServerRunsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "kind", &self.kind);
        push(&mut pairs, "source", &self.source);
        pairs
    }
}

/// Query parameters of `listChangeWindows`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListChangeWindowsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
    pub enabled: Option<bool>,
}

impl ListChangeWindowsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "state", &self.state);
        push(&mut pairs, "enabled", &self.enabled);
        pairs
    }
}

/// Query parameters of `evaluateChangeWindows`.
#[derive(Clone, Debug, PartialEq)]
pub struct EvaluateChangeWindowsQuery {
    pub asset: String,
    pub at: Option<i64>,
}

impl EvaluateChangeWindowsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push_required(&mut pairs, "asset", &self.asset);
        push(&mut pairs, "at", &self.at);
        pairs
    }
}

/// Query parameters of `listPolicies`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListPoliciesQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub status: Option<String>,
    pub mode: Option<String>,
    pub q: Option<String>,
}

impl ListPoliciesQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "status", &self.status);
        push(&mut pairs, "mode", &self.mode);
        push(&mut pairs, "q", &self.q);
        pairs
    }
}

/// Query parameters of `comparePolicyRevisions`.
#[derive(Clone, Debug, PartialEq)]
pub struct ComparePolicyRevisionsQuery {
    pub from: String,
    pub to: String,
}

impl ComparePolicyRevisionsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push_required(&mut pairs, "from", &self.from);
        push_required(&mut pairs, "to", &self.to);
        pairs
    }
}

/// Query parameters of `listPolicySimulationAffected`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListPolicySimulationAffectedQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub rule: Option<String>,
    pub outcome: Option<String>,
}

impl ListPolicySimulationAffectedQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "rule", &self.rule);
        push(&mut pairs, "outcome", &self.outcome);
        pairs
    }
}

/// Query parameters of `listPolicyExceptions`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListPolicyExceptionsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
}

impl ListPolicyExceptionsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "state", &self.state);
        pairs
    }
}

/// Query parameters of `listAssetCompliance`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListAssetComplianceQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub policy: Option<String>,
}

impl ListAssetComplianceQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "policy", &self.policy);
        pairs
    }
}

/// Query parameters of `listPolicyResults`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListPolicyResultsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub outcome: Option<String>,
    pub severity: Option<String>,
    pub site: Option<String>,
    pub rule: Option<String>,
}

impl ListPolicyResultsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "outcome", &self.outcome);
        push(&mut pairs, "severity", &self.severity);
        push(&mut pairs, "site", &self.site);
        push(&mut pairs, "rule", &self.rule);
        pairs
    }
}

/// Query parameters of `getComplianceSummary`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GetComplianceSummaryQuery {
    pub site: Option<String>,
    pub policy: Option<String>,
    pub days: Option<i64>,
}

impl GetComplianceSummaryQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "site", &self.site);
        push(&mut pairs, "policy", &self.policy);
        push(&mut pairs, "days", &self.days);
        pairs
    }
}

/// Query parameters of `listComplianceChanges`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListComplianceChangesQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub policy: Option<String>,
    pub asset: Option<String>,
    pub outcome: Option<String>,
}

impl ListComplianceChangesQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "policy", &self.policy);
        push(&mut pairs, "asset", &self.asset);
        push(&mut pairs, "outcome", &self.outcome);
        pairs
    }
}

/// Query parameters of `listAlerts`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListAlertsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
    pub severity: Option<String>,
    pub r#type: Option<String>,
    pub asset: Option<String>,
    pub agent: Option<String>,
    pub silenced: Option<bool>,
}

impl ListAlertsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "state", &self.state);
        push(&mut pairs, "severity", &self.severity);
        push(&mut pairs, "type", &self.r#type);
        push(&mut pairs, "asset", &self.asset);
        push(&mut pairs, "agent", &self.agent);
        push(&mut pairs, "silenced", &self.silenced);
        pairs
    }
}

/// Query parameters of `listNotificationDeliveries`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListNotificationDeliveriesQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
    pub channel: Option<String>,
    pub alert: Option<String>,
}

impl ListNotificationDeliveriesQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "state", &self.state);
        push(&mut pairs, "channel", &self.channel);
        push(&mut pairs, "alert", &self.alert);
        pairs
    }
}

/// Query parameters of `listNotifications`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListNotificationsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub unread: Option<bool>,
    pub severity: Option<String>,
    pub kind: Option<String>,
}

impl ListNotificationsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "unread", &self.unread);
        push(&mut pairs, "severity", &self.severity);
        push(&mut pairs, "kind", &self.kind);
        pairs
    }
}

/// Query parameters of `listChanges`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListChangesQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
    pub asset: Option<String>,
    pub origin: Option<String>,
    pub rule: Option<String>,
}

impl ListChangesQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "state", &self.state);
        push(&mut pairs, "asset", &self.asset);
        push(&mut pairs, "origin", &self.origin);
        push(&mut pairs, "rule", &self.rule);
        pairs
    }
}

/// Query parameters of `listChangeCycleBlocks`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListChangeCycleBlocksQuery {
    pub released: Option<bool>,
}

impl ListChangeCycleBlocksQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "released", &self.released);
        pairs
    }
}

/// Query parameters of `listWriteAuthorizations`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListWriteAuthorizationsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub change: Option<String>,
    pub state: Option<String>,
}

impl ListWriteAuthorizationsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "change", &self.change);
        push(&mut pairs, "state", &self.state);
        pairs
    }
}

/// Query parameters of `listServiceAccounts`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListServiceAccountsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
    pub q: Option<String>,
}

impl ListServiceAccountsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "state", &self.state);
        push(&mut pairs, "q", &self.q);
        pairs
    }
}

/// Query parameters of `listDiscoveryRuns`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListDiscoveryRunsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
    pub scope: Option<String>,
}

impl ListDiscoveryRunsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "state", &self.state);
        push(&mut pairs, "scope", &self.scope);
        pairs
    }
}

/// Query parameters of `listDiscoveryRunCandidates`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListDiscoveryRunCandidatesQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
    pub network: Option<String>,
}

impl ListDiscoveryRunCandidatesQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "state", &self.state);
        push(&mut pairs, "network", &self.network);
        pairs
    }
}

/// Query parameters of `listDiscoveryCandidates`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListDiscoveryCandidatesQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
    pub scope: Option<String>,
    pub run: Option<String>,
    pub network: Option<String>,
}

impl ListDiscoveryCandidatesQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "state", &self.state);
        push(&mut pairs, "scope", &self.scope);
        push(&mut pairs, "run", &self.run);
        push(&mut pairs, "network", &self.network);
        pairs
    }
}

// ---------------------------------------------------------------------------------------------
// Topology (05-T5). What a neighbor announces is DATA from the network: show it as text.
// ---------------------------------------------------------------------------------------------

open_enum! {
    /// OpenAPI `TopologyEnd.kind`; a value this client does not know is kept as `Other`.
    TopologyEndKind {
        Asset = "asset",
        Neighbor = "neighbor",
    }
}

/// OpenAPI `TopologyEnd`: one end of a link.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyEnd {
    pub node_id: String,
    pub port: String,
    #[serde(default)]
    pub name: Option<String>,
    pub kind: TopologyEndKind,
    #[serde(default)]
    pub asset_id: Option<String>,
}

open_enum! {
    /// OpenAPI `TopologyLink.source`; a value this client does not know is kept as `Other`.
    TopologyLinkSource {
        Lldp = "lldp",
        Cdp = "cdp",
        SnmpLldpMib = "snmp_lldp_mib",
        Inferred = "inferred",
        Manual = "manual",
    }
}

open_enum! {
    /// OpenAPI `TopologyLink.protocol`; a value this client does not know is kept as `Other`.
    TopologyLinkProtocol {
        Lldp = "lldp",
        Cdp = "cdp",
    }
}

open_enum! {
    /// OpenAPI `TopologyLink.confidence`; a value this client does not know is kept as `Other`.
    TopologyLinkConfidence {
        High = "high",
        Medium = "medium",
        Low = "low",
        Asserted = "asserted",
    }
}

open_enum! {
    /// OpenAPI `TopologyLink.state`; a value this client does not know is kept as `Other`.
    TopologyLinkState {
        Active = "active",
        Conflict = "conflict",
        Rejected = "rejected",
        Removed = "removed",
        Replaced = "replaced",
    }
}

/// OpenAPI `TopologyLink`. `stale` is derived at read time from the last observation.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyLink {
    pub id: String,
    pub a: TopologyEnd,
    pub b: TopologyEnd,
    pub source: TopologyLinkSource,
    #[serde(default)]
    pub protocol: Option<TopologyLinkProtocol>,
    pub confidence: TopologyLinkConfidence,
    pub state: TopologyLinkState,
    pub stale: bool,
    #[serde(default)]
    pub first_observed_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub last_observed_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub observed_by_a_unix_seconds: Option<i64>,
    #[serde(default)]
    pub observed_by_b_unix_seconds: Option<i64>,
    #[serde(default)]
    pub note: Option<String>,
    pub revision: i64,
}

open_enum! {
    /// OpenAPI `TopologyObservation.source`; a value this client does not know is kept as `Other`.
    TopologyObservationSource {
        SnmpLldpMib = "snmp_lldp_mib",
        SessionLldp = "session_lldp",
        SessionCdp = "session_cdp",
    }
}

/// OpenAPI `TopologyObservation`: what one asset reported about a link (the chassis and the address only for who sees them).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyObservation {
    pub reporter_asset_id: String,
    pub source: TopologyObservationSource,
    pub complete: bool,
    pub local_port: String,
    pub remote_port: String,
    #[serde(default)]
    pub remote_chassis_id: Option<String>,
    #[serde(default)]
    pub remote_mgmt_address: Option<String>,
    pub observed_at_unix_seconds: i64,
}

/// OpenAPI `TopologyLinkDetail`: a link with up to 20 observations.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyLinkDetail {
    pub id: String,
    pub a: TopologyEnd,
    pub b: TopologyEnd,
    pub source: TopologyLinkSource,
    #[serde(default)]
    pub protocol: Option<String>,
    pub confidence: TopologyLinkConfidence,
    pub state: TopologyLinkState,
    pub stale: bool,
    #[serde(default)]
    pub first_observed_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub last_observed_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub observed_by_a_unix_seconds: Option<i64>,
    #[serde(default)]
    pub observed_by_b_unix_seconds: Option<i64>,
    #[serde(default)]
    pub note: Option<String>,
    pub revision: i64,
    pub observations: Vec<TopologyObservation>,
}

/// OpenAPI `TopologyLinkPage`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyLinkPage {
    pub data: Vec<TopologyLink>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// OpenAPI `TopologyEndInput`: exactly one of `node_id` or `asset_id`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct TopologyEndInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
}

/// OpenAPI `TopologyLinkInput`: a manual link.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyLinkInput {
    pub a: TopologyEndInput,
    pub b: TopologyEndInput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// OpenAPI `TopologyLinkPatch`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyLinkPatch {
    pub note: String,
}

open_enum! {
    /// OpenAPI `TopologyResolveInput.decision`; a value this client does not know is kept as `Other`.
    TopologyResolveInputDecision {
        Accept = "accept",
        Reject = "reject",
    }
}

/// OpenAPI `TopologyResolveInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyResolveInput {
    pub decision: TopologyResolveInputDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

open_enum! {
    /// OpenAPI `TopologyNode.bound_by`; a value this client does not know is kept as `Other`.
    TopologyNodeBoundBy {
        Evidence = "evidence",
        Manual = "manual",
    }
}

/// OpenAPI `TopologyNode`. `chassis_id` and `mgmt_address` are null for an unmanaged neighbor when the caller is a Reader.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyNode {
    pub id: String,
    pub kind: TopologyEndKind,
    #[serde(default)]
    pub asset_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub site_id: Option<String>,
    #[serde(default)]
    pub chassis_id: Option<String>,
    #[serde(default)]
    pub mgmt_address: Option<String>,
    #[serde(default)]
    pub bound_asset_id: Option<String>,
    #[serde(default)]
    pub suggested_asset_id: Option<String>,
    #[serde(default)]
    pub bound_by: Option<TopologyNodeBoundBy>,
    pub unbound: bool,
    pub last_seen_at_unix_seconds: i64,
}

/// OpenAPI `TopologyNodePage`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyNodePage {
    pub data: Vec<TopologyNode>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// OpenAPI `TopologyCluster`: the nodes of one site, as counts.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyCluster {
    #[serde(default)]
    pub site_id: Option<String>,
    pub managed_nodes: i64,
    pub unmanaged_nodes: i64,
}

/// OpenAPI `TopologyGraph`: `truncated` says that something was left out (never silent).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyGraph {
    pub nodes: Vec<TopologyNode>,
    pub links: Vec<TopologyLink>,
    pub clusters: Vec<TopologyCluster>,
    pub grouped: bool,
    pub node_count: i64,
    pub link_count: i64,
    pub truncated: bool,
    pub omitted_nodes: i64,
    pub omitted_links: i64,
    pub generated_at_unix_seconds: i64,
    #[serde(default)]
    pub latest_observation_at_unix_seconds: Option<i64>,
    pub stale_after_seconds: i64,
}

/// OpenAPI `TopologyBindInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyBindInput {
    pub asset_id: String,
}

/// OpenAPI `TopologyBindResult`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyBindResult {
    pub node_id: String,
    #[serde(default)]
    pub asset_id: Option<String>,
    #[serde(default)]
    pub bound_by: Option<String>,
    #[serde(default)]
    pub unbound: Option<bool>,
}

/// OpenAPI `TopologyRefreshInput`: exactly one of `asset_ids` (1 to 50) or `site_id`; the model is named (there is no
/// asset-to-model link yet).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyRefreshInput {
    pub model_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
}

/// An asset of `TopologyRefreshResult.accepted`: its `neighbors.collect` job.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyRefreshAccepted {
    pub asset_id: String,
    pub job_id: String,
}

open_enum! {
    /// OpenAPI `TopologyRefreshResult.refused[].reason`; a value this client does not know is kept as `Other`.
    TopologyRefreshRefusedReason {
        NotAuthorized = "not_authorized",
        NotServed = "not_served",
        ModelWithoutNeighbors = "model_without_neighbors",
        AgentOutdated = "agent_outdated",
        AlreadyRunning = "already_running",
    }
}

/// An asset of `TopologyRefreshResult.refused`, with the reason (nothing disappears in silence).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyRefreshRefused {
    pub asset_id: String,
    pub reason: TopologyRefreshRefusedReason,
}

/// OpenAPI `TopologyRefreshResult`: the receipt (the jobs were accepted, not done).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologyRefreshResult {
    pub id: String,
    pub accepted_at_unix_seconds: i64,
    pub accepted: Vec<TopologyRefreshAccepted>,
    pub refused: Vec<TopologyRefreshRefused>,
}

/// OpenAPI `TopologySettings`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologySettings {
    pub stale_after_seconds: i64,
    pub revision: i64,
}

/// OpenAPI `TopologySettingsInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TopologySettingsInput {
    pub stale_after_seconds: i64,
}

/// OpenAPI `AssetNeighbors`: the live links of the asset (each one also carries `port` and `peer`, which this model
/// leaves to the generic fields of `TopologyLink`) and the last neighbors collection that completed.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AssetNeighbors {
    pub data: Vec<TopologyLink>,
    #[serde(default)]
    pub last_refresh_at_unix_seconds: Option<i64>,
}

/// Query parameters of `getTopologyGraph`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GetTopologyGraphQuery {
    pub site: Option<String>,
    pub focus: Option<String>,
    pub depth: Option<i64>,
    pub include_stale: Option<bool>,
    pub limit: Option<i64>,
    pub group: Option<String>,
    pub expand: Option<String>,
}

impl GetTopologyGraphQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "site", &self.site);
        push(&mut pairs, "focus", &self.focus);
        push(&mut pairs, "depth", &self.depth);
        push(&mut pairs, "include_stale", &self.include_stale);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "group", &self.group);
        push(&mut pairs, "expand", &self.expand);
        pairs
    }
}

/// Query parameters of `listTopologyLinks`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListTopologyLinksQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
    pub source: Option<String>,
    pub confidence: Option<String>,
    pub asset: Option<String>,
    pub include_stale: Option<bool>,
}

impl ListTopologyLinksQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "state", &self.state);
        push(&mut pairs, "source", &self.source);
        push(&mut pairs, "confidence", &self.confidence);
        push(&mut pairs, "asset", &self.asset);
        push(&mut pairs, "include_stale", &self.include_stale);
        pairs
    }
}

/// Query parameters of `listTopologyNodes`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListTopologyNodesQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub kind: Option<String>,
    pub unbound: Option<bool>,
}

impl ListTopologyNodesQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "kind", &self.kind);
        push(&mut pairs, "unbound", &self.unbound);
        pairs
    }
}

/// OpenAPI `TerminalSessionInput`: the request of a read-only terminal session (`mode` is `read` or absent; `write` is
/// `422 terminal_mode_unsupported`).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TerminalSessionInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<i64>,
}

/// OpenAPI `TerminalSessionCreated`. The `ticket` is a secret shown once (`None` in a repetition of the same
/// `Idempotency-Key`): it goes in the first frame of the WebSocket, never in a URL.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TerminalSessionCreated {
    pub id: String,
    pub asset_id: String,
    pub state: String,
    pub mode: String,
    pub transport: String,
    #[serde(default)]
    pub ticket: Option<Secret>,
    pub ticket_expires_at_unix_seconds: i64,
    pub ws_path: String,
    pub subprotocol: String,
    pub idle_seconds: i64,
    pub max_seconds: i64,
    pub recording: bool,
}

/// The `read` member of `TerminalAvailability`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TerminalReadAvailability {
    pub available: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

/// OpenAPI `TerminalAvailability`: information for the screen, never authorization.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TerminalAvailability {
    pub agent_online: bool,
    pub read: TerminalReadAvailability,
    pub telnet_available: bool,
}

/// One credential of `TerminalCredentials`. `label` is "leitura declarada pelo administrador": the SERVER cannot
/// verify the privilege at the equipment.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TerminalCredential {
    pub credential_id: String,
    pub name: String,
    pub kind: String,
    pub priority: i64,
    pub declared_by: String,
    pub declared_at_unix_seconds: i64,
    pub label: String,
}

/// OpenAPI `TerminalCredentials`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TerminalCredentials {
    pub credentials: Vec<TerminalCredential>,
    pub revision: i64,
}

/// OpenAPI `TerminalCredentialsInput`: the declaration needs `declaration: true` and a fresh TOTP code.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TerminalCredentialsInput {
    pub credential_ids: Vec<String>,
    pub declaration: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<Secret>,
    /// DEC-139: the fresh proof of an account whose second factor is OFF (its current password).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_password: Option<Secret>,
}

/// OpenAPI `TerminalSession`: metadata and counts of bytes only (never a key or an output).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TerminalSession {
    pub id: String,
    pub asset_id: String,
    pub user_id: String,
    pub mode: String,
    pub transport: String,
    pub reason: String,
    pub state: String,
    #[serde(default)]
    pub close_reason: Option<String>,
    pub idle_seconds: i64,
    pub max_seconds: i64,
    pub recording: bool,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub created_at_unix_seconds: i64,
    #[serde(default)]
    pub opened_at_unix_seconds: Option<i64>,
    #[serde(default)]
    pub ended_at_unix_seconds: Option<i64>,
}

/// OpenAPI `TerminalSessionPage`.
pub type TerminalSessionPage = Page<TerminalSession>;

/// OpenAPI `TerminalSessionClosing`: `closing` while the relay closes it, or the final state.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TerminalSessionClosing {
    pub id: String,
    pub state: String,
}

/// OpenAPI `TerminalSettings`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TerminalSettings {
    pub telnet_enabled: bool,
    pub recording_enabled: bool,
    pub idle_seconds: i64,
    pub max_seconds: i64,
    pub revision: i64,
    pub recording_available: bool,
}

/// OpenAPI `TerminalSettingsInput`: turning Telnet or the recording ON needs a fresh TOTP code.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct TerminalSettingsInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telnet_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<Secret>,
    /// DEC-139: the fresh proof of an account whose second factor is OFF (its current password).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_password: Option<Secret>,
}

/// Query parameters of `listTerminalSessions`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListTerminalSessionsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
    pub asset: Option<String>,
    pub user: Option<String>,
    pub mode: Option<String>,
}

impl ListTerminalSessionsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "state", &self.state);
        push(&mut pairs, "asset", &self.asset);
        push(&mut pairs, "user", &self.user);
        push(&mut pairs, "mode", &self.mode);
        pairs
    }
}

/// Where the WebSocket of the terminal is. A REST client does not speak WebSocket: it says where to connect and with
/// which subprotocol, and the caller opens the socket with a WebSocket library, sending `{"t":"hello","ticket":"..."}` as
/// the first frame (the ticket never goes in the URL).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TerminalWebSocket {
    pub url: String,
    pub subprotocol: &'static str,
}

/// OpenAPI `AutomationSettings` (07-T18).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AutomationSettings {
    pub enabled: bool,
    pub offline_write_enabled: bool,
    pub max_valid_for_seconds: i64,
    pub row_version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
}

/// OpenAPI `AutomationSettingsInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AutomationSettingsInput {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<Secret>,
    /// DEC-139: the fresh proof of an account whose second factor is OFF (its current password).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_password: Option<Secret>,
}

/// OpenAPI `AutomationScope`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct AutomationScope {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
}

/// OpenAPI `AutomationRun`: the last decision of the engine about an authorization.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AutomationRun {
    pub outcome: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outside_window: Option<bool>,
    pub at_unix_seconds: i64,
}

/// OpenAPI `AutomationAuthorization`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AutomationAuthorization {
    pub id: String,
    pub revision: i64,
    pub state: String,
    pub policy_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_name: Option<String>,
    pub rule_id: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_reason: Option<String>,
    pub scope: AutomationScope,
    pub allow_offline: bool,
    pub authorized_by: String,
    pub authorized_at_unix_seconds: i64,
    pub valid_until_unix_seconds: i64,
    pub inactive_owner: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run: Option<AutomationRun>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancelled_changes: Option<i64>,
}

/// OpenAPI `AutomationAuthorizationInput`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AutomationAuthorizationInput {
    pub policy_id: String,
    pub rule_id: String,
    pub scope: AutomationScope,
    pub allow_offline: bool,
    pub valid_for_seconds: i64,
}

/// OpenAPI `AutomationAuthorizationPage`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AutomationAuthorizationPage {
    pub data: Vec<AutomationAuthorization>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// Query parameters of `listAutomationAuthorizations`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListAutomationAuthorizationsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
    pub policy: Option<String>,
}

impl ListAutomationAuthorizationsQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push(&mut pairs, "cursor", &self.cursor);
        push(&mut pairs, "limit", &self.limit);
        push(&mut pairs, "state", &self.state);
        push(&mut pairs, "policy", &self.policy);
        pairs
    }
}

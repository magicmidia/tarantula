//! The operations of `protocol/admin.openapi.yaml`, one row each. `tests/coverage.rs` reads the OpenAPI and
//! fails when a row is missing, extra, or differs in method, route, `Idempotency-Key`, `If-Match`,
//! `x-idempotent-by-nature`, `x-read-only`, `security` or `x-service-access`, and when a row has no method in
//! `Client` (`snake_case(operationId)`). A new operation costs ONE row here and one method in `api/`.

use crate::operation::Operation;

pub static LOGIN: Operation = Operation {
    id: "login",
    method: "POST",
    path: "/auth/login",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: false,
    service_access: "denied",
};

pub static CHANGE_CURRENT_PASSWORD: Operation = Operation {
    id: "changeCurrentPassword",
    method: "POST",
    path: "/auth/password",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static ROTATE_CURRENT_TOTP: Operation = Operation {
    id: "rotateCurrentTotp",
    method: "POST",
    path: "/auth/totp",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static DISABLE_OWN_MFA: Operation = Operation {
    id: "disableOwnMfa",
    method: "POST",
    path: "/auth/mfa/disable",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static ENABLE_OWN_MFA: Operation = Operation {
    id: "enableOwnMfa",
    method: "POST",
    path: "/auth/mfa/enable",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_CURRENT_IDENTITY: Operation = Operation {
    id: "getCurrentIdentity",
    method: "GET",
    path: "/auth/me",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static UPDATE_OWN_PROFILE: Operation = Operation {
    id: "updateOwnProfile",
    method: "PATCH",
    path: "/auth/me",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_OWN_SESSIONS: Operation = Operation {
    id: "listOwnSessions",
    method: "GET",
    path: "/auth/sessions",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static REVOKE_OTHER_SESSIONS: Operation = Operation {
    id: "revokeOtherSessions",
    method: "POST",
    path: "/auth/sessions/revoke-others",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static REVOKE_OWN_SESSION: Operation = Operation {
    id: "revokeOwnSession",
    method: "DELETE",
    path: "/auth/sessions/{sessionId}",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LOGOUT: Operation = Operation {
    id: "logout",
    method: "POST",
    path: "/auth/logout",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_USERS: Operation = Operation {
    id: "listUsers",
    method: "GET",
    path: "/users",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static CREATE_USER: Operation = Operation {
    id: "createUser",
    method: "POST",
    path: "/users",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_USER: Operation = Operation {
    id: "getUser",
    method: "GET",
    path: "/users/{userId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static UPDATE_USER: Operation = Operation {
    id: "updateUser",
    method: "PATCH",
    path: "/users/{userId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_USER_MEMBERSHIPS: Operation = Operation {
    id: "listUserMemberships",
    method: "GET",
    path: "/users/{userId}/memberships",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_USER_SESSIONS: Operation = Operation {
    id: "listUserSessions",
    method: "GET",
    path: "/users/{userId}/sessions",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static REVOKE_USER_SESSIONS: Operation = Operation {
    id: "revokeUserSessions",
    method: "DELETE",
    path: "/users/{userId}/sessions",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static REVOKE_USER_SESSION: Operation = Operation {
    id: "revokeUserSession",
    method: "DELETE",
    path: "/users/{userId}/sessions/{sessionId}",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_ROLE_CATALOG: Operation = Operation {
    id: "getRoleCatalog",
    method: "GET",
    path: "/roles",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static SEARCH_GLOBAL: Operation = Operation {
    id: "searchGlobal",
    method: "GET",
    path: "/search",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_INSTANCE_SETTINGS: Operation = Operation {
    id: "getInstanceSettings",
    method: "GET",
    path: "/instance",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static CHANGE_INSTANCE_SETTINGS: Operation = Operation {
    id: "changeInstanceSettings",
    method: "PATCH",
    path: "/instance",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_MAINTENANCE: Operation = Operation {
    id: "getMaintenance",
    method: "GET",
    path: "/maintenance",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static CHANGE_MAINTENANCE: Operation = Operation {
    id: "changeMaintenance",
    method: "PATCH",
    path: "/maintenance",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_PASSWORD_CHECK_SETTINGS: Operation = Operation {
    id: "getPasswordCheckSettings",
    method: "GET",
    path: "/password-check",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static CHANGE_PASSWORD_CHECK_SETTINGS: Operation = Operation {
    id: "changePasswordCheckSettings",
    method: "PATCH",
    path: "/password-check",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_ORGANIZATION_PASSWORD_CHECK: Operation = Operation {
    id: "getOrganizationPasswordCheck",
    method: "GET",
    path: "/organizations/{organizationId}/password-check",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CHANGE_ORGANIZATION_PASSWORD_CHECK: Operation = Operation {
    id: "changeOrganizationPasswordCheck",
    method: "PATCH",
    path: "/organizations/{organizationId}/password-check",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_ORGANIZATION_SECOND_FACTOR_POLICY: Operation = Operation {
    id: "getOrganizationSecondFactorPolicy",
    method: "GET",
    path: "/organizations/{organizationId}/second-factor-policy",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static CHANGE_ORGANIZATION_SECOND_FACTOR_POLICY: Operation = Operation {
    id: "changeOrganizationSecondFactorPolicy",
    method: "PATCH",
    path: "/organizations/{organizationId}/second-factor-policy",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_RECOVERY_MATERIAL_STATE: Operation = Operation {
    id: "getRecoveryMaterialState",
    method: "GET",
    path: "/recovery-material",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_RESTORE_HOLD: Operation = Operation {
    id: "getRestoreHold",
    method: "GET",
    path: "/restore-hold",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static RELEASE_RESTORE_HOLD: Operation = Operation {
    id: "releaseRestoreHold",
    method: "POST",
    path: "/restore-hold/release",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_ORGANIZATIONS: Operation = Operation {
    id: "listOrganizations",
    method: "GET",
    path: "/organizations",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static CREATE_ORGANIZATION: Operation = Operation {
    id: "createOrganization",
    method: "POST",
    path: "/organizations",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_ORGANIZATION: Operation = Operation {
    id: "getOrganization",
    method: "GET",
    path: "/organizations/{organizationId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UPDATE_ORGANIZATION: Operation = Operation {
    id: "updateOrganization",
    method: "PATCH",
    path: "/organizations/{organizationId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_ORGANIZATION_MEMBERSHIPS: Operation = Operation {
    id: "listOrganizationMemberships",
    method: "GET",
    path: "/organizations/{organizationId}/memberships",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_ORGANIZATION_MEMBERSHIP: Operation = Operation {
    id: "createOrganizationMembership",
    method: "POST",
    path: "/organizations/{organizationId}/memberships",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UPDATE_ORGANIZATION_MEMBERSHIP: Operation = Operation {
    id: "updateOrganizationMembership",
    method: "PATCH",
    path: "/organizations/{organizationId}/memberships/{userId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static SUMMARIZE_ORGANIZATION_ASSETS: Operation = Operation {
    id: "summarizeOrganizationAssets",
    method: "GET",
    path: "/organizations/{organizationId}/assets/summary",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_ORGANIZATION_ASSETS: Operation = Operation {
    id: "listOrganizationAssets",
    method: "GET",
    path: "/organizations/{organizationId}/assets",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_ORGANIZATION_ASSET: Operation = Operation {
    id: "createOrganizationAsset",
    method: "POST",
    path: "/organizations/{organizationId}/assets",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static EXPORT_ORGANIZATION_ASSETS: Operation = Operation {
    id: "exportOrganizationAssets",
    method: "GET",
    path: "/organizations/{organizationId}/assets/export",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static IMPORT_ORGANIZATION_ASSETS: Operation = Operation {
    id: "importOrganizationAssets",
    method: "POST",
    path: "/organizations/{organizationId}/assets/import",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_ORGANIZATION_ASSET: Operation = Operation {
    id: "getOrganizationAsset",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static DELETE_ORGANIZATION_ASSET: Operation = Operation {
    id: "deleteOrganizationAsset",
    method: "DELETE",
    path: "/organizations/{organizationId}/assets/{assetId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UPDATE_ORGANIZATION_ASSET: Operation = Operation {
    id: "updateOrganizationAsset",
    method: "PATCH",
    path: "/organizations/{organizationId}/assets/{assetId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static RESTORE_ORGANIZATION_ASSET: Operation = Operation {
    id: "restoreOrganizationAsset",
    method: "POST",
    path: "/organizations/{organizationId}/assets/{assetId}/restore",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_STATUS_SCHEDULES: Operation = Operation {
    id: "listStatusSchedules",
    method: "GET",
    path: "/organizations/{organizationId}/status-schedules",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_STATUS_SCHEDULE: Operation = Operation {
    id: "createStatusSchedule",
    method: "POST",
    path: "/organizations/{organizationId}/status-schedules",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_AGENT_ENROLLMENT_GRANTS: Operation = Operation {
    id: "listAgentEnrollmentGrants",
    method: "GET",
    path: "/organizations/{organizationId}/agent-enrollment-grants",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static ISSUE_AGENT_ENROLLMENT_GRANT: Operation = Operation {
    id: "issueAgentEnrollmentGrant",
    method: "POST",
    path: "/organizations/{organizationId}/agent-enrollment-grants",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REVOKE_AGENT_ENROLLMENT_GRANT: Operation = Operation {
    id: "revokeAgentEnrollmentGrant",
    method: "DELETE",
    path: "/organizations/{organizationId}/agent-enrollment-grants/{grantId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_STATUS_AGENTS: Operation = Operation {
    id: "listStatusAgents",
    method: "GET",
    path: "/organizations/{organizationId}/status-agents",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UPDATE_STATUS_SCHEDULE: Operation = Operation {
    id: "updateStatusSchedule",
    method: "PATCH",
    path: "/organizations/{organizationId}/status-schedules/{scheduleId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REVOKE_STATUS_SCHEDULE: Operation = Operation {
    id: "revokeStatusSchedule",
    method: "DELETE",
    path: "/organizations/{organizationId}/status-schedules/{scheduleId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_MY_OPERATOR_GRANTS: Operation = Operation {
    id: "listMyOperatorGrants",
    method: "GET",
    path: "/auth/me/grants",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_OPERATOR_GRANTS: Operation = Operation {
    id: "listOperatorGrants",
    method: "GET",
    path: "/organizations/{organizationId}/operator-grants",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_OPERATOR_GRANT: Operation = Operation {
    id: "createOperatorGrant",
    method: "POST",
    path: "/organizations/{organizationId}/operator-grants",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_OPERATOR_GRANT: Operation = Operation {
    id: "getOperatorGrant",
    method: "GET",
    path: "/organizations/{organizationId}/operator-grants/{grantId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UPDATE_OPERATOR_GRANT: Operation = Operation {
    id: "updateOperatorGrant",
    method: "PATCH",
    path: "/organizations/{organizationId}/operator-grants/{grantId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REVOKE_OPERATOR_GRANT: Operation = Operation {
    id: "revokeOperatorGrant",
    method: "DELETE",
    path: "/organizations/{organizationId}/operator-grants/{grantId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_OPERATOR_GRANT_LIMITS: Operation = Operation {
    id: "listOperatorGrantLimits",
    method: "GET",
    path: "/organizations/{organizationId}/operator-grant-limits",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static SET_OPERATOR_GRANT_LIMIT: Operation = Operation {
    id: "setOperatorGrantLimit",
    method: "PUT",
    path: "/organizations/{organizationId}/operator-grant-limits/{capability}",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_SITES: Operation = Operation {
    id: "listSites",
    method: "GET",
    path: "/organizations/{organizationId}/sites",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_SITE: Operation = Operation {
    id: "createSite",
    method: "POST",
    path: "/organizations/{organizationId}/sites",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_SITE: Operation = Operation {
    id: "getSite",
    method: "GET",
    path: "/organizations/{organizationId}/sites/{siteId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UPDATE_SITE: Operation = Operation {
    id: "updateSite",
    method: "PATCH",
    path: "/organizations/{organizationId}/sites/{siteId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static DELETE_SITE: Operation = Operation {
    id: "deleteSite",
    method: "DELETE",
    path: "/organizations/{organizationId}/sites/{siteId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_CREDENTIALS: Operation = Operation {
    id: "listCredentials",
    method: "GET",
    path: "/organizations/{organizationId}/credentials",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_CREDENTIAL: Operation = Operation {
    id: "createCredential",
    method: "POST",
    path: "/organizations/{organizationId}/credentials",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_CREDENTIAL: Operation = Operation {
    id: "getCredential",
    method: "GET",
    path: "/organizations/{organizationId}/credentials/{credentialId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UPDATE_CREDENTIAL: Operation = Operation {
    id: "updateCredential",
    method: "PATCH",
    path: "/organizations/{organizationId}/credentials/{credentialId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static DELETE_CREDENTIAL: Operation = Operation {
    id: "deleteCredential",
    method: "DELETE",
    path: "/organizations/{organizationId}/credentials/{credentialId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REPLACE_CREDENTIAL_SECRET: Operation = Operation {
    id: "replaceCredentialSecret",
    method: "PUT",
    path: "/organizations/{organizationId}/credentials/{credentialId}/secret",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_ASSET_CREDENTIALS: Operation = Operation {
    id: "getAssetCredentials",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}/credentials",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LINK_ASSET_CREDENTIAL: Operation = Operation {
    id: "linkAssetCredential",
    method: "POST",
    path: "/organizations/{organizationId}/assets/{assetId}/credentials",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UPDATE_ASSET_CREDENTIAL: Operation = Operation {
    id: "updateAssetCredential",
    method: "PATCH",
    path: "/organizations/{organizationId}/assets/{assetId}/credentials/{credentialId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UNLINK_ASSET_CREDENTIAL: Operation = Operation {
    id: "unlinkAssetCredential",
    method: "DELETE",
    path: "/organizations/{organizationId}/assets/{assetId}/credentials/{credentialId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_ASSET_HOST_KEYS: Operation = Operation {
    id: "listAssetHostKeys",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}/host-keys",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REGISTER_ASSET_HOST_KEY: Operation = Operation {
    id: "registerAssetHostKey",
    method: "POST",
    path: "/organizations/{organizationId}/assets/{assetId}/host-keys",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static DECIDE_ASSET_HOST_KEY: Operation = Operation {
    id: "decideAssetHostKey",
    method: "PATCH",
    path: "/organizations/{organizationId}/assets/{assetId}/host-keys/{hostKeyId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_ASSET_SNMP_ENGINE: Operation = Operation {
    id: "getAssetSnmpEngine",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}/snmp-engine",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static DECIDE_ASSET_SNMP_ENGINE: Operation = Operation {
    id: "decideAssetSnmpEngine",
    method: "PATCH",
    path: "/organizations/{organizationId}/assets/{assetId}/snmp-engine",
    idempotency_key: false,
    if_match: true,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_ASSET_REST_TRUST: Operation = Operation {
    id: "getAssetRestTrust",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}/rest-trust",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static SET_ASSET_REST_TRUST: Operation = Operation {
    id: "setAssetRestTrust",
    method: "PUT",
    path: "/organizations/{organizationId}/assets/{assetId}/rest-trust",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REVOKE_ASSET_REST_TRUST: Operation = Operation {
    id: "revokeAssetRestTrust",
    method: "DELETE",
    path: "/organizations/{organizationId}/assets/{assetId}/rest-trust",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_AGENTS: Operation = Operation {
    id: "listAgents",
    method: "GET",
    path: "/organizations/{organizationId}/agents",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_AGENT: Operation = Operation {
    id: "getAgent",
    method: "GET",
    path: "/organizations/{organizationId}/agents/{agentId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UPDATE_AGENT: Operation = Operation {
    id: "updateAgent",
    method: "PATCH",
    path: "/organizations/{organizationId}/agents/{agentId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REVOKE_AGENT_BINDING: Operation = Operation {
    id: "revokeAgentBinding",
    method: "POST",
    path: "/organizations/{organizationId}/agents/{agentId}/revoke-binding",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static REVOKE_AGENT_IDENTITY: Operation = Operation {
    id: "revokeAgentIdentity",
    method: "POST",
    path: "/organizations/{organizationId}/agents/{agentId}/revoke-identity",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static RECONFIRM_AGENT_BINDING: Operation = Operation {
    id: "reconfirmAgentBinding",
    method: "POST",
    path: "/organizations/{organizationId}/agents/{agentId}/reconfirm-binding",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static ISSUE_AGENT_REENROLLMENT_GRANT: Operation = Operation {
    id: "issueAgentReenrollmentGrant",
    method: "POST",
    path: "/organizations/{organizationId}/agents/{agentId}/reenrollment-grants",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_AGENT_BINDINGS: Operation = Operation {
    id: "getAgentBindings",
    method: "GET",
    path: "/organizations/{organizationId}/agents/{agentId}/bindings",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_AGENT_LOGS: Operation = Operation {
    id: "getAgentLogs",
    method: "GET",
    path: "/organizations/{organizationId}/agents/{agentId}/logs",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static DOWNLOAD_AGENT_LOGS: Operation = Operation {
    id: "downloadAgentLogs",
    method: "GET",
    path: "/organizations/{organizationId}/agents/{agentId}/logs/download",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_PROBLEM_REPORTS: Operation = Operation {
    id: "listProblemReports",
    method: "GET",
    path: "/organizations/{organizationId}/problem-reports",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static CREATE_PROBLEM_REPORT: Operation = Operation {
    id: "createProblemReport",
    method: "POST",
    path: "/organizations/{organizationId}/problem-reports",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_PROBLEM_REPORT: Operation = Operation {
    id: "getProblemReport",
    method: "GET",
    path: "/organizations/{organizationId}/problem-reports/{reportId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static DOWNLOAD_PROBLEM_REPORT: Operation = Operation {
    id: "downloadProblemReport",
    method: "GET",
    path: "/organizations/{organizationId}/problem-reports/{reportId}/download",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_ORGANIZATION_AUDIT_EVENTS: Operation = Operation {
    id: "listOrganizationAuditEvents",
    method: "GET",
    path: "/organizations/{organizationId}/audit-events",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_AUDIT_EVENTS: Operation = Operation {
    id: "listAuditEvents",
    method: "GET",
    path: "/audit-events",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_CHANGELOG: Operation = Operation {
    id: "getChangelog",
    method: "GET",
    path: "/changelog",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_DEVICE_MODELS: Operation = Operation {
    id: "listDeviceModels",
    method: "GET",
    path: "/models",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_DEVICE_MODEL: Operation = Operation {
    id: "getDeviceModel",
    method: "GET",
    path: "/models/{modelSha256}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_ASSET_VERSIONS: Operation = Operation {
    id: "listAssetVersions",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}/versions",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_ASSET_VERSION: Operation = Operation {
    id: "getAssetVersion",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}/versions/{versionId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_ASSET_VERSION_CONTENT: Operation = Operation {
    id: "getAssetVersionContent",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}/versions/{versionId}/content",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_ASSET_CONFIGURATION: Operation = Operation {
    id: "getAssetConfiguration",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}/configuration",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_ASSET_FACTS: Operation = Operation {
    id: "listAssetFacts",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}/facts",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static COMPARE_TEXTS: Operation = Operation {
    id: "compareTexts",
    method: "POST",
    path: "/organizations/{organizationId}/diff",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: true,
    authenticated: true,
    service_access: "role",
};

pub static GET_ORGANIZATION_TRANSPORT_POLICY: Operation = Operation {
    id: "getOrganizationTransportPolicy",
    method: "GET",
    path: "/organizations/{organizationId}/transport-policy",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static PUT_ORGANIZATION_TRANSPORT_POLICY: Operation = Operation {
    id: "putOrganizationTransportPolicy",
    method: "PUT",
    path: "/organizations/{organizationId}/transport-policy",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_RETENTION_POLICY: Operation = Operation {
    id: "getRetentionPolicy",
    method: "GET",
    path: "/organizations/{organizationId}/retention-policy",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static PUT_RETENTION_POLICY: Operation = Operation {
    id: "putRetentionPolicy",
    method: "PUT",
    path: "/organizations/{organizationId}/retention-policy",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_RETENTION_ESTIMATE: Operation = Operation {
    id: "getRetentionEstimate",
    method: "GET",
    path: "/organizations/{organizationId}/retention/estimate",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static WHAT_IF_RETENTION: Operation = Operation {
    id: "whatIfRetention",
    method: "POST",
    path: "/organizations/{organizationId}/retention/what-if",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static RUN_RETENTION: Operation = Operation {
    id: "runRetention",
    method: "POST",
    path: "/organizations/{organizationId}/retention/runs",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static PROTECT_CONFIG_VERSION: Operation = Operation {
    id: "protectConfigVersion",
    method: "PUT",
    path: "/organizations/{organizationId}/assets/{assetId}/versions/{versionId}/protection",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UNPROTECT_CONFIG_VERSION: Operation = Operation {
    id: "unprotectConfigVersion",
    method: "DELETE",
    path: "/organizations/{organizationId}/assets/{assetId}/versions/{versionId}/protection",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static RESTORE_CONFIG_VERSION: Operation = Operation {
    id: "restoreConfigVersion",
    method: "POST",
    path: "/organizations/{organizationId}/assets/{assetId}/versions/{versionId}/restore",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_CREDENTIAL_DELIVERY_POLICY: Operation = Operation {
    id: "getCredentialDeliveryPolicy",
    method: "GET",
    path: "/organizations/{organizationId}/credential-policy",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static PUT_CREDENTIAL_DELIVERY_POLICY: Operation = Operation {
    id: "putCredentialDeliveryPolicy",
    method: "PUT",
    path: "/organizations/{organizationId}/credential-policy",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_ASSET_TRANSPORT_POLICY: Operation = Operation {
    id: "getAssetTransportPolicy",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}/transport-policy",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static PATCH_ASSET_TRANSPORT_POLICY: Operation = Operation {
    id: "patchAssetTransportPolicy",
    method: "PATCH",
    path: "/organizations/{organizationId}/assets/{assetId}/transport-policy",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_COLLECTIONS: Operation = Operation {
    id: "listCollections",
    method: "GET",
    path: "/organizations/{organizationId}/collections",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_COLLECTION: Operation = Operation {
    id: "createCollection",
    method: "POST",
    path: "/organizations/{organizationId}/collections",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_COLLECTION: Operation = Operation {
    id: "getCollection",
    method: "GET",
    path: "/organizations/{organizationId}/collections/{collectionId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CANCEL_COLLECTION: Operation = Operation {
    id: "cancelCollection",
    method: "POST",
    path: "/organizations/{organizationId}/collections/{collectionId}/cancel",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static RESOLVE_UNCERTAIN_JOB: Operation = Operation {
    id: "resolveUncertainJob",
    method: "POST",
    path: "/organizations/{organizationId}/collections/{collectionId}/jobs/{jobId}/resolution",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_GIT_DESTINATIONS: Operation = Operation {
    id: "listGitDestinations",
    method: "GET",
    path: "/organizations/{organizationId}/git-destinations",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_GIT_DESTINATION: Operation = Operation {
    id: "createGitDestination",
    method: "POST",
    path: "/organizations/{organizationId}/git-destinations",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_GIT_DESTINATION: Operation = Operation {
    id: "getGitDestination",
    method: "GET",
    path: "/organizations/{organizationId}/git-destinations/{destinationId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UPDATE_GIT_DESTINATION: Operation = Operation {
    id: "updateGitDestination",
    method: "PATCH",
    path: "/organizations/{organizationId}/git-destinations/{destinationId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static DELETE_GIT_DESTINATION: Operation = Operation {
    id: "deleteGitDestination",
    method: "DELETE",
    path: "/organizations/{organizationId}/git-destinations/{destinationId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static TEST_GIT_DESTINATION: Operation = Operation {
    id: "testGitDestination",
    method: "POST",
    path: "/organizations/{organizationId}/git-destinations/{destinationId}/test",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static RUN_GIT_DESTINATION: Operation = Operation {
    id: "runGitDestination",
    method: "POST",
    path: "/organizations/{organizationId}/git-destinations/{destinationId}/run",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static ACKNOWLEDGE_GIT_DESTINATION_DIVERGENCE: Operation = Operation {
    id: "acknowledgeGitDestinationDivergence",
    method: "POST",
    path: "/organizations/{organizationId}/git-destinations/{destinationId}/acknowledge-divergence",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_GIT_DESTINATION_EXPORTS: Operation = Operation {
    id: "listGitDestinationExports",
    method: "GET",
    path: "/organizations/{organizationId}/git-destinations/{destinationId}/exports",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_SCHEDULES: Operation = Operation {
    id: "listSchedules",
    method: "GET",
    path: "/organizations/{organizationId}/schedules",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_SCHEDULE: Operation = Operation {
    id: "createSchedule",
    method: "POST",
    path: "/organizations/{organizationId}/schedules",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_SCHEDULE: Operation = Operation {
    id: "getSchedule",
    method: "GET",
    path: "/organizations/{organizationId}/schedules/{scheduleId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REPLACE_SCHEDULE: Operation = Operation {
    id: "replaceSchedule",
    method: "PUT",
    path: "/organizations/{organizationId}/schedules/{scheduleId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REMOVE_SCHEDULE: Operation = Operation {
    id: "removeSchedule",
    method: "DELETE",
    path: "/organizations/{organizationId}/schedules/{scheduleId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static PAUSE_SCHEDULE: Operation = Operation {
    id: "pauseSchedule",
    method: "POST",
    path: "/organizations/{organizationId}/schedules/{scheduleId}/pause",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static RESUME_SCHEDULE: Operation = Operation {
    id: "resumeSchedule",
    method: "POST",
    path: "/organizations/{organizationId}/schedules/{scheduleId}/resume",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static RUN_SCHEDULE: Operation = Operation {
    id: "runSchedule",
    method: "POST",
    path: "/organizations/{organizationId}/schedules/{scheduleId}/run",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_SCHEDULE_EXECUTIONS: Operation = Operation {
    id: "listScheduleExecutions",
    method: "GET",
    path: "/organizations/{organizationId}/schedules/{scheduleId}/executions",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CANCEL_SCHEDULE_EXECUTION: Operation = Operation {
    id: "cancelScheduleExecution",
    method: "POST",
    path: "/organizations/{organizationId}/schedules/{scheduleId}/executions/{executionId}/cancel",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_SERVER_RUNS: Operation = Operation {
    id: "listServerRuns",
    method: "GET",
    path: "/organizations/{organizationId}/server-runs",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_CHANGE_WINDOWS: Operation = Operation {
    id: "listChangeWindows",
    method: "GET",
    path: "/organizations/{organizationId}/change-windows",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_CHANGE_WINDOW: Operation = Operation {
    id: "createChangeWindow",
    method: "POST",
    path: "/organizations/{organizationId}/change-windows",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static EVALUATE_CHANGE_WINDOWS: Operation = Operation {
    id: "evaluateChangeWindows",
    method: "GET",
    path: "/organizations/{organizationId}/change-windows/evaluate",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_CHANGE_WINDOW: Operation = Operation {
    id: "getChangeWindow",
    method: "GET",
    path: "/organizations/{organizationId}/change-windows/{windowId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REPLACE_CHANGE_WINDOW: Operation = Operation {
    id: "replaceChangeWindow",
    method: "PUT",
    path: "/organizations/{organizationId}/change-windows/{windowId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REMOVE_CHANGE_WINDOW: Operation = Operation {
    id: "removeChangeWindow",
    method: "DELETE",
    path: "/organizations/{organizationId}/change-windows/{windowId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_SCHEDULE_POLICY: Operation = Operation {
    id: "getSchedulePolicy",
    method: "GET",
    path: "/organizations/{organizationId}/schedule-policy",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UPDATE_SCHEDULE_POLICY: Operation = Operation {
    id: "updateSchedulePolicy",
    method: "PUT",
    path: "/organizations/{organizationId}/schedule-policy",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_POLICIES: Operation = Operation {
    id: "listPolicies",
    method: "GET",
    path: "/organizations/{organizationId}/policies",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_POLICY: Operation = Operation {
    id: "createPolicy",
    method: "POST",
    path: "/organizations/{organizationId}/policies",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_POLICY: Operation = Operation {
    id: "getPolicy",
    method: "GET",
    path: "/organizations/{organizationId}/policies/{policyId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_POLICY_REVISIONS: Operation = Operation {
    id: "listPolicyRevisions",
    method: "GET",
    path: "/organizations/{organizationId}/policies/{policyId}/revisions",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static COMPARE_POLICY_REVISIONS: Operation = Operation {
    id: "comparePolicyRevisions",
    method: "GET",
    path: "/organizations/{organizationId}/policies/{policyId}/revisions/diff",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_POLICY_REVISION: Operation = Operation {
    id: "getPolicyRevision",
    method: "GET",
    path: "/organizations/{organizationId}/policies/{policyId}/revisions/{revision}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UPDATE_POLICY_DRAFT: Operation = Operation {
    id: "updatePolicyDraft",
    method: "PUT",
    path: "/organizations/{organizationId}/policies/{policyId}/draft",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static RESTORE_POLICY_DRAFT: Operation = Operation {
    id: "restorePolicyDraft",
    method: "POST",
    path: "/organizations/{organizationId}/policies/{policyId}/draft",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static DISCARD_POLICY_DRAFT: Operation = Operation {
    id: "discardPolicyDraft",
    method: "DELETE",
    path: "/organizations/{organizationId}/policies/{policyId}/draft",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static PUBLISH_POLICY: Operation = Operation {
    id: "publishPolicy",
    method: "POST",
    path: "/organizations/{organizationId}/policies/{policyId}/publish",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static RETIRE_POLICY: Operation = Operation {
    id: "retirePolicy",
    method: "POST",
    path: "/organizations/{organizationId}/policies/{policyId}/retire",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static DUPLICATE_POLICY: Operation = Operation {
    id: "duplicatePolicy",
    method: "POST",
    path: "/organizations/{organizationId}/policies/{policyId}/duplicate",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static SIMULATE_POLICY: Operation = Operation {
    id: "simulatePolicy",
    method: "POST",
    path: "/organizations/{organizationId}/policies/{policyId}/simulate",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_POLICY_SIMULATION: Operation = Operation {
    id: "getPolicySimulation",
    method: "GET",
    path: "/organizations/{organizationId}/policies/{policyId}/simulations/{simulationId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_POLICY_SIMULATION_AFFECTED: Operation = Operation {
    id: "listPolicySimulationAffected",
    method: "GET",
    path: "/organizations/{organizationId}/policies/{policyId}/simulations/{simulationId}/affected",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CANCEL_POLICY_SIMULATION: Operation = Operation {
    id: "cancelPolicySimulation",
    method: "POST",
    path: "/organizations/{organizationId}/policies/{policyId}/simulations/{simulationId}/cancel",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static IMPORT_POLICY_REFERENCE: Operation = Operation {
    id: "importPolicyReference",
    method: "POST",
    path: "/organizations/{organizationId}/policies/{policyId}/import-reference",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: true,
    authenticated: true,
    service_access: "role",
};

pub static GENERATE_POLICY_FROM_DIFF: Operation = Operation {
    id: "generatePolicyFromDiff",
    method: "POST",
    path: "/organizations/{organizationId}/policies/{policyId}/from-diff",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: true,
    authenticated: true,
    service_access: "role",
};

pub static LIST_POLICY_EXCEPTIONS: Operation = Operation {
    id: "listPolicyExceptions",
    method: "GET",
    path: "/organizations/{organizationId}/policies/{policyId}/exceptions",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_POLICY_EXCEPTION: Operation = Operation {
    id: "createPolicyException",
    method: "POST",
    path: "/organizations/{organizationId}/policies/{policyId}/exceptions",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REVOKE_POLICY_EXCEPTION: Operation = Operation {
    id: "revokePolicyException",
    method: "DELETE",
    path: "/organizations/{organizationId}/policies/{policyId}/exceptions/{exceptionId}",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_ASSET_COMPLIANCE: Operation = Operation {
    id: "listAssetCompliance",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}/compliance",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_POLICY_RESULTS: Operation = Operation {
    id: "listPolicyResults",
    method: "GET",
    path: "/organizations/{organizationId}/policies/{policyId}/results",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_COMPLIANCE_SUMMARY: Operation = Operation {
    id: "getComplianceSummary",
    method: "GET",
    path: "/organizations/{organizationId}/compliance/summary",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_COMPLIANCE_CHANGES: Operation = Operation {
    id: "listComplianceChanges",
    method: "GET",
    path: "/organizations/{organizationId}/compliance/changes",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_ALERTS: Operation = Operation {
    id: "listAlerts",
    method: "GET",
    path: "/organizations/{organizationId}/alerts",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_ALERT: Operation = Operation {
    id: "getAlert",
    method: "GET",
    path: "/organizations/{organizationId}/alerts/{alertId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static ACKNOWLEDGE_ALERT: Operation = Operation {
    id: "acknowledgeAlert",
    method: "POST",
    path: "/organizations/{organizationId}/alerts/{alertId}/acknowledge",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static SILENCE_ALERT: Operation = Operation {
    id: "silenceAlert",
    method: "POST",
    path: "/organizations/{organizationId}/alerts/{alertId}/silence",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static RESOLVE_ALERT: Operation = Operation {
    id: "resolveAlert",
    method: "POST",
    path: "/organizations/{organizationId}/alerts/{alertId}/resolve",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_ALERT_SETTINGS: Operation = Operation {
    id: "getAlertSettings",
    method: "GET",
    path: "/organizations/{organizationId}/alert-settings",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static PUT_ALERT_SETTINGS: Operation = Operation {
    id: "putAlertSettings",
    method: "PUT",
    path: "/organizations/{organizationId}/alert-settings",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_NOTIFICATION_CHANNELS: Operation = Operation {
    id: "listNotificationChannels",
    method: "GET",
    path: "/organizations/{organizationId}/notification-channels",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_NOTIFICATION_CHANNEL: Operation = Operation {
    id: "createNotificationChannel",
    method: "POST",
    path: "/organizations/{organizationId}/notification-channels",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_NOTIFICATION_CHANNEL: Operation = Operation {
    id: "getNotificationChannel",
    method: "GET",
    path: "/organizations/{organizationId}/notification-channels/{channelId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REPLACE_NOTIFICATION_CHANNEL: Operation = Operation {
    id: "replaceNotificationChannel",
    method: "PUT",
    path: "/organizations/{organizationId}/notification-channels/{channelId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static DELETE_NOTIFICATION_CHANNEL: Operation = Operation {
    id: "deleteNotificationChannel",
    method: "DELETE",
    path: "/organizations/{organizationId}/notification-channels/{channelId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static TEST_NOTIFICATION_CHANNEL: Operation = Operation {
    id: "testNotificationChannel",
    method: "POST",
    path: "/organizations/{organizationId}/notification-channels/{channelId}/test",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_NOTIFICATION_RULES: Operation = Operation {
    id: "listNotificationRules",
    method: "GET",
    path: "/organizations/{organizationId}/notification-rules",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_NOTIFICATION_RULE: Operation = Operation {
    id: "createNotificationRule",
    method: "POST",
    path: "/organizations/{organizationId}/notification-rules",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REPLACE_NOTIFICATION_RULE: Operation = Operation {
    id: "replaceNotificationRule",
    method: "PUT",
    path: "/organizations/{organizationId}/notification-rules/{ruleId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static DELETE_NOTIFICATION_RULE: Operation = Operation {
    id: "deleteNotificationRule",
    method: "DELETE",
    path: "/organizations/{organizationId}/notification-rules/{ruleId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_NOTIFICATION_DELIVERIES: Operation = Operation {
    id: "listNotificationDeliveries",
    method: "GET",
    path: "/organizations/{organizationId}/notification-deliveries",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static RETRY_NOTIFICATION_DELIVERY: Operation = Operation {
    id: "retryNotificationDelivery",
    method: "POST",
    path: "/organizations/{organizationId}/notification-deliveries/{deliveryId}/retry",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_NOTIFICATIONS: Operation = Operation {
    id: "listNotifications",
    method: "GET",
    path: "/organizations/{organizationId}/notifications",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_UNREAD_NOTIFICATION_COUNT: Operation = Operation {
    id: "getUnreadNotificationCount",
    method: "GET",
    path: "/organizations/{organizationId}/notifications/unread-count",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static READ_ALL_NOTIFICATIONS: Operation = Operation {
    id: "readAllNotifications",
    method: "POST",
    path: "/organizations/{organizationId}/notifications/read-all",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static READ_NOTIFICATION: Operation = Operation {
    id: "readNotification",
    method: "POST",
    path: "/organizations/{organizationId}/notifications/{notificationId}/read",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_NOTIFICATION_DESTINATIONS: Operation = Operation {
    id: "listNotificationDestinations",
    method: "GET",
    path: "/notification-destinations",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static CREATE_NOTIFICATION_DESTINATION: Operation = Operation {
    id: "createNotificationDestination",
    method: "POST",
    path: "/notification-destinations",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static REPLACE_NOTIFICATION_DESTINATION: Operation = Operation {
    id: "replaceNotificationDestination",
    method: "PUT",
    path: "/notification-destinations/{destinationId}",
    idempotency_key: false,
    if_match: true,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static DELETE_NOTIFICATION_DESTINATION: Operation = Operation {
    id: "deleteNotificationDestination",
    method: "DELETE",
    path: "/notification-destinations/{destinationId}",
    idempotency_key: false,
    if_match: true,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static PREVIEW_CHANGE: Operation = Operation {
    id: "previewChange",
    method: "POST",
    path: "/organizations/{organizationId}/changes/preview",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_CHANGES: Operation = Operation {
    id: "listChanges",
    method: "GET",
    path: "/organizations/{organizationId}/changes",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_CHANGE: Operation = Operation {
    id: "createChange",
    method: "POST",
    path: "/organizations/{organizationId}/changes",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_CHANGE: Operation = Operation {
    id: "getChange",
    method: "GET",
    path: "/organizations/{organizationId}/changes/{changeId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static PREVIEW_EXISTING_CHANGE: Operation = Operation {
    id: "previewExistingChange",
    method: "POST",
    path: "/organizations/{organizationId}/changes/{changeId}/preview",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CONFIRM_CHANGE: Operation = Operation {
    id: "confirmChange",
    method: "POST",
    path: "/organizations/{organizationId}/changes/{changeId}/confirm",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static CANCEL_CHANGE: Operation = Operation {
    id: "cancelChange",
    method: "POST",
    path: "/organizations/{organizationId}/changes/{changeId}/cancel",
    idempotency_key: false,
    if_match: true,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static RESOLVE_CHANGE: Operation = Operation {
    id: "resolveChange",
    method: "POST",
    path: "/organizations/{organizationId}/changes/{changeId}/resolve",
    idempotency_key: false,
    if_match: true,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_CHANGE_CYCLE_BLOCKS: Operation = Operation {
    id: "listChangeCycleBlocks",
    method: "GET",
    path: "/organizations/{organizationId}/change-cycle-blocks",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static RELEASE_CHANGE_CYCLE_BLOCK: Operation = Operation {
    id: "releaseChangeCycleBlock",
    method: "POST",
    path: "/organizations/{organizationId}/change-cycle-blocks/{blockId}/release",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_CHANGE_SETTINGS: Operation = Operation {
    id: "getChangeSettings",
    method: "GET",
    path: "/organizations/{organizationId}/change-settings",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static PUT_CHANGE_SETTINGS: Operation = Operation {
    id: "putChangeSettings",
    method: "PUT",
    path: "/organizations/{organizationId}/change-settings",
    idempotency_key: false,
    if_match: true,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_WRITE_POLICY: Operation = Operation {
    id: "getWritePolicy",
    method: "GET",
    path: "/organizations/{organizationId}/write-policy",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static PUT_WRITE_POLICY: Operation = Operation {
    id: "putWritePolicy",
    method: "PUT",
    path: "/organizations/{organizationId}/write-policy",
    idempotency_key: false,
    if_match: true,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_AUTOMATION_SETTINGS: Operation = Operation {
    id: "getAutomationSettings",
    method: "GET",
    path: "/organizations/{organizationId}/automation-settings",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static PUT_AUTOMATION_SETTINGS: Operation = Operation {
    id: "putAutomationSettings",
    method: "PUT",
    path: "/organizations/{organizationId}/automation-settings",
    idempotency_key: false,
    if_match: true,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_AUTOMATION_AUTHORIZATIONS: Operation = Operation {
    id: "listAutomationAuthorizations",
    method: "GET",
    path: "/organizations/{organizationId}/automation-authorizations",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static CREATE_AUTOMATION_AUTHORIZATION: Operation = Operation {
    id: "createAutomationAuthorization",
    method: "POST",
    path: "/organizations/{organizationId}/automation-authorizations",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_AUTOMATION_AUTHORIZATION: Operation = Operation {
    id: "getAutomationAuthorization",
    method: "GET",
    path: "/organizations/{organizationId}/automation-authorizations/{authorizationId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static RENEW_AUTOMATION_AUTHORIZATION: Operation = Operation {
    id: "renewAutomationAuthorization",
    method: "PUT",
    path: "/organizations/{organizationId}/automation-authorizations/{authorizationId}",
    idempotency_key: false,
    if_match: true,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static REVOKE_AUTOMATION_AUTHORIZATION: Operation = Operation {
    id: "revokeAutomationAuthorization",
    method: "DELETE",
    path: "/organizations/{organizationId}/automation-authorizations/{authorizationId}",
    idempotency_key: false,
    if_match: true,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_WRITE_AUTHORIZATIONS: Operation = Operation {
    id: "listWriteAuthorizations",
    method: "GET",
    path: "/organizations/{organizationId}/write-authorizations",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_WRITE_AUTHORIZATION: Operation = Operation {
    id: "getWriteAuthorization",
    method: "GET",
    path: "/organizations/{organizationId}/write-authorizations/{authorizationId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REVOKE_WRITE_AUTHORIZATION: Operation = Operation {
    id: "revokeWriteAuthorization",
    method: "POST",
    path: "/organizations/{organizationId}/write-authorizations/{authorizationId}/revoke",
    idempotency_key: false,
    if_match: true,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_SERVICE_ACCOUNTS: Operation = Operation {
    id: "listServiceAccounts",
    method: "GET",
    path: "/organizations/{organizationId}/service-accounts",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static CREATE_SERVICE_ACCOUNT: Operation = Operation {
    id: "createServiceAccount",
    method: "POST",
    path: "/organizations/{organizationId}/service-accounts",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_SERVICE_ACCOUNT: Operation = Operation {
    id: "getServiceAccount",
    method: "GET",
    path: "/organizations/{organizationId}/service-accounts/{serviceAccountId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static UPDATE_SERVICE_ACCOUNT: Operation = Operation {
    id: "updateServiceAccount",
    method: "PATCH",
    path: "/organizations/{organizationId}/service-accounts/{serviceAccountId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static REVOKE_SERVICE_ACCOUNT: Operation = Operation {
    id: "revokeServiceAccount",
    method: "DELETE",
    path: "/organizations/{organizationId}/service-accounts/{serviceAccountId}",
    idempotency_key: false,
    if_match: true,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static ADOPT_SERVICE_ACCOUNT: Operation = Operation {
    id: "adoptServiceAccount",
    method: "POST",
    path: "/organizations/{organizationId}/service-accounts/{serviceAccountId}/adopt",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_SERVICE_ACCOUNT_TOKENS: Operation = Operation {
    id: "listServiceAccountTokens",
    method: "GET",
    path: "/organizations/{organizationId}/service-accounts/{serviceAccountId}/tokens",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static ISSUE_SERVICE_ACCOUNT_TOKEN: Operation = Operation {
    id: "issueServiceAccountToken",
    method: "POST",
    path: "/organizations/{organizationId}/service-accounts/{serviceAccountId}/tokens",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static REVOKE_SERVICE_ACCOUNT_TOKEN: Operation = Operation {
    id: "revokeServiceAccountToken",
    method: "DELETE",
    path: "/organizations/{organizationId}/service-accounts/{serviceAccountId}/tokens/{tokenId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_OWN_SERVICE_TOKEN: Operation = Operation {
    id: "getOwnServiceToken",
    method: "GET",
    path: "/auth/service-token",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "self",
};

pub static LIST_DISCOVERY_SCOPES: Operation = Operation {
    id: "listDiscoveryScopes",
    method: "GET",
    path: "/organizations/{organizationId}/discovery-scopes",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_DISCOVERY_SCOPE: Operation = Operation {
    id: "createDiscoveryScope",
    method: "POST",
    path: "/organizations/{organizationId}/discovery-scopes",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_DISCOVERY_SCOPE: Operation = Operation {
    id: "getDiscoveryScope",
    method: "GET",
    path: "/organizations/{organizationId}/discovery-scopes/{scopeId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UPDATE_DISCOVERY_SCOPE: Operation = Operation {
    id: "updateDiscoveryScope",
    method: "PUT",
    path: "/organizations/{organizationId}/discovery-scopes/{scopeId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static REMOVE_DISCOVERY_SCOPE: Operation = Operation {
    id: "removeDiscoveryScope",
    method: "DELETE",
    path: "/organizations/{organizationId}/discovery-scopes/{scopeId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_DISCOVERY_RUNS: Operation = Operation {
    id: "listDiscoveryRuns",
    method: "GET",
    path: "/organizations/{organizationId}/discovery-runs",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_DISCOVERY_RUN: Operation = Operation {
    id: "createDiscoveryRun",
    method: "POST",
    path: "/organizations/{organizationId}/discovery-runs",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_DISCOVERY_RUN: Operation = Operation {
    id: "getDiscoveryRun",
    method: "GET",
    path: "/organizations/{organizationId}/discovery-runs/{runId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CANCEL_DISCOVERY_RUN: Operation = Operation {
    id: "cancelDiscoveryRun",
    method: "POST",
    path: "/organizations/{organizationId}/discovery-runs/{runId}/cancel",
    idempotency_key: false,
    if_match: true,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_PORT_CHECKS: Operation = Operation {
    id: "listPortChecks",
    method: "GET",
    path: "/organizations/{organizationId}/port-checks",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_PORT_CHECK: Operation = Operation {
    id: "createPortCheck",
    method: "POST",
    path: "/organizations/{organizationId}/port-checks",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_PORT_CHECK: Operation = Operation {
    id: "getPortCheck",
    method: "GET",
    path: "/organizations/{organizationId}/port-checks/{checkId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CANCEL_PORT_CHECK: Operation = Operation {
    id: "cancelPortCheck",
    method: "POST",
    path: "/organizations/{organizationId}/port-checks/{checkId}/cancel",
    idempotency_key: false,
    if_match: true,
    idempotent_by_nature: true,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_DISCOVERY_RUN_CANDIDATES: Operation = Operation {
    id: "listDiscoveryRunCandidates",
    method: "GET",
    path: "/organizations/{organizationId}/discovery-runs/{runId}/candidates",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_DISCOVERY_CANDIDATES: Operation = Operation {
    id: "listDiscoveryCandidates",
    method: "GET",
    path: "/organizations/{organizationId}/discovery-candidates",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_DISCOVERY_CANDIDATE: Operation = Operation {
    id: "getDiscoveryCandidate",
    method: "GET",
    path: "/organizations/{organizationId}/discovery-candidates/{candidateId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static IGNORE_DISCOVERY_CANDIDATE: Operation = Operation {
    id: "ignoreDiscoveryCandidate",
    method: "POST",
    path: "/organizations/{organizationId}/discovery-candidates/{candidateId}/ignore",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static RESTORE_DISCOVERY_CANDIDATE: Operation = Operation {
    id: "restoreDiscoveryCandidate",
    method: "POST",
    path: "/organizations/{organizationId}/discovery-candidates/{candidateId}/restore",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static REGISTER_DISCOVERY_CANDIDATE: Operation = Operation {
    id: "registerDiscoveryCandidate",
    method: "POST",
    path: "/organizations/{organizationId}/discovery-candidates/{candidateId}/register",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

/// All of them, in the order of the OpenAPI document.
pub static GET_TOPOLOGY_GRAPH: Operation = Operation {
    id: "getTopologyGraph",
    method: "GET",
    path: "/organizations/{organizationId}/topology/graph",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_TOPOLOGY_LINKS: Operation = Operation {
    id: "listTopologyLinks",
    method: "GET",
    path: "/organizations/{organizationId}/topology/links",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_TOPOLOGY_LINK: Operation = Operation {
    id: "createTopologyLink",
    method: "POST",
    path: "/organizations/{organizationId}/topology/links",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_TOPOLOGY_LINK: Operation = Operation {
    id: "getTopologyLink",
    method: "GET",
    path: "/organizations/{organizationId}/topology/links/{linkId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UPDATE_TOPOLOGY_LINK: Operation = Operation {
    id: "updateTopologyLink",
    method: "PATCH",
    path: "/organizations/{organizationId}/topology/links/{linkId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static DELETE_TOPOLOGY_LINK: Operation = Operation {
    id: "deleteTopologyLink",
    method: "DELETE",
    path: "/organizations/{organizationId}/topology/links/{linkId}",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static RESOLVE_TOPOLOGY_LINK: Operation = Operation {
    id: "resolveTopologyLink",
    method: "POST",
    path: "/organizations/{organizationId}/topology/links/{linkId}/resolve",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static LIST_TOPOLOGY_NODES: Operation = Operation {
    id: "listTopologyNodes",
    method: "GET",
    path: "/organizations/{organizationId}/topology/nodes",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static BIND_TOPOLOGY_NODE: Operation = Operation {
    id: "bindTopologyNode",
    method: "POST",
    path: "/organizations/{organizationId}/topology/nodes/{nodeId}/bind",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static UNBIND_TOPOLOGY_NODE: Operation = Operation {
    id: "unbindTopologyNode",
    method: "POST",
    path: "/organizations/{organizationId}/topology/nodes/{nodeId}/unbind",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static REFRESH_TOPOLOGY: Operation = Operation {
    id: "refreshTopology",
    method: "POST",
    path: "/organizations/{organizationId}/topology/refresh",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_TOPOLOGY_SETTINGS: Operation = Operation {
    id: "getTopologySettings",
    method: "GET",
    path: "/organizations/{organizationId}/topology-settings",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static PUT_TOPOLOGY_SETTINGS: Operation = Operation {
    id: "putTopologySettings",
    method: "PUT",
    path: "/organizations/{organizationId}/topology-settings",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static GET_ASSET_NEIGHBORS: Operation = Operation {
    id: "getAssetNeighbors",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}/neighbors",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "role",
};

pub static CREATE_TERMINAL_SESSION: Operation = Operation {
    id: "createTerminalSession",
    method: "POST",
    path: "/organizations/{organizationId}/assets/{assetId}/terminal-sessions",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_TERMINAL_AVAILABILITY: Operation = Operation {
    id: "getTerminalAvailability",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}/terminal-availability",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_TERMINAL_CREDENTIALS: Operation = Operation {
    id: "getTerminalCredentials",
    method: "GET",
    path: "/organizations/{organizationId}/assets/{assetId}/terminal-credentials",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static PUT_TERMINAL_CREDENTIALS: Operation = Operation {
    id: "putTerminalCredentials",
    method: "PUT",
    path: "/organizations/{organizationId}/assets/{assetId}/terminal-credentials",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static LIST_TERMINAL_SESSIONS: Operation = Operation {
    id: "listTerminalSessions",
    method: "GET",
    path: "/organizations/{organizationId}/terminal-sessions",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_TERMINAL_SESSION: Operation = Operation {
    id: "getTerminalSession",
    method: "GET",
    path: "/organizations/{organizationId}/terminal-sessions/{sessionId}",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static CLOSE_TERMINAL_SESSION: Operation = Operation {
    id: "closeTerminalSession",
    method: "POST",
    path: "/organizations/{organizationId}/terminal-sessions/{sessionId}/close",
    idempotency_key: true,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static DOWNLOAD_TERMINAL_RECORDING: Operation = Operation {
    id: "downloadTerminalRecording",
    method: "GET",
    path: "/organizations/{organizationId}/terminal-sessions/{sessionId}/recording",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static GET_TERMINAL_SETTINGS: Operation = Operation {
    id: "getTerminalSettings",
    method: "GET",
    path: "/organizations/{organizationId}/terminal-settings",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static PUT_TERMINAL_SETTINGS: Operation = Operation {
    id: "putTerminalSettings",
    method: "PUT",
    path: "/organizations/{organizationId}/terminal-settings",
    idempotency_key: true,
    if_match: true,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: true,
    service_access: "denied",
};

pub static CONNECT_TERMINAL_WEB_SOCKET: Operation = Operation {
    id: "connectTerminalWebSocket",
    method: "GET",
    path: "/terminal/ws",
    idempotency_key: false,
    if_match: false,
    idempotent_by_nature: false,
    read_only: false,
    authenticated: false,
    service_access: "denied",
};

pub static OPERATIONS: &[&Operation] = &[
    &LOGIN,
    &CHANGE_CURRENT_PASSWORD,
    &ROTATE_CURRENT_TOTP,
    &DISABLE_OWN_MFA,
    &ENABLE_OWN_MFA,
    &GET_CURRENT_IDENTITY,
    &UPDATE_OWN_PROFILE,
    &LIST_OWN_SESSIONS,
    &REVOKE_OTHER_SESSIONS,
    &REVOKE_OWN_SESSION,
    &LOGOUT,
    &LIST_USERS,
    &CREATE_USER,
    &GET_USER,
    &UPDATE_USER,
    &LIST_USER_MEMBERSHIPS,
    &LIST_USER_SESSIONS,
    &REVOKE_USER_SESSIONS,
    &REVOKE_USER_SESSION,
    &GET_ROLE_CATALOG,
    &SEARCH_GLOBAL,
    &GET_INSTANCE_SETTINGS,
    &CHANGE_INSTANCE_SETTINGS,
    &GET_MAINTENANCE,
    &CHANGE_MAINTENANCE,
    &GET_PASSWORD_CHECK_SETTINGS,
    &CHANGE_PASSWORD_CHECK_SETTINGS,
    &GET_ORGANIZATION_PASSWORD_CHECK,
    &CHANGE_ORGANIZATION_PASSWORD_CHECK,
    &GET_ORGANIZATION_SECOND_FACTOR_POLICY,
    &CHANGE_ORGANIZATION_SECOND_FACTOR_POLICY,
    &GET_RECOVERY_MATERIAL_STATE,
    &GET_RESTORE_HOLD,
    &RELEASE_RESTORE_HOLD,
    &LIST_ORGANIZATIONS,
    &CREATE_ORGANIZATION,
    &GET_ORGANIZATION,
    &UPDATE_ORGANIZATION,
    &LIST_ORGANIZATION_MEMBERSHIPS,
    &CREATE_ORGANIZATION_MEMBERSHIP,
    &UPDATE_ORGANIZATION_MEMBERSHIP,
    &SUMMARIZE_ORGANIZATION_ASSETS,
    &LIST_ORGANIZATION_ASSETS,
    &CREATE_ORGANIZATION_ASSET,
    &EXPORT_ORGANIZATION_ASSETS,
    &IMPORT_ORGANIZATION_ASSETS,
    &GET_ORGANIZATION_ASSET,
    &DELETE_ORGANIZATION_ASSET,
    &UPDATE_ORGANIZATION_ASSET,
    &RESTORE_ORGANIZATION_ASSET,
    &LIST_STATUS_SCHEDULES,
    &CREATE_STATUS_SCHEDULE,
    &LIST_AGENT_ENROLLMENT_GRANTS,
    &ISSUE_AGENT_ENROLLMENT_GRANT,
    &REVOKE_AGENT_ENROLLMENT_GRANT,
    &LIST_STATUS_AGENTS,
    &UPDATE_STATUS_SCHEDULE,
    &REVOKE_STATUS_SCHEDULE,
    &LIST_MY_OPERATOR_GRANTS,
    &LIST_OPERATOR_GRANTS,
    &CREATE_OPERATOR_GRANT,
    &GET_OPERATOR_GRANT,
    &UPDATE_OPERATOR_GRANT,
    &REVOKE_OPERATOR_GRANT,
    &LIST_OPERATOR_GRANT_LIMITS,
    &SET_OPERATOR_GRANT_LIMIT,
    &LIST_SITES,
    &CREATE_SITE,
    &GET_SITE,
    &UPDATE_SITE,
    &DELETE_SITE,
    &LIST_CREDENTIALS,
    &CREATE_CREDENTIAL,
    &GET_CREDENTIAL,
    &UPDATE_CREDENTIAL,
    &DELETE_CREDENTIAL,
    &REPLACE_CREDENTIAL_SECRET,
    &GET_ASSET_CREDENTIALS,
    &LINK_ASSET_CREDENTIAL,
    &UPDATE_ASSET_CREDENTIAL,
    &UNLINK_ASSET_CREDENTIAL,
    &LIST_ASSET_HOST_KEYS,
    &REGISTER_ASSET_HOST_KEY,
    &DECIDE_ASSET_HOST_KEY,
    &GET_ASSET_SNMP_ENGINE,
    &DECIDE_ASSET_SNMP_ENGINE,
    &GET_ASSET_REST_TRUST,
    &SET_ASSET_REST_TRUST,
    &REVOKE_ASSET_REST_TRUST,
    &LIST_AGENTS,
    &GET_AGENT,
    &UPDATE_AGENT,
    &REVOKE_AGENT_BINDING,
    &REVOKE_AGENT_IDENTITY,
    &RECONFIRM_AGENT_BINDING,
    &ISSUE_AGENT_REENROLLMENT_GRANT,
    &GET_AGENT_BINDINGS,
    &GET_AGENT_LOGS,
    &DOWNLOAD_AGENT_LOGS,
    &LIST_PROBLEM_REPORTS,
    &CREATE_PROBLEM_REPORT,
    &GET_PROBLEM_REPORT,
    &DOWNLOAD_PROBLEM_REPORT,
    &LIST_ORGANIZATION_AUDIT_EVENTS,
    &LIST_AUDIT_EVENTS,
    &GET_CHANGELOG,
    &LIST_DEVICE_MODELS,
    &GET_DEVICE_MODEL,
    &LIST_ASSET_VERSIONS,
    &GET_ASSET_VERSION,
    &GET_ASSET_VERSION_CONTENT,
    &GET_ASSET_CONFIGURATION,
    &LIST_ASSET_FACTS,
    &COMPARE_TEXTS,
    &GET_ORGANIZATION_TRANSPORT_POLICY,
    &PUT_ORGANIZATION_TRANSPORT_POLICY,
    &GET_RETENTION_POLICY,
    &PUT_RETENTION_POLICY,
    &GET_RETENTION_ESTIMATE,
    &WHAT_IF_RETENTION,
    &RUN_RETENTION,
    &PROTECT_CONFIG_VERSION,
    &UNPROTECT_CONFIG_VERSION,
    &RESTORE_CONFIG_VERSION,
    &GET_CREDENTIAL_DELIVERY_POLICY,
    &PUT_CREDENTIAL_DELIVERY_POLICY,
    &GET_ASSET_TRANSPORT_POLICY,
    &PATCH_ASSET_TRANSPORT_POLICY,
    &LIST_COLLECTIONS,
    &CREATE_COLLECTION,
    &GET_COLLECTION,
    &CANCEL_COLLECTION,
    &RESOLVE_UNCERTAIN_JOB,
    &LIST_GIT_DESTINATIONS,
    &CREATE_GIT_DESTINATION,
    &GET_GIT_DESTINATION,
    &UPDATE_GIT_DESTINATION,
    &DELETE_GIT_DESTINATION,
    &TEST_GIT_DESTINATION,
    &RUN_GIT_DESTINATION,
    &ACKNOWLEDGE_GIT_DESTINATION_DIVERGENCE,
    &LIST_GIT_DESTINATION_EXPORTS,
    &LIST_SCHEDULES,
    &CREATE_SCHEDULE,
    &GET_SCHEDULE,
    &REPLACE_SCHEDULE,
    &REMOVE_SCHEDULE,
    &PAUSE_SCHEDULE,
    &RESUME_SCHEDULE,
    &RUN_SCHEDULE,
    &LIST_SCHEDULE_EXECUTIONS,
    &CANCEL_SCHEDULE_EXECUTION,
    &LIST_SERVER_RUNS,
    &LIST_CHANGE_WINDOWS,
    &CREATE_CHANGE_WINDOW,
    &EVALUATE_CHANGE_WINDOWS,
    &GET_CHANGE_WINDOW,
    &REPLACE_CHANGE_WINDOW,
    &REMOVE_CHANGE_WINDOW,
    &GET_SCHEDULE_POLICY,
    &UPDATE_SCHEDULE_POLICY,
    &LIST_POLICIES,
    &CREATE_POLICY,
    &GET_POLICY,
    &LIST_POLICY_REVISIONS,
    &COMPARE_POLICY_REVISIONS,
    &GET_POLICY_REVISION,
    &UPDATE_POLICY_DRAFT,
    &RESTORE_POLICY_DRAFT,
    &DISCARD_POLICY_DRAFT,
    &PUBLISH_POLICY,
    &RETIRE_POLICY,
    &DUPLICATE_POLICY,
    &SIMULATE_POLICY,
    &GET_POLICY_SIMULATION,
    &LIST_POLICY_SIMULATION_AFFECTED,
    &CANCEL_POLICY_SIMULATION,
    &IMPORT_POLICY_REFERENCE,
    &GENERATE_POLICY_FROM_DIFF,
    &LIST_POLICY_EXCEPTIONS,
    &CREATE_POLICY_EXCEPTION,
    &REVOKE_POLICY_EXCEPTION,
    &LIST_ASSET_COMPLIANCE,
    &LIST_POLICY_RESULTS,
    &GET_COMPLIANCE_SUMMARY,
    &LIST_COMPLIANCE_CHANGES,
    &LIST_ALERTS,
    &GET_ALERT,
    &ACKNOWLEDGE_ALERT,
    &SILENCE_ALERT,
    &RESOLVE_ALERT,
    &GET_ALERT_SETTINGS,
    &PUT_ALERT_SETTINGS,
    &LIST_NOTIFICATION_CHANNELS,
    &CREATE_NOTIFICATION_CHANNEL,
    &GET_NOTIFICATION_CHANNEL,
    &REPLACE_NOTIFICATION_CHANNEL,
    &DELETE_NOTIFICATION_CHANNEL,
    &TEST_NOTIFICATION_CHANNEL,
    &LIST_NOTIFICATION_RULES,
    &CREATE_NOTIFICATION_RULE,
    &REPLACE_NOTIFICATION_RULE,
    &DELETE_NOTIFICATION_RULE,
    &LIST_NOTIFICATION_DELIVERIES,
    &RETRY_NOTIFICATION_DELIVERY,
    &LIST_NOTIFICATIONS,
    &GET_UNREAD_NOTIFICATION_COUNT,
    &READ_ALL_NOTIFICATIONS,
    &READ_NOTIFICATION,
    &LIST_NOTIFICATION_DESTINATIONS,
    &CREATE_NOTIFICATION_DESTINATION,
    &REPLACE_NOTIFICATION_DESTINATION,
    &DELETE_NOTIFICATION_DESTINATION,
    &PREVIEW_CHANGE,
    &LIST_CHANGES,
    &CREATE_CHANGE,
    &GET_CHANGE,
    &PREVIEW_EXISTING_CHANGE,
    &CONFIRM_CHANGE,
    &CANCEL_CHANGE,
    &RESOLVE_CHANGE,
    &LIST_CHANGE_CYCLE_BLOCKS,
    &RELEASE_CHANGE_CYCLE_BLOCK,
    &GET_CHANGE_SETTINGS,
    &PUT_CHANGE_SETTINGS,
    &GET_WRITE_POLICY,
    &PUT_WRITE_POLICY,
    &LIST_WRITE_AUTHORIZATIONS,
    &GET_WRITE_AUTHORIZATION,
    &REVOKE_WRITE_AUTHORIZATION,
    &GET_AUTOMATION_SETTINGS,
    &PUT_AUTOMATION_SETTINGS,
    &LIST_AUTOMATION_AUTHORIZATIONS,
    &CREATE_AUTOMATION_AUTHORIZATION,
    &GET_AUTOMATION_AUTHORIZATION,
    &RENEW_AUTOMATION_AUTHORIZATION,
    &REVOKE_AUTOMATION_AUTHORIZATION,
    &LIST_SERVICE_ACCOUNTS,
    &CREATE_SERVICE_ACCOUNT,
    &GET_SERVICE_ACCOUNT,
    &UPDATE_SERVICE_ACCOUNT,
    &REVOKE_SERVICE_ACCOUNT,
    &ADOPT_SERVICE_ACCOUNT,
    &LIST_SERVICE_ACCOUNT_TOKENS,
    &ISSUE_SERVICE_ACCOUNT_TOKEN,
    &REVOKE_SERVICE_ACCOUNT_TOKEN,
    &GET_OWN_SERVICE_TOKEN,
    &LIST_DISCOVERY_SCOPES,
    &CREATE_DISCOVERY_SCOPE,
    &GET_DISCOVERY_SCOPE,
    &UPDATE_DISCOVERY_SCOPE,
    &REMOVE_DISCOVERY_SCOPE,
    &LIST_DISCOVERY_RUNS,
    &CREATE_DISCOVERY_RUN,
    &GET_DISCOVERY_RUN,
    &CANCEL_DISCOVERY_RUN,
    &LIST_PORT_CHECKS,
    &CREATE_PORT_CHECK,
    &GET_PORT_CHECK,
    &CANCEL_PORT_CHECK,
    &LIST_DISCOVERY_RUN_CANDIDATES,
    &LIST_DISCOVERY_CANDIDATES,
    &GET_DISCOVERY_CANDIDATE,
    &IGNORE_DISCOVERY_CANDIDATE,
    &RESTORE_DISCOVERY_CANDIDATE,
    &REGISTER_DISCOVERY_CANDIDATE,
    &GET_TOPOLOGY_GRAPH,
    &LIST_TOPOLOGY_LINKS,
    &CREATE_TOPOLOGY_LINK,
    &GET_TOPOLOGY_LINK,
    &UPDATE_TOPOLOGY_LINK,
    &DELETE_TOPOLOGY_LINK,
    &RESOLVE_TOPOLOGY_LINK,
    &LIST_TOPOLOGY_NODES,
    &BIND_TOPOLOGY_NODE,
    &UNBIND_TOPOLOGY_NODE,
    &REFRESH_TOPOLOGY,
    &GET_TOPOLOGY_SETTINGS,
    &PUT_TOPOLOGY_SETTINGS,
    &GET_ASSET_NEIGHBORS,
    &CREATE_TERMINAL_SESSION,
    &GET_TERMINAL_AVAILABILITY,
    &GET_TERMINAL_CREDENTIALS,
    &PUT_TERMINAL_CREDENTIALS,
    &LIST_TERMINAL_SESSIONS,
    &GET_TERMINAL_SESSION,
    &CLOSE_TERMINAL_SESSION,
    &DOWNLOAD_TERMINAL_RECORDING,
    &GET_TERMINAL_SETTINGS,
    &PUT_TERMINAL_SETTINGS,
    &CONNECT_TERMINAL_WEB_SOCKET,
];

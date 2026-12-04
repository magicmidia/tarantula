//! T-04: authorization matrix, generated, not sampled. Every organization endpoint is called by
//! seven roles (global administrator, global administrator holding every grant through its own
//! vinculo, organization administrator, organization administrator holding every grant, operator,
//! operator holding every grant, reader) under six conditions (own organization, another
//! organization's member, suspended organization, revoked vinculo, no session, revoked session) and
//! each cell is compared with the expected outcome derived from the TABLE below, which is written
//! by hand from DEC-072..075, DEC-126 #4 and `CONTRATO-OND-01` and never calls the code under test.
//! A second part runs the same table against `authorization::require` for all capabilities, grants
//! and scopes; a third part ties the two: each endpoint's allowed set must equal its capability's
//! row. Any cell failing blocks the wave.
//!
//! Registering a new capability (the steps that used to conflict between parallel tracks):
//! 1. `authorization.rs`: one line in `catalog!` (ALL and `name()` follow), then the arms in
//!    `role_rule` and `roles.rs::label` (no `_` arm: the compiler lists what is missing);
//! 2. here: one arm in `allowed()`, then an `Endpoint` variant + `capability()` arm + a `ENDPOINTS`
//!    line + a request in `call_for`/`expected`; no HTTP route (yet)? list it in `COVERED_ELSEWHERE`;
//! 3. `every_capability_has_a_matrix_row_or_a_stated_reason` fails until step 2 is done.

mod alerts_support;
mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use std::{collections::BTreeMap, sync::Arc};

use axum::{http::StatusCode, response::IntoResponse};
use org_fixture::{Env, Person, key};
use serde_json::{Value, json};
use tarantula_server::authorization::{
    AssetFacts, Capability, GrantCapability, Subject, Target, require,
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Role {
    /// A global administrator without a vinculo (and without grants) in the organization.
    Global,
    /// A global administrator with its OWN active vinculo (operator) and every grant, issued by
    /// another administrator: the only way a global administrator operates equipment.
    GlobalGranted,
    OrgAdmin,
    /// An organization administrator holding an organization-wide grant of every capability.
    OrgAdminGranted,
    Operator,
    /// An operator holding an organization-wide grant of every grantable capability.
    OperatorGranted,
    Reader,
}

impl Role {
    fn is_global(self) -> bool {
        matches!(self, Role::Global | Role::GlobalGranted)
    }

    fn holds_grants(self) -> bool {
        matches!(
            self,
            Role::GlobalGranted | Role::OrgAdminGranted | Role::OperatorGranted
        )
    }
}

const ROLES: [Role; 7] = [
    Role::Global,
    Role::GlobalGranted,
    Role::OrgAdmin,
    Role::OrgAdminGranted,
    Role::Operator,
    Role::OperatorGranted,
    Role::Reader,
];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Cond {
    Own,
    OtherOrganizationMember,
    SuspendedOrganization,
    RevokedVinculo,
    NoSession,
    RevokedSession,
}

const CONDS: [Cond; 6] = [
    Cond::Own,
    Cond::OtherOrganizationMember,
    Cond::SuspendedOrganization,
    Cond::RevokedVinculo,
    Cond::NoSession,
    Cond::RevokedSession,
];

/// THE TABLE. Who may exercise a capability in their own, active organization. Written from the
/// approved decisions, not derived from `role_rule`.
///   - DEC-072/073 and the Gerente's decision: administrators manage their organization (members,
///     inventory incl. deletion, sites, status schedules, grants, policies); creating, suspending
///     and renaming organizations is global-only;
///   - DEC-074/075: an operator creates/edits assets by role, but deleting/restoring needs an
///     explicit grant;
///   - DEC-126 #4: EVERY operation (collection, discovery, terminal, change) needs an explicit
///     grant for EVERY role, the global administrator and the organization administrator included
///     (ONLY the `*Granted` roles hold them);
///   - readers only read.
fn allowed(role: Role, capability: Capability) -> bool {
    use Capability::*;
    use Role::*;
    let administrator = matches!(role, Global | GlobalGranted | OrgAdmin | OrgAdminGranted);
    match capability {
        AssetRead | SiteRead | AgentRead | TransportPolicyRead | ArtifactRead | RetentionRead
        | CollectionRead | ScheduleRead | PolicyRead | AlertRead => true,
        // 05-T5: every member reads the topology; manual links, decisions and the staleness setting are the administrators'.
        TopologyRead => true,
        TopologyLinkManage => administrator,
        // 05-T7: the terminal. Administrators and operators list sessions (an operator only its own: the handler narrows
        // it, `terminal.rs` proves it); ending somebody else's, the recordings and the policy are the administrators'.
        TerminalSessionRead => role != Reader,
        TerminalSessionTerminate | TerminalRecordingRead | TerminalPolicyManage => administrator,
        // 04-T10: every member may read and mark its OWN notifications (a reader's list is empty, not forbidden).
        NotificationRead => true,
        // 04-T8: operators and administrators acknowledge and silence alerts (no grant: it operates no
        // equipment); the settings of the types and thresholds are the administrators'.
        AssetCreate | AssetUpdate | AlertAcknowledge => role != Reader,
        // 05-T2: discovery. Administrators and operators read the scopes, runs and candidates (an operator only the
        // sites of its own grants: `discovery.rs` proves it) and triage them; the scopes are the administrators'
        // (the run itself, `DiscoveryRun` below, is a grant for every role).
        DiscoveryRead | DiscoveryTriage => role != Reader,
        DiscoveryScopeManage => administrator,
        AlertConfigManage => administrator,
        // 04-T9: the channels, rules and deliveries of the external notifications: administrators only.
        NotificationManage => administrator,
        // 04-T5: every member reads the changes; the settings of writing, the cancelling of other people's
        // changes, the decision about an uncertain one and the release of a cycle block are administrators'
        // (acts, not grants: `change.apply` below is the grant).
        ChangeRead => true,
        ChangeManage | WritePolicyManage => administrator,
        // The act of the ORGANIZATION administrator; the global administrator is denied until Pergunta 19 is answered.
        AutomationManage => matches!(role, OrgAdmin | OrgAdminGranted),
        AssetDelete | AssetRestore => administrator || role == OperatorGranted,
        // Tags and site are what grants are scoped by, and the recycle bin lists everybody's
        // deletions: administrators only, whatever grants an operator holds.
        AssetReclassify | AssetListDeleted => administrator,
        // 06-T2: the service accounts and the metadata of their tokens are the administrators' (a token never reads them).
        ServiceAccountRead | ServiceAccountManage => administrator,
        SiteManage | StatusScheduleManage | OperatorGrantManage | MembershipManage => administrator,
        PolicyManage | AuditRead | AgentManage | TransportPolicyManage => administrator,
        // 04-T11 (Pergunta 9): administrators and operators read the log of the AGENTs and make
        // problem reports; only administrators read the reports of everybody.
        AgentLogRead | ProblemReportCreate => role != Reader,
        ProblemReportReadAll => administrator,
        // 03-T14 (P-40): the administrator's act authorizes a schedule; every member reads them.
        ScheduleManage => administrator,
        // 03-T11 (P-14): raw and normalized configurations may hold secrets: administrators only.
        ArtifactReadRaw => administrator,
        // 03-T16: the retention deletes data: administrators only; every member reads the policy.
        RetentionManage => administrator,
        // 03-T17: the Git export sends configurations out of the SERVER: administrators only.
        GitExportRead | GitExportManage => administrator,
        // 03-T9: credential profiles are the administrators' to see and to change.
        // 03-T5: the SSH host keys decide which device receives a credential: administrators only.
        HostKeyRead | HostKeyManage => administrator,
        CredentialRead | CredentialManage | CredentialPolicyManage => administrator,
        OrganizationManage | AgentIdentityRevoke => role.is_global(),
        CollectionRun | DiscoveryRun | TerminalOpen | ChangeApply => role.holds_grants(),
    }
}

fn random_bytes(length: usize) -> Vec<u8> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = vec![0_u8; length];
    SystemRandom::new().fill(&mut bytes).expect("secure random");
    bytes
}

struct World {
    /// A user that deleted the fixture assets (any existing user will do).
    actor: String,
    /// Administrator of each organization (signs the fixture grants).
    grantors: BTreeMap<String, String>,
    /// An active agent bound to each of the organizations that requests address.
    agents: BTreeMap<String, Vec<u8>>,
    env: Env,
    org_a: String,
    org_b: String,
    org_s: String,
    /// A published model (03-T14: the schedules the matrix creates name it).
    model: [u8; 32],
    people: BTreeMap<(Role, Cond), Option<Person>>,
}

impl World {
    /// The organization a request of this condition addresses.
    fn path_org(&self, cond: Cond) -> &str {
        if cond == Cond::SuspendedOrganization {
            &self.org_s
        } else {
            &self.org_a
        }
    }
}

async fn grant_everything(env: &Env, organization_id: &str, user_id: &str, admin_id: &str) {
    let mut tx = env.owner_as(admin_id).await;
    for capability in GrantCapability::ALL.iter().copied() {
        sqlx::query("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,$3,'organization',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','matrix',$4)")
            .bind(organization_id)
            .bind(user_id)
            .bind(capability.as_str())
            .bind(admin_id)
            .execute(&mut *tx)
            .await
            .expect("grant fixture");
    }
    tx.commit().await.expect("commit grants");
}

async fn world() -> Option<World> {
    let mut env = Env::new().await?;
    // The matrix makes a policy per cell in the same few organizations (hundreds): the provisional
    // quotas of 04-T2 are not what it tests (`tests/policies.rs` has them, at their real values).
    // A SERVER without an artifact storage refuses to accept a simulation (`503`, 04-T4/S4b): the matrix asks
    // for the role, not for the storage, so it has one (an empty one: `simulate` never reads it).
    let backend: Arc<dyn tarantula_server::artifact_store::ArtifactBackend> =
        Arc::new(evaluation_support::Fake::default());
    env.app = common::app_with_state(env.db.runtime.clone(), move |state| {
        state
            .with_policy_quotas(tarantula_server::policies::Quotas {
                policies: i64::MAX,
                revisions: i64::MAX,
                active_exceptions: i64::MAX,
            })
            .with_artifact_backend(backend)
    });
    let org_a = env.org("matrix-a").await;
    let org_b = env.org("matrix-b").await;
    let org_s = env.org("matrix-s").await;
    // Each organization has an administrator who signs the grants written for its operators.
    let mut grantors = BTreeMap::new();
    for org in [&org_a, &org_b, &org_s] {
        let admin = env
            .person("matrix-grantor", Some((org, "organization_administrator")))
            .await;
        grantors.insert(org.clone(), admin.id);
    }
    let mut people = BTreeMap::new();
    for role in ROLES {
        for cond in CONDS {
            let local = match role {
                Role::OrgAdmin | Role::OrgAdminGranted => "organization_administrator",
                Role::Reader => "reader",
                _ => "operator",
            };
            // Logins are limited to 64 characters: keep the label short.
            let label = format!("m-{}-{}", role as u8, cond as u8);
            let home = match cond {
                Cond::OtherOrganizationMember => &org_b,
                Cond::SuspendedOrganization => &org_s,
                _ => &org_a,
            };
            let person = if role == Role::Global {
                let person = env.global_person(&label).await;
                if cond == Cond::RevokedVinculo {
                    // A global administrator whose own vinculo was revoked keeps global access.
                    env.link(&person.id, &org_a, "operator").await;
                    env.change_link(&person.id, &org_a, "operator", "revoked")
                        .await;
                }
                person
            } else if role == Role::GlobalGranted {
                // Global, with a vinculo of its own at `home` and every grant issued by the
                // administrator of that organization.
                let person = env.global_person(&label).await;
                env.link(&person.id, home, local).await;
                grant_everything(&env, home, &person.id, &grantors[home]).await;
                if cond == Cond::RevokedVinculo {
                    env.change_link(&person.id, &org_a, local, "revoked").await;
                }
                person
            } else {
                let person = env.person(&label, Some((home, local))).await;
                if role.holds_grants() {
                    grant_everything(&env, home, &person.id, &grantors[home]).await;
                }
                if cond == Cond::RevokedVinculo {
                    // Revoking the vinculo also revokes the grants it carried (trigger).
                    env.change_link(&person.id, &org_a, local, "revoked").await;
                }
                person
            };
            if cond == Cond::RevokedSession {
                env.revoke_session(&person.token).await;
            }
            people.insert(
                (role, cond),
                if cond == Cond::NoSession {
                    None
                } else {
                    Some(person)
                },
            );
        }
    }
    // One agent per addressed organization, bound while the organization is still active.
    let mut agents = BTreeMap::new();
    for (index, org) in [&org_a, &org_s].into_iter().enumerate() {
        let _ = index;
        let agent = random_bytes(16);
        let mut tx = env.owner().await;
        sqlx::query("INSERT INTO tarantula.agent_identities(agent_instance_id,certificate_sha256) VALUES ($1,$2)")
            .bind(&agent)
            .bind(random_bytes(32))
            .execute(&mut *tx)
            .await
            .expect("agent fixture");
        sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
            .bind(&agent)
            .bind(org)
            .execute(&mut *tx)
            .await
            .expect("binding fixture");
        tx.commit().await.expect("commit agent");
        agents.insert(org.clone(), agent);
    }
    let model = collection_support::publish_model(&env, "ssh").await;
    env.set_org_status(&org_s, "suspended").await;
    let actor = grantors[&org_a].clone();
    Some(World {
        actor,
        grantors,
        agents,
        env,
        org_a,
        org_b,
        org_s,
        model,
        people,
    })
}

#[derive(Clone, Copy, Debug)]
enum Endpoint {
    ListAssets,
    Summary,
    CreateAsset,
    PatchAsset,
    StatusAgents,
    ListSchedules,
    CreateSchedule,
    ListMemberships,
    CreateMembership,
    ListEnrollmentGrants,
    IssueEnrollmentGrant,
    ListOperatorGrants,
    CreateOperatorGrant,
    ListGrantLimits,
    SetGrantLimit,
    ListSites,
    CreateSite,
    PatchSite,
    DeleteSite,
    GetTopologyGraph,
    CreateTopologyLink,
    GetTopologySettings,
    ListTerminalSessions,
    GetTerminalSettings,
    GetAsset,
    DeleteAsset,
    RestoreAsset,
    ListDeletedAssets,
    GetGrant,
    PatchGrant,
    DeleteGrant,
    GetSite,
    PatchSchedule,
    DeleteSchedule,
    RevokeEnrollmentGrant,
    /// `GET /auth/me/grants`: not addressed to an organization, any session may call it.
    MyGrants,
    /// `PATCH /assets/{id}` that changes the tags: the operator may edit the asset but not this.
    ReclassifyAsset,
    PatchMembership,
    /// 01R-T8: `GET /assets/export` (AssetRead) and `POST /assets/import` in both modes
    /// (AssetCreate + AssetUpdate, the same allowed set). The import body is raw `text/csv`
    /// (a JSON string in `Call::body`, sent as it is).
    ExportAssets,
    ImportDryRun,
    ImportCommit,
    /// 02-T16: the AGENTs of the organization. Every member reads; only administrators label.
    ListAgents,
    GetAgent,
    ListAgentBindings,
    PatchAgent,
    /// 03-T9: credential profiles and their links to assets. Administrators only, for reading too.
    ListCredentials,
    GetCredential,
    CreateCredential,
    PatchCredential,
    ReplaceCredentialSecret,
    DeleteCredential,
    ListAssetCredentials,
    LinkAssetCredential,
    /// 03-T5: SSH host keys of an asset. Administrators only, for reading too.
    ListHostKeys,
    RegisterHostKey,
    DecideHostKey,
    /// B7: the pinned SNMPv3 engine ID. Administrators only, for reading too (the decision of a device's identity).
    GetSnmpEngine,
    DecideSnmpEngine,
    /// 03-T6: the Telnet switches. Every member reads; only administrators write.
    GetOrgTransportPolicy,
    PutOrgTransportPolicy,
    GetAssetTransportPolicy,
    PatchAssetTransportPolicy,
    /// 03-T10: whether a local copy of the credentials may be delivered. Administrators only.
    GetCredentialPolicy,
    PutCredentialPolicy,
    /// 03-T12: the configuration history of an asset. Every member reads it (the sanitized side);
    /// the content route and the version by id are in `config_ingest.rs` (they need real content).
    ListAssetVersions,
    GetAssetConfiguration,
    ListAssetFacts,
    /// 03-T16: the retention of the history. Every member reads the policy; administrators change
    /// it and estimate. (The run and the protection of a version need real versions and storage:
    /// `retention.rs` proves them role by role.)
    GetRetentionPolicy,
    PutRetentionPolicy,
    GetRetentionEstimate,
    /// 03-T16 (P-32): the "what if" of a candidate policy, a read that carries its question in a body.
    PostRetentionWhatIf,
    /// 03-T17: the Git export destinations. Administrators only, to read and to change.
    ListGitDestinations,
    PatchGitDestination,
    ListGitExports,
    /// 03-T14: the schedules of collection. Every member reads; administrators write, pause and run.
    ListCollectionSchedules,
    GetCollectionSchedule,
    CreateCollectionSchedule,
    PauseCollectionSchedule,
    RunCollectionSchedule,
    ListScheduleExecutions,
    GetSchedulePolicy,
    PutSchedulePolicy,
    /// 04-T12: the schedules the SERVER runs itself (a policy evaluation asks no collection grant), their
    /// executions and the change windows. Every member reads; administrators write.
    CreatePolicyEvaluationSchedule,
    RunPolicyEvaluationSchedule,
    CancelScheduleExecution,
    ListServerRuns,
    ListChangeWindows,
    GetChangeWindow,
    CreateChangeWindow,
    PutChangeWindow,
    DeleteChangeWindow,
    EvaluateChangeWindow,
    /// 04-T2: the policies. Every member reads; administrators write (an operator holding every grant
    /// still cannot: a capability is not a grant). One variant per route.
    ListPolicies,
    CreatePolicy,
    GetPolicy,
    ListPolicyRevisions,
    GetPolicyRevision,
    DiffPolicyRevisions,
    SavePolicyDraft,
    RestorePolicyDraft,
    DiscardPolicyDraft,
    PublishPolicy,
    RetirePolicy,
    DuplicatePolicy,
    ListPolicyExceptions,
    CreatePolicyException,
    RevokePolicyException,
    /// 04-T3: the compliance results. Every member reads; nothing here writes.
    ListAssetCompliance,
    ListPolicyResults,
    GetComplianceSummary,
    ListComplianceChanges,
    /// 04-T8: the alerts. Every member reads; operators and administrators acknowledge, silence and resolve by
    /// hand; the settings are the administrators'.
    ListAlerts,
    GetAlert,
    AcknowledgeAlert,
    SilenceAlert,
    ResolveAlert,
    GetAlertSettings,
    PutAlertSettings,
    /// 04-T9: the channels, rules and deliveries of the external notifications are the administrators' (reading too:
    /// a webhook URL and the recipients are infrastructure). The list of destinations of the installation is
    /// global-only and outside any organization: `notifications.rs` proves it role by role.
    ListNotificationChannels,
    CreateNotificationChannel,
    ListNotificationDeliveries,
    /// 04-T10: the bell. Everybody reads their OWN rows (a reader's list is empty); the privacy between people is
    /// proved in `notifications_inapp.rs`, role by role and row by row (`POST .../{id}/read` needs a row of the caller and
    /// is proved there too).
    ListNotifications,
    UnreadNotificationCount,
    ReadAllNotifications,
    /// 04-T11: the log of an AGENT (administrators and operators, never a reader) and the problem
    /// report (generate, list, read and download the OWN ones: the matrix makes each person the author
    /// of the report it asks for; `read_all` and the others' reports are in `problem_reports.rs`).
    ListAgentLogs,
    DownloadAgentLogs,
    CreateProblemReport,
    ListProblemReports,
    GetProblemReport,
    DownloadProblemReport,
    /// 04-T4: the simulation of a policy. Administrators only, for reading too (it reveals which assets
    /// violate a rule); cancelling only reduces what runs. (Importing a reference and generating from a
    /// difference read artifacts and are proved role by role in `policy_simulation.rs`.)
    SimulatePolicy,
    GetPolicySimulation,
    ListSimulationAffected,
    CancelPolicySimulation,
    /// 04-T5: the changes to equipment. Every member reads the list; the settings of writing are the
    /// administrators'. (Preview, request, confirm, cancel, resolve and the release of a cycle block need real
    /// changes, grants and TOTP: `changes.rs` and `changes_guard.rs` prove them role by role.)
    ListChanges,
    GetChangeSettings,
    /// 04-T7: the authorizations issued (every member reads them) and the policy of writing offline (administrators).
    /// The revocation and the PUT need a real change and a TOTP code: `write_authorizations.rs`, role by role.
    ListWriteAuthorizations,
    GetWritePolicy,
    /// 07-T18: the organization's switch of automatic correction (`write_policy.manage`) and its authorizations
    /// (`automation.manage`: the organization administrator only, the global one denied). The act of authorizing needs a
    /// policy, TOTP and an engine: `automation.rs`, role by role.
    GetAutomationSettings,
    ListAutomationAuthorizations,
    /// 06-T2: the service accounts and their tokens. Administrators only, for reading too. (Creating, adopting and
    /// issuing need a person with a vinculo of their own and, for the last two, a TOTP code: `service_accounts.rs`,
    /// role by role. The column of the TOKEN, every operation of the OpenAPI against a token, is there too.)
    ListServiceAccounts,
    GetServiceAccount,
    ListServiceAccountTokens,
    RevokeServiceAccount,
    /// 05-T2: the scopes, runs and candidates of network discovery. Administrators and operators read; the scopes are
    /// the administrators'. (Starting a run is a grant, triage and register need a candidate: `discovery.rs`.)
    ListDiscoveryScopes,
    CreateDiscoveryScope,
    ListDiscoveryRuns,
    ListDiscoveryCandidates,
}

const ENDPOINTS: &[Endpoint] = &[
    Endpoint::ListAlerts,
    Endpoint::GetAlert,
    Endpoint::AcknowledgeAlert,
    Endpoint::SilenceAlert,
    Endpoint::ResolveAlert,
    Endpoint::GetAlertSettings,
    Endpoint::PutAlertSettings,
    Endpoint::ListNotificationChannels,
    Endpoint::CreateNotificationChannel,
    Endpoint::ListNotificationDeliveries,
    Endpoint::ListNotifications,
    Endpoint::UnreadNotificationCount,
    Endpoint::ReadAllNotifications,
    Endpoint::SimulatePolicy,
    Endpoint::GetPolicySimulation,
    Endpoint::ListSimulationAffected,
    Endpoint::CancelPolicySimulation,
    Endpoint::ListChanges,
    Endpoint::GetChangeSettings,
    Endpoint::ListWriteAuthorizations,
    Endpoint::GetWritePolicy,
    Endpoint::GetAutomationSettings,
    Endpoint::ListAutomationAuthorizations,
    Endpoint::ListServiceAccounts,
    Endpoint::GetServiceAccount,
    Endpoint::ListServiceAccountTokens,
    Endpoint::RevokeServiceAccount,
    Endpoint::ListDiscoveryScopes,
    Endpoint::CreateDiscoveryScope,
    Endpoint::ListDiscoveryRuns,
    Endpoint::ListDiscoveryCandidates,
    Endpoint::ListAssetCompliance,
    Endpoint::ListPolicyResults,
    Endpoint::GetComplianceSummary,
    Endpoint::ListComplianceChanges,
    Endpoint::ListAgentLogs,
    Endpoint::DownloadAgentLogs,
    Endpoint::CreateProblemReport,
    Endpoint::ListProblemReports,
    Endpoint::GetProblemReport,
    Endpoint::DownloadProblemReport,
    Endpoint::ListPolicies,
    Endpoint::CreatePolicy,
    Endpoint::GetPolicy,
    Endpoint::ListPolicyRevisions,
    Endpoint::GetPolicyRevision,
    Endpoint::DiffPolicyRevisions,
    Endpoint::SavePolicyDraft,
    Endpoint::RestorePolicyDraft,
    Endpoint::DiscardPolicyDraft,
    Endpoint::PublishPolicy,
    Endpoint::RetirePolicy,
    Endpoint::DuplicatePolicy,
    Endpoint::ListPolicyExceptions,
    Endpoint::CreatePolicyException,
    Endpoint::RevokePolicyException,
    Endpoint::ListGitDestinations,
    Endpoint::PatchGitDestination,
    Endpoint::ListGitExports,
    Endpoint::ListCollectionSchedules,
    Endpoint::GetCollectionSchedule,
    Endpoint::CreateCollectionSchedule,
    Endpoint::PauseCollectionSchedule,
    Endpoint::RunCollectionSchedule,
    Endpoint::ListScheduleExecutions,
    Endpoint::GetSchedulePolicy,
    Endpoint::PutSchedulePolicy,
    Endpoint::CreatePolicyEvaluationSchedule,
    Endpoint::RunPolicyEvaluationSchedule,
    Endpoint::CancelScheduleExecution,
    Endpoint::ListServerRuns,
    Endpoint::ListChangeWindows,
    Endpoint::GetChangeWindow,
    Endpoint::CreateChangeWindow,
    Endpoint::PutChangeWindow,
    Endpoint::DeleteChangeWindow,
    Endpoint::EvaluateChangeWindow,
    Endpoint::GetRetentionPolicy,
    Endpoint::PutRetentionPolicy,
    Endpoint::GetRetentionEstimate,
    Endpoint::PostRetentionWhatIf,
    Endpoint::ListAssetVersions,
    Endpoint::GetAssetConfiguration,
    Endpoint::ListAssetFacts,
    Endpoint::ListHostKeys,
    Endpoint::RegisterHostKey,
    Endpoint::DecideHostKey,
    Endpoint::GetSnmpEngine,
    Endpoint::DecideSnmpEngine,
    Endpoint::ListCredentials,
    Endpoint::GetCredential,
    Endpoint::CreateCredential,
    Endpoint::PatchCredential,
    Endpoint::ReplaceCredentialSecret,
    Endpoint::DeleteCredential,
    Endpoint::ListAssetCredentials,
    Endpoint::LinkAssetCredential,
    Endpoint::GetOrgTransportPolicy,
    Endpoint::PutOrgTransportPolicy,
    Endpoint::GetAssetTransportPolicy,
    Endpoint::PatchAssetTransportPolicy,
    Endpoint::GetCredentialPolicy,
    Endpoint::PutCredentialPolicy,
    Endpoint::ListAgents,
    Endpoint::GetAgent,
    Endpoint::ListAgentBindings,
    Endpoint::PatchAgent,
    Endpoint::ListAssets,
    Endpoint::Summary,
    Endpoint::CreateAsset,
    Endpoint::PatchAsset,
    Endpoint::StatusAgents,
    Endpoint::ListSchedules,
    Endpoint::CreateSchedule,
    Endpoint::ListMemberships,
    Endpoint::CreateMembership,
    Endpoint::ListEnrollmentGrants,
    Endpoint::IssueEnrollmentGrant,
    Endpoint::ListOperatorGrants,
    Endpoint::CreateOperatorGrant,
    Endpoint::ListGrantLimits,
    Endpoint::SetGrantLimit,
    Endpoint::GetTopologyGraph,
    Endpoint::CreateTopologyLink,
    Endpoint::GetTopologySettings,
    Endpoint::ListTerminalSessions,
    Endpoint::GetTerminalSettings,
    Endpoint::ListSites,
    Endpoint::CreateSite,
    Endpoint::PatchSite,
    Endpoint::DeleteSite,
    Endpoint::GetAsset,
    Endpoint::DeleteAsset,
    Endpoint::RestoreAsset,
    Endpoint::ListDeletedAssets,
    Endpoint::GetGrant,
    Endpoint::PatchGrant,
    Endpoint::DeleteGrant,
    Endpoint::GetSite,
    Endpoint::PatchSchedule,
    Endpoint::DeleteSchedule,
    Endpoint::RevokeEnrollmentGrant,
    Endpoint::MyGrants,
    Endpoint::ReclassifyAsset,
    Endpoint::PatchMembership,
    Endpoint::ExportAssets,
    Endpoint::ImportDryRun,
    Endpoint::ImportCommit,
];

/// Capabilities no row of `ENDPOINTS` exercises, each with where else it is proved. A capability
/// must appear here or behind an `Endpoint` (see the header), or
/// `every_capability_has_a_matrix_row_or_a_stated_reason` fails.
const COVERED_ELSEWHERE: &[(Capability, &str)] = &[
    (
        Capability::AgentIdentityRevoke,
        "POST .../agents/{agentId}/revoke-identity needs a person's proof: tests/agent_lifecycle_api.rs runs it role by role",
    ),
    (
        Capability::OrganizationManage,
        "global-only organization routes check the global flag; role table in authorization.rs/roles.rs",
    ),
    (
        Capability::AuditRead,
        "GET /audit lives in audit_read.rs, role by role",
    ),
    (
        Capability::ArtifactReadRaw,
        "raw/normalized content route needs real versions: config_ingest.rs",
    ),
    (
        Capability::CollectionRead,
        "collection requests need a published model and jobs: collections_api.rs",
    ),
    (
        Capability::CollectionRun,
        "POST collections needs grants and jobs: collections_api.rs, operations_require_grant.rs",
    ),
    (
        Capability::DiscoveryRun,
        "POST discovery-runs needs a scope, an AGENT and a grant of that scope: discovery.rs, role by role, and operations_require_grant.rs",
    ),
    (
        Capability::DiscoveryTriage,
        "ignore, restore and register need a candidate seen by an AGENT: discovery.rs, role by role",
    ),
    (
        Capability::TerminalOpen,
        "POST terminal-sessions needs an AGENT with a live flow, a read-only credential, an approved host key and a grant covering the asset: terminal.rs, role by role, and operations_require_grant.rs",
    ),
    (
        Capability::TerminalSessionTerminate,
        "ending somebody else's session needs two people and a live session: terminal.rs, role by role",
    ),
    (
        Capability::TerminalRecordingRead,
        "the download needs a recorded session and a recording key: terminal_recording.rs, role by role",
    ),
    (
        Capability::ChangeApply,
        "preview, request and confirm need a model, a base version and TOTP: changes.rs, role by role, and operations_require_grant.rs",
    ),
    (
        Capability::ChangeManage,
        "cancelling somebody else's change and resolving an uncertain one need real changes and TOTP: changes.rs and changes_guard.rs",
    ),
    (
        Capability::ProblemReportReadAll,
        "reading the reports of OTHER authors needs two people: problem_reports.rs, role by role",
    ),
];

#[test]
fn every_capability_has_a_matrix_row_or_a_stated_reason() {
    let covered: Vec<Capability> = ENDPOINTS.iter().filter_map(|e| e.capability()).collect();
    let mut missing = Vec::new();
    for capability in Capability::ALL.iter().copied() {
        let elsewhere = COVERED_ELSEWHERE.iter().any(|(c, _)| *c == capability);
        match (covered.contains(&capability), elsewhere) {
            (false, false) => missing.push(format!("{capability:?}: no Endpoint and not listed")),
            (true, true) => missing.push(format!(
                "{capability:?}: has an Endpoint, drop it from COVERED_ELSEWHERE"
            )),
            _ => {}
        }
    }
    for (capability, reason) in COVERED_ELSEWHERE {
        assert!(!reason.is_empty(), "{capability:?} needs a reason");
    }
    assert!(missing.is_empty(), "matrix gaps:\n{}", missing.join("\n"));
}

impl Endpoint {
    /// The capability the endpoint exercises. `None`: still checked by hand-written code outside
    /// `authorization` (agent enrollment, "Integracoes e agentes" is TBD in CONTRATO-OND-01), so the
    /// table gives its allowed set explicitly instead.
    fn capability(self) -> Option<Capability> {
        Some(match self {
            Self::ListAssets | Self::Summary | Self::GetAsset | Self::ExportAssets => {
                Capability::AssetRead
            }
            Self::DeleteAsset => Capability::AssetDelete,
            Self::RestoreAsset => Capability::AssetRestore,
            Self::CreateAsset | Self::ImportDryRun | Self::ImportCommit => Capability::AssetCreate,
            Self::PatchAsset => Capability::AssetUpdate,
            Self::StatusAgents
            | Self::ListSchedules
            | Self::CreateSchedule
            | Self::PatchSchedule
            | Self::DeleteSchedule => Capability::StatusScheduleManage,
            Self::ListDeletedAssets => Capability::AssetListDeleted,
            Self::GetGrant | Self::PatchGrant | Self::DeleteGrant => {
                Capability::OperatorGrantManage
            }
            Self::GetSite => Capability::SiteRead,
            Self::MyGrants => return None,
            Self::RevokeEnrollmentGrant => return None,
            Self::ListMemberships | Self::CreateMembership | Self::PatchMembership => {
                Capability::MembershipManage
            }
            Self::ReclassifyAsset => Capability::AssetReclassify,
            Self::ListEnrollmentGrants | Self::IssueEnrollmentGrant => return None,
            Self::ListSites => Capability::SiteRead,
            Self::ListAgents | Self::GetAgent | Self::ListAgentBindings => Capability::AgentRead,
            Self::PatchAgent => Capability::AgentManage,
            Self::ListCredentials | Self::GetCredential | Self::ListAssetCredentials => {
                Capability::CredentialRead
            }
            Self::CreateCredential
            | Self::PatchCredential
            | Self::ReplaceCredentialSecret
            | Self::DeleteCredential
            | Self::LinkAssetCredential => Capability::CredentialManage,
            Self::ListHostKeys | Self::GetSnmpEngine => Capability::HostKeyRead,
            Self::RegisterHostKey | Self::DecideHostKey | Self::DecideSnmpEngine => {
                Capability::HostKeyManage
            }
            Self::CreateSite | Self::PatchSite | Self::DeleteSite => Capability::SiteManage,
            Self::GetTopologyGraph => Capability::TopologyRead,
            Self::CreateTopologyLink | Self::GetTopologySettings => Capability::TopologyLinkManage,
            Self::ListTerminalSessions => Capability::TerminalSessionRead,
            Self::GetTerminalSettings => Capability::TerminalPolicyManage,
            Self::GetOrgTransportPolicy | Self::GetAssetTransportPolicy => {
                Capability::TransportPolicyRead
            }
            Self::PutOrgTransportPolicy | Self::PatchAssetTransportPolicy => {
                Capability::TransportPolicyManage
            }
            Self::GetCredentialPolicy | Self::PutCredentialPolicy => {
                Capability::CredentialPolicyManage
            }
            Self::ListAssetVersions | Self::GetAssetConfiguration => Capability::ArtifactRead,
            Self::ListAssetFacts => Capability::AssetRead,
            Self::GetRetentionPolicy => Capability::RetentionRead,
            Self::PutRetentionPolicy | Self::GetRetentionEstimate | Self::PostRetentionWhatIf => {
                Capability::RetentionManage
            }
            Self::ListGitDestinations | Self::ListGitExports => Capability::GitExportRead,
            Self::PatchGitDestination => Capability::GitExportManage,
            Self::ListCollectionSchedules
            | Self::GetCollectionSchedule
            | Self::ListScheduleExecutions
            | Self::GetSchedulePolicy
            | Self::ListServerRuns
            | Self::ListChangeWindows
            | Self::GetChangeWindow
            | Self::EvaluateChangeWindow => Capability::ScheduleRead,
            Self::CreateCollectionSchedule
            | Self::PauseCollectionSchedule
            | Self::RunCollectionSchedule
            | Self::PutSchedulePolicy
            | Self::CreatePolicyEvaluationSchedule
            | Self::RunPolicyEvaluationSchedule
            | Self::CancelScheduleExecution
            | Self::CreateChangeWindow
            | Self::PutChangeWindow
            | Self::DeleteChangeWindow => Capability::ScheduleManage,
            Self::ListPolicies
            | Self::GetPolicy
            | Self::ListPolicyRevisions
            | Self::GetPolicyRevision
            | Self::DiffPolicyRevisions
            | Self::ListPolicyExceptions
            | Self::ListAssetCompliance
            | Self::ListPolicyResults
            | Self::GetComplianceSummary
            | Self::ListComplianceChanges => Capability::PolicyRead,
            Self::ListAlerts | Self::GetAlert => Capability::AlertRead,
            Self::AcknowledgeAlert | Self::SilenceAlert | Self::ResolveAlert => {
                Capability::AlertAcknowledge
            }
            Self::GetAlertSettings | Self::PutAlertSettings => Capability::AlertConfigManage,
            Self::ListNotificationChannels
            | Self::CreateNotificationChannel
            | Self::ListNotificationDeliveries => Capability::NotificationManage,
            Self::ListNotifications
            | Self::UnreadNotificationCount
            | Self::ReadAllNotifications => Capability::NotificationRead,
            Self::ListChanges | Self::ListWriteAuthorizations => Capability::ChangeRead,
            Self::GetChangeSettings | Self::GetWritePolicy | Self::GetAutomationSettings => {
                Capability::WritePolicyManage
            }
            Self::ListAutomationAuthorizations => Capability::AutomationManage,
            Self::ListServiceAccounts
            | Self::GetServiceAccount
            | Self::ListServiceAccountTokens => Capability::ServiceAccountRead,
            Self::RevokeServiceAccount => Capability::ServiceAccountManage,
            Self::ListDiscoveryScopes | Self::ListDiscoveryRuns | Self::ListDiscoveryCandidates => {
                Capability::DiscoveryRead
            }
            Self::CreateDiscoveryScope => Capability::DiscoveryScopeManage,
            Self::CreatePolicy
            | Self::SavePolicyDraft
            | Self::RestorePolicyDraft
            | Self::DiscardPolicyDraft
            | Self::PublishPolicy
            | Self::RetirePolicy
            | Self::DuplicatePolicy
            | Self::CreatePolicyException
            | Self::RevokePolicyException
            | Self::SimulatePolicy
            | Self::GetPolicySimulation
            | Self::ListSimulationAffected
            | Self::CancelPolicySimulation => Capability::PolicyManage,
            Self::ListAgentLogs | Self::DownloadAgentLogs => Capability::AgentLogRead,
            Self::CreateProblemReport
            | Self::ListProblemReports
            | Self::GetProblemReport
            | Self::DownloadProblemReport => Capability::ProblemReportCreate,
            Self::ListOperatorGrants
            | Self::CreateOperatorGrant
            | Self::ListGrantLimits
            | Self::SetGrantLimit => Capability::OperatorGrantManage,
        })
    }

    /// 03-T14 (DEC-126 #4, decision of the owner): collecting is operating equipment. Whoever creates,
    /// renews or runs a collection schedule needs `schedule.manage` AND a `collection.run` grant of their
    /// own, for every role (the global administrator included, through a vinculo of its own). Pausing,
    /// removing and the policy only stop or bound what an authorization already covers: no grant.
    fn also_needs_collection_run(self) -> bool {
        matches!(
            self,
            Self::CreateCollectionSchedule | Self::RunCollectionSchedule
        )
    }

    fn allowed(self, role: Role) -> bool {
        match self.capability() {
            Some(capability) => {
                allowed(role, capability)
                    && (!self.also_needs_collection_run()
                        || allowed(role, Capability::CollectionRun))
            }
            // Enrollment: global and organization administrators only (CONTRATO, OP-08).
            // `GET /auth/me/grants` belongs to whoever is signed in.
            None if self.org_scoped() => matches!(
                role,
                Role::Global | Role::GlobalGranted | Role::OrgAdmin | Role::OrgAdminGranted
            ),
            None => true,
        }
    }

    /// Endpoints still on `auth.rs::ensure_can_manage_members` answer 403 to someone who cannot
    /// even see the organization; those on `authorization::require` answer 404 (no enumeration).
    fn hides_foreign_organizations(self) -> bool {
        !matches!(
            self,
            Self::ListMemberships
                | Self::CreateMembership
                | Self::PatchMembership
                | Self::ListEnrollmentGrants
                | Self::IssueEnrollmentGrant
                | Self::RevokeEnrollmentGrant
        )
    }

    fn org_scoped(self) -> bool {
        !matches!(self, Self::MyGrants)
    }

    /// 04-T2: a suspended organization changes no policy, the global administrator included.
    fn is_policy_mutation(self) -> bool {
        self.capability() == Some(Capability::PolicyManage)
            && !matches!(
                self,
                Self::GetPolicySimulation | Self::ListSimulationAffected
            )
    }
}

impl Endpoint {
    /// What a member of the organization who lacks the right gets. A deleted asset is hidden from
    /// whoever may not restore it, so restoring answers 404 to them, never a 403 that would
    /// confirm it exists.
    fn denial_in_own_organization(self) -> StatusCode {
        match self {
            Self::RestoreAsset => StatusCode::NOT_FOUND,
            _ => StatusCode::FORBIDDEN,
        }
    }
}

fn schedule_body(agent: &[u8], asset_id: &str, t: i64) -> Value {
    let agent_hex: String = agent.iter().map(|byte| format!("{byte:02x}")).collect();
    json!({
        "agent_instance_id": agent_hex, "asset_id": asset_id, "port": 22,
        "interval_seconds": 60, "next_due_at_unix_seconds": t + 60,
        "expires_at_unix_seconds": t + 3600, "timeout_millis": 1000
    })
}

/// The one Git destination of the organization (created on first use, OFF, over https with a
/// placeholder token profile) and its current revision.
async fn git_destination(env: &Env, org: &str) -> (String, i64) {
    let mut tx = env.owner().await;
    let found = sqlx::query_as::<_, (String, i64)>(
        "SELECT id,revision FROM tarantula.git_destinations WHERE organization_id=$1 ORDER BY created_at LIMIT 1",
    )
    .bind(org)
    .fetch_optional(&mut *tx)
    .await
    .expect("destination lookup");
    if let Some(found) = found {
        tx.commit().await.expect("commit");
        return found;
    }
    let credential: String = sqlx::query_scalar(
        "INSERT INTO tarantula.credential_profiles(organization_id,name,kind,purpose) VALUES ($1,$2,'https_token','git_export') RETURNING id",
    )
    .bind(org)
    .bind(format!("git-token-{}", common::random_hex()))
    .fetch_one(&mut *tx)
    .await
    .expect("credential fixture");
    sqlx::query("INSERT INTO tarantula.credential_secrets(organization_id,credential_id,nonce,ciphertext) VALUES ($1,$2,$3,$4)")
        .bind(org)
        .bind(&credential)
        .bind(org_fixture::random_bytes(12))
        .bind(org_fixture::random_bytes(32))
        .execute(&mut *tx)
        .await
        .expect("credential secret fixture");
    let found = sqlx::query_as::<_, (String, i64)>(
        "INSERT INTO tarantula.git_destinations(organization_id,name,url,branch,author_name,author_email,credential_id) VALUES ($1,$2,'https://git.example.net/team/matrix.git','main','Matrix','matrix@example.net',$3) RETURNING id,revision",
    )
    .bind(org)
    .bind(format!("matrix-{}", common::random_hex()))
    .bind(&credential)
    .fetch_one(&mut *tx)
    .await
    .expect("destination fixture");
    tx.commit().await.expect("commit");
    found
}

/// Removes the live simulations of the organization (the matrix would otherwise fill the limit of two).
async fn clear_simulations(env: &Env, org: &str) {
    let mut tx = env.owner().await;
    sqlx::query("DELETE FROM tarantula.policy_simulations WHERE organization_id=$1")
        .bind(org)
        .execute(&mut *tx)
        .await
        .expect("clear simulations");
    tx.commit().await.expect("commit");
}

/// A simulation of revision 1 of the policy, running and held by nobody, inserted as the schema owner.
async fn make_simulation(env: &Env, org: &str, admin: &str, policy_id: &str) -> String {
    let mut tx = env.owner_as(admin).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.policy_simulations(organization_id,policy_id,source,source_revision,document,scope,created_by) SELECT $1,$2,'revision',1,r.canonical,'{\"all\":true}'::jsonb,$3 FROM tarantula.policy_revisions r WHERE r.policy_id=$2 AND r.revision=1 RETURNING id",
    )
    .bind(org)
    .bind(policy_id)
    .bind(admin)
    .fetch_one(&mut *tx)
    .await
    .expect("simulation fixture");
    tx.commit().await.expect("commit simulation");
    id
}

/// A schedule of the organization (revision 1, active, an interval on a fresh usable asset),
/// inserted as the organization's administrator would. Returns its id and revision.
async fn fresh_schedule(world: &World, org: &str) -> (String, i64) {
    let env = &world.env;
    let asset = env.asset_with_ip(org).await;
    let admin = &world.grantors[org];
    let mut tx = env.owner_as(admin).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.schedules(organization_id,kind,created_by) VALUES ($1,'config',$2) RETURNING id",
    )
    .bind(org)
    .bind(admin)
    .fetch_one(&mut *tx)
    .await
    .expect("schedule fixture");
    sqlx::query("INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by) VALUES ($1,$2,1,'matrix','active',$3,'dump',$4,'interval',3600,date_trunc('second',clock_timestamp()),clock_timestamp(),$5,clock_timestamp(),clock_timestamp()+interval '1 hour',$5)")
        .bind(org)
        .bind(&id)
        .bind(world.model.as_slice())
        .bind(&asset)
        .bind(admin)
        .execute(&mut *tx)
        .await
        .expect("revision fixture");
    tx.commit().await.expect("commit schedule");
    (id, 1)
}

/// A schedule of the SERVER (a policy evaluation over every policy; revision 1, active, authorized for an
/// hour), inserted as the organization's administrator would. Returns its id.
async fn fresh_server_schedule(world: &World, org: &str) -> String {
    let env = &world.env;
    let admin = &world.grantors[org];
    let mut tx = env.owner_as(admin).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.schedules(organization_id,kind,created_by) VALUES ($1,'policy_evaluation',$2) RETURNING id",
    )
    .bind(org)
    .bind(admin)
    .fetch_one(&mut *tx)
    .await
    .expect("server schedule fixture");
    sqlx::query("INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by) VALUES ($1,$2,1,'matrix','active','interval',3600,date_trunc('second',clock_timestamp()),clock_timestamp(),$3,clock_timestamp(),clock_timestamp()+interval '1 hour',$3)")
        .bind(org)
        .bind(&id)
        .bind(admin)
        .execute(&mut *tx)
        .await
        .expect("server revision fixture");
    tx.commit().await.expect("commit server schedule");
    id
}

/// A pending execution of the SERVER of a fresh schedule. Returns the schedule id and the execution id.
async fn fresh_server_run(world: &World, org: &str) -> (String, String) {
    let schedule = fresh_server_schedule(world, org).await;
    let run = format!("{}{}", common::random_hex(), &common::random_hex()[..8]);
    let mut tx = world.env.owner().await;
    sqlx::query("INSERT INTO tarantula.schedule_server_runs(id,organization_id,kind,schedule_id,revision,slot) VALUES ($1,$2,'policy_evaluation',$3,1,$4)")
        .bind(&run)
        .bind(org)
        .bind(&schedule)
        .bind(1_i64)
        .execute(&mut *tx)
        .await
        .expect("server run fixture");
    tx.commit().await.expect("commit server run");
    (schedule, run)
}

/// A change window of the organization (revision 1, active, every asset). Returns its id.
async fn fresh_window(world: &World, org: &str) -> String {
    let admin = &world.grantors[org];
    let mut tx = world.env.owner_as(admin).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.change_windows(organization_id,created_by) VALUES ($1,$2) RETURNING id",
    )
    .bind(org)
    .bind(admin)
    .fetch_one(&mut *tx)
    .await
    .expect("window fixture");
    sqlx::query("INSERT INTO tarantula.change_window_revisions(organization_id,window_id,revision,name,state,enabled,scope_kind,cron_expression,time_zone,duration_minutes,changed_by) VALUES ($1,$2,1,'matrix','active',true,'all','0 2 * * *','UTC',60,$3)")
        .bind(org)
        .bind(&id)
        .bind(admin)
        .execute(&mut *tx)
        .await
        .expect("window revision fixture");
    tx.commit().await.expect("commit window");
    id
}

struct Call {
    method: &'static str,
    uri: String,
    headers: Vec<(&'static str, String)>,
    body: Value,
}

/// A request that, if authorized, finds every resource it needs (so a 404 can only mean "you may
/// not even see this organization"). Fresh resources per call: destructive cells do not interfere.
async fn call_for(
    world: &World,
    endpoint: Endpoint,
    org: &str,
    viewer: Option<&org_fixture::Person>,
) -> Call {
    let env = &world.env;
    let base = format!("/api/v1/organizations/{org}");
    let idem = |name: &'static str| (name, key());
    match endpoint {
        Endpoint::ListAssets => Call {
            method: "GET",
            uri: format!("{base}/assets"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::Summary => Call {
            method: "GET",
            uri: format!("{base}/assets/summary"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::CreateAsset => Call {
            method: "POST",
            uri: format!("{base}/assets"),
            headers: vec![idem("Idempotency-Key")],
            body: json!({"hostname": format!("m{}.example.net", common::random_hex())}),
        },
        Endpoint::PatchAsset => {
            let id = env.asset(org, "active", &[]).await;
            Call {
                method: "PATCH",
                uri: format!("{base}/assets/{id}"),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body: json!({"display_name": "matrix"}),
            }
        }
        Endpoint::StatusAgents => Call {
            method: "GET",
            uri: format!("{base}/status-agents"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ListSchedules => Call {
            method: "GET",
            uri: format!("{base}/status-schedules"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::CreateSchedule => {
            let id = env.asset_with_ip(org).await;
            Call {
                method: "POST",
                uri: format!("{base}/status-schedules"),
                headers: vec![idem("Idempotency-Key")],
                body: schedule_body(&world.agents[org], &id, common::now() as i64),
            }
        }
        Endpoint::ListMemberships => Call {
            method: "GET",
            uri: format!("{base}/memberships"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::CreateMembership => {
            let username = format!("m-new-{}", common::random_hex());
            common::insert_user(&env.db.migration, &username, false).await;
            Call {
                method: "POST",
                uri: format!("{base}/memberships"),
                headers: vec![idem("Idempotency-Key")],
                body: json!({"username": username, "role": "reader"}),
            }
        }
        Endpoint::ListEnrollmentGrants => Call {
            method: "GET",
            uri: format!("{base}/agent-enrollment-grants"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::IssueEnrollmentGrant => Call {
            method: "POST",
            uri: format!("{base}/agent-enrollment-grants"),
            headers: vec![idem("Idempotency-Key")],
            body: json!({}),
        },
        Endpoint::ListOperatorGrants => Call {
            method: "GET",
            uri: format!("{base}/operator-grants"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::CreateOperatorGrant => {
            let target = env.person("m-target", Some((org, "operator"))).await;
            Call {
                method: "POST",
                uri: format!("{base}/operator-grants"),
                headers: vec![idem("Idempotency-Key")],
                body: json!({
                    "user_id": target.id, "capability": "collection.run", "scope": {"kind": "organization"},
                    "valid_until_unix_seconds": common::now() as i64 + 3600, "reason": "matrix"
                }),
            }
        }
        Endpoint::ListGrantLimits => Call {
            method: "GET",
            uri: format!("{base}/operator-grant-limits"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::GetAsset => {
            let id = env.asset(org, "active", &[]).await;
            Call {
                method: "GET",
                uri: format!("{base}/assets/{id}"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::DeleteAsset => {
            let id = env.asset(org, "decommissioned", &[]).await;
            Call {
                method: "DELETE",
                uri: format!("{base}/assets/{id}"),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body: Value::Null,
            }
        }
        Endpoint::RestoreAsset => {
            let id = env.deleted_asset(org, &world.actor, 1).await;
            Call {
                method: "POST",
                uri: format!("{base}/assets/{id}/restore"),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body: Value::Null,
            }
        }
        Endpoint::GetTopologyGraph => Call {
            method: "GET",
            uri: format!("{base}/topology/graph"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::GetTopologySettings => Call {
            method: "GET",
            uri: format!("{base}/topology-settings"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ListTerminalSessions => Call {
            method: "GET",
            uri: format!("{base}/terminal-sessions"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::GetTerminalSettings => Call {
            method: "GET",
            uri: format!("{base}/terminal-settings"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::CreateTopologyLink => {
            let (a, b) = (
                env.asset(org, "active", &[]).await,
                env.asset(org, "active", &[]).await,
            );
            Call {
                method: "POST",
                uri: format!("{base}/topology/links"),
                headers: vec![idem("Idempotency-Key")],
                body: json!({"a": {"asset_id": a, "port": "p1"}, "b": {"asset_id": b, "port": "p2"}}),
            }
        }
        Endpoint::ListSites => Call {
            method: "GET",
            uri: format!("{base}/sites"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::CreateSite => Call {
            method: "POST",
            uri: format!("{base}/sites"),
            headers: vec![idem("Idempotency-Key")],
            body: json!({"name": format!("matrix-{}", common::random_hex())}),
        },
        Endpoint::PatchSite => {
            let id = env.site(org).await;
            Call {
                method: "PATCH",
                uri: format!("{base}/sites/{id}"),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body: json!({"description": "matrix"}),
            }
        }
        Endpoint::DeleteSite => {
            let id = env.site(org).await;
            Call {
                method: "DELETE",
                uri: format!("{base}/sites/{id}"),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body: Value::Null,
            }
        }
        Endpoint::ListDeletedAssets => Call {
            method: "GET",
            uri: format!("{base}/assets?deleted=only"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::GetGrant | Endpoint::PatchGrant | Endpoint::DeleteGrant => {
            let target = env.person("m-holder", Some((org, "operator"))).await;
            let mut tx = env.owner_as(&world.grantors[org]).await;
            let id: String = sqlx::query_scalar("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'collection.run','organization',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','matrix',$3) RETURNING id")
                .bind(org)
                .bind(&target.id)
                .bind(&world.grantors[org])
                .fetch_one(&mut *tx)
                .await
                .expect("grant fixture");
            tx.commit().await.expect("commit grant");
            let uri = format!("{base}/operator-grants/{id}");
            match endpoint {
                Endpoint::GetGrant => Call {
                    method: "GET",
                    uri,
                    headers: vec![],
                    body: Value::Null,
                },
                Endpoint::PatchGrant => Call {
                    method: "PATCH",
                    uri,
                    headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                    body: json!({"reason": "matrix edited"}),
                },
                _ => Call {
                    method: "DELETE",
                    uri,
                    headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                    body: Value::Null,
                },
            }
        }
        Endpoint::ListServiceAccounts => Call {
            method: "GET",
            uri: format!("{base}/service-accounts"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::GetServiceAccount
        | Endpoint::ListServiceAccountTokens
        | Endpoint::RevokeServiceAccount => {
            // The account of the administrator of the organization (the fixture owner of the grants), made fresh.
            let mut tx = env.owner().await;
            let id: String = sqlx::query_scalar("INSERT INTO tarantula.service_accounts(organization_id,name,role,scopes,owner_user_id,created_by) VALUES ($1,$2,'reader',ARRAY['asset.read'],$3,$3) RETURNING id")
                .bind(org)
                .bind(format!("matrix-{}", common::random_hex()))
                .bind(&world.grantors[org])
                .fetch_one(&mut *tx)
                .await
                .expect("service account fixture");
            tx.commit().await.expect("commit service account");
            let uri = format!("{base}/service-accounts/{id}");
            match endpoint {
                Endpoint::GetServiceAccount => Call {
                    method: "GET",
                    uri,
                    headers: vec![],
                    body: Value::Null,
                },
                Endpoint::ListServiceAccountTokens => Call {
                    method: "GET",
                    uri: format!("{uri}/tokens"),
                    headers: vec![],
                    body: Value::Null,
                },
                _ => Call {
                    method: "DELETE",
                    uri,
                    headers: vec![("If-Match", "\"1\"".to_owned())],
                    body: Value::Null,
                },
            }
        }
        Endpoint::GetSite => {
            let id = env.site(org).await;
            Call {
                method: "GET",
                uri: format!("{base}/sites/{id}"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::PatchSchedule | Endpoint::DeleteSchedule => {
            let asset = env.asset_with_ip(org).await;
            let agent = &world.agents[org];
            let t = common::now() as i64;
            let schedule = format!("m-{}", common::random_hex());
            let mut tx = env.owner_as(&world.actor).await;
            sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,22,60,to_timestamp($5),to_timestamp($6),1000,$7)")
                .bind(&schedule)
                .bind(org)
                .bind(agent)
                .bind(&asset)
                .bind((t + 60) as f64)
                .bind((t + 3600) as f64)
                .bind(&world.actor)
                .execute(&mut *tx)
                .await
                .expect("schedule fixture");
            tx.commit().await.expect("commit schedule");
            let uri = format!("{base}/status-schedules/{schedule}");
            if matches!(endpoint, Endpoint::PatchSchedule) {
                Call {
                    method: "PATCH",
                    uri,
                    headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                    body: schedule_body(agent, &asset, t),
                }
            } else {
                Call {
                    method: "DELETE",
                    uri,
                    headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                    body: Value::Null,
                }
            }
        }
        Endpoint::RevokeEnrollmentGrant => Call {
            method: "DELETE",
            uri: format!(
                "{base}/agent-enrollment-grants/{}{}",
                common::random_hex(),
                common::random_hex()[..8].to_owned()
            ),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ReclassifyAsset => {
            let id = env.asset(org, "active", &["old"]).await;
            Call {
                method: "PATCH",
                uri: format!("{base}/assets/{id}"),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body: json!({"tags": ["matrix-new"]}),
            }
        }
        Endpoint::PatchMembership => {
            let member = env.person("m-member", Some((org, "reader"))).await;
            Call {
                method: "PATCH",
                uri: format!("{base}/memberships/{}", member.id),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body: json!({"role": "reader", "status": "active"}),
            }
        }
        Endpoint::ExportAssets => Call {
            method: "GET",
            uri: format!("{base}/assets/export"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ImportDryRun | Endpoint::ImportCommit => {
            let mode = if matches!(endpoint, Endpoint::ImportDryRun) {
                "dry-run"
            } else {
                "commit"
            };
            let columns = "hostname,display_name,management_ip,vendor,platform,model,serial_number,os_version,site,rack,tenant,asset_role,environment,criticality,status,tags";
            Call {
                method: "POST",
                uri: format!("{base}/assets/import?mode={mode}"),
                headers: vec![idem("Idempotency-Key")],
                body: Value::String(format!(
                    "{columns}\nmx{}.example.net{}\n",
                    common::random_hex(),
                    ",".repeat(15)
                )),
            }
        }
        Endpoint::MyGrants => Call {
            method: "GET",
            uri: "/api/v1/auth/me/grants".to_owned(),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::SetGrantLimit => Call {
            method: "PUT",
            uri: format!("{base}/operator-grant-limits/collection.run"),
            headers: vec![idem("Idempotency-Key")],
            body: json!({"max_seconds": 3600}),
        },
        Endpoint::ListAgents => Call {
            method: "GET",
            uri: format!("{base}/agents"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ListCredentials => Call {
            method: "GET",
            uri: format!("{base}/credentials"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::CreateCredential => Call {
            method: "POST",
            uri: format!("{base}/credentials"),
            headers: vec![idem("Idempotency-Key")],
            body: json!({
                "name": format!("matrix-{}", common::random_hex()),
                "type": "snmp_v2c",
                "secret": {"community": "matrix-community"}
            }),
        },
        Endpoint::GetCredential
        | Endpoint::PatchCredential
        | Endpoint::ReplaceCredentialSecret
        | Endpoint::DeleteCredential => {
            let id = env.credential(org).await;
            let uri = format!("{base}/credentials/{id}");
            let with_revision = vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())];
            match endpoint {
                Endpoint::GetCredential => Call {
                    method: "GET",
                    uri,
                    headers: vec![],
                    body: Value::Null,
                },
                Endpoint::PatchCredential => Call {
                    method: "PATCH",
                    uri,
                    headers: with_revision,
                    body: json!({"description": "matrix"}),
                },
                Endpoint::ReplaceCredentialSecret => Call {
                    method: "PUT",
                    uri: format!("{uri}/secret"),
                    headers: with_revision,
                    body: json!({"secret": {"community": "matrix-rotated"}}),
                },
                _ => Call {
                    method: "DELETE",
                    uri,
                    headers: with_revision,
                    body: Value::Null,
                },
            }
        }
        Endpoint::ListAssetCredentials => {
            let asset = env.asset(org, "active", &[]).await;
            Call {
                method: "GET",
                uri: format!("{base}/assets/{asset}/credentials"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::LinkAssetCredential => {
            let asset = env.asset(org, "active", &[]).await;
            let credential = env.credential(org).await;
            Call {
                method: "POST",
                uri: format!("{base}/assets/{asset}/credentials"),
                headers: vec![idem("Idempotency-Key")],
                body: json!({"credential_id": credential, "priority": 1}),
            }
        }
        Endpoint::GetOrgTransportPolicy => Call {
            method: "GET",
            uri: format!("{base}/transport-policy"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::PutOrgTransportPolicy => {
            // The revision the server holds now (1 until the first write): cells run in sequence
            // and each successful write moves it.
            let mut tx = env.owner().await;
            let revision: i64 = sqlx::query_scalar("SELECT COALESCE((SELECT revision FROM tarantula.organization_transport_policy WHERE organization_id=$1),1)")
                .bind(org)
                .fetch_one(&mut *tx)
                .await
                .expect("policy revision");
            Call {
                method: "PUT",
                uri: format!("{base}/transport-policy"),
                headers: vec![
                    idem("Idempotency-Key"),
                    ("If-Match", format!("\"{revision}\"")),
                ],
                body: json!({"telnet_enabled": true}),
            }
        }
        Endpoint::GetCredentialPolicy => Call {
            method: "GET",
            uri: format!("{base}/credential-policy"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::PutCredentialPolicy => {
            let mut tx = env.owner().await;
            let revision: i64 = sqlx::query_scalar("SELECT COALESCE((SELECT revision FROM tarantula.credential_delivery_policy WHERE organization_id=$1),1)")
                .bind(org)
                .fetch_one(&mut *tx)
                .await
                .expect("credential policy revision");
            Call {
                method: "PUT",
                uri: format!("{base}/credential-policy"),
                headers: vec![
                    idem("Idempotency-Key"),
                    ("If-Match", format!("\"{revision}\"")),
                ],
                body: json!({"local_copy_allowed": true}),
            }
        }
        Endpoint::ListGitDestinations => Call {
            method: "GET",
            uri: format!("{base}/git-destinations"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ListGitExports => {
            let (id, _) = git_destination(env, org).await;
            Call {
                method: "GET",
                uri: format!("{base}/git-destinations/{id}/exports"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::PatchGitDestination => {
            let (id, revision) = git_destination(env, org).await;
            Call {
                method: "PATCH",
                uri: format!("{base}/git-destinations/{id}"),
                headers: vec![
                    idem("Idempotency-Key"),
                    ("If-Match", format!("\"{revision}\"")),
                ],
                body: json!({"author_name": format!("matrix {}", common::random_hex())}),
            }
        }
        Endpoint::ListCollectionSchedules => Call {
            method: "GET",
            uri: format!("{base}/schedules"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::GetCollectionSchedule => {
            let (id, _) = fresh_schedule(world, org).await;
            Call {
                method: "GET",
                uri: format!("{base}/schedules/{id}"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::ListScheduleExecutions => {
            let (id, _) = fresh_schedule(world, org).await;
            Call {
                method: "GET",
                uri: format!("{base}/schedules/{id}/executions"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::CreateCollectionSchedule => {
            let asset = env.asset_with_ip(org).await;
            Call {
                method: "POST",
                uri: format!("{base}/schedules"),
                headers: vec![idem("Idempotency-Key")],
                body: json!({
                    "name": "matrix", "kind": "config", "model_sha256": collection_support::hex(&world.model),
                    "asset_id": asset, "valid_for_seconds": 3600,
                    "cadence": {"type": "interval", "seconds": 3600},
                }),
            }
        }
        Endpoint::PauseCollectionSchedule => {
            let (id, _) = fresh_schedule(world, org).await;
            Call {
                method: "POST",
                uri: format!("{base}/schedules/{id}/pause"),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body: Value::Null,
            }
        }
        Endpoint::RunCollectionSchedule => {
            let (id, _) = fresh_schedule(world, org).await;
            Call {
                method: "POST",
                uri: format!("{base}/schedules/{id}/run"),
                headers: vec![idem("Idempotency-Key")],
                body: Value::Null,
            }
        }
        Endpoint::GetSchedulePolicy => Call {
            method: "GET",
            uri: format!("{base}/schedule-policy"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::PutSchedulePolicy => {
            let mut tx = env.owner().await;
            let revision: i64 = sqlx::query_scalar("SELECT COALESCE((SELECT revision FROM tarantula.schedule_policy WHERE organization_id=$1),1)")
                .bind(org)
                .fetch_one(&mut *tx)
                .await
                .expect("schedule policy revision");
            Call {
                method: "PUT",
                uri: format!("{base}/schedule-policy"),
                headers: vec![
                    idem("Idempotency-Key"),
                    ("If-Match", format!("\"{revision}\"")),
                ],
                body: json!({"max_authorization_seconds": 7_776_000}),
            }
        }
        Endpoint::CreatePolicyEvaluationSchedule => Call {
            method: "POST",
            uri: format!("{base}/schedules"),
            headers: vec![idem("Idempotency-Key")],
            body: json!({
                "name": "matrix", "kind": "policy_evaluation", "valid_for_seconds": 3600,
                "cadence": {"type": "interval", "seconds": 3600},
            }),
        },
        Endpoint::RunPolicyEvaluationSchedule => {
            let id = fresh_server_schedule(world, org).await;
            Call {
                method: "POST",
                uri: format!("{base}/schedules/{id}/run"),
                headers: vec![idem("Idempotency-Key")],
                body: Value::Null,
            }
        }
        Endpoint::CancelScheduleExecution => {
            let (schedule, run) = fresh_server_run(world, org).await;
            Call {
                method: "POST",
                uri: format!("{base}/schedules/{schedule}/executions/{run}/cancel"),
                headers: vec![idem("Idempotency-Key")],
                body: Value::Null,
            }
        }
        Endpoint::ListServerRuns => Call {
            method: "GET",
            uri: format!("{base}/server-runs"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ListChangeWindows => Call {
            method: "GET",
            uri: format!("{base}/change-windows"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::GetChangeWindow => {
            let id = fresh_window(world, org).await;
            Call {
                method: "GET",
                uri: format!("{base}/change-windows/{id}"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::CreateChangeWindow => Call {
            method: "POST",
            uri: format!("{base}/change-windows"),
            headers: vec![idem("Idempotency-Key")],
            body: json!({
                "name": "matrix", "scope": {"kind": "all"}, "cron": "0 2 * * *",
                "time_zone": "UTC", "duration_minutes": 60,
            }),
        },
        Endpoint::PutChangeWindow => {
            let id = fresh_window(world, org).await;
            Call {
                method: "PUT",
                uri: format!("{base}/change-windows/{id}"),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body: json!({
                    "name": "matrix 2", "scope": {"kind": "all"}, "cron": "0 3 * * *",
                    "time_zone": "UTC", "duration_minutes": 30,
                }),
            }
        }
        Endpoint::DeleteChangeWindow => {
            let id = fresh_window(world, org).await;
            Call {
                method: "DELETE",
                uri: format!("{base}/change-windows/{id}"),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body: Value::Null,
            }
        }
        Endpoint::EvaluateChangeWindow => {
            let asset = env.asset_with_ip(org).await;
            Call {
                method: "GET",
                uri: format!("{base}/change-windows/evaluate?asset={asset}"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::GetRetentionPolicy => Call {
            method: "GET",
            uri: format!("{base}/retention-policy"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::GetRetentionEstimate => Call {
            method: "GET",
            uri: format!("{base}/retention/estimate"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::PostRetentionWhatIf => Call {
            method: "POST",
            uri: format!("{base}/retention/what-if"),
            headers: vec![],
            body: json!({"max_age_days": 30}),
        },
        Endpoint::PutRetentionPolicy => {
            let mut tx = env.owner().await;
            let revision: i64 = sqlx::query_scalar("SELECT COALESCE((SELECT revision FROM tarantula.retention_policies WHERE organization_id=$1),1)")
                .bind(org)
                .fetch_one(&mut *tx)
                .await
                .expect("retention policy revision");
            // Off, so no cell of the matrix ever leaves a policy that deletes anything.
            Call {
                method: "PUT",
                uri: format!("{base}/retention-policy"),
                headers: vec![
                    idem("Idempotency-Key"),
                    ("If-Match", format!("\"{revision}\"")),
                ],
                body: json!({"enabled": false, "max_age_days": 30}),
            }
        }
        Endpoint::GetAssetTransportPolicy => {
            let id = env.asset(org, "active", &[]).await;
            Call {
                method: "GET",
                uri: format!("{base}/assets/{id}/transport-policy"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::PatchAssetTransportPolicy => {
            let id = env.asset(org, "active", &[]).await;
            Call {
                method: "PATCH",
                uri: format!("{base}/assets/{id}/transport-policy"),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body: json!({"telnet_enabled": true}),
            }
        }
        Endpoint::ListAssetCompliance => {
            let asset = env.asset(org, "active", &[]).await;
            Call {
                method: "GET",
                uri: format!("{base}/assets/{asset}/compliance"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::ListPolicyResults => {
            let name = policies_support::unique_name("m");
            let id = policies_support::make(
                env,
                org,
                &world.grantors[org],
                &name,
                policies_support::Seed::Published,
            )
            .await;
            Call {
                method: "GET",
                uri: format!("{base}/policies/{id}/results"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::GetComplianceSummary | Endpoint::ListComplianceChanges => Call {
            method: "GET",
            uri: format!(
                "{base}/compliance/{}",
                if matches!(endpoint, Endpoint::GetComplianceSummary) {
                    "summary"
                } else {
                    "changes"
                }
            ),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ListAssetVersions
        | Endpoint::GetAssetConfiguration
        | Endpoint::ListAssetFacts => {
            let asset = env.asset(org, "active", &[]).await;
            let leaf = match endpoint {
                Endpoint::ListAssetVersions => "versions",
                Endpoint::GetAssetConfiguration => "configuration",
                _ => "facts",
            };
            Call {
                method: "GET",
                uri: format!("{base}/assets/{asset}/{leaf}"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::ListHostKeys => {
            let asset = env.asset(org, "active", &[]).await;
            Call {
                method: "GET",
                uri: format!("{base}/assets/{asset}/host-keys"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::RegisterHostKey => {
            let asset = env.asset(org, "active", &[]).await;
            Call {
                method: "POST",
                uri: format!("{base}/assets/{asset}/host-keys"),
                headers: vec![idem("Idempotency-Key")],
                body: json!({"algorithm": "ssh-ed25519", "fingerprint": env.fingerprint()}),
            }
        }
        Endpoint::DecideHostKey => {
            let asset = env.asset(org, "active", &[]).await;
            let id = env.host_key(org, &asset).await;
            Call {
                method: "PATCH",
                uri: format!("{base}/assets/{asset}/host-keys/{id}"),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body: json!({"state": "approved"}),
            }
        }
        Endpoint::GetSnmpEngine => {
            let asset = env.asset(org, "active", &[]).await;
            env.snmp_engine(org, &asset, false).await;
            Call {
                method: "GET",
                uri: format!("{base}/assets/{asset}/snmp-engine"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::DecideSnmpEngine => {
            let asset = env.asset(org, "active", &[]).await;
            env.snmp_engine(org, &asset, true).await;
            Call {
                method: "PATCH",
                uri: format!("{base}/assets/{asset}/snmp-engine"),
                headers: vec![("If-Match", "\"1\"".to_owned())],
                body: json!({"action": "accept"}),
            }
        }
        Endpoint::ListAlerts => Call {
            method: "GET",
            uri: format!("{base}/alerts"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::GetAlert => {
            let id = alerts_support::insert_alert(env, org, "collection_failing").await;
            Call {
                method: "GET",
                uri: format!("{base}/alerts/{id}"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::AcknowledgeAlert | Endpoint::SilenceAlert | Endpoint::ResolveAlert => {
            // Resolving needs a type that resolves by hand; the others any.
            let manual = matches!(endpoint, Endpoint::ResolveAlert);
            let id = alerts_support::insert_alert(
                env,
                org,
                if manual {
                    "change_failed"
                } else {
                    "collection_failing"
                },
            )
            .await;
            let (action, body) = match endpoint {
                Endpoint::AcknowledgeAlert => ("acknowledge", Value::Null),
                Endpoint::SilenceAlert => (
                    "silence",
                    json!({"until_unix_seconds": common::now() as i64 + 3600}),
                ),
                _ => ("resolve", Value::Null),
            };
            Call {
                method: "POST",
                uri: format!("{base}/alerts/{id}/{action}"),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body,
            }
        }
        Endpoint::ListNotificationChannels => Call {
            method: "GET",
            uri: format!("{base}/notification-channels"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ListNotificationDeliveries => Call {
            method: "GET",
            uri: format!("{base}/notification-deliveries"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ListNotifications => Call {
            method: "GET",
            uri: format!("{base}/notifications"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::UnreadNotificationCount => Call {
            method: "GET",
            uri: format!("{base}/notifications/unread-count"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ReadAllNotifications => Call {
            method: "POST",
            uri: format!("{base}/notifications/read-all"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::CreateNotificationChannel => Call {
            method: "POST",
            uri: format!("{base}/notification-channels"),
            headers: vec![idem("Idempotency-Key")],
            body: json!({
                "schema": "tarantula.channel/v1",
                "name": format!("matrix-{}", common::random_hex()),
                "kind": "email",
                "email": {"to": ["noc@example.org"]},
            }),
        },
        Endpoint::GetAlertSettings => Call {
            method: "GET",
            uri: format!("{base}/alert-settings"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ListChanges => Call {
            method: "GET",
            uri: format!("{base}/changes"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::GetChangeSettings => Call {
            method: "GET",
            uri: format!("{base}/change-settings"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ListWriteAuthorizations => Call {
            method: "GET",
            uri: format!("{base}/write-authorizations"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::GetAutomationSettings => Call {
            method: "GET",
            uri: format!("{base}/automation-settings"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ListAutomationAuthorizations => Call {
            method: "GET",
            uri: format!("{base}/automation-authorizations"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::GetWritePolicy => Call {
            method: "GET",
            uri: format!("{base}/write-policy"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ListDiscoveryScopes => Call {
            method: "GET",
            uri: format!("{base}/discovery-scopes"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ListDiscoveryRuns => Call {
            method: "GET",
            uri: format!("{base}/discovery-runs"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::ListDiscoveryCandidates => Call {
            method: "GET",
            uri: format!("{base}/discovery-candidates"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::CreateDiscoveryScope => {
            let agent: String = world.agents[org]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            Call {
                method: "POST",
                uri: format!("{base}/discovery-scopes"),
                headers: vec![idem("Idempotency-Key")],
                body: json!({
                    "name": format!("matrix-{}", common::random_hex()),
                    "agent_id": agent,
                    "allow": ["10.0.0.0/24"],
                    "protocols": ["icmp"],
                }),
            }
        }
        Endpoint::PutAlertSettings => {
            // One document per organization: each accepted change moves its revision, so name the current one.
            let mut tx = env.owner().await;
            let revision: i64 = sqlx::query_scalar(
                "SELECT COALESCE(max(revision),1) FROM tarantula.alert_settings WHERE organization_id=$1",
            )
            .bind(org)
            .fetch_one(&mut *tx)
            .await
            .expect("settings revision");
            Call {
                method: "PUT",
                uri: format!("{base}/alert-settings"),
                headers: vec![
                    idem("Idempotency-Key"),
                    ("If-Match", format!("\"{revision}\"")),
                ],
                body: json!({"settings": [{"type": "agent_offline", "threshold": 10}]}),
            }
        }
        Endpoint::ListPolicies => Call {
            method: "GET",
            uri: format!("{base}/policies"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::CreatePolicy => Call {
            method: "POST",
            uri: format!("{base}/policies"),
            headers: vec![idem("Idempotency-Key")],
            body: policies_support::document(&policies_support::unique_name("m")),
        },
        Endpoint::GetPolicy
        | Endpoint::ListPolicyRevisions
        | Endpoint::GetPolicyRevision
        | Endpoint::DiffPolicyRevisions
        | Endpoint::ListPolicyExceptions => {
            let name = policies_support::unique_name("m");
            let id = policies_support::make(
                env,
                org,
                &world.grantors[org],
                &name,
                policies_support::Seed::Published,
            )
            .await;
            let leaf = match endpoint {
                Endpoint::GetPolicy => "",
                Endpoint::ListPolicyRevisions => "/revisions",
                Endpoint::GetPolicyRevision => "/revisions/1",
                Endpoint::DiffPolicyRevisions => "/revisions/diff?from=1&to=1",
                _ => "/exceptions",
            };
            Call {
                method: "GET",
                uri: format!("{base}/policies/{id}{leaf}"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::SavePolicyDraft => {
            let name = policies_support::unique_name("m");
            let id = policies_support::make(
                env,
                org,
                &world.grantors[org],
                &name,
                policies_support::Seed::Draft,
            )
            .await;
            Call {
                method: "PUT",
                uri: format!("{base}/policies/{id}/draft"),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body: policies_support::document(&name),
            }
        }
        Endpoint::RestorePolicyDraft => {
            let name = policies_support::unique_name("m");
            let id = policies_support::make(
                env,
                org,
                &world.grantors[org],
                &name,
                policies_support::Seed::Published,
            )
            .await;
            Call {
                method: "POST",
                uri: format!("{base}/policies/{id}/draft"),
                headers: vec![idem("Idempotency-Key")],
                body: json!({"from_revision": 1}),
            }
        }
        Endpoint::DiscardPolicyDraft => {
            let name = policies_support::unique_name("m");
            let id = policies_support::make(
                env,
                org,
                &world.grantors[org],
                &name,
                policies_support::Seed::PublishedWithDraft,
            )
            .await;
            Call {
                method: "DELETE",
                uri: format!("{base}/policies/{id}/draft"),
                headers: vec![idem("Idempotency-Key")],
                body: Value::Null,
            }
        }
        Endpoint::PublishPolicy => {
            let name = policies_support::unique_name("m");
            let id = policies_support::make(
                env,
                org,
                &world.grantors[org],
                &name,
                policies_support::Seed::Draft,
            )
            .await;
            Call {
                method: "POST",
                uri: format!("{base}/policies/{id}/publish"),
                headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                body: Value::Null,
            }
        }
        Endpoint::RetirePolicy | Endpoint::DuplicatePolicy => {
            let name = policies_support::unique_name("m");
            let id = policies_support::make(
                env,
                org,
                &world.grantors[org],
                &name,
                policies_support::Seed::Published,
            )
            .await;
            match endpoint {
                Endpoint::RetirePolicy => Call {
                    method: "POST",
                    uri: format!("{base}/policies/{id}/retire"),
                    headers: vec![idem("Idempotency-Key")],
                    body: Value::Null,
                },
                _ => Call {
                    method: "POST",
                    uri: format!("{base}/policies/{id}/duplicate"),
                    headers: vec![idem("Idempotency-Key")],
                    body: json!({"name": policies_support::unique_name("copy")}),
                },
            }
        }
        Endpoint::CreatePolicyException | Endpoint::RevokePolicyException => {
            let name = policies_support::unique_name("m");
            let id = policies_support::make(
                env,
                org,
                &world.grantors[org],
                &name,
                policies_support::Seed::Published,
            )
            .await;
            let asset = env.asset(org, "active", &[]).await;
            match endpoint {
                Endpoint::CreatePolicyException => Call {
                    method: "POST",
                    uri: format!("{base}/policies/{id}/exceptions"),
                    headers: vec![idem("Idempotency-Key")],
                    body: json!({
                        "asset_id": asset, "reason": "matrix",
                        "valid_until_unix_seconds": common::now() as i64 + 3600
                    }),
                },
                _ => {
                    let exception = policies_support::make_exception(
                        env,
                        org,
                        &world.grantors[org],
                        &id,
                        &asset,
                    )
                    .await;
                    Call {
                        method: "DELETE",
                        uri: format!("{base}/policies/{id}/exceptions/{exception}"),
                        headers: vec![idem("Idempotency-Key")],
                        body: Value::Null,
                    }
                }
            }
        }
        Endpoint::ListAgentLogs | Endpoint::DownloadAgentLogs => {
            let hex: String = world.agents[org]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let leaf = if matches!(endpoint, Endpoint::ListAgentLogs) {
                "logs"
            } else {
                "logs/download"
            };
            Call {
                method: "GET",
                uri: format!("{base}/agents/{hex}/{leaf}"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::CreateProblemReport => Call {
            method: "POST",
            uri: format!("{base}/problem-reports"),
            headers: vec![idem("Idempotency-Key")],
            body: json!({"screen": "agents", "description": "matrix"}),
        },
        Endpoint::ListProblemReports => Call {
            method: "GET",
            uri: format!("{base}/problem-reports"),
            headers: vec![],
            body: Value::Null,
        },
        Endpoint::GetProblemReport | Endpoint::DownloadProblemReport => {
            // A report whose author is the person who asks (or the grantor, for a request without a
            // session): so the table is about the capability, not about whose report it is.
            let author = viewer.map_or_else(|| world.actor.clone(), |person| person.id.clone());
            let mut tx = env.owner().await;
            let id: String = sqlx::query_scalar("INSERT INTO tarantula.problem_reports(organization_id,author_id,expires_at,size_bytes,content) VALUES ($1,$2,clock_timestamp()+interval '1 hour',2,'{}') RETURNING id")
                .bind(org)
                .bind(&author)
                .fetch_one(&mut *tx)
                .await
                .expect("report fixture");
            tx.commit().await.expect("commit report");
            let leaf = if matches!(endpoint, Endpoint::GetProblemReport) {
                ""
            } else {
                "/download"
            };
            Call {
                method: "GET",
                uri: format!("{base}/problem-reports/{id}{leaf}"),
                headers: vec![],
                body: Value::Null,
            }
        }
        Endpoint::SimulatePolicy => {
            // At most two live simulations per organization: the matrix asks many times, so it starts clean.
            clear_simulations(&world.env, org).await;
            let name = policies_support::unique_name("m");
            let id = policies_support::make(
                env,
                org,
                &world.grantors[org],
                &name,
                policies_support::Seed::Published,
            )
            .await;
            Call {
                method: "POST",
                uri: format!("{base}/policies/{id}/simulate"),
                headers: vec![idem("Idempotency-Key")],
                body: json!({"source": {"revision": 1}}),
            }
        }
        Endpoint::GetPolicySimulation
        | Endpoint::ListSimulationAffected
        | Endpoint::CancelPolicySimulation => {
            let name = policies_support::unique_name("m");
            let id = policies_support::make(
                env,
                org,
                &world.grantors[org],
                &name,
                policies_support::Seed::Published,
            )
            .await;
            let simulation = make_simulation(env, org, &world.grantors[org], &id).await;
            match endpoint {
                Endpoint::GetPolicySimulation => Call {
                    method: "GET",
                    uri: format!("{base}/policies/{id}/simulations/{simulation}"),
                    headers: vec![],
                    body: Value::Null,
                },
                Endpoint::ListSimulationAffected => Call {
                    method: "GET",
                    uri: format!("{base}/policies/{id}/simulations/{simulation}/affected"),
                    headers: vec![],
                    body: Value::Null,
                },
                _ => Call {
                    method: "POST",
                    uri: format!("{base}/policies/{id}/simulations/{simulation}/cancel"),
                    headers: vec![],
                    body: Value::Null,
                },
            }
        }
        Endpoint::GetAgent | Endpoint::ListAgentBindings | Endpoint::PatchAgent => {
            // A fresh agent per call: the label change below moves its revision.
            let agent = env.agent(org).await;
            let hex: String = agent.iter().map(|byte| format!("{byte:02x}")).collect();
            match endpoint {
                Endpoint::GetAgent => Call {
                    method: "GET",
                    uri: format!("{base}/agents/{hex}"),
                    headers: vec![],
                    body: Value::Null,
                },
                Endpoint::ListAgentBindings => Call {
                    method: "GET",
                    uri: format!("{base}/agents/{hex}/bindings"),
                    headers: vec![],
                    body: Value::Null,
                },
                _ => Call {
                    method: "PATCH",
                    uri: format!("{base}/agents/{hex}"),
                    headers: vec![idem("Idempotency-Key"), ("If-Match", "\"1\"".to_owned())],
                    body: json!({"label": "matrix"}),
                },
            }
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Expect {
    /// Authorization let the request in AND the prepared request was valid, so it succeeded: any
    /// 4xx/5xx here would be a real problem (or a masked one), never "authorized".
    Success,
    Status(StatusCode),
}

fn expected(endpoint: Endpoint, role: Role, cond: Cond) -> Expect {
    match cond {
        Cond::NoSession | Cond::RevokedSession => Expect::Status(StatusCode::UNAUTHORIZED),
        // Not addressed to an organization: every signed-in account gets its own (maybe empty) list.
        _ if !endpoint.org_scoped() => Expect::Success,
        // The global administrator keeps administrative access regardless (DEC-060/067), including
        // after losing their own vinculo. The one thing a suspended organization still refuses
        // them is a business rule: an agent cannot be scheduled while its organization is suspended.
        Cond::SuspendedOrganization
            if role.is_global()
                && matches!(endpoint, Endpoint::CreateSchedule | Endpoint::PatchSchedule) =>
        {
            Expect::Status(StatusCode::BAD_REQUEST)
        }
        // 04-T12: a suspended organization starts no new execution of the SERVER (the global administrator
        // included); cancelling and the windows are administrative and stay.
        Cond::SuspendedOrganization
            if role.is_global() && matches!(endpoint, Endpoint::RunPolicyEvaluationSchedule) =>
        {
            Expect::Status(StatusCode::CONFLICT)
        }
        // 04-T11: a suspended organization generates no problem report, the global administrator
        // included (reading what exists stays, DEC-067).
        Cond::SuspendedOrganization
            if role.is_global() && matches!(endpoint, Endpoint::CreateProblemReport) =>
        {
            Expect::Status(StatusCode::FORBIDDEN)
        }
        // 04-T2 (CONTRATO-OND-04): a suspended organization changes no policy; the routines and the
        // handler refuse it for the global administrator too (reading stays, DEC-067). The two things
        // that only REDUCE what is in force, retiring a policy and revoking an exception, are the
        // global administrator's (0201): the general rule below gives them `Success`.
        Cond::SuspendedOrganization
            if role.is_global()
                && endpoint.is_policy_mutation()
                && !matches!(
                    endpoint,
                    Endpoint::RetirePolicy
                        | Endpoint::RevokePolicyException
                        | Endpoint::CancelPolicySimulation
                ) =>
        {
            Expect::Status(StatusCode::FORBIDDEN)
        }
        // FINDING (agent_enrollment.rs, not this trilha): issuing an enrollment grant in a suspended
        // organization is refused inside `issue_agent_enrollment_grant`, and the handler reports
        // every database refusal as 503 `database_unavailable` instead of a 4xx. The refusal itself
        // is right; the status is recorded here so a fix has to update this line.
        Cond::SuspendedOrganization
            if role.is_global() && matches!(endpoint, Endpoint::IssueEnrollmentGrant) =>
        {
            Expect::Status(StatusCode::SERVICE_UNAVAILABLE)
        }
        // 07-T18 (DEC-130 #2, Pergunta 19): the act of authorizing automatic correction is the ORGANIZATION
        // administrator's; the global administrator is denied, whatever vinculo it has (fail closed, as in 04-T5).
        _ if role.is_global() && endpoint.capability() == Some(Capability::AutomationManage) => {
            Expect::Status(StatusCode::FORBIDDEN)
        }
        // DEC-126 #4 (Revisão Sênior B1): the global shortcut is for ADMINISTRATIVE capabilities
        // only. An endpoint that operates equipment applies the same table to the global
        // administrator as to everybody: it needs its own grant through its own vinculo. Where
        // it has none the organization is still visible to it, so the answer is 403, never 404.
        _ if role.is_global()
            && (endpoint.capability().is_some_and(Capability::is_operation)
                || endpoint.also_needs_collection_run()) =>
        {
            if cond == Cond::Own && endpoint.allowed(role) {
                Expect::Success
            } else {
                Expect::Status(StatusCode::FORBIDDEN)
            }
        }
        _ if role.is_global() => Expect::Success,
        Cond::Own => {
            if endpoint.allowed(role) {
                Expect::Success
            } else {
                Expect::Status(endpoint.denial_in_own_organization())
            }
        }
        Cond::SuspendedOrganization => Expect::Status(StatusCode::FORBIDDEN),
        Cond::OtherOrganizationMember | Cond::RevokedVinculo => {
            if endpoint.hides_foreign_organizations() {
                Expect::Status(StatusCode::NOT_FOUND)
            } else {
                Expect::Status(StatusCode::FORBIDDEN)
            }
        }
    }
}

fn is_success(status: StatusCode) -> bool {
    status.is_success()
}

#[tokio::test]
async fn every_organization_endpoint_matches_the_authorization_table_in_every_cell() {
    let Some(world) = world().await else { return };
    let mut failures = Vec::new();
    let mut cells = 0;
    for endpoint in ENDPOINTS {
        for role in ROLES {
            for cond in CONDS {
                let person = world.people[&(role, cond)].as_ref();
                let org = world.path_org(cond).to_owned();
                let call = call_for(&world, *endpoint, &org, person).await;
                let headers: Vec<(&str, &str)> = call
                    .headers
                    .iter()
                    .map(|(name, value)| (*name, value.as_str()))
                    .collect();
                let token = person.map(|p| p.token.as_str());
                let (status, _, body) = match call.body {
                    // A raw `text/csv` body (the import): sent as it is.
                    Value::String(csv) => {
                        let mut request =
                            common::request(call.method, &call.uri, token, &headers, Value::Null);
                        *request.body_mut() = axum::body::Body::from(csv);
                        request.headers_mut().insert(
                            axum::http::header::CONTENT_TYPE,
                            axum::http::HeaderValue::from_static("text/csv"),
                        );
                        common::send(&world.env.app, request).await
                    }
                    body => {
                        world
                            .env
                            .call(call.method, &call.uri, token, &headers, body)
                            .await
                    }
                };
                cells += 1;
                let verdict = match expected(*endpoint, role, cond) {
                    Expect::Success => is_success(status),
                    Expect::Status(want) => status == want,
                };
                if !verdict {
                    failures.push(format!(
                        "{endpoint:?} {role:?} {cond:?}: expected {:?}, got {status} {body}",
                        expected(*endpoint, role, cond)
                    ));
                }
                // A denial never says why or who: generic problem, no organization data.
                if matches!(
                    status,
                    StatusCode::FORBIDDEN | StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED
                ) {
                    let code = body["code"].as_str().unwrap_or_default();
                    if !matches!(code, "forbidden" | "not_found" | "unauthorized") {
                        failures.push(format!(
                            "{endpoint:?} {role:?} {cond:?}: odd denial code {body}"
                        ));
                    }
                    if body.to_string().contains(&world.org_a)
                        || body.to_string().contains(&world.org_b)
                    {
                        failures.push(format!(
                            "{endpoint:?} {role:?} {cond:?}: denial leaks an organization id"
                        ));
                    }
                }
            }
        }
    }
    assert_eq!(cells, ENDPOINTS.len() * ROLES.len() * CONDS.len());
    assert!(
        failures.is_empty(),
        "{} of {cells} cells failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// What `require` answers, as an HTTP-like verdict.
#[derive(Debug, Eq, PartialEq)]
enum Verdict {
    Allowed,
    Denied(StatusCode),
}

async fn verdict(
    world: &World,
    role: Role,
    cond: Cond,
    capability: Capability,
    asset: Option<&AssetFacts>,
) -> Verdict {
    let person = world.people[&(role, cond)]
        .as_ref()
        .expect("a session person");
    let org = world.path_org(cond).to_owned();
    let mut tx = world.env.runtime_tx(person, role.is_global(), &org).await;
    let subject = Subject {
        user_id: person.id.clone(),
        global: role.is_global(),
        service: None,
    };
    let result = match asset {
        Some(asset) => {
            require(
                &mut tx,
                &subject,
                capability,
                &Target::Asset {
                    organization_id: &org,
                    asset,
                },
                common::now() as i64,
            )
            .await
        }
        None => {
            require(
                &mut tx,
                &subject,
                capability,
                &Target::Organization(&org),
                common::now() as i64,
            )
            .await
        }
    };
    match result {
        Ok(_) => Verdict::Allowed,
        Err(problem) => Verdict::Denied(problem.into_response().status()),
    }
}

#[tokio::test]
async fn the_central_decision_matches_the_table_for_every_capability_role_and_state() {
    let Some(world) = world().await else { return };
    let facts = AssetFacts {
        id: "asset-x".to_owned(),
        site_id: None,
        tags: vec![],
    };
    let mut failures = Vec::new();
    for capability in Capability::ALL.iter().copied() {
        for role in ROLES {
            for cond in [
                Cond::Own,
                Cond::OtherOrganizationMember,
                Cond::SuspendedOrganization,
                Cond::RevokedVinculo,
            ] {
                // Operations on equipment, written out by hand (not asked of the code under test).
                let is_operation = matches!(
                    capability,
                    Capability::CollectionRun
                        | Capability::DiscoveryRun
                        | Capability::TerminalOpen
                        | Capability::ChangeApply
                );
                let want = if role.is_global() {
                    // Administrative access to a suspended organization stays (DEC-060/067).
                    // Operating equipment is NOT administrative (DEC-126 #4): a global
                    // administrator needs the grant, through an active vinculo of its own in an
                    // active organization, exactly like everybody else. Where it has none (no
                    // vinculo, revoked, other organization, suspended) it gets 403, never 404:
                    // the organization is visible to it.
                    if is_operation {
                        if role == Role::GlobalGranted && cond == Cond::Own {
                            Verdict::Allowed
                        } else {
                            Verdict::Denied(StatusCode::FORBIDDEN)
                        }
                    } else if capability == Capability::AutomationManage {
                        // The act of the ORGANIZATION administrator (DEC-130 #2): the global one is denied, whatever
                        // vinculo it has, until Pergunta 19 is answered (04-T5 review, C4).
                        Verdict::Denied(StatusCode::FORBIDDEN)
                    } else {
                        Verdict::Allowed
                    }
                } else {
                    match cond {
                        Cond::Own => {
                            if allowed(role, capability) {
                                Verdict::Allowed
                            } else {
                                Verdict::Denied(StatusCode::FORBIDDEN)
                            }
                        }
                        Cond::SuspendedOrganization => Verdict::Denied(StatusCode::FORBIDDEN),
                        _ => Verdict::Denied(StatusCode::NOT_FOUND),
                    }
                };
                // The organization-level gate and the asset-level decision agree for org-wide grants.
                for asset in [None, Some(&facts)] {
                    let got = verdict(&world, role, cond, capability, asset).await;
                    if got != want {
                        failures.push(format!(
                            "{capability:?} {role:?} {cond:?} asset={}: expected {want:?}, got {got:?}",
                            asset.is_some()
                        ));
                    }
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} cells failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Scoped grants, one by one: scope x target x capability x window state, against the expectation
/// spelled out here. An operator with a scoped grant must be admitted ONLY for what it covers.
#[tokio::test]
async fn scoped_grants_admit_only_what_they_cover() {
    let Some(world) = world().await else { return };
    let env = &world.env;
    let org = env.org("matrix-scope").await;
    let admin = env
        .person(
            "matrix-scope-admin",
            Some((&org, "organization_administrator")),
        )
        .await;
    let asset_in = env.asset(&org, "decommissioned", &["edge"]).await;
    let asset_out = env.asset(&org, "decommissioned", &["core"]).await;

    // (label, scope kind, scope value, window offset from now in seconds as (from, until))
    let cases: [(&str, &str, Option<&str>, i64, i64); 8] = [
        ("organization", "organization", None, -60, 3600),
        ("tag edge", "tag", Some("edge"), -60, 3600),
        ("tag core", "tag", Some("core"), -60, 3600),
        ("asset in", "asset", Some(&asset_in), -60, 3600),
        ("asset out", "asset", Some(&asset_out), -60, 3600),
        ("organization, expired", "organization", None, -7200, -3600),
        ("organization, future", "organization", None, 3600, 7200),
        ("tag edge, expired", "tag", Some("edge"), -7200, -3600),
    ];
    let inside = AssetFacts {
        id: asset_in.clone(),
        site_id: None,
        tags: vec!["edge".into()],
    };
    let outside = AssetFacts {
        id: asset_out.clone(),
        site_id: None,
        tags: vec!["core".into()],
    };
    // The table: does a grant of this scope admit the asset (window permitting)?
    let covers = |kind: &str, value: Option<&str>, asset: &AssetFacts| match kind {
        "organization" => true,
        "tag" => asset.tags.iter().any(|tag| Some(tag.as_str()) == value),
        "asset" => Some(asset.id.as_str()) == value,
        _ => false,
    };
    let mut failures = Vec::new();
    // The same scoped grants bind every kind of holder (DEC-126 #4): an operator, an organization
    // administrator and a global administrator with a vinculo of its own. (label, local role, global)
    let holders = [
        ("operator", "operator", false),
        ("org admin", "organization_administrator", false),
        ("global admin", "operator", true),
    ];
    for (holder, local, global) in holders {
        for (label, kind, value, from, until) in cases {
            for capability in GrantCapability::ALL.iter().copied() {
                let operator = if global {
                    let person = env.global_person("matrix-scope-gl").await;
                    env.link(&person.id, &org, local).await;
                    person
                } else {
                    env.person("matrix-scope-op", Some((&org, local))).await
                };
                let mut tx = env.owner_as(&admin.id).await;
                sqlx::query("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,scope_tag,scope_asset_id,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,$3,$4,$5,$6,clock_timestamp()+make_interval(secs=>$7),clock_timestamp()+make_interval(secs=>$8),'matrix',$9)")
                .bind(&org).bind(&operator.id).bind(capability.as_str()).bind(kind)
                .bind(if kind == "tag" { value } else { None })
                .bind(if kind == "asset" { value } else { None })
                .bind(from as f64).bind(until as f64).bind(&admin.id)
                .execute(&mut *tx).await.unwrap();
                tx.commit().await.unwrap();
                let in_window = from <= 0 && until > 0;
                // An administrator deletes and restores by role, grant or not (only operations on
                // equipment need one); an operator needs the grant for those too.
                let administrator = local == "organization_administrator" || global;
                for (asset, name) in [(&inside, "inside"), (&outside, "outside")] {
                    // Every request capability backed by this grant kind; the others must stay denied.
                    for requested in Capability::ALL.iter().copied() {
                        let backing = match requested {
                            Capability::AssetDelete | Capability::AssetRestore => {
                                Some(GrantCapability::AssetDelete)
                            }
                            Capability::CollectionRun => Some(GrantCapability::CollectionRun),
                            Capability::DiscoveryRun => Some(GrantCapability::DiscoveryRun),
                            Capability::TerminalOpen => Some(GrantCapability::TerminalOpen),
                            Capability::ChangeApply => Some(GrantCapability::ChangeApply),
                            _ => None,
                        };
                        let Some(backing) = backing else { continue };
                        let by_role = administrator
                            && matches!(
                                requested,
                                Capability::AssetDelete | Capability::AssetRestore
                            );
                        let want = by_role
                            || (backing == capability && in_window && covers(kind, value, asset));
                        let mut tx = env.runtime_tx(&operator, global, &org).await;
                        let subject = Subject {
                            user_id: operator.id.clone(),
                            global,
                            service: None,
                        };
                        let got = require(
                            &mut tx,
                            &subject,
                            requested,
                            &Target::Asset {
                                organization_id: &org,
                                asset,
                            },
                            common::now() as i64,
                        )
                        .await
                        .is_ok();
                        if got != want {
                            failures.push(format!("{holder}: grant {capability:?}/{label} requested {requested:?} on {name}: expected {want}, got {got}"));
                        }
                    }
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} cells failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

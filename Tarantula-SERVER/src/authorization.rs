//! Central authorization (T-04, DEC-072..075, DEC-114 P-10). The SERVER is the final authority:
//! every handler that needs a role, a vinculo, a scope or a grant asks `require` instead of
//! checking roles by hand, so the matrix has exactly one implementation to prove.
//!
//! Two layers. The pure core (`role_rule`, `grant_authorizes`) decides from facts and an injected
//! `now`, so it is unit-testable at the window boundaries. `require` gathers the facts inside the
//! caller's transaction (organization status, active vinculo, operator grants) and applies it.
//!
//! Observable outcomes, identical for every capability:
//! - organization the caller cannot see (no active vinculo, RLS) or nonexistent: `404`;
//! - organization suspended (DEC-067), no permission for the role, or no covering grant: `403`;
//! - global administrator: allowed for every ADMINISTRATIVE capability (DEC-060/067);
//!   `Access::member` tells the handler whether the access came through an active vinculo, because
//!   only vinculo-less access is audited on reads (DEC-105);
//! - operations on equipment (`Capability::is_operation`: collection, discovery, terminal, change)
//!   need an explicit grant from EVERY role, the global administrator and the organization
//!   administrator included (DEC-074, DEC-126 #4). A grant belongs to an active vinculo of an
//!   operator or of an organization administrator (the global administrator needs one of its own in
//!   that organization), is issued by ANOTHER administrator, and dies with the vinculo or the role.

use sqlx::{Postgres, Transaction};

use crate::{auth::Identity, http::Problem, service_accounts::ServiceContext};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrganizationRole {
    OrganizationAdministrator,
    Operator,
    Reader,
}

impl OrganizationRole {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "organization_administrator" => Some(Self::OrganizationAdministrator),
            "operator" => Some(Self::Operator),
            "reader" => Some(Self::Reader),
            _ => None,
        }
    }
}

/// Declares a fieldless enum together with its stable machine names and `ALL`, the slice of every
/// variant, so neither can go stale and a new variant is ONE line (no fixed array length to
/// conflict on). Tests iterate `ALL` to prove every capability has a row in the matrix.
macro_rules! catalog {
    (
        $(#[$meta:meta])*
        $vis:vis enum $enum:ident, $name_fn:ident {
            $($(#[$doc:meta])* $variant:ident => $name:literal,)*
        }
    ) => {
        $(#[$meta])*
        $vis enum $enum {
            $($(#[$doc])* $variant,)*
        }

        impl $enum {
            pub const ALL: &'static [$enum] = &[$(Self::$variant),*];

            /// Stable machine name, for catalogs such as `GET /roles`.
            pub fn $name_fn(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }
        }
    };
}

catalog! {
/// What a request wants to do. One variant per decision the matrix distinguishes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Capability, name {
    AssetRead => "asset.read",
    AssetCreate => "asset.create",
    AssetUpdate => "asset.update",
    AssetDelete => "asset.delete",
    AssetRestore => "asset.restore",
    /// Changing the tags or the site of an EXISTING asset. These are what operator grants are
    /// scoped by, so whoever holds a scoped grant must not be able to move an asset into (or out
    /// of) their own scope: an administrator decides (Revisão Sênior B1).
    AssetReclassify => "asset.reclassify",
    /// Listing the logically deleted assets: the administrators' recycle bin (Revisão Sênior M1).
    AssetListDeleted => "asset.list_deleted",
    SiteRead => "site.read",
    SiteManage => "site.manage",
    StatusScheduleManage => "status_schedule.manage",
    OperatorGrantManage => "operator_grant.manage",
    MembershipManage => "membership.manage",
    PolicyManage => "policy.manage",
    /// Seeing the policies of an organization, their revisions, drafts, history and exceptions (04-T2):
    /// every member, readers included. `policy.manage` (administrators only, P-40, DEC-074) is not a
    /// grant: an operator holding `change.apply` still cannot change a policy.
    PolicyRead => "policy.read",
    OrganizationManage => "organization.manage",
    /// Reading the audit trail of an organization (01R-T9, DEC-121): administrators only.
    AuditRead => "audit.read",
    /// Listing and reading the AGENTs bound to the organization, with their presence (02-T16):
    /// every member, readers included.
    AgentRead => "agent.read",
    /// Changing what the organization records about its AGENTs (the label; revocation and the
    /// lifecycle follow on this capability): administrators only.
    AgentManage => "agent.manage",
    /// Revoking the WHOLE identity of an AGENT, which ends its vinculos with EVERY organization and every certificate (DEC-139/140,
    /// A3): the global administrator alone, whatever the roles (like `organization.manage`). An administrator of one
    /// organization ends only its own vinculo, which is `agent.manage`.
    AgentIdentityRevoke => "agent.identity_revoke",
    /// Seeing the credential profiles of an organization and which assets use them (03-T9). Never
    /// the secret, which no capability reads: administrators only, operators and readers do not see
    /// even the names.
    CredentialRead => "credential.read",
    /// Creating, editing, rotating the secret of, deleting and linking credential profiles.
    CredentialManage => "credential.manage",
    /// Seeing the SSH host keys the AGENTs reported for an asset and which one is approved
    /// (03-T5): administrators only.
    HostKeyRead => "host_key.read",
    /// Registering a candidate key and approving or revoking one: the decision that lets the AGENT
    /// hand a credential to a device. Administrators only.
    HostKeyManage => "host_key.manage",
    /// Reading and changing whether the SERVER may deliver a local copy of the organization's
    /// credentials to its AGENTs (03-T10, DEC-021): administrators only.
    CredentialPolicyManage => "credential_policy.manage",
    /// Seeing the transport switches (Telnet) of an organization and of its assets (03-T6): every
    /// member, so an operator can tell why a collection was refused.
    TransportPolicyRead => "transport_policy.read",
    /// Switching Telnet on or off for the organization or for an asset (DEC-038): administrators
    /// only. It grants no permission to operate on equipment.
    TransportPolicyManage => "transport_policy.manage",
    /// Reading the SANITIZED representation of a collected configuration (03-T11): every member.
    ArtifactRead => "artifact.read",
    /// Reading the raw or normalized representation, which may hold secrets the model's redaction
    /// does not know (P-14): administrators only, with audit.
    ArtifactReadRaw => "artifact.read_raw",
    /// Seeing the retention policy of an organization (03-T16, DEC-027): every member.
    RetentionRead => "retention.read",
    /// Changing the retention policy, estimating and running it, and protecting versions from it:
    /// administrators only (it deletes data).
    RetentionManage => "retention.manage",
    /// Seeing the collection requests of an organization and the state, progress and waiting reason
    /// of each job (03-T13): every member, like the inventory the jobs refer to.
    CollectionRead => "collection.read",
    /// Seeing the Git export destinations of an organization, their state and their history
    /// (03-T17): administrators only (the URL of an internal repository is infrastructure).
    GitExportRead => "git_export.read",
    /// Creating, changing, turning on, testing, running and deleting a Git export destination, and
    /// acknowledging a divergence: administrators only.
    GitExportManage => "git_export.manage",
    // Declared here, not next to CollectionRead, to keep the order of `GET /roles` (ALL follows it).
    CollectionRun => "collection.run",
    /// Seeing the schedules of an organization (config and facts, with their status schedules for
    /// administrators), their next run and the history of their executions (03-T14): every member.
    ScheduleRead => "schedule.read",
    /// Creating, changing, pausing, resuming, running and removing collection schedules, and the
    /// organization's maximum authorization (03-T14, P-40): administrators only. The act of the
    /// administrator IS the authorization of the schedule (explicit validity, renewed by them) and no write
    /// operation is schedulable. Creating, renewing and running also need the administrator's own
    /// `collection.run` grant (DEC-126 #4: collecting is operating equipment): that is `CollectionRun`,
    /// asked next to this capability by `schedules_api`, not part of it.
    ScheduleManage => "schedule.manage",
    DiscoveryRun => "discovery.run",
    TerminalOpen => "terminal.open",
    ChangeApply => "change.apply",
    /// Seeing the alerts of an organization, their trail and the counts for the bell (04-T8): every
    /// member, readers included.
    AlertRead => "alert.read",
    /// Acknowledging, silencing (an operator for at most 7 days, an administrator for at most 30) and
    /// resolving by hand the alerts that resolve by hand (04-T8): administrators and operators; a reader
    /// only reads. Not an operation on equipment, so it needs no grant.
    AlertAcknowledge => "alert.acknowledge",
    /// Turning alert types on or off and moving their thresholds inside the limits of each type
    /// (04-T8, P-45): administrators only.
    AlertConfigManage => "alert_config.manage",
    /// Reading the structured log an AGENT of the organization sent, and downloading it (04-T11, P-46):
    /// administrators and operators (Pergunta 9, provisional); a reader does not.
    AgentLogRead => "agent_log.read",
    /// Generating a problem report (the sanitized diagnostic package) and reading, and downloading, the
    /// ones the person made (04-T11): administrators and operators.
    ProblemReportCreate => "problem_report.create",
    /// Reading the problem reports of everybody in the organization: administrators only.
    ProblemReportReadAll => "problem_report.read_all",
    /// Channels (e-mail, webhook), rules and deliveries of the external notifications of an organization, and
    /// resending a dead one (04-T9, P-44): administrators only. The hosts a webhook may reach are the installation's,
    /// set by the global administrator alone and outside any organization (P-43).
    NotificationManage => "notification.manage",
    /// Reading, and marking as read, the notifications of the bell that are the person's OWN (04-T10): every member,
    /// readers included (a reader is never a recipient, so its list is empty, not forbidden). The privacy between
    /// people is in the row level security of `user_notifications`, not here.
    NotificationRead => "notification.read",
    /// Seeing the changes to equipment of an organization, their steps, history and the blocks of the
    /// correction cycle (04-T5): every member, readers included. Never the hashes of content, which only
    /// administrators know (index, rule 12).
    ChangeRead => "change.read",
    /// Cancelling the change of somebody else and deciding an `uncertain` one (04-T5): administrators only.
    /// `change.apply` (a grant) is what previews, requests and confirms.
    ChangeManage => "change.manage",
    /// Offline writing, the ceilings of validity, the TOTP that confirms and the automation of the
    /// organization (04-T5 `change-settings`, 04-T7): administrators only.
    WritePolicyManage => "write_policy.manage",
    /// Releasing the block of a correction cycle, and the authorizations of automation (04-T5, 04-T7):
    /// the organization administrator's act is enough (DEC-130 #2). The global administrator is DENIED until
    /// the owner answers Pergunta 19 (the matrix of the index says `G`): fail closed.
    AutomationManage => "automation.manage",
    /// Listing and reading the service accounts of an organization and the metadata of their tokens, never the
    /// value (06-T2): administrators only. Administrative: not an operation on equipment, so no grant.
    ServiceAccountRead => "service_account.read",
    /// Creating, narrowing, adopting and revoking service accounts, issuing and revoking their tokens (06-T2):
    /// administrators only. Issuing and adopting also need a TOTP code of the person (a human session).
    ServiceAccountManage => "service_account.manage",
    /// Seeing the scopes, the runs and the candidates of network discovery (05-T2): administrators and operators
    /// (an operator only what its own `discovery.run` grants cover: the sites of the grants, L4). A reader does not:
    /// a candidate is reconnaissance of hosts that are not in the inventory.
    DiscoveryRead => "discovery.read",
    /// Writing the scopes of discovery (CIDRs, exclusions, protocols, limits, window, SNMP credentials) and
    /// cancelling the run of somebody else (05-T2): administrators only (an operator does not configure policy).
    DiscoveryScopeManage => "discovery_scope.manage",
    /// Ignoring, restoring and REGISTERING the candidates (registering also needs `asset.create`, or `asset.update`
    /// to link): administrators and operators. Not an operation on equipment: the probing already happened.
    DiscoveryTriage => "discovery.triage",
    /// Seeing the topology of an organization: the graph, the links, the nodes and the neighbors of an asset (05-T5). Every
    /// member, readers included; a reader sees an unmanaged neighbor without its management address and chassis (S5-14).
    TopologyRead => "topology.read",
    /// Manual links, deciding on a conflict or on an observed link, binding an unmanaged neighbor node to an asset and the
    /// staleness setting (05-T5): administrators only (provisional, Pergunta 10). Refreshing the neighbors is not this: it
    /// is `collection.run`, a grant per asset.
    TopologyLinkManage => "topology_link.manage",
    /// Listing and reading the sessions of the remote terminal (05-T7): administrators see every session of the organization, an
    /// operator only its own (the handler narrows it); a reader has none. Metadata only: never a key or a byte of output.
    TerminalSessionRead => "terminal_session.read",
    /// Ending the session of SOMEBODY ELSE (05-T7): administrators only. Whoever opened a session always ends its own (that
    /// needs only the vinculo), and the ending is audited with the actor and the target.
    TerminalSessionTerminate => "terminal_session.terminate",
    /// Downloading the recording of a session, when the organization records (05-T7): administrators only. A recording may
    /// hold what the equipment printed (a secret included): it is sealed, restricted and every reading is audited first.
    TerminalRecordingRead => "terminal_recording.read",
    /// Telnet and recording of the terminal, and the ceilings of idleness and duration (05-T7): administrators only; turning
    /// Telnet or the recording ON needs a TOTP code. The read-only credential of an asset is `credential.manage`.
    TerminalPolicyManage => "terminal_policy.manage",
}
}

impl Capability {
    pub fn from_name(value: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.name() == value)
    }

    /// What a service token may ever be scoped to (06-T2, DEC-131): the reads, the creation and edition of assets,
    /// the acknowledgement of alerts, the AGENT logs, and the two operations that a grant of the OWNER backs.
    /// Everything else stays human: deleting, the raw configuration, the terminal, discovery, the notifications and
    /// problem reports of the PERSON, the automation and every administration. The SQL vocabulary of
    /// `service_scopes_valid` (migration 0500, vocabulary of 0502) repeats this list and a test compares them.
    pub fn service_eligible(self) -> bool {
        matches!(
            self,
            Self::AssetRead
                | Self::SiteRead
                | Self::AgentRead
                | Self::TransportPolicyRead
                | Self::ArtifactRead
                | Self::RetentionRead
                | Self::CollectionRead
                | Self::ScheduleRead
                | Self::PolicyRead
                | Self::AlertRead
                | Self::ChangeRead
                | Self::AssetCreate
                | Self::AssetUpdate
                | Self::AlertAcknowledge
                | Self::AgentLogRead
                | Self::CollectionRun
                | Self::ChangeApply
                // 05-T5 (decision of the Manager): reading the topology; managing it stays human.
                | Self::TopologyRead
        )
    }

    /// The grant capability that can authorize this one for an operator, if any. A capability
    /// missing here is caught by `capability_tables_agree` (unit test), not by the compiler.
    pub fn grant_capability(self) -> Option<GrantCapability> {
        match self {
            Self::AssetDelete | Self::AssetRestore => Some(GrantCapability::AssetDelete),
            Self::CollectionRun => Some(GrantCapability::CollectionRun),
            Self::DiscoveryRun => Some(GrantCapability::DiscoveryRun),
            Self::TerminalOpen => Some(GrantCapability::TerminalOpen),
            Self::ChangeApply => Some(GrantCapability::ChangeApply),
            _ => None,
        }
    }

    /// Operations on equipment (as opposed to administering records). DEC-126 #4: they need an
    /// explicit grant (capability, scope, validity, active vinculo, active organization) from EVERY
    /// role, the global administrator and the organization administrator included; and not even
    /// that in a suspended organization (DEC-067, Revisão Sênior M3). A new operation missing here
    /// is caught by `capability_tables_agree` (unit test), which ties it to `role_rule`.
    pub fn is_operation(self) -> bool {
        matches!(
            self,
            Self::CollectionRun | Self::DiscoveryRun | Self::TerminalOpen | Self::ChangeApply
        )
    }
}

catalog! {
/// The five permissions an administrator can grant an operator (DEC-074/075).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum GrantCapability, as_str {
    AssetDelete => "asset.delete",
    CollectionRun => "collection.run",
    DiscoveryRun => "discovery.run",
    TerminalOpen => "terminal.open",
    ChangeApply => "change.apply",
}
}

impl GrantCapability {
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|kind| kind.as_str() == value)
    }
}

catalog! {
/// What belongs to the INSTALLATION and to no organization (07-T16): there is no organization to name, so these are not
/// in `Capability` (whose rows are the roles of an organization, `GET /roles` and the matrix). Not operations on
/// equipment, so no grant (DEC-126 #4 is about operating equipment).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum InstallationCapability, name {
    /// Reading the restore fence and what a release would meet (07-T5).
    RestoreHoldRead => "restore_hold.read",
    /// Releasing the restore fence of a restored database (07-T5, DEC-062): the global administrator's act, with a
    /// TOTP code of the person and a typed confirmation; irreversible (a `live` fence is final).
    RestoreHoldRelease => "restore_hold.release",
    /// Reading the maintenance mode (07-T6).
    MaintenanceRead => "maintenance.read",
    /// Switching the maintenance mode, its retry delay or the AGENT floor (07-T6, 07-T18): the global administrator's act,
    /// proved with the person's TOTP code (or the current password while the factor is off, DEC-139) and, to switch it on or
    /// off, a typed confirmation.
    MaintenanceWrite => "maintenance.write",
}
}

/// The table of the installation capabilities, spelled out per capability (a new one does not compile without a
/// decision). Only a global administrator, through a PERSON's session: a service token (06-T2) never reaches the
/// installation, whoever owns it, and the organization roles have no row here at all.
pub fn installation_rule(
    global: bool,
    service_token: bool,
    capability: InstallationCapability,
) -> bool {
    match capability {
        InstallationCapability::RestoreHoldRead
        | InstallationCapability::RestoreHoldRelease
        | InstallationCapability::MaintenanceRead
        | InstallationCapability::MaintenanceWrite => global && !service_token,
    }
}

/// `403` unless `installation_rule` allows. Call it AFTER `authenticate` (`401` comes first) and before reading a body.
pub fn require_installation(
    subject: &Subject,
    capability: InstallationCapability,
) -> Result<(), Problem> {
    if installation_rule(subject.global, subject.service.is_some(), capability) {
        Ok(())
    } else {
        Err(Problem::forbidden())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoleRule {
    Allowed,
    /// The role alone is not enough: a grant of this kind, in force and covering the target.
    NeedsGrant(GrantCapability),
    Denied,
}

/// The role table for members of an organization. For administrative (non-operation) capabilities
/// the global administrator is not a row here: `require` admits it (audited when it acts without a
/// vinculo). For operations it IS subject to this table through its own vinculo (DEC-126 #4).
pub fn role_rule(role: OrganizationRole, capability: Capability) -> RoleRule {
    use Capability::*;
    use OrganizationRole::*;
    match (role, capability) {
        (
            _,
            AssetRead | SiteRead | AgentRead | TransportPolicyRead | ArtifactRead | RetentionRead
            | CollectionRead | ScheduleRead | PolicyRead | AlertRead | NotificationRead
            | ChangeRead | TopologyRead,
        ) => RoleRule::Allowed,
        (
            OrganizationAdministrator,
            AssetCreate | AssetUpdate | AssetDelete | AssetRestore | AssetReclassify
            | AssetListDeleted,
        )
        | (
            OrganizationAdministrator,
            SiteManage
            | StatusScheduleManage
            | OperatorGrantManage
            | MembershipManage
            | PolicyManage
            | AuditRead
            | AgentManage
            | CredentialRead
            | CredentialManage
            | HostKeyRead
            | HostKeyManage
            | CredentialPolicyManage
            | TransportPolicyManage
            | ArtifactReadRaw
            | RetentionManage
            | GitExportRead
            | GitExportManage
            | ScheduleManage
            | AlertAcknowledge
            | AlertConfigManage
            | AgentLogRead
            | ProblemReportCreate
            | ProblemReportReadAll
            | NotificationManage
            | ChangeManage
            | WritePolicyManage
            | AutomationManage
            | ServiceAccountRead
            | ServiceAccountManage
            | DiscoveryRead
            | DiscoveryScopeManage
            | DiscoveryTriage
            | TopologyLinkManage
            | TerminalSessionRead
            | TerminalSessionTerminate
            | TerminalRecordingRead
            | TerminalPolicyManage,
        )
        | (
            Operator,
            AssetCreate | AssetUpdate | AlertAcknowledge | AgentLogRead | ProblemReportCreate
            | DiscoveryRead | DiscoveryTriage | TerminalSessionRead,
        ) => RoleRule::Allowed,
        (Operator, AssetDelete | AssetRestore) => {
            RoleRule::NeedsGrant(GrantCapability::AssetDelete)
        }
        // DEC-126 #4 (reverts the administrator shortcut): operating equipment needs an explicit
        // grant from the operator AND from the organization administrator. Nobody grants to
        // themself, so a second administrator decides.
        (Operator | OrganizationAdministrator, CollectionRun) => {
            RoleRule::NeedsGrant(GrantCapability::CollectionRun)
        }
        (Operator | OrganizationAdministrator, DiscoveryRun) => {
            RoleRule::NeedsGrant(GrantCapability::DiscoveryRun)
        }
        (Operator | OrganizationAdministrator, TerminalOpen) => {
            RoleRule::NeedsGrant(GrantCapability::TerminalOpen)
        }
        (Operator | OrganizationAdministrator, ChangeApply) => {
            RoleRule::NeedsGrant(GrantCapability::ChangeApply)
        }
        // Denied, spelled out per role (no `_`): a capability added without a decision here does
        // not compile. Reader never mutates. Creating, suspending or renaming organizations
        // belongs to the global administrator alone (DEC-073); an administrator manages the
        // policies of THEIR organization (Gerente decision on DEC-073/075).
        (
            Reader,
            AssetCreate
            | AssetUpdate
            | AssetDelete
            | AssetRestore
            | AssetReclassify
            | AssetListDeleted
            | SiteManage
            | StatusScheduleManage
            | OperatorGrantManage
            | MembershipManage
            | PolicyManage
            | OrganizationManage
            | AuditRead
            | AgentManage
            | AgentIdentityRevoke
            | CredentialRead
            | CredentialManage
            | HostKeyRead
            | HostKeyManage
            | CredentialPolicyManage
            | TransportPolicyManage
            | ArtifactReadRaw
            | RetentionManage
            | GitExportRead
            | GitExportManage
            | CollectionRun
            | ScheduleManage
            | DiscoveryRun
            | TerminalOpen
            | ChangeApply
            | AlertAcknowledge
            | AlertConfigManage
            | AgentLogRead
            | ProblemReportCreate
            | ProblemReportReadAll
            | NotificationManage
            | ChangeManage
            | WritePolicyManage
            | AutomationManage
            | ServiceAccountRead
            | ServiceAccountManage
            | DiscoveryRead
            | DiscoveryScopeManage
            | DiscoveryTriage
            | TopologyLinkManage
            | TerminalSessionRead
            | TerminalSessionTerminate
            | TerminalRecordingRead
            | TerminalPolicyManage,
        )
        | (
            Operator,
            AssetReclassify
            | AssetListDeleted
            | SiteManage
            | StatusScheduleManage
            | OperatorGrantManage
            | MembershipManage
            | PolicyManage
            | OrganizationManage
            | AuditRead
            | AgentManage
            | AgentIdentityRevoke
            | CredentialRead
            | CredentialManage
            | HostKeyRead
            | HostKeyManage
            | CredentialPolicyManage
            | TransportPolicyManage
            | ArtifactReadRaw
            | RetentionManage
            | GitExportRead
            | GitExportManage
            | ScheduleManage
            | AlertConfigManage
            | ProblemReportReadAll
            | NotificationManage
            | ChangeManage
            | WritePolicyManage
            | AutomationManage
            | ServiceAccountRead
            | ServiceAccountManage
            | DiscoveryScopeManage
            | TopologyLinkManage
            | TerminalSessionTerminate
            | TerminalRecordingRead
            | TerminalPolicyManage,
        )
        | (OrganizationAdministrator, OrganizationManage | AgentIdentityRevoke) => RoleRule::Denied,
    }
}

/// What the caller may do in one organization by ROLE alone, for `GET /organizations` (ROLE): the names of the
/// administrative capabilities `require` would allow without looking at a grant, so the WEB can hide what the SERVER
/// refuses. A hint only: every request is decided again by `require`. It follows `require` branch by branch: the
/// global administrator is admitted to every non-operation capability (a suspended organization included) except
/// `automation.manage`; anyone else needs an active organization and an active vinculo whose role table row is
/// `Allowed`. Operations and `NeedsGrant` rows are never listed: a grant is not a role fact.
pub fn role_capabilities(
    global: bool,
    organization_active: bool,
    role: Option<&str>,
) -> Vec<&'static str> {
    let role = role.and_then(OrganizationRole::parse);
    Capability::ALL
        .iter()
        .copied()
        .filter(|capability| {
            if global {
                !capability.is_operation() && *capability != Capability::AutomationManage
            } else {
                organization_active
                    && role.is_some_and(|role| role_rule(role, *capability) == RoleRule::Allowed)
            }
        })
        .map(Capability::name)
        .collect()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Scope {
    Organization,
    Site(String),
    Tag(String),
    Asset(String),
}

/// A grant as loaded from `operator_grants` (times in epoch seconds).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Grant {
    pub id: String,
    pub capability: GrantCapability,
    pub scope: Scope,
    pub valid_from: i64,
    pub valid_until: i64,
}

/// What scoping needs to know about one asset.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssetFacts {
    pub id: String,
    pub site_id: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Clone, Copy, Debug)]
pub enum Target<'a> {
    /// Organization-level gate: "may this person ever do this here?". A grant of ANY scope
    /// satisfies it, so it never suffices to act on one asset: handlers narrow with `Asset`.
    Organization(&'a str),
    Asset {
        organization_id: &'a str,
        asset: &'a AssetFacts,
    },
    /// A scope of network discovery (05-T2): the organization and the site of the scope, if it has one. A grant of
    /// scope `organization` covers every scope; a grant of scope `site` covers the scopes of that site; a grant by
    /// `tag` or by `asset` covers NO scope (a scope names no asset). Like `Organization` for an asset, a grant of
    /// "any scope" never suffices to run discovery: the handler narrows to the scope it was asked about.
    DiscoveryScope {
        organization_id: &'a str,
        site_id: Option<&'a str>,
    },
}

impl Target<'_> {
    fn organization_id(&self) -> &str {
        match self {
            Self::Organization(id)
            | Self::Asset {
                organization_id: id,
                ..
            }
            | Self::DiscoveryScope {
                organization_id: id,
                ..
            } => id,
        }
    }
}

/// Window and scope of one grant against the target. The window starts inclusive and ends
/// exclusive: `valid_until` is the first second without the permission.
pub fn grant_covers(grant: &Grant, target: &Target<'_>, now: i64) -> bool {
    if now < grant.valid_from || now >= grant.valid_until {
        return false;
    }
    match target {
        Target::Organization(_) => true,
        Target::Asset { asset, .. } => match &grant.scope {
            Scope::Organization => true,
            Scope::Site(site) => asset.site_id.as_deref() == Some(site.as_str()),
            Scope::Tag(tag) => asset.tags.iter().any(|candidate| candidate == tag),
            Scope::Asset(id) => *id == asset.id,
        },
        Target::DiscoveryScope { site_id, .. } => match &grant.scope {
            Scope::Organization => true,
            Scope::Site(site) => *site_id == Some(site.as_str()),
            // A discovery scope has no asset and no tags: these grants never cover one.
            Scope::Tag(_) | Scope::Asset(_) => false,
        },
    }
}

/// `grant_covers` plus the capability: a collection grant never authorizes a deletion.
pub fn grant_authorizes(
    grant: &Grant,
    wanted: GrantCapability,
    target: &Target<'_>,
    now: i64,
) -> bool {
    grant.capability == wanted && grant_covers(grant, target, now)
}

/// Who is asking, taken from the authenticated session (never from the request body).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Subject {
    /// For a service token: the OWNER (the token acts as them, restricted by `service`).
    pub user_id: String,
    pub global: bool,
    /// A request authenticated by a service token (06-T2): the organization pin and the scopes of the token.
    pub service: Option<ServiceContext>,
}

impl Subject {
    pub(crate) fn of(identity: &Identity) -> Self {
        Self {
            user_id: identity.id.clone(),
            global: identity.global,
            service: identity.service.clone(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Access {
    /// The caller acts through an active vinculo in an active organization. False for a global
    /// administrator without one (or reading a suspended organization): DEC-105 audits that.
    pub member: bool,
    /// The grant that authorized the action, for the audit trail of operational actions.
    pub grant_id: Option<String>,
}

/// Decides whether `subject` may exercise `capability` on `target`, reading the current state in
/// the caller's transaction (RLS context already set). `now` is the injected clock (seconds).
pub async fn require(
    transaction: &mut Transaction<'_, Postgres>,
    subject: &Subject,
    capability: Capability,
    target: &Target<'_>,
    now: i64,
) -> Result<Access, Problem> {
    let organization_id = target.organization_id();
    // A service token (06-T2) never leaves its organization (another one is a plain 404, like a missing one) and
    // never does what is outside its scopes or its role; what is left is decided below for the OWNER it acts as, so
    // the effective power is the account's role ∩ the scopes ∩ what the owner can do now.
    if let Some(service) = &subject.service {
        if service.organization_id != organization_id {
            return Err(Problem::not_found());
        }
        if !service.allows(capability) {
            return Err(Problem::forbidden());
        }
    }
    let row = sqlx::query_as::<_, (String, Option<String>, bool)>(
        "SELECT organization.status,membership.role,(membership.role IS NOT NULL AND tarantula.second_factor_blocked(organization.id)) FROM tarantula.organizations organization LEFT JOIN tarantula.memberships membership ON membership.organization_id=organization.id AND membership.user_id=$2 AND membership.status='active' WHERE organization.id=$1",
    )
    .bind(organization_id)
    .bind(&subject.user_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some((status, role, second_factor_blocked)) = row else {
        return Err(Problem::not_found());
    };
    // 07-T21: a member whose second factor is off is blocked in an organization that requires it (a global administrator
    // acting WITHOUT a vinculo is not a member and is not affected). Closed before any capability is weighed.
    if second_factor_blocked {
        return Err(Problem::organization_second_factor_required());
    }
    // `automation.manage` is the organization administrator's act (DEC-130 #2). The matrix of the index says `G` for the
    // global administrator (Pergunta 19, still open): until the owner answers it is DENIED to the global one, closed.
    if subject.global && capability == Capability::AutomationManage {
        return Err(Problem::forbidden());
    }
    if subject.global && !capability.is_operation() {
        // The global administrator keeps administrative access to a suspended organization
        // (DEC-060/067). A suspended organization does not make the grant an active membership.
        return Ok(Access {
            member: role.is_some() && status == "active",
            grant_id: None,
        });
    }
    // From here on there is no shortcut, for the global administrator either (DEC-126 #4): an
    // operation on equipment needs an active organization, an active vinculo of the subject in it
    // whose role can hold grants, and a grant that covers the target. Without a vinculo the answer
    // is 403 (the organization is visible to a global administrator, so it is not a 404).
    if status != "active" {
        return Err(Problem::forbidden());
    }
    let Some(role) = role.as_deref().and_then(OrganizationRole::parse) else {
        return Err(Problem::forbidden());
    };
    match role_rule(role, capability) {
        RoleRule::Allowed => Ok(Access {
            member: true,
            grant_id: None,
        }),
        RoleRule::Denied => Err(Problem::forbidden()),
        RoleRule::NeedsGrant(wanted) => {
            let grants =
                load_grants(transaction, organization_id, &subject.user_id, wanted, now).await?;
            grants
                .into_iter()
                .find(|grant| grant_authorizes(grant, wanted, target, now))
                .map(|grant| Access {
                    member: true,
                    grant_id: Some(grant.id),
                })
                .ok_or_else(Problem::forbidden)
        }
    }
}

/// The user's non-revoked grants of one kind. The SQL only drops what already ended (an index
/// prefilter); the authoritative window check is `grant_covers`, with the injected clock.
async fn load_grants(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    user_id: &str,
    wanted: GrantCapability,
    now: i64,
) -> Result<Vec<Grant>, Problem> {
    let rows = sqlx::query_as::<
        _,
        (String, String, Option<String>, Option<String>, Option<String>, i64, i64),
    >(
        "SELECT id,scope_kind,scope_site_id,scope_tag,scope_asset_id,ceil(extract(epoch FROM valid_from))::bigint,floor(extract(epoch FROM valid_until))::bigint FROM tarantula.operator_grants WHERE organization_id=$1 AND user_id=$2 AND capability=$3 AND status='active' AND valid_until>to_timestamp($4::double precision)",
    )
    .bind(organization_id)
    .bind(user_id)
    .bind(wanted.as_str())
    .bind(now as f64)
    .fetch_all(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, kind, site, tag, asset, valid_from, valid_until)| {
            grant_from(id, wanted, &kind, site, tag, asset, valid_from, valid_until)
        })
        .collect())
}

/// A grant from its stored shape. An unknown shape (never written by this code) is dropped: fail
/// closed.
#[allow(clippy::too_many_arguments)]
fn grant_from(
    id: String,
    capability: GrantCapability,
    kind: &str,
    site: Option<String>,
    tag: Option<String>,
    asset: Option<String>,
    valid_from: i64,
    valid_until: i64,
) -> Option<Grant> {
    let scope = match (kind, site, tag, asset) {
        ("organization", None, None, None) => Scope::Organization,
        ("site", Some(site), None, None) => Scope::Site(site),
        ("tag", None, Some(tag), None) => Scope::Tag(tag),
        ("asset", None, None, Some(asset)) => Scope::Asset(asset),
        _ => return None,
    };
    Some(Grant {
        id,
        capability,
        scope,
        valid_from,
        valid_until,
    })
}

/// Holds the grant that authorized a destructive action or accepted work (a share lock until the transaction ends,
/// so a revocation waits for the action) and decides AGAIN, on the locked row, with the injected
/// clock: the row may have been revoked, shortened or already expired between the first read and
/// the lock. Callers lock the asset row first and the grant second, the order the purge uses.
pub(crate) async fn hold_grant(
    transaction: &mut Transaction<'_, Postgres>,
    grant_id: &str,
    capability: Capability,
    target: &Target<'_>,
    now: i64,
) -> Result<i64, Problem> {
    let Some(wanted) = capability.grant_capability() else {
        return Ok(0);
    };
    let row = sqlx::query_as::<
        _,
        (String, String, Option<String>, Option<String>, Option<String>, i64, i64),
    >(
        "SELECT capability,scope_kind,scope_site_id,scope_tag,scope_asset_id,valid_from_unix_seconds,valid_until_unix_seconds FROM tarantula.lock_operator_grant($1)",
    )
    .bind(grant_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some((held, kind, site, tag, asset, valid_from, valid_until)) = row else {
        return Err(Problem::forbidden());
    };
    let grant = GrantCapability::parse(&held).and_then(|held| {
        grant_from(
            grant_id.to_owned(),
            held,
            &kind,
            site,
            tag,
            asset,
            valid_from,
            valid_until,
        )
    });
    // The end of the window that was decided on (first second WITHOUT permission): accepted work
    // keeps it as its own validity (DEC-071).
    match grant {
        Some(grant) if grant_authorizes(&grant, wanted, target, now) => Ok(grant.valid_until),
        _ => Err(Problem::forbidden()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn the_catalogs_list_each_variant_once_with_a_unique_name() {
        // `catalog!` builds ALL from the declaration, so ALL in declaration order means the
        // discriminants run 0..len: no gap, no duplicate, none missing.
        for (index, capability) in Capability::ALL.iter().enumerate() {
            assert_eq!(*capability as usize, index, "{capability:?}");
        }
        for (index, grant) in GrantCapability::ALL.iter().enumerate() {
            assert_eq!(*grant as usize, index, "{grant:?}");
        }
        let names: HashSet<_> = Capability::ALL.iter().map(|c| c.name()).collect();
        assert_eq!(names.len(), Capability::ALL.len());
        let kinds: HashSet<_> = GrantCapability::ALL.iter().map(|g| g.as_str()).collect();
        assert_eq!(kinds.len(), GrantCapability::ALL.len());
        for grant in GrantCapability::ALL {
            assert_eq!(GrantCapability::parse(grant.as_str()), Some(*grant));
        }
    }

    /// 07-T16: the installation capabilities belong to the global administrator's own session and to nobody else. A
    /// service token never does, even when its owner is global (`global` is false for it; the second column is the
    /// belt to that braces), and a person who is not global does not.
    #[test]
    fn an_installation_capability_is_for_a_global_person_only() {
        let names: HashSet<_> = InstallationCapability::ALL
            .iter()
            .map(|c| c.name())
            .collect();
        assert_eq!(names.len(), InstallationCapability::ALL.len());
        for (index, capability) in InstallationCapability::ALL.iter().enumerate() {
            assert_eq!(*capability as usize, index, "{capability:?}");
            assert!(
                installation_rule(true, false, *capability),
                "{capability:?}"
            );
            assert!(
                !installation_rule(true, true, *capability),
                "{capability:?}"
            );
            assert!(
                !installation_rule(false, false, *capability),
                "{capability:?}"
            );
            assert!(
                !installation_rule(false, true, *capability),
                "{capability:?}"
            );
            // An installation capability is not an organization one: none shares a name with `GET /roles`.
            assert!(Capability::from_name(capability.name()).is_none());
        }
    }

    fn grant_of(scope: Scope) -> Grant {
        Grant {
            id: "g".into(),
            capability: GrantCapability::DiscoveryRun,
            scope,
            valid_from: 0,
            valid_until: 100,
        }
    }

    /// 05-T2: which grants cover a SCOPE of discovery. The organization covers every scope, a site covers the scopes
    /// of that site only, and a grant by tag or by asset covers none (a scope names no asset): the decision of the
    /// API layer, alone (the database decides it again).
    #[test]
    fn a_grant_covers_a_discovery_scope_only_by_organization_or_by_its_site() {
        let target = |site| Target::DiscoveryScope {
            organization_id: "o",
            site_id: site,
        };
        let covers = |grant: Grant, site| grant_covers(&grant, &target(site), 50);
        for site in [None, Some("a"), Some("b")] {
            assert!(covers(grant_of(Scope::Organization), site));
            assert!(!covers(grant_of(Scope::Tag("core".into())), site));
            assert!(!covers(grant_of(Scope::Asset("x".into())), site));
        }
        assert!(covers(grant_of(Scope::Site("a".into())), Some("a")));
        assert!(!covers(grant_of(Scope::Site("a".into())), Some("b")));
        assert!(
            !covers(grant_of(Scope::Site("a".into())), None),
            "a scope with no site needs the whole organization"
        );
        // The window still decides: the first second without the permission is out.
        assert!(!grant_covers(
            &grant_of(Scope::Organization),
            &target(None),
            100
        ));
    }

    /// `is_operation` and `grant_capability` are hand-written predicates next to `role_rule`; they
    /// must say what the table says, or a new operation would reach the global administrator
    /// without a grant.
    #[test]
    fn capability_tables_agree() {
        for capability in Capability::ALL.iter().copied() {
            let admin = role_rule(OrganizationRole::OrganizationAdministrator, capability);
            assert_eq!(
                capability.is_operation(),
                matches!(admin, RoleRule::NeedsGrant(g) if g != GrantCapability::AssetDelete),
                "{capability:?}"
            );
            let backing = match role_rule(OrganizationRole::Operator, capability) {
                RoleRule::NeedsGrant(grant) => Some(grant),
                RoleRule::Allowed | RoleRule::Denied => None,
            };
            assert_eq!(capability.grant_capability(), backing, "{capability:?}");
        }
        for grant in GrantCapability::ALL.iter().copied() {
            assert!(
                Capability::ALL
                    .iter()
                    .any(|capability| capability.grant_capability() == Some(grant)),
                "no capability is backed by {grant:?}"
            );
        }
    }
}

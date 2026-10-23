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
//! - global administrator: always allowed (DEC-060/067); `Access::member` tells the handler whether
//!   the access came through an active vinculo, because only vinculo-less access is audited on
//!   reads (DEC-105).

use sqlx::{Postgres, Transaction};

use crate::{auth::Identity, http::Problem};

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

/// What a request wants to do. One variant per decision the matrix distinguishes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Capability {
    AssetRead,
    AssetCreate,
    AssetUpdate,
    AssetDelete,
    AssetRestore,
    /// Changing the tags or the site of an EXISTING asset. These are what operator grants are
    /// scoped by, so whoever holds a scoped grant must not be able to move an asset into (or out
    /// of) their own scope: an administrator decides (Revisão Sênior B1).
    AssetReclassify,
    /// Listing the logically deleted assets: the administrators' recycle bin (Revisão Sênior M1).
    AssetListDeleted,
    SiteRead,
    SiteManage,
    StatusScheduleManage,
    OperatorGrantManage,
    MembershipManage,
    PolicyManage,
    OrganizationManage,
    /// Reading the audit trail of an organization (01R-T9, DEC-121): administrators only.
    AuditRead,
    CollectionRun,
    DiscoveryRun,
    TerminalOpen,
    ChangeApply,
}

impl Capability {
    /// The grant capability that can authorize this one for an operator, if any.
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

    /// Operations on equipment (as opposed to administering records). Even the global
    /// administrator does not run them in a suspended organization (DEC-067, Revisão Sênior M3).
    pub fn is_operation(self) -> bool {
        matches!(
            self,
            Self::CollectionRun | Self::DiscoveryRun | Self::TerminalOpen | Self::ChangeApply
        )
    }

    /// Stable machine name, for catalogs such as `GET /roles`.
    pub fn name(self) -> &'static str {
        match self {
            Self::AssetRead => "asset.read",
            Self::AssetCreate => "asset.create",
            Self::AssetUpdate => "asset.update",
            Self::AssetDelete => "asset.delete",
            Self::AssetRestore => "asset.restore",
            Self::AssetReclassify => "asset.reclassify",
            Self::AssetListDeleted => "asset.list_deleted",
            Self::SiteRead => "site.read",
            Self::SiteManage => "site.manage",
            Self::StatusScheduleManage => "status_schedule.manage",
            Self::OperatorGrantManage => "operator_grant.manage",
            Self::MembershipManage => "membership.manage",
            Self::PolicyManage => "policy.manage",
            Self::OrganizationManage => "organization.manage",
            Self::AuditRead => "audit.read",
            Self::CollectionRun => "collection.run",
            Self::DiscoveryRun => "discovery.run",
            Self::TerminalOpen => "terminal.open",
            Self::ChangeApply => "change.apply",
        }
    }

    pub const ALL: [Capability; 19] = [
        Self::AssetRead,
        Self::AssetCreate,
        Self::AssetUpdate,
        Self::AssetDelete,
        Self::AssetRestore,
        Self::AssetReclassify,
        Self::AssetListDeleted,
        Self::SiteRead,
        Self::SiteManage,
        Self::StatusScheduleManage,
        Self::OperatorGrantManage,
        Self::MembershipManage,
        Self::PolicyManage,
        Self::OrganizationManage,
        Self::AuditRead,
        Self::CollectionRun,
        Self::DiscoveryRun,
        Self::TerminalOpen,
        Self::ChangeApply,
    ];
}

/// The five permissions an administrator can grant an operator (DEC-074/075).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum GrantCapability {
    AssetDelete,
    CollectionRun,
    DiscoveryRun,
    TerminalOpen,
    ChangeApply,
}

impl GrantCapability {
    pub const ALL: [GrantCapability; 5] = [
        Self::AssetDelete,
        Self::CollectionRun,
        Self::DiscoveryRun,
        Self::TerminalOpen,
        Self::ChangeApply,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::AssetDelete => "asset.delete",
            Self::CollectionRun => "collection.run",
            Self::DiscoveryRun => "discovery.run",
            Self::TerminalOpen => "terminal.open",
            Self::ChangeApply => "change.apply",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == value)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoleRule {
    Allowed,
    /// The role alone is not enough: a grant of this kind, in force and covering the target.
    NeedsGrant(GrantCapability),
    Denied,
}

/// The role table for members of an organization. The global administrator is not a row here:
/// `require` admits it for everything (audited when it acts without a vinculo).
pub fn role_rule(role: OrganizationRole, capability: Capability) -> RoleRule {
    use Capability::*;
    use OrganizationRole::*;
    match (role, capability) {
        (_, AssetRead | SiteRead) => RoleRule::Allowed,
        (
            OrganizationAdministrator,
            AssetCreate | AssetUpdate | AssetDelete | AssetRestore | AssetReclassify
            | AssetListDeleted,
        )
        | (
            OrganizationAdministrator,
            SiteManage | StatusScheduleManage | OperatorGrantManage | MembershipManage
            | PolicyManage | AuditRead,
        )
        | (Operator, AssetCreate | AssetUpdate) => RoleRule::Allowed,
        (Operator, AssetDelete | AssetRestore) => {
            RoleRule::NeedsGrant(GrantCapability::AssetDelete)
        }
        (Operator, CollectionRun) => RoleRule::NeedsGrant(GrantCapability::CollectionRun),
        (Operator, DiscoveryRun) => RoleRule::NeedsGrant(GrantCapability::DiscoveryRun),
        (Operator, TerminalOpen) => RoleRule::NeedsGrant(GrantCapability::TerminalOpen),
        (Operator, ChangeApply) => RoleRule::NeedsGrant(GrantCapability::ChangeApply),
        // Reader never mutates. Administrators do not run operations by role (the matrix row is
        // still TBD in CONTRATO-OND-01): fail closed. Creating, suspending or renaming organizations
        // belongs to the global administrator alone (DEC-073); an administrator manages the policies
        // of THEIR organization (Gerente decision on DEC-073/075).
        _ => RoleRule::Denied,
    }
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
}

impl Target<'_> {
    fn organization_id(&self) -> &str {
        match self {
            Self::Organization(id)
            | Self::Asset {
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
    pub user_id: String,
    pub global: bool,
}

impl Subject {
    pub(crate) fn of(identity: &Identity) -> Self {
        Self {
            user_id: identity.id.clone(),
            global: identity.global,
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
    let row = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT organization.status,membership.role FROM tarantula.organizations organization LEFT JOIN tarantula.memberships membership ON membership.organization_id=organization.id AND membership.user_id=$2 AND membership.status='active' WHERE organization.id=$1",
    )
    .bind(organization_id)
    .bind(&subject.user_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some((status, role)) = row else {
        return Err(Problem::not_found());
    };
    if subject.global {
        // The global administrator keeps administrative access to a suspended organization
        // (DEC-060/067) but runs no operation on equipment there. Whether the global administrator
        // may run operations without a grant at all is an open product question (CONTRATO-OND-01).
        if status != "active" && capability.is_operation() {
            return Err(Problem::forbidden());
        }
        // A suspended organization does not make the grant an active membership (DEC-060/067).
        return Ok(Access {
            member: role.is_some() && status == "active",
            grant_id: None,
        });
    }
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

/// Holds the grant that authorized a destructive action (a share lock until the transaction ends,
/// so a revocation waits for the action) and decides AGAIN, on the locked row, with the injected
/// clock: the row may have been revoked, shortened or already expired between the first read and
/// the lock. Callers lock the asset row first and the grant second, the order the purge uses.
pub(crate) async fn hold_grant(
    transaction: &mut Transaction<'_, Postgres>,
    grant_id: &str,
    capability: Capability,
    target: &Target<'_>,
    now: i64,
) -> Result<(), Problem> {
    let Some(wanted) = capability.grant_capability() else {
        return Ok(());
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
    match grant {
        Some(grant) if grant_authorizes(&grant, wanted, target, now) => Ok(()),
        _ => Err(Problem::forbidden()),
    }
}

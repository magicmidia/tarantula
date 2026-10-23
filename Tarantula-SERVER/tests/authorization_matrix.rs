//! T-04: authorization matrix, generated, not sampled. Every organization endpoint is called by
//! five roles (global administrator, organization administrator, operator, operator holding every
//! grant, reader) under six conditions (own organization, another organization's member, suspended
//! organization, revoked vinculo, no session, revoked session) and each cell is compared with the
//! expected outcome derived from the TABLE below, which is written by hand from DEC-072..075 and
//! `CONTRATO-OND-01` and never calls the code under test. A second part runs the same table against
//! `authorization::require` for all capabilities, grants and scopes; a third part ties the two:
//! each endpoint's allowed set must equal its capability's row. Any cell failing blocks the wave.

mod common;
mod org_fixture;

use std::collections::BTreeMap;

use axum::{http::StatusCode, response::IntoResponse};
use org_fixture::{Env, Person, key};
use serde_json::{Value, json};
use tarantula_server::authorization::{
    AssetFacts, Capability, GrantCapability, Subject, Target, require,
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Role {
    Global,
    OrgAdmin,
    Operator,
    /// An operator holding an organization-wide grant of every grantable capability.
    OperatorGranted,
    Reader,
}

const ROLES: [Role; 5] = [
    Role::Global,
    Role::OrgAdmin,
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
///   - DEC-074/075: an operator creates/edits assets by role, but deleting/restoring and every
///     operation (collection, discovery, terminal, change) need an explicit grant;
///   - readers only read; organization administrators do NOT run operations by role (matrix row
///     still TBD in CONTRATO-OND-01, so it fails closed).
fn allowed(role: Role, capability: Capability) -> bool {
    use Capability::*;
    use Role::*;
    match capability {
        AssetRead | SiteRead => true,
        AssetCreate | AssetUpdate => role != Reader,
        AssetDelete | AssetRestore => matches!(role, Global | OrgAdmin | OperatorGranted),
        SiteManage | StatusScheduleManage | OperatorGrantManage | MembershipManage => {
            matches!(role, Global | OrgAdmin)
        }
        PolicyManage => matches!(role, Global | OrgAdmin),
        OrganizationManage => role == Global,
        CollectionRun | DiscoveryRun | TerminalOpen | ChangeApply => {
            matches!(role, Global | OperatorGranted)
        }
    }
}

struct World {
    /// A user that deleted the fixture assets (any existing user will do).
    actor: String,
    env: Env,
    org_a: String,
    org_b: String,
    org_s: String,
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
    for capability in GrantCapability::ALL {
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
    let env = Env::new().await?;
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
                Role::OrgAdmin => "organization_administrator",
                Role::Reader => "reader",
                _ => "operator",
            };
            // Logins are limited to 64 characters: keep the label short.
            let label = format!("m-{}-{}", role as u8, cond as u8);
            let person = if role == Role::Global {
                let person = env.global_person(&label).await;
                if cond == Cond::RevokedVinculo {
                    // A global administrator whose own vinculo was revoked keeps global access.
                    env.link(&person.id, &org_a, "operator").await;
                    env.change_link(&person.id, &org_a, "operator", "revoked")
                        .await;
                }
                person
            } else {
                let home = match cond {
                    Cond::OtherOrganizationMember => &org_b,
                    Cond::SuspendedOrganization => &org_s,
                    _ => &org_a,
                };
                let person = env.person(&label, Some((home, local))).await;
                if role == Role::OperatorGranted {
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
    env.set_org_status(&org_s, "suspended").await;
    let actor = grantors[&org_a].clone();
    Some(World {
        actor,
        env,
        org_a,
        org_b,
        org_s,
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
    GetAsset,
    DeleteAsset,
    RestoreAsset,
}

const ENDPOINTS: &[Endpoint] = &[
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
    Endpoint::ListSites,
    Endpoint::CreateSite,
    Endpoint::PatchSite,
    Endpoint::DeleteSite,
    Endpoint::GetAsset,
    Endpoint::DeleteAsset,
    Endpoint::RestoreAsset,
];

impl Endpoint {
    /// The capability the endpoint exercises. `None`: still checked by hand-written code outside
    /// `authorization` (agent enrollment, "Integracoes e agentes" is TBD in CONTRATO-OND-01), so the
    /// table gives its allowed set explicitly instead.
    fn capability(self) -> Option<Capability> {
        Some(match self {
            Self::ListAssets | Self::Summary | Self::GetAsset => Capability::AssetRead,
            Self::DeleteAsset => Capability::AssetDelete,
            Self::RestoreAsset => Capability::AssetRestore,
            Self::CreateAsset => Capability::AssetCreate,
            Self::PatchAsset => Capability::AssetUpdate,
            Self::StatusAgents | Self::ListSchedules | Self::CreateSchedule => {
                Capability::StatusScheduleManage
            }
            Self::ListMemberships | Self::CreateMembership => Capability::MembershipManage,
            Self::ListEnrollmentGrants | Self::IssueEnrollmentGrant => return None,
            Self::ListSites => Capability::SiteRead,
            Self::CreateSite | Self::PatchSite | Self::DeleteSite => Capability::SiteManage,
            Self::ListOperatorGrants
            | Self::CreateOperatorGrant
            | Self::ListGrantLimits
            | Self::SetGrantLimit => Capability::OperatorGrantManage,
        })
    }

    fn allowed(self, role: Role) -> bool {
        match self.capability() {
            Some(capability) => allowed(role, capability),
            // Enrollment: global and organization administrators only (CONTRATO, OP-08).
            None => matches!(role, Role::Global | Role::OrgAdmin),
        }
    }

    /// Endpoints still on `auth.rs::ensure_can_manage_members` answer 403 to someone who cannot
    /// even see the organization; those on `authorization::require` answer 404 (no enumeration).
    fn hides_foreign_organizations(self) -> bool {
        !matches!(
            self,
            Self::ListMemberships
                | Self::CreateMembership
                | Self::ListEnrollmentGrants
                | Self::IssueEnrollmentGrant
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

struct Call {
    method: &'static str,
    uri: String,
    headers: Vec<(&'static str, String)>,
    body: Value,
}

/// A request that, if authorized, finds every resource it needs (so a 404 can only mean "you may
/// not even see this organization"). Fresh resources per call: destructive cells do not interfere.
async fn call_for(world: &World, endpoint: Endpoint, org: &str) -> Call {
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
            let id = env.asset(org, "active", &[]).await;
            let t = common::now() as i64;
            Call {
                method: "POST",
                uri: format!("{base}/status-schedules"),
                headers: vec![idem("Idempotency-Key")],
                body: json!({
                    "agent_instance_id": "00112233445566778899aabbccddeeff", "asset_id": id, "port": 22,
                    "interval_seconds": 60, "next_due_at_unix_seconds": t + 60,
                    "expires_at_unix_seconds": t + 3600, "timeout_millis": 1000
                }),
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
        Endpoint::SetGrantLimit => Call {
            method: "PUT",
            uri: format!("{base}/operator-grant-limits/collection.run"),
            headers: vec![idem("Idempotency-Key")],
            body: json!({"max_seconds": 3600}),
        },
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Expect {
    /// Authorization let the request in: whatever the handler then says, it is not a denial.
    Pass,
    Status(StatusCode),
}

fn expected(endpoint: Endpoint, role: Role, cond: Cond) -> Expect {
    match cond {
        Cond::NoSession | Cond::RevokedSession => Expect::Status(StatusCode::UNAUTHORIZED),
        // The global administrator keeps administrative access regardless (DEC-060/067), including
        // after losing their own vinculo.
        _ if role == Role::Global => Expect::Pass,
        Cond::Own => {
            if endpoint.allowed(role) {
                Expect::Pass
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

fn is_pass(status: StatusCode) -> bool {
    !matches!(
        status,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
    )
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
                let call = call_for(&world, *endpoint, &org).await;
                let headers: Vec<(&str, &str)> = call
                    .headers
                    .iter()
                    .map(|(name, value)| (*name, value.as_str()))
                    .collect();
                let (status, _, body) = world
                    .env
                    .call(
                        call.method,
                        &call.uri,
                        person.map(|p| p.token.as_str()),
                        &headers,
                        call.body,
                    )
                    .await;
                cells += 1;
                let verdict = match expected(*endpoint, role, cond) {
                    Expect::Pass => is_pass(status),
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
    let mut tx = world
        .env
        .runtime_tx(person, role == Role::Global, &org)
        .await;
    let subject = Subject {
        user_id: person.id.clone(),
        global: role == Role::Global,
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
    for capability in Capability::ALL {
        for role in ROLES {
            for cond in [
                Cond::Own,
                Cond::OtherOrganizationMember,
                Cond::SuspendedOrganization,
                Cond::RevokedVinculo,
            ] {
                let want = if role == Role::Global {
                    Verdict::Allowed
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
    for (label, kind, value, from, until) in cases {
        for capability in GrantCapability::ALL {
            let operator = env
                .person("matrix-scope-op", Some((&org, "operator")))
                .await;
            let mut tx = env.owner_as(&admin.id).await;
            sqlx::query("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,scope_tag,scope_asset_id,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,$3,$4,$5,$6,clock_timestamp()+make_interval(secs=>$7),clock_timestamp()+make_interval(secs=>$8),'matrix',$9)")
                .bind(&org).bind(&operator.id).bind(capability.as_str()).bind(kind)
                .bind(if kind == "tag" { value } else { None })
                .bind(if kind == "asset" { value } else { None })
                .bind(from as f64).bind(until as f64).bind(&admin.id)
                .execute(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();
            let in_window = from <= 0 && until > 0;
            for (asset, name) in [(&inside, "inside"), (&outside, "outside")] {
                // Every request capability backed by this grant kind; the others must stay denied.
                for requested in Capability::ALL {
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
                    let want = backing == capability && in_window && covers(kind, value, asset);
                    let mut tx = env.runtime_tx(&operator, false, &org).await;
                    let subject = Subject {
                        user_id: operator.id.clone(),
                        global: false,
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
                        failures.push(format!("grant {capability:?}/{label} requested {requested:?} on {name}: expected {want}, got {got}"));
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

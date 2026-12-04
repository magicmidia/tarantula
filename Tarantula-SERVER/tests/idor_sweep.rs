//! 07-T11 (security review, automated part): the IDOR sweep. The set of routes comes from
//! `protocol/admin.openapi.yaml`, never from a list written here, so a route added tomorrow is swept the day it is
//! described (and the contract suite already fails a route that is not described). What is proved, with the real
//! router, the runtime login (RLS forced) and two organizations A/B:
//!
//! 1. every operation under `/organizations/{organizationId}`: without a token `401` (the same answer whatever the
//!    organization); with the token of a member of A (administrator, reader) or of nobody, an organization B they do
//!    not belong to answers `403`/`404` AND exactly what an organization that does not exist answers (status, Problem
//!    members, relevant headers, coarse time), so nothing tells "exists but not yours" from "does not exist";
//! 2. object references: the A path with the real id of an asset, a site or a user that belongs to B answers what a
//!    random id answers; B's rows are untouched;
//! 3. every operation outside the organization is either swept as global-only, own-data, filtered or public, in a
//!    table that is checked in both directions (a new global route, or a stale row, fails).
//!
//! Every negative has a positive control in the same scene, and the comparator itself is proved against planted
//! leaks (`the_comparator_accuses_*`). Needs the disposable PostgreSQL of the other suites (`common::database`).

mod common;
mod trilha_a;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    time::{Duration, Instant},
};

use axum::http::{HeaderMap, StatusCode};
use serde_json::{Value, json};
use tarantula_server::service_accounts::{ServiceLimiter, ServiceLimits};
use trilha_a::{Ctx, ctx, key, owner_tx};

const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];

/// A random id that exists nowhere (UUID v4 shape; the ids of the schema are UUID text).
fn ghost_id() -> String {
    let h = common::random_hex(); // 24 hex
    format!(
        "{}-{}-4{}-8{}-{}{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..24],
        "00000000"
    )
}

// ---------------------------------------------------------------------------------------------------------------------
// The contract as data
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Op {
    method: String,
    path: String,
}

/// Every operation of the OpenAPI document (paths relative to `/api/v1`, `{name}` kept).
fn operations() -> Vec<Op> {
    let text = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("protocol/admin.openapi.yaml"),
    )
    .expect("openapi");
    let mut ops = Vec::new();
    let mut in_paths = false;
    let mut path: Option<String> = None;
    for line in text.lines() {
        if line == "paths:" {
            in_paths = true;
        } else if in_paths && !line.starts_with(' ') && !line.is_empty() {
            break;
        } else if in_paths {
            if let Some(key) = line.strip_prefix("  /").and_then(|k| k.strip_suffix(':')) {
                path = Some(format!("/{key}"));
            } else if let Some(method) = line.strip_prefix("    ").and_then(|m| m.strip_suffix(':'))
                && METHODS.contains(&method)
            {
                ops.push(Op {
                    method: method.to_uppercase(),
                    path: path.clone().expect("path before method"),
                });
            }
        }
    }
    ops
}

fn params(path: &str) -> Vec<&str> {
    path.split('{')
        .skip(1)
        .filter_map(|rest| rest.split_once('}').map(|(name, _)| name))
        .collect()
}

fn is_org_scoped(path: &str) -> bool {
    path.starts_with("/organizations/{organizationId}")
}

/// Path parameters other than `organizationId` and what the sweep puts in them. `Seeded`: a real row of B is created
/// and tried through A's path (object-reference IDOR); `Random`: only an id that exists nowhere (organization
/// authorization is still swept), because the row needs a fixture of its domain whose suite proves the
/// cross-organization lookup (`tests/<domain>.rs`; see the report of 07-T11).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Param {
    Seeded,
    Random,
    Literal(&'static str),
}

fn param_table() -> BTreeMap<&'static str, Param> {
    use Param::{Literal, Random, Seeded};
    BTreeMap::from([
        ("assetId", Seeded),
        ("siteId", Seeded),
        ("userId", Seeded),
        ("capability", Literal("terminal.open")),
        ("revision", Literal("1")),
        ("agentId", Random),
        ("alertId", Random),
        ("authorizationId", Random),
        ("blockId", Random),
        ("candidateId", Random),
        ("changeId", Random),
        ("channelId", Random),
        ("checkId", Random),
        ("collectionId", Random),
        ("credentialId", Random),
        ("deliveryId", Random),
        ("destinationId", Random),
        ("exceptionId", Random),
        ("executionId", Random),
        ("grantId", Random),
        ("hostKeyId", Random),
        ("jobId", Random),
        ("linkId", Random),
        ("nodeId", Random),
        ("notificationId", Random),
        ("policyId", Random),
        ("reportId", Random),
        ("ruleId", Random),
        ("runId", Random),
        ("scheduleId", Random),
        ("scopeId", Random),
        ("serviceAccountId", Random),
        ("sessionId", Random),
        ("simulationId", Random),
        ("tokenId", Random),
        ("versionId", Random),
        ("windowId", Random),
    ])
}

/// What each operation OUTSIDE `/organizations/{organizationId}` is, and why it is not an organization route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Global {
    /// No session by design (the login; the WebSocket of the terminal, whose only credential is the ticket of its
    /// first frame).
    Public,
    /// Acts on the caller's own account or session; no foreign object can be named.
    Own,
    /// Names a session by id: another person's session id must answer as an unknown id and stay alive.
    ForeignSession,
    /// Readable by every member, filtered by what the caller may already read; names no foreign object.
    Filtered,
    /// Installation administration: a caller who is not a global administrator gets `403`/`404`, and the same answer
    /// for an object of B and for one that does not exist.
    InstallationAdmin,
}

fn global_table() -> BTreeMap<(&'static str, &'static str), Global> {
    use Global::{Filtered, ForeignSession, InstallationAdmin, Own, Public};
    BTreeMap::from([
        (("POST", "/auth/login"), Public),
        (("GET", "/terminal/ws"), Public),
        (("POST", "/auth/password"), Own),
        (("POST", "/auth/totp"), Own),
        (("POST", "/auth/mfa/disable"), Own),
        (("POST", "/auth/mfa/enable"), Own),
        (("GET", "/auth/me"), Own),
        (("PATCH", "/auth/me"), Own),
        (("GET", "/auth/sessions"), Own),
        (("POST", "/auth/sessions/revoke-others"), Own),
        (("POST", "/auth/logout"), Own),
        (("GET", "/auth/me/grants"), Own),
        (("GET", "/auth/service-token"), Own),
        (("DELETE", "/auth/sessions/{sessionId}"), ForeignSession),
        (("GET", "/roles"), Filtered),
        (("GET", "/search"), Filtered),
        (("GET", "/organizations"), Filtered),
        (("GET", "/changelog"), Filtered),
        (("GET", "/models"), Filtered),
        (("GET", "/models/{modelSha256}"), Filtered),
        (("GET", "/users"), InstallationAdmin),
        (("POST", "/users"), InstallationAdmin),
        (("GET", "/users/{userId}"), InstallationAdmin),
        (("PATCH", "/users/{userId}"), InstallationAdmin),
        (("GET", "/users/{userId}/memberships"), InstallationAdmin),
        (("GET", "/users/{userId}/sessions"), InstallationAdmin),
        (("DELETE", "/users/{userId}/sessions"), InstallationAdmin),
        (
            ("DELETE", "/users/{userId}/sessions/{sessionId}"),
            InstallationAdmin,
        ),
        (("GET", "/instance"), Filtered),
        (("PATCH", "/instance"), InstallationAdmin),
        (("GET", "/maintenance"), InstallationAdmin),
        (("PATCH", "/maintenance"), InstallationAdmin),
        (("GET", "/password-check"), InstallationAdmin),
        (("PATCH", "/password-check"), InstallationAdmin),
        (("GET", "/recovery-material"), InstallationAdmin),
        (("GET", "/restore-hold"), InstallationAdmin),
        (("POST", "/restore-hold/release"), InstallationAdmin),
        (("POST", "/organizations"), InstallationAdmin),
        (("GET", "/audit-events"), InstallationAdmin),
        (("GET", "/notification-destinations"), InstallationAdmin),
        (("POST", "/notification-destinations"), InstallationAdmin),
        (
            ("PUT", "/notification-destinations/{destinationId}"),
            InstallationAdmin,
        ),
        (
            ("DELETE", "/notification-destinations/{destinationId}"),
            InstallationAdmin,
        ),
    ])
}

#[test]
fn every_route_outside_the_organization_is_classified_and_every_parameter_is_known() {
    let ops = operations();
    let org: Vec<_> = ops.iter().filter(|o| is_org_scoped(&o.path)).collect();
    assert!(
        org.len() >= 200,
        "the OpenAPI reader found only {} organization operations",
        org.len()
    );
    // Anything that has `{organizationId}` anywhere but at the root of the organization would escape both sweeps.
    for op in &ops {
        assert!(
            is_org_scoped(&op.path) || !op.path.contains("{organizationId}"),
            "{} {}: `{{organizationId}}` outside /organizations/{{organizationId}}: the sweep does not know this shape",
            op.method,
            op.path
        );
    }
    let table = global_table();
    let outside: BTreeSet<(String, String)> = ops
        .iter()
        .filter(|o| !is_org_scoped(&o.path) && o.path != "/organizations/{organizationId}")
        .map(|o| (o.method.clone(), o.path.clone()))
        .collect();
    let listed: BTreeSet<(String, String)> = table
        .keys()
        .map(|(m, p)| ((*m).to_owned(), (*p).to_owned()))
        .collect();
    // `/organizations/{organizationId}` itself (rename, read) is an organization route: it starts with the root.
    assert_eq!(
        outside.difference(&listed).collect::<Vec<_>>(),
        Vec::<&(String, String)>::new(),
        "a route outside the organization that nobody classified: add it to `global_table` with the reason (07-T11)"
    );
    assert_eq!(
        listed.difference(&outside).collect::<Vec<_>>(),
        Vec::<&(String, String)>::new(),
        "stale rows in `global_table`: the operation is not in the OpenAPI any more"
    );
    let known = param_table();
    let mut unknown = BTreeSet::new();
    for op in &ops {
        for name in params(&op.path) {
            if name != "organizationId" && name != "modelSha256" && !known.contains_key(name) {
                unknown.insert(format!("{{{name}}} in {} {}", op.method, op.path));
            }
        }
    }
    assert!(
        unknown.is_empty(),
        "path parameters the sweep does not know (add to `param_table`): {unknown:?}"
    );
    let used: BTreeSet<&str> = ops.iter().flat_map(|o| params(&o.path)).collect();
    let stale: Vec<_> = known.keys().filter(|name| !used.contains(**name)).collect();
    assert!(
        stale.is_empty(),
        "parameters in `param_table` that no route uses: {stale:?}"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// The comparator (pure, proved against planted leaks)
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    took: Duration,
}

/// Header values that decide how the client reads the answer; the rest (date, length, request ids) may differ.
const REVEALING_HEADERS: [&str; 3] = ["content-type", "cache-control", "www-authenticate"];

fn header_names(headers: &HeaderMap) -> BTreeSet<String> {
    headers
        .keys()
        .map(|k| k.as_str().to_owned())
        .filter(|k| {
            !matches!(
                k.as_str(),
                "date" | "content-length" | "x-request-id" | "etag" | "retry-after"
            )
        })
        .collect()
}

/// The text of a body with every id of the scene replaced by its role, so two answers that only mention
/// their own organization compare equal and two that differ in anything else do not.
fn normalized(body: &Value, ids: &[(&str, &str)]) -> String {
    let mut text = body.to_string();
    for (id, role) in ids {
        text = text.replace(id, role);
    }
    text
}

/// `None` when the answer for an organization the caller is NOT part of (`alien`) is a denial that cannot be told
/// from the answer for an organization that does not exist (`ghost`); otherwise what leaks.
fn existence_leak(alien: &Reply, ghost: &Reply, ids: &[(&str, &str)]) -> Option<String> {
    if !matches!(alien.status, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN) {
        return Some(format!(
            "an alien organization answered {} instead of 403/404: {}",
            alien.status, alien.body
        ));
    }
    if alien.status != ghost.status {
        return Some(format!(
            "alien {} vs nonexistent {}: the status tells whether the organization exists",
            alien.status, ghost.status
        ));
    }
    if normalized(&alien.body, ids) != normalized(&ghost.body, ids) {
        return Some(format!(
            "bodies differ: alien {} vs nonexistent {}",
            alien.body, ghost.body
        ));
    }
    if header_names(&alien.headers) != header_names(&ghost.headers) {
        return Some(format!(
            "header names differ: alien {:?} vs nonexistent {:?}",
            header_names(&alien.headers),
            header_names(&ghost.headers)
        ));
    }
    for name in REVEALING_HEADERS {
        if alien.headers.get(name) != ghost.headers.get(name) {
            return Some(format!(
                "header {name} differs: {:?} vs {:?}",
                alien.headers.get(name),
                ghost.headers.get(name)
            ));
        }
    }
    None
}

/// Coarse time: over a whole sweep the alien answers must not take several times what the nonexistent ones take
/// (a lookup that only runs for an existing organization). Generous on purpose: it catches an order of magnitude,
/// not jitter.
fn coarse_time_leak(alien: Duration, ghost: Duration, requests: usize) -> Option<String> {
    let slack = Duration::from_millis(40) * requests as u32;
    (alien > ghost * 4 + slack)
        .then(|| format!("alien total {alien:?} vs nonexistent {ghost:?} over {requests} requests"))
}

fn reply(status: u16, body: Value) -> Reply {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", "application/problem+json".parse().unwrap());
    Reply {
        status: StatusCode::from_u16(status).unwrap(),
        headers,
        body,
        took: Duration::ZERO,
    }
}

#[test]
fn the_comparator_accuses_every_kind_of_planted_leak_and_accepts_the_clean_answer() {
    let ids = [("org-b-id", "<ORG>"), ("org-ghost-id", "<ORG>")];
    let denial = |id: &str| {
        reply(
            404,
            json!({"type": "t", "title": "Not found", "status": 404, "detail": "no such organization", "code": "not_found", "instance": format!("/o/{id}")}),
        )
    };
    // Controle positivo: the clean pair passes (otherwise the accusations below prove nothing).
    assert_eq!(
        existence_leak(&denial("org-b-id"), &denial("org-ghost-id"), &ids),
        None
    );
    // An alien organization that answers 200 (the IDOR itself).
    assert!(existence_leak(&reply(200, json!({})), &denial("org-ghost-id"), &ids).is_some());
    // 403 for the alien, 404 for the nonexistent: an existence oracle by status.
    assert!(
        existence_leak(
            &reply(403, json!({"code": "forbidden"})),
            &denial("org-ghost-id"),
            &ids
        )
        .is_some()
    );
    // Same status, a different code: an oracle by body.
    let mut other = denial("org-b-id");
    other.body["code"] = json!("organization_suspended");
    assert!(existence_leak(&other, &denial("org-ghost-id"), &ids).is_some());
    // The body that echoes something only the existing organization has (its name).
    let mut named = denial("org-b-id");
    named.body["detail"] = json!("organization 'Banco B' denies you");
    assert!(existence_leak(&named, &denial("org-ghost-id"), &ids).is_some());
    // A header only one of them carries.
    let mut extra = denial("org-b-id");
    extra
        .headers
        .insert("x-organization-state", "active".parse().unwrap());
    assert!(existence_leak(&extra, &denial("org-ghost-id"), &ids).is_some());
    // Time: an order of magnitude is accused, jitter is not.
    assert!(coarse_time_leak(Duration::from_secs(5), Duration::from_millis(100), 100).is_some());
    assert_eq!(
        coarse_time_leak(Duration::from_millis(900), Duration::from_millis(600), 100),
        None
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// The scene
// ---------------------------------------------------------------------------------------------------------------------

struct Scene {
    c: Ctx,
    org_a: String,
    org_b: String,
    ghost: String,
    admin_a: String,
    reader_a: String,
    nobody: String,
    /// A service token (06-T2) of A: role reader, read scopes, pinned to A.
    service_a: String,
    admin_b: String,
    global: String,
    /// Real rows of B.
    asset_b: String,
    site_b: String,
    user_b: String,
    session_b: String,
    /// Real rows of A (positive controls).
    asset_a: String,
}

async fn seed_asset(c: &Ctx, org: &str, hostname: &str) -> String {
    let mut tx = owner_tx(&c.db.migration).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.assets(organization_id,hostname,display_name,vendor,model,tags,status) VALUES ($1,$2,$2,'Acme','Model-X','[]'::jsonb,'planned') RETURNING id",
    )
    .bind(org)
    .bind(hostname)
    .fetch_one(&mut *tx)
    .await
    .expect("asset");
    tx.commit().await.expect("commit asset");
    id
}

async fn seed_site(c: &Ctx, org: &str, name: &str) -> String {
    let mut tx = owner_tx(&c.db.migration).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.sites(organization_id,name) VALUES ($1,$2) RETURNING id",
    )
    .bind(org)
    .bind(name)
    .fetch_one(&mut *tx)
    .await
    .expect("site");
    tx.commit().await.expect("commit site");
    id
}

/// A service token of `org` through the API, as its administrator (the owner of the account), with TOTP.
async fn service_token(c: &Ctx, org: &str, owner_id: &str, owner_session: &str) -> String {
    let created = c
        .call(
            "POST",
            &format!("/api/v1/organizations/{org}/service-accounts"),
            Some(owner_session),
            &[("Idempotency-Key", &key("idor-sa"))],
            json!({"name": format!("idor-{}", common::random_hex()), "role": "reader", "scopes": ["asset.read", "site.read"]}),
        )
        .await;
    assert_eq!(created.0, StatusCode::CREATED, "{}", created.2);
    let account = created.2["id"].as_str().expect("account id").to_owned();
    let mut tx = owner_tx(&c.db.migration).await;
    sqlx::query("UPDATE tarantula.users SET last_totp_step=0 WHERE id=$1")
        .bind(owner_id)
        .execute(&mut *tx)
        .await
        .expect("rewind the totp step");
    tx.commit().await.expect("commit");
    let issued = c
        .call(
            "POST",
            &format!("/api/v1/organizations/{org}/service-accounts/{account}/tokens"),
            Some(owner_session),
            &[("Idempotency-Key", &key("idor-st"))],
            json!({"totp_code": common::totp_code("idor", common::now())}),
        )
        .await;
    assert_eq!(issued.0, StatusCode::CREATED, "{}", issued.2);
    issued.2["token"].as_str().expect("token").to_owned()
}

async fn scene() -> Option<Scene> {
    let mut c = ctx().await?;
    // The limit of a service token (300/min, burst 60) is far below what a sweep sends with one token; the rate
    // tests of `service_accounts.rs` use the real numbers. Same device as that suite.
    c.app = common::app_with_state(c.db.runtime.clone(), |state| {
        state.with_service_limiter(ServiceLimiter::new(ServiceLimits {
            per_minute: 600_000,
            burst: 100_000,
            unknown_per_minute: 600_000,
            max_entries: 1_000,
        }))
    });
    let org_a = c.org("idor-a").await;
    let org_b = c.org("idor-b").await;
    let (_, admin_a_id) = c.user("idor-admin-a", false).await;
    c.link(&org_a, &admin_a_id, "organization_administrator")
        .await;
    let admin_a = c.session(&admin_a_id).await;
    let (_, reader_a_id) = c.user("idor-reader-a", false).await;
    c.link(&org_a, &reader_a_id, "reader").await;
    let reader_a = c.session(&reader_a_id).await;
    let service_a = service_token(&c, &org_a, &admin_a_id, &admin_a).await;
    let (_, nobody_id) = c.user("idor-nobody", false).await;
    let nobody = c.session(&nobody_id).await;
    let (_, admin_b_id) = c.user("idor-admin-b", false).await;
    c.link(&org_b, &admin_b_id, "organization_administrator")
        .await;
    let admin_b = c.session(&admin_b_id).await;
    let (_, global_id) = c.user("idor-global", true).await;
    let global = c.session(&global_id).await;
    let tag = common::random_hex();
    let asset_b = seed_asset(&c, &org_b, &format!("idor-b-{tag}")).await;
    let asset_a = seed_asset(&c, &org_a, &format!("idor-a-{tag}")).await;
    let site_b = seed_site(&c, &org_b, &format!("idor-site-{tag}")).await;
    let session_b = c.public_id(&admin_b).await;
    Some(Scene {
        c,
        org_a,
        org_b,
        ghost: ghost_id(),
        admin_a,
        reader_a,
        nobody,
        service_a,
        admin_b,
        global,
        asset_b,
        site_b,
        user_b: admin_b_id,
        session_b,
        asset_a,
    })
}

impl Scene {
    fn actors(&self) -> [(&'static str, &str); 4] {
        [
            ("administrator of A", &self.admin_a),
            ("reader of A", &self.reader_a),
            ("no membership", &self.nobody),
            ("service token of A", &self.service_a),
        ]
    }

    /// A URI of the operation with `organizationId` and the given values for the other parameters.
    fn uri(op: &Op, org: &str, other: &dyn Fn(&str) -> String) -> String {
        let mut uri = format!("/api/v1{}", op.path.replace("{organizationId}", org));
        for name in params(&op.path)
            .into_iter()
            .filter(|n| *n != "organizationId")
        {
            uri = uri.replace(&format!("{{{name}}}"), &other(name));
        }
        uri
    }

    async fn hit(&self, op: &Op, uri: &str, token: Option<&str>) -> Reply {
        let started = Instant::now();
        let idem = key("idor");
        let mut headers = vec![];
        if op.method != "GET" {
            headers.push(("If-Match", "\"1\""));
            headers.push(("Idempotency-Key", idem.as_str()));
        }
        // The import takes its mode in the query and CSV text in the body.
        let import = op.method == "POST" && op.path.ends_with("/assets/import");
        let uri = if import {
            format!("{uri}?mode=commit")
        } else {
            uri.to_owned()
        };
        let (status, headers, body) = if import {
            // `Ctx::call` always says JSON; the CSV import must say `text/csv` or it is a 415 before anything else.
            let mut builder = axum::http::Request::builder()
                .method("POST")
                .uri(&uri)
                .header("Content-Type", "text/csv");
            if let Some(token) = token {
                builder = builder.header("Authorization", format!("Bearer {token}"));
            }
            for (name, value) in &headers {
                builder = builder.header(*name, *value);
            }
            let request = builder
                .body(axum::body::Body::from(
                    "hostname
idor.example.net
",
                ))
                .expect("request");
            common::send(&self.c.app, request).await
        } else {
            self.c
                .call(&op.method, &uri, token, &headers, valid_body(op))
                .await
        };
        Reply {
            status,
            headers,
            body,
            took: started.elapsed(),
        }
    }

    /// Placeholder for the parameters other than the organization: a literal where the format matters, a random id
    /// elsewhere.
    fn random_params() -> impl Fn(&str) -> String {
        let table = param_table();
        move |name: &str| match table.get(name) {
            Some(Param::Literal(value)) => (*value).to_owned(),
            _ if name == "modelSha256" => "0".repeat(64),
            _ => ghost_id(),
        }
    }
}

/// A body that DESERIALIZES for each operation that has one (the extractor of the body runs before the handler, so
/// an empty object would answer `400` to everybody and the authorization of the handler would never be exercised).
/// The values are well-formed and mean nothing: the answer under test is the denial. Operations without a body
/// get none; an operation that is new and needs a body answers `400` to the alien, which the sweep reports as a
/// violation (add its body here).
fn valid_body(op: &Op) -> Value {
    if matches!(op.method.as_str(), "GET" | "DELETE") {
        return Value::Null;
    }
    let now = common::now() as i64;
    let path = op
        .path
        .strip_prefix("/organizations/{organizationId}")
        .unwrap_or(&op.path);
    match (op.method.as_str(), path) {
        ("POST", "/users") => {
            json!({"username": "idor-new-user", "display_name": "x", "password": "x", "totp_secret_base32": "x", "totp_code": "000000", "is_global_administrator": false})
        }
        ("POST", "/organizations") => json!({"name": "idor-new-organization"}),
        ("PATCH", "/password-check") => json!({"enabled": false}),
        ("POST", "/memberships") => json!({"username": "idor-nobody", "role": "reader"}),
        ("PATCH", "/memberships/{userId}") => json!({"role": "reader", "status": "active"}),
        ("POST", "/assets") => json!({"hostname": "idor.example.net"}),
        ("PATCH", "/assets/{assetId}") => json!({"display_name": "idor"}),
        ("POST", "/assets/import") => Value::String(
            "hostname
idor.example.net
"
            .to_owned(),
        ),
        ("POST", "/status-schedules") | ("PATCH", "/status-schedules/{scheduleId}") => json!({
            "agent_instance_id": "00".repeat(16), "asset_id": ghost_id(), "port": 22, "interval_seconds": 60,
            "next_due_at_unix_seconds": now + 60, "expires_at_unix_seconds": now + 3600, "timeout_millis": 1000
        }),
        ("POST", "/operator-grants") => json!({
            "user_id": ghost_id(), "capability": "collection.run", "scope": {"kind": "organization"},
            "valid_until_unix_seconds": now + 3600, "reason": "idor"
        }),
        ("PATCH", "/operator-grants/{grantId}") => json!({"reason": "idor"}),
        ("POST", "/sites") => json!({"name": "idor-site-new"}),
        ("PATCH", "/sites/{siteId}") => json!({"name": "idor-site-renamed"}),
        ("POST", "/credentials") => {
            json!({"name": "idor-credential", "type": "snmp_v2c", "secret": {"community": "idor-community"}})
        }
        ("PATCH", "/credentials/{credentialId}") => json!({"name": "idor"}),
        ("PUT", "/credentials/{credentialId}/secret") => {
            json!({"secret": {"community": "idor-rotated"}})
        }
        ("POST", "/assets/{assetId}/credentials") => {
            json!({"credential_id": ghost_id(), "priority": 1})
        }
        ("PATCH", "/assets/{assetId}/credentials/{credentialId}") => json!({"priority": 1}),
        ("POST", "/assets/{assetId}/host-keys") => {
            json!({"algorithm": "ssh-ed25519", "fingerprint": format!("SHA256:{}", "A".repeat(43))})
        }
        ("PATCH", "/assets/{assetId}/host-keys/{hostKeyId}") => json!({"state": "approved"}),
        ("PATCH", "/assets/{assetId}/snmp-engine") => json!({"action": "clear"}),
        ("PATCH", "/agents/{agentId}") => json!({"label": "idor"}),
        ("PUT", "/operator-grant-limits/{capability}") => json!({"max_seconds": 3600}),
        ("PUT", "/schedule-policy") => json!({"max_authorization_seconds": 86400}),
        _ => json!({}),
    }
}

fn org_operations() -> Vec<Op> {
    let mut ops: Vec<Op> = operations()
        .into_iter()
        .filter(|o| is_org_scoped(&o.path) || o.path == "/organizations/{organizationId}")
        .collect();
    ops.sort();
    ops
}

// ---------------------------------------------------------------------------------------------------------------------
// 1. Organization routes: 401 first, alien organization indistinguishable from a nonexistent one
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn every_organization_route_answers_401_first_and_an_alien_organization_exactly_like_a_missing_one()
 {
    let Some(s) = scene().await else { return };
    let ops = org_operations();
    assert!(ops.len() >= 200);
    let other = Scene::random_params();
    let mut violations = Vec::new();
    let mut totals: BTreeMap<&str, (Duration, Duration, usize)> = BTreeMap::new();
    let mut distinguishable_from_own = 0_usize;

    for op in &ops {
        let label = format!("{} {}", op.method, op.path);
        let ids = [
            (s.org_b.as_str(), "<ORG>"),
            (s.ghost.as_str(), "<ORG>"),
            (s.org_a.as_str(), "<ORG>"),
        ];

        // 401 comes before everything: no token, a malformed one, an unknown one, a revoked session.
        let uri_b = Scene::uri(op, &s.org_b, &other);
        let uri_ghost = Scene::uri(op, &s.ghost, &other);
        let revoked = {
            let (_, id) = s.c.user("idor-revoked", false).await;
            let token = s.c.session(&id).await;
            s.c.end_session(&token).await;
            token
        };
        let forged = "ab".repeat(32);
        for (what, token) in [
            ("no token", None),
            ("unknown token", Some(forged.as_str())),
            ("malformed token", Some("not-a-token")),
            ("revoked session", Some(revoked.as_str())),
        ] {
            let on_b = s.hit(op, &uri_b, token).await;
            let on_ghost = s.hit(op, &uri_ghost, token).await;
            if on_b.status != StatusCode::UNAUTHORIZED
                || on_ghost.status != StatusCode::UNAUTHORIZED
            {
                violations.push(format!(
                    "{label}: {what} answered {} (B) / {} (missing), not 401",
                    on_b.status, on_ghost.status
                ));
            } else if normalized(&on_b.body, &ids) != normalized(&on_ghost.body, &ids) {
                violations.push(format!(
                    "{label}: {what}: 401 bodies differ between B and a missing organization"
                ));
            }
        }

        // The callers that are not part of B.
        for (who, token) in s.actors() {
            let alien = s.hit(op, &uri_b, Some(token)).await;
            let ghost = s.hit(op, &uri_ghost, Some(token)).await;
            let entry = totals.entry(who).or_default();
            entry.0 += alien.took;
            entry.1 += ghost.took;
            entry.2 += 1;
            if let Some(leak) = existence_leak(&alien, &ghost, &ids) {
                violations.push(format!("{label} as {who}: {leak}"));
            }
        }

        // Harness control for the same operation: the administrator of A on A's own organization is not answered as
        // an alien (counted over the whole sweep below).
        let own = s
            .hit(op, &Scene::uri(op, &s.org_a, &other), Some(&s.admin_a))
            .await;
        let alien = s.hit(op, &uri_b, Some(&s.admin_a)).await;
        if own.status != alien.status
            || normalized(&own.body, &ids) != normalized(&alien.body, &ids)
        {
            distinguishable_from_own += 1;
        }
    }

    for (who, (alien, ghost, n)) in &totals {
        eprintln!(
            "[idor] time as {who}: alien {alien:?} vs nonexistent {ghost:?} over {n} requests"
        );
        if let Some(leak) = coarse_time_leak(*alien, *ghost, *n) {
            violations.push(format!("{who}: {leak}"));
        }
    }
    eprintln!(
        "[idor] organization operations swept: {} ({} distinguishable from the own-organization answer)",
        ops.len(),
        distinguishable_from_own
    );
    assert!(
        violations.is_empty(),
        "{} violation(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
    // Positive control of the sweep: the harness reaches organization authorization (own-organization answers differ
    // from the alien ones for most operations); if the tokens or ids were wrong, every answer would be the same 404.
    assert!(
        distinguishable_from_own * 2 > ops.len(),
        "only {distinguishable_from_own} of {} operations answer the member of A differently from an alien organization: the sweep may be testing nothing",
        ops.len()
    );
}

#[tokio::test]
async fn the_members_still_read_their_own_organization_and_an_alien_one_is_refused_for_the_same_route()
 {
    // Positive control with a real read: 200 for the owner of the organization and for the global administrator, an
    // identical 404 for everybody else.
    let Some(s) = scene().await else { return };
    let ids = [
        (s.org_b.as_str(), "<ORG>"),
        (s.ghost.as_str(), "<ORG>"),
        (s.org_a.as_str(), "<ORG>"),
    ];
    let list = |org: &str| format!("/api/v1/organizations/{org}/assets");
    assert_eq!(s.c.get(&list(&s.org_a), &s.admin_a).await.0, StatusCode::OK);
    assert_eq!(s.c.get(&list(&s.org_b), &s.admin_b).await.0, StatusCode::OK);
    assert_eq!(s.c.get(&list(&s.org_b), &s.global).await.0, StatusCode::OK);
    // The service token reads its own organization (so its 404 on B is the pin, not a broken token).
    assert_eq!(
        s.c.get(&list(&s.org_a), &s.service_a).await.0,
        StatusCode::OK
    );
    for (who, token) in s.actors() {
        let alien = s.c.get(&list(&s.org_b), token).await;
        let ghost = s.c.get(&list(&s.ghost), token).await;
        let a = Reply {
            status: alien.0,
            headers: alien.1,
            body: alien.2,
            took: Duration::ZERO,
        };
        let g = Reply {
            status: ghost.0,
            headers: ghost.1,
            body: ghost.2,
            took: Duration::ZERO,
        };
        assert_eq!(existence_leak(&a, &g, &ids), None, "{who}");
        assert_eq!(a.status, StatusCode::NOT_FOUND, "{who}: {}", a.body);
    }
    // The list of organizations of A's administrator names A and never B.
    let (status, _, body) = s.c.get("/api/v1/organizations", &s.admin_a).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = body.to_string();
    assert!(
        text.contains(&s.org_a) && !text.contains(&s.org_b),
        "{text}"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// 2. Object references: B's real rows through A's path
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn b_rows_named_through_the_path_of_a_answer_like_an_id_that_does_not_exist_and_stay_untouched()
 {
    let Some(s) = scene().await else { return };
    let table = param_table();
    let ops: Vec<Op> = org_operations()
        .into_iter()
        .filter(|o| {
            params(&o.path)
                .iter()
                .any(|p| table.get(p) == Some(&Param::Seeded))
        })
        .collect();
    assert!(
        ops.len() >= 20,
        "found only {} operations with a seeded id",
        ops.len()
    );
    let known: [(&str, &str); 5] = [
        (s.asset_b.as_str(), "<ID>"),
        (s.site_b.as_str(), "<ID>"),
        (s.user_b.as_str(), "<ID>"),
        (s.org_a.as_str(), "<ORG>"),
        (s.org_b.as_str(), "<ORG>"),
    ];
    let ghost_ids = ghost_id();
    let mut violations = Vec::new();
    for op in &ops {
        let label = format!("{} {}", op.method, op.path);
        let real = |name: &str| match name {
            "assetId" => s.asset_b.clone(),
            "siteId" => s.site_b.clone(),
            "userId" => s.user_b.clone(),
            other => Scene::random_params()(other),
        };
        let fake = |name: &str| match name {
            "assetId" | "siteId" | "userId" => ghost_ids.clone(),
            other => Scene::random_params()(other),
        };
        let with_real = s
            .hit(op, &Scene::uri(op, &s.org_a, &real), Some(&s.admin_a))
            .await;
        let with_fake = s
            .hit(op, &Scene::uri(op, &s.org_a, &fake), Some(&s.admin_a))
            .await;
        let mut ids = known.to_vec();
        ids.push((ghost_ids.as_str(), "<ID>"));
        if with_real.status != with_fake.status
            || normalized(&with_real.body, &ids) != normalized(&with_fake.body, &ids)
        {
            violations.push(format!("{label}: a row of B through A's path answers {} {} but an unknown id answers {} {}", with_real.status, with_real.body, with_fake.status, with_fake.body));
        }
        if with_real.status.is_success() {
            violations.push(format!(
                "{label}: a row of B through A's path SUCCEEDED ({})",
                with_real.status
            ));
        }
    }
    // B's rows are still there and still B's.
    let sites: i64 =
        s.c.count(
            "SELECT count(*) FROM tarantula.sites WHERE id=$1 AND organization_id=$2",
            &[&s.site_b, &s.org_b],
        )
        .await;
    let assets: i64 = s.c.count("SELECT count(*) FROM tarantula.assets WHERE id=$1 AND organization_id=$2 AND deleted_at IS NULL", &[&s.asset_b, &s.org_b]).await;
    assert_eq!((sites, assets), (1, 1), "B's rows changed during the sweep");
    assert!(
        violations.is_empty(),
        "{} violation(s):\n{}",
        violations.len(),
        violations.join("\n")
    );

    // Positive control: the same GETs with the ids that DO belong to the path's organization answer 200, so the
    // comparison above is between a real lookup and a miss, not between two validation errors.
    let uri = |org: &str, tail: &str| format!("/api/v1/organizations/{org}/{tail}");
    assert_eq!(
        s.c.get(&uri(&s.org_a, &format!("assets/{}", s.asset_a)), &s.admin_a)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        s.c.get(&uri(&s.org_b, &format!("assets/{}", s.asset_b)), &s.admin_b)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        s.c.get(&uri(&s.org_a, &format!("assets/{}", s.asset_b)), &s.admin_a)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.c.get(&uri(&s.org_a, &format!("sites/{}", s.site_b)), &s.admin_a)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// 3. Operations outside the organization
// ---------------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn installation_administration_is_closed_to_members_and_does_not_say_whether_an_object_of_b_exists()
 {
    let Some(s) = scene().await else { return };
    let table = global_table();
    let other = |name: &str| match name {
        "userId" => s.user_b.clone(),
        "destinationId" => ghost_id(),
        "sessionId" => s.session_b.clone(),
        _ => ghost_id(),
    };
    let ghosted = |_: &str| ghost_id();
    let mut violations = Vec::new();
    let mut swept = 0;
    for ((method, path), kind) in &table {
        if *kind != Global::InstallationAdmin {
            continue;
        }
        let op = Op {
            method: (*method).to_owned(),
            path: (*path).to_owned(),
        };
        let uri_real = format!(
            "/api/v1{}",
            params(path).iter().fold((*path).to_owned(), |u, n| u
                .replace(&format!("{{{n}}}"), &other(n)))
        );
        let uri_fake = format!(
            "/api/v1{}",
            params(path).iter().fold((*path).to_owned(), |u, n| u
                .replace(&format!("{{{n}}}"), &ghosted(n)))
        );
        // 401 first.
        let anon = s.hit(&op, &uri_real, None).await;
        if anon.status != StatusCode::UNAUTHORIZED {
            violations.push(format!(
                "{method} {path}: no token answered {}",
                anon.status
            ));
        }
        for (who, token) in s.actors() {
            let real = s.hit(&op, &uri_real, Some(token)).await;
            let fake = s.hit(&op, &uri_fake, Some(token)).await;
            if !matches!(real.status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND) {
                violations.push(format!(
                    "{method} {path} as {who}: answered {} {}",
                    real.status, real.body
                ));
            } else if real.status != fake.status || real.body["code"] != fake.body["code"] {
                violations.push(format!(
                    "{method} {path} as {who}: object of B {} {} vs unknown {} {}",
                    real.status, real.body, fake.status, fake.body
                ));
            }
        }
        // Positive control of the same operation: the global administrator is NOT denied (any answer but 401/403/404
        // from authorization; a missing body or object may still say 400/404/409, so only 401/403 are accused).
        let allowed = s.hit(&op, &uri_real, Some(&s.global)).await;
        if matches!(
            allowed.status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) {
            violations.push(format!(
                "{method} {path}: even the global administrator is denied ({}): {}",
                allowed.status, allowed.body
            ));
        }
        swept += 1;
    }
    eprintln!("[idor] global-only operations swept: {swept}");
    assert!(swept >= 20);
    assert!(
        violations.is_empty(),
        "{} violation(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

#[tokio::test]
async fn another_persons_session_id_is_an_unknown_id_and_the_session_stays_alive() {
    let Some(s) = scene().await else { return };
    // `DELETE /auth/sessions/{sessionId}` with B's session id, with the token of A: unknown id, nothing revoked.
    let probe = |id: &str| format!("/api/v1/auth/sessions/{id}");
    let foreign =
        s.c.call(
            "DELETE",
            &probe(&s.session_b),
            Some(&s.admin_a),
            &[("Idempotency-Key", &key("idor"))],
            Value::Null,
        )
        .await;
    let unknown =
        s.c.call(
            "DELETE",
            &probe(&ghost_id()),
            Some(&s.admin_a),
            &[("Idempotency-Key", &key("idor"))],
            Value::Null,
        )
        .await;
    assert_eq!(foreign.0, unknown.0, "{} vs {}", foreign.2, unknown.2);
    assert_eq!(foreign.2["code"], unknown.2["code"]);
    assert!(
        matches!(foreign.0, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN),
        "{}",
        foreign.2
    );
    assert_eq!(
        s.c.get("/api/v1/auth/me", &s.admin_b).await.0,
        StatusCode::OK,
        "B's session was revoked by A"
    );
    // The same through the administrative route by a non-administrator of the installation.
    let via_user =
        s.c.call(
            "DELETE",
            &format!("/api/v1/users/{}/sessions/{}", s.user_b, s.session_b),
            Some(&s.admin_a),
            &[("Idempotency-Key", &key("idor"))],
            Value::Null,
        )
        .await;
    assert!(
        matches!(via_user.0, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN),
        "{}",
        via_user.2
    );
    assert_eq!(
        s.c.get("/api/v1/auth/me", &s.admin_b).await.0,
        StatusCode::OK,
        "B's session was revoked by A (administrative route)"
    );
    // Positive control: the owner of the session revokes it (so the probe above can in fact revoke when allowed).
    let own =
        s.c.call(
            "DELETE",
            &probe(&s.session_b),
            Some(&s.admin_b),
            &[("Idempotency-Key", &key("idor"))],
            Value::Null,
        )
        .await;
    assert!(own.0.is_success(), "{} {}", own.0, own.2);
    assert_eq!(
        s.c.get("/api/v1/auth/me", &s.admin_b).await.0,
        StatusCode::UNAUTHORIZED
    );
}

/// FINDING F1 of 07-T11 (low, fixed by SECFIX): the body of the request used to be validated BEFORE the caller was
/// authorized, so an empty or invalid body on an organization route answered `400` to anybody with a session, member
/// or not (LICOES-REVISAO #1: 401, then 404/403, and only then 400). It was not an existence oracle (`400` for an
/// alien and for a missing organization alike), which is why the main sweep sends well-formed bodies. The denial is
/// `404` for the rule-driven routes and `403` for the member-management routes (their documented answer to anybody
/// who is not an administrator of the organization); what is never accepted is `400`. The positive control: the same
/// kind of body from an administrator of the organization still reaches the validation (`400`).
#[tokio::test]
async fn an_empty_body_on_an_alien_organization_is_denied_not_a_400() {
    let Some(s) = scene().await else { return };
    let mut wrong = Vec::new();
    for op in org_operations() {
        if valid_body(&op) == json!({}) || matches!(op.method.as_str(), "GET" | "DELETE") {
            continue;
        }
        let uri = Scene::uri(&op, &s.org_b, &Scene::random_params());
        let (status, _, _) =
            s.c.call(
                &op.method,
                &uri,
                Some(&s.nobody),
                &[("If-Match", "\"1\""), ("Idempotency-Key", &key("f1"))],
                json!({}),
            )
            .await;
        if !matches!(status, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN) {
            wrong.push(format!("{} {} -> {status}", op.method, op.path));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} operations answer an empty body before authorizing:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    // Positive control: authorization first does not mean no validation; the administrator of A gets the 400.
    let (status, _, _) =
        s.c.call(
            "POST",
            &format!("/api/v1/organizations/{}/sites", s.org_a),
            Some(&s.admin_a),
            &[("Idempotency-Key", &key("f1-control"))],
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

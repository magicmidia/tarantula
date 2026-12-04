//! 06-T2: service accounts and their tokens, through the real application against the real database
//! (`TARANTULA_TEST_REQUIRE_DB=1`). Every refusal has its positive control in the same scene (the same request that is
//! allowed one step earlier or later), so a test that passes by a mistake of assembly cannot pass here.
//!
//! What the suite proves, with the index of `docs/arquitetura/ond06/06-T2-contas-de-servico.md`:
//! 1 the value of a token is shown once and only its hash is kept; 2 scope within role within owner, the owner that stops
//! administering makes the account dormant; 3 expiry and revocation; 4 IDOR; 5 the routes closed to a token and the
//! power of one that is open; 6 equipment needs the grant of the OWNER; 7 limits and rate; 8 the audit trail;
//! 9 the database, as the runtime and as the owner of the schema; the four mechanisms that close a token each have a test
//! that fails when only that one is broken.

mod collection_support;
mod common;
mod org_fixture;

use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::{Router, http::StatusCode, response::IntoResponse};
use org_fixture::{Env, Person, call_on, key};
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use sqlx::Row;
use tarantula_server::{
    authorization::{AssetFacts, Capability, OrganizationRole, Subject, Target, require},
    http::AppState,
    service_accounts::{ServiceContext, ServiceLimiter, ServiceLimits},
};

type Reply = (StatusCode, axum::http::HeaderMap, Value);

/// Every scene opens a pool of its own (ten connections for fixtures, two for the application): with all the tests of this
/// file at once the server of the suite runs out of connections and answers 503 to a perfectly good request. Three at a time.
static SLOTS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();

/// The scans read every table of the schema while one of them plants a probe table: one at a time.
static SCAN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Scene {
    _slot: tokio::sync::OwnedSemaphorePermit,
    env: Env,
    org: String,
    other_org: String,
    /// An administrator of the organization: the OWNER of the accounts.
    owner: Person,
    /// Another administrator (signs the grants of the owner, adopts accounts).
    admin: Person,
    operator: Person,
    reader: Person,
    /// An administrator of the OTHER organization.
    stranger: Person,
}

/// The generated tests make hundreds of requests with one token: the limits of the suite are far above them (the
/// rate tests build their own application with the real numbers and a clock they move by hand).
fn roomy() -> ServiceLimiter {
    ServiceLimiter::new(ServiceLimits {
        per_minute: 600_000,
        burst: 100_000,
        unknown_per_minute: 600_000,
        max_entries: 1_000,
    })
}

async fn scene() -> Option<Scene> {
    let slot = SLOTS
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(3)))
        .clone()
        .acquire_owned()
        .await
        .expect("slot");
    let mut env = Env::new().await?;
    env.app = common::app_with_state(env.db.runtime.clone(), |state| {
        state.with_service_limiter(roomy())
    });
    let org = env.org("svc-a").await;
    let other_org = env.org("svc-b").await;
    let owner = env
        .person("svc-owner", Some((&org, "organization_administrator")))
        .await;
    let admin = env
        .person("svc-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("svc-operator", Some((&org, "operator"))).await;
    let reader = env.person("svc-reader", Some((&org, "reader"))).await;
    let stranger = env
        .person(
            "svc-stranger",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    Some(Scene {
        _slot: slot,
        env,
        org,
        other_org,
        owner,
        admin,
        operator,
        reader,
        stranger,
    })
}

fn raw_of(token: &str) -> &str {
    token
        .strip_prefix("tsa_")
        .expect("a service token starts with tsa_")
}

impl Scene {
    fn uri(&self, tail: &str) -> String {
        format!("/api/v1/organizations/{}{tail}", self.org)
    }

    async fn call(
        &self,
        who: &Person,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Value,
    ) -> Reply {
        call_on(&self.env.app, method, uri, Some(&who.token), headers, body).await
    }

    async fn call_with_token(&self, token: &str, method: &str, uri: &str, body: Value) -> Reply {
        let headers = [("Idempotency-Key", key())];
        let headers: Vec<(&str, &str)> = if method == "GET" || method == "DELETE" {
            vec![]
        } else {
            vec![(headers[0].0, headers[0].1.as_str())]
        };
        call_on(&self.env.app, method, uri, Some(token), &headers, body).await
    }

    async fn create_account_as(
        &self,
        who: &Person,
        name: &str,
        role: &str,
        scopes: &[&str],
    ) -> Reply {
        self.call(
            who,
            "POST",
            &self.uri("/service-accounts"),
            &[("Idempotency-Key", &key())],
            json!({"name": name, "role": role, "scopes": scopes}),
        )
        .await
    }

    /// An account of the owner; asserts it was created.
    async fn account(&self, name: &str, role: &str, scopes: &[&str]) -> String {
        let (status, _, body) = self
            .create_account_as(&self.owner, name, role, scopes)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["id"].as_str().expect("id").to_owned()
    }

    /// The code of the person for this step, with the anti-replay mark of the fixture rolled back (a suite issues many
    /// tokens in a few seconds; the lock on wrong codes is what the dedicated tests look at).
    async fn code_for(&self, who: &Person) -> String {
        let mut tx = self.env.owner().await;
        sqlx::query("UPDATE tarantula.users SET last_totp_step=0 WHERE id=$1")
            .bind(&who.id)
            .execute(&mut *tx)
            .await
            .expect("rewind the totp step");
        tx.commit().await.expect("commit");
        common::totp_code(&who.username, common::now())
    }

    async fn issue_as(&self, who: &Person, account: &str, extra: Value) -> Reply {
        let mut body = json!({"totp_code": self.code_for(who).await});
        if let (Some(target), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
            target.extend(extra.clone());
        }
        self.call(
            who,
            "POST",
            &self.uri(&format!("/service-accounts/{account}/tokens")),
            &[("Idempotency-Key", &key())],
            body,
        )
        .await
    }

    /// A token of the account issued by the owner; asserts it was issued.
    async fn token(&self, account: &str) -> String {
        let (status, _, body) = self.issue_as(&self.owner, account, json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["token"]
            .as_str()
            .expect("the value is in the 201")
            .to_owned()
    }

    /// A reader token over `asset.read` and `site.read`, ready to use.
    async fn reader_token(&self) -> String {
        let account = self
            .account(
                &format!("reader-{}", common::random_hex()),
                "reader",
                &["asset.read", "site.read"],
            )
            .await;
        self.token(&account).await
    }

    async fn grant_owner(&self, capability: &str, seconds: i64) {
        let mut tx = self.env.owner_as(&self.admin.id).await;
        sqlx::query("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,$3,'organization',clock_timestamp()-interval '1 minute',clock_timestamp()+make_interval(secs=>$4::double precision),'service suite',$5)")
            .bind(&self.org)
            .bind(&self.owner.id)
            .bind(capability)
            .bind(seconds as f64)
            .bind(&self.admin.id)
            .execute(&mut *tx)
            .await
            .expect("grant of the owner");
        tx.commit().await.expect("commit grant");
    }

    async fn text_of_all_tables_contains(&self, needle: &str) -> Vec<String> {
        let _one_at_a_time = SCAN.lock().await;
        self.scan(needle).await
    }

    async fn scan(&self, needle: &str) -> Vec<String> {
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='tarantula' AND c.relkind IN ('r','p') ORDER BY 1",
        )
        .fetch_all(&self.env.db.migration)
        .await
        .expect("tables");
        let mut found = Vec::new();
        for table in tables {
            let mut tx = self.env.owner().await;
            let sql = format!("SELECT count(*) FROM tarantula.\"{table}\" t WHERE t::text LIKE $1");
            let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .bind(format!("%{needle}%"))
                .fetch_one(&mut *tx)
                .await
                .expect("scan");
            if count > 0 {
                found.push(table);
            }
        }
        found
    }

    async fn count(&self, sql: &'static str, binds: &[&str]) -> i64 {
        org_fixture::count(&self.env.db.migration, sql, binds).await
    }

    /// `authorization::require` for the OWNER (a token acts as them), in the organization asked, with the service
    /// context given or none; the status of the refusal, or `Ok`.
    async fn decide(
        &self,
        service: Option<ServiceContext>,
        capability: Capability,
        org: &str,
        asset: Option<&AssetFacts>,
        at: i64,
    ) -> Result<(), StatusCode> {
        let mut tx = self.env.runtime_tx(&self.owner, false, org).await;
        let subject = Subject {
            user_id: self.owner.id.clone(),
            global: false,
            service,
        };
        let target = match asset {
            Some(asset) => Target::Asset {
                organization_id: org,
                asset,
            },
            None => Target::Organization(org),
        };
        require(&mut tx, &subject, capability, &target, at)
            .await
            .map(|_| ())
            .map_err(|problem| problem.into_response().status())
    }
}

fn code_of(body: &Value) -> &str {
    body["code"].as_str().unwrap_or("")
}

// ---- 1. shown once, only the hash at rest --------------------------------------------------------------------------

#[tokio::test]
async fn a_token_is_shown_once_and_only_its_hash_is_kept() {
    let Some(s) = scene().await else { return };
    let account = s.account("shown-once", "reader", &["asset.read"]).await;
    let issue_key = key();
    let body = json!({"totp_code": s.code_for(&s.owner).await, "label": "ci"});
    let uri = s.uri(&format!("/service-accounts/{account}/tokens"));
    let (status, headers, issued) = s
        .call(
            &s.owner,
            "POST",
            &uri,
            &[("Idempotency-Key", &issue_key)],
            body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    assert_eq!(headers["cache-control"], "no-store");
    let token = issued["token"].as_str().expect("the value").to_owned();
    assert_eq!(token.len(), 68);
    assert!(token.starts_with("tsa_") && raw_of(&token).bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(issued["hint"], json!(&token[64..]));
    assert_eq!(issued["state"], "active");

    // The same key and body: 200, no value, no second token.
    let (status, _, replay) = s
        .call(
            &s.owner,
            "POST",
            &uri,
            &[("Idempotency-Key", &issue_key)],
            body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert!(replay["token"].is_null(), "{replay}");
    assert_eq!(replay["id"], issued["id"]);
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.service_account_tokens WHERE service_account_id=$1",
            &[&account]
        )
        .await,
        1
    );
    // The same key with ANOTHER body is a conflict, not a second issue.
    let (status, _, _) = s
        .call(
            &s.owner,
            "POST",
            &uri,
            &[("Idempotency-Key", &issue_key)],
            json!({"totp_code": "123456", "label": "other"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // At rest: the SHA-256 of the bytes and the hint, nothing else.
    let raw: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&raw_of(&token)[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    let expected = digest(&SHA256, &raw);
    let (stored, hint): (Vec<u8>, String) =
        sqlx::query_as("SELECT token_hash,hint FROM tarantula.service_account_tokens WHERE id=$1")
            .bind(issued["id"].as_str().unwrap())
            .fetch_one(&mut *s.env.owner().await)
            .await
            .expect("token row");
    assert_eq!(stored, expected.as_ref());
    assert_eq!(hint, &token[64..]);

    // Ordinary use of the API shows it nowhere: lists, reads, the audit trail of the organization.
    let mut seen = Vec::new();
    for tail in [
        "/service-accounts".to_owned(),
        format!("/service-accounts/{account}"),
        format!("/service-accounts/{account}/tokens"),
        "/audit-events?limit=100".to_owned(),
    ] {
        let (status, _, body) = s
            .call(&s.owner, "GET", &s.uri(&tail), &[], Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK, "{tail}: {body}");
        seen.push(body.to_string());
    }
    let (_, _, whoami) = s
        .call_with_token(&token, "GET", "/api/v1/auth/service-token", Value::Null)
        .await;
    seen.push(whoami.to_string());
    for text in &seen {
        assert!(
            !text.contains(raw_of(&token)),
            "the value leaked into a response: {text}"
        );
    }
    // ... and no table keeps it: the scan reads every table of the schema.
    let leaked = s.text_of_all_tables_contains(raw_of(&token)).await;
    assert!(leaked.is_empty(), "the value of the token is in {leaked:?}");
    // Controle positivo: the scan DOES find a value planted in a table (and the hash where it belongs).
    let planted = {
        let _one_at_a_time = SCAN.lock().await;
        sqlx::query("CREATE TABLE tarantula.svc_scan_probe (note text)")
            .execute(&s.env.db.migration)
            .await
            .expect("probe table");
        sqlx::query("INSERT INTO tarantula.svc_scan_probe VALUES ($1)")
            .bind(&token)
            .execute(&s.env.db.migration)
            .await
            .expect("plant");
        let planted = s.scan(raw_of(&token)).await;
        sqlx::query("DROP TABLE tarantula.svc_scan_probe")
            .execute(&s.env.db.migration)
            .await
            .expect("drop probe");
        planted
    };
    assert_eq!(planted, vec!["svc_scan_probe".to_owned()]);
    let hash_hex: String = expected
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        s.text_of_all_tables_contains(&hash_hex).await,
        vec!["service_account_tokens".to_owned()]
    );
}

/// DEC-139 (07-T19): a token is a long-lived credential, so issuing one is proved by the TOTP of the person and by nothing
/// else. An owner whose second factor is OFF gets `403 mfa_required` (not a code the stored, inert secret would produce, and
/// not a password), and nothing is issued; with the factor back ON the same request issues (positive control).
#[tokio::test]
async fn an_owner_whose_second_factor_is_off_cannot_issue_a_token() {
    let Some(s) = scene().await else { return };
    let account = s.account("mfa-off", "reader", &["asset.read"]).await;
    let uri = s.uri(&format!("/service-accounts/{account}/tokens"));
    let set_factor = |on: bool| {
        let (env, owner) = (&s.env, s.owner.id.clone());
        async move {
            let mut tx = env.owner().await;
            sqlx::query("UPDATE tarantula.users SET mfa_enabled=$2 WHERE id=$1")
                .bind(owner)
                .bind(on)
                .execute(&mut *tx)
                .await
                .expect("flip the factor");
            tx.commit().await.expect("commit");
        }
    };
    set_factor(false).await;
    let valid_code = s.code_for(&s.owner).await;
    for code in [valid_code, "000000".to_owned()] {
        let (status, _, body) = s
            .call(
                &s.owner,
                "POST",
                &uri,
                &[("Idempotency-Key", &key())],
                json!({"totp_code": code}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(code_of(&body), "mfa_required");
    }
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.service_account_tokens WHERE service_account_id=$1",
            &[&account]
        )
        .await,
        0
    );
    set_factor(true).await;
    let (status, _, body) = s
        .call(
            &s.owner,
            "POST",
            &uri,
            &[("Idempotency-Key", &key())],
            json!({"totp_code": s.code_for(&s.owner).await}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn issuing_and_adopting_need_a_human_totp_and_the_lock_has_a_positive_control() {
    let Some(s) = scene().await else { return };
    let account = s.account("totp", "reader", &["asset.read"]).await;
    let uri = s.uri(&format!("/service-accounts/{account}/tokens"));
    // A wrong code is 403 and issues nothing.
    let (status, _, body) = s
        .call(
            &s.owner,
            "POST",
            &uri,
            &[("Idempotency-Key", &key())],
            json!({"totp_code": "000000"}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(code_of(&body), "reauthentication_failed");
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.service_account_tokens WHERE service_account_id=$1",
            &[&account]
        )
        .await,
        0
    );
    // A malformed one is 400; a missing one is 400.
    let (status, _, _) = s
        .call(
            &s.owner,
            "POST",
            &uri,
            &[("Idempotency-Key", &key())],
            json!({"totp_code": "12ab56"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = s
        .call(
            &s.owner,
            "POST",
            &uri,
            &[("Idempotency-Key", &key())],
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Five wrong codes lock the person; the right one is refused while locked and accepted again after the lock ends.
    for _ in 0..4 {
        let (status, _, _) = s
            .call(
                &s.owner,
                "POST",
                &uri,
                &[("Idempotency-Key", &key())],
                json!({"totp_code": "000000"}),
            )
            .await;
        assert!(
            matches!(
                status,
                StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
            ),
            "{status}"
        );
    }
    let (status, headers, body) = s.issue_as(&s.owner, &account, json!({})).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(code_of(&body), "reauthentication_locked");
    assert!(headers.contains_key("retry-after"));
    // The lock ends (its row is only visible in the context of the person and the organization).
    let mut tx = s.env.owner_as(&s.owner.id).await;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .expect("context");
    let unlocked = sqlx::query("UPDATE tarantula.reauth_throttles SET locked_until=NULL,failures=0 WHERE user_id=$1 AND organization_id=$2")
        .bind(&s.owner.id)
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .expect("end of the lock");
    assert_eq!(unlocked.rows_affected(), 1);
    tx.commit().await.expect("commit");
    let (status, _, body) = s.issue_as(&s.owner, &account, json!({})).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "after the lock the right code is accepted: {body}"
    );
    // The code of a person is one use: the same code again is refused (the anti-replay mark is not rewound here).
    let code = common::totp_code(&s.owner.username, common::now());
    let (status, _, _) = s
        .call(
            &s.owner,
            "POST",
            &uri,
            &[("Idempotency-Key", &key())],
            json!({"totp_code": code}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

// ---- 2. scope within role within owner ---------------------------------------------------------------------------

#[tokio::test]
async fn a_scope_is_within_the_role_and_within_what_the_owner_can_do() {
    let Some(s) = scene().await else { return };
    // Refusals, each with its sibling that is accepted right after.
    let refused: [(&str, &[&str], StatusCode, &str); 8] = [
        (
            "reader",
            &["asset.create"],
            StatusCode::UNPROCESSABLE_ENTITY,
            "scope_exceeds_role",
        ),
        (
            "operator",
            &["asset.delete"],
            StatusCode::UNPROCESSABLE_ENTITY,
            "scope_exceeds_role",
        ),
        (
            "operator",
            &["notification.read"],
            StatusCode::UNPROCESSABLE_ENTITY,
            "scope_exceeds_role",
        ),
        (
            "operator",
            &["terminal.open"],
            StatusCode::UNPROCESSABLE_ENTITY,
            "scope_exceeds_role",
        ),
        (
            "operator",
            &["service_account.manage"],
            StatusCode::UNPROCESSABLE_ENTITY,
            "scope_exceeds_role",
        ),
        (
            "operator",
            &["asset.read", "asset.read"],
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            "operator",
            &["not.a.capability"],
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            "administrator",
            &["asset.read"],
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
    ];
    for (index, (role, scopes, status, code)) in refused.iter().enumerate() {
        let (got, _, body) = s
            .create_account_as(&s.owner, &format!("refused-{index}"), role, scopes)
            .await;
        assert_eq!(got, *status, "{role} {scopes:?}: {body}");
        assert_eq!(code_of(&body), *code, "{role} {scopes:?}");
    }
    let (status, _, _) = s.create_account_as(&s.owner, "empty", "reader", &[]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let too_many: Vec<String> = (0..41).map(|i| format!("scope.{i}")).collect();
    let refs: Vec<&str> = too_many.iter().map(String::as_str).collect();
    let (status, _, _) = s
        .create_account_as(&s.owner, "too-many", "operator", &refs)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Controle positivo: valid scopes of the same roles are accepted.
    s.account("ok-reader", "reader", &["asset.read", "change.read"])
        .await;
    s.account(
        "ok-operator",
        "operator",
        &[
            "asset.read",
            "asset.create",
            "asset.update",
            "alert.acknowledge",
            "agent_log.read",
        ],
    )
    .await;

    // A scope that depends on a grant needs the creator to hold one now.
    for capability in ["collection.run", "change.apply"] {
        let (status, _, body) = s
            .create_account_as(
                &s.owner,
                &format!("grant-{capability}"),
                "operator",
                &[capability],
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(code_of(&body), "scope_exceeds_owner");
        s.grant_owner(capability, 3600).await;
        let (status, _, body) = s
            .create_account_as(
                &s.owner,
                &format!("grant-ok-{capability}"),
                "operator",
                &[capability],
            )
            .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "with the grant of the owner: {body}"
        );
    }
    // Operators, readers, the stranger and a missing session cannot create (the controle: the owner did).
    for who in [&s.operator, &s.reader] {
        let (status, _, _) = s
            .create_account_as(who, "nope", "reader", &["asset.read"])
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _, _) = s
        .create_account_as(&s.stranger, "nope", "reader", &["asset.read"])
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The name is unique among the active accounts of the organization, ignoring case.
    s.account("Unique-Name", "reader", &["asset.read"]).await;
    let (status, _, body) = s
        .create_account_as(&s.owner, "unique-NAME", "reader", &["asset.read"])
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(code_of(&body), "service_account_name_exists");
}

#[tokio::test]
async fn scopes_only_shrink_and_the_two_layers_say_so() {
    let Some(s) = scene().await else { return };
    let account = s
        .account(
            "narrow",
            "operator",
            &["asset.read", "site.read", "asset.create"],
        )
        .await;
    let uri = s.uri(&format!("/service-accounts/{account}"));
    let patch = |revision: i64, body: Value| {
        let s = &s;
        let uri = uri.clone();
        async move {
            s.call(
                &s.owner,
                "PATCH",
                &uri,
                &[
                    ("Idempotency-Key", &key()),
                    ("If-Match", &format!("\"{revision}\"")),
                ],
                body,
            )
            .await
        }
    };
    // Widening is refused, with its sibling that narrows.
    let (status, _, body) = patch(
        1,
        json!({"scopes": ["asset.read", "site.read", "asset.create", "asset.update"]}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(code_of(&body), "scope_not_narrower");
    let (status, _, body) = patch(
        1,
        json!({"scopes": ["asset.read", "asset.create"], "description": "less"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revision"], 2);
    assert_eq!(body["scopes"], json!(["asset.create", "asset.read"]));
    // A token of the account sees the narrowing on its next request.
    let token = s.token(&account).await;
    let (status, _, _) = s
        .call_with_token(&token, "GET", &s.uri("/sites"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "site.read left the scopes");
    let (status, _, _) = s
        .call_with_token(&token, "GET", &s.uri("/assets"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    // The role never changes, the revision rules hold.
    let (status, _, _) = patch(2, json!({"role": "reader"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = patch(1, json!({"description": "stale"})).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, _, _) = s
        .call(
            &s.owner,
            "PATCH",
            &uri,
            &[("Idempotency-Key", &key())],
            json!({"description": "x"}),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);

    // The database repeats the rule (the trigger), for the owner of the schema as well.
    let mut tx = s.env.owner().await;
    let widened = sqlx::query("UPDATE tarantula.service_accounts SET scopes=ARRAY['asset.read','site.read','asset.create'] WHERE id=$1")
        .bind(&account)
        .execute(&mut *tx)
        .await;
    assert!(
        widened.is_err(),
        "the trigger must refuse to widen the scopes"
    );
    drop(tx);
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.service_accounts SET scopes=ARRAY['asset.read'] WHERE id=$1")
        .bind(&account)
        .execute(&mut *tx)
        .await
        .expect("a shrink is accepted by the trigger");
    tx.commit().await.expect("commit");
}

#[tokio::test]
async fn an_owner_that_stops_administering_makes_every_token_answer_401_and_returns_when_they_do() {
    let Some(s) = scene().await else { return };
    let account = s.account("dormant", "reader", &["asset.read"]).await;
    let token = s.token(&account).await;
    let assets = s.uri("/assets");
    let ok = |token: String| {
        let s = &s;
        let assets = assets.clone();
        async move {
            s.call_with_token(&token, "GET", &assets, Value::Null)
                .await
                .0
        }
    };
    assert_eq!(ok(token.clone()).await, StatusCode::OK);

    // Lowered to operator: dormant; back to administrator: valid again (the state is computed, never stored).
    s.env
        .change_link(&s.owner.id, &s.org, "operator", "active")
        .await;
    assert_eq!(ok(token.clone()).await, StatusCode::UNAUTHORIZED);
    let (_, _, listed) = s
        .call(
            &s.admin,
            "GET",
            &s.uri("/service-accounts"),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(listed["data"][0]["state"], "dormant", "{listed}");
    s.env
        .change_link(&s.owner.id, &s.org, "organization_administrator", "active")
        .await;
    assert_eq!(ok(token.clone()).await, StatusCode::OK);

    // Suspended user, then restored: the token of a COMPROMISED account never comes back (a new one is issued).
    s.env.set_user_status(&s.owner.id, "suspended").await;
    assert_eq!(ok(token.clone()).await, StatusCode::UNAUTHORIZED);
    s.env.set_user_status(&s.owner.id, "active").await;
    assert_eq!(
        ok(token.clone()).await,
        StatusCode::UNAUTHORIZED,
        "reactivating the person does not revive the token"
    );
    let fresh = s.token(&account).await;
    assert_eq!(ok(fresh.clone()).await, StatusCode::OK, "a new token works");

    // Vinculo revoked, then back: the same, for the tokens of that organization.
    s.env
        .change_link(&s.owner.id, &s.org, "organization_administrator", "revoked")
        .await;
    assert_eq!(ok(fresh.clone()).await, StatusCode::UNAUTHORIZED);
    s.env
        .change_link(&s.owner.id, &s.org, "organization_administrator", "active")
        .await;
    assert_eq!(
        ok(fresh.clone()).await,
        StatusCode::UNAUTHORIZED,
        "reactivating the vinculo does not revive the token"
    );
    let token = s.token(&account).await;
    assert_eq!(ok(token.clone()).await, StatusCode::OK);
    let causes: Vec<String> = sqlx::query_scalar("SELECT revoked_cause FROM tarantula.service_account_tokens WHERE service_account_id=$1 AND revoked_cause IS NOT NULL ORDER BY created_at")
        .bind(&account)
        .fetch_all(&s.env.db.migration)
        .await
        .expect("causes");
    assert_eq!(causes[..2], ["owner_suspended", "membership_revoked"]);
    // The refusal is the very same 401 of a token that never existed (no oracle).
    s.env
        .change_link(&s.owner.id, &s.org, "operator", "active")
        .await;
    let dormant = s.call_with_token(&token, "GET", &assets, Value::Null).await;
    let invented = format!("tsa_{}", "ab".repeat(32));
    let unknown = s
        .call_with_token(&invented, "GET", &assets, Value::Null)
        .await;
    assert_eq!(
        (dormant.0, dormant.2.clone()),
        (unknown.0, unknown.2.clone())
    );
}

// ---- 3. expiry and revocation -------------------------------------------------------------------------------------

#[tokio::test]
async fn validity_is_bounded_and_judged_by_the_clock_of_the_database() {
    let Some(s) = scene().await else { return };
    // The bounds: 3600 to 7776000 seconds, default 30 days.
    let account = s.account("validity", "reader", &["asset.read"]).await;
    for refused in [0_i64, 3_599, 7_776_001, -5] {
        let (status, _, body) = s
            .issue_as(&s.owner, &account, json!({"expires_in_seconds": refused}))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}: {body}");
    }
    let (status, _, body) = s
        .issue_as(&s.owner, &account, json!({"expires_in_seconds": 3_600}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, _, body) = s
        .issue_as(&s.owner, &account, json!({"expires_in_seconds": 7_776_000}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let long = body["expires_at_unix_seconds"].as_i64().unwrap()
        - body["created_at_unix_seconds"].as_i64().unwrap();
    assert!((7_775_999..=7_776_001).contains(&long), "{long}");
    let second = s
        .account("default-validity", "reader", &["asset.read"])
        .await;
    let (_, _, body) = s.issue_as(&s.owner, &second, json!({})).await;
    let default = body["expires_at_unix_seconds"].as_i64().unwrap()
        - body["created_at_unix_seconds"].as_i64().unwrap();
    assert!((2_591_999..=2_592_001).contains(&default), "{default}");

    // A token whose end is two seconds away: valid now, 401 once the instant of the database passes it, whatever the
    // clock of the caller says (the clock of the application only moves grant windows).
    let account = s.account("boundary", "reader", &["asset.read"]).await;
    let token = {
        let mut tx = s.env.owner().await;
        let raw = org_fixture::random_bytes(32);
        let hash = digest(&SHA256, &raw);
        let token: String = format!(
            "tsa_{}",
            raw.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        sqlx::query("INSERT INTO tarantula.service_account_tokens(organization_id,service_account_id,token_hash,hint,created_by,created_at,expires_at) VALUES ($1,$2,$3,$4,$5,clock_timestamp()-interval '3598 seconds',clock_timestamp()+interval '2 seconds')")
            .bind(&s.org)
            .bind(&account)
            .bind(hash.as_ref())
            .bind(&token[64..])
            .bind(&s.owner.id)
            .execute(&mut *tx)
            .await
            .expect("short token");
        tx.commit().await.expect("commit");
        token
    };
    let clock = org_fixture::TestClock::at(common::now() as i64);
    let far_future = s.env.app_with_clock(&clock);
    clock.set(4_102_444_800);
    let assets = s.uri("/assets");
    assert_eq!(
        call_on(&far_future, "GET", &assets, Some(&token), &[], Value::Null)
            .await
            .0,
        StatusCode::OK,
        "a caller clock in 2100 does not expire it"
    );
    clock.set(1_000_000);
    assert_eq!(
        call_on(&far_future, "GET", &assets, Some(&token), &[], Value::Null)
            .await
            .0,
        StatusCode::OK,
        "nor does one in 1970 extend it"
    );
    tokio::time::sleep(Duration::from_millis(2_600)).await;
    let (status, _, body) = s.call_with_token(&token, "GET", &assets, Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    clock.set(1_000_000);
    assert_eq!(
        call_on(&far_future, "GET", &assets, Some(&token), &[], Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED,
        "expired for every clock"
    );
    // The list shows it as expired, never the value.
    let (_, _, tokens) = s
        .call(
            &s.owner,
            "GET",
            &s.uri(&format!("/service-accounts/{account}/tokens")),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(tokens["data"][0]["state"], "expired", "{tokens}");
}

#[tokio::test]
async fn revoking_a_token_the_account_or_adopting_it_stops_the_next_request() {
    let Some(s) = scene().await else { return };
    let account = s.account("revocation", "reader", &["asset.read"]).await;
    let (a, b) = (s.token(&account).await, s.token(&account).await);
    let assets = s.uri("/assets");
    let status_of = |token: &str| {
        let token = token.to_owned();
        let s = &s;
        let assets = assets.clone();
        async move {
            s.call_with_token(&token, "GET", &assets, Value::Null)
                .await
                .0
        }
    };
    assert_eq!(
        (status_of(&a).await, status_of(&b).await),
        (StatusCode::OK, StatusCode::OK)
    );

    // Revoke ONE token: it stops, the other does not (controle).
    let (_, _, list) = s
        .call(
            &s.owner,
            "GET",
            &s.uri(&format!("/service-accounts/{account}/tokens")),
            &[],
            Value::Null,
        )
        .await;
    let first_id = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| a.ends_with(t["hint"].as_str().unwrap()))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let revoke_uri = s.uri(&format!("/service-accounts/{account}/tokens/{first_id}"));
    let (status, _, body) = s
        .call(&s.owner, "DELETE", &revoke_uri, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "revoked");
    assert_eq!(
        (status_of(&a).await, status_of(&b).await),
        (StatusCode::UNAUTHORIZED, StatusCode::OK)
    );
    // Repeating is a plain 200 with no new event.
    let events = s.count("SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND action='service_token.revoked'", &[&s.org]).await;
    let (status, _, _) = s
        .call(&s.owner, "DELETE", &revoke_uri, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(s.count("SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND action='service_token.revoked'", &[&s.org]).await, events);

    // Adopting revokes EVERY token (a new owner issues new ones) and needs a human TOTP and a vinculo of its own.
    let (_, _, current) = s
        .call(
            &s.owner,
            "GET",
            &s.uri(&format!("/service-accounts/{account}")),
            &[],
            Value::Null,
        )
        .await;
    let revision = current["revision"].as_i64().unwrap();
    let adopt_uri = s.uri(&format!("/service-accounts/{account}/adopt"));
    let (status, _, body) = s
        .call(
            &s.admin,
            "POST",
            &adopt_uri,
            &[
                ("Idempotency-Key", &key()),
                ("If-Match", &format!("\"{revision}\"")),
            ],
            json!({"totp_code": "000000"}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a wrong code adopts nothing: {body}"
    );
    assert_eq!(status_of(&b).await, StatusCode::OK);
    let code = s.code_for(&s.admin).await;
    let (status, _, body) = s
        .call(
            &s.admin,
            "POST",
            &adopt_uri,
            &[
                ("Idempotency-Key", &key()),
                ("If-Match", &format!("\"{revision}\"")),
            ],
            json!({"totp_code": code}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["owner"]["id"], json!(s.admin.id));
    assert_eq!(
        status_of(&b).await,
        StatusCode::UNAUTHORIZED,
        "every token of the account is revoked by the adoption"
    );
    // The new owner issues a new one; the previous owner cannot issue anymore (only the owner does).
    let (status, _, body) = s.issue_as(&s.owner, &account, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(code_of(&body), "service_account_owner_required");
    let (status, _, body) = s.issue_as(&s.admin, &account, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let fresh = body["token"].as_str().unwrap().to_owned();
    assert_eq!(status_of(&fresh).await, StatusCode::OK);

    // Revoking the ACCOUNT revokes the tokens in the same transaction; the account is final.
    let (_, _, current) = s
        .call(
            &s.admin,
            "GET",
            &s.uri(&format!("/service-accounts/{account}")),
            &[],
            Value::Null,
        )
        .await;
    let revision = current["revision"].as_i64().unwrap();
    let account_uri = s.uri(&format!("/service-accounts/{account}"));
    let (status, _, body) = s
        .call(
            &s.admin,
            "DELETE",
            &account_uri,
            &[("If-Match", &format!("\"{revision}\""))],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "revoked");
    assert_eq!(status_of(&fresh).await, StatusCode::UNAUTHORIZED);
    let (status, _, body) = s.issue_as(&s.admin, &account, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(code_of(&body), "service_account_revoked");
    let (status, _, _) = s
        .call(
            &s.admin,
            "DELETE",
            &account_uri,
            &[("If-Match", "\"1\"")],
            Value::Null,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "repeating a revocation is a plain 200, whatever the revision"
    );
}

// ---- 4. IDOR ------------------------------------------------------------------------------------------------------

/// `(METHOD, path template, operationId, x-service-access)` of the OpenAPI, read as text.
fn operations() -> Vec<(String, String, String, String)> {
    let text = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("protocol/admin.openapi.yaml"),
    )
    .expect("openapi");
    let mut found = Vec::new();
    let (mut in_paths, mut path, mut method, mut id) =
        (false, String::new(), String::new(), String::new());
    for line in text.lines() {
        if line == "paths:" {
            in_paths = true;
        } else if in_paths && !line.starts_with(' ') && !line.is_empty() {
            break;
        } else if let Some(key) = line.strip_prefix("  /").and_then(|k| k.strip_suffix(':')) {
            path = format!("/{key}");
        } else if let Some(m) = line.strip_prefix("    ").and_then(|m| m.strip_suffix(':'))
            && ["get", "post", "put", "patch", "delete"].contains(&m)
        {
            method = m.to_uppercase();
        } else if let Some(value) = line.strip_prefix("      operationId: ") {
            id = value.trim().to_owned();
        } else if let Some(value) = line.strip_prefix("      x-service-access: ") {
            found.push((
                method.clone(),
                path.clone(),
                id.clone(),
                value.trim().to_owned(),
            ));
        }
    }
    found
}

fn url_for(template: &str, org: &str) -> String {
    let mut out = String::from("/api/v1");
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let close = rest.find('}').expect("closing brace");
        out.push_str(if &rest[open..=close] == "{organizationId}" {
            org
        } else {
            "x"
        });
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    out
}

#[tokio::test]
async fn a_token_never_leaves_its_organization_and_a_foreign_id_is_a_404() {
    let Some(s) = scene().await else { return };
    // The owner administers BOTH organizations: a person could read either, so only the pin of the token keeps it out of B.
    s.env
        .link(&s.owner.id, &s.other_org, "organization_administrator")
        .await;
    let token = s.reader_token().await;
    let (person_in_b, _, _) = s
        .call(
            &s.owner,
            "GET",
            &format!("/api/v1/organizations/{}/assets", s.other_org),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(person_in_b, StatusCode::OK, "the owner as a person reads B");
    let own = s
        .call_with_token(&token, "GET", &s.uri("/assets"), Value::Null)
        .await;
    assert_eq!(own.0, StatusCode::OK);
    let foreign = s
        .call_with_token(
            &token,
            "GET",
            &format!("/api/v1/organizations/{}/assets", s.other_org),
            Value::Null,
        )
        .await;
    let missing = s
        .call_with_token(
            &token,
            "GET",
            "/api/v1/organizations/does-not-exist/assets",
            Value::Null,
        )
        .await;
    assert_eq!(foreign.0, StatusCode::NOT_FOUND);
    assert_eq!(
        (foreign.0, foreign.2.clone()),
        (missing.0, missing.2.clone()),
        "another organization looks like a missing one"
    );

    // Generated from the OpenAPI: EVERY operation under /organizations/{o}, of every class, answers 404 for the other
    // organization (the pin comes before the class of the route); the same call for the own one is not that 404.
    let mut checked = 0;
    for (method, template, id, _) in operations()
        .into_iter()
        .filter(|(_, path, _, _)| path.starts_with("/organizations/{organizationId}"))
    {
        let foreign = s
            .call_with_token(
                &token,
                &method,
                &url_for(&template, &s.other_org),
                json!({}),
            )
            .await;
        assert_eq!(
            foreign.0,
            StatusCode::NOT_FOUND,
            "{method} {template} ({id}) with the token of another organization: {}",
            foreign.2
        );
        checked += 1;
    }
    assert!(checked >= 180, "{checked}");
    let denied_own = s
        .call_with_token(&token, "POST", &s.uri("/service-accounts"), json!({}))
        .await;
    assert_eq!(
        (denied_own.0, code_of(&denied_own.2)),
        (StatusCode::FORBIDDEN, "service_token_not_allowed"),
        "an own-organization call of a closed route is the 403 of the gate"
    );

    // A human admin of A cannot reach an account or token of B through A's URL.
    let other_account = {
        let owner_b = &s.stranger;
        let (status, _, body) = call_on(
            &s.env.app,
            "POST",
            &format!("/api/v1/organizations/{}/service-accounts", s.other_org),
            Some(&owner_b.token),
            &[("Idempotency-Key", &key())],
            json!({"name": "b-account", "role": "reader", "scopes": ["asset.read"]}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["id"].as_str().unwrap().to_owned()
    };
    let (status, _, _) = s
        .call(
            &s.owner,
            "GET",
            &s.uri(&format!("/service-accounts/{other_account}")),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an account of another organization through the own URL"
    );
    let (status, _, _) = s
        .call(
            &s.owner,
            "GET",
            &s.uri(&format!("/service-accounts/{other_account}/tokens")),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = s.issue_as(&s.owner, &other_account, json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let own_account = s.account("idor-own", "reader", &["asset.read"]).await;
    let (status, _, _) = s
        .call(
            &s.owner,
            "DELETE",
            &s.uri(&format!(
                "/service-accounts/{own_account}/tokens/{other_account}"
            )),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a token id that is not of the account"
    );
    let (status, _, _) = s
        .call(
            &s.owner,
            "GET",
            &s.uri(&format!("/service-accounts/{own_account}")),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

// ---- 5. closed routes and the power that is left ------------------------------------------------------------------

#[tokio::test]
async fn closed_routes_are_403_to_every_token_and_the_open_ones_follow_the_scopes() {
    let Some(s) = scene().await else { return };
    s.grant_owner("collection.run", 3600).await;
    s.grant_owner("change.apply", 3600).await;
    let eligible_operator: Vec<&str> = Capability::ALL
        .iter()
        .filter(|c| c.service_eligible())
        .map(|c| c.name())
        .collect();
    let operator_account = s
        .account("everything", "operator", &eligible_operator)
        .await;
    let operator = s.token(&operator_account).await;
    let reader_account = s
        .account(
            "reads",
            "reader",
            &[
                "asset.read",
                "site.read",
                "agent.read",
                "transport_policy.read",
                "artifact.read",
                "retention.read",
                "collection.read",
                "schedule.read",
                "policy.read",
                "alert.read",
                "change.read",
                "topology.read",
            ],
        )
        .await;
    let reader = s.token(&reader_account).await;

    // The operations a token with EVERY eligible scope may reach, written by hand from the contract (not read from the
    // table the gate uses): each of these is allowed by the gate (any answer but its two 403s), every other one is not.
    let reachable: &[&str] = &[
        "getOrganization",
        "listAgents",
        "getAgent",
        "getAgentBindings",
        "getAgentLogs",
        "downloadAgentLogs",
        "listAlerts",
        "getAlert",
        "acknowledgeAlert",
        "silenceAlert",
        "resolveAlert",
        "listOrganizationAssets",
        "exportOrganizationAssets",
        "summarizeOrganizationAssets",
        "getOrganizationAsset",
        "listAssetFacts",
        "compareTexts",
        "createOrganizationAsset",
        "importOrganizationAssets",
        "updateOrganizationAsset",
        "listAssetCompliance",
        "listComplianceChanges",
        "getComplianceSummary",
        "listPolicies",
        "getPolicy",
        "listPolicyExceptions",
        "listPolicyResults",
        "listPolicyRevisions",
        "comparePolicyRevisions",
        "getPolicyRevision",
        "getAssetConfiguration",
        "listAssetVersions",
        "getAssetVersion",
        "getAssetVersionContent",
        "getAssetTransportPolicy",
        "getOrganizationTransportPolicy",
        "getRetentionPolicy",
        "listChangeCycleBlocks",
        "listChanges",
        "getChange",
        "listWriteAuthorizations",
        "getWriteAuthorization",
        "previewChange",
        "previewExistingChange",
        "restoreConfigVersion",
        "createChange",
        "listChangeWindows",
        "evaluateChangeWindows",
        "getChangeWindow",
        "listSchedules",
        "getSchedule",
        "listScheduleExecutions",
        "listServerRuns",
        "getSchedulePolicy",
        "listCollections",
        "getCollection",
        "createCollection",
        // 05-T5: the refresh of the neighbors is `collection.run` (a grant of the owner decides, per asset).
        "refreshTopology",
        // 05-T5: the reads of the topology are open to a token of `topology.read` (migration 0502).
        "getTopologyGraph",
        "listTopologyLinks",
        "getTopologyLink",
        "listTopologyNodes",
        "getAssetNeighbors",
        "listSites",
        "getSite",
    ];
    let operator_only: &[&str] = &[
        "getAgentLogs",
        "downloadAgentLogs",
        "acknowledgeAlert",
        "silenceAlert",
        "resolveAlert",
        "createOrganizationAsset",
        "importOrganizationAssets",
        "updateOrganizationAsset",
        "previewChange",
        "previewExistingChange",
        "restoreConfigVersion",
        "createChange",
        "createCollection",
        "refreshTopology",
    ];
    let mut outcomes: BTreeMap<String, (StatusCode, String)> = BTreeMap::new();
    let mut classes = (0, 0, 0);
    for (method, template, id, access) in operations() {
        let uri = url_for(&template, &s.org);
        let as_operator = s.call_with_token(&operator, &method, &uri, json!({})).await;
        let as_reader = s.call_with_token(&reader, &method, &uri, json!({})).await;
        // The controle as a person only for reads: `POST /auth/logout` as the owner would end the session of the suite.
        let session = if method == "GET" {
            s.call(&s.owner, &method, &uri, &[], Value::Null).await
        } else {
            (StatusCode::IM_A_TEAPOT, Default::default(), Value::Null)
        };
        let closed = |reply: &Reply| {
            matches!(
                code_of(&reply.2),
                "service_token_not_allowed" | "service_scope_denied"
            )
        };
        match access.as_str() {
            "denied" => {
                for (who, reply) in [("operator", &as_operator), ("reader", &as_reader)] {
                    assert_eq!(
                        (reply.0, code_of(&reply.2)),
                        (StatusCode::FORBIDDEN, "service_token_not_allowed"),
                        "{method} {template} ({id}) as {who} token"
                    );
                }
                // Controle: the same route is not closed to a person, a session never hears of the gate.
                if method == "GET" {
                    assert!(
                        !closed(&session) && code_of(&session.2) != "service_token_required",
                        "{method} {template} ({id}) as a session: {}",
                        session.2
                    );
                }
                classes.0 += 1;
            }
            "self" => {
                assert_eq!(as_operator.0, StatusCode::OK, "{}", as_operator.2);
                assert_eq!(as_reader.0, StatusCode::OK);
                assert_eq!(
                    (session.0, code_of(&session.2)),
                    (StatusCode::FORBIDDEN, "service_token_required"),
                    "a session is not a token"
                );
                classes.2 += 1;
            }
            _ => {
                let open = reachable.contains(&id.as_str());
                let reader_open = open && !operator_only.contains(&id.as_str());
                assert_eq!(
                    !closed(&as_operator),
                    open,
                    "{method} {template} ({id}) with a token of every eligible scope: {} {}",
                    as_operator.0,
                    as_operator.2
                );
                assert_eq!(
                    !closed(&as_reader),
                    reader_open,
                    "{method} {template} ({id}) with a reader token: {} {}",
                    as_reader.0,
                    as_reader.2
                );
                if !open {
                    assert_eq!(
                        (as_operator.0, code_of(&as_operator.2)),
                        (StatusCode::FORBIDDEN, "service_scope_denied"),
                        "{method} {template} ({id})"
                    );
                }
                classes.1 += 1;
            }
        }
        outcomes.insert(id, (as_operator.0, code_of(&as_operator.2).to_owned()));
    }
    assert!(
        classes.0 >= 55 && classes.1 >= 168 && classes.2 == 1,
        "{classes:?}"
    );
    assert_eq!(outcomes.len(), classes.0 + classes.1 + classes.2);

    // The three the contract names: a token never touches a person's own account, never administers a token, never
    // confirms a change.
    let me = s
        .call_with_token(
            &operator,
            "PATCH",
            "/api/v1/auth/me",
            json!({"display_name": "x"}),
        )
        .await;
    let password = s
        .call_with_token(&operator, "POST", "/api/v1/auth/password", json!({}))
        .await;
    let users = s
        .call_with_token(&operator, "GET", "/api/v1/users", Value::Null)
        .await;
    for reply in [&me, &password, &users] {
        assert_eq!(
            (reply.0, code_of(&reply.2)),
            (StatusCode::FORBIDDEN, "service_token_not_allowed")
        );
    }
    let create = s
        .call_with_token(
            &operator,
            "POST",
            &s.uri("/service-accounts"),
            json!({"name": "n", "role": "reader", "scopes": ["asset.read"]}),
        )
        .await;
    let issue = s
        .call_with_token(
            &operator,
            "POST",
            &s.uri(&format!("/service-accounts/{operator_account}/tokens")),
            json!({"totp_code": "123456"}),
        )
        .await;
    let revoke = s
        .call_with_token(
            &operator,
            "DELETE",
            &s.uri(&format!("/service-accounts/{operator_account}")),
            json!({}),
        )
        .await;
    for reply in [&create, &issue, &revoke] {
        assert_eq!(
            (reply.0, code_of(&reply.2)),
            (StatusCode::FORBIDDEN, "service_token_not_allowed")
        );
    }
    let confirm = s
        .call_with_token(&operator, "POST", &s.uri("/changes/x/confirm"), json!({}))
        .await;
    assert_eq!(
        (confirm.0, code_of(&confirm.2)),
        (StatusCode::FORBIDDEN, "service_token_not_allowed")
    );

    // `global` is never true for a token: an organization the owner is not linked to does not appear, and the
    // installation routes stay closed (the 403 above); the role catalog marks what a token may be scoped to.
    let (status, _, catalog) = s
        .call(&s.owner, "GET", "/api/v1/roles", &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    let flags: Vec<(String, bool)> = catalog["data"][2]["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["id"].as_str().unwrap().to_owned(),
                p["service_eligible"].as_bool().expect("service_eligible"),
            )
        })
        .collect();
    assert!(
        flags.contains(&("asset.read".to_owned(), true))
            && flags.contains(&("asset.create".to_owned(), true))
    );
    assert!(
        flags
            .iter()
            .all(|(id, flag)| *flag == Capability::from_name(id).unwrap().service_eligible())
    );
}

#[tokio::test]
async fn an_organization_suspended_makes_a_token_403_not_401() {
    let Some(s) = scene().await else { return };
    let token = s.reader_token().await;
    let assets = s.uri("/assets");
    assert_eq!(
        s.call_with_token(&token, "GET", &assets, Value::Null)
            .await
            .0,
        StatusCode::OK
    );
    s.env.set_org_status(&s.org, "suspended").await;
    let (status, _, body) = s.call_with_token(&token, "GET", &assets, Value::Null).await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::FORBIDDEN, "forbidden"),
        "{body}"
    );
    s.env.set_org_status(&s.org, "active").await;
    assert_eq!(
        s.call_with_token(&token, "GET", &assets, Value::Null)
            .await
            .0,
        StatusCode::OK,
        "the token was never revoked"
    );
}

// ---- 6. equipment needs the grant of the owner --------------------------------------------------------------------

#[tokio::test]
async fn operating_equipment_through_a_token_needs_the_grant_of_the_owner() {
    let Some(s) = scene().await else { return };
    let model = collection_support::publish_model(&s.env, "ssh").await;
    let asset = s.env.asset_with_ip(&s.org).await;
    let body = json!({"model_sha256": collection_support::hex(&model), "asset_id": asset});
    // The account is made while the owner holds the grant; what the token can do is judged at every request.
    s.grant_owner("collection.run", 3600).await;
    let account = s
        .account(
            "collector",
            "operator",
            &["collection.run", "collection.read"],
        )
        .await;
    let token = s.token(&account).await;
    let uri = s.uri("/collections");
    let (status, _, reply) = s.call_with_token(&token, "POST", &uri, body.clone()).await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "with the grant of the owner the work is accepted: {reply}"
    );

    // The grant of the owner ends: the SAME token is 403 (a token does not carry a grant, it uses the owner's).
    let mut tx = s.env.owner_as(&s.admin.id).await;
    sqlx::query("UPDATE tarantula.operator_grants SET status='revoked',revoked_at=clock_timestamp(),revoked_cause='administrator' WHERE organization_id=$1 AND user_id=$2")
        .bind(&s.org)
        .bind(&s.owner.id)
        .execute(&mut *tx)
        .await
        .expect("revoke the grant of the owner");
    tx.commit().await.expect("commit");
    let (status, _, reply) = s.call_with_token(&token, "POST", &uri, body.clone()).await;
    assert_eq!(
        (status, code_of(&reply)),
        (StatusCode::FORBIDDEN, "forbidden"),
        "{reply}"
    );
    // ... and the owner, as a person, is refused the same way (the controle: the refusal is the grant's, not the token's).
    let (status, _, _) = s
        .call(
            &s.owner,
            "POST",
            &uri,
            &[("Idempotency-Key", &key())],
            body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Read-only scopes still work: the token lost only what the owner lost.
    assert_eq!(
        s.call_with_token(&token, "GET", &uri, Value::Null).await.0,
        StatusCode::OK
    );
    // A token never gets terminal or discovery, or the confirmation of a change.
    s.grant_owner("collection.run", 3600).await;
    s.grant_owner("terminal.open", 3600).await;
    s.grant_owner("change.apply", 3600).await;
    let (status, _, body) = s
        .create_account_as(&s.owner, "terminal", "operator", &["terminal.open"])
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::UNPROCESSABLE_ENTITY, "scope_exceeds_role")
    );
    let (status, _, _) = s
        .call_with_token(&token, "POST", &s.uri("/changes/x/confirm"), json!({}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn require_pins_the_organization_and_the_scopes_of_a_token_by_itself() {
    let Some(s) = scene().await else { return };
    s.grant_owner("collection.run", 3600).await;
    // The owner administers the other organization too, so that only the pin of the token keeps the token out of it.
    s.env
        .link(&s.owner.id, &s.other_org, "organization_administrator")
        .await;
    let facts = AssetFacts {
        id: "asset-a".to_owned(),
        site_id: None,
        tags: vec![],
    };
    let context = |role, scopes: Vec<Capability>, org: &str| ServiceContext {
        account_id: "account".to_owned(),
        token_id: "token".to_owned(),
        organization_id: org.to_owned(),
        owner_id: s.owner.id.clone(),
        role,
        scopes,
        name: "n".to_owned(),
        token_hint: "abcd".to_owned(),
        expires_at_unix_seconds: 0,
    };
    let now = common::now() as i64;
    let reads = context(
        OrganizationRole::Reader,
        vec![Capability::AssetRead],
        &s.org,
    );
    // Controle: the person (no token) and the token inside its organization and scopes are allowed.
    assert_eq!(
        s.decide(None, Capability::AssetRead, &s.org, None, now)
            .await,
        Ok(())
    );
    assert_eq!(
        s.decide(
            Some(reads.clone()),
            Capability::AssetRead,
            &s.org,
            None,
            now
        )
        .await,
        Ok(())
    );
    // Controle: the owner, as a person, is allowed in the other organization (it administers it).
    assert_eq!(
        s.decide(None, Capability::AssetRead, &s.other_org, None, now)
            .await,
        Ok(())
    );
    // Mechanism 3a: the organization pin. Another organization is a 404 for the token, however the scopes read.
    assert_eq!(
        s.decide(
            Some(reads.clone()),
            Capability::AssetRead,
            &s.other_org,
            None,
            now
        )
        .await,
        Err(StatusCode::NOT_FOUND)
    );
    // Mechanism 3b: the scopes. The owner (an administrator) could create an asset; the token could not.
    assert_eq!(
        s.decide(None, Capability::AssetCreate, &s.org, None, now)
            .await,
        Ok(())
    );
    assert_eq!(
        s.decide(
            Some(reads.clone()),
            Capability::AssetCreate,
            &s.org,
            None,
            now
        )
        .await,
        Err(StatusCode::FORBIDDEN)
    );
    // ... and the role of the ACCOUNT: a reader never creates, even if a context said so.
    let odd = context(
        OrganizationRole::Reader,
        vec![Capability::AssetCreate],
        &s.org,
    );
    assert_eq!(
        s.decide(Some(odd), Capability::AssetCreate, &s.org, None, now)
            .await,
        Err(StatusCode::FORBIDDEN)
    );
    // A capability no token may have is refused even when it is in a context (a stale list, a tampered row).
    let admin_scope = context(
        OrganizationRole::Operator,
        vec![Capability::AssetDelete, Capability::MembershipManage],
        &s.org,
    );
    assert_eq!(
        s.decide(
            Some(admin_scope.clone()),
            Capability::AssetDelete,
            &s.org,
            None,
            now
        )
        .await,
        Err(StatusCode::FORBIDDEN)
    );
    assert_eq!(
        s.decide(
            Some(admin_scope),
            Capability::MembershipManage,
            &s.org,
            None,
            now
        )
        .await,
        Err(StatusCode::FORBIDDEN)
    );
    // The grant of the OWNER: in force, covering the asset, then past its end.
    let collector = context(
        OrganizationRole::Operator,
        vec![Capability::CollectionRun],
        &s.org,
    );
    assert_eq!(
        s.decide(
            Some(collector.clone()),
            Capability::CollectionRun,
            &s.org,
            Some(&facts),
            now
        )
        .await,
        Ok(())
    );
    assert_eq!(
        s.decide(
            Some(collector.clone()),
            Capability::CollectionRun,
            &s.org,
            Some(&facts),
            now + 7_200
        )
        .await,
        Err(StatusCode::FORBIDDEN),
        "past the validity"
    );
    // An owner that holds NO grant: the token is refused (it has none of its own).
    let mut lonely = context(
        OrganizationRole::Operator,
        vec![Capability::CollectionRun],
        &s.org,
    );
    lonely.owner_id = s.reader.id.clone();
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let subject = Subject {
        user_id: s.admin.id.clone(),
        global: false,
        service: Some(lonely),
    };
    let result = require(
        &mut tx,
        &subject,
        Capability::CollectionRun,
        &Target::Organization(&s.org),
        now,
    )
    .await;
    assert!(
        result.is_err(),
        "the owner holds no grant: the token has nothing to use"
    );
}

// ---- 7. limits and rate ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_third_token_the_fifty_first_account_and_the_eleventh_issue_are_refused() {
    let Some(s) = scene().await else { return };
    // Two active tokens per account.
    let account = s.account("two-tokens", "reader", &["asset.read"]).await;
    s.token(&account).await;
    s.token(&account).await;
    let (status, _, body) = s.issue_as(&s.owner, &account, json!({})).await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "token_limit_reached"),
        "{body}"
    );
    assert_eq!(body["limit"], 2);
    // Revoking one frees a slot (the controle).
    let (_, _, list) = s
        .call(
            &s.owner,
            "GET",
            &s.uri(&format!("/service-accounts/{account}/tokens")),
            &[],
            Value::Null,
        )
        .await;
    let id = list["data"][0]["id"].as_str().unwrap();
    s.call(
        &s.owner,
        "DELETE",
        &s.uri(&format!("/service-accounts/{account}/tokens/{id}")),
        &[],
        Value::Null,
    )
    .await;
    let (status, _, _) = s.issue_as(&s.owner, &account, json!({})).await;
    assert_eq!(status, StatusCode::CREATED);

    // 50 active accounts per organization: 49 by SQL, the 50th by the API, the 51st refused.
    let mut tx = s.env.owner().await;
    for i in 0..48 {
        sqlx::query("INSERT INTO tarantula.service_accounts(organization_id,name,role,scopes,owner_user_id,created_by) VALUES ($1,$2,'reader',ARRAY['asset.read'],$3,$3)")
            .bind(&s.org)
            .bind(format!("filler-{i}"))
            .bind(&s.owner.id)
            .execute(&mut *tx)
            .await
            .expect("filler");
    }
    tx.commit().await.expect("commit fillers");
    // 48 + "two-tokens" = 49 active accounts here.
    let (status, _, body) = s
        .create_account_as(&s.owner, "the-fiftieth", "reader", &["asset.read"])
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, _, body) = s
        .create_account_as(&s.owner, "the-fifty-first", "reader", &["asset.read"])
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "service_account_limit_reached"),
        "{body}"
    );
    // A revoked account frees a slot.
    let (_, _, current) = s
        .call(
            &s.owner,
            "GET",
            &s.uri(&format!("/service-accounts/{account}")),
            &[],
            Value::Null,
        )
        .await;
    let revision = current["revision"].as_i64().unwrap();
    s.call(
        &s.owner,
        "DELETE",
        &s.uri(&format!("/service-accounts/{account}")),
        &[("If-Match", &format!("\"{revision}\""))],
        Value::Null,
    )
    .await;
    let (status, _, _) = s
        .create_account_as(&s.owner, "the-fifty-first", "reader", &["asset.read"])
        .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn a_race_for_the_last_slot_has_one_winner_decided_by_the_locks_not_by_luck() {
    let Some(s) = scene().await else { return };
    let account = s.account("race", "reader", &["asset.read"]).await;
    s.token(&account).await;
    // A transaction holds the account (FOR UPDATE) and the slot: it issued the second token and has not committed.
    let mut holder = s.env.runtime_tx_with_session(&s.owner, false, &s.org).await;
    let hash = org_fixture::random_bytes(32);
    sqlx::query("SELECT tarantula.service_token_issue($1,$2,$3,'abcd','held',3600)")
        .bind(&s.org)
        .bind(&account)
        .bind(&hash)
        .execute(&mut *holder)
        .await
        .expect("the held issue");
    // The API issue for the same account blocks behind it ...
    let app = s.env.app.clone();
    let uri = s.uri(&format!("/service-accounts/{account}/tokens"));
    let who = s.owner.token.clone();
    let code = s.code_for(&s.owner).await;
    let request = tokio::spawn(async move {
        call_on(
            &app,
            "POST",
            &uri,
            Some(&who),
            &[("Idempotency-Key", &key())],
            json!({"totp_code": code}),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        !request.is_finished(),
        "the second issue must wait for the lock on the account, not run past it"
    );
    holder.commit().await.expect("commit the held issue");
    // ... and when it runs it sees two active tokens: 409, never a third.
    let (status, _, body) = request.await.expect("join");
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "token_limit_reached"),
        "{body}"
    );
    assert_eq!(s.count("SELECT count(*) FROM tarantula.service_account_tokens WHERE service_account_id=$1 AND status='active'", &[&account]).await, 2);
}

#[tokio::test]
async fn ten_issues_an_hour_per_organization() {
    let Some(s) = scene().await else { return };
    for i in 0..5 {
        let account = s
            .account(&format!("hourly-{i}"), "reader", &["asset.read"])
            .await;
        s.token(&account).await;
        s.token(&account).await;
    }
    let account = s.account("hourly-last", "reader", &["asset.read"]).await;
    let (status, headers, body) = s.issue_as(&s.owner, &account, json!({})).await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::TOO_MANY_REQUESTS, "issuance_rate_limited"),
        "{body}"
    );
    assert!(headers.contains_key("retry-after"));
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.service_account_tokens WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        10
    );
}

fn limited_app(env: &Env, limits: ServiceLimits, clock: Arc<AtomicU64>) -> Router {
    common::app_with_state(env.db.runtime.clone(), move |state| {
        state.with_service_limiter(ServiceLimiter::with_clock(limits, move || {
            clock.load(Ordering::SeqCst)
        }))
    })
}

#[tokio::test]
async fn the_rate_is_per_token_and_invalid_presentations_never_hurt_a_valid_one() {
    let Some(s) = scene().await else { return };
    let (a, b) = (s.reader_token().await, s.reader_token().await);
    let clock = Arc::new(AtomicU64::new(0));
    let limits = ServiceLimits {
        per_minute: 300,
        burst: 60,
        unknown_per_minute: 20,
        max_entries: 100,
    };
    let app = limited_app(&s.env, limits, clock.clone());
    let whoami = "/api/v1/auth/service-token";
    let get = |token: String| {
        let app = app.clone();
        async move { call_on(&app, "GET", whoami, Some(&token), &[], Value::Null).await }
    };
    for n in 0..60 {
        assert_eq!(
            get(a.clone()).await.0,
            StatusCode::OK,
            "request {n} of the burst"
        );
    }
    let (status, headers, body) = get(a.clone()).await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
        "{body}"
    );
    assert!(headers.contains_key("retry-after"));
    // The other token is unaffected; the first one comes back when time passes (300 a minute: 5 a second).
    assert_eq!(get(b.clone()).await.0, StatusCode::OK);
    clock.store(1_000, Ordering::SeqCst);
    assert_eq!(
        get(a.clone()).await.0,
        StatusCode::OK,
        "after a second five more are allowed"
    );
    // Invalid presentations in mass: the shared bucket turns the 401 into 429 for THEM and for no one else.
    for _ in 0..20 {
        let invented = format!(
            "tsa_{}",
            org_fixture::random_bytes(32)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        assert_eq!(get(invented).await.0, StatusCode::UNAUTHORIZED);
    }
    let invented = format!("tsa_{}", "cd".repeat(32));
    assert_eq!(get(invented).await.0, StatusCode::TOO_MANY_REQUESTS);
    clock.store(2_000, Ordering::SeqCst);
    assert_eq!(
        get(b.clone()).await.0,
        StatusCode::OK,
        "a valid token never pays for the invalid ones"
    );
    assert_eq!(get(a.clone()).await.0, StatusCode::OK);
}

// ---- 8. the audit trail -----------------------------------------------------------------------------------------------

#[tokio::test]
async fn what_a_token_did_carries_the_owner_the_account_and_the_token_and_never_the_value() {
    let Some(s) = scene().await else { return };
    let account = s
        .account("auditor", "operator", &["asset.read", "asset.create"])
        .await;
    let token = s.token(&account).await;
    let (status, _, created) = s
        .call_with_token(
            &token,
            "POST",
            &s.uri("/assets"),
            json!({"hostname": format!("t{}.example.net", common::random_hex())}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let events = s.env.audit(&s.org).await;
    let by_token: Vec<&(String, Value)> = events
        .iter()
        .filter(|(action, _)| action == "asset.created")
        .collect();
    assert_eq!(by_token.len(), 1, "{events:?}");
    let token_id: String = sqlx::query_scalar(
        "SELECT id FROM tarantula.service_account_tokens WHERE service_account_id=$1",
    )
    .bind(&account)
    .fetch_one(&s.env.db.migration)
    .await
    .expect("token id");
    assert_eq!(by_token[0].1["service_account_id"], json!(account));
    assert_eq!(by_token[0].1["token_id"], json!(token_id));
    // The actor is the OWNER (a person), never a service identity of its own.
    let actor: String = sqlx::query_scalar("SELECT actor_user_id FROM tarantula.audit_events WHERE organization_id=$1 AND action='asset.created'")
        .bind(&s.org)
        .fetch_one(&mut *s.env.owner().await)
        .await
        .expect("actor");
    assert_eq!(actor, s.owner.id);
    // Controle: what the OWNER does as a person carries neither key.
    let (status, _, _) = s
        .call(
            &s.owner,
            "POST",
            &s.uri("/assets"),
            &[("Idempotency-Key", &key())],
            json!({"hostname": format!("p{}.example.net", common::random_hex())}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let events = s.env.audit(&s.org).await;
    let by_person: Vec<&(String, Value)> = events
        .iter()
        .filter(|(action, details)| action == "asset.created" && details.get("token_id").is_none())
        .collect();
    assert_eq!(by_person.len(), 1);
    // The events of the accounts themselves.
    let actions: Vec<&str> = events.iter().map(|(action, _)| action.as_str()).collect();
    for wanted in ["service_account.created", "service_token.issued"] {
        assert!(actions.contains(&wanted), "{wanted} in {actions:?}");
    }
    // The audit API shows the two keys (they are on the closed list) and no value.
    let (_, _, trail) = s
        .call(
            &s.owner,
            "GET",
            &s.uri("/audit-events?action=asset.created"),
            &[],
            Value::Null,
        )
        .await;
    assert!(trail.to_string().contains(&token_id), "{trail}");
    assert!(!trail.to_string().contains(raw_of(&token)));
    assert!(
        s.text_of_all_tables_contains(raw_of(&token))
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn rejections_are_aggregated_with_a_counter_and_never_one_row_per_attempt() {
    let Some(s) = scene().await else { return };
    let token = s.reader_token().await;
    let clock = Arc::new(AtomicU64::new(0));
    let limits = ServiceLimits {
        per_minute: 300,
        burst: 2,
        unknown_per_minute: 600,
        max_entries: 100,
    };
    let app = limited_app(&s.env, limits, clock.clone());
    let whoami = "/api/v1/auth/service-token";
    let hit = |token: String| {
        let app = app.clone();
        async move {
            call_on(&app, "GET", whoami, Some(&token), &[], Value::Null)
                .await
                .0
        }
    };
    assert_eq!(
        (hit(token.clone()).await, hit(token.clone()).await),
        (StatusCode::OK, StatusCode::OK)
    );
    for _ in 0..30 {
        let (status, _, body) = call_on(&app, "GET", whoami, Some(&token), &[], Value::Null).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    }
    let rows = |sql: &'static str| {
        let s = &s;
        async move {
            let mut tx = s.env.owner().await;
            sqlx::query(sql)
                .bind(&s.org)
                .fetch_all(&mut *tx)
                .await
                .expect("rows")
        }
    };
    let known = "SELECT details FROM tarantula.audit_events WHERE organization_id=$1 AND action='service_token.rejected' ORDER BY occurred_at,id";
    let first = rows(known).await;
    assert_eq!(first.len(), 1, "30 refusals, one row");
    assert_eq!(first[0].get::<Value, _>("details")["rejected_count"], 1);
    // An hour later the next refusal writes the second row, standing for everything since.
    clock.store(3_600_000 + 1_000, Ordering::SeqCst);
    assert_eq!(hit(token.clone()).await, StatusCode::OK);
    assert_eq!(hit(token.clone()).await, StatusCode::OK);
    assert_eq!(hit(token.clone()).await, StatusCode::TOO_MANY_REQUESTS);
    let second = rows(known).await;
    assert_eq!(second.len(), 2);
    assert_eq!(second[1].get::<Value, _>("details")["rejected_count"], 30);
    assert_eq!(
        second[1].get::<Value, _>("details")["token_id"],
        first[0].get::<Value, _>("details")["token_id"]
    );
    // Unknown tokens: the value presented is never written (the limiter decides how often a row is due: unit test).
    let invented = format!("tsa_{}", "ef".repeat(32));
    for _ in 0..5 {
        assert_eq!(hit(invented.clone()).await, StatusCode::UNAUTHORIZED);
    }
    let mut after = s.env.owner().await;
    let planted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.audit_events WHERE details::text LIKE $1",
    )
    .bind(format!("%{}%", "ef".repeat(32)))
    .fetch_one(&mut *after)
    .await
    .unwrap();
    assert_eq!(planted, 0, "the value presented is never written");
}

// ---- 9. the database, as the runtime and as the owner of the schema --------------------------------------------

#[tokio::test]
async fn the_database_refuses_what_the_rules_forbid_to_the_runtime_and_to_the_owner() {
    let Some(s) = scene().await else { return };
    let account = s
        .account("db-rules", "operator", &["asset.read", "asset.create"])
        .await;
    s.token(&account).await;
    let token_id: String = sqlx::query_scalar(
        "SELECT id FROM tarantula.service_account_tokens WHERE service_account_id=$1",
    )
    .bind(&account)
    .fetch_one(&s.env.db.migration)
    .await
    .unwrap();
    // The runtime role has no write at all on either table, whatever context it claims.
    let mut tx = s.env.runtime_tx(&s.owner, true, &s.org).await;
    for sql in [
        "UPDATE tarantula.service_accounts SET name='x' WHERE id=$1",
        "DELETE FROM tarantula.service_accounts WHERE id=$1",
        "INSERT INTO tarantula.service_accounts(organization_id,name,role,scopes,owner_user_id,created_by) SELECT organization_id,'copy',role,scopes,owner_user_id,created_by FROM tarantula.service_accounts WHERE id=$1",
        "UPDATE tarantula.service_account_tokens SET expires_at=expires_at+interval '1 day' WHERE service_account_id=$1",
        "DELETE FROM tarantula.service_account_tokens WHERE service_account_id=$1",
    ] {
        let result = sqlx::query(sql).bind(&account).execute(&mut *tx).await;
        assert!(result.is_err(), "the runtime must not run: {sql}");
        tx = s.env.runtime_tx(&s.owner, true, &s.org).await;
    }
    // The owner of the schema is bound by the triggers.
    let attempts: [(&str, &str); 9] = [
        (
            "hash",
            "UPDATE tarantula.service_account_tokens SET token_hash=decode(repeat('00',32),'hex') WHERE id=$1",
        ),
        (
            "expiry",
            "UPDATE tarantula.service_account_tokens SET expires_at=expires_at+interval '1 day' WHERE id=$1",
        ),
        (
            "hint",
            "UPDATE tarantula.service_account_tokens SET hint='ffff' WHERE id=$1",
        ),
        (
            "delete token",
            "DELETE FROM tarantula.service_account_tokens WHERE id=$1",
        ),
        (
            "truncate tokens",
            "TRUNCATE tarantula.service_account_tokens",
        ),
        (
            "delete account",
            "DELETE FROM tarantula.service_accounts WHERE id=(SELECT service_account_id FROM tarantula.service_account_tokens WHERE id=$1)",
        ),
        (
            "truncate accounts",
            "TRUNCATE tarantula.service_accounts CASCADE",
        ),
        (
            "role",
            "UPDATE tarantula.service_accounts SET role='reader' WHERE id=(SELECT service_account_id FROM tarantula.service_account_tokens WHERE id=$1)",
        ),
        (
            "widen",
            "UPDATE tarantula.service_accounts SET scopes=ARRAY['asset.read','asset.create','asset.update'] WHERE id=(SELECT service_account_id FROM tarantula.service_account_tokens WHERE id=$1)",
        ),
    ];
    for (name, sql) in attempts {
        let mut tx = s.env.owner().await;
        let result = if sql.contains("$1") {
            sqlx::query(sql).bind(&token_id).execute(&mut *tx).await
        } else {
            sqlx::query(sql).execute(&mut *tx).await
        };
        // A refusal is an error (trigger) or, for a DELETE that no policy lets through, no row at all.
        assert!(
            result.map_or(true, |done| done.rows_affected() == 0),
            "the owner of the schema must be refused: {name}"
        );
    }
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.service_account_tokens WHERE id=$1",
            &[&token_id]
        )
        .await,
        1,
        "nothing was deleted"
    );
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.service_accounts WHERE id=$1",
            &[&account]
        )
        .await,
        1
    );
    // The vocabulary and the window are CHECKs too (a row by hand cannot break them).
    let mut tx = s.env.owner().await;
    let bad_scope = sqlx::query("INSERT INTO tarantula.service_accounts(organization_id,name,role,scopes,owner_user_id,created_by) VALUES ($1,'bad','reader',ARRAY['asset.create'],$2,$2)")
        .bind(&s.org)
        .bind(&s.owner.id)
        .execute(&mut *tx)
        .await;
    assert!(
        bad_scope.is_err(),
        "a reader with an operator scope is refused by the CHECK"
    );
    drop(tx);
    let mut tx = s.env.owner().await;
    let long = sqlx::query("INSERT INTO tarantula.service_account_tokens(organization_id,service_account_id,token_hash,hint,created_by,expires_at) VALUES ($1,$2,decode(repeat('11',32),'hex'),'1111',$3,clock_timestamp()+interval '91 days')")
        .bind(&s.org)
        .bind(&account)
        .bind(&s.owner.id)
        .execute(&mut *tx)
        .await;
    assert!(long.is_err(), "more than 90 days is refused");
    drop(tx);
    // A revoked state is final: nothing changes it back, not even the owner of the schema.
    let (_, _, list) = s
        .call(
            &s.owner,
            "GET",
            &s.uri(&format!("/service-accounts/{account}/tokens")),
            &[],
            Value::Null,
        )
        .await;
    s.call(
        &s.owner,
        "DELETE",
        &s.uri(&format!(
            "/service-accounts/{account}/tokens/{}",
            list["data"][0]["id"].as_str().unwrap()
        )),
        &[],
        Value::Null,
    )
    .await;
    let mut tx = s.env.owner().await;
    let reopened = sqlx::query("UPDATE tarantula.service_account_tokens SET status='active',revoked_at=NULL,revoked_cause=NULL WHERE id=$1")
        .bind(&token_id)
        .execute(&mut *tx)
        .await;
    assert!(reopened.is_err(), "a revoked token is final");
    drop(tx);

    // The only read by hash gives the facts and never the hash.
    let fresh = s.token(&account).await;
    let raw: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&raw_of(&fresh)[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    let hash = digest(&SHA256, &raw);
    let row = sqlx::query("SELECT * FROM tarantula.resolve_service_token($1)")
        .bind(hash.as_ref())
        .fetch_one(&s.env.db.runtime)
        .await
        .expect("resolve");
    let columns: Vec<String> = row
        .columns()
        .iter()
        .map(|c| sqlx::Column::name(c).to_owned())
        .collect();
    assert!(columns.iter().all(|c| !c.contains("hash")), "{columns:?}");
    assert_eq!(row.get::<String, _>("account_id"), account);
    assert!(!row.get::<bool, _>("token_expired") && row.get::<bool, _>("owner_active"));
    // Controle: an unknown hash resolves to nothing.
    let none = sqlx::query("SELECT * FROM tarantula.resolve_service_token($1)")
        .bind(vec![7_u8; 32])
        .fetch_optional(&s.env.db.runtime)
        .await
        .expect("resolve unknown");
    assert!(none.is_none());
}

#[tokio::test]
async fn the_routines_refuse_a_caller_outside_the_organization_of_the_context() {
    let Some(s) = scene().await else { return };
    let account = s.account("pta20", "reader", &["asset.read"]).await;
    // The context says organization B (the stranger administers it); the routine is asked about A.
    let mut tx = s
        .env
        .runtime_tx_with_session(&s.stranger, false, &s.other_org)
        .await;
    let result = sqlx::query("SELECT tarantula.service_account_revoke($1,$2)")
        .bind(&s.org)
        .bind(&account)
        .execute(&mut *tx)
        .await;
    let error = result.expect_err("PTA20");
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("PTA20")
    );
    drop(tx);
    // An operator of the right organization is no administrator: 42501.
    let mut tx = s
        .env
        .runtime_tx_with_session(&s.operator, false, &s.org)
        .await;
    let result = sqlx::query("SELECT tarantula.service_account_revoke($1,$2)")
        .bind(&s.org)
        .bind(&account)
        .execute(&mut *tx)
        .await;
    assert_eq!(
        result
            .expect_err("42501")
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("42501")
    );
    drop(tx);
    // Controle: the administrator of the organization runs it.
    let mut tx = s.env.runtime_tx_with_session(&s.owner, false, &s.org).await;
    let changed: bool = sqlx::query_scalar("SELECT tarantula.service_account_revoke($1,$2)")
        .bind(&s.org)
        .bind(&account)
        .fetch_one(&mut *tx)
        .await
        .expect("revoke");
    assert!(changed);
}

// ---- what a token can actually read -----------------------------------------------------------------------------

#[tokio::test]
async fn a_token_reads_what_its_scopes_say_through_the_same_routes_as_a_person() {
    let Some(s) = scene().await else { return };
    // The defaults of the limiter are the ones of the contract (provisional, Pergunta 10 of the index).
    let defaults = ServiceLimits::default();
    assert_eq!(
        (
            defaults.per_minute,
            defaults.burst,
            defaults.unknown_per_minute
        ),
        (300, 60, 600)
    );
    s.env.asset(&s.org, "active", &[]).await;
    s.env.site(&s.org).await;
    s.env.agent(&s.org).await;
    let scopes: Vec<&str> = Capability::ALL
        .iter()
        .filter(|c| c.service_eligible())
        .map(|c| c.name())
        .filter(|name| !matches!(*name, "collection.run" | "change.apply"))
        .collect();
    let account = s.account("reads-everything", "operator", &scopes).await;
    let token = s.token(&account).await;
    for tail in [
        "/assets",
        "/assets/summary",
        "/sites",
        "/agents",
        "/alerts",
        "/collections",
        "/schedules",
        "/server-runs",
        "/policies",
        "/changes",
        "/change-windows",
        "/write-authorizations",
        "/retention-policy",
        "/transport-policy",
        "/schedule-policy",
        "/compliance/summary",
        "/compliance/changes",
        "/change-cycle-blocks",
        "",
    ] {
        let as_token = s
            .call_with_token(&token, "GET", &s.uri(tail), Value::Null)
            .await;
        let as_person = s
            .call(&s.owner, "GET", &s.uri(tail), &[], Value::Null)
            .await;
        assert_eq!(
            as_person.0,
            StatusCode::OK,
            "{tail} as the owner: {}",
            as_person.2
        );
        assert_eq!(
            as_token.0,
            StatusCode::OK,
            "{tail} as a token: {}",
            as_token.2
        );
        // The same shape: the token acts as the owner, restricted, so what it reads does not change with who asks.
        assert_eq!(
            as_token.2.get("data").is_some(),
            as_person.2.get("data").is_some(),
            "{tail}"
        );
    }
}

#[tokio::test]
async fn recovering_the_account_of_the_owner_revokes_every_token_for_good() {
    let Some(s) = scene().await else { return };
    let other = s.account("recovered", "reader", &["asset.read"]).await;
    let token = s.token(&other).await;
    let assets = s.uri("/assets");
    assert_eq!(
        s.call_with_token(&token, "GET", &assets, Value::Null)
            .await
            .0,
        StatusCode::OK
    );
    // The two recovery paths write their event in the same transaction as the new credentials; a trigger revokes.
    let mut tx = s.env.owner_as(&s.owner.id).await;
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,'account.recovered_with_material','completed','x',jsonb_build_object('user_id',$1::text))")
        .bind(&s.owner.id)
        .execute(&mut *tx)
        .await
        .expect("event");
    tx.commit().await.expect("commit");
    assert_eq!(
        s.call_with_token(&token, "GET", &assets, Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let cause: String = sqlx::query_scalar(
        "SELECT revoked_cause FROM tarantula.service_account_tokens WHERE service_account_id=$1",
    )
    .bind(&other)
    .fetch_one(&s.env.db.migration)
    .await
    .expect("cause");
    assert_eq!(cause, "owner_recovered");
    // Controle: the event of ANOTHER person leaves the tokens of the owner alone.
    let fresh = s.token(&other).await;
    let mut tx = s.env.owner_as(&s.admin.id).await;
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,'user.recovered','completed','y',jsonb_build_object('user_id',$1::text))")
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .expect("event");
    tx.commit().await.expect("commit");
    assert_eq!(
        s.call_with_token(&fresh, "GET", &assets, Value::Null)
            .await
            .0,
        StatusCode::OK
    );
    // A role lowered and restored is the reversible case: the token comes back.
    s.env
        .change_link(&s.owner.id, &s.org, "operator", "active")
        .await;
    assert_eq!(
        s.call_with_token(&fresh, "GET", &assets, Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    s.env
        .change_link(&s.owner.id, &s.org, "organization_administrator", "active")
        .await;
    assert_eq!(
        s.call_with_token(&fresh, "GET", &assets, Value::Null)
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_owner_of_an_account_with_active_tokens_does_not_change_by_hand() {
    let Some(s) = scene().await else { return };
    let account = s.account("owner-guard", "reader", &["asset.read"]).await;
    let change = |id: String| {
        let s = &s;
        let account = account.clone();
        async move {
            let mut tx = s.env.owner().await;
            sqlx::query("UPDATE tarantula.service_accounts SET owner_user_id=$1 WHERE id=$2")
                .bind(id)
                .bind(account)
                .execute(&mut *tx)
                .await
                .map(|_| tx)
        }
    };
    // No active token: the owner can change (the controle); with one it cannot, not even for the owner of the schema.
    let tx = change(s.admin.id.clone())
        .await
        .expect("no token, a change is accepted");
    drop(tx);
    s.token(&account).await;
    assert!(
        change(s.admin.id.clone()).await.is_err(),
        "an active token pins the owner"
    );
    // `adopt` revokes first and then changes: the legitimate path still works.
    let (_, _, current) = s
        .call(
            &s.owner,
            "GET",
            &s.uri(&format!("/service-accounts/{account}")),
            &[],
            Value::Null,
        )
        .await;
    let revision = current["revision"].as_i64().unwrap();
    let code = s.code_for(&s.admin).await;
    let (status, _, body) = s
        .call(
            &s.admin,
            "POST",
            &s.uri(&format!("/service-accounts/{account}/adopt")),
            &[
                ("Idempotency-Key", &key()),
                ("If-Match", &format!("\"{revision}\"")),
            ],
            json!({"totp_code": code}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

// ---- review: the second lock of the database, reads with a token and writes only with a person ----------------------------

/// Hex of the SHA-256 of the 32 bytes of a session or a token (what `auth::set_context` writes as `session_token_hash`).
fn context_hash(secret: &str) -> String {
    let raw: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&raw_of_any(secret)[i * 2..i * 2 + 2], 16).expect("hex"))
        .collect();
    digest(&SHA256, &raw)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn raw_of_any(secret: &str) -> &str {
    secret.strip_prefix("tsa_").unwrap_or(secret)
}

const SET_CONTEXT: &str = "SELECT set_config('tarantula.user_id',$1,true),set_config('tarantula.global_administrator','false',true),set_config('tarantula.organization_id',$2,true),set_config('tarantula.session_token_hash',$3,true)";

impl Scene {
    /// What the database lets a context see: the device models (as the runtime) and `agent_admin_access` to read and to
    /// administer (as the owner of the schema, which can call it; the context is the same GUCs the handlers write).
    async fn probe(&self, user: &str, org: &str, secret: &str) -> (i64, bool, bool) {
        let hash = context_hash(secret);
        let mut tx = self.env.db.runtime.begin().await.expect("runtime");
        sqlx::query(SET_CONTEXT)
            .bind(user)
            .bind(org)
            .bind(&hash)
            .execute(&mut *tx)
            .await
            .expect("context");
        let models: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.device_models")
            .fetch_one(&mut *tx)
            .await
            .expect("models");
        drop(tx);
        let mut tx = self.env.db.migration.begin().await.expect("owner");
        sqlx::query(SET_CONTEXT)
            .bind(user)
            .bind(org)
            .bind(&hash)
            .execute(&mut *tx)
            .await
            .expect("context");
        let (read, administer): (bool, bool) = sqlx::query_as(
            "SELECT tarantula.agent_admin_access($1,false),tarantula.agent_admin_access($1,true)",
        )
        .bind(org)
        .fetch_one(&mut *tx)
        .await
        .expect("access");
        (models, read, administer)
    }
}

#[tokio::test]
async fn a_context_that_is_not_a_live_token_reads_nothing_and_a_token_never_administers() {
    let Some(s) = scene().await else { return };
    collection_support::publish_model(&s.env, "ssh").await;
    let account = s.account("probe", "reader", &["asset.read"]).await;
    let token = s.token(&account).await;
    // Controle positivo: a live token reads (models, AGENTs) but does not administer; a live session does both.
    let (models, read, administer) = s.probe(&s.owner.id, &s.org, &token).await;
    assert!(models > 0, "a valid token reads the catalog of models");
    assert!(
        read && !administer,
        "a valid token reads AGENTs, never administers them"
    );
    let (models, read, administer) = s.probe(&s.owner.id, &s.org, &s.owner.token).await;
    assert!(
        models > 0 && read && administer,
        "a live session reads and administers"
    );
    // Another person with the token of the owner: the owner of the token is not the person of the context.
    assert_eq!(
        s.probe(&s.admin.id, &s.org, &token).await,
        (0, false, false)
    );
    // Another organization: the token is pinned to its own (the owner administers both, so only the pin refuses).
    s.env
        .link(&s.owner.id, &s.other_org, "organization_administrator")
        .await;
    assert_eq!(
        s.probe(&s.owner.id, &s.other_org, &token).await,
        (0, false, false)
    );
    // Expired: a token whose end passed (inserted by hand: the end is immutable).
    let expired = {
        let raw = org_fixture::random_bytes(32);
        let value = format!(
            "tsa_{}",
            raw.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let mut tx = s.env.owner().await;
        sqlx::query("INSERT INTO tarantula.service_account_tokens(organization_id,service_account_id,token_hash,hint,created_by,created_at,expires_at) VALUES ($1,$2,$3,$4,$5,clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour')")
            .bind(&s.org)
            .bind(&account)
            .bind(digest(&SHA256, &raw).as_ref())
            .bind(&value[64..])
            .bind(&s.owner.id)
            .execute(&mut *tx)
            .await
            .expect("expired token");
        tx.commit().await.expect("commit");
        value
    };
    assert_eq!(
        s.probe(&s.owner.id, &s.org, &expired).await,
        (0, false, false)
    );
    // Revoked: through the API, then the SAME context is refused.
    let (_, _, list) = s
        .call(
            &s.owner,
            "GET",
            &s.uri(&format!("/service-accounts/{account}/tokens")),
            &[],
            Value::Null,
        )
        .await;
    let id = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["state"] == "active")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    s.call(
        &s.owner,
        "DELETE",
        &s.uri(&format!("/service-accounts/{account}/tokens/{id}")),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(
        s.probe(&s.owner.id, &s.org, &token).await,
        (0, false, false)
    );
    // No known hash at all: nothing.
    assert_eq!(
        s.probe(&s.owner.id, &s.org, &"00".repeat(32)).await,
        (0, false, false)
    );
}

#[tokio::test]
async fn administering_is_refused_to_a_token_context_by_the_routines_themselves() {
    let Some(s) = scene().await else { return };
    let account = s.account("writes", "reader", &["asset.read"]).await;
    let token = s.token(&account).await;
    let agent = s.env.agent(&s.org).await;
    let attempt = |secret: String| {
        let (s, agent) = (&s, agent.clone());
        async move {
            let mut tx = s.env.db.runtime.begin().await.expect("runtime");
            sqlx::query(SET_CONTEXT)
                .bind(&s.owner.id)
                .bind(&s.org)
                .bind(context_hash(&secret))
                .execute(&mut *tx)
                .await
                .expect("context");
            let label = sqlx::query_scalar::<_, String>(
                "SELECT tarantula.set_agent_binding_label($1,$2,1,'by hand')",
            )
            .bind(&s.org)
            .bind(&agent)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| {
                e.as_database_error()
                    .and_then(|d| d.code().map(|c| c.into_owned()))
            });
            drop(tx);
            let mut tx = s.env.db.runtime.begin().await.expect("runtime");
            sqlx::query(SET_CONTEXT)
                .bind(&s.owner.id)
                .bind(&s.org)
                .bind(context_hash(&secret))
                .execute(&mut *tx)
                .await
                .expect("context");
            let revoke = sqlx::query_scalar::<_, bool>(
                "SELECT tarantula.service_account_revoke($1,'no-such')",
            )
            .bind(&s.org)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| {
                e.as_database_error()
                    .and_then(|d| d.code().map(|c| c.into_owned()))
            });
            (label, revoke)
        }
    };
    // Controle: with the live session of the owner the routines run (the label is changed; the account is not found).
    let (label, revoke) = attempt(s.owner.token.clone()).await;
    assert_eq!(label, Ok("updated".to_owned()));
    assert_eq!(revoke, Err(Some("PTA70".to_owned())));
    // With the context of a valid token both are `42501`.
    let (label, revoke) = attempt(token).await;
    assert_eq!(label, Err(Some("42501".to_owned())));
    assert_eq!(revoke, Err(Some("42501".to_owned())));
}

#[tokio::test]
async fn the_acts_of_a_person_are_refused_to_a_token_by_the_handler_without_the_gate() {
    let Some(s) = scene().await else { return };
    // Without the gate and with `totp_required = false` nothing else stops a token at these handlers: the explicit refusal
    // at their start does (the gate, tested elsewhere, and the TOTP are not in play).
    let mut tx = s.env.owner().await;
    sqlx::query(
        "INSERT INTO tarantula.change_settings(organization_id,totp_required) VALUES ($1,false)",
    )
    .bind(&s.org)
    .execute(&mut *tx)
    .await
    .expect("settings");
    tx.commit().await.expect("commit");
    let account = s
        .account("handlers", "operator", &["asset.read", "asset.create"])
        .await;
    let token = s.token(&account).await;
    let state = || AppState::with_totp_key(s.env.db.runtime.clone(), common::TOTP_KEY);
    let apps: [Router; 3] = [
        tarantula_server::changes_api::routes().with_state(state()),
        tarantula_server::write_authorizations_api::routes().with_state(state()),
        tarantula_server::collections_api::routes().with_state(state()),
    ];
    let org = &s.org;
    let calls: [(usize, &str, String); 8] = [
        (0, "POST", format!("/organizations/{org}/changes/x/confirm")),
        (0, "POST", format!("/organizations/{org}/changes/x/resolve")),
        (0, "POST", format!("/organizations/{org}/changes/x/cancel")),
        (0, "PUT", format!("/organizations/{org}/change-settings")),
        (
            0,
            "POST",
            format!("/organizations/{org}/change-cycle-blocks/x/release"),
        ),
        (1, "PUT", format!("/organizations/{org}/write-policy")),
        (
            2,
            "POST",
            format!("/organizations/{org}/collections/x/cancel"),
        ),
        (
            2,
            "POST",
            format!("/organizations/{org}/collections/x/jobs/y/resolution"),
        ),
    ];
    for (app, method, uri) in calls {
        let headers = [("Idempotency-Key", "k-1"), ("If-Match", "\"1\"")];
        let (status, _, body) =
            call_on(&apps[app], method, &uri, Some(&token), &headers, json!({})).await;
        assert_eq!(
            (status, code_of(&body)),
            (StatusCode::FORBIDDEN, "service_token_not_allowed"),
            "{method} {uri}: {body}"
        );
        // Controle: the owner, as a person, is not refused by this layer (it answers about the request).
        let (status, _, body) = call_on(
            &apps[app],
            method,
            &uri,
            Some(&s.owner.token),
            &headers,
            json!({}),
        )
        .await;
        assert_ne!(
            code_of(&body),
            "service_token_not_allowed",
            "{method} {uri} as a person: {status} {body}"
        );
    }
}

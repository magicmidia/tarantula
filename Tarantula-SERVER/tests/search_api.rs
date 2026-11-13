//! 07-T15 (DEC-134, DEC-105): `GET /api/v1/search`, the global search of the top bar. Real PostgreSQL through the
//! HTTP router with the runtime login (RLS forced). What matters here: nobody finds an asset, an organization or a
//! user that they cannot already read (every negative has a positive control in the same scene), that the three
//! roles that read assets do not read users unless they administer, that a global administrator without a link is
//! audited without the text they typed, and that paging is exact.

mod common;
mod trilha_a;

use axum::http::StatusCode;
use serde_json::Value;
use trilha_a::{Ctx, assert_problem, ctx, owner_tx};

const URI: &str = "/api/v1/search";

/// Percent-encodes what the tests put in a query value.
fn enc(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '.' | '_' => c.to_string(),
            other => other
                .to_string()
                .bytes()
                .map(|b| format!("%{b:02X}"))
                .collect(),
        })
        .collect()
}

struct Scene {
    c: Ctx,
    /// The text every fixture of this scene contains, so a shared database never mixes scenes.
    t: String,
    org_a: String,
    org_b: String,
    admin_a_id: String,
    admin_a: String,
    operator_a: String,
    reader_a: String,
    admin_b: String,
    global_id: String,
    global: String,
    /// Member of both organizations (reader in A, administrator in B).
    both: String,
    alice_id: String,
}

async fn set_display(c: &Ctx, user_id: &str, name: &str) {
    let mut tx = owner_tx(&c.db.migration).await;
    sqlx::query("UPDATE tarantula.users SET display_name=$2 WHERE id=$1")
        .bind(user_id)
        .bind(name)
        .execute(&mut *tx)
        .await
        .expect("display name");
    tx.commit().await.unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn asset(
    c: &Ctx,
    org: &str,
    hostname: &str,
    display: &str,
    ip: Option<&str>,
    tags: &[&str],
    site: Option<&str>,
    deleted: bool,
) -> String {
    let mut tx = owner_tx(&c.db.migration).await;
    let site_id: Option<String> = match site {
        Some(name) => Some(
            sqlx::query_scalar(
                "INSERT INTO tarantula.sites(organization_id,name) VALUES ($1,$2) RETURNING id",
            )
            .bind(org)
            .bind(name)
            .fetch_one(&mut *tx)
            .await
            .expect("site"),
        ),
        None => None,
    };
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.assets(organization_id,hostname,display_name,management_ip,vendor,model,tags,site_id,status,deleted_at,deleted_by) VALUES ($1,$2,$3,$4,'Acme','Model-X',$5::jsonb,$6,CASE WHEN $7 THEN 'decommissioned' ELSE 'planned' END,CASE WHEN $7 THEN clock_timestamp() END,CASE WHEN $7 THEN (SELECT id FROM tarantula.users WHERE is_global_administrator LIMIT 1) END) RETURNING id",
    )
    .bind(org)
    .bind(hostname)
    .bind(display)
    .bind(ip)
    .bind(serde_json::json!(tags))
    .bind(site_id)
    .bind(deleted)
    .fetch_one(&mut *tx)
    .await
    .expect("asset");
    tx.commit().await.expect("commit asset");
    id
}

async fn scene() -> Option<Scene> {
    let c = ctx().await?;
    let t = format!("q{}", common::random_hex());
    let org_a = c.org_named(&format!("Org {t} A")).await;
    let org_b = c.org_named(&format!("Org {t} B")).await;
    let (_, admin_a_id) = c.user("srch-admin-a", false).await;
    c.link(&org_a, &admin_a_id, "organization_administrator")
        .await;
    let admin_a = c.session(&admin_a_id).await;
    let (_, operator_id) = c.user("srch-op-a", false).await;
    c.link(&org_a, &operator_id, "operator").await;
    let operator_a = c.session(&operator_id).await;
    let (_, reader_id) = c.user("srch-rd-a", false).await;
    c.link(&org_a, &reader_id, "reader").await;
    let reader_a = c.session(&reader_id).await;
    let (_, admin_b_id) = c.user("srch-admin-b", false).await;
    c.link(&org_b, &admin_b_id, "organization_administrator")
        .await;
    let admin_b = c.session(&admin_b_id).await;
    let (_, global_id) = c.user("srch-global", true).await;
    let global = c.session(&global_id).await;
    let (_, both_id) = c.user("srch-both", false).await;
    c.link(&org_a, &both_id, "reader").await;
    c.link(&org_b, &both_id, "organization_administrator").await;
    let both = c.session(&both_id).await;
    let (_, alice_id) = c.user("srch-alice", false).await;
    c.link(&org_a, &alice_id, "reader").await;
    set_display(&c, &alice_id, &format!("Alice {t}")).await;
    let (_, bob_id) = c.user("srch-bob", false).await;
    c.link(&org_b, &bob_id, "reader").await;
    set_display(&c, &bob_id, &format!("Bob {t}")).await;

    asset(
        &c,
        &org_a,
        &format!("core-{t}-a1"),
        "Core A1",
        Some("10.1.0.1"),
        &["borda"],
        Some("Matriz"),
        false,
    )
    .await;
    asset(
        &c,
        &org_a,
        "edge-a2",
        &format!("Borda {t}"),
        None,
        &[&format!("tag-{t}")],
        None,
        false,
    )
    .await;
    asset(
        &c,
        &org_a,
        &format!("gone-{t}"),
        "Apagado",
        None,
        &[],
        None,
        true,
    )
    .await;
    asset(
        &c,
        &org_b,
        &format!("core-{t}-b1"),
        "Core B1",
        Some("10.2.0.1"),
        &["borda"],
        None,
        false,
    )
    .await;
    Some(Scene {
        c,
        t,
        org_a,
        org_b,
        admin_a_id,
        admin_a,
        operator_a,
        reader_a,
        admin_b,
        global_id,
        global,
        both,
        alice_id,
    })
}

async fn search(
    s: &Scene,
    token: &str,
    q: &str,
    extra: &str,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    s.c.get(&format!("{URI}?q={}{extra}", enc(q)), token).await
}

fn rows(reply: &(StatusCode, axum::http::HeaderMap, Value)) -> &Vec<Value> {
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);
    reply.2["data"].as_array().expect("data")
}

fn of_type<'a>(rows: &'a [Value], kind: &str) -> Vec<&'a Value> {
    rows.iter().filter(|r| r["type"] == kind).collect()
}

fn titles(rows: &[Value], kind: &str) -> Vec<String> {
    of_type(rows, kind)
        .iter()
        .map(|r| r["title"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn authentication_comes_before_validation() {
    let Some(s) = scene().await else { return };
    // No token and an invalid query: 401, never the 400.
    let anonymous =
        s.c.call(
            "GET",
            &format!("{URI}?q=x&type=bogus"),
            None,
            &[],
            Value::Null,
        )
        .await;
    assert_problem(&anonymous, StatusCode::UNAUTHORIZED, "unauthorized");
    let forged = s.c.get(&format!("{URI}?q={}", s.t), &"0".repeat(64)).await;
    assert_problem(&forged, StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn the_query_is_validated_field_by_field() {
    let Some(s) = scene().await else { return };
    let field = |reply: &(StatusCode, axum::http::HeaderMap, Value), name: &str, code: &str| {
        assert_problem(reply, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(reply.2["errors"][name], code, "{}", reply.2);
    };
    let org = format!("&organization_id={}", s.org_a);
    field(
        &s.c.get(&format!("{URI}?organization_id={}", s.org_a), &s.admin_a)
            .await,
        "q",
        "required",
    );
    field(&search(&s, &s.admin_a, "   ", &org).await, "q", "required");
    field(&search(&s, &s.admin_a, "a", &org).await, "q", "too_short");
    field(
        &search(&s, &s.admin_a, &"x".repeat(65), &org).await,
        "q",
        "too_long",
    );
    field(
        &search(&s, &s.admin_a, "a\u{7}b", &org).await,
        "q",
        "invalid_format",
    );
    field(
        &search(&s, &s.admin_a, &s.t, &format!("{org}&type=bogus")).await,
        "type",
        "invalid_value",
    );
    field(
        &search(&s, &s.admin_a, &s.t, &format!("{org}&cursor=not-hex")).await,
        "cursor",
        "invalid_format",
    );
    // Whoever is not a global administrator must say which organization.
    field(
        &search(&s, &s.admin_a, &s.t, "").await,
        "organization_id",
        "required",
    );
    // Two characters is the minimum and it is accepted (control for the three refusals above).
    assert_eq!(search(&s, &s.admin_a, "co", &org).await.0, StatusCode::OK);
    assert_eq!(
        search(&s, &s.admin_a, &"x".repeat(64), &org).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_member_finds_what_their_organization_has_and_nothing_of_another() {
    let Some(s) = scene().await else { return };
    let org = format!("&organization_id={}", s.org_a);
    let reply = search(&s, &s.reader_a, &s.t, &org).await;
    let found = rows(&reply);
    // Positive control: by hostname, by display name and by tag of org A; never the deleted one.
    let mut hosts = titles(found, "asset");
    hosts.sort();
    assert_eq!(
        hosts,
        vec![format!("core-{}-a1", s.t), "edge-a2".to_owned()],
        "{}",
        reply.2
    );
    // The organization B asset, the B organization and the B user never appear (the reader belongs to A only).
    assert!(
        !reply.2.to_string().contains(&format!("core-{}-b1", s.t)),
        "asset of another organization leaked: {}",
        reply.2
    );
    assert_eq!(
        titles(found, "organization"),
        vec![format!("Org {} A", s.t)],
        "{}",
        reply.2
    );
    // The other organization answers 404 (the same as one that does not exist), and no rows.
    let other = search(
        &s,
        &s.reader_a,
        &s.t,
        &format!("&organization_id={}", s.org_b),
    )
    .await;
    assert_problem(&other, StatusCode::NOT_FOUND, "not_found");
    let missing = search(&s, &s.reader_a, &s.t, "&organization_id=does-not-exist").await;
    assert_problem(&missing, StatusCode::NOT_FOUND, "not_found");
    // Administrator of B sees B, symmetric control: its assets, its organization, and none of A.
    let b = search(
        &s,
        &s.admin_b,
        &s.t,
        &format!("&organization_id={}", s.org_b),
    )
    .await;
    assert_eq!(titles(rows(&b), "asset"), vec![format!("core-{}-b1", s.t)]);
    assert_eq!(
        titles(rows(&b), "organization"),
        vec![format!("Org {} B", s.t)]
    );
    assert!(
        !b.2.to_string().contains(&format!("core-{}-a1", s.t)),
        "{}",
        b.2
    );
}

#[tokio::test]
async fn every_field_of_the_closed_list_matches_and_nothing_else_does() {
    let Some(s) = scene().await else { return };
    let org = format!("&organization_id={}", s.org_a);
    let hosts = |reply: &(StatusCode, axum::http::HeaderMap, Value)| titles(rows(reply), "asset");
    // Display name, IP, site name, vendor, model, tag: each finds the asset (case-insensitive substring).
    let core = vec![format!("core-{}-a1", s.t)];
    assert_eq!(hosts(&search(&s, &s.admin_a, "core a1", &org).await), core);
    assert_eq!(hosts(&search(&s, &s.admin_a, "10.1.0.1", &org).await), core);
    assert_eq!(hosts(&search(&s, &s.admin_a, "matriz", &org).await), core);
    assert_eq!(hosts(&search(&s, &s.admin_a, "BORDA", &org).await).len(), 2);
    assert!(hosts(&search(&s, &s.admin_a, "acme", &org).await).len() >= 2);
    assert!(hosts(&search(&s, &s.admin_a, "model-x", &org).await).len() >= 2);
    // The wildcards of LIKE are ordinary characters: `%` and `_` match nothing that does not contain them.
    assert!(hosts(&search(&s, &s.admin_a, "%%", &org).await).is_empty());
    assert!(hosts(&search(&s, &s.admin_a, "c_re", &org).await).is_empty());
    assert!(hosts(&search(&s, &s.admin_a, "core%a1", &org).await).is_empty());
    // A hostname that really holds the characters is found by exactly them.
    asset(
        &s.c,
        &s.org_a,
        &format!("50%_x-{}", s.t),
        "Literal",
        None,
        &[],
        None,
        false,
    )
    .await;
    assert_eq!(
        hosts(&search(&s, &s.admin_a, &format!("50%_x-{}", s.t), &org).await),
        vec![format!("50%_x-{}", s.t)]
    );
    // The fields the contract keeps out: serial number and custom fields are not searched.
    let mut tx = owner_tx(&s.c.db.migration).await;
    sqlx::query("UPDATE tarantula.assets SET serial_number=$2, custom_fields=jsonb_build_object('segredo',$2::text) WHERE organization_id=$1 AND hostname=$3")
        .bind(&s.org_a)
        .bind(format!("serial-{}", s.t))
        .bind(format!("core-{}-a1", s.t))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(hosts(&search(&s, &s.admin_a, &format!("serial-{}", s.t), &org).await).is_empty());
}

#[tokio::test]
async fn only_administrators_read_users_and_only_the_members_of_their_organization() {
    let Some(s) = scene().await else { return };
    let org = format!("&organization_id={}", s.org_a);
    // Administrator of A: finds alice (member of A), not bob (member of B only).
    let admin = search(&s, &s.admin_a, &s.t, &org).await;
    assert_eq!(
        titles(rows(&admin), "user"),
        vec![format!("Alice {}", s.t)],
        "{}",
        admin.2
    );
    assert!(!admin.2.to_string().contains("Bob"), "{}", admin.2);
    // Operator and reader of A: the same search brings assets and the organization, but no user at all.
    for token in [&s.operator_a, &s.reader_a] {
        let reply = search(&s, token, &s.t, &org).await;
        assert!(of_type(rows(&reply), "user").is_empty(), "{}", reply.2);
        assert_eq!(titles(rows(&reply), "asset").len(), 2, "{}", reply.2);
        // Asked for explicitly, it is a plain 403 (and says nothing about whether alice exists).
        let refused = search(&s, token, &s.t, &format!("{org}&type=user")).await;
        assert_problem(&refused, StatusCode::FORBIDDEN, "forbidden");
        // Control: the same caller asking for the type it can read is served.
        let assets = search(&s, token, &s.t, &format!("{org}&type=asset")).await;
        assert_eq!(titles(rows(&assets), "asset").len(), 2);
    }
    // Administrator of B is not an administrator of A: 404 for A, even naming a user of A.
    let crossing = search(&s, &s.admin_b, "alice", &org).await;
    assert_problem(&crossing, StatusCode::NOT_FOUND, "not_found");
    // Somebody who is in both organizations gets, for each organization, only the role they have there.
    let in_a = search(&s, &s.both, &s.t, &org).await;
    assert!(
        of_type(rows(&in_a), "user").is_empty(),
        "reader of A: {}",
        in_a.2
    );
    let in_b = search(&s, &s.both, &s.t, &format!("&organization_id={}", s.org_b)).await;
    assert_eq!(titles(rows(&in_b), "user"), vec![format!("Bob {}", s.t)]);
    assert!(!in_b.2.to_string().contains("Alice"), "{}", in_b.2);
    // A user never carries an e-mail, and the e-mail is not searchable (the account of alice has one).
    let mut tx = owner_tx(&s.c.db.migration).await;
    sqlx::query("UPDATE tarantula.users SET email=$2 WHERE id=$1")
        .bind(&s.alice_id)
        .bind(format!("{}@example.org", s.t))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let by_mail = search(&s, &s.global, &format!("{}@example", s.t), "").await;
    assert!(rows(&by_mail).is_empty(), "{}", by_mail.2);
    let with_alice = search(&s, &s.admin_a, "alice", &org).await;
    assert!(!with_alice.2.to_string().contains("example.org"));
    assert!(!with_alice.2.to_string().contains("email"));
    assert!(!titles(rows(&with_alice), "user").is_empty());
}

#[tokio::test]
async fn a_member_of_a_suspended_organization_is_refused_and_the_global_administrator_is_not() {
    let Some(s) = scene().await else { return };
    let org = format!("&organization_id={}", s.org_a);
    assert_eq!(search(&s, &s.reader_a, &s.t, &org).await.0, StatusCode::OK);
    let mut tx = owner_tx(&s.c.db.migration).await;
    sqlx::query("UPDATE tarantula.organizations SET status='suspended' WHERE id=$1")
        .bind(&s.org_a)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_problem(
        &search(&s, &s.reader_a, &s.t, &org).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    assert_eq!(search(&s, &s.global, &s.t, &org).await.0, StatusCode::OK);
}

#[tokio::test]
async fn the_global_administrator_reads_everything_and_is_audited_without_the_text() {
    let Some(s) = scene().await else { return };
    // Without an organization: the installation. Both organizations, every asset, both users.
    let all = search(&s, &s.global, &s.t, "").await;
    let found = rows(&all);
    assert_eq!(titles(found, "asset").len(), 3, "{}", all.2);
    assert_eq!(titles(found, "organization").len(), 2, "{}", all.2);
    let mut users = titles(found, "user");
    users.sort();
    assert_eq!(
        users,
        vec![format!("Alice {}", s.t), format!("Bob {}", s.t)]
    );
    // Assets name the organization they belong to (the screen needs it to open them).
    assert!(
        of_type(found, "asset")
            .iter()
            .all(|a| a["organization_id"].is_string() && a["organization_name"].is_string())
    );
    let audits = s.c.audit("search.performed", &s.global_id).await;
    assert_eq!(audits.len(), 1, "{audits:?}");
    assert_eq!(audits[0]["organization_id"], Value::Null);
    assert_eq!(audits[0]["details"]["scope"], "installation");
    assert_eq!(audits[0]["details"]["count"], found.len());
    // What was typed is never recorded.
    let written = s.c.audit_text(&s.global_id).await;
    assert!(
        !written.contains(&s.t),
        "the query text reached the audit trail: {written}"
    );

    // With an organization and WITHOUT a link in it: only that organization, audited with it.
    let scoped = search(
        &s,
        &s.global,
        &s.t,
        &format!("&organization_id={}", s.org_b),
    )
    .await;
    assert_eq!(
        titles(rows(&scoped), "asset"),
        vec![format!("core-{}-b1", s.t)]
    );
    assert_eq!(titles(rows(&scoped), "user"), vec![format!("Bob {}", s.t)]);
    assert!(
        !scoped.2.to_string().contains(&format!("core-{}-a1", s.t)),
        "{}",
        scoped.2
    );
    let audits = s.c.audit("search.performed", &s.global_id).await;
    assert_eq!(audits.len(), 2, "{audits:?}");
    assert_eq!(audits[1]["organization_id"], s.org_b.as_str());
    assert_eq!(audits[1]["details"]["scope"], "organization");
    // With a link (a member read, DEC-105) nothing more is recorded.
    s.c.link(&s.org_b, &s.global_id, "reader").await;
    assert_eq!(
        search(
            &s,
            &s.global,
            &s.t,
            &format!("&organization_id={}", s.org_b)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(s.c.audit("search.performed", &s.global_id).await.len(), 2);
    // Members are not audited at all.
    search(
        &s,
        &s.admin_a,
        &s.t,
        &format!("&organization_id={}", s.org_a),
    )
    .await;
    assert!(
        s.c.audit("search.performed", &s.admin_a_id)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn results_come_by_relevance_and_the_cursor_walks_them_exactly_once() {
    let Some(s) = scene().await else { return };
    let org = format!("&organization_id={}", s.org_a);
    // Exact (rank 0), prefix (rank 1), inside (rank 2); alphabetical inside a rank; the organization is rank 2 too.
    for host in [s.t.clone(), format!("{}-x", s.t), format!("zz-{}", s.t)] {
        asset(&s.c, &s.org_a, &host, "d", None, &[], None, false).await;
    }
    let everything = search(&s, &s.admin_a, &s.t, &format!("{org}&limit=50")).await;
    let order: Vec<(String, String)> = rows(&everything)
        .iter()
        .map(|r| {
            (
                r["type"].as_str().unwrap().to_owned(),
                r["title"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(order[0], ("asset".into(), s.t.clone()), "{order:?}");
    assert_eq!(
        order[1],
        ("asset".into(), format!("{}-x", s.t)),
        "{order:?}"
    );
    // Page by page with limit 2: the same sequence, no repetition, and the last page has no cursor.
    let mut walked = Vec::new();
    let mut cursor = String::new();
    for _ in 0..20 {
        let extra = if cursor.is_empty() {
            format!("{org}&limit=2")
        } else {
            format!("{org}&limit=2&cursor={cursor}")
        };
        let page = search(&s, &s.admin_a, &s.t, &extra).await;
        let data = rows(&page);
        assert!(data.len() <= 2);
        walked.extend(data.iter().map(|r| {
            (
                r["type"].as_str().unwrap().to_owned(),
                r["title"].as_str().unwrap().to_owned(),
            )
        }));
        match page.2["next_cursor"].as_str() {
            Some(next) => cursor = next.to_owned(),
            None => break,
        }
    }
    assert_eq!(walked, order, "paging must reproduce the unpaged order");
    // A cursor from another query is only a position: it cannot widen the scope of the caller.
    let forged = search(
        &s,
        &s.admin_a,
        &s.t,
        &format!("{org}&cursor={}", hex_cursor(0, "", "asset", "")),
    )
    .await;
    assert!(
        !forged.2.to_string().contains(&format!("core-{}-b1", s.t))
            && !forged.2.to_string().contains("Bob"),
        "{}",
        forged.2
    );
    // limit is bounded: 0 and 1000 are adjusted, not refused.
    assert_eq!(
        rows(&search(&s, &s.admin_a, &s.t, &format!("{org}&limit=0")).await).len(),
        1
    );
    assert!(rows(&search(&s, &s.admin_a, &s.t, &format!("{org}&limit=1000")).await).len() <= 50);
}

#[tokio::test]
async fn a_search_that_runs_too_long_answers_503_and_a_free_one_is_served() {
    let Some(s) = scene().await else { return };
    let slow = common::app_with_state(s.c.db.runtime.clone(), |state| {
        state.with_search_timeout_ms(150)
    });
    let uri = format!("{URI}?q={}&organization_id={}", enc(&s.t), s.org_a);
    let ask = || {
        common::send(
            &slow,
            common::request("GET", &uri, Some(&s.admin_a), &[], Value::Null),
        )
    };
    // The statement waits on a table somebody holds (the sites of the join): deterministic, no sleep inside the SQL.
    let mut holder = owner_tx(&s.c.db.migration).await;
    sqlx::query("LOCK TABLE tarantula.sites IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *holder)
        .await
        .expect("lock");
    // Bounded here too: without the timeout the statement would wait for the holder forever.
    let blocked = tokio::time::timeout(std::time::Duration::from_secs(10), ask())
        .await
        .expect("the search must give up by itself (statement_timeout)");
    assert_problem(&blocked, StatusCode::SERVICE_UNAVAILABLE, "search_timeout");
    assert!(
        blocked.1.get("Retry-After").is_some(),
        "the client must be told to wait: {:?}",
        blocked.1
    );
    holder.rollback().await.expect("release");
    // Control: the same search, nobody holding anything, is served (the 503 above was the timeout, not a broken scene).
    let served = ask().await;
    assert_eq!(served.0, StatusCode::OK, "{}", served.2);
    assert!(!served.2["data"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_cursor_with_control_characters_is_a_400_not_a_503() {
    let Some(s) = scene().await else { return };
    let org = format!("&organization_id={}", s.org_a);
    for (key, id) in [
        ("a\u{0}b", "x"),
        ("ok", "x\u{0}"),
        ("ok", "x\u{1f}"),
        ("\u{7f}", "x"),
    ] {
        let cursor = hex_cursor(1, key, "asset", id);
        let reply = search(&s, &s.admin_a, &s.t, &format!("{org}&cursor={cursor}")).await;
        assert_problem(&reply, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(
            reply.2["errors"]["cursor"], "invalid_format",
            "{key:?} {id:?}"
        );
    }
    // Control: a clean cursor of the same shape is accepted.
    let cursor = hex_cursor(1, "ok", "asset", "x");
    let clean = search(&s, &s.admin_a, &s.t, &format!("{org}&cursor={cursor}")).await;
    assert_eq!(clean.0, StatusCode::OK, "{}", clean.2);
}

#[tokio::test]
async fn a_limit_out_of_range_is_adjusted_never_refused() {
    let Some(s) = scene().await else { return };
    let org = format!("&organization_id={}", s.org_a);
    // The scene has 4 rows for administrator A (2 assets, the organization, alice).
    let mut counts = Vec::new();
    for limit in ["3", "-1", "0", "65536", "99999999999999999999", "abc", ""] {
        let reply = search(&s, &s.admin_a, &s.t, &format!("{org}&limit={limit}")).await;
        counts.push((limit, rows(&reply).len()));
    }
    assert_eq!(
        counts,
        vec![
            ("3", 3), // control: a limit in range is honoured
            ("-1", 1),
            ("0", 1),
            ("65536", 4),
            ("99999999999999999999", 4),
            ("abc", 4),
            ("", 4)
        ]
    );
}

#[tokio::test]
async fn the_organization_branch_answers_only_the_one_asked_for() {
    let Some(s) = scene().await else { return };
    let named = |org: &str| format!("&organization_id={org}");
    // `both` belongs to A and B: asking for A must not bring B along (the RLS lets it see both).
    let in_a = search(&s, &s.both, &s.t, &named(&s.org_a)).await;
    assert_eq!(
        titles(rows(&in_a), "organization"),
        vec![format!("Org {} A", s.t)],
        "{}",
        in_a.2
    );
    let in_b = search(&s, &s.both, &s.t, &named(&s.org_b)).await;
    assert_eq!(
        titles(rows(&in_b), "organization"),
        vec![format!("Org {} B", s.t)],
        "{}",
        in_b.2
    );
    // The global administrator naming an organization gets that one too (as the audit says: scope organization).
    let global = search(&s, &s.global, &s.t, &named(&s.org_a)).await;
    assert_eq!(
        titles(rows(&global), "organization"),
        vec![format!("Org {} A", s.t)],
        "{}",
        global.2
    );
    // Control: without an organization the global administrator still sees both.
    let all = search(&s, &s.global, &s.t, "").await;
    assert_eq!(titles(rows(&all), "organization").len(), 2, "{}", all.2);
}

#[tokio::test]
async fn the_audit_of_the_unlinked_global_administrator_is_one_event_per_scope_in_the_window() {
    let Some(s) = scene().await else { return };
    let named = |org: &str| format!("&organization_id={org}");
    // Control: the first search of each scope is audited.
    search(&s, &s.global, &s.t, "").await;
    search(&s, &s.global, &s.t, &named(&s.org_a)).await;
    assert_eq!(s.c.audit("search.performed", &s.global_id).await.len(), 2);
    // The same scopes again, inside the window: nothing more (the box types and asks again).
    for _ in 0..3 {
        search(&s, &s.global, &s.t, "").await;
        search(&s, &s.global, &s.t, &named(&s.org_a)).await;
    }
    let audits = s.c.audit("search.performed", &s.global_id).await;
    assert_eq!(audits.len(), 2, "{audits:?}");
    // A scope not seen yet is audited, and another administrator has their own window.
    search(&s, &s.global, &s.t, &named(&s.org_b)).await;
    assert_eq!(s.c.audit("search.performed", &s.global_id).await.len(), 3);
    let (_, other_id) = s.c.user("srch-global2", true).await;
    let other = s.c.session(&other_id).await;
    search(&s, &other, &s.t, "").await;
    assert_eq!(s.c.audit("search.performed", &other_id).await.len(), 1);
}

/// A syntactically valid cursor: hex of the JSON tuple the SERVER writes (the SERVER never trusts what is in it).
fn hex_cursor(rank: i64, key: &str, kind: &str, id: &str) -> String {
    serde_json::to_vec(&(rank, key, kind, id))
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

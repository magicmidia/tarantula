//! 04-T2: policies, versioned (DEC-019/129 P-40, CONTRATO-OND-04). What this proves against the real
//! database: the lifecycle (draft, published, retired) and the numbering of the revisions; a published
//! revision is frozen for the application role AND for the owner of the schema; the ETag of the draft
//! moves with every save and a publication of a stale one is refused under the lock of the policy; a
//! document that names another organization's site, an abusive expression or a secret is refused whole
//! and stores nothing; an exception needs an explicit validity within the ceiling; a suspended
//! organization changes no policy (the global administrator included); one organization never sees or
//! touches another's; and every mutation is audited without the content of the document. The role
//! table of the routes is in `authorization_matrix.rs`.

mod collection_support;
mod common;
mod org_fixture;
mod policies_support;

use axum::http::{HeaderMap, StatusCode};
use org_fixture::{Env, Person, key};
use policies_support::{Seed, canonical, document, make, unique_name};
use serde_json::{Value, json};
use tarantula_device_model::{Published, parse_source};

type Reply = (StatusCode, HeaderMap, Value);

struct Ctx {
    env: Env,
    org: String,
    admin: Person,
    operator: Person,
    reader: Person,
    other_org: String,
    other_admin: Person,
}

async fn ctx() -> Option<Ctx> {
    let env = Env::new().await?;
    let org = env.org("pol-a").await;
    let other_org = env.org("pol-b").await;
    let admin = env
        .person("pol-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("pol-op", Some((&org, "operator"))).await;
    let reader = env.person("pol-rd", Some((&org, "reader"))).await;
    let other_admin = env
        .person(
            "pol-b-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    Some(Ctx {
        env,
        org,
        admin,
        operator,
        reader,
        other_org,
        other_admin,
    })
}

fn etag(reply: &Reply) -> String {
    reply
        .1
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

fn code(reply: &Reply) -> &str {
    reply.2["code"].as_str().unwrap_or_default()
}

fn sqlstate(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Database(database) => {
            database.code().map(|c| c.into_owned()).unwrap_or_default()
        }
        other => format!("not a database error: {other}"),
    }
}

impl Ctx {
    fn url(&self, tail: &str) -> String {
        format!("/api/v1/organizations/{}{tail}", self.org)
    }

    async fn get(&self, tail: &str, who: &Person) -> Reply {
        self.env
            .call("GET", &self.url(tail), Some(&who.token), &[], Value::Null)
            .await
    }

    /// A mutation with a fresh `Idempotency-Key`.
    async fn send(
        &self,
        method: &str,
        tail: &str,
        who: &Person,
        extra: &[(&str, &str)],
        body: Value,
    ) -> Reply {
        let idem = key();
        let mut headers = vec![("Idempotency-Key", idem.as_str())];
        headers.extend_from_slice(extra);
        self.env
            .call(method, &self.url(tail), Some(&who.token), &headers, body)
            .await
    }

    async fn create(&self, document: Value) -> Reply {
        self.send("POST", "/policies", &self.admin, &[], document)
            .await
    }

    /// Creates a policy through the API and returns its id (the test is about something else).
    async fn policy(&self, label: &str) -> String {
        let reply = self.create(document(&unique_name(label))).await;
        assert_eq!(reply.0, StatusCode::CREATED, "{}", reply.2);
        reply.2["id"].as_str().expect("id").to_owned()
    }

    async fn publish(&self, id: &str, if_match: &str) -> Reply {
        self.send(
            "POST",
            &format!("/policies/{id}/publish"),
            &self.admin,
            &[("If-Match", if_match)],
            Value::Null,
        )
        .await
    }

    async fn put_draft(&self, id: &str, if_match: &str, document: Value) -> Reply {
        self.send(
            "PUT",
            &format!("/policies/{id}/draft"),
            &self.admin,
            &[("If-Match", if_match)],
            document,
        )
        .await
    }

    async fn count(&self, sql: &'static str) -> i64 {
        sqlx::query_scalar(sql)
            .bind(&self.org)
            .fetch_one(&self.env.db.migration)
            .await
            .expect("count")
    }
}

/// A published model with an action `set_ntp(server)` whose id the scope of a policy can name.
async fn model_with_action(env: &Env) -> String {
    let id = format!("p2-{}", common::random_hex());
    let document = json!({
        "schema": "tarantula.model/v1",
        "id": id,
        "identity": {"vendor": "v", "platform": "p", "family": "f"},
        "transports": [{"kind": "ssh"}],
        "flows": {"dump": {"transport": "ssh", "capability": "config.collect", "steps": [
            {"op": "send", "text": "show running-config"},
            {"op": "capture", "name": "config", "until": "[A-Za-z0-9_-]+# ?$"}
        ]}},
        "actions": {"set_ntp": {
            "transport": "ssh",
            "params": {"server": {"type": "string", "pattern": "[0-9.]{7,15}", "max_len": 15}},
            "commands": ["ntp server {{server}}"]
        }},
        "capabilities": ["config.collect"]
    });
    let model = parse_source(document.to_string().as_bytes()).expect("the model parses");
    let bytes = Published::from_model(model)
        .expect("the model is valid")
        .canonical;
    let mut tx = env.owner().await;
    sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, NULL)")
        .bind(&bytes)
        .execute(&mut *tx)
        .await
        .expect("publish the model");
    tx.commit().await.expect("commit the model");
    id
}

// ---------------------------------------------------------------------------------------------
// The lifecycle
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_policy_goes_from_draft_to_published_to_restored_to_retired() {
    let Some(c) = ctx().await else { return };
    let name = unique_name("life");
    let created = c.create(document(&name)).await;
    assert_eq!(created.0, StatusCode::CREATED, "{}", created.2);
    assert_eq!(
        etag(&created),
        "\"1\"",
        "the ETag of a draft is its row version"
    );
    let id = created.2["id"].as_str().unwrap().to_owned();
    assert_eq!(created.2["status"], "active");
    assert_eq!(created.2["current_revision"], Value::Null);
    assert_eq!(created.2["draft"]["revision"], 1);
    assert_eq!(created.2["current"], Value::Null);

    // The only revision of a policy never published is not discarded.
    let discard = c
        .send(
            "DELETE",
            &format!("/policies/{id}/draft"),
            &c.admin,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(
        (discard.0, code(&discard)),
        (StatusCode::CONFLICT, "only_revision")
    );

    let published = c.publish(&id, "\"1\"").await;
    assert_eq!(published.0, StatusCode::OK, "{}", published.2);
    assert_eq!(published.2["current_revision"], 1);
    assert_eq!(published.2["draft"], Value::Null);
    assert_eq!(
        etag(&published),
        format!(
            "\"{}\"",
            published.2["current"]["document_sha256"].as_str().unwrap()
        ),
        "without a draft the ETag is the hash of the current revision"
    );
    // Nothing to save or publish any more.
    assert_eq!(
        c.put_draft(&id, "\"1\"", document(&name)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        c.publish(&id, "\"1\"").await.0,
        StatusCode::NOT_FOUND,
        "no republishing"
    );

    // A second revision: restore the first as a NEW draft, change it, publish it.
    let restored = c
        .send(
            "POST",
            &format!("/policies/{id}/draft"),
            &c.admin,
            &[],
            json!({"from_revision": 1}),
        )
        .await;
    assert_eq!(restored.0, StatusCode::CREATED, "{}", restored.2);
    assert_eq!(restored.2["draft"]["revision"], 2);
    assert_eq!(
        etag(&restored),
        "\"2\"",
        "the counter of the policy goes on: draft 1 used 1, this one is 2 (it does not start again)"
    );
    let again = c
        .send(
            "POST",
            &format!("/policies/{id}/draft"),
            &c.admin,
            &[],
            json!({"from_revision": 1}),
        )
        .await;
    assert_eq!(
        (again.0, code(&again)),
        (StatusCode::CONFLICT, "draft_exists"),
        "one draft at a time"
    );
    let mut changed = document(&name);
    changed["rules"].as_array_mut().unwrap().push(json!({
        "id": "banner", "title": "Banner", "kind": "lines_present",
        "lines": [{"text": "banner motd x", "match": "exact"}]
    }));
    let saved = c.put_draft(&id, &etag(&restored), changed.clone()).await;
    assert_eq!(saved.0, StatusCode::OK, "{}", saved.2);
    assert_eq!(etag(&saved), "\"3\"");
    let second = c.publish(&id, &etag(&saved)).await;
    assert_eq!(second.2["current_revision"], 2, "{}", second.2);

    // The history: newest first, without documents; each revision keeps its own document.
    let history = c.get(&format!("/policies/{id}/revisions"), &c.reader).await;
    assert_eq!(history.0, StatusCode::OK);
    let revisions: Vec<i64> = history.2["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["revision"].as_i64().unwrap())
        .collect();
    assert_eq!(revisions, [2, 1]);
    assert!(history.2["data"][0].get("document").is_none());
    let first = c
        .get(&format!("/policies/{id}/revisions/1"), &c.reader)
        .await;
    assert_eq!(
        first.2["document"]["rules"].as_array().unwrap().len(),
        1,
        "revision 1 was not touched"
    );
    let latest = c
        .get(&format!("/policies/{id}/revisions/2"), &c.reader)
        .await;
    assert_eq!(latest.2["document"]["rules"].as_array().unwrap().len(), 2);
    assert_eq!(
        c.get(&format!("/policies/{id}/revisions/3"), &c.reader)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // The diff between two revisions is a text diff of the document.
    let diff = c
        .get(
            &format!("/policies/{id}/revisions/diff?from=1&to=2"),
            &c.reader,
        )
        .await;
    assert_eq!(diff.0, StatusCode::OK, "{}", diff.2);
    assert_eq!(diff.2["diff"]["identical"], false);
    assert!(diff.2["diff"]["summary"]["added"].as_u64().unwrap() > 0);
    let same = c
        .get(
            &format!("/policies/{id}/revisions/diff?from=2&to=2"),
            &c.reader,
        )
        .await;
    assert_eq!(same.2["diff"]["identical"], true);

    // Restoring revision 1 is a new draft (3) equal to it; publishing makes it revision 3.
    let third = c
        .send(
            "POST",
            &format!("/policies/{id}/draft"),
            &c.admin,
            &[],
            json!({"from_revision": 1}),
        )
        .await;
    assert_eq!(third.2["draft"]["revision"], 3);
    assert_eq!(third.2["draft"]["document"], first.2["document"]);
    assert_eq!(c.publish(&id, &etag(&third)).await.2["current_revision"], 3);
    let missing = c
        .send(
            "POST",
            &format!("/policies/{id}/draft"),
            &c.admin,
            &[],
            json!({"from_revision": 9}),
        )
        .await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);

    // Retired is final: no save, no publication, no restore, no exception; history stays readable.
    let retired = c
        .send(
            "POST",
            &format!("/policies/{id}/retire"),
            &c.admin,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(retired.0, StatusCode::OK, "{}", retired.2);
    assert_eq!(retired.2["status"], "retired");
    for reply in [
        c.send("POST", &format!("/policies/{id}/retire"), &c.admin, &[], Value::Null).await,
        c.send("POST", &format!("/policies/{id}/draft"), &c.admin, &[], json!({"from_revision": 1})).await,
        c.send("POST", &format!("/policies/{id}/exceptions"), &c.admin, &[], json!({
            "asset_id": "a", "reason": "r", "valid_until_unix_seconds": common::now() as i64 + 3600})).await,
    ] {
        assert_eq!((reply.0, code(&reply)), (StatusCode::CONFLICT, "policy_retired"), "{}", reply.2);
    }
    assert_eq!(
        c.get(&format!("/policies/{id}/revisions/3"), &c.reader)
            .await
            .0,
        StatusCode::OK
    );
    // A retired policy can be duplicated: the copy is a new, active policy.
    let copy = c
        .send(
            "POST",
            &format!("/policies/{id}/duplicate"),
            &c.admin,
            &[],
            json!({"name": unique_name("copy")}),
        )
        .await;
    assert_eq!(copy.0, StatusCode::CREATED, "{}", copy.2);
    assert_eq!(copy.2["status"], "active");
    assert_eq!(copy.2["draft"]["revision"], 1);
    assert_eq!(
        copy.2["draft"]["document"]["rules"],
        first.2["document"]["rules"]
    );
    // Listing filters.
    let listed = c.get("/policies?status=retired", &c.reader).await;
    assert!(
        listed.2["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == id.as_str())
    );
    let active = c.get("/policies?status=active&mode=alert", &c.reader).await;
    assert!(
        active.2["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["status"] == "active")
    );
    assert_eq!(
        c.get("/policies?status=bogus", &c.reader).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn the_etag_moves_with_every_save_and_a_stale_one_cannot_publish() {
    let Some(c) = ctx().await else { return };
    let name = unique_name("etag");
    let created = c.create(document(&name)).await;
    let id = created.2["id"].as_str().unwrap().to_owned();
    // What a person reads, then someone else saves, then the first person publishes.
    let read = c.get(&format!("/policies/{id}"), &c.admin).await;
    assert_eq!(etag(&read), "\"1\"");
    let mut other = document(&name);
    other["description"] = json!("another person saved");
    let saved = c.put_draft(&id, "\"1\"", other).await;
    assert_eq!(etag(&saved), "\"2\"", "the ETag changes with EVERY PUT");
    assert_eq!(
        saved.2["draft"]["revision"], 1,
        "the number of the revision does not move: it cannot be the ETag"
    );
    let stale = c.publish(&id, "\"1\"").await;
    assert_eq!(
        (stale.0, code(&stale)),
        (StatusCode::CONFLICT, "policy_draft_changed")
    );
    assert_eq!(
        c.get(&format!("/policies/{id}"), &c.admin).await.2["current_revision"],
        Value::Null,
        "nothing was published"
    );
    // A stale If-Match on a save is 412, a missing one 428.
    let stale_save = c.put_draft(&id, "\"1\"", document(&name)).await;
    assert_eq!(stale_save.0, StatusCode::PRECONDITION_FAILED);
    let idem = key();
    let missing = c
        .env
        .call(
            "PUT",
            &c.url(&format!("/policies/{id}/draft")),
            Some(&c.admin.token),
            &[("Idempotency-Key", idem.as_str())],
            document(&name),
        )
        .await;
    assert_eq!(missing.0, StatusCode::PRECONDITION_REQUIRED);
    // The same for a discard that names the version it saw (it is optional): the stale one is
    // refused, and the draft is still there for the one that names the current version.
    let stale_discard = c
        .send(
            "DELETE",
            &format!("/policies/{id}/draft"),
            &c.admin,
            &[("If-Match", "\"1\"")],
            Value::Null,
        )
        .await;
    assert_eq!(stale_discard.0, StatusCode::PRECONDITION_FAILED);
    assert_eq!(
        c.get(&format!("/policies/{id}"), &c.admin).await.2["draft"]["row_version"],
        2
    );
    // The current one publishes (positive control).
    let fresh = c.publish(&id, "\"2\"").await;
    assert_eq!(fresh.0, StatusCode::OK, "{}", fresh.2);
    assert_eq!(
        fresh.2["current"]["document"]["description"],
        "another person saved"
    );
}

#[tokio::test]
async fn two_publications_of_one_draft_make_one_revision() {
    let Some(c) = ctx().await else { return };
    let id = c.policy("race").await;
    // Hold the lock of the policy from outside: both publications reach it and wait, so the race is
    // not left to the scheduler. Releasing it lets them run one after the other, each deciding on
    // what it finds under the lock.
    let lock_key = format!("tarantula:policy:{id}");
    let mut holder = c.env.db.migration.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(&lock_key)
        .execute(&mut *holder)
        .await
        .unwrap();
    let first = c.publish(&id, "\"1\"");
    let second = c.publish(&id, "\"1\"");
    let release = async {
        for _ in 0..200 {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND ((classid::bigint << 32) | objid::bigint) = hashtextextended($1,0)",
            )
            .bind(&lock_key)
            .fetch_one(&c.env.db.migration)
            .await
            .unwrap();
            if waiting >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND ((classid::bigint << 32) | objid::bigint) = hashtextextended($1,0)",
        )
        .bind(&lock_key)
        .fetch_one(&c.env.db.migration)
        .await
        .unwrap();
        assert_eq!(
            waiting, 2,
            "both publications must be waiting for the lock of the policy"
        );
        holder.commit().await.unwrap();
    };
    let (first, second, ()) = tokio::join!(first, second, release);
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::NOT_FOUND],
        "{} / {}",
        first.2,
        second.2
    );
    let published: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.policy_revisions WHERE policy_id=$1 AND status='published'",
    )
    .bind(&id)
    .fetch_one(&c.env.db.migration)
    .await
    .unwrap();
    assert_eq!(published, 1);
}

// ---------------------------------------------------------------------------------------------
// The history is frozen, in the database, for everybody
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_published_revision_is_frozen_for_the_runtime_and_for_the_owner() {
    let Some(c) = ctx().await else { return };
    let admin_id = c.admin.id.clone();
    let name = unique_name("frozen");
    let id = make(&c.env, &c.org, &admin_id, &name, Seed::PublishedWithDraft).await;
    // Another document of the SAME policy (a document names the policy it belongs to).
    let mut changed = document(&name);
    changed["description"] = json!("changed");
    let other_document = canonical(&changed);

    // The owner, acting as an administrator: every attempt on the published revision is refused by
    // the trigger, not by a missing grant.
    for statement in [
        "UPDATE tarantula.policy_revisions SET canonical=$2 WHERE policy_id=$1 AND revision=1",
        "UPDATE tarantula.policy_revisions SET row_version=row_version+1 WHERE policy_id=$1 AND revision=1",
        "UPDATE tarantula.policy_revisions SET status='draft',published_by=NULL,published_at=NULL WHERE policy_id=$1 AND revision=1",
        // Nothing of the content: rewriting WHO or WHEN is rewriting history too, and it is what a
        // trigger that only guarded the content would let through.
        "UPDATE tarantula.policy_revisions SET updated_at=clock_timestamp() WHERE policy_id=$1 AND revision=1",
        "UPDATE tarantula.policy_revisions SET published_at=clock_timestamp() WHERE policy_id=$1 AND revision=1",
        "UPDATE tarantula.policy_revisions SET author_id=published_by WHERE policy_id=$1 AND revision=1",
        "DELETE FROM tarantula.policy_revisions WHERE policy_id=$1 AND revision=1",
    ] {
        let mut tx = c.env.owner_as(&admin_id).await;
        let query = sqlx::query(statement).bind(&id);
        let query = if statement.contains("$2") {
            query.bind(&other_document)
        } else {
            query
        };
        let error = query.execute(&mut *tx).await.expect_err(statement);
        assert_eq!(sqlstate(&error), "42501", "{statement}: {error}");
    }
    // The identity and the state of the policy are frozen too.
    for statement in [
        "UPDATE tarantula.policies SET name='x' WHERE id=$1",
        "DELETE FROM tarantula.policies WHERE id=$1",
        "DELETE FROM tarantula.policy_state WHERE policy_id=$1",
        "UPDATE tarantula.policy_state SET current_revision=NULL WHERE policy_id=$1",
    ] {
        let mut tx = c.env.owner_as(&admin_id).await;
        let error = sqlx::query(statement)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .expect_err(statement);
        assert_eq!(sqlstate(&error), "42501", "{statement}: {error}");
    }
    // Controls: what is allowed is allowed (a draft is saved one version at a time and discarded).
    let mut tx = c.env.owner_as(&admin_id).await;
    sqlx::query("UPDATE tarantula.policy_revisions SET canonical=$2,row_version=row_version+1 WHERE policy_id=$1 AND status='draft'")
        .bind(&id)
        .bind(&other_document)
        .execute(&mut *tx)
        .await
        .expect("a draft can be saved");
    tx.commit().await.unwrap();
    // A save that skips a row version, a second draft, a gap in the numbering: refused.
    let mut tx = c.env.owner_as(&admin_id).await;
    let error = sqlx::query("UPDATE tarantula.policy_revisions SET canonical=$2,row_version=row_version+2 WHERE policy_id=$1 AND status='draft'")
        .bind(&id)
        .bind(&other_document)
        .execute(&mut *tx)
        .await
        .expect_err("skipped row version");
    assert_eq!(sqlstate(&error), "42501");
    let mut tx = c.env.owner_as(&admin_id).await;
    let error = sqlx::query("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) VALUES ($1,$2,3,'draft',$3)")
        .bind(&c.org)
        .bind(&id)
        .bind(&other_document)
        .execute(&mut *tx)
        .await
        .expect_err("a second draft");
    assert_eq!(
        sqlstate(&error),
        "23505",
        "at most one draft per policy: {error}"
    );
    let mut tx = c.env.owner_as(&admin_id).await;
    sqlx::query("DELETE FROM tarantula.policy_revisions WHERE policy_id=$1 AND status='draft'")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .expect("a draft can be discarded");
    let error = sqlx::query("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) VALUES ($1,$2,5,'draft',$3)")
        .bind(&c.org)
        .bind(&id)
        .bind(&other_document)
        .execute(&mut *tx)
        .await
        .expect_err("a gap");
    assert_eq!(sqlstate(&error), "42501", "{error}");

    // The runtime role has no write privilege at all on these tables.
    for statement in [
        "UPDATE tarantula.policy_revisions SET canonical=$2 WHERE policy_id=$1",
        "DELETE FROM tarantula.policy_revisions WHERE policy_id=$1",
        "UPDATE tarantula.policy_state SET status='retired' WHERE policy_id=$1",
        "UPDATE tarantula.policies SET name='x' WHERE id=$1",
        "DELETE FROM tarantula.policy_exceptions WHERE policy_id=$1",
    ] {
        let mut tx = c.env.runtime_tx(&c.admin, false, &c.org).await;
        let query = sqlx::query(statement).bind(&id);
        let query = if statement.contains("$2") {
            query.bind(&other_document)
        } else {
            query
        };
        let error = query.execute(&mut *tx).await.expect_err(statement);
        assert_eq!(sqlstate(&error), "42501", "{statement}: {error}");
    }
    let mut tx = c.env.runtime_tx(&c.admin, false, &c.org).await;
    let error = sqlx::query("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) VALUES ($1,$2,9,'draft',$3)")
        .bind(&c.org)
        .bind(&id)
        .bind(&other_document)
        .execute(&mut *tx)
        .await
        .expect_err("the runtime does not insert");
    assert_eq!(sqlstate(&error), "42501");
    tx.rollback().await.unwrap();
    let mut tx = c.env.runtime_tx(&c.reader, false, &c.org).await;
    let seen: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.policy_revisions WHERE policy_id=$1")
            .bind(&id)
            .fetch_one(&mut *tx)
            .await
            .expect("a member reads");
    assert_eq!(
        seen, 2,
        "and the reader still reads: the published revision and the draft"
    );
}

#[tokio::test]
async fn the_states_only_move_forward_by_the_api_and_by_sql() {
    let Some(c) = ctx().await else { return };
    let admin_id = c.admin.id.clone();
    let id = make(
        &c.env,
        &c.org,
        &admin_id,
        &unique_name("fsm"),
        Seed::Published,
    )
    .await;
    let retired = c
        .send(
            "POST",
            &format!("/policies/{id}/retire"),
            &c.admin,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(retired.0, StatusCode::OK);
    let document = canonical(&document(&unique_name("fsm")));
    // SQL as the owner: reactivating, a revision for a retired policy, a rewrite of the retirement.
    for statement in [
        "UPDATE tarantula.policy_state SET status='active',retired_at=NULL,retired_by=NULL WHERE policy_id=$1",
        "UPDATE tarantula.policy_state SET retired_by=NULL WHERE policy_id=$1",
    ] {
        let mut tx = c.env.owner_as(&admin_id).await;
        let error = sqlx::query(statement)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .expect_err(statement);
        assert!(
            matches!(sqlstate(&error).as_str(), "42501" | "23514"),
            "{statement}: {error}"
        );
    }
    let mut tx = c.env.owner_as(&admin_id).await;
    let error = sqlx::query("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) VALUES ($1,$2,2,'draft',$3)")
        .bind(&c.org)
        .bind(&id)
        .bind(&document)
        .execute(&mut *tx)
        .await
        .expect_err("a retired policy takes no revision");
    assert_eq!(sqlstate(&error), "42501");
    // A document that names another policy, or another schema, never becomes a revision.
    let live_name = unique_name("fsm-live");
    let live = make(&c.env, &c.org, &admin_id, &live_name, Seed::Published).await;
    let other_schema =
        serde_json::to_vec(&json!({"schema": "tarantula.policy/v2", "name": live_name})).unwrap();
    for wrong in [document.clone(), other_schema] {
        let mut tx = c.env.owner_as(&admin_id).await;
        let error = sqlx::query("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) VALUES ($1,$2,2,'draft',$3)")
            .bind(&c.org)
            .bind(&live)
            .bind(&wrong)
            .execute(&mut *tx)
            .await
            .expect_err("a document that is not of this policy");
        assert_eq!(sqlstate(&error), "22023", "{error}");
    }
    // Control: a document of the policy is a draft.
    let mut tx = c.env.owner_as(&admin_id).await;
    sqlx::query("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) VALUES ($1,$2,2,'draft',$3)")
        .bind(&c.org)
        .bind(&live)
        .bind(canonical(&policies_support::document(&live_name)))
        .execute(&mut *tx)
        .await
        .expect("its own document");
}

// ---------------------------------------------------------------------------------------------
// What the document may name, and what it may not carry
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_site_of_another_organization_is_not_found_and_nothing_is_stored() {
    let Some(c) = ctx().await else { return };
    let own = c.env.site(&c.org).await;
    let foreign = c.env.site(&c.other_org).await;
    let before = c
        .count("SELECT count(*) FROM tarantula.policies WHERE organization_id=$1")
        .await;
    let mut doc = document(&unique_name("scope"));
    doc["scope"] = json!({"sites": [own.clone(), foreign.clone()]});
    let refused = c.create(doc).await;
    assert_eq!(refused.0, StatusCode::NOT_FOUND, "{}", refused.2);
    assert_eq!(
        refused.2["site_index"], 1,
        "it says WHICH entry, never the content"
    );
    assert_eq!(
        c.count("SELECT count(*) FROM tarantula.policies WHERE organization_id=$1")
            .await,
        before,
        "nothing was stored"
    );
    // Controls: the organization's own site, and a scope by tag, are accepted.
    let mut ok = document(&unique_name("scope"));
    ok["scope"] = json!({"sites": [own]});
    assert_eq!(c.create(ok).await.0, StatusCode::CREATED);
    // At publication the same check runs again, on what is about to become history: a draft that got a
    // foreign site by any other road (here, straight into the table) is not published.
    let admin_id = c.admin.id.clone();
    let name = unique_name("scope-late");
    let id = make(&c.env, &c.org, &admin_id, &name, Seed::Draft).await;
    let mut late = document(&name);
    late["scope"] = json!({"sites": [foreign]});
    let mut tx = c.env.owner_as(&admin_id).await;
    sqlx::query(
        "UPDATE tarantula.policy_revisions SET canonical=$2,row_version=2 WHERE policy_id=$1",
    )
    .bind(&id)
    .bind(canonical(&late))
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let refused = c.publish(&id, "\"2\"").await;
    assert_eq!(refused.0, StatusCode::NOT_FOUND, "{}", refused.2);
    let still: String =
        sqlx::query_scalar("SELECT status FROM tarantula.policy_revisions WHERE policy_id=$1")
            .bind(&id)
            .fetch_one(&c.env.db.migration)
            .await
            .unwrap();
    assert_eq!(still, "draft");
    // An unknown model is not found in the catalog of the installation.
    let mut doc = document(&unique_name("scope"));
    doc["scope"] = json!({"models": ["no-such-model"]});
    let unknown = c.create(doc).await;
    assert_eq!(
        (unknown.0, code(&unknown)),
        (StatusCode::UNPROCESSABLE_ENTITY, "model_not_found")
    );
}

#[tokio::test]
async fn a_correction_references_an_action_of_the_models_in_scope() {
    let Some(c) = ctx().await else { return };
    let model = model_with_action(&c.env).await;
    let with = |action: &str, params: Value| {
        let mut doc = document(&unique_name("fix"));
        doc["scope"] = json!({"models": [model.clone()]});
        doc["mode"] = json!("fix_with_approval");
        doc["rules"][0]["remediation"] = json!({"action": action, "params": params});
        doc
    };
    let created = c
        .create(with("set_ntp", json!({"server": "192.0.2.9"})))
        .await;
    assert_eq!(created.0, StatusCode::CREATED, "{}", created.2);
    for (action, params, expected) in [
        (
            "no_such_action",
            json!({"server": "192.0.2.9"}),
            "remediation_action_unknown",
        ),
        ("set_ntp", json!({}), "remediation_params_mismatch"),
        (
            "set_ntp",
            json!({"server": "192.0.2.9", "extra": "x"}),
            "remediation_params_mismatch",
        ),
        (
            "set_ntp",
            json!({"server": "not an address"}),
            "remediation_param_invalid",
        ),
        (
            "set_ntp",
            json!({"server": "1.2.3.4.5.6.7.8.9.10"}),
            "remediation_param_invalid",
        ),
    ] {
        let refused = c.create(with(action, params.clone())).await;
        assert_eq!(
            (refused.0, code(&refused)),
            (StatusCode::UNPROCESSABLE_ENTITY, expected),
            "{action} {params}"
        );
        assert_eq!(refused.2["rule_index"], 0);
    }
    // A correction never carries a command: the field does not exist.
    let mut doc = with("set_ntp", json!({"server": "192.0.2.9"}));
    doc["rules"][0]["remediation"]["commands"] = json!(["ntp server 1.1.1.1"]);
    assert_eq!(c.create(doc).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_abusive_document_is_refused_whole_on_create_and_on_save() {
    let Some(c) = ctx().await else { return };
    let before = c
        .count("SELECT count(*) FROM tarantula.policies WHERE organization_id=$1")
        .await;
    let bad_regex = |source: String| {
        let mut doc = document(&unique_name("regex"));
        doc["rules"][0] =
            json!({"id": "r", "title": "t", "kind": "count", "pattern": source, "min": 1});
        doc
    };
    for (source, expected) in [
        ("a".repeat(513), "pattern_too_long"),
        ("(?=x)y".to_owned(), "pattern_invalid"),
        ("a*".to_owned(), "pattern_matches_empty"),
    ] {
        let refused = c.create(bad_regex(source.clone())).await;
        assert_eq!(refused.0, StatusCode::BAD_REQUEST, "{source}");
        assert_eq!(refused.2["errors"]["document"], expected);
        assert_eq!(refused.2["rule_index"], 0);
    }
    // Controls: the classic catastrophic pattern is harmless in a linear-time engine, and 512 fits.
    assert_eq!(
        c.create(bad_regex("(a+)+$".to_owned())).await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        c.create(bad_regex("a".repeat(512))).await.0,
        StatusCode::CREATED
    );
    // Shape: unknown field, repeated key, another schema, no mode, a scope that is everything by omission.
    let mut unknown = document(&unique_name("shape"));
    unknown["rules"][0]["script"] = json!("rm -rf");
    assert_eq!(
        c.create(unknown).await.2["errors"]["document"],
        "unknown_field"
    );
    let mut other = document(&unique_name("shape"));
    other["schema"] = json!("tarantula.policy/v2");
    assert_eq!(
        c.create(other).await.2["errors"]["document"],
        "unsupported_schema"
    );
    let mut no_mode = document(&unique_name("shape"));
    no_mode.as_object_mut().unwrap().remove("mode");
    assert_eq!(
        c.create(no_mode).await.2["errors"]["document"],
        "missing_field",
        "no default mode: automatic is never implied"
    );
    let mut empty_scope = document(&unique_name("shape"));
    empty_scope["scope"] = json!({});
    assert_eq!(
        c.create(empty_scope).await.2["errors"]["document"],
        "scope_empty"
    );
    let repeated = format!(
        r#"{{"schema":"tarantula.policy/v1","name":"{}","name":"again"}}"#,
        unique_name("dup")
    );
    let idem = key();
    let mut request = common::request(
        "POST",
        &c.url("/policies"),
        Some(&c.admin.token),
        &[("Idempotency-Key", idem.as_str())],
        Value::Null,
    );
    *request.body_mut() = axum::body::Body::from(repeated);
    let reply = common::send(&c.env.app, request).await;
    assert_eq!(reply.0, StatusCode::BAD_REQUEST);
    assert_eq!(reply.2["errors"]["document"], "duplicate_key");
    // The opt-in of a rule needs something to apply.
    let mut auto = document(&unique_name("auto"));
    auto["rules"][0]["auto"] = json!(true);
    assert_eq!(
        c.create(auto).await.2["errors"]["document"],
        "auto_without_remediation"
    );
    // Size: over the ceiling of the document and over the limit of the route.
    let mut big = document(&unique_name("big"));
    big["description"] = json!("x".repeat(256 * 1024));
    assert_eq!(
        c.create(big.clone()).await.2["errors"]["document"],
        "document_too_large"
    );
    big["description"] = json!("x".repeat(300 * 1024));
    assert_eq!(c.create(big).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    // Nothing of that was stored (the two controls above are).
    assert_eq!(
        c.count("SELECT count(*) FROM tarantula.policies WHERE organization_id=$1")
            .await,
        before + 2
    );
    // A save is refused whole too, and the draft keeps its version.
    let name = unique_name("save");
    let created = c.create(document(&name)).await;
    let id = created.2["id"].as_str().unwrap().to_owned();
    let mut abusive = document(&name);
    abusive["rules"][0] =
        json!({"id": "r", "title": "t", "kind": "count", "pattern": "a".repeat(513), "min": 1});
    assert_eq!(
        c.put_draft(&id, "\"1\"", abusive).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        etag(&c.get(&format!("/policies/{id}"), &c.admin).await),
        "\"1\""
    );
    // The name is the identity: a save cannot rename the policy.
    let renamed = c
        .put_draft(&id, "\"1\"", document(&unique_name("renamed")))
        .await;
    assert_eq!(renamed.2["errors"]["document"], "name_immutable");
}

/// Every place a policy or its trace is kept: the revisions, the audit trail and the saved answers. Read
/// as the owner in the GLOBAL context: the audit trail and the saved answers are under row security, and
/// a sweep without a context sees none of their rows (it would count 0 whatever they hold).
async fn sweep(c: &Ctx, needle: &str) -> i64 {
    let like = format!("%{needle}%");
    let mut found = 0;
    let mut tx = c.env.owner().await;
    for sql in [
        "SELECT count(*) FROM tarantula.policy_revisions WHERE convert_from(canonical,'UTF8') LIKE $1",
        "SELECT count(*) FROM tarantula.audit_events WHERE details::text LIKE $1",
        "SELECT count(*) FROM tarantula.organization_idempotency WHERE response_body::text LIKE $1",
        "SELECT count(*) FROM tarantula.policy_exceptions WHERE reason LIKE $1",
    ] {
        let count: i64 = sqlx::query_scalar(sql)
            .bind(&like)
            .fetch_one(&mut *tx)
            .await
            .expect("sweep");
        found += count;
    }
    found
}

/// How many answers saved for a repetition hold `needle` (global context, see `sweep`).
async fn saved_answers_holding(c: &Ctx, needle: &str) -> i64 {
    let mut tx = c.env.owner().await;
    sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.organization_idempotency WHERE response_body::text LIKE $1",
    )
    .bind(format!("%{needle}%"))
    .fetch_one(&mut *tx)
    .await
    .expect("saved answers")
}

#[tokio::test]
async fn a_secret_in_a_literal_value_is_refused_and_leaves_no_trace() {
    let Some(c) = ctx().await else { return };
    let secret = format!("Zq{}Xk", common::random_hex());
    let leaking_line = |line: String| {
        let mut doc = document(&unique_name("secret"));
        doc["rules"][0]["lines"] = json!([{"text": line, "match": "exact"}]);
        doc
    };
    let refused = c
        .create(leaking_line(format!("enable secret {secret}")))
        .await;
    assert_eq!(
        (refused.0, code(&refused)),
        (StatusCode::BAD_REQUEST, "secret_suspected")
    );
    assert_eq!(refused.2["rule_index"], 0);
    assert!(
        !refused.2.to_string().contains(&secret),
        "the answer never repeats it"
    );
    let mut in_param = document(&unique_name("secret"));
    in_param["rules"][0]["remediation"] =
        json!({"action": "set", "params": {"p": format!("password {secret}")}});
    assert_eq!(code(&c.create(in_param).await), "secret_suspected");
    let mut in_fact = document(&unique_name("secret"));
    in_fact["rules"][0] = json!({"id": "f", "title": "t", "kind": "fact", "fact": "f", "op": "equals", "value": format!("token {secret}")});
    assert_eq!(code(&c.create(in_fact).await), "secret_suspected");
    // A save is scanned too, and a published revision never holds it.
    let name = unique_name("secret-save");
    let id = c.create(document(&name)).await.2["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut leaking = leaking_line(format!("enable secret {secret}"));
    leaking["name"] = json!(name);
    assert_eq!(
        code(&c.put_draft(&id, "\"1\"", leaking).await),
        "secret_suspected"
    );
    // An exception's reason too.
    c.publish(&id, "\"1\"").await;
    let asset = c.env.asset(&c.org, "active", &[]).await;
    let reason = c
        .send(
            "POST",
            &format!("/policies/{id}/exceptions"),
            &c.admin,
            &[],
            json!({
            "asset_id": asset, "reason": format!("password {secret}"),
            "valid_until_unix_seconds": common::now() as i64 + 3600}),
        )
        .await;
    assert_eq!(code(&reason), "secret_suspected");
    // The sweep of everything the SERVER keeps finds nothing...
    assert_eq!(sweep(&c, &secret).await, 0);
    // ...and it is a sweep that FINDS the secret when it is there (planted straight into the table).
    let planted = make(
        &c.env,
        &c.org,
        &c.admin.id,
        &unique_name("planted"),
        Seed::Draft,
    )
    .await;
    let mut tx = c.env.owner_as(&c.admin.id).await;
    let mut hidden = document("x");
    hidden["rules"][0]["lines"] =
        json!([{"text": format!("enable secret {secret}"), "match": "exact"}]);
    let name: String = sqlx::query_scalar("SELECT name FROM tarantula.policies WHERE id=$1")
        .bind(&planted)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    hidden["name"] = json!(name);
    sqlx::query(
        "UPDATE tarantula.policy_revisions SET canonical=$2,row_version=2 WHERE policy_id=$1",
    )
    .bind(&planted)
    .bind(canonical(&hidden))
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(
        sweep(&c, &secret).await > 0,
        "the sweep must find a planted secret"
    );
    // Controls: the same document with harmless text is accepted; a pattern is not a value.
    assert_eq!(
        c.create(leaking_line("service password-encryption".to_owned()))
            .await
            .0,
        StatusCode::CREATED
    );
}

// ---------------------------------------------------------------------------------------------
// Exceptions
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_exception_needs_an_explicit_validity_within_the_ceiling() {
    let Some(c) = ctx().await else { return };
    let id = c.policy("exc").await;
    let asset = c.env.asset(&c.org, "active", &[]).await;
    let path = format!("/policies/{id}/exceptions");
    let now = common::now() as i64;
    let post = |body: Value| c.send("POST", &path, &c.admin, &[], body);
    // Not published yet: nothing to except.
    let early =
        post(json!({"asset_id": asset, "reason": "r", "valid_until_unix_seconds": now + 3600}))
            .await;
    assert_eq!(
        (early.0, code(&early)),
        (StatusCode::UNPROCESSABLE_ENTITY, "policy_not_published")
    );
    assert_eq!(c.publish(&id, "\"1\"").await.0, StatusCode::OK);
    // No validity at all, in the past, beyond 180 days: refused; 179 days: accepted (positive control).
    assert_eq!(
        post(json!({"asset_id": asset, "reason": "r"})).await.0,
        StatusCode::BAD_REQUEST
    );
    let past =
        post(json!({"asset_id": asset, "reason": "r", "valid_until_unix_seconds": now - 10})).await;
    assert_eq!(
        (past.0, code(&past)),
        (StatusCode::UNPROCESSABLE_ENTITY, "validity_out_of_range")
    );
    let far = post(
        json!({"asset_id": asset, "reason": "r", "valid_until_unix_seconds": now + 181 * 86_400}),
    )
    .await;
    assert_eq!(
        (far.0, code(&far)),
        (StatusCode::UNPROCESSABLE_ENTITY, "validity_out_of_range")
    );
    let ok = post(json!({"asset_id": asset, "reason": "motivo", "valid_until_unix_seconds": now + 179 * 86_400})).await;
    assert_eq!(ok.0, StatusCode::CREATED, "{}", ok.2);
    assert_eq!(ok.2["state"], "active");
    assert_eq!(ok.2["rule_id"], Value::Null, "all rules");
    // A rule must exist in the current revision; an asset must be of the organization.
    let rule = post(json!({"asset_id": asset, "rule_id": "ntp", "reason": "r", "valid_until_unix_seconds": now + 3600})).await;
    assert_eq!(rule.0, StatusCode::CREATED, "{}", rule.2);
    let unknown = post(json!({"asset_id": asset, "rule_id": "nope", "reason": "r", "valid_until_unix_seconds": now + 3600})).await;
    assert_eq!(
        (unknown.0, code(&unknown)),
        (StatusCode::UNPROCESSABLE_ENTITY, "rule_not_found")
    );
    let foreign_asset = c.env.asset(&c.other_org, "active", &[]).await;
    let foreign = post(
        json!({"asset_id": foreign_asset, "reason": "r", "valid_until_unix_seconds": now + 3600}),
    )
    .await;
    assert_eq!(
        foreign.0,
        StatusCode::NOT_FOUND,
        "an asset of another organization is not found"
    );
    // The database holds the same ceiling and the same silence about the rest, for the owner too.
    let admin_id = c.admin.id.clone();
    for (sql, expected) in [
        (
            "INSERT INTO tarantula.policy_exceptions(organization_id,policy_id,asset_id,reason,valid_until,created_by) VALUES ($1,$2,'a','r',clock_timestamp()+interval '181 days',$3)",
            "42501",
        ),
        (
            "INSERT INTO tarantula.policy_exceptions(organization_id,policy_id,asset_id,reason,valid_until,created_by) VALUES ($1,$2,'a','r',clock_timestamp()-interval '1 minute',$3)",
            "42501",
        ),
        (
            "INSERT INTO tarantula.policy_exceptions(organization_id,policy_id,asset_id,reason,valid_until,created_by) VALUES ($1,$2,'a','r',NULL,$3)",
            "23502",
        ),
    ] {
        let mut tx = c.env.owner_as(&admin_id).await;
        let error = sqlx::query(sql)
            .bind(&c.org)
            .bind(&id)
            .bind(&admin_id)
            .execute(&mut *tx)
            .await
            .expect_err(sql);
        assert_eq!(sqlstate(&error), expected, "{sql}: {error}");
    }
    // Revoking is the only change, once; it is idempotent and audited once.
    let exception = ok.2["id"].as_str().unwrap().to_owned();
    let revoke = c
        .send(
            "DELETE",
            &format!("{path}/{exception}"),
            &c.admin,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(revoke.0, StatusCode::OK, "{}", revoke.2);
    assert_eq!(revoke.2["state"], "revoked");
    let again = c
        .send(
            "DELETE",
            &format!("{path}/{exception}"),
            &c.admin,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(again.0, StatusCode::OK);
    let revocations = c
        .env
        .audit(&c.org)
        .await
        .into_iter()
        .filter(|(action, _)| action == "policy_exception.revoked")
        .count();
    assert_eq!(revocations, 1);
    let mut tx = c.env.owner_as(&admin_id).await;
    let error = sqlx::query("UPDATE tarantula.policy_exceptions SET reason='changed' WHERE id=$1")
        .bind(&exception)
        .execute(&mut *tx)
        .await
        .expect_err("an exception is not edited");
    assert_eq!(sqlstate(&error), "42501");
    let listed = c.get(&format!("{path}?state=active"), &c.reader).await;
    assert_eq!(
        listed.2["data"].as_array().unwrap().len(),
        1,
        "only the rule exception is still active"
    );
    let revoked = c.get(&format!("{path}?state=revoked"), &c.reader).await;
    assert_eq!(revoked.2["data"][0]["id"], exception.as_str());
    assert_eq!(
        c.get(&format!("{path}?state=bogus"), &c.reader).await.0,
        StatusCode::BAD_REQUEST
    );
}

// ---------------------------------------------------------------------------------------------
// Isolation between organizations, roles, suspension
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn one_organization_never_sees_or_touches_anothers_policies() {
    let Some(c) = ctx().await else { return };
    let id = c.policy("mine").await;
    let b_admin_id = c.other_admin.id.clone();
    let theirs = make(
        &c.env,
        &c.other_org,
        &b_admin_id,
        &unique_name("theirs"),
        Seed::Published,
    )
    .await;
    // The administrator of B, in B, naming the id of A's policy; and in A, where B has no vinculo.
    let b_url = |tail: &str| format!("/api/v1/organizations/{}{tail}", c.other_org);
    let probe = c
        .env
        .call(
            "GET",
            &b_url(&format!("/policies/{id}")),
            Some(&c.other_admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(probe.0, StatusCode::NOT_FOUND);
    let probe = c.get(&format!("/policies/{id}"), &c.other_admin).await;
    assert_eq!(
        probe.0,
        StatusCode::NOT_FOUND,
        "not even the organization is visible"
    );
    let keyed = key();
    let write = c
        .env
        .call(
            "POST",
            &b_url(&format!("/policies/{id}/retire")),
            Some(&c.other_admin.token),
            &[("Idempotency-Key", keyed.as_str())],
            Value::Null,
        )
        .await;
    assert_eq!(write.0, StatusCode::NOT_FOUND);
    assert_eq!(
        c.get(&format!("/policies/{theirs}"), &c.admin).await.0,
        StatusCode::NOT_FOUND
    );
    assert!(
        c.get("/policies", &c.admin).await.2["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["id"] != theirs.as_str())
    );
    // The same name in two organizations is fine; in one it is a conflict, ignoring case.
    let shared = unique_name("Shared");
    assert_eq!(c.create(document(&shared)).await.0, StatusCode::CREATED);
    let clash = c.create(document(&shared.to_uppercase())).await;
    assert_eq!(
        (clash.0, code(&clash)),
        (StatusCode::CONFLICT, "policy_name_exists")
    );
    let other = c
        .env
        .call(
            "POST",
            &b_url("/policies"),
            Some(&c.other_admin.token),
            &[("Idempotency-Key", key().as_str())],
            document(&shared),
        )
        .await;
    assert_eq!(other.0, StatusCode::CREATED, "{}", other.2);
    // The database: the row security of the four tables (forced) shows each organization only its own,
    // and the routines refuse an organization that is not the one of the transaction.
    for table in [
        "policies",
        "policy_revisions",
        "policy_state",
        "policy_exceptions",
    ] {
        let forced: bool = sqlx::query_scalar("SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid=('tarantula.'||$1)::regclass")
            .bind(table)
            .fetch_one(&c.env.db.migration)
            .await
            .unwrap();
        assert!(forced, "{table}");
    }
    let mut tx = c.env.runtime_tx(&c.other_admin, false, &c.other_org).await;
    let visible: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.policy_revisions WHERE policy_id=$1")
            .bind(&id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(visible, 0, "B's context does not read A's revisions");
    let own: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.policy_revisions WHERE policy_id=$1")
            .bind(&theirs)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(own, 1, "control: B's context reads its own");
    // The runtime pool has two connections: give each one back before taking the next.
    tx.rollback().await.unwrap();
    let mut tx = c.env.runtime_tx(&c.other_admin, false, &c.other_org).await;
    let error = sqlx::query("SELECT tarantula.policy_retire($1,$2)")
        .bind(&c.org)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .expect_err("the context is B's, the target is A's");
    assert_eq!(sqlstate(&error), "PTA20");
    tx.rollback().await.unwrap();
    // A routine called by someone who is not an administrator of the organization refuses, whatever
    // the route did: the role is decided in the database too.
    for person in [&c.operator, &c.reader] {
        let mut tx = c.env.runtime_tx(person, false, &c.org).await;
        let error = sqlx::query("SELECT tarantula.policy_retire($1,$2)")
            .bind(&c.org)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .expect_err("not an administrator");
        assert_eq!(sqlstate(&error), "42501", "{}", person.username);
        tx.rollback().await.unwrap();
    }
    let mut tx = c.env.runtime_tx(&c.admin, false, &c.org).await;
    sqlx::query("SELECT tarantula.policy_retire($1,$2)")
        .bind(&c.org)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .expect("control: the administrator of the organization retires");
}

#[tokio::test]
async fn operators_and_readers_read_and_never_write_policies() {
    let Some(c) = ctx().await else { return };
    let id = c.policy("roles").await;
    for person in [&c.operator, &c.reader] {
        assert_eq!(
            c.get(&format!("/policies/{id}"), person).await.0,
            StatusCode::OK,
            "{}",
            person.username
        );
        assert_eq!(c.get("/policies", person).await.0, StatusCode::OK);
        let write = c
            .send(
                "POST",
                &format!("/policies/{id}/retire"),
                person,
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(
            (write.0, code(&write)),
            (StatusCode::FORBIDDEN, "forbidden"),
            "{}",
            person.username
        );
        let create = c
            .send(
                "POST",
                "/policies",
                person,
                &[],
                document(&unique_name("x")),
            )
            .await;
        assert_eq!(create.0, StatusCode::FORBIDDEN);
    }
    // Without a session: 401 before anything else.
    let anonymous = c
        .env
        .call("GET", &c.url("/policies"), None, &[], Value::Null)
        .await;
    assert_eq!(anonymous.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_suspended_organization_changes_no_policy_except_that_the_global_administrator_may_reduce()
 {
    let Some(c) = ctx().await else { return };
    let id = c.policy("susp").await;
    let kept = c.policy("susp-kept").await;
    let global = c.env.global_person("pol-global").await;
    // A published policy with a live exception, made while the organization was active.
    assert_eq!(c.publish(&id, "\"1\"").await.0, StatusCode::OK);
    let asset = c.env.asset(&c.org, "active", &[]).await;
    let exception = c
        .send(
            "POST",
            &format!("/policies/{id}/exceptions"),
            &c.admin,
            &[],
            json!({"asset_id": asset, "reason": "r", "valid_until_unix_seconds": common::now() as i64 + 3600}),
        )
        .await;
    assert_eq!(exception.0, StatusCode::CREATED, "{}", exception.2);
    let exception_id = exception.2["id"].as_str().unwrap().to_owned();
    c.env.set_org_status(&c.org, "suspended").await;
    let before = c.env.audit(&c.org).await.len();
    // Nothing that creates, edits or publishes: for the administrator of the organization (who has no
    // access at all) and for the global one.
    for person in [&c.admin, &global] {
        let creates = c
            .send(
                "POST",
                "/policies",
                person,
                &[],
                document(&unique_name("s")),
            )
            .await;
        assert_eq!(creates.0, StatusCode::FORBIDDEN, "{}", person.username);
        let restores = c
            .send(
                "POST",
                &format!("/policies/{id}/draft"),
                person,
                &[],
                json!({"from_revision": 1}),
            )
            .await;
        assert_eq!(restores.0, StatusCode::FORBIDDEN, "{}", person.username);
        let excepts = c
            .send(
                "POST",
                &format!("/policies/{id}/exceptions"),
                person,
                &[],
                json!({"asset_id": asset, "reason": "r", "valid_until_unix_seconds": common::now() as i64 + 3600}),
            )
            .await;
        assert_eq!(excepts.0, StatusCode::FORBIDDEN, "{}", person.username);
    }
    // The administrator of a suspended organization cannot even reduce: only the global one.
    for tail in [
        format!("/policies/{kept}/retire"),
        format!("/policies/{id}/exceptions/{exception_id}"),
    ] {
        let method = if tail.ends_with("retire") {
            "POST"
        } else {
            "DELETE"
        };
        let reply = c.send(method, &tail, &c.admin, &[], Value::Null).await;
        assert_eq!(reply.0, StatusCode::FORBIDDEN, "{tail}");
    }
    // Reading stays for the global administrator, audited because it has no active vinculo (DEC-105);
    // a member of a suspended organization has no access at all.
    assert_eq!(
        c.get(&format!("/policies/{id}"), &global).await.0,
        StatusCode::OK
    );
    assert_eq!(
        c.get(&format!("/policies/{id}"), &c.admin).await.0,
        StatusCode::FORBIDDEN
    );
    // The database refuses what only the routes let through, whoever the caller is: saving a draft in
    // a suspended organization is PTA30 for the global administrator too.
    let mut tx = c.env.runtime_tx(&global, true, &c.org).await;
    let error = sqlx::query("SELECT tarantula.policy_draft_restore($1,$2,1)")
        .bind(&c.org)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .expect_err("suspended");
    assert_eq!(sqlstate(&error), "PTA30");
    // What only REDUCES what is in force is allowed to the global administrator: revoking the
    // exception and retiring the policy (audited, with the same identifiers).
    let revoked = c
        .send(
            "DELETE",
            &format!("/policies/{id}/exceptions/{exception_id}"),
            &global,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(revoked.0, StatusCode::OK, "{}", revoked.2);
    assert_eq!(revoked.2["state"], "revoked");
    let retired = c
        .send(
            "POST",
            &format!("/policies/{id}/retire"),
            &global,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(retired.0, StatusCode::OK, "{}", retired.2);
    assert_eq!(retired.2["status"], "retired");
    let audit = c.env.audit(&c.org).await;
    let actions: Vec<&str> = audit
        .iter()
        .skip(before)
        .map(|(action, _)| action.as_str())
        .collect();
    for expected in ["policy.read", "policy_exception.revoked", "policy.retired"] {
        assert!(actions.contains(&expected), "{expected} in {actions:?}");
    }
    c.env.set_org_status(&c.org, "active").await;
    let write = c
        .send(
            "POST",
            &format!("/policies/{kept}/retire"),
            &c.admin,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(
        write.0,
        StatusCode::OK,
        "control: the same request works once the organization is active"
    );
}

// ---------------------------------------------------------------------------------------------
// Idempotency and audit
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_repeated_key_returns_the_same_answer_and_another_content_is_a_conflict() {
    let Some(c) = ctx().await else { return };
    let name = unique_name("idem");
    let keyed = key();
    let (cc, kk) = (&c, &keyed);
    let call = |body: Value| async move {
        cc.env
            .call(
                "POST",
                &cc.url("/policies"),
                Some(&cc.admin.token),
                &[("Idempotency-Key", kk.as_str())],
                body,
            )
            .await
    };
    let first = call(document(&name)).await;
    assert_eq!(first.0, StatusCode::CREATED);
    let replay = call(document(&name)).await;
    assert_eq!(
        (replay.0, &replay.2["id"]),
        (StatusCode::CREATED, &first.2["id"]),
        "the same answer, not a second policy"
    );
    assert_eq!(etag(&replay), etag(&first));
    let mut changed = document(&name);
    changed["description"] = json!("another content");
    let conflict = call(changed).await;
    assert_eq!(
        (conflict.0, code(&conflict)),
        (StatusCode::CONFLICT, "idempotency_conflict")
    );
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.policies WHERE organization_id=$1 AND name=$2",
    )
    .bind(&c.org)
    .bind(&name)
    .fetch_one(&c.env.db.migration)
    .await
    .unwrap();
    assert_eq!(stored, 1);
    let no_key = c
        .env
        .call(
            "POST",
            &c.url("/policies"),
            Some(&c.admin.token),
            &[],
            document(&unique_name("n")),
        )
        .await;
    assert_eq!(
        no_key.0,
        StatusCode::BAD_REQUEST,
        "a mutation needs an Idempotency-Key"
    );
}

#[tokio::test]
async fn every_mutation_is_audited_with_identifiers_and_never_the_document() {
    let Some(c) = ctx().await else { return };
    let marker = format!("marker{}", common::random_hex());
    let name = unique_name("audit");
    let mut doc = document(&name);
    doc["rules"][0]["lines"] =
        json!([{"text": format!("snmp-server location {marker}"), "match": "exact"}]);
    doc["description"] = json!(format!("descricao {marker}"));
    let created = c.create(doc.clone()).await;
    let id = created.2["id"].as_str().unwrap().to_owned();
    c.publish(&id, "\"1\"").await;
    let restored = c
        .send(
            "POST",
            &format!("/policies/{id}/draft"),
            &c.admin,
            &[],
            json!({"from_revision": 1}),
        )
        .await;
    doc["description"] = json!(format!("outra {marker}"));
    let saved = c.put_draft(&id, &etag(&restored), doc).await;
    assert_eq!(saved.0, StatusCode::OK, "{}", saved.2);
    c.send(
        "DELETE",
        &format!("/policies/{id}/draft"),
        &c.admin,
        &[],
        Value::Null,
    )
    .await;
    let copy = c
        .send(
            "POST",
            &format!("/policies/{id}/duplicate"),
            &c.admin,
            &[],
            json!({"name": unique_name("audit-copy")}),
        )
        .await;
    assert_eq!(copy.0, StatusCode::CREATED, "{}", copy.2);
    let asset = c.env.asset(&c.org, "active", &[]).await;
    let exception = c
        .send("POST", &format!("/policies/{id}/exceptions"), &c.admin, &[], json!({
            "asset_id": asset, "reason": format!("motivo {marker}"), "valid_until_unix_seconds": common::now() as i64 + 3600}))
        .await;
    let exception_id = exception.2["id"].as_str().unwrap().to_owned();
    c.send(
        "DELETE",
        &format!("/policies/{id}/exceptions/{exception_id}"),
        &c.admin,
        &[],
        Value::Null,
    )
    .await;
    c.send(
        "POST",
        &format!("/policies/{id}/retire"),
        &c.admin,
        &[],
        Value::Null,
    )
    .await;
    let audit = c.env.audit(&c.org).await;
    let actions: Vec<&str> = audit.iter().map(|(action, _)| action.as_str()).collect();
    for expected in [
        "policy.created",
        "policy.published",
        "policy.draft_restored",
        "policy.draft_updated",
        "policy.draft_discarded",
        "policy.duplicated",
        "policy_exception.created",
        "policy_exception.revoked",
        "policy.retired",
    ] {
        assert!(
            actions.contains(&expected),
            "{expected} missing from {actions:?}"
        );
    }
    // Identifiers and counts, never the document (the marker is in the lines, the description and the reason).
    let trail: String = audit
        .iter()
        .filter(|(a, _)| a.starts_with("policy"))
        .map(|(_, d)| d.to_string())
        .collect();
    assert!(trail.contains(&id));
    assert!(
        !trail.contains(&marker),
        "the audit carries no content of the document"
    );
    // The controls of the sweep: the marker IS in the revisions, and the sweep finds it.
    assert!(sweep(&c, &marker).await >= 1);
    let mut tx = c.env.owner().await;
    let trail_marker: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND details::text LIKE $2")
        .bind(&c.org)
        .bind(format!("%{marker}%"))
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(trail_marker, 0);
    let trail_id: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND details::text LIKE $2")
        .bind(&c.org)
        .bind(format!("%{id}%"))
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(
        trail_id > 0,
        "control: the same count sees the trail of the policy"
    );
}

// ---------------------------------------------------------------------------------------------
// Review of the Senior (0201)
// ---------------------------------------------------------------------------------------------

impl Ctx {
    async fn restore(&self, id: &str, from_revision: i64) -> Reply {
        self.send(
            "POST",
            &format!("/policies/{id}/draft"),
            &self.admin,
            &[],
            json!({"from_revision": from_revision}),
        )
        .await
    }

    async fn discard(&self, id: &str, if_match: Option<&str>) -> Reply {
        let extra: Vec<(&str, &str)> = if_match.map(|v| ("If-Match", v)).into_iter().collect();
        self.send(
            "DELETE",
            &format!("/policies/{id}/draft"),
            &self.admin,
            &extra,
            Value::Null,
        )
        .await
    }
}

/// ABA: a person read a draft with a version; someone else made ANOTHER draft that used to carry the
/// same number. What the first person read must never be accepted for the second draft.
#[tokio::test]
async fn a_version_that_was_read_is_never_handed_out_again() {
    let Some(c) = ctx().await else { return };
    let name = unique_name("aba");
    let created = c.create(document(&name)).await;
    let id = created.2["id"].as_str().unwrap().to_owned();
    assert_eq!(c.publish(&id, &etag(&created)).await.0, StatusCode::OK);

    // (1) A reads draft 2; B discards it and restores revision 1: draft 2 AGAIN, another draft.
    let first = c.restore(&id, 1).await;
    assert_eq!(first.0, StatusCode::CREATED, "{}", first.2);
    let read_by_a = etag(&first);
    assert_eq!(c.discard(&id, None).await.0, StatusCode::OK);
    let second = c.restore(&id, 1).await;
    assert_eq!(second.2["draft"]["revision"], first.2["draft"]["revision"]);
    assert_ne!(
        etag(&second),
        read_by_a,
        "same number of revision, another draft: another version"
    );
    let stale_save = c.put_draft(&id, &read_by_a, document(&name)).await;
    assert_eq!(stale_save.0, StatusCode::PRECONDITION_FAILED);
    let stale_publish = c.publish(&id, &read_by_a).await;
    assert_eq!(
        (stale_publish.0, code(&stale_publish)),
        (StatusCode::CONFLICT, "policy_draft_changed")
    );
    assert_eq!(
        c.discard(&id, Some(&read_by_a)).await.0,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        c.get(&format!("/policies/{id}"), &c.admin).await.2["draft"]["revision"],
        2,
        "nothing of that touched the draft"
    );
    assert_eq!(
        c.publish(&id, &etag(&second)).await.0,
        StatusCode::OK,
        "control: the version of the draft that exists publishes it"
    );

    // (2) A reads draft 3; B publishes it and restores revision 1: draft 4, again with a fresh version.
    let third = c.restore(&id, 1).await;
    let read_by_a = etag(&third);
    assert_eq!(c.publish(&id, &read_by_a).await.0, StatusCode::OK);
    let fourth = c.restore(&id, 1).await;
    assert_eq!(fourth.2["draft"]["revision"], 4);
    assert_ne!(etag(&fourth), read_by_a);
    let stale_save = c.put_draft(&id, &read_by_a, document(&name)).await;
    assert_eq!(stale_save.0, StatusCode::PRECONDITION_FAILED);
    let stale_publish = c.publish(&id, &read_by_a).await;
    assert_eq!(
        (stale_publish.0, code(&stale_publish)),
        (StatusCode::CONFLICT, "policy_draft_changed")
    );
    assert_eq!(
        c.discard(&id, Some(&read_by_a)).await.0,
        StatusCode::PRECONDITION_FAILED
    );
    let mut changed = document(&name);
    changed["description"] = json!("saved with the version that exists");
    let saved = c.put_draft(&id, &etag(&fourth), changed).await;
    assert_eq!(saved.0, StatusCode::OK, "{}", saved.2);

    // The counter is the policy's, in the database, and it is not for the caller to move: the owner
    // cannot take it back (a version would be handed out twice) or skip.
    let admin_id = c.admin.id.clone();
    let seq: i64 =
        sqlx::query_scalar("SELECT draft_seq FROM tarantula.policy_state WHERE policy_id=$1")
            .bind(&id)
            .fetch_one(&c.env.db.migration)
            .await
            .unwrap();
    assert_eq!(
        format!("\"{seq}\""),
        etag(&saved),
        "the ETag of the draft is the counter"
    );
    for statement in [
        "UPDATE tarantula.policy_state SET draft_seq=draft_seq-1 WHERE policy_id=$1",
        "UPDATE tarantula.policy_state SET draft_seq=draft_seq+2 WHERE policy_id=$1",
        "UPDATE tarantula.policy_state SET draft_seq=draft_seq+1,current_revision=1 WHERE policy_id=$1",
    ] {
        let mut tx = c.env.owner_as(&admin_id).await;
        let error = sqlx::query(statement)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .expect_err(statement);
        assert_eq!(sqlstate(&error), "42501", "{statement}: {error}");
    }
    // A draft that the owner inserts after a discard is born with the NEXT value, not with 1.
    let mut tx = c.env.owner_as(&admin_id).await;
    sqlx::query("DELETE FROM tarantula.policy_revisions WHERE policy_id=$1 AND status='draft'")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let born: i64 = sqlx::query_scalar("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical,row_version) VALUES ($1,$2,4,'draft',$3,1) RETURNING row_version")
        .bind(&c.org)
        .bind(&id)
        .bind(canonical(&document(&name)))
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        born,
        seq + 1,
        "whatever the caller writes, the counter decides"
    );
}

#[tokio::test]
async fn the_four_tables_refuse_truncate() {
    let Some(c) = ctx().await else { return };
    // The four tables, each with ONE statement-level BEFORE TRUNCATE trigger that is the refusing
    // function (read from the catalog: a TRUNCATE on the real tables would hold an exclusive lock that
    // every other test of the suite is using, and a parent may be refused by a child's trigger, which
    // would hide a missing one).
    let covered: Vec<String> = sqlx::query_scalar("SELECT c.relname::text FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE t.tgfoid='tarantula.policy_refuse_truncate()'::regprocedure AND (t.tgtype & 35) = 34 ORDER BY 1")
        .fetch_all(&c.env.db.migration)
        .await
        .unwrap();
    assert_eq!(
        covered,
        [
            "policies",
            "policy_exceptions",
            "policy_revisions",
            "policy_state"
        ]
    );
    // And the function is what refuses, for the owner: on a scratch table of its own (rolled back).
    let mut tx = c.env.owner_as(&c.admin.id).await;
    sqlx::query("CREATE TEMP TABLE scratch_with(x int)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("CREATE TEMP TABLE scratch_without(x int)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("CREATE TRIGGER scratch_no_truncate BEFORE TRUNCATE ON scratch_with FOR EACH STATEMENT EXECUTE FUNCTION tarantula.policy_refuse_truncate()")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("TRUNCATE scratch_without")
        .execute(&mut *tx)
        .await
        .expect("control: a table without the trigger is truncated");
    let error = sqlx::query("TRUNCATE scratch_with")
        .execute(&mut *tx)
        .await
        .expect_err("the function refuses");
    assert_eq!(sqlstate(&error), "42501", "{error}");
    drop(tx);
}

/// What a publication may state: nothing. The mode and the count are the ones derived from the document
/// when it was saved, whatever the owner writes in the same statement.
#[tokio::test]
async fn a_publication_keeps_what_was_derived_from_the_document() {
    let Some(c) = ctx().await else { return };
    let admin_id = c.admin.id.clone();
    let id = make(
        &c.env,
        &c.org,
        &admin_id,
        &unique_name("derived"),
        Seed::Draft,
    )
    .await;
    let mut tx = c.env.owner_as(&admin_id).await;
    sqlx::query("UPDATE tarantula.policy_revisions SET status='published',mode='fix_automatically',rule_count=7,updated_at='2000-01-01' WHERE policy_id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .expect("the publication itself is allowed");
    tx.commit().await.unwrap();
    let (mode, count, status, newer): (String, i32, String, bool) = sqlx::query_as(
        "SELECT mode,rule_count,status,updated_at>'2001-01-01' FROM tarantula.policy_revisions WHERE policy_id=$1",
    )
    .bind(&id)
    .fetch_one(&c.env.db.migration)
    .await
    .unwrap();
    assert_eq!(status, "published", "control: it was published");
    assert_eq!(mode, "alert", "the mode is the one of the document");
    assert_eq!(count, 1);
    assert!(newer, "and updated_at is not whatever the caller wrote");
}

#[tokio::test]
async fn a_secret_inside_a_regular_expression_is_refused_and_a_pattern_is_not() {
    let Some(c) = ctx().await else { return };
    let with = |rule: Value| {
        let mut doc = document(&unique_name("rx"));
        doc["rules"][0] = rule;
        doc
    };
    let leaking = [
        json!({"id":"a","title":"t","kind":"lines_absent","lines":[{"text":"snmp-server community s3cr3t RO","match":"regex"}]}),
        json!({"id":"a","title":"t","kind":"lines_absent","lines":[{"text":"^enable secret hunter2hunter2$","match":"regex"}]}),
        json!({"id":"a","title":"t","kind":"block_present","open":"^snmp-server community s3cr3t RO",
               "extent":{"by":"indent"}}),
        json!({"id":"a","title":"t","kind":"block_present","open":"^router","extent":{"by":"delimiter","close":"password hunter2hunter2"}}),
        json!({"id":"a","title":"t","kind":"block_present","open":"^router","extent":{"by":"indent"},
               "forbids":[{"text":"token abcdefgh1234","match":"regex"}]}),
        json!({"id":"a","title":"t","kind":"count","pattern":"password hunter2hunter2","min":1}),
        json!({"id":"a","title":"t","kind":"fact","fact":"banner","op":"matches","value":"enable secret hunter2hunter2"}),
    ];
    for rule in leaking {
        let refused = c.create(with(rule.clone())).await;
        assert_eq!(
            (refused.0, code(&refused)),
            (StatusCode::BAD_REQUEST, "secret_suspected"),
            "{rule}"
        );
        assert_eq!(refused.2["rule_index"], 0);
        assert!(!refused.2.to_string().contains("hunter2"));
    }
    // Controls: the same shapes with a real pattern (the part that is not a literal is not a value).
    let clean = [
        json!({"id":"a","title":"t","kind":"lines_absent","lines":[{"text":"enable secret \\S+","match":"regex"}]}),
        json!({"id":"a","title":"t","kind":"lines_absent","lines":[{"text":"^snmp-server community \\S+ RO$","match":"regex"}]}),
        json!({"id":"a","title":"t","kind":"count","pattern":"^interface \\S+$","min":1}),
        json!({"id":"a","title":"t","kind":"fact","fact":"banner","op":"matches","value":"^enable secret \\S+$"}),
    ];
    for rule in clean {
        let created = c.create(with(rule.clone())).await;
        assert_eq!(created.0, StatusCode::CREATED, "{rule}: {}", created.2);
    }
    // A save is scanned the same way.
    let name = unique_name("rx-save");
    let id = c.create(document(&name)).await.2["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut leaking = with(
        json!({"id":"a","title":"t","kind":"lines_absent","lines":[{"text":"snmp-server community s3cr3t RO","match":"regex"}]}),
    );
    leaking["name"] = json!(name);
    assert_eq!(
        code(&c.put_draft(&id, "\"1\"", leaking).await),
        "secret_suspected"
    );
}

#[tokio::test]
async fn a_repeated_request_is_answered_from_what_was_saved_without_the_document() {
    let Some(c) = ctx().await else { return };
    let marker = format!("marker{}", common::random_hex());
    let name = unique_name("slim");
    let mut doc = document(&name);
    doc["description"] = json!(format!("descricao {marker}"));
    let keyed = key();
    let (cc, kk) = (&c, &keyed);
    let call = |body: Value| async move {
        cc.env
            .call(
                "POST",
                &cc.url("/policies"),
                Some(&cc.admin.token),
                &[("Idempotency-Key", kk.as_str())],
                body,
            )
            .await
    };
    let first = call(doc.clone()).await;
    assert_eq!(first.0, StatusCode::CREATED, "{}", first.2);
    assert_eq!(
        first.2["draft"]["document"]["description"],
        format!("descricao {marker}"),
        "the answer to the caller carries the document"
    );
    // What is KEPT for the repetition is the summary: the document is in the revision, once.
    assert_eq!(
        saved_answers_holding(&c, &marker).await,
        0,
        "the saved answer holds no document"
    );
    // The control of that count: it does see a saved answer (the one of this very request, by its id).
    let id = first.2["id"].as_str().unwrap();
    assert_eq!(
        saved_answers_holding(&c, id).await,
        1,
        "the count sees the saved answer"
    );
    let replay = call(doc).await;
    assert_eq!(
        (replay.0, &replay.2["id"]),
        (StatusCode::CREATED, &first.2["id"])
    );
    assert_eq!(etag(&replay), etag(&first), "the ETag survives the summary");
    assert_eq!(replay.2["draft"]["revision"], 1);
    assert_eq!(
        replay.2["draft"].get("document"),
        None,
        "the repetition answers with the summary"
    );
    assert!(
        sweep(&c, &marker).await >= 1,
        "control: the revision has it"
    );
}

/// The repetition of a request that was served is answered from what was saved, even when a thing the
/// request named is gone by now (it must not become a `404`).
#[tokio::test]
async fn a_repeated_request_does_not_look_at_the_world_again() {
    let Some(c) = ctx().await else { return };
    let site = c.env.site(&c.org).await;
    let name = unique_name("again");
    let mut doc = document(&name);
    doc["scope"] = json!({"sites": [site.clone()]});
    let keyed = key();
    let (cc, kk) = (&c, &keyed);
    let create = |body: Value| async move {
        cc.env
            .call(
                "POST",
                &cc.url("/policies"),
                Some(&cc.admin.token),
                &[("Idempotency-Key", kk.as_str())],
                body,
            )
            .await
    };
    let first = create(doc.clone()).await;
    assert_eq!(first.0, StatusCode::CREATED, "{}", first.2);
    let id = first.2["id"].as_str().unwrap().to_owned();
    let save_key = key();
    let (sk, ident) = (&save_key, &id);
    let save = |body: Value| async move {
        cc.env
            .call(
                "PUT",
                &cc.url(&format!("/policies/{ident}/draft")),
                Some(&cc.admin.token),
                &[("Idempotency-Key", sk.as_str()), ("If-Match", "\"1\"")],
                body,
            )
            .await
    };
    let mut changed = doc.clone();
    changed["description"] = json!("saved once");
    let saved = save(changed.clone()).await;
    assert_eq!(saved.0, StatusCode::OK, "{}", saved.2);
    // The site goes away.
    let mut tx = c.env.owner().await;
    sqlx::query("DELETE FROM tarantula.sites WHERE id=$1")
        .bind(&site)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let again = create(doc).await;
    assert_eq!(
        (again.0, &again.2["id"]),
        (StatusCode::CREATED, &first.2["id"]),
        "{}",
        again.2
    );
    let again = save(changed.clone()).await;
    assert_eq!(again.0, StatusCode::OK, "{}", again.2);
    assert_eq!(etag(&again), etag(&saved));
    // Control: a NEW request that names the site that is gone is still refused.
    let fresh = c.put_draft(&id, &etag(&saved), changed).await;
    assert_eq!(fresh.0, StatusCode::NOT_FOUND, "{}", fresh.2);
}

use tarantula_server::policies::{
    MAX_ACTIVE_EXCEPTIONS_PER_ORGANIZATION, MAX_POLICIES_PER_ORGANIZATION, MAX_REVISIONS_PER_POLICY,
};

#[tokio::test]
async fn an_organization_has_a_provisional_quota_of_policies() {
    let Some(c) = ctx().await else { return };
    let admin_id = c.admin.id.clone();
    let filler = MAX_POLICIES_PER_ORGANIZATION - 1;
    // All but one place filled straight into the tables (a document that only the database reads).
    let mut tx = c.env.owner_as(&admin_id).await;
    for sql in [
        "INSERT INTO tarantula.policies(organization_id,name,created_by) SELECT $1,'bulk-'||g,$2 FROM generate_series(1,$3::int) g",
        "INSERT INTO tarantula.policy_state(policy_id,organization_id) SELECT id,organization_id FROM tarantula.policies WHERE organization_id=$1 AND $2::text IS NOT NULL AND $3::bigint IS NOT NULL",
        "INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) SELECT p.organization_id,p.id,1,'draft',convert_to(jsonb_build_object('schema','tarantula.policy/v1','name',p.name,'mode','alert','rules',jsonb_build_array(jsonb_build_object('id','a')))::text,'UTF8') FROM tarantula.policies p WHERE p.organization_id=$1 AND $2::text IS NOT NULL AND $3::bigint IS NOT NULL",
    ] {
        sqlx::query(sql)
            .bind(&c.org)
            .bind(&admin_id)
            .bind(filler)
            .execute(&mut *tx)
            .await
            .expect("fill the organization");
    }
    tx.commit().await.unwrap();
    let keyed = key();
    let last_document = document(&unique_name("last"));
    let post_last = || async {
        c.env
            .call(
                "POST",
                &c.url("/policies"),
                Some(&c.admin.token),
                &[("Idempotency-Key", keyed.as_str())],
                last_document.clone(),
            )
            .await
    };
    let last = post_last().await;
    assert_eq!(
        last.0,
        StatusCode::CREATED,
        "control: the last place is free: {}",
        last.2
    );
    let over = c.create(document(&unique_name("over"))).await;
    assert_eq!(
        (over.0, code(&over)),
        (StatusCode::CONFLICT, "policy_quota_exceeded"),
        "{}",
        over.2
    );
    assert_eq!(over.2["limit"], MAX_POLICIES_PER_ORGANIZATION);
    let id = last.2["id"].as_str().unwrap();
    let copy = c
        .send(
            "POST",
            &format!("/policies/{id}/duplicate"),
            &c.admin,
            &[],
            json!({"name": unique_name("copy")}),
        )
        .await;
    assert_eq!(
        (copy.0, code(&copy)),
        (StatusCode::CONFLICT, "policy_quota_exceeded"),
        "a copy is a policy"
    );
    // What was served stays served: the repetition of the request that took the last place.
    let replay = post_last().await;
    assert_eq!(
        (replay.0, &replay.2["id"]),
        (StatusCode::CREATED, &last.2["id"]),
        "{}",
        replay.2
    );
    // Another organization is not affected.
    let other = c
        .env
        .call(
            "POST",
            &format!("/api/v1/organizations/{}/policies", c.other_org),
            Some(&c.other_admin.token),
            &[("Idempotency-Key", key().as_str())],
            document(&unique_name("other")),
        )
        .await;
    assert_eq!(other.0, StatusCode::CREATED, "{}", other.2);
}

#[tokio::test]
async fn a_policy_has_a_provisional_quota_of_revisions() {
    let Some(c) = ctx().await else { return };
    let admin_id = c.admin.id.clone();
    let id = make(
        &c.env,
        &c.org,
        &admin_id,
        &unique_name("many"),
        Seed::Published,
    )
    .await;
    // Revisions 2..=(MAX-1), all published, so that one place is left (the draft).
    let mut tx = c.env.owner_as(&admin_id).await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DO $$ BEGIN FOR n IN 2..{} LOOP \
           INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) \
             SELECT organization_id,policy_id,n,'draft',canonical FROM tarantula.policy_revisions WHERE policy_id='{id}' AND revision=1; \
           UPDATE tarantula.policy_revisions SET status='published' WHERE policy_id='{id}' AND revision=n; \
           UPDATE tarantula.policy_state SET current_revision=n WHERE policy_id='{id}'; \
         END LOOP; END $$",
        MAX_REVISIONS_PER_POLICY - 1
    )))
    .execute(&mut *tx)
    .await
    .expect("fill the history");
    tx.commit().await.unwrap();
    let last = c.restore(&id, 1).await;
    assert_eq!(
        last.0,
        StatusCode::CREATED,
        "control: the last place is free: {}",
        last.2
    );
    assert_eq!(last.2["draft"]["revision"], MAX_REVISIONS_PER_POLICY);
    assert_eq!(c.publish(&id, &etag(&last)).await.0, StatusCode::OK);
    let over = c.restore(&id, 1).await;
    assert_eq!(
        (over.0, code(&over)),
        (StatusCode::CONFLICT, "policy_quota_exceeded"),
        "{}",
        over.2
    );
    assert_eq!(over.2["limit"], MAX_REVISIONS_PER_POLICY);
}

#[tokio::test]
async fn an_organization_has_a_provisional_quota_of_active_exceptions() {
    let Some(c) = ctx().await else { return };
    let admin_id = c.admin.id.clone();
    let id = make(
        &c.env,
        &c.org,
        &admin_id,
        &unique_name("exceptions"),
        Seed::Published,
    )
    .await;
    let asset = c.env.asset(&c.org, "active", &[]).await;
    let mut tx = c.env.owner_as(&admin_id).await;
    sqlx::query("INSERT INTO tarantula.policy_exceptions(organization_id,policy_id,asset_id,reason,valid_until,created_by) SELECT $1,$2,'bulk-'||g,'r',clock_timestamp()+interval '1 day',$3 FROM generate_series(1,$4::int) g")
        .bind(&c.org)
        .bind(&id)
        .bind(&admin_id)
        .bind(MAX_ACTIVE_EXCEPTIONS_PER_ORGANIZATION - 1)
        .execute(&mut *tx)
        .await
        .expect("fill the exceptions");
    tx.commit().await.unwrap();
    let path = format!("/policies/{id}/exceptions");
    let body = |reason: &str| json!({"asset_id": asset, "reason": reason, "valid_until_unix_seconds": common::now() as i64 + 3600});
    let last = c.send("POST", &path, &c.admin, &[], body("last")).await;
    assert_eq!(
        last.0,
        StatusCode::CREATED,
        "control: the last place is free: {}",
        last.2
    );
    let over = c.send("POST", &path, &c.admin, &[], body("over")).await;
    assert_eq!(
        (over.0, code(&over)),
        (StatusCode::CONFLICT, "policy_quota_exceeded"),
        "{}",
        over.2
    );
    assert_eq!(over.2["limit"], MAX_ACTIVE_EXCEPTIONS_PER_ORGANIZATION);
    // Only ACTIVE ones count: revoking one frees a place.
    let exception = last.2["id"].as_str().unwrap();
    let revoked = c
        .send(
            "DELETE",
            &format!("{path}/{exception}"),
            &c.admin,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(revoked.0, StatusCode::OK);
    let again = c.send("POST", &path, &c.admin, &[], body("again")).await;
    assert_eq!(again.0, StatusCode::CREATED, "{}", again.2);
}

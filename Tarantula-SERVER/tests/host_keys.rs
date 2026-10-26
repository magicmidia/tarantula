//! SSH host keys of an asset (03-T5): candidate, approval, revocation, change detection, isolation
//! between organizations and the database guards. The authorization matrix (T-04) covers the roles
//! in `authorization_matrix.rs`; here, the behavior the AGENT relies on.

mod common;
mod org_fixture;

use axum::http::StatusCode;
use org_fixture::{Env, Person, key};
use serde_json::{Value, json};

struct World {
    env: Env,
    org: String,
    admin: Person,
    asset: String,
}

async fn world() -> Option<World> {
    let env = Env::new().await?;
    let org = env.org("hk").await;
    let admin = env
        .person("hk-admin", Some((&org, "organization_administrator")))
        .await;
    let asset = env.asset(&org, "active", &[]).await;
    Some(World {
        env,
        org,
        admin,
        asset,
    })
}

impl World {
    fn base(&self) -> String {
        format!(
            "/api/v1/organizations/{}/assets/{}/host-keys",
            self.org, self.asset
        )
    }

    async fn send(
        &self,
        method: &str,
        uri: &str,
        token: Option<&str>,
        extra: &[(&str, &str)],
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let idempotency = key();
        let mut headers = vec![("Idempotency-Key", idempotency.as_str())];
        headers.extend_from_slice(extra);
        self.env.call(method, uri, token, &headers, body).await
    }

    async fn register(&self, algorithm: &str, fingerprint: &str) -> (StatusCode, Value) {
        let (status, _, body) = self
            .send(
                "POST",
                &self.base(),
                Some(&self.admin.token),
                &[],
                json!({"algorithm": algorithm, "fingerprint": fingerprint}),
            )
            .await;
        (status, body)
    }

    async fn decide(&self, id: &str, revision: i64, state: &str) -> (StatusCode, Value) {
        let revision = format!("\"{revision}\"");
        let (status, _, body) = self
            .send(
                "PATCH",
                &format!("{}/{id}", self.base()),
                Some(&self.admin.token),
                &[("If-Match", revision.as_str())],
                json!({"state": state}),
            )
            .await;
        (status, body)
    }

    async fn list(&self, query: &str) -> Vec<Value> {
        let (status, _, body) = self
            .env
            .call(
                "GET",
                &format!("{}{query}", self.base()),
                Some(&self.admin.token),
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["data"].as_array().expect("data").clone()
    }

    async fn audit_actions(&self) -> Vec<String> {
        self.env
            .audit(&self.org)
            .await
            .into_iter()
            .map(|(action, _)| action)
            .collect()
    }
}

#[tokio::test]
async fn authentication_comes_before_validation_and_the_gate_stays_closed_without_a_session() {
    let Some(w) = world().await else { return };
    // A body that would be a 400 for a signed-in caller is a 401 without a session.
    for (method, uri, body) in [
        ("GET", w.base(), Value::Null),
        (
            "POST",
            w.base(),
            json!({"algorithm": "!", "fingerprint": "x"}),
        ),
        (
            "PATCH",
            format!("{}/nope", w.base()),
            json!({"state": "bogus"}),
        ),
    ] {
        let (status, _, problem) = w.send(method, &uri, None, &[], body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {problem}");
    }
}

#[tokio::test]
async fn a_registered_key_is_a_candidate_and_seeing_it_again_does_not_move_the_decision() {
    let Some(w) = world().await else { return };
    let fingerprint = w.env.fingerprint();
    let (status, created) = w.register("ssh-ed25519", &fingerprint).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["state"], "candidate");
    assert_eq!(created["revision"], 1);
    assert_eq!(created["seen_count"], 1);
    assert_eq!(created["changed_from"], Value::Null);
    assert_eq!(created["approved_by"], Value::Null);

    // Seen again (another idempotency key): counted, same row, same revision (the ETag the
    // administrator holds stays valid).
    let (status, again) = w.register("ssh-ed25519", &fingerprint).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["id"], created["id"]);
    assert_eq!(again["seen_count"], 2);
    assert_eq!(again["revision"], 1);
    assert_eq!(w.list("").await.len(), 1);

    // The same idempotency key replays the first answer without counting again.
    let repeated_key = key();
    let body = json!({"algorithm": "ssh-rsa", "fingerprint": w.env.fingerprint()});
    let headers = [("Idempotency-Key", repeated_key.as_str())];
    let first = w
        .env
        .call(
            "POST",
            &w.base(),
            Some(&w.admin.token),
            &headers,
            body.clone(),
        )
        .await;
    let replay = w
        .env
        .call("POST", &w.base(), Some(&w.admin.token), &headers, body)
        .await;
    assert_eq!((first.0, &first.2), (replay.0, &replay.2));
    assert_eq!(w.list("").await.len(), 2);
    // The same key with another body is a conflict, not a second registration.
    let other = w
        .env
        .call(
            "POST",
            &w.base(),
            Some(&w.admin.token),
            &headers,
            json!({"algorithm": "ssh-rsa", "fingerprint": w.env.fingerprint()}),
        )
        .await;
    assert_eq!(other.0, StatusCode::CONFLICT);
    assert_eq!(w.list("").await.len(), 2);
}

#[tokio::test]
async fn approval_records_who_decided_and_respects_if_match() {
    let Some(w) = world().await else { return };
    let (_, created) = w.register("ssh-ed25519", &w.env.fingerprint()).await;
    let id = created["id"].as_str().unwrap().to_owned();

    // No If-Match: 428. Wrong revision: 412.
    let (status, _, _) = w
        .send(
            "PATCH",
            &format!("{}/{id}", w.base()),
            Some(&w.admin.token),
            &[],
            json!({"state": "approved"}),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(
        w.decide(&id, 7, "approved").await.0,
        StatusCode::PRECONDITION_FAILED
    );

    let (status, approved) = w.decide(&id, 1, "approved").await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["state"], "approved");
    assert_eq!(approved["approved_by"], w.admin.id);
    assert_eq!(approved["revision"], 2);
    assert!(approved["approved_at_unix_seconds"].as_i64().is_some());
    // The decision is final for that revision: a stale retry is refused, a repeat is invalid.
    assert_eq!(
        w.decide(&id, 1, "approved").await.0,
        StatusCode::PRECONDITION_FAILED
    );
    let (status, problem) = w.decide(&id, 2, "approved").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "host_key_invalid_transition");
    // `state` filters; nothing else can be asked for.
    assert_eq!(w.list("?state=approved").await.len(), 1);
    assert_eq!(w.list("?state=candidate").await.len(), 0);
    let (status, _, _) = w
        .env
        .call(
            "GET",
            &format!("{}?state=trusted", w.base()),
            Some(&w.admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let actions = w.audit_actions().await;
    for expected in [
        "asset_host_key.candidate_registered",
        "asset_host_key.approved",
    ] {
        assert!(
            actions.iter().any(|a| a == expected),
            "{expected}: {actions:?}"
        );
    }
}

#[tokio::test]
async fn a_different_key_after_approval_is_reported_as_a_change_and_never_replaces_the_approved_one()
 {
    let Some(w) = world().await else { return };
    let approved_fp = w.env.fingerprint();
    let (_, first) = w.register("ssh-ed25519", &approved_fp).await;
    w.decide(first["id"].as_str().unwrap(), 1, "approved").await;

    // Same algorithm, another algorithm: both are changes relative to the approved key.
    for algorithm in ["ssh-ed25519", "ecdsa-sha2-nistp256"] {
        let (status, changed) = w.register(algorithm, &w.env.fingerprint()).await;
        assert_eq!(status, StatusCode::CREATED, "{changed}");
        assert_eq!(changed["changed_from"], approved_fp, "{algorithm}");
        assert_eq!(changed["state"], "candidate");
    }
    let approved = w.list("?state=approved").await;
    assert_eq!(approved.len(), 1);
    assert_eq!(approved[0]["fingerprint"], approved_fp);
    let changes = w
        .audit_actions()
        .await
        .iter()
        .filter(|a| *a == "asset_host_key.changed")
        .count();
    assert_eq!(changes, 2);
    let details = w.env.audit(&w.org).await;
    let (_, detail) = details
        .iter()
        .find(|(action, _)| action == "asset_host_key.changed")
        .expect("changed event");
    assert_eq!(detail["approved_fingerprint"], approved_fp);
    assert_eq!(detail["asset_id"], w.asset);
}

#[tokio::test]
async fn approving_a_new_key_revokes_the_previous_one_of_the_same_algorithm_only() {
    let Some(w) = world().await else { return };
    let (_, ed_old) = w.register("ssh-ed25519", &w.env.fingerprint()).await;
    let (_, rsa) = w.register("ssh-rsa", &w.env.fingerprint()).await;
    let (_, ed_new) = w.register("ssh-ed25519", &w.env.fingerprint()).await;
    for key in [&ed_old, &rsa] {
        assert_eq!(
            w.decide(key["id"].as_str().unwrap(), 1, "approved").await.0,
            StatusCode::OK
        );
    }
    let (status, approved) = w
        .decide(ed_new["id"].as_str().unwrap(), 1, "approved")
        .await;
    assert_eq!(status, StatusCode::OK, "{approved}");

    let keys = w.list("").await;
    let state_of = |id: &Value| {
        keys.iter()
            .find(|key| key["id"] == *id)
            .map(|key| key["state"].as_str().unwrap().to_owned())
            .unwrap()
    };
    assert_eq!(state_of(&ed_old["id"]), "revoked");
    assert_eq!(state_of(&ed_new["id"]), "approved");
    assert_eq!(state_of(&rsa["id"]), "approved");
    let old = keys.iter().find(|key| key["id"] == ed_old["id"]).unwrap();
    assert_eq!(old["revoked_by"], w.admin.id);
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "asset_host_key.replaced")
    );
}

#[tokio::test]
async fn a_revoked_key_is_final_and_seeing_it_again_is_audited() {
    let Some(w) = world().await else { return };
    let fingerprint = w.env.fingerprint();
    let (_, created) = w.register("ssh-ed25519", &fingerprint).await;
    let id = created["id"].as_str().unwrap();
    // A candidate can be refused outright.
    let (status, revoked) = w.decide(id, 1, "revoked").await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["state"], "revoked");
    assert_eq!(revoked["revoked_by"], w.admin.id);
    for state in ["approved", "revoked"] {
        let (status, problem) = w.decide(id, 2, state).await;
        assert_eq!(status, StatusCode::CONFLICT, "{state}");
        assert_eq!(problem["code"], "host_key_invalid_transition");
    }
    let (status, again) = w.register("ssh-ed25519", &fingerprint).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        again["state"], "revoked",
        "registering never resurrects a key"
    );
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "asset_host_key.revoked_seen")
    );
    assert_eq!(w.list("?state=approved").await.len(), 0);
}

#[tokio::test]
async fn candidates_are_bounded_per_asset() {
    let Some(w) = world().await else { return };
    let mut first = String::new();
    for index in 0..8 {
        let fingerprint = w.env.fingerprint();
        if index == 0 {
            first = fingerprint.clone();
        }
        assert_eq!(
            w.register("ssh-ed25519", &fingerprint).await.0,
            StatusCode::CREATED
        );
    }
    let (status, problem) = w.register("ssh-ed25519", &w.env.fingerprint()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "too_many_host_keys");
    assert_eq!(w.list("").await.len(), 8);
    // A known key is still counted; another asset has its own allowance.
    assert_eq!(w.register("ssh-ed25519", &first).await.0, StatusCode::OK);
    let other = w.env.asset(&w.org, "active", &[]).await;
    let (status, _, _) = w
        .send(
            "POST",
            &format!("/api/v1/organizations/{}/assets/{other}/host-keys", w.org),
            Some(&w.admin.token),
            &[],
            json!({"algorithm": "ssh-ed25519", "fingerprint": w.env.fingerprint()}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn malformed_input_is_a_400_problem_with_the_field() {
    let Some(w) = world().await else { return };
    let good = w.env.fingerprint();
    for (body, field) in [
        (
            json!({"algorithm": "SSH-RSA", "fingerprint": good}),
            "algorithm",
        ),
        (
            json!({"algorithm": "ssh rsa", "fingerprint": good}),
            "algorithm",
        ),
        // Signature names and unknown types are not key types (the canonical list).
        (
            json!({"algorithm": "rsa-sha2-512", "fingerprint": good}),
            "algorithm",
        ),
        (
            json!({"algorithm": "sk-ssh-ed25519@openssh.com", "fingerprint": good}),
            "algorithm",
        ),
        (
            json!({"algorithm": "ssh-dss", "fingerprint": good}),
            "algorithm",
        ),
        (
            json!({"algorithm": "ssh-ed25519", "fingerprint": "SHA256:short"}),
            "fingerprint",
        ),
        (
            json!({"algorithm": "ssh-ed25519", "fingerprint": "MD5:aa:bb"}),
            "fingerprint",
        ),
        (
            json!({"algorithm": "ssh-ed25519", "fingerprint": good, "state": "approved"}),
            "",
        ),
        (json!({"algorithm": "ssh-ed25519"}), ""),
    ] {
        let (status, problem) = w.register_raw(body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        if !field.is_empty() {
            assert!(problem["errors"][field].is_string(), "{body} {problem}");
        }
    }
    let (_, created) = w.register("ssh-ed25519", &good).await;
    let id = created["id"].as_str().unwrap();
    for state in ["candidate", "trusted", ""] {
        assert_eq!(
            w.decide(id, 1, state).await.0,
            StatusCode::BAD_REQUEST,
            "{state:?}"
        );
    }
    // The same fingerprint with another algorithm is an inconsistent report.
    let (status, problem) = w.register("ssh-rsa", &good).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(problem["errors"]["algorithm"], "mismatch");
}

impl World {
    async fn register_raw(&self, body: Value) -> (StatusCode, Value) {
        let (status, _, body) = self
            .send("POST", &self.base(), Some(&self.admin.token), &[], body)
            .await;
        (status, body)
    }
}

#[tokio::test]
async fn keys_never_cross_organizations_or_assets() {
    let Some(w) = world().await else { return };
    let other_org = w.env.org("hk-other").await;
    let other_admin = w
        .env
        .person(
            "hk-other-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    let other_asset = w.env.asset(&other_org, "active", &[]).await;
    let (_, mine) = w.register("ssh-ed25519", &w.env.fingerprint()).await;
    let my_id = mine["id"].as_str().unwrap();

    // The other organization's administrator does not even see this organization (404)...
    let (status, _, _) = w
        .env
        .call("GET", &w.base(), Some(&other_admin.token), &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // ...and using its own organization with my asset or my key id finds nothing.
    let cross_asset = format!(
        "/api/v1/organizations/{other_org}/assets/{}/host-keys",
        w.asset
    );
    let (status, _, _) = w
        .env
        .call(
            "GET",
            &cross_asset,
            Some(&other_admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let cross_key =
        format!("/api/v1/organizations/{other_org}/assets/{other_asset}/host-keys/{my_id}");
    let revision = "\"1\"";
    let (status, _, _) = w
        .send(
            "PATCH",
            &cross_key,
            Some(&other_admin.token),
            &[("If-Match", revision)],
            json!({"state": "approved"}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The same fingerprint on another asset is a different row.
    let (status, _, _) = w
        .send(
            "POST",
            &format!("/api/v1/organizations/{other_org}/assets/{other_asset}/host-keys"),
            Some(&other_admin.token),
            &[],
            json!({"algorithm": "ssh-ed25519", "fingerprint": mine["fingerprint"]}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(w.list("").await.len(), 1);
    // My key is untouched by all of it.
    assert_eq!(w.list("?state=candidate").await[0]["revision"], 1);
}

#[tokio::test]
async fn a_deleted_asset_keeps_its_history_but_arms_nothing() {
    let Some(w) = world().await else { return };
    let (_, created) = w.register("ssh-ed25519", &w.env.fingerprint()).await;
    let id = created["id"].as_str().unwrap().to_owned();
    // Delete the asset logically (as the schema owner would after the lifecycle endpoint).
    let mut tx = w.env.owner_as(&w.admin.id).await;
    sqlx::query("UPDATE tarantula.assets SET status='decommissioned' WHERE id=$1")
        .bind(&w.asset)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE tarantula.assets SET deleted_at=clock_timestamp(),deleted_by=$2 WHERE id=$1",
    )
    .bind(&w.asset)
    .bind(&w.admin.id)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(w.list("").await.len(), 1, "history is still readable");
    assert_eq!(
        w.register("ssh-ed25519", &w.env.fingerprint()).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(w.decide(&id, 1, "approved").await.0, StatusCode::NOT_FOUND);
    // Revoking is always allowed.
    assert_eq!(w.decide(&id, 1, "revoked").await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_global_administrator_without_a_vinculo_is_audited_when_it_only_reads() {
    let Some(w) = world().await else { return };
    let global = w.env.global_person("hk-global").await;
    let (status, _, _) = w
        .env
        .call("GET", &w.base(), Some(&global.token), &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "asset_host_key.listed")
    );
    // A member's read leaves no audit.
    let before = w.audit_actions().await.len();
    w.list("").await;
    assert_eq!(w.audit_actions().await.len(), before);
}

#[tokio::test]
async fn the_database_refuses_what_the_application_would_never_do() {
    let Some(w) = world().await else { return };
    let (_, created) = w.register("ssh-ed25519", &w.env.fingerprint()).await;
    let id = created["id"].as_str().unwrap().to_owned();
    let operator = w
        .env
        .person("hk-operator", Some((&w.org, "operator")))
        .await;
    let second_admin = w
        .env
        .person("hk-admin2", Some((&w.org, "organization_administrator")))
        .await;

    // Row security: an operator reads nothing, an administrator reads the key.
    let mut tx = w.env.runtime_tx(&operator, false, &w.org).await;
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.asset_host_keys")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(seen, 0);
    drop(tx);
    let mut tx = w.env.runtime_tx(&w.admin, false, &w.org).await;
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.asset_host_keys")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(seen, 1);
    drop(tx);

    // The runtime cannot delete, rewrite the identity of a key, or be born approved.
    for sql in [
        "DELETE FROM tarantula.asset_host_keys",
        "UPDATE tarantula.asset_host_keys SET fingerprint = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'",
        "UPDATE tarantula.asset_host_keys SET asset_id = asset_id || 'x'",
    ] {
        let mut tx = w.env.runtime_tx(&w.admin, false, &w.org).await;
        assert!(sqlx::query(sql).execute(&mut *tx).await.is_err(), "{sql}");
    }
    let mut tx = w.env.runtime_tx(&w.admin, false, &w.org).await;
    let born_approved = sqlx::query("INSERT INTO tarantula.asset_host_keys(organization_id,asset_id,algorithm,fingerprint,state,approved_by,approved_at) VALUES ($1,$2,'ssh-rsa',$3,'approved',$4,now())")
        .bind(&w.org)
        .bind(&w.asset)
        .bind(w.env.fingerprint())
        .bind(&w.admin.id)
        .execute(&mut *tx)
        .await;
    assert!(born_approved.is_err(), "keys are born as candidates");
    drop(tx);

    // The approver is the acting user, not whoever the request names.
    let mut tx = w.env.runtime_tx(&w.admin, false, &w.org).await;
    let forged = sqlx::query("UPDATE tarantula.asset_host_keys SET state='approved',approved_by=$1,approved_at=now() WHERE id=$2")
        .bind(&second_admin.id)
        .bind(&id)
        .execute(&mut *tx)
        .await;
    assert!(
        forged.is_err(),
        "approved_by must be the acting administrator"
    );
    drop(tx);

    // Revoked is final and the approval record is written once, even for the schema owner.
    assert_eq!(w.decide(&id, 1, "approved").await.0, StatusCode::OK);
    let mut owner = w.env.owner_as(&w.admin.id).await;
    let rewrite = sqlx::query("UPDATE tarantula.asset_host_keys SET approved_by=$1 WHERE id=$2")
        .bind(&second_admin.id)
        .bind(&id)
        .execute(&mut *owner)
        .await;
    assert!(rewrite.is_err(), "the approval record is written once");
    drop(owner);
    assert_eq!(w.decide(&id, 2, "revoked").await.0, StatusCode::OK);
    let mut owner = w.env.owner_as(&w.admin.id).await;
    let resurrect = sqlx::query("UPDATE tarantula.asset_host_keys SET state='approved',approved_by=$1,approved_at=now(),revoked_by=NULL,revoked_at=NULL WHERE id=$2")
        .bind(&w.admin.id)
        .bind(&id)
        .execute(&mut *owner)
        .await;
    assert!(resurrect.is_err(), "a revoked key is final");
    drop(owner);

    // Two approved keys of the same algorithm cannot coexist (the unique index).
    let (_, first) = w.register("ssh-rsa", &w.env.fingerprint()).await;
    let (_, second) = w.register("ssh-rsa", &w.env.fingerprint()).await;
    w.decide(first["id"].as_str().unwrap(), 1, "approved").await;
    let mut owner = w.env.owner_as(&w.admin.id).await;
    let clash = sqlx::query("UPDATE tarantula.asset_host_keys SET state='approved',approved_by=$1,approved_at=now() WHERE id=$2")
        .bind(&w.admin.id)
        .bind(second["id"].as_str().unwrap())
        .execute(&mut *owner)
        .await;
    assert!(clash.is_err(), "one approved key per asset and algorithm");
}

#[tokio::test]
async fn the_database_repeats_the_canonical_key_type_list() {
    let Some(w) = world().await else { return };
    for algorithm in ["rsa-sha2-512", "ssh-dss", "SSH-RSA", ""] {
        let mut tx = w.env.owner().await;
        let refused = sqlx::query("INSERT INTO tarantula.asset_host_keys(organization_id,asset_id,algorithm,fingerprint) VALUES ($1,$2,$3,$4)")
            .bind(&w.org)
            .bind(&w.asset)
            .bind(algorithm)
            .bind(w.env.fingerprint())
            .execute(&mut *tx)
            .await;
        assert!(refused.is_err(), "{algorithm:?}");
    }
    for algorithm in [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "ssh-rsa",
    ] {
        assert_eq!(
            w.register(algorithm, &w.env.fingerprint()).await.0,
            StatusCode::CREATED,
            "{algorithm}"
        );
    }
}

#[tokio::test]
async fn the_cut_at_two_hundred_never_hides_the_approved_key_or_the_candidates() {
    let Some(w) = world().await else { return };
    // 205 revoked keys come FIRST (older), so an order by first sight would push the approved key
    // and the candidate past the 200-row cut.
    let mut revoked = Vec::new();
    for _ in 0..205 {
        let (_, created) = w.register("ssh-ed25519", &w.env.fingerprint()).await;
        let id = created["id"].as_str().unwrap().to_owned();
        assert_eq!(w.decide(&id, 1, "revoked").await.0, StatusCode::OK);
        revoked.push(id);
    }
    let (_, approved) = w.register("ssh-ed25519", &w.env.fingerprint()).await;
    let approved = approved["id"].as_str().unwrap().to_owned();
    assert_eq!(w.decide(&approved, 1, "approved").await.0, StatusCode::OK);
    let (_, candidate) = w.register("ssh-rsa", &w.env.fingerprint()).await;
    let candidate = candidate["id"].as_str().unwrap().to_owned();

    let listed = w.list("").await;
    let order: Vec<&str> = listed.iter().map(|k| k["id"].as_str().unwrap()).collect();
    assert_eq!(order.len(), 200, "the cut is at 200 rows");
    assert_eq!(order[0], approved, "approved first");
    assert_eq!(order[1], candidate, "then candidates");
    assert_eq!(
        order[2], revoked[204],
        "then revoked, most recently revoked first"
    );
    assert_eq!(order[199], revoked[7], "the 198 most recently revoked fit");
    assert!(
        !order.contains(&revoked[0].as_str()),
        "only the oldest revoked are cut"
    );
}

#[tokio::test]
async fn the_table_is_row_level_secured_for_the_owner_too() {
    let Some(w) = world().await else { return };
    let (forced,): (bool,) = sqlx::query_as(
        "SELECT relforcerowsecurity FROM pg_class WHERE oid='tarantula.asset_host_keys'::regclass",
    )
    .fetch_one(&w.env.db.migration)
    .await
    .unwrap();
    assert!(forced);
    common::assert_rls_forced(&w.env.db.migration).await;
}

//! Fixtures of the policy suites (04-T2). A policy is inserted straight into the tables as the schema
//! owner acting as an administrator (the way the matrix inserts schedules): it works in a SUSPENDED
//! organization too, which the routines refuse by design, and it states only what the test is about.
#![allow(dead_code)]

use serde_json::{Value, json};
use tarantula_contracts::policy;

use crate::{common, org_fixture::Env};

/// A valid policy document named `name` (one rule, scope by tag).
pub fn document(name: &str) -> Value {
    json!({
        "schema": "tarantula.policy/v1",
        "name": name,
        "scope": {"tags_any": ["core"]},
        "mode": "alert",
        "frequency_seconds": 3600,
        "default_severity": "medium",
        "rules": [{
            "id": "ntp", "title": "NTP configurado", "kind": "lines_present",
            "lines": [{"text": "ntp server 192.0.2.1", "match": "exact"}]
        }]
    })
}

/// The canonical bytes the SERVER stores for a document (parsed by the very parser it uses).
pub fn canonical(document: &Value) -> Vec<u8> {
    policy::parse(document.to_string().as_bytes())
        .expect("a valid fixture document")
        .canonical
}

/// A name unique per call (names are unique per organization, ignoring case).
pub fn unique_name(label: &str) -> String {
    format!("{label}-{}", common::random_hex())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Seed {
    /// Revision 1, a draft (never published).
    Draft,
    /// Revision 1 published, no draft.
    Published,
    /// Revision 1 published and a draft, revision 2.
    PublishedWithDraft,
}

/// Inserts a policy of `org` (written by `admin`, an administrator of it) and returns its id.
pub async fn make(env: &Env, org: &str, admin: &str, name: &str, seed: Seed) -> String {
    let canonical = canonical(&document(name));
    let mut tx = env.owner_as(admin).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.policies(organization_id,name,created_by) VALUES ($1,$2,$3) RETURNING id",
    )
    .bind(org)
    .bind(name)
    .bind(admin)
    .fetch_one(&mut *tx)
    .await
    .expect("policy fixture");
    sqlx::query("INSERT INTO tarantula.policy_state(policy_id,organization_id) VALUES ($1,$2)")
        .bind(&id)
        .bind(org)
        .execute(&mut *tx)
        .await
        .expect("policy state fixture");
    sqlx::query("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) VALUES ($1,$2,1,'draft',$3)")
        .bind(org)
        .bind(&id)
        .bind(&canonical)
        .execute(&mut *tx)
        .await
        .expect("revision fixture");
    if seed != Seed::Draft {
        sqlx::query("UPDATE tarantula.policy_revisions SET status='published' WHERE policy_id=$1 AND revision=1")
            .bind(&id)
            .execute(&mut *tx)
            .await
            .expect("publication fixture");
        sqlx::query("UPDATE tarantula.policy_state SET current_revision=1 WHERE policy_id=$1")
            .bind(&id)
            .execute(&mut *tx)
            .await
            .expect("state fixture");
    }
    if seed == Seed::PublishedWithDraft {
        sqlx::query("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) VALUES ($1,$2,2,'draft',$3)")
            .bind(org)
            .bind(&id)
            .bind(&canonical)
            .execute(&mut *tx)
            .await
            .expect("draft fixture");
    }
    tx.commit().await.expect("commit policy fixture");
    id
}

/// An exception of the policy for the asset (all rules), valid for a day.
pub async fn make_exception(
    env: &Env,
    org: &str,
    admin: &str,
    policy_id: &str,
    asset_id: &str,
) -> String {
    let mut tx = env.owner_as(admin).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.policy_exceptions(organization_id,policy_id,asset_id,reason,valid_until,created_by) VALUES ($1,$2,$3,'fixture',clock_timestamp()+interval '1 day',$4) RETURNING id",
    )
    .bind(org)
    .bind(policy_id)
    .bind(asset_id)
    .bind(admin)
    .fetch_one(&mut *tx)
    .await
    .expect("exception fixture");
    tx.commit().await.expect("commit exception fixture");
    id
}

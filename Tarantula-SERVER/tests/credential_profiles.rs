//! 03-T9 (DEC-021): credential profiles of an organization and their link to assets. What this
//! proves: the secret is write-only (never in a response, the audit trail, the idempotency record or
//! any table in the clear), encrypted for exactly its organization, profile and secret revision,
//! rotated by a new revision, reachable by administrators only, isolated by organization in the API
//! and in the database, and the invariants of the link (no deletion while linked, no link to a
//! deleted or expired profile, bounded list) hold under concurrency.

mod common;
mod org_fixture;

use axum::http::StatusCode;
use org_fixture::{Env, Person, TestClock, call_on, key};
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use tarantula_server::{
    credential_profiles::{CredentialVault, KeyCheckError, verify_credential_key},
    http::{AppState, router},
};

/// Appears inside every secret these tests write; it must show up NOWHERE afterwards.
const SENTINEL: &str = "SENTINEL-k1-9f3c71ab";

type Reply = (StatusCode, axum::http::HeaderMap, Value);

struct Scene {
    env: Env,
    org: String,
    other_org: String,
    admin: Person,
    operator: Person,
    reader: Person,
    other_admin: Person,
}

async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("cred").await;
    let other_org = env.org("cred-other").await;
    let admin = env
        .person("cred-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("cred-operator", Some((&org, "operator"))).await;
    let reader = env.person("cred-reader", Some((&org, "reader"))).await;
    let other_admin = env
        .person(
            "cred-other-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    Some(Scene {
        env,
        org,
        other_org,
        admin,
        operator,
        reader,
        other_admin,
    })
}

fn base(org: &str) -> String {
    format!("/api/v1/organizations/{org}/credentials")
}

fn links(org: &str, asset: &str) -> String {
    format!("/api/v1/organizations/{org}/assets/{asset}/credentials")
}

fn quoted(revision: i64) -> String {
    format!("\"{revision}\"")
}

fn vault() -> CredentialVault {
    CredentialVault::new(&common::CREDENTIAL_KEY).expect("vault")
}

fn password_credential(name: &str, password: &str) -> Value {
    json!({"name": name, "type": "ssh_password", "username": "svc-tarantula", "secret": {"password": password}})
}

/// The same credential with an `enable_secret` that carries the password's marker (the sweeps look for the marker).
fn enabled_credential(name: &str, password: &str) -> Value {
    let mut body = password_credential(name, password);
    body["secret"]["enable_secret"] = json!(format!("enable-{password}"));
    body
}

fn unique(label: &str) -> String {
    format!("{label}-{}", common::random_hex())
}

impl Scene {
    /// Owns its arguments before the first await, so a closure can return the future while the
    /// header slice it was built from is a temporary.
    fn send<'a>(
        &'a self,
        method: &str,
        uri: &str,
        who: &Person,
        headers: &[(&str, &str)],
        body: Value,
    ) -> impl std::future::Future<Output = Reply> + use<'a> {
        let (method, uri, token) = (method.to_owned(), uri.to_owned(), who.token.clone());
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        async move {
            let headers: Vec<(&str, &str)> = headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            self.env
                .call(&method, &uri, Some(&token), &headers, body)
                .await
        }
    }

    async fn post(&self, who: &Person, body: Value) -> Reply {
        self.send(
            "POST",
            &base(&self.org),
            who,
            &[("Idempotency-Key", &key())],
            body,
        )
        .await
    }

    async fn get(&self, who: &Person, uri: &str) -> Reply {
        self.send("GET", uri, who, &[], Value::Null).await
    }

    /// A created profile's id, asserting the creation worked.
    async fn make(&self, body: Value) -> String {
        let (status, _, reply) = self.post(&self.admin, body).await;
        assert_eq!(status, StatusCode::CREATED, "{reply}");
        reply["id"].as_str().expect("id").to_owned()
    }

    async fn mutate(&self, method: &str, uri: &str, revision: i64, body: Value) -> Reply {
        self.send(
            method,
            uri,
            &self.admin,
            &[("Idempotency-Key", &key()), ("If-Match", &quoted(revision))],
            body,
        )
        .await
    }

    /// The stored (nonce, ciphertext), read as the schema owner.
    async fn stored(&self, id: &str) -> (Vec<u8>, Vec<u8>) {
        let mut tx = self.env.owner().await;
        sqlx::query_as::<_, (Vec<u8>, Vec<u8>)>(
            "SELECT nonce,ciphertext FROM tarantula.credential_secrets WHERE credential_id=$1",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .expect("stored secret")
    }

    async fn asset(&self) -> String {
        self.env.asset(&self.org, "active", &[]).await
    }
}

fn assert_code(reply: &Reply, status: StatusCode, code: &str) {
    assert_eq!(reply.0, status, "{}", reply.2);
    assert_eq!(reply.2["code"], code, "{}", reply.2);
}

fn assert_field(reply: &Reply, field: &str, code: &str) {
    assert_eq!(reply.0, StatusCode::BAD_REQUEST, "{}", reply.2);
    assert_eq!(reply.2["errors"][field], code, "{}", reply.2);
}

/// One request to a specific application, with headers whose values the caller built.
async fn call_with(
    app: &axum::Router,
    token: &str,
    method: &str,
    uri: String,
    headers: Vec<(&str, String)>,
    body: Value,
) -> Reply {
    let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    call_on(app, method, &uri, Some(token), &headers, body).await
}

/// Names of the tables of the schema where a row's text form (hex for bytea) holds `needle`.
async fn tables_holding(env: &Env, needle: &str) -> Vec<String> {
    let hex: String = needle.bytes().map(|byte| format!("{byte:02x}")).collect();
    let mut tx = env.owner().await;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables WHERE schemaname='tarantula' ORDER BY 1",
    )
    .fetch_all(&mut *tx)
    .await
    .expect("tables");
    let mut holding = Vec::new();
    for table in tables {
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM tarantula.\"{table}\" x WHERE x::text LIKE '%'||$1||'%' OR x::text LIKE '%'||$2||'%'"
        )))
        .bind(needle)
        .bind(&hex)
        .fetch_one(&mut *tx)
        .await
        .unwrap_or_else(|error| panic!("{table}: {error}"));
        if count > 0 {
            holding.push(table);
        }
    }
    holding
}

// ---------------------------------------------------------------------------------- the secret

#[tokio::test]
async fn the_secret_is_never_returned_and_is_stored_encrypted_for_its_own_context() {
    let Some(s) = scene().await else { return };
    let password = format!("pw-{SENTINEL}");
    let (status, headers, created) = s
        .post(&s.admin, password_credential(&unique("core-sw"), &password))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(headers["etag"], "\"1\"");
    let id = created["id"].as_str().unwrap().to_owned();
    // The response is metadata and nothing else: the exact set of members, no secret, no size.
    let mut members: Vec<&str> = created
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        [
            "created_at_unix_seconds",
            "description",
            "expires_at_unix_seconds",
            "id",
            "name",
            "organization_id",
            "purpose",
            "revision",
            "secret_revision",
            "state",
            "type",
            "updated_at_unix_seconds",
            "username"
        ]
    );
    assert_eq!(created["purpose"], "asset");
    assert_eq!(created["type"], "ssh_password");
    assert_eq!(created["username"], "svc-tarantula");
    assert_eq!(created["state"], "active");
    assert_eq!(created["organization_id"], s.org);
    // Reading it back, singly and in a list, never shows it either.
    let single = s.get(&s.admin, &format!("{}/{id}", base(&s.org))).await;
    let listed = s.get(&s.admin, &base(&s.org)).await;
    assert_eq!(single.0, StatusCode::OK);
    assert_eq!(listed.0, StatusCode::OK);
    for text in [
        created.to_string(),
        single.2.to_string(),
        listed.2.to_string(),
    ] {
        assert!(!text.contains(SENTINEL), "{text}");
    }
    assert_eq!(single.2, created);
    // At rest: the ciphertext opens ONLY for this organization, this profile and this revision.
    let (nonce, ciphertext) = s.stored(&id).await;
    // The length of the ciphertext tells the size of the secret only to the nearest 64 bytes.
    assert_eq!(ciphertext.len() % 64, 16);
    assert!(
        !ciphertext
            .windows(SENTINEL.len())
            .any(|w| w == SENTINEL.as_bytes())
    );
    let v = vault();
    let plaintext = v.open(&s.org, &id, 1, &nonce, &ciphertext).expect("opens");
    assert_eq!(
        serde_json::from_slice::<Value>(&plaintext).unwrap(),
        json!({"password": password})
    );
    assert!(v.open(&s.other_org, &id, 1, &nonce, &ciphertext).is_err());
    assert!(
        v.open(&s.org, "another-profile", 1, &nonce, &ciphertext)
            .is_err()
    );
    assert!(v.open(&s.org, &id, 2, &nonce, &ciphertext).is_err());
}

#[tokio::test]
async fn a_ciphertext_moved_to_another_profile_does_not_open_there() {
    let Some(s) = scene().await else { return };
    let first = s
        .make(password_credential(&unique("a"), &format!("a-{SENTINEL}")))
        .await;
    let second = s
        .make(password_credential(&unique("b"), &format!("b-{SENTINEL}")))
        .await;
    // An attacker with write access to the table copies one row over the other.
    let (nonce, ciphertext) = s.stored(&first).await;
    let mut tx = s.env.owner().await;
    sqlx::query(
        "UPDATE tarantula.credential_secrets SET nonce=$2,ciphertext=$3 WHERE credential_id=$1",
    )
    .bind(&second)
    .bind(&nonce)
    .bind(&ciphertext)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let (moved_nonce, moved) = s.stored(&second).await;
    assert!(
        vault()
            .open(&s.org, &second, 1, &moved_nonce, &moved)
            .is_err()
    );
    assert!(
        vault()
            .open(&s.org, &first, 1, &moved_nonce, &moved)
            .is_ok()
    );
}

#[tokio::test]
async fn replacing_the_secret_makes_a_new_revision_and_only_it_opens() {
    let Some(s) = scene().await else { return };
    let id = s
        .make(password_credential(
            &unique("rot"),
            &format!("old-{SENTINEL}"),
        ))
        .await;
    let (old_nonce, old_cipher) = s.stored(&id).await;
    let uri = format!("{}/{id}/secret", base(&s.org));
    let stale = s
        .send(
            "PUT",
            &uri,
            &s.admin,
            &[("Idempotency-Key", &key())],
            json!({"secret": {"password": "x"}}),
        )
        .await;
    assert_code(
        &stale,
        StatusCode::PRECONDITION_REQUIRED,
        "precondition_required",
    );
    let wrong = s
        .mutate("PUT", &uri, 7, json!({"secret": {"password": "x-1"}}))
        .await;
    assert_code(&wrong, StatusCode::PRECONDITION_FAILED, "revision_conflict");
    assert_eq!(
        s.stored(&id).await,
        (old_nonce.clone(), old_cipher.clone()),
        "a refused rotation changes nothing"
    );

    let new_password = format!("new-{SENTINEL}");
    let idem = key();
    let put = |password: &str| {
        s.send(
            "PUT",
            &uri,
            &s.admin,
            &[("Idempotency-Key", &idem), ("If-Match", "\"1\"")],
            json!({"secret": {"password": password}}),
        )
    };
    let (status, headers, rotated) = put(&new_password).await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    assert_eq!(headers["etag"], "\"2\"");
    assert_eq!(
        (
            rotated["revision"].as_i64(),
            rotated["secret_revision"].as_i64()
        ),
        (Some(2), Some(2))
    );
    assert!(!rotated.to_string().contains(SENTINEL));
    let (nonce, cipher) = s.stored(&id).await;
    assert_ne!(cipher, old_cipher);
    let v = vault();
    assert!(
        v.open(&s.org, &id, 1, &nonce, &cipher).is_err(),
        "the old revision no longer opens it"
    );
    assert!(
        v.open(&s.org, &id, 1, &old_nonce, &old_cipher).is_ok(),
        "(the old row was valid for revision 1)"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&v.open(&s.org, &id, 2, &nonce, &cipher).unwrap()).unwrap(),
        json!({"password": new_password})
    );
    // The same key and the same body is the same answer, not a second rotation; another body is a
    // conflict.
    let replay = put(&new_password).await;
    assert_eq!((replay.0, &replay.2), (StatusCode::OK, &rotated));
    assert_eq!(s.stored(&id).await, (nonce, cipher));
    let other = put(&format!("different-{SENTINEL}")).await;
    assert_code(&other, StatusCode::CONFLICT, "idempotency_conflict");
}

/// 05-FIA4 B: the username is part of what the AGENT receives, so changing it moves the SECRET revision too (the copy the
/// AGENT holds is then older than the reference and it is fetched again). The ciphertext is bound to the secret revision
/// (AAD), so the SERVER seals the same secret again for the new one in the same transaction.
#[tokio::test]
async fn fi4_changing_the_username_moves_the_secret_revision_and_seals_the_same_secret_again() {
    let Some(s) = scene().await else { return };
    let id = s
        .make(password_credential(&unique("user"), "pw-user-1"))
        .await;
    let uri = format!("{}/{id}", base(&s.org));
    let (old_nonce, old_cipher) = s.stored(&id).await;
    let v = vault();
    // Control: a change of the name alone and a "change" to the same username do not touch the secret.
    let (status, _, same) = s
        .mutate(
            "PATCH",
            &uri,
            1,
            json!({"name": unique("renamed"), "username": "svc-tarantula"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{same}");
    assert_eq!(
        (same["revision"].as_i64(), same["secret_revision"].as_i64()),
        (Some(2), Some(1))
    );
    assert_eq!(s.stored(&id).await, (old_nonce, old_cipher.clone()));
    // A different username: the secret revision moves with the revision, once.
    let (status, headers, body) = s
        .mutate("PATCH", &uri, 2, json!({"username": "other-user"}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers["etag"], "\"3\"");
    assert_eq!(
        (
            body["username"].as_str(),
            body["revision"].as_i64(),
            body["secret_revision"].as_i64()
        ),
        (Some("other-user"), Some(3), Some(2))
    );
    // The same secret, sealed for revision 2: it opens there and no longer for revision 1 (so a delivery reads the
    // right pair `username` + `secret_revision` and the AGENT can open nothing stale).
    let (nonce, cipher) = s.stored(&id).await;
    assert_ne!(cipher, old_cipher);
    assert!(v.open(&s.org, &id, 1, &nonce, &cipher).is_err());
    assert_eq!(
        serde_json::from_slice::<Value>(&v.open(&s.org, &id, 2, &nonce, &cipher).unwrap()).unwrap(),
        json!({"password": "pw-user-1"})
    );
    // A refused change (stale `If-Match`) moves nothing.
    let stale = s
        .mutate("PATCH", &uri, 2, json!({"username": "third-user"}))
        .await;
    assert_code(&stale, StatusCode::PRECONDITION_FAILED, "revision_conflict");
    let (_, after) = s.stored(&id).await;
    assert_eq!(after, cipher);
}

/// 07-T20 debt: rotating only the password KEEPS the `enable_secret` (it used to be dropped with the old object); a
/// new one replaces it; `clear_fields: ["enable_secret"]` removes it. The audit records only what was done, never a value.
#[tokio::test]
async fn rotating_the_password_keeps_the_enable_secret_and_only_clear_fields_removes_it() {
    let Some(s) = scene().await else { return };
    let id = s.make(enabled_credential(&unique("enable"), "pw-1")).await;
    let uri = format!("{}/{id}/secret", base(&s.org));
    let v = vault();
    let opened = |revision: i64, (nonce, cipher): (Vec<u8>, Vec<u8>)| {
        serde_json::from_slice::<Value>(&v.open(&s.org, &id, revision, &nonce, &cipher).unwrap())
            .unwrap()
    };
    // Only the password: the elevation secret stays (and is sealed for the new revision).
    let (status, _, body) = s
        .mutate("PUT", &uri, 1, json!({"secret": {"password": "pw-2"}}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        opened(2, s.stored(&id).await),
        json!({"password": "pw-2", "enable_secret": "enable-pw-1"})
    );
    // A new `enable_secret` replaces it.
    let (status, _, body) = s
        .mutate(
            "PUT",
            &uri,
            2,
            json!({"secret": {"password": "pw-3", "enable_secret": "enable-new"}}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        opened(3, s.stored(&id).await),
        json!({"password": "pw-3", "enable_secret": "enable-new"})
    );
    // `clear_fields` together with a new value is a conflict; a field that is not the elevation secret is invalid.
    let both = s
        .mutate(
            "PUT",
            &uri,
            3,
            json!({"secret": {"password": "x", "enable_secret": "y"}, "clear_fields": ["enable_secret"]}),
        )
        .await;
    assert_field(&both, "secret.enable_secret", "conflicts_with_clear");
    let other = s
        .mutate(
            "PUT",
            &uri,
            3,
            json!({"secret": {"password": "x"}, "clear_fields": ["password"]}),
        )
        .await;
    assert_field(&other, "clear_fields", "invalid_value");
    // Asked to remove it: gone.
    let (status, _, body) = s
        .mutate(
            "PUT",
            &uri,
            3,
            json!({"secret": {"password": "pw-4"}, "clear_fields": ["enable_secret"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(opened(4, s.stored(&id).await), json!({"password": "pw-4"}));
    // A profile that never had one: a plain rotation stays plain (control) and no `enable_secret` is audited.
    let (status, _, body) = s
        .mutate("PUT", &uri, 4, json!({"secret": {"password": "pw-5"}}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(opened(5, s.stored(&id).await), json!({"password": "pw-5"}));
    // The audit says only preserved / removed, never a value.
    let trail: Vec<Value> = s
        .env
        .audit(&s.org)
        .await
        .into_iter()
        .filter(|(action, _)| action == "credential.secret_replaced")
        .map(|(_, details)| details)
        .collect();
    let marks: Vec<Option<&str>> = trail
        .iter()
        .map(|details| details["enable_secret"].as_str())
        .collect();
    assert_eq!(
        marks,
        [Some("preserved"), None, Some("removed"), None],
        "{trail:?}"
    );
    assert!(!format!("{trail:?}").contains("enable-"));
}

/// 05-FIA4 B: the only way the runtime reads the sealed pair (to seal it again) is for an administrator of the
/// organization of the context, about a live profile of that same organization.
#[tokio::test]
async fn fi4_the_routine_that_hands_over_the_sealed_secret_is_for_the_administrator_of_the_context_organization()
 {
    let Some(s) = scene().await else { return };
    let id = s
        .make(password_credential(&unique("sealed"), "pw-sealed-1"))
        .await;
    let stored = s.stored(&id).await;
    // (who, organization of the context, organization asked) -> the rows or the SQLSTATE
    let ask = |who: &Person, context: &str, asked: &str| {
        let (who, context, asked, id) = (
            who.clone(),
            context.to_owned(),
            asked.to_owned(),
            id.clone(),
        );
        let env = &s.env;
        async move {
            let mut tx = env.runtime_tx(&who, false, &context).await;
            sqlx::query_as::<_, (Vec<u8>, Vec<u8>)>(
                "SELECT r_nonce,r_ciphertext FROM tarantula.credential_secret_sealed($1,$2)",
            )
            .bind(&asked)
            .bind(&id)
            .fetch_all(&mut *tx)
            .await
            .map_err(|error| {
                error
                    .as_database_error()
                    .and_then(|e| e.code())
                    .map(|code| code.to_string())
            })
        }
    };
    // Control: the administrator of the organization gets the stored pair.
    assert_eq!(ask(&s.admin, &s.org, &s.org).await, Ok(vec![stored]));
    // An operator or a reader of the organization, the administrator of ANOTHER organization, and a context that
    // is not the organization asked: all refused before any read.
    for (who, context, asked, code) in [
        (&s.operator, &s.org, &s.org, "42501"),
        (&s.reader, &s.org, &s.org, "42501"),
        (&s.other_admin, &s.other_org, &s.org, "PTA20"),
        (&s.admin, &s.org, &s.other_org, "PTA20"),
    ] {
        assert_eq!(
            ask(who, context, asked).await,
            Err(Some(code.to_owned())),
            "{context} asks about {asked}"
        );
    }
    // The administrator of the other organization, in its own context, about a profile that is not its own.
    assert_eq!(
        ask(&s.other_admin, &s.other_org, &s.other_org).await,
        Ok(vec![])
    );
    // No user in the context (the same organization, but nobody behind it): refused, not "empty".
    let nobody = Person {
        id: String::new(),
        ..s.admin.clone()
    };
    assert_eq!(
        ask(&nobody, &s.org, &s.org).await,
        Err(Some("42501".to_owned()))
    );
    // A deleted profile hands over nothing. The handler also drops the secret row, so the profile is marked deleted
    // here with the secret row left in place: the routine's own filter is then the only thing in the way. The control
    // is the same profile while alive.
    let gone = s
        .make(password_credential(&unique("sealed-gone"), "pw-gone-1"))
        .await;
    let gone_pair = s.stored(&gone).await;
    let ask_for = |credential: &str| {
        let (credential, env, admin, org) = (
            credential.to_owned(),
            &s.env,
            s.admin.clone(),
            s.org.clone(),
        );
        async move {
            let mut tx = env.runtime_tx(&admin, false, &org).await;
            sqlx::query_as::<_, (Vec<u8>, Vec<u8>)>(
                "SELECT r_nonce,r_ciphertext FROM tarantula.credential_secret_sealed($1,$2)",
            )
            .bind(&org)
            .bind(&credential)
            .fetch_all(&mut *tx)
            .await
            .unwrap()
        }
    };
    assert_eq!(ask_for(&gone).await, vec![gone_pair.clone()]);
    let mut owner = s.env.owner().await;
    sqlx::query(
        "UPDATE tarantula.credential_profiles SET deleted_at=clock_timestamp() WHERE id=$1",
    )
    .bind(&gone)
    .execute(&mut *owner)
    .await
    .unwrap();
    owner.commit().await.unwrap();
    assert_eq!(
        s.stored(&gone).await,
        gone_pair,
        "the secret row is still there"
    );
    assert_eq!(ask_for(&gone).await, Vec::<(Vec<u8>, Vec<u8>)>::new());
    // A suspended organization has no administrator for the routine: refused, even for its own administrator. (The
    // organization of this scene belongs to this test alone.)
    let mut owner = s.env.owner().await;
    sqlx::query("UPDATE tarantula.organizations SET status='suspended' WHERE id=$1")
        .bind(&s.org)
        .execute(&mut *owner)
        .await
        .unwrap();
    owner.commit().await.unwrap();
    assert_eq!(
        ask(&s.admin, &s.org, &s.org).await,
        Err(Some("42501".to_owned()))
    );
}

#[tokio::test]
async fn editing_the_metadata_does_not_touch_the_secret() {
    let Some(s) = scene().await else { return };
    let id = s
        .make(password_credential(&unique("meta"), "pw-meta-1"))
        .await;
    let before = s.stored(&id).await;
    let uri = format!("{}/{id}", base(&s.org));
    let name = unique("renamed");
    let (status, headers, body) = s
        .mutate(
            "PATCH",
            &uri,
            1,
            json!({"name": name, "description": "switch de borda", "expires_at_unix_seconds": common::now() + 3600}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers["etag"], "\"2\"");
    assert_eq!(
        (
            body["name"].as_str(),
            body["description"].as_str(),
            body["username"].as_str()
        ),
        (
            Some(name.as_str()),
            Some("switch de borda"),
            Some("svc-tarantula")
        )
    );
    assert_eq!(
        (body["revision"].as_i64(), body["secret_revision"].as_i64()),
        (Some(2), Some(1))
    );
    assert_eq!(s.stored(&id).await, before);
    // Clearing: description and expiry go; the username of an SSH profile cannot.
    let (status, _, cleared) = s
        .mutate(
            "PATCH",
            &uri,
            2,
            json!({"clear_fields": ["description", "expires_at_unix_seconds"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert_eq!(
        (
            cleared["description"].clone(),
            cleared["expires_at_unix_seconds"].clone()
        ),
        (Value::Null, Value::Null)
    );
    assert_field(
        &s.mutate("PATCH", &uri, 3, json!({"clear_fields": ["username"]}))
            .await,
        "username",
        "required",
    );
    assert_field(
        &s.mutate(
            "PATCH",
            &uri,
            3,
            json!({"description": "x", "clear_fields": ["description"]}),
        )
        .await,
        "description",
        "conflicts_with_clear",
    );
    assert_field(
        &s.mutate("PATCH", &uri, 3, json!({"clear_fields": ["name"]}))
            .await,
        "clear_fields",
        "invalid_value",
    );
    assert_field(
        &s.mutate("PATCH", &uri, 3, json!({"expires_at_unix_seconds": 5}))
            .await,
        "expires_at_unix_seconds",
        "out_of_range",
    );
    // Nothing to change, a field that cannot change (the type), a stale revision, no revision.
    assert_code(
        &s.mutate("PATCH", &uri, 3, json!({})).await,
        StatusCode::BAD_REQUEST,
        "invalid_request",
    );
    assert_code(
        &s.mutate("PATCH", &uri, 3, json!({"type": "ssh_key"})).await,
        StatusCode::BAD_REQUEST,
        "invalid_request",
    );
    assert_code(
        &s.mutate("PATCH", &uri, 1, json!({"description": "y"}))
            .await,
        StatusCode::PRECONDITION_FAILED,
        "revision_conflict",
    );
    let no_revision = s
        .send(
            "PATCH",
            &uri,
            &s.admin,
            &[("Idempotency-Key", &key())],
            json!({"description": "y"}),
        )
        .await;
    assert_code(
        &no_revision,
        StatusCode::PRECONDITION_REQUIRED,
        "precondition_required",
    );
    assert_eq!(s.stored(&id).await, before);
    // An identifier the type does not take cannot be added by a patch either.
    let community = s
        .make(json!({"name": unique("snmp"), "type": "snmp_v2c", "secret": {"community": "c"}}))
        .await;
    assert_field(
        &s.mutate(
            "PATCH",
            &format!("{}/{community}", base(&s.org)),
            1,
            json!({"username": "someone"}),
        )
        .await,
        "username",
        "not_allowed",
    );
}

// ------------------------------------------------------------------------------- input rules

#[tokio::test]
async fn every_type_takes_its_own_identifier_and_secret_and_refuses_the_rest() {
    let Some(s) = scene().await else { return };
    let key_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END OPENSSH PRIVATE KEY-----\n";
    let valid = [
        json!({"type": "ssh_password", "username": "u", "secret": {"password": "p"}}),
        json!({"type": "ssh_key", "username": "u", "secret": {"private_key": key_pem, "passphrase": "pp"}}),
        json!({"type": "telnet_password", "secret": {"password": "p"}}),
        json!({"type": "telnet_password", "username": "u", "secret": {"password": "p"}}),
        json!({"type": "snmp_v2c", "secret": {"community": "public-ro"}}),
        json!({"type": "snmp_v3", "username": "monitor", "secret": {"auth_password": "authauth1", "priv_password": "privpriv1"}}),
        json!({"type": "snmp_v3", "username": "monitor", "secret": {}}),
        json!({"type": "https_token", "secret": {"token": "t0k3n"}}),
        json!({"type": "https_basic", "username": "api", "secret": {"password": "p"}}),
    ];
    for mut body in valid {
        body["name"] = json!(unique("ok"));
        let (status, _, reply) = s.post(&s.admin, body.clone()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}: {reply}");
    }
    let invalid: [(Value, &str, &str); 15] = [
        (
            json!({"type": "ssh_password", "secret": {"password": "p"}}),
            "username",
            "required",
        ),
        (
            json!({"type": "ssh_password", "username": "u", "secret": {}}),
            "secret.password",
            "required",
        ),
        (
            json!({"type": "ssh_password", "username": "u", "secret": {"password": "p", "token": "t"}}),
            "secret.token",
            "not_allowed",
        ),
        (
            json!({"type": "snmp_v2c", "username": "u", "secret": {"community": "c"}}),
            "username",
            "not_allowed",
        ),
        (
            json!({"type": "https_token", "secret": {"password": "p"}}),
            "secret.password",
            "not_allowed",
        ),
        (
            json!({"type": "https_token", "secret": {"token": "t", "community": "c"}}),
            "secret.community",
            "not_allowed",
        ),
        (
            json!({"type": "ssh_key", "username": "u", "secret": {"private_key": "not a key"}}),
            "secret.private_key",
            "invalid_format",
        ),
        (
            json!({"type": "snmp_v3", "username": "u", "secret": {"priv_password": "privpriv1"}}),
            "secret.priv_password",
            "requires_auth_password",
        ),
        (
            json!({"type": "ssh_password", "username": "u", "secret": {"password": ""}}),
            "secret.password",
            "required",
        ),
        (
            json!({"type": "ssh_password", "username": "u", "secret": {"password": "a\nb"}}),
            "secret.password",
            "invalid_format",
        ),
        (
            json!({"type": "ssh_password", "username": "u", "secret": {"password": "x".repeat(1025)}}),
            "secret.password",
            "too_long",
        ),
        (
            json!({"type": "rsh_password", "username": "u", "secret": {"password": "p"}}),
            "type",
            "invalid_value",
        ),
        (
            json!({"type": "ssh_password", "username": "u", "secret": {"password": "p"}, "expires_at_unix_seconds": 1}),
            "expires_at_unix_seconds",
            "out_of_range",
        ),
        (
            json!({"type": "ssh_password", "username": "u\u{7}", "secret": {"password": "p"}}),
            "username",
            "invalid_format",
        ),
        (
            json!({"type": "ssh_password", "username": "u", "description": "d".repeat(501), "secret": {"password": "p"}}),
            "description",
            "too_long",
        ),
    ];
    for (mut body, field, code) in invalid {
        body["name"] = json!(unique("bad"));
        let reply = s.post(&s.admin, body.clone()).await;
        assert_field(&reply, field, code);
    }
    // A blank name, an unknown member (also inside the secret), a secret that is not an object,
    // and no secret at all are malformed requests; none repeats what it was sent.
    let secret = format!("pw-{SENTINEL}");
    for body in [
        json!({"name": " ", "type": "ssh_password", "username": "u", "secret": {"password": secret}}),
        json!({"name": unique("x"), "type": "ssh_password", "username": "u", "secret": {"pass": secret}}),
        json!({"name": unique("x"), "type": "ssh_password", "username": "u", "secret": secret}),
        json!({"name": unique("x"), "type": "ssh_password", "username": "u", "role": "admin", "secret": {"password": secret}}),
        json!({"name": unique("x"), "type": "ssh_password", "username": "u"}),
    ] {
        let reply = s.post(&s.admin, body).await;
        assert_eq!(reply.0, StatusCode::BAD_REQUEST, "{}", reply.2);
        assert!(!reply.2.to_string().contains(SENTINEL));
    }
    // A body over the limit is refused as too large, not parsed.
    let huge = s
        .post(
            &s.admin,
            password_credential(&unique("huge"), &"p".repeat(40_000)),
        )
        .await;
    assert_code(&huge, StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
}

#[tokio::test]
async fn names_are_unique_per_organization_without_regard_to_case_and_are_reusable_after_deletion()
{
    let Some(s) = scene().await else { return };
    let name = unique("Core-SW");
    let id = s.make(password_credential(&name, "p1")).await;
    let clash = s
        .post(&s.admin, password_credential(&name.to_uppercase(), "p2"))
        .await;
    assert_code(&clash, StatusCode::CONFLICT, "credential_name_exists");
    // Another organization may use the same name.
    let (status, _, _) = s
        .env
        .call(
            "POST",
            &base(&s.other_org),
            Some(&s.other_admin.token),
            &[("Idempotency-Key", &key())],
            password_credential(&name, "p3"),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    // Renaming into a taken name clashes too.
    let other = s.make(password_credential(&unique("other"), "p4")).await;
    let rename = s
        .mutate(
            "PATCH",
            &format!("{}/{other}", base(&s.org)),
            1,
            json!({"name": name.to_lowercase()}),
        )
        .await;
    assert_code(&rename, StatusCode::CONFLICT, "credential_name_exists");
    // After a (logical) deletion the name is free again, and the profile is gone from every read.
    let uri = format!("{}/{id}", base(&s.org));
    assert_eq!(
        s.mutate("DELETE", &uri, 1, Value::Null).await.0,
        StatusCode::OK
    );
    assert_eq!(s.get(&s.admin, &uri).await.0, StatusCode::NOT_FOUND);
    let listed = s.get(&s.admin, &base(&s.org)).await;
    assert!(
        listed.2["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["id"] != id.as_str())
    );
    s.make(password_credential(&name, "p5")).await;
    // A deleted profile cannot be edited, rotated or deleted again, and its ciphertext is gone.
    assert_eq!(
        s.mutate("PATCH", &uri, 2, json!({"description": "z"}))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.mutate(
            "PUT",
            &format!("{uri}/secret"),
            2,
            json!({"secret": {"password": "q"}})
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.mutate("DELETE", &uri, 2, Value::Null).await.0,
        StatusCode::NOT_FOUND
    );
    let mut tx = s.env.owner().await;
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.credential_secrets WHERE credential_id=$1",
    )
    .bind(&id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn the_list_is_ordered_paged_by_cursor_and_searchable() {
    let Some(s) = scene().await else { return };
    let org = s.env.org("cred-list").await;
    let admin = s
        .env
        .person(
            "cred-list-admin",
            Some((&org, "organization_administrator")),
        )
        .await;
    for name in ["delta", "Alpha", "charlie", "Bravo", "echo-nas"] {
        let (status, _, body) = s
            .env
            .call(
                "POST",
                &base(&org),
                Some(&admin.token),
                &[("Idempotency-Key", &key())],
                password_credential(name, "p"),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    let mut names = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let uri = match &cursor {
            Some(cursor) => format!("{}?limit=2&cursor={cursor}", base(&org)),
            None => format!("{}?limit=2", base(&org)),
        };
        let (status, _, page) = s
            .env
            .call("GET", &uri, Some(&admin.token), &[], Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        names.extend(
            page["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["name"].as_str().unwrap().to_owned()),
        );
        pages += 1;
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(
        (names.iter().map(String::as_str).collect::<Vec<_>>(), pages),
        (vec!["Alpha", "Bravo", "charlie", "delta", "echo-nas"], 3)
    );
    let (_, _, found) = s
        .env
        .call(
            "GET",
            &format!("{}?q=NAS", base(&org)),
            Some(&admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(found["data"].as_array().unwrap().len(), 1);
    let bad = s
        .env
        .call(
            "GET",
            &format!("{}?cursor=zz", base(&org)),
            Some(&admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_field(&bad, "cursor", "invalid_format");
}

// ------------------------------------------------------------------- where the secret must not be

#[tokio::test]
async fn the_secret_is_in_no_table_audit_event_idempotency_record_or_error_in_the_clear() {
    let Some(s) = scene().await else { return };
    // The sweep itself finds a planted marker (a sweep that cannot find anything proves nothing).
    let planted = format!("planted-{SENTINEL}");
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.sites(organization_id,name) VALUES ($1,$2)")
        .bind(&s.org)
        .bind(&planted)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(tables_holding(&s.env, SENTINEL).await, ["sites"]);
    let mut tx = s.env.owner().await;
    sqlx::query("DELETE FROM tarantula.sites WHERE name=$1")
        .bind(&planted)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Every operation that carries a secret, successful or refused, with the marker in it.
    let mut replies = Vec::new();
    let id = s
        .make(enabled_credential(
            &unique("sweep"),
            &format!("create-{SENTINEL}"),
        ))
        .await;
    let uri = format!("{}/{id}", base(&s.org));
    replies.push(
        s.mutate(
            "PUT",
            &format!("{uri}/secret"),
            1,
            json!({"secret": {"password": format!("rotate-{SENTINEL}"), "enable_secret": format!("enable-rotate-{SENTINEL}")}}),
        )
        .await,
    );
    replies.push(
        s.mutate(
            "PUT",
            &format!("{uri}/secret"),
            1,
            json!({"secret": {"password": format!("stale-{SENTINEL}"), "enable_secret": format!("enable-stale-{SENTINEL}")}}),
        )
        .await,
    );
    replies.push(
        s.mutate(
            "PUT",
            &format!("{uri}/secret"),
            2,
            json!({"secret": {"token": format!("wrong-field-{SENTINEL}")}}),
        )
        .await,
    );
    replies.push(
        s.post(
            &s.admin,
            password_credential(&unique("sweep-bad"), &format!("bad\n-{SENTINEL}")),
        )
        .await,
    );
    // An elevation secret on a type with no CLI login is refused, and not echoed.
    replies.push(
        s.post(
            &s.admin,
            json!({"name": unique("sweep-https"), "type": "https_basic", "username": "u", "secret": {"password": format!("https-{SENTINEL}"), "enable_secret": format!("enable-https-{SENTINEL}")}}),
        )
        .await,
    );
    replies.push(
        s.post(
            &s.operator,
            password_credential(&unique("sweep-denied"), &format!("denied-{SENTINEL}")),
        )
        .await,
    );
    replies.push(
        s.post(
            &s.other_admin,
            password_credential(&unique("sweep-other"), &format!("other-{SENTINEL}")),
        )
        .await,
    );
    replies.push(
        s.send("POST", &base(&s.org), &s.admin, &[("Idempotency-Key", &key())], json!({"name": unique("x"), "type": "ssh_password", "username": "u", "secret": {"password": SENTINEL, "extra": SENTINEL}})).await,
    );
    let asset = s.asset().await;
    replies.push(
        s.send(
            "POST",
            &links(&s.org, &asset),
            &s.admin,
            &[("Idempotency-Key", &key())],
            json!({"credential_id": id, "priority": 1}),
        )
        .await,
    );
    replies.push(
        s.mutate("PATCH", &uri, 2, json!({"description": "after rotation"}))
            .await,
    );
    for reply in &replies {
        assert!(!reply.2.to_string().contains(SENTINEL), "{}", reply.2);
    }
    assert_eq!(replies[0].0, StatusCode::OK);
    let tables = tables_holding(&s.env, SENTINEL).await;
    assert!(tables.is_empty(), "the secret leaked into: {tables:?}");
    // The idempotency record of a request that carried a secret is not a bare hash of it either:
    // anyone able to read the table could otherwise test guesses against it.
    let mut tx = s.env.owner().await;
    let hashes: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT request_hash FROM tarantula.organization_idempotency WHERE operation LIKE 'credentials.%'",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert!(!hashes.is_empty());
    for guess in [
        format!("create-{SENTINEL}"),
        format!("rotate-{SENTINEL}"),
        json!({"password": format!("create-{SENTINEL}")}).to_string(),
        json!({"password": format!("rotate-{SENTINEL}")}).to_string(),
    ] {
        assert!(
            !hashes
                .iter()
                .any(|hash| hash.as_slice() == digest(&SHA256, guess.as_bytes()).as_ref())
        );
    }
}

#[tokio::test]
async fn audit_records_what_happened_and_never_the_secret_and_member_reads_are_not_audited() {
    let Some(s) = scene().await else { return };
    let id = s
        .make(enabled_credential(
            &unique("audit"),
            &format!("a-{SENTINEL}"),
        ))
        .await;
    let uri = format!("{}/{id}", base(&s.org));
    s.mutate(
        "PUT",
        &format!("{uri}/secret"),
        1,
        json!({"secret": {"password": format!("b-{SENTINEL}"), "enable_secret": format!("enable-b-{SENTINEL}")}}),
    )
    .await;
    s.mutate("PATCH", &uri, 2, json!({"description": "d"}))
        .await;
    let asset = s.asset().await;
    s.send(
        "POST",
        &links(&s.org, &asset),
        &s.admin,
        &[("Idempotency-Key", &key())],
        json!({"credential_id": id, "priority": 5}),
    )
    .await;
    s.get(&s.admin, &uri).await;
    s.get(&s.admin, &base(&s.org)).await;
    s.mutate(
        "DELETE",
        &format!("{}/{id}", links(&s.org, &asset)),
        1,
        Value::Null,
    )
    .await;
    s.mutate("DELETE", &uri, 3, Value::Null).await;
    let actions: Vec<String> = s
        .env
        .audit(&s.org)
        .await
        .into_iter()
        .map(|(action, details)| {
            assert!(
                !details.to_string().contains(SENTINEL),
                "{action}: {details}"
            );
            action
        })
        .collect();
    assert_eq!(
        actions
            .iter()
            .filter(|a| a.starts_with("credential.") || a.starts_with("asset_credential."))
            .map(String::as_str)
            .collect::<Vec<_>>(),
        [
            "credential.created",
            "credential.secret_replaced",
            "credential.updated",
            "asset_credential.linked",
            "asset_credential.unlinked",
            "credential.deleted"
        ],
        "member reads leave nothing"
    );

    // A global administrator reading without a vinculo is audited (DEC-105): list and read.
    let global = s.env.global_person("cred-global").await;
    let other = s.make(password_credential(&unique("audit-2"), "p")).await;
    assert_eq!(s.get(&global, &base(&s.org)).await.0, StatusCode::OK);
    assert_eq!(
        s.get(&global, &format!("{}/{other}", base(&s.org))).await.0,
        StatusCode::OK
    );
    let audited: Vec<String> = s
        .env
        .audit(&s.org)
        .await
        .into_iter()
        .map(|(action, _)| action)
        .collect();
    assert!(
        audited.iter().any(|a| a == "credential.listed")
            && audited.iter().any(|a| a == "credential.read")
    );
}

#[tokio::test]
async fn without_the_credential_key_nothing_is_stored_and_metadata_still_reads() {
    let Some(s) = scene().await else { return };
    let id = s.make(password_credential(&unique("keyless"), "p")).await;
    let app = router(AppState::with_totp_key(
        s.env.db.runtime.clone(),
        common::TOTP_KEY,
    ));
    let call =
        |method, uri, headers, body| call_with(&app, &s.admin.token, method, uri, headers, body);
    let created = call(
        "POST",
        base(&s.org),
        vec![("Idempotency-Key", key())],
        password_credential(&unique("nokey"), "p"),
    )
    .await;
    assert_code(
        &(created.0, created.1, created.2),
        StatusCode::SERVICE_UNAVAILABLE,
        "credential_encryption_unavailable",
    );
    let rotated = call(
        "PUT",
        format!("{}/{id}/secret", base(&s.org)),
        vec![("Idempotency-Key", key()), ("If-Match", quoted(1))],
        json!({"secret": {"password": "q"}}),
    )
    .await;
    assert_eq!(rotated.0, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        s.stored(&id).await.1.len() > 16,
        "the secret that was there stays"
    );
    let read = call("GET", format!("{}/{id}", base(&s.org)), vec![], Value::Null).await;
    assert_eq!(read.0, StatusCode::OK);
    let listed = call("GET", base(&s.org), vec![], Value::Null).await;
    assert_eq!(listed.0, StatusCode::OK);
}

// ------------------------------------------------------------------- who may, and across organizations

#[tokio::test]
async fn only_administrators_reach_credentials_and_no_organization_reaches_another() {
    let Some(s) = scene().await else { return };
    let id = s
        .make(password_credential(
            &unique("idor"),
            &format!("p-{SENTINEL}"),
        ))
        .await;
    let asset = s.asset().await;
    let uri = format!("{}/{id}", base(&s.org));
    let secret_uri = format!("{uri}/secret");
    let links_uri = links(&s.org, &asset);
    type Planned = (&'static str, String, Vec<(&'static str, String)>, Value);
    let calls: Vec<Planned> = vec![
        ("GET", base(&s.org), vec![], Value::Null),
        ("GET", uri.clone(), vec![], Value::Null),
        (
            "POST",
            base(&s.org),
            vec![("Idempotency-Key", key())],
            password_credential(&unique("n"), "p"),
        ),
        (
            "PATCH",
            uri.clone(),
            vec![("Idempotency-Key", key()), ("If-Match", quoted(1))],
            json!({"description": "x"}),
        ),
        (
            "PUT",
            secret_uri,
            vec![("Idempotency-Key", key()), ("If-Match", quoted(1))],
            json!({"secret": {"password": "q"}}),
        ),
        (
            "DELETE",
            uri.clone(),
            vec![("Idempotency-Key", key()), ("If-Match", quoted(1))],
            Value::Null,
        ),
        ("GET", links_uri.clone(), vec![], Value::Null),
        (
            "POST",
            links_uri,
            vec![("Idempotency-Key", key())],
            json!({"credential_id": id, "priority": 1}),
        ),
    ];
    // Operators and readers of the organization: 403 on everything, names included.
    for who in [&s.operator, &s.reader] {
        for (method, uri, headers, body) in &calls {
            let headers: Vec<(&str, &str)> =
                headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
            let reply = s
                .env
                .call(method, uri, Some(&who.token), &headers, body.clone())
                .await;
            assert_code(&reply, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    // An administrator of ANOTHER organization: the organization does not exist for them (404).
    for (method, uri, headers, body) in &calls {
        let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let reply = s
            .env
            .call(
                method,
                uri,
                Some(&s.other_admin.token),
                &headers,
                body.clone(),
            )
            .await;
        assert_eq!(reply.0, StatusCode::NOT_FOUND, "{method} {uri}");
    }
    // The same administrator in THEIR organization with the foreign profile's id: not found
    // either, and nothing of it changes (the identifier proves nothing across organizations).
    let foreign = base(&s.other_org);
    let foreign_uri = format!("{foreign}/{id}");
    for (method, uri, with_revision, body) in [
        ("GET", foreign_uri.clone(), false, Value::Null),
        (
            "PATCH",
            foreign_uri.clone(),
            true,
            json!({"description": "stolen"}),
        ),
        (
            "PUT",
            format!("{foreign_uri}/secret"),
            true,
            json!({"secret": {"password": "stolen"}}),
        ),
        ("DELETE", foreign_uri.clone(), true, Value::Null),
    ] {
        let mut headers = vec![("Idempotency-Key", key())];
        if with_revision {
            headers.push(("If-Match", quoted(1)));
        }
        let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let reply = s
            .env
            .call(method, &uri, Some(&s.other_admin.token), &headers, body)
            .await;
        assert_eq!(reply.0, StatusCode::NOT_FOUND, "{method}");
    }
    let still = s.get(&s.admin, &format!("{}/{id}", base(&s.org))).await;
    assert_eq!(
        (still.2["revision"].as_i64(), still.2["description"].clone()),
        (Some(1), Value::Null)
    );
    assert!(
        !s.get(&s.admin, &base(&s.org)).await.2["data"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // And nobody signed out reaches anything (401 before any validation).
    let anonymous = call_on(&s.env.app, "POST", &base(&s.org), None, &[], Value::Null).await;
    assert_eq!(anonymous.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_account_that_owes_a_password_change_cannot_use_credentials() {
    let Some(s) = scene().await else { return };
    let global = s.env.global_person("cred-gate-global").await;
    let (status, _, body) = s
        .env
        .call(
            "PATCH",
            &format!("/api/v1/organizations/{}/password-check", s.org),
            Some(&global.token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            json!({"enabled": true}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.sessions SET password_change_required=true WHERE user_id=$1")
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    for reply in [
        s.get(&s.admin, &base(&s.org)).await,
        s.post(&s.admin, password_credential(&unique("gate"), "p"))
            .await,
    ] {
        assert_code(&reply, StatusCode::FORBIDDEN, "password_change_required");
    }
}

#[tokio::test]
async fn row_level_security_and_privileges_keep_the_secret_and_other_organizations_out_of_reach() {
    let Some(s) = scene().await else { return };
    let id = s.make(password_credential(&unique("rls"), "p")).await;
    let asset = s.asset().await;
    s.send(
        "POST",
        &links(&s.org, &asset),
        &s.admin,
        &[("Idempotency-Key", &key())],
        json!({"credential_id": id, "priority": 1}),
    )
    .await;
    let rows = |person: &Person, global: bool, org: String, table: &'static str| {
        let env = &s.env;
        let person = person.clone();
        async move {
            let mut tx = env.runtime_tx(&person, global, &org).await;
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
                "SELECT count(*) FROM tarantula.{table}"
            )))
            .fetch_one(&mut *tx)
            .await
            .unwrap()
        }
    };
    for table in [
        "credential_profiles",
        "credential_secrets",
        "asset_credentials",
    ] {
        assert!(
            rows(&s.admin, false, s.org.clone(), table).await >= 1,
            "{table}: the administrator sees theirs"
        );
        // Not an operator, not a reader, not the administrator of another organization, and not
        // even the administrator of this one when the context names another organization.
        assert_eq!(
            rows(&s.operator, false, s.org.clone(), table).await,
            0,
            "{table} operator"
        );
        assert_eq!(
            rows(&s.reader, false, s.org.clone(), table).await,
            0,
            "{table} reader"
        );
        assert_eq!(
            rows(&s.other_admin, false, s.other_org.clone(), table).await,
            0,
            "{table} other"
        );
        assert_eq!(
            rows(&s.other_admin, false, s.org.clone(), table).await,
            0,
            "{table} other, naming this org"
        );
        assert_eq!(
            rows(&s.admin, false, s.other_org.clone(), table).await,
            0,
            "{table} wrong context"
        );
    }
    // The runtime role cannot read the ciphertext back, delete profiles, or move identity columns.
    for sql in [
        "SELECT ciphertext FROM tarantula.credential_secrets",
        "SELECT nonce FROM tarantula.credential_secrets",
        "DELETE FROM tarantula.credential_profiles",
        "UPDATE tarantula.credential_profiles SET kind='ssh_key'",
        "UPDATE tarantula.credential_profiles SET organization_id=organization_id",
        "UPDATE tarantula.asset_credentials SET credential_id=credential_id",
    ] {
        let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
        let error = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&mut *tx)
            .await
            .expect_err(sql);
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{sql}"
        );
    }
    // A link never crosses organizations: the composite references refuse it even for the owner.
    let foreign_asset = s.env.asset(&s.other_org, "active", &[]).await;
    let mut tx = s.env.owner().await;
    let error = sqlx::query("INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id,priority) VALUES ($1,$2,$3,1)")
        .bind(&s.other_org)
        .bind(&foreign_asset)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .expect_err("cross-organization link");
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("23503")
    );
}

// ------------------------------------------------------------------------------------ the links

fn link_body(credential: &str, priority: i32) -> Value {
    json!({"credential_id": credential, "priority": priority})
}

#[tokio::test]
async fn an_asset_lists_its_credentials_in_priority_order_and_guards_the_references() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let uri = links(&s.org, &asset);
    let (c1, c2, c3) = (
        s.make(password_credential(&unique("l1"), "p")).await,
        s.make(password_credential(&unique("l2"), "p")).await,
        s.make(json!({"name": unique("l3"), "type": "snmp_v2c", "secret": {"community": "c"}}))
            .await,
    );
    let link = |credential: &str, priority: i32| {
        s.send(
            "POST",
            &uri,
            &s.admin,
            &[("Idempotency-Key", &key())],
            link_body(credential, priority),
        )
    };
    let (status, headers, first) = link(&c1, 20).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(headers["etag"], "\"1\"");
    assert_eq!(
        (first["type"].clone(), first["state"].clone()),
        (json!("ssh_password"), json!("active"))
    );
    assert_eq!(link(&c2, 10).await.0, StatusCode::CREATED);
    assert_eq!(link(&c3, 10).await.0, StatusCode::CREATED);
    let order = |reply: &Reply| -> Vec<String> {
        reply.2["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["credential_id"].as_str().unwrap().to_owned())
            .collect()
    };
    // Priority first; equal priorities keep the order they were linked in.
    let listed = s.get(&s.admin, &uri).await;
    assert_eq!(order(&listed), [c2.clone(), c3.clone(), c1.clone()]);
    assert!(!listed.2.to_string().contains("secret"), "{}", listed.2);
    // Same profile twice, an out-of-range priority, an unknown profile, another organization's.
    assert_code(
        &link(&c1, 5).await,
        StatusCode::CONFLICT,
        "credential_already_linked",
    );
    for bad in [0, 101, -3] {
        assert_field(&link(&c1, bad).await, "priority", "out_of_range");
    }
    assert_field(
        &link("no-such-profile", 1).await,
        "credential_id",
        "not_found",
    );
    let foreign = {
        let (_, _, body) = s
            .env
            .call(
                "POST",
                &base(&s.other_org),
                Some(&s.other_admin.token),
                &[("Idempotency-Key", &key())],
                password_credential(&unique("f"), "p"),
            )
            .await;
        body["id"].as_str().unwrap().to_owned()
    };
    assert_field(&link(&foreign, 1).await, "credential_id", "not_found");
    // Reordering: the priority changes under If-Match, a stale revision is refused.
    let one = format!("{uri}/{c1}");
    let (status, headers, moved) = s.mutate("PATCH", &one, 1, json!({"priority": 1})).await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(
        (
            headers["etag"].to_str().unwrap(),
            moved["priority"].as_i64()
        ),
        ("\"2\"", Some(1))
    );
    assert_code(
        &s.mutate("PATCH", &one, 1, json!({"priority": 2})).await,
        StatusCode::PRECONDITION_FAILED,
        "revision_conflict",
    );
    assert_field(
        &s.mutate("PATCH", &one, 2, json!({"priority": 200})).await,
        "priority",
        "out_of_range",
    );
    assert_eq!(
        order(&s.get(&s.admin, &uri).await),
        [c1.clone(), c2.clone(), c3.clone()]
    );
    // A profile that an asset uses cannot be deleted; unlinked, it can (and then cannot be linked).
    let profile = format!("{}/{c1}", base(&s.org));
    assert_code(
        &s.mutate("DELETE", &profile, 1, Value::Null).await,
        StatusCode::CONFLICT,
        "credential_in_use",
    );
    assert_eq!(s.get(&s.admin, &profile).await.0, StatusCode::OK);
    assert_code(
        &s.mutate("DELETE", &one, 1, Value::Null).await,
        StatusCode::PRECONDITION_FAILED,
        "revision_conflict",
    );
    assert_eq!(
        s.mutate("DELETE", &one, 2, Value::Null).await.0,
        StatusCode::OK
    );
    assert_eq!(
        s.mutate("DELETE", &one, 2, Value::Null).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.mutate("DELETE", &profile, 1, Value::Null).await.0,
        StatusCode::OK
    );
    assert_field(&link(&c1, 1).await, "credential_id", "not_found");
    assert_eq!(order(&s.get(&s.admin, &uri).await), [c2, c3]);
    // The asset must exist, in this organization, and not be deleted.
    let missing = s.get(&s.admin, &links(&s.org, "no-such-asset")).await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    let foreign_asset = s.env.asset(&s.other_org, "active", &[]).await;
    assert_eq!(
        s.get(&s.admin, &links(&s.org, &foreign_asset)).await.0,
        StatusCode::NOT_FOUND
    );
    let gone = s.env.deleted_asset(&s.org, &s.admin.id, 1).await;
    // (An existing but deleted asset is readable by the administrator, M1 of the review.)
    assert_eq!(
        s.get(&s.admin, &links(&s.org, &gone)).await.0,
        StatusCode::OK
    );
    let c4 = s.make(password_credential(&unique("l4"), "p")).await;
    let on_gone = s
        .send(
            "POST",
            &links(&s.org, &gone),
            &s.admin,
            &[("Idempotency-Key", &key())],
            link_body(&c4, 1),
        )
        .await;
    assert_eq!(on_gone.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_asset_has_at_most_eight_credentials_and_an_expired_one_cannot_be_linked() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let uri = links(&s.org, &asset);
    for index in 0..8 {
        let id = s
            .make(password_credential(&unique(&format!("cap{index}")), "p"))
            .await;
        let reply = s
            .send(
                "POST",
                &uri,
                &s.admin,
                &[("Idempotency-Key", &key())],
                link_body(&id, index + 1),
            )
            .await;
        assert_eq!(reply.0, StatusCode::CREATED, "{}", reply.2);
    }
    let ninth = s.make(password_credential(&unique("cap8"), "p")).await;
    let reply = s
        .send(
            "POST",
            &uri,
            &s.admin,
            &[("Idempotency-Key", &key())],
            link_body(&ninth, 9),
        )
        .await;
    assert_code(&reply, StatusCode::CONFLICT, "too_many_credentials");

    // Expiry follows the injected clock: at `expires_at` the profile is expired and cannot be linked.
    let clock = TestClock::at(common::now() as i64);
    let app = {
        let clock = clock.clone();
        router(
            AppState::with_totp_key(s.env.db.runtime.clone(), common::TOTP_KEY)
                .with_credential_key(&common::CREDENTIAL_KEY)
                .unwrap()
                .with_clock(move || clock.now()),
        )
    };
    let call =
        |method, uri, headers, body| call_with(&app, &s.admin.token, method, uri, headers, body);
    let (status, _, short) = call(
        "POST",
        base(&s.org),
        vec![("Idempotency-Key", key())],
        json!({"name": unique("short"), "type": "snmp_v2c", "secret": {"community": "c"}, "expires_at_unix_seconds": clock.now() + 100}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{short}");
    let short_id = short["id"].as_str().unwrap().to_owned();
    let other_asset = s.asset().await;
    let target = links(&s.org, &other_asset);
    clock.set(clock.now() + 99);
    let read = call(
        "GET",
        format!("{}/{short_id}", base(&s.org)),
        vec![],
        Value::Null,
    )
    .await;
    assert_eq!(read.2["state"], "active");
    clock.set(clock.now() + 1);
    let read = call(
        "GET",
        format!("{}/{short_id}", base(&s.org)),
        vec![],
        Value::Null,
    )
    .await;
    assert_eq!(read.2["state"], "expired");
    let linked = call(
        "POST",
        target.clone(),
        vec![("Idempotency-Key", key())],
        link_body(&short_id, 1),
    )
    .await;
    assert_code(
        &(linked.0, linked.1, linked.2),
        StatusCode::CONFLICT,
        "credential_expired",
    );
    // Renewing the validity makes it linkable again.
    let renew = call(
        "PATCH",
        format!("{}/{short_id}", base(&s.org)),
        vec![("Idempotency-Key", key()), ("If-Match", quoted(1))],
        json!({"expires_at_unix_seconds": clock.now() + 1000}),
    )
    .await;
    assert_eq!(renew.0, StatusCode::OK, "{}", renew.2);
    let linked = call(
        "POST",
        target,
        vec![("Idempotency-Key", key())],
        link_body(&short_id, 1),
    )
    .await;
    assert_eq!(linked.0, StatusCode::CREATED, "{}", linked.2);
}

#[tokio::test]
async fn the_database_itself_refuses_what_the_links_must_never_become() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let id = s.make(password_credential(&unique("guard"), "p")).await;
    let sent = s
        .send(
            "POST",
            &links(&s.org, &asset),
            &s.admin,
            &[("Idempotency-Key", &key())],
            link_body(&id, 1),
        )
        .await;
    assert_eq!(sent.0, StatusCode::CREATED);
    let refused = |sql: &'static str, binds: Vec<String>, code: &'static str| {
        let env = &s.env;
        async move {
            let mut tx = env.owner().await;
            let mut query = sqlx::query(sql);
            for bind in &binds {
                query = query.bind(bind);
            }
            let error = query.execute(&mut *tx).await.expect_err(sql);
            assert_eq!(
                error.as_database_error().and_then(|e| e.code()).as_deref(),
                Some(code),
                "{sql}"
            );
        }
    };
    // Deleting a profile that is linked, resurrecting a deleted one, a secret revision that jumps.
    refused(
        "UPDATE tarantula.credential_profiles SET deleted_at=clock_timestamp() WHERE id=$1",
        vec![id.clone()],
        "23503",
    )
    .await;
    refused(
        "UPDATE tarantula.credential_profiles SET secret_revision=secret_revision+2 WHERE id=$1",
        vec![id.clone()],
        "42501",
    )
    .await;
    refused(
        "UPDATE tarantula.credential_profiles SET secret_revision=secret_revision-1 WHERE id=$1",
        vec![id.clone()],
        "42501",
    )
    .await;
    let unlinked = s
        .mutate(
            "DELETE",
            &format!("{}/{id}", links(&s.org, &asset)),
            1,
            Value::Null,
        )
        .await;
    assert_eq!(unlinked.0, StatusCode::OK);
    assert_eq!(
        s.mutate("DELETE", &format!("{}/{id}", base(&s.org)), 1, Value::Null)
            .await
            .0,
        StatusCode::OK
    );
    refused(
        "UPDATE tarantula.credential_profiles SET deleted_at=NULL WHERE id=$1",
        vec![id.clone()],
        "42501",
    )
    .await;
    refused(
        "UPDATE tarantula.credential_profiles SET description='x' WHERE id=$1",
        vec![id.clone()],
        "42501",
    )
    .await;
    refused(
        "INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id,priority) SELECT organization_id,$2,id,1 FROM tarantula.credential_profiles WHERE id=$1",
        vec![id.clone(), asset.clone()],
        "23503",
    )
    .await;
    // The real purge of an asset deleted long ago takes its links and leaves the profile alone.
    let kept = s.make(password_credential(&unique("kept"), "p")).await;
    let doomed = s.asset().await;
    let sent = s
        .send(
            "POST",
            &links(&s.org, &doomed),
            &s.admin,
            &[("Idempotency-Key", &key())],
            link_body(&kept, 1),
        )
        .await;
    assert_eq!(sent.0, StatusCode::CREATED);
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET status='decommissioned',deleted_at=clock_timestamp()-interval '400 days',deleted_by=$2 WHERE id=$1")
        .bind(&doomed)
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let purged = tarantula_server::assets::purge_deleted_assets(&s.env.db.runtime)
        .await
        .unwrap();
    assert!(purged >= 1);
    let mut tx = s.env.owner().await;
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.asset_credentials WHERE asset_id=$1")
            .bind(&doomed)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(left, 0);
    assert_eq!(
        s.get(&s.admin, &format!("{}/{kept}", base(&s.org))).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_profile_has_one_purpose_for_ever_and_the_one_for_a_repository_never_reaches_an_asset() {
    let Some(s) = scene().await else { return };
    // Without a purpose a profile is an asset's, as before.
    let plain = s.make(password_credential(&unique("plain"), "p")).await;
    let read = s.get(&s.admin, &format!("{}/{plain}", base(&s.org))).await;
    assert_eq!(read.2["purpose"], "asset", "{}", read.2);
    // One made for the Git export (03-T17), only of the types a repository can use.
    let git_body = |name: &str| json!({"name": name, "type": "https_token", "purpose": "git_export", "secret": {"token": "tok-purpose-k1"}});
    let created = s.post(&s.admin, git_body(&unique("git"))).await;
    assert_eq!(created.0, StatusCode::CREATED, "{}", created.2);
    assert_eq!(created.2["purpose"], "git_export");
    let git = created.2["id"].as_str().unwrap().to_owned();
    assert_eq!(
        s.get(&s.admin, &format!("{}/{git}", base(&s.org))).await.2["purpose"],
        "git_export"
    );
    let listed = s.get(&s.admin, &base(&s.org)).await;
    let purposes: Vec<(&str, &str)> = listed.2["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["id"].as_str().unwrap(),
                row["purpose"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(
        purposes.contains(&(plain.as_str(), "asset"))
            && purposes.contains(&(git.as_str(), "git_export"))
    );
    // Audited without the secret: the purpose is a fixed word.
    let audit = s.env.audit(&s.org).await;
    let created_event = audit
        .iter()
        .find(|(action, details)| action == "credential.created" && details["credential_id"] == git)
        .expect("credential.created");
    assert_eq!(created_event.1["purpose"], "git_export");
    assert!(!format!("{audit:?}").contains("tok-purpose-k1"));
    // Validation.
    let mut unknown = git_body(&unique("odd"));
    unknown["purpose"] = json!("other");
    assert_field(&s.post(&s.admin, unknown).await, "purpose", "invalid_value");
    assert_field(
        &s.post(
            &s.admin,
            json!({"name": unique("ssh"), "type": "ssh_password", "username": "u", "purpose": "git_export", "secret": {"password": "p"}}),
        )
        .await,
        "type",
        "not_allowed_for_purpose",
    );
    // It cannot be linked to an asset (it would reach the AGENT), and it cannot be changed.
    let asset = s.asset().await;
    let linked = s
        .send(
            "POST",
            &links(&s.org, &asset),
            &s.admin,
            &[("Idempotency-Key", &key())],
            link_body(&git, 1),
        )
        .await;
    assert_field(&linked, "credential_id", "purpose_not_allowed");
    let changed = s
        .mutate(
            "PATCH",
            &format!("{}/{git}", base(&s.org)),
            1,
            json!({"purpose": "asset"}),
        )
        .await;
    assert!(changed.0.is_client_error(), "{}", changed.2);
    assert_eq!(
        s.get(&s.admin, &format!("{}/{git}", base(&s.org))).await.2["purpose"],
        "git_export"
    );
    // The database says the same to anything that bypasses the API, the owner of the schema included.
    let mut tx = s.env.owner().await;
    let error = sqlx::query("UPDATE tarantula.credential_profiles SET purpose='asset' WHERE id=$1")
        .bind(&git)
        .execute(&mut *tx)
        .await
        .expect_err("the purpose never changes");
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    drop(tx);
    let mut tx = s.env.owner().await;
    let error = sqlx::query("INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id,priority) VALUES ($1,$2,$3,1)")
        .bind(&s.org)
        .bind(&asset)
        .bind(&git)
        .execute(&mut *tx)
        .await
        .expect_err("a repository's profile is not an asset's");
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("23514")
    );
    drop(tx);
    // The ordinary profile still links.
    let ok = s
        .send(
            "POST",
            &links(&s.org, &asset),
            &s.admin,
            &[("Idempotency-Key", &key())],
            link_body(&plain, 1),
        )
        .await;
    assert_eq!(ok.0, StatusCode::CREATED, "{}", ok.2);
}

#[tokio::test]
async fn deleting_a_profile_and_linking_it_at_the_same_time_never_leaves_a_link_to_a_deleted_profile()
 {
    let Some(s) = scene().await else { return };
    for round in 0..8 {
        let asset = s.asset().await;
        let id = s
            .make(password_credential(&unique(&format!("race{round}")), "p"))
            .await;
        let uri = format!("{}/{id}", base(&s.org));
        let (link, delete) = tokio::join!(
            s.send(
                "POST",
                &links(&s.org, &asset),
                &s.admin,
                &[("Idempotency-Key", &key())],
                link_body(&id, 1)
            ),
            s.mutate("DELETE", &uri, 1, Value::Null),
        );
        let mut tx = s.env.owner().await;
        let (deleted, linked): (bool, bool) = sqlx::query_as(
            "SELECT p.deleted_at IS NOT NULL, EXISTS(SELECT 1 FROM tarantula.asset_credentials l WHERE l.credential_id=p.id) FROM tarantula.credential_profiles p WHERE p.id=$1",
        )
        .bind(&id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert!(
            !(deleted && linked),
            "round {round}: link {} / delete {}",
            link.0,
            delete.0
        );
        // Exactly one of the two won, and the loser said why.
        assert!(
            (link.0 == StatusCode::CREATED && delete.0 == StatusCode::CONFLICT)
                || (link.0 == StatusCode::BAD_REQUEST && delete.0 == StatusCode::OK),
            "round {round}: link {} {} / delete {} {}",
            link.0,
            link.2,
            delete.0,
            delete.2
        );
    }
}

#[tokio::test]
async fn an_administrator_frees_a_profile_that_a_deleted_asset_still_holds() {
    let Some(s) = scene().await else { return };
    let (kept, doomed) = (s.asset().await, s.asset().await);
    let id = s.make(password_credential(&unique("held"), "p")).await;
    for asset in [&kept, &doomed] {
        let linked = s
            .send(
                "POST",
                &links(&s.org, asset),
                &s.admin,
                &[("Idempotency-Key", &key())],
                link_body(&id, 1),
            )
            .await;
        assert_eq!(linked.0, StatusCode::CREATED, "{}", linked.2);
    }
    // One of the assets is deleted (logically), as the inventory allows once decommissioned.
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET status='decommissioned',deleted_at=clock_timestamp(),deleted_by=$2 WHERE id=$1")
        .bind(&doomed)
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let profile = format!("{}/{id}", base(&s.org));
    // The refusal says HOW MANY assets hold the profile and how many of them are deleted, not which.
    let refused = s.mutate("DELETE", &profile, 1, Value::Null).await;
    assert_code(&refused, StatusCode::CONFLICT, "credential_in_use");
    assert_eq!(
        (
            refused.2["linked_assets"].as_i64(),
            refused.2["deleted_linked_assets"].as_i64()
        ),
        (Some(2), Some(1))
    );
    let text = refused.2.to_string();
    assert!(!text.contains(&kept) && !text.contains(&doomed), "{text}");
    // The administrator still lists the links of the deleted asset and removes them; nobody else can.
    let uri = links(&s.org, &doomed);
    let listed = s.get(&s.admin, &uri).await;
    assert_eq!(listed.0, StatusCode::OK, "{}", listed.2);
    assert_eq!(listed.2["data"][0]["credential_id"], id.as_str());
    for who in [&s.operator, &s.reader] {
        assert_eq!(s.get(who, &uri).await.0, StatusCode::FORBIDDEN);
    }
    let unlinked = s
        .mutate("DELETE", &format!("{uri}/{id}"), 1, Value::Null)
        .await;
    assert_eq!(unlinked.0, StatusCode::OK, "{}", unlinked.2);
    // Still held by the live asset: now the count is one, none deleted.
    let refused = s.mutate("DELETE", &profile, 1, Value::Null).await;
    assert_eq!(
        (
            refused.2["linked_assets"].as_i64(),
            refused.2["deleted_linked_assets"].as_i64()
        ),
        (Some(1), Some(0))
    );
    let live = s
        .mutate(
            "DELETE",
            &format!("{}/{id}", links(&s.org, &kept)),
            1,
            Value::Null,
        )
        .await;
    assert_eq!(live.0, StatusCode::OK);
    assert_eq!(
        s.mutate("DELETE", &profile, 1, Value::Null).await.0,
        StatusCode::OK
    );
    // A deleted asset still cannot get NEW links, and one that does not exist is still not found.
    let other = s.make(password_credential(&unique("held2"), "p")).await;
    let attempt = s
        .send(
            "POST",
            &uri,
            &s.admin,
            &[("Idempotency-Key", &key())],
            link_body(&other, 1),
        )
        .await;
    assert_eq!(attempt.0, StatusCode::NOT_FOUND);
    assert_eq!(
        s.get(&s.admin, &links(&s.org, "no-such-asset")).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn the_key_check_registers_the_first_key_and_refuses_any_other() {
    let Some(s) = scene().await else { return };
    let other_key = [0x44_u8; 32];
    let check = |key: [u8; 32]| {
        let pool = s.env.db.runtime.clone();
        async move { verify_credential_key(&pool, &key).await }
    };
    // First start of the installation: nothing registered yet.
    let mut tx = s.env.owner().await;
    sqlx::query("DELETE FROM tarantula.credential_key_check")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(check(common::CREDENTIAL_KEY).await, Ok(()));
    let mut tx = s.env.owner().await;
    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT check_value FROM tarantula.credential_key_check")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(stored, vault().key_check_value());
    // Later starts: the same key passes, another is refused and cannot replace the registered one.
    assert_eq!(check(common::CREDENTIAL_KEY).await, Ok(()));
    assert_eq!(check(other_key).await, Err(KeyCheckError::Mismatch));
    assert_eq!(check(other_key).await, Err(KeyCheckError::Mismatch));
    assert_eq!(check(common::CREDENTIAL_KEY).await, Ok(()));
    let after: Vec<u8> =
        sqlx::query_scalar("SELECT check_value FROM tarantula.credential_key_check")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(after, stored);
    // The runtime role cannot read or write the table; only the routine reaches it.
    for sql in [
        "SELECT check_value FROM tarantula.credential_key_check",
        "UPDATE tarantula.credential_key_check SET check_value=check_value",
        "DELETE FROM tarantula.credential_key_check",
        "INSERT INTO tarantula.credential_key_check(check_value) VALUES (decode(repeat('00',32),'hex'))",
    ] {
        let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
        let error = sqlx::query(sql).execute(&mut *tx).await.expect_err(sql);
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{sql}"
        );
    }
}

#[tokio::test]
async fn whoever_may_not_manage_credentials_gets_403_even_where_the_key_is_missing() {
    let Some(s) = scene().await else { return };
    let id = s
        .make(password_credential(&unique("keyless-403"), "p"))
        .await;
    let app = router(AppState::with_totp_key(
        s.env.db.runtime.clone(),
        common::TOTP_KEY,
    ));
    for (who, want) in [
        (&s.operator, StatusCode::FORBIDDEN),
        (&s.reader, StatusCode::FORBIDDEN),
        (&s.admin, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let created = call_with(
            &app,
            &who.token,
            "POST",
            base(&s.org),
            vec![("Idempotency-Key", key())],
            password_credential(&unique("nokey"), "p"),
        )
        .await;
        assert_eq!(created.0, want, "create {}", created.2);
        let rotated = call_with(
            &app,
            &who.token,
            "PUT",
            format!("{}/{id}/secret", base(&s.org)),
            vec![("Idempotency-Key", key()), ("If-Match", quoted(1))],
            json!({"secret": {"password": "q"}}),
        )
        .await;
        assert_eq!(rotated.0, want, "rotate {}", rotated.2);
    }
    // A control character in a rotation is refused on its shape, before anything is sized or stored.
    let bad = s
        .mutate(
            "PUT",
            &format!("{}/{id}/secret", base(&s.org)),
            1,
            json!({"secret": {"password": "a\u{1}b"}}),
        )
        .await;
    assert_field(&bad, "secret.password", "invalid_format");
}

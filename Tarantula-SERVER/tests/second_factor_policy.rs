//! 07-T21 (dívida da DEC-139): o segundo fator OBRIGATÓRIO por organização, contra o PostgreSQL descartável e a API real.
//!
//! * a política vem desligada; só o administrador (da organização ou global) a lê e muda, com revisão otimista e prova
//!   fresca (LIGAR só com o código TOTP; a senha nunca liga), idempotente e auditada;
//! * ligada, quem tem vínculo ATIVO na organização não desliga o fator (API: 403 e nada muda; o banco recusa, `PTM01`),
//!   e quem já o tem desligado fica bloqueado NESSA organização (e só nela) até religar; sem vínculo ou com o vínculo
//!   inativo nada muda; desligada de novo, tudo volta.

mod common;
mod org_fixture;

use axum::http::StatusCode;
use common::{PASSWORD, now, totp_code};
use org_fixture::{Env, Person, key};
use serde_json::{Value, json};

fn policy(org: &str) -> String {
    format!("/api/v1/organizations/{org}/second-factor-policy")
}

async fn read_factor(env: &Env, id: &str) -> bool {
    let mut tx = env.owner().await;
    let on = sqlx::query_scalar("SELECT mfa_enabled FROM tarantula.users WHERE id=$1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .expect("factor");
    tx.rollback().await.expect("rollback");
    on
}

/// Sets the factor and forgets the anti-replay step (fixture only), so each proof below can use the current code.
async fn set_factor(env: &Env, id: &str, on: bool) {
    let mut tx = env.owner().await;
    sqlx::query("UPDATE tarantula.users SET mfa_enabled=$2,last_totp_step=-1 WHERE id=$1")
        .bind(id)
        .bind(on)
        .execute(&mut *tx)
        .await
        .expect("set factor");
    tx.commit().await.expect("commit");
}

fn code(who: &Person) -> String {
    totp_code(&who.username, now())
}

/// PATCH with the right proof (`totp_code`) for the current revision.
async fn patch(
    env: &Env,
    org: &str,
    who: &Person,
    revision: i64,
    required: bool,
    proof: Value,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut body = json!({"required": required});
    for (name, value) in proof.as_object().cloned().unwrap_or_default() {
        body[name] = value;
    }
    env.call(
        "PATCH",
        &policy(org),
        Some(&who.token),
        &[
            ("If-Match", &format!("\"{revision}\"")),
            ("Idempotency-Key", &key()),
        ],
        body,
    )
    .await
}

async fn get_policy(
    env: &Env,
    org: &str,
    who: &Person,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    env.call("GET", &policy(org), Some(&who.token), &[], Value::Null)
        .await
}

/// A PATCH with the given `If-Match` header and idempotency key (to replay one).
async fn patch_keyed(
    env: &Env,
    org: &str,
    who: &Person,
    revision: &str,
    idem: &str,
    body: Value,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    env.call(
        "PATCH",
        &policy(org),
        Some(&who.token),
        &[("If-Match", revision), ("Idempotency-Key", idem)],
        body,
    )
    .await
}

async fn turn_on(env: &Env, org: &str, admin: &Person, revision: i64) {
    set_factor(env, &admin.id, true).await;
    let (status, _, body) = patch(
        env,
        org,
        admin,
        revision,
        true,
        json!({"totp_code": code(admin)}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["required"], true);
}

async fn disable_factor(env: &Env, who: &Person) -> (StatusCode, Value) {
    set_factor(env, &who.id, true).await;
    let (status, _, body) = env
        .call(
            "POST",
            "/api/v1/auth/mfa/disable",
            Some(&who.token),
            &[],
            json!({"current_password": PASSWORD, "totp": code(who)}),
        )
        .await;
    (status, body)
}

async fn list_assets(env: &Env, org: &str, who: &Person) -> (StatusCode, Value) {
    let (status, _, body) = env
        .call(
            "GET",
            &format!("/api/v1/organizations/{org}/assets"),
            Some(&who.token),
            &[],
            Value::Null,
        )
        .await;
    (status, body)
}

#[tokio::test]
async fn the_policy_is_off_by_default_and_only_an_administrator_with_a_fresh_proof_changes_it() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("sf-admin").await;
    let other = env.org("sf-other").await;
    let admin = env
        .person("sf-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("sf-op", Some((&org, "operator"))).await;
    let foreign = env
        .person("sf-foreign", Some((&other, "organization_administrator")))
        .await;

    let (status, headers, body) = get_policy(&env, &org, &admin).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["required"].clone(), body["revision"].clone()),
        (json!(false), json!(1))
    );
    assert_eq!(headers["etag"], "\"1\"");
    // Nobody else reads or changes it: an operator, and the administrator of ANOTHER organization.
    assert_eq!(
        get_policy(&env, &org, &operator).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_policy(&env, &org, &foreign).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, ..) = patch(
        &env,
        &org,
        &operator,
        1,
        true,
        json!({"totp_code": code(&operator)}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, ..) = patch(
        &env,
        &org,
        &foreign,
        1,
        true,
        json!({"totp_code": code(&foreign)}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // No proof, a wrong one and a password (never accepted to turn it ON) leave it off.
    let (status, _, body) = patch(&env, &org, &admin, 1, true, json!({})).await;
    assert_eq!(
        (status, &body["code"]),
        (StatusCode::FORBIDDEN, &json!("reauthentication_failed")),
        "{body}"
    );
    let (status, ..) = patch(&env, &org, &admin, 1, true, json!({"totp_code": "000000"})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, body) = patch(
        &env,
        &org,
        &admin,
        1,
        true,
        json!({"current_password": PASSWORD}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(get_policy(&env, &org, &admin).await.2["required"], false);

    // The right code (positive control): on, revision 2, audited without any proof.
    set_factor(&env, &admin.id, true).await;
    let idem = key();
    let proof = code(&admin);
    let call = |revision: &'static str, required: bool, extra: Value| {
        patch_keyed(
            &env,
            &org,
            &admin,
            revision,
            &idem,
            json!({"required": required, "totp_code": extra}),
        )
    };
    let (status, headers, body) = call("\"1\"", true, json!(proof)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["required"].clone(), body["revision"].clone()),
        (json!(true), json!(2))
    );
    assert_eq!(headers["etag"], "\"2\"");
    // The same key and content is the same answer WITHOUT a new proof (the code was consumed); another content is 409.
    let (status, _, replay) = call("\"1\"", true, json!("000000")).await;
    assert_eq!((status, &replay), (StatusCode::OK, &body));
    let (status, ..) = call("\"1\"", false, json!("000000")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // A stale revision is 412 (with a valid proof, so it is the revision that is refused).
    set_factor(&env, &admin.id, true).await;
    let (status, ..) = patch(
        &env,
        &org,
        &admin,
        1,
        false,
        json!({"totp_code": code(&admin)}),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let trail = env.audit(&org).await;
    let updated: Vec<&Value> = trail
        .iter()
        .filter(|(action, _)| action == "organization.second_factor_policy_updated")
        .map(|(_, details)| details)
        .collect();
    assert_eq!(updated.len(), 1, "{trail:?}");
    assert_eq!(updated[0]["required"], true);
    assert!(!format!("{trail:?}").contains(&proof));
}

#[tokio::test]
async fn an_account_without_the_factor_cannot_turn_the_policy_on_but_turns_it_off_with_its_password()
 {
    let Some(env) = Env::new().await else { return };
    let org = env.org("sf-nofactor").await;
    let admin = env
        .person("sf-nf-admin", Some((&org, "organization_administrator")))
        .await;
    let second = env
        .person("sf-nf-second", Some((&org, "organization_administrator")))
        .await;
    // The administrator whose factor is off: the password is accepted to turn it OFF, never to turn it ON.
    set_factor(&env, &admin.id, false).await;
    let (status, _, body) = patch(
        &env,
        &org,
        &admin,
        1,
        true,
        json!({"current_password": PASSWORD}),
    )
    .await;
    assert_eq!(
        (status, &body["code"]),
        (StatusCode::FORBIDDEN, &json!("mfa_required")),
        "{body}"
    );
    turn_on(&env, &org, &second, 1).await;
    // Now the policy is ON and `admin` (factor off) is blocked from administering the organization until the factor is back.
    let (status, _, body) = env
        .call("GET", &policy(&org), Some(&admin.token), &[], Value::Null)
        .await;
    assert_eq!(
        (status, &body["code"]),
        (
            StatusCode::FORBIDDEN,
            &json!("organization_second_factor_required")
        ),
        "{body}"
    );
    // The way out is not organization-scoped: the session still reads its own identity.
    let (status, ..) = env
        .call(
            "GET",
            "/api/v1/auth/me",
            Some(&admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    // Turning it OFF with the PASSWORD: an account whose factor is off and that is not blocked (a global administrator
    // without a vinculo; the administrators above are members, so they are blocked or need the code).
    let global = env.global_person("sf-nf-global").await;
    set_factor(&env, &global.id, false).await;
    let (status, _, body) = patch(
        &env,
        &org,
        &global,
        2,
        false,
        json!({"current_password": PASSWORD}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["required"], false);
    // Off: `admin` (factor still off) works in the organization again.
    assert_eq!(list_assets(&env, &org, &admin).await.0, StatusCode::OK);
}

#[tokio::test]
async fn with_the_policy_on_the_factor_cannot_be_turned_off_by_a_member_and_nobody_else_is_affected()
 {
    let Some(env) = Env::new().await else { return };
    let org = env.org("sf-off").await;
    let free = env.org("sf-off-free").await;
    let admin = env
        .person("sf-off-admin", Some((&org, "organization_administrator")))
        .await;
    let member = env.person("sf-off-member", Some((&org, "reader"))).await;
    let outsider = env.person("sf-off-outsider", Some((&free, "reader"))).await;
    let former = env.person("sf-off-former", Some((&org, "reader"))).await;
    // Controls before the policy: everybody may turn it off (the old behaviour, DEC-139).
    let (status, body) = disable_factor(&env, &outsider).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(!read_factor(&env, &outsider.id).await);
    turn_on(&env, &org, &admin, 1).await;

    // A member of the organization: refused, 403, and the factor is still on.
    let (status, body) = disable_factor(&env, &member).await;
    assert_eq!(
        (status, &body["code"]),
        (
            StatusCode::FORBIDDEN,
            &json!("organization_second_factor_required")
        ),
        "{body}"
    );
    assert!(read_factor(&env, &member.id).await, "nothing changed");
    // The administrator too (a role does not exempt).
    let (status, _) = disable_factor(&env, &admin).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // A link that is no longer active does not hold the factor.
    env.change_link(&former.id, &org, "reader", "revoked").await;
    let (status, body) = disable_factor(&env, &former).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    // An account of another organization is not affected (its factor is put back on, then turned off again).
    let (status, body) = disable_factor(&env, &outsider).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    // Off again: the member may (the refusal was the policy's).
    set_factor(&env, &admin.id, true).await;
    let (status, body) = {
        let (status, _, body) = patch(
            &env,
            &org,
            &admin,
            2,
            false,
            json!({"totp_code": code(&admin)}),
        )
        .await;
        (status, body)
    };
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = disable_factor(&env, &member).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

#[tokio::test]
async fn a_member_whose_factor_is_off_is_blocked_in_the_organization_that_requires_it_and_only_there()
 {
    let Some(env) = Env::new().await else { return };
    let strict = env.org("sf-block-strict").await;
    let lax = env.org("sf-block-lax").await;
    let admin = env
        .person(
            "sf-block-admin",
            Some((&strict, "organization_administrator")),
        )
        .await;
    let member = env
        .person("sf-block-member", Some((&strict, "reader")))
        .await;
    env.link(&member.id, &lax, "reader").await;
    let global = env.global_person("sf-block-global").await;
    // Before the policy: a factor that is off blocks nothing (control).
    set_factor(&env, &member.id, false).await;
    assert_eq!(list_assets(&env, &strict, &member).await.0, StatusCode::OK);
    turn_on(&env, &strict, &admin, 1).await;

    // Blocked in the organization that requires it...
    let (status, body) = list_assets(&env, &strict, &member).await;
    assert_eq!(
        (status, &body["code"]),
        (
            StatusCode::FORBIDDEN,
            &json!("organization_second_factor_required")
        ),
        "{body}"
    );
    // ...and free in the other one (an organization of the same account without the policy)...
    assert_eq!(list_assets(&env, &lax, &member).await.0, StatusCode::OK);
    // ...and the way out (the profile) is not an organization operation.
    let (status, ..) = env
        .call(
            "GET",
            "/api/v1/auth/me",
            Some(&member.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    // A global administrator without a link is not a member: not blocked, even with the factor off. With a link it is.
    set_factor(&env, &global.id, false).await;
    assert_eq!(list_assets(&env, &strict, &global).await.0, StatusCode::OK);
    env.link(&global.id, &strict, "reader").await;
    assert_eq!(
        list_assets(&env, &strict, &global).await.0,
        StatusCode::FORBIDDEN
    );
    // Back on: the member works again (positive control in the same scenario).
    set_factor(&env, &member.id, true).await;
    assert_eq!(list_assets(&env, &strict, &member).await.0, StatusCode::OK);
    // And the count the administrator sees is the one of the active members with the factor off (the global one, linked).
    let (status, _, body) = env
        .call(
            "GET",
            &policy(&strict),
            Some(&admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["members_without_factor"], 1, "{body}");
}

/// 07-T21 (dívida 1): the block is not only in `authorization::require`: the door every organization-scoped route opens
/// (`set_organization_context`) refuses a member whose factor is off, so a route that decides by RLS alone is closed too.
/// Each route has a factor-on control; with it off the answer is 403 `organization_second_factor_required`.
#[tokio::test]
async fn every_route_that_opens_the_organization_context_inherits_the_block() {
    let Some(env) = Env::new().await else { return };
    let strict = env.org("sf-door-strict").await;
    let admin = env
        .person(
            "sf-door-admin",
            Some((&strict, "organization_administrator")),
        )
        .await;
    let member = env
        .person("sf-door-member", Some((&strict, "reader")))
        .await;
    turn_on(&env, &strict, &admin, 1).await;
    // Three routes the reader reads (200) and three where the reader has no role: with the factor on `require` answers a
    // plain `forbidden`, so the second-factor code with it off can only come from the door.
    let routes = [
        ("agents", StatusCode::OK, Value::Null),
        ("alerts", StatusCode::OK, Value::Null),
        ("sites", StatusCode::OK, Value::Null),
        ("memberships", StatusCode::FORBIDDEN, json!("forbidden")),
        (
            "agent-enrollment-grants",
            StatusCode::FORBIDDEN,
            json!("forbidden"),
        ),
        ("password-check", StatusCode::FORBIDDEN, json!("forbidden")),
    ];
    set_factor(&env, &member.id, true).await;
    for (route, expected, code) in &routes {
        let path = format!("/api/v1/organizations/{strict}/{route}");
        let (status, _, body) = env
            .call("GET", &path, Some(&member.token), &[], Value::Null)
            .await;
        assert_eq!(status, *expected, "{route} with the factor on: {body}");
        assert_eq!(&body["code"], code, "{route} with the factor on: {body}");
    }
    set_factor(&env, &member.id, false).await;
    for (route, ..) in &routes {
        let path = format!("/api/v1/organizations/{strict}/{route}");
        let (status, _, body) = env
            .call("GET", &path, Some(&member.token), &[], Value::Null)
            .await;
        assert_eq!(
            (status, &body["code"]),
            (
                StatusCode::FORBIDDEN,
                &json!("organization_second_factor_required")
            ),
            "{route} with the factor off: {body}"
        );
    }
}

/// 07-T21 (M1 da revisão): the global search without an organization is not a way around the block. For a member whose factor
/// is off, the assets and the NAME of the organization that requires it do not appear (they do with the factor on; the assets of
/// an organization with no policy always do). `GET /organizations/{id}` (id, name, status, revision) is metadata that the
/// profile screens need and stays open: it is NOT blocked.
#[tokio::test]
async fn the_search_without_an_organization_hides_what_the_block_hides() {
    let Some(env) = Env::new().await else { return };
    let strict = env.org("sfsearchstrict").await;
    let lax = env.org("sfsearchlax").await;
    let admin = env
        .person(
            "sf-search-admin",
            Some((&strict, "organization_administrator")),
        )
        .await;
    let global = env.global_person("sf-search-global").await;
    env.link(&global.id, &strict, "reader").await;
    let hidden = format!("sfsearchhidden{}", common::random_hex());
    let shown = format!("sfsearchshown{}", common::random_hex());
    env.asset_with(&strict, "active", &[], None, Some(&hidden))
        .await;
    env.asset_with(&lax, "active", &[], None, Some(&shown))
        .await;
    turn_on(&env, &strict, &admin, 1).await;
    let found = |q: String| {
        let (env, token) = (&env, global.token.clone());
        async move {
            let (status, _, body) = env
                .call(
                    "GET",
                    &format!("/api/v1/search?q={q}&limit=50"),
                    Some(&token),
                    &[],
                    Value::Null,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body["data"].as_array().map_or(0, Vec::len)
        }
    };
    // Factor off: the strict organization's asset and its name are gone; the other organization's asset stays (control).
    set_factor(&env, &global.id, false).await;
    assert_eq!(found(hidden.clone()).await, 0);
    assert_eq!(found("sfsearchstrict".into()).await, 0);
    assert_eq!(found(shown).await, 1);
    // The metadata read stays open.
    let (status, ..) = env
        .call(
            "GET",
            &format!("/api/v1/organizations/{strict}"),
            Some(&global.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    // Factor on again: both appear (positive control in the same scenario).
    set_factor(&env, &global.id, true).await;
    assert_eq!(found(hidden).await, 1);
    assert_eq!(found("sfsearchstrict".into()).await, 1);
}

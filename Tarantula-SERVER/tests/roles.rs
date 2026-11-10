//! 01R-T4: the fixed role catalog (DEC-066/069/122), served by the SERVER for the WEB and the
//! CLI. It is computed from `authorization::role_rule`, the table `authorization::require` enforces,
//! so the two cannot drift apart. Real PostgreSQL for the HTTP part.

mod common;
mod trilha_a;

use axum::http::StatusCode;
use serde_json::{Value, json};
use tarantula_server::authorization::{Capability, OrganizationRole, RoleRule, role_rule};
use trilha_a::{assert_problem, ctx, key};

const ROLES: &str = "/api/v1/roles";

fn permission<'a>(role: &'a Value, id: &str) -> Option<&'a Value> {
    role["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|permission| permission["id"] == id)
}

#[tokio::test]
async fn every_signed_in_role_reads_the_same_catalog_and_nobody_else() {
    let Some(c) = ctx().await else { return };
    let org = c.org("rl-read").await;
    let mut tokens = Vec::new();
    for role in ["organization_administrator", "operator", "reader"] {
        let (_, id) = c.user(&format!("rl-{role}"), false).await;
        c.link(&org, &id, role).await;
        tokens.push(c.session(&id).await);
    }
    let (_, global_id) = c.user("rl-global", true).await;
    tokens.push(c.session(&global_id).await);
    // A signed-in account with no link at all reads it too: it describes no organization.
    let (_, loose_id) = c.user("rl-loose", false).await;
    tokens.push(c.session(&loose_id).await);

    assert_problem(
        &c.call("GET", ROLES, None, &[], Value::Null).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
    let first = c.get(ROLES, &tokens[0]).await;
    assert_eq!(first.0, StatusCode::OK, "{}", first.2);
    for token in &tokens {
        let reply = c.get(ROLES, token).await;
        assert_eq!(reply.2, first.2, "the catalog is the same for everybody");
    }

    let data = first.2["data"].as_array().unwrap();
    let summary: Vec<(&str, &str, bool, &str)> = data
        .iter()
        .map(|role| {
            (
                role["id"].as_str().unwrap(),
                role["name"].as_str().unwrap(),
                role["assignable"].as_bool().unwrap(),
                role["scope"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            (
                "global_administrator",
                "Administrador global",
                false,
                "installation"
            ),
            (
                "organization_administrator",
                "Administrador da organização",
                true,
                "organization"
            ),
            ("operator", "Operador", true, "organization"),
            ("reader", "Leitor", true, "organization"),
        ]
    );
    for role in data {
        assert!(!role["description"].as_str().unwrap().is_empty());
        let mut keys: Vec<&String> = role.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "assignable",
                "description",
                "id",
                "name",
                "permissions",
                "scope"
            ]
        );
    }
    assert_eq!(first.2.as_object().unwrap().len(), 1, "only `data`");
    // Read only, and nothing about any organization or account.
    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        let reply = c
            .call(
                method,
                ROLES,
                Some(&tokens[3]),
                &[("If-Match", "\"1\"")],
                json!({"id": "root"}),
            )
            .await;
        assert_eq!(reply.0, StatusCode::METHOD_NOT_ALLOWED, "{method}");
    }
    assert!(!first.2.to_string().contains(&org));
}

#[tokio::test]
async fn the_password_change_gate_closes_the_catalog_like_everything_else() {
    let Some(c) = ctx().await else { return };
    let gated = c.gated_token().await;
    assert_problem(
        &c.get(ROLES, &gated).await,
        StatusCode::FORBIDDEN,
        "password_change_required",
    );
}

#[tokio::test]
async fn the_catalog_is_computed_from_the_enforced_role_table() {
    let Some(c) = ctx().await else { return };
    let (_, id) = c.user("rl-matrix", true).await;
    let token = c.session(&id).await;
    let reply = c.get(ROLES, &token).await;
    let data = reply.2["data"].as_array().unwrap();
    let find = |id: &str| data.iter().find(|role| role["id"] == id).unwrap();

    // Global administrator: every capability, always audited (DEC-060); the four operations on
    // equipment need an explicit grant from it too (DEC-126 #4), written out by hand here.
    let global = find("global_administrator");
    assert_eq!(
        global["permissions"].as_array().unwrap().len(),
        Capability::ALL.len()
    );
    for capability in Capability::ALL.iter().copied() {
        let entry = permission(global, capability.name())
            .unwrap_or_else(|| panic!("{} missing", capability.name()));
        let operation = matches!(
            capability.name(),
            "collection.run" | "discovery.run" | "terminal.open" | "change.apply"
        );
        assert_eq!(
            (entry["access"].as_str(), entry["audited"].as_bool()),
            (
                Some(if operation {
                    "grant_required"
                } else {
                    "allowed"
                }),
                Some(true)
            ),
            "{}",
            capability.name()
        );
        assert!(
            entry["label"]
                .as_str()
                .is_some_and(|label| !label.is_empty())
        );
    }
    // Organization roles: exactly what `role_rule` allows, or allows with an explicit grant.
    for (role, catalog_id) in [
        (
            OrganizationRole::OrganizationAdministrator,
            "organization_administrator",
        ),
        (OrganizationRole::Operator, "operator"),
        (OrganizationRole::Reader, "reader"),
    ] {
        let entry = find(catalog_id);
        let mut expected = Vec::new();
        for capability in Capability::ALL.iter().copied() {
            match role_rule(role, capability) {
                RoleRule::Allowed => {
                    expected.push((capability.name().to_owned(), "allowed".to_owned()))
                }
                RoleRule::NeedsGrant(_) => {
                    expected.push((capability.name().to_owned(), "grant_required".to_owned()))
                }
                RoleRule::Denied => {}
            }
        }
        let listed: Vec<(String, String)> = entry["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|permission| {
                assert_eq!(permission["audited"], false, "{catalog_id}");
                (
                    permission["id"].as_str().unwrap().to_owned(),
                    permission["access"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(listed, expected, "{catalog_id}");
    }
    // Spot checks of the approved decisions, so a change of the matrix is a visible diff here too:
    // DEC-073/075 (administrator), DEC-074/075 (operator), reader without mutations.
    let operator = find("operator");
    assert_eq!(
        permission(operator, "asset.create").unwrap()["access"],
        "allowed"
    );
    assert_eq!(
        permission(operator, "asset.delete").unwrap()["access"],
        "grant_required"
    );
    assert_eq!(
        permission(operator, "terminal.open").unwrap()["access"],
        "grant_required"
    );
    assert!(
        permission(operator, "policy.manage").is_none(),
        "operators configure no policies"
    );
    // DEC-126 #4: the organization administrator operates equipment only with a grant, like the
    // operator; nothing about operations is `allowed` for any role.
    for operation in [
        "collection.run",
        "discovery.run",
        "terminal.open",
        "change.apply",
    ] {
        for catalog_id in ["organization_administrator", "operator"] {
            assert_eq!(
                permission(find(catalog_id), operation).unwrap()["access"],
                "grant_required",
                "{catalog_id} {operation}"
            );
        }
        assert!(
            permission(find("reader"), operation).is_none(),
            "{operation}"
        );
    }
    // Agents (02-T16): everybody reads, only administrators label.
    for catalog_id in ["organization_administrator", "operator", "reader"] {
        assert_eq!(
            permission(find(catalog_id), "agent.read").unwrap()["access"],
            "allowed",
            "{catalog_id}"
        );
    }
    assert_eq!(
        permission(find("organization_administrator"), "agent.manage").unwrap()["access"],
        "allowed"
    );
    assert!(permission(find("operator"), "agent.manage").is_none());
    assert!(permission(find("reader"), "agent.manage").is_none());
    // Credential profiles (03-T9): administrators only, not even the names for the others.
    for capability in [
        "credential.read",
        "credential.manage",
        "host_key.read",
        "host_key.manage",
    ] {
        assert_eq!(
            permission(find("organization_administrator"), capability).unwrap()["access"],
            "allowed",
            "{capability}"
        );
        for catalog_id in ["operator", "reader"] {
            assert!(
                permission(find(catalog_id), capability).is_none(),
                "{catalog_id} {capability}"
            );
        }
    }
    // Transport policy (03-T6, DEC-038): every member reads the Telnet switches, administrators
    // alone change them; enabling a transport is never a grantable permission.
    for catalog_id in ["organization_administrator", "operator", "reader"] {
        assert_eq!(
            permission(find(catalog_id), "transport_policy.read").unwrap()["access"],
            "allowed",
            "{catalog_id}"
        );
    }
    assert_eq!(
        permission(
            find("organization_administrator"),
            "transport_policy.manage"
        )
        .unwrap()["access"],
        "allowed"
    );
    assert!(permission(find("operator"), "transport_policy.manage").is_none());
    assert!(permission(find("reader"), "transport_policy.manage").is_none());
    // Retention (03-T16, DEC-027): every member reads the policy; it deletes data, so only
    // administrators run it (and it is never a grantable permission).
    for catalog_id in ["organization_administrator", "operator", "reader"] {
        assert_eq!(
            permission(find(catalog_id), "retention.read").unwrap()["access"],
            "allowed",
            "{catalog_id}"
        );
    }
    assert_eq!(
        permission(find("organization_administrator"), "retention.manage").unwrap()["access"],
        "allowed"
    );
    assert!(permission(find("operator"), "retention.manage").is_none());
    assert!(permission(find("reader"), "retention.manage").is_none());
    assert_eq!(
        permission(find("global_administrator"), "retention.manage").unwrap()["audited"],
        true
    );
    // Git export (03-T17): the administrators alone, in the catalog too.
    for id in ["git_export.read", "git_export.manage"] {
        assert_eq!(
            permission(find("organization_administrator"), id).unwrap()["access"],
            "allowed",
            "{id}"
        );
        assert!(permission(find("operator"), id).is_none(), "{id}");
        assert!(permission(find("reader"), id).is_none(), "{id}");
        assert_eq!(
            permission(find("global_administrator"), id).unwrap()["audited"],
            true,
            "{id}"
        );
    }
    assert!(permission(find("reader"), "asset.create").is_none());
    assert!(permission(find("organization_administrator"), "organization.manage").is_none());
    for administrator_only in [
        "asset.reclassify",
        "asset.list_deleted",
        "policy.manage",
        "membership.manage",
    ] {
        assert_eq!(
            permission(find("organization_administrator"), administrator_only).unwrap()["access"],
            "allowed",
            "{administrator_only}"
        );
        assert!(
            permission(find("operator"), administrator_only).is_none(),
            "{administrator_only}"
        );
    }
}

#[tokio::test]
async fn the_assignable_roles_of_the_catalog_are_the_ones_a_membership_accepts() {
    let Some(c) = ctx().await else { return };
    let (_, admin_id) = c.user("rl-assign-admin", true).await;
    let admin = c.session(&admin_id).await;
    let catalog = c.get(ROLES, &admin).await;
    let org = c.org("rl-assign").await;
    let mut accepted = 0;
    for role in catalog.2["data"].as_array().unwrap() {
        let id = role["id"].as_str().unwrap();
        let (username, _) = c.user(&format!("rl-as-{}", &id[..4]), false).await;
        let reply = c
            .call(
                "POST",
                &format!("/api/v1/organizations/{org}/memberships"),
                Some(&admin),
                &[("Idempotency-Key", &key("assign"))],
                json!({"username": username, "role": id}),
            )
            .await;
        if role["assignable"] == true {
            assert_eq!(reply.0, StatusCode::CREATED, "{id}: {}", reply.2);
            accepted += 1;
        } else {
            assert_eq!(reply.0, StatusCode::BAD_REQUEST, "{id}: {}", reply.2);
            assert_eq!(reply.2["errors"]["role"], "invalid_value");
        }
    }
    assert_eq!(accepted, 3);
    // A role that is not in the catalog is refused the same way.
    let (username, _) = c.user("rl-as-unknown", false).await;
    let reply = c
        .call(
            "POST",
            &format!("/api/v1/organizations/{org}/memberships"),
            Some(&admin),
            &[("Idempotency-Key", &key("assign"))],
            json!({"username": username, "role": "superuser"}),
        )
        .await;
    assert_eq!(reply.2["errors"]["role"], "invalid_value");
}

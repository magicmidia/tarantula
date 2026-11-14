//! `GET /organizations` tells the caller what the matrix lets them do in each organization (ROLE), so the WEB menu
//! can hide what the SERVER would refuse. The list is the one decision of `authorization.rs` (`role_rule`, the global
//! shortcut), not a second table; the SERVER still decides every request. Real PostgreSQL, runtime login without
//! privileges.

mod common;
mod trilha_a;

use std::collections::BTreeSet;

use axum::http::StatusCode;
use tarantula_server::authorization::{Capability, OrganizationRole, RoleRule, role_rule};
use trilha_a::{Ctx, ctx, owner_tx};

/// The `capabilities` the list reports for `org` (None: the organization is not in the caller's list at all).
async fn capabilities_of(c: &Ctx, token: &str, org: &str) -> Option<BTreeSet<String>> {
    let mut cursor: Option<String> = None;
    loop {
        let uri = match &cursor {
            Some(cursor) => format!("/api/v1/organizations?limit=100&cursor={cursor}"),
            None => "/api/v1/organizations?limit=100".to_owned(),
        };
        let (status, _, body) = c.get(&uri, token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        if let Some(item) = body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["id"] == org)
        {
            return Some(
                item["capabilities"]
                    .as_array()
                    .unwrap_or_else(|| panic!("`capabilities` missing: {item}"))
                    .iter()
                    .map(|name| name.as_str().unwrap().to_owned())
                    .collect(),
            );
        }
        match body["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => return None,
        }
    }
}

/// What the role table allows by role alone: the SAME rows `require` reads, written out here from the table.
fn by_role(role: OrganizationRole) -> BTreeSet<String> {
    Capability::ALL
        .iter()
        .filter(|capability| role_rule(role, **capability) == RoleRule::Allowed)
        .map(|capability| capability.name().to_owned())
        .collect()
}

fn has(set: &BTreeSet<String>, name: &str) -> bool {
    set.contains(name)
}

#[tokio::test]
async fn each_role_is_told_exactly_what_the_matrix_allows_it() {
    let Some(c) = ctx().await else { return };
    let org = c.org("cap-roles").await;
    let mut seen = Vec::new();
    for (role, parsed) in [
        (
            "organization_administrator",
            OrganizationRole::OrganizationAdministrator,
        ),
        ("operator", OrganizationRole::Operator),
        ("reader", OrganizationRole::Reader),
    ] {
        let (_, id) = c.user(&format!("cap-{role}"), false).await;
        c.link(&org, &id, role).await;
        let token = c.session(&id).await;
        let held = capabilities_of(&c, &token, &org)
            .await
            .expect("a member sees its organization");
        assert_eq!(
            held,
            by_role(parsed),
            "{role}: the list must be the matrix row, nothing else"
        );
        seen.push((role, held));
    }
    let [(_, admin), (_, operator), (_, reader)] = &seen[..] else {
        unreachable!()
    };
    // Written by hand from DEC-072..075 (not through `role_rule`): the controls that matter to the menu.
    for name in [
        "service_account.read",
        "service_account.manage",
        "membership.manage",
        "credential.read",
        "audit.read",
    ] {
        assert!(has(admin, name), "organization administrator: {name}");
        assert!(!has(operator, name), "operator: {name}");
        assert!(!has(reader, name), "reader: {name}");
    }
    assert!(has(operator, "asset.create") && has(operator, "asset.read"));
    assert!(has(reader, "asset.read") && !has(reader, "asset.create"));
    // Operations on equipment need a grant from every role: a role never lists them (the grant is not a role fact).
    for name in [
        "collection.run",
        "discovery.run",
        "terminal.open",
        "change.apply",
    ] {
        for held in [admin, operator, reader] {
            assert!(!has(held, name), "{name} is a grant, not a role capability");
        }
    }
    // Only the global administrator creates and renames organizations.
    assert!(!has(admin, "organization.manage"));
}

#[tokio::test]
async fn the_global_administrator_is_told_the_administrative_shortcut_with_or_without_a_link() {
    let Some(c) = ctx().await else { return };
    let org = c.org("cap-global").await;
    let (_, unlinked_id) = c.user("cap-global-free", true).await;
    let unlinked = c.session(&unlinked_id).await;
    let (_, linked_id) = c.user("cap-global-linked", true).await;
    c.link(&org, &linked_id, "reader").await;
    let linked = c.session(&linked_id).await;

    for (who, token) in [("unlinked", &unlinked), ("linked as reader", &linked)] {
        let held = capabilities_of(&c, token, &org)
            .await
            .expect("a global administrator lists every organization");
        for name in [
            "service_account.read",
            "service_account.manage",
            "membership.manage",
            "organization.manage",
            "credential.read",
        ] {
            assert!(has(&held, name), "{who}: {name}");
        }
        // Same closed answers as `require`: equipment operations need a grant and `automation.manage` is not the global one.
        for name in [
            "collection.run",
            "terminal.open",
            "change.apply",
            "discovery.run",
            "automation.manage",
        ] {
            assert!(!has(&held, name), "{who}: {name}");
        }
        for capability in Capability::ALL {
            let expected =
                !capability.is_operation() && *capability != Capability::AutomationManage;
            assert_eq!(
                has(&held, capability.name()),
                expected,
                "{who}: {}",
                capability.name()
            );
        }
    }
}

#[tokio::test]
async fn a_suspended_organization_takes_the_role_powers_but_not_the_global_ones() {
    let Some(c) = ctx().await else { return };
    let org = c.org("cap-suspended").await;
    let (_, admin_id) = c.user("cap-susp-admin", false).await;
    c.link(&org, &admin_id, "organization_administrator").await;
    let admin = c.session(&admin_id).await;
    let (_, global_id) = c.user("cap-susp-global", true).await;
    let global = c.session(&global_id).await;
    assert!(has(
        &capabilities_of(&c, &admin, &org).await.unwrap(),
        "service_account.manage"
    ));

    let mut tx = owner_tx(&c.db.migration).await;
    sqlx::query("UPDATE tarantula.organizations SET status='suspended' WHERE id=$1")
        .bind(&org)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // `require` answers 403 to a member of a suspended organization: nothing is offered; the global one stays.
    assert_eq!(
        capabilities_of(&c, &admin, &org).await.unwrap(),
        BTreeSet::new()
    );
    assert!(has(
        &capabilities_of(&c, &global, &org).await.unwrap(),
        "service_account.manage"
    ));
}

#[tokio::test]
async fn the_list_does_not_offer_what_the_direct_url_refuses_and_other_organizations_stay_hidden() {
    let Some(c) = ctx().await else { return };
    let org = c.org("cap-direct").await;
    let other = c.org("cap-other").await;
    let (_, admin_id) = c.user("cap-direct-admin", false).await;
    c.link(&org, &admin_id, "organization_administrator").await;
    let admin = c.session(&admin_id).await;
    let (_, reader_id) = c.user("cap-direct-reader", false).await;
    c.link(&org, &reader_id, "reader").await;
    let reader = c.session(&reader_id).await;
    let url = format!("/api/v1/organizations/{org}/service-accounts?limit=1");

    // The role that is told `service_account.read` gets the data; the one that is not, gets 403 on the direct URL.
    assert!(has(
        &capabilities_of(&c, &admin, &org).await.unwrap(),
        "service_account.read"
    ));
    let (status, _, body) = c.get(&url, &admin).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!has(
        &capabilities_of(&c, &reader, &org).await.unwrap(),
        "service_account.read"
    ));
    assert_eq!(c.get(&url, &reader).await.0, StatusCode::FORBIDDEN);
    // An organization with no link is not listed (no capabilities either), and its direct URL is a plain 404.
    assert!(capabilities_of(&c, &reader, &other).await.is_none());
    assert_eq!(
        c.get(
            &format!("/api/v1/organizations/{other}/service-accounts?limit=1"),
            &reader
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    // A revoked link ends the offer at once.
    let mut tx = owner_tx(&c.db.migration).await;
    sqlx::query(
        "UPDATE tarantula.memberships SET status='revoked' WHERE organization_id=$1 AND user_id=$2",
    )
    .bind(&org)
    .bind(&admin_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(capabilities_of(&c, &admin, &org).await.is_none());
}

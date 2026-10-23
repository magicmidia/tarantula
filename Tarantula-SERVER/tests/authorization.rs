//! Pure decision core of `authorization` (no database): the role table of DEC-072..075 and the
//! window/scope rules of operator grants (DEC-074, P-10). The database-backed `require` is proved
//! by `authorization_matrix` and `operator_grants`.

use tarantula_server::authorization::{
    AssetFacts, Capability, Grant, GrantCapability, OrganizationRole, RoleRule, Scope, Target,
    grant_covers, role_rule,
};

fn grant(capability: GrantCapability, scope: Scope, from: i64, until: i64) -> Grant {
    Grant {
        id: "grant-1".to_owned(),
        capability,
        scope,
        valid_from: from,
        valid_until: until,
    }
}

fn asset(site: Option<&str>, tags: &[&str]) -> AssetFacts {
    AssetFacts {
        id: "asset-1".to_owned(),
        site_id: site.map(str::to_owned),
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
    }
}

#[test]
fn reader_reads_but_never_mutates_or_operates() {
    let reader = OrganizationRole::Reader;
    assert_eq!(role_rule(reader, Capability::AssetRead), RoleRule::Allowed);
    assert_eq!(role_rule(reader, Capability::SiteRead), RoleRule::Allowed);
    for denied in [
        Capability::AssetCreate,
        Capability::AssetUpdate,
        Capability::AssetDelete,
        Capability::AssetRestore,
        Capability::SiteManage,
        Capability::CollectionRun,
        Capability::DiscoveryRun,
        Capability::TerminalOpen,
        Capability::ChangeApply,
        Capability::OperatorGrantManage,
        Capability::MembershipManage,
    ] {
        assert_eq!(role_rule(reader, denied), RoleRule::Denied, "{denied:?}");
    }
}

#[test]
fn operator_inventory_delete_needs_a_separate_explicit_grant() {
    let operator = OrganizationRole::Operator;
    assert_eq!(
        role_rule(operator, Capability::AssetCreate),
        RoleRule::Allowed
    );
    assert_eq!(
        role_rule(operator, Capability::AssetUpdate),
        RoleRule::Allowed
    );
    assert_eq!(
        role_rule(operator, Capability::AssetDelete),
        RoleRule::NeedsGrant(GrantCapability::AssetDelete)
    );
    // Restoring undoes a deletion: it takes the same separate grant, never less.
    assert_eq!(
        role_rule(operator, Capability::AssetRestore),
        RoleRule::NeedsGrant(GrantCapability::AssetDelete)
    );
}

#[test]
fn operator_actions_need_their_own_grant_and_never_configuration_rights() {
    let operator = OrganizationRole::Operator;
    for (capability, grant) in [
        (Capability::CollectionRun, GrantCapability::CollectionRun),
        (Capability::DiscoveryRun, GrantCapability::DiscoveryRun),
        (Capability::TerminalOpen, GrantCapability::TerminalOpen),
        (Capability::ChangeApply, GrantCapability::ChangeApply),
    ] {
        assert_eq!(
            role_rule(operator, capability),
            RoleRule::NeedsGrant(grant),
            "{capability:?}"
        );
    }
    for denied in [
        Capability::SiteManage,
        Capability::StatusScheduleManage,
        Capability::OperatorGrantManage,
        Capability::MembershipManage,
        Capability::PolicyManage,
        Capability::OrganizationManage,
    ] {
        assert_eq!(role_rule(operator, denied), RoleRule::Denied, "{denied:?}");
    }
}

#[test]
fn organization_administrator_manages_the_local_scope_but_not_policies_or_organizations() {
    let admin = OrganizationRole::OrganizationAdministrator;
    for allowed in [
        Capability::AssetRead,
        Capability::AssetCreate,
        Capability::AssetUpdate,
        Capability::AssetDelete,
        Capability::AssetRestore,
        Capability::SiteRead,
        Capability::SiteManage,
        Capability::StatusScheduleManage,
        Capability::OperatorGrantManage,
        Capability::MembershipManage,
    ] {
        assert_eq!(role_rule(admin, allowed), RoleRule::Allowed, "{allowed:?}");
    }
    // DEC-073: no policies/automation (still undefined) and no organization lifecycle.
    for denied in [Capability::PolicyManage, Capability::OrganizationManage] {
        assert_eq!(role_rule(admin, denied), RoleRule::Denied, "{denied:?}");
    }
    // Operational actions are NOT implied by the administrator role (DEC-074; matrix row TBD).
    for denied in [
        Capability::CollectionRun,
        Capability::DiscoveryRun,
        Capability::TerminalOpen,
        Capability::ChangeApply,
    ] {
        assert_eq!(role_rule(admin, denied), RoleRule::Denied, "{denied:?}");
    }
}

#[test]
fn grant_window_starts_inclusive_and_ends_exclusive() {
    let g = grant(
        GrantCapability::TerminalOpen,
        Scope::Organization,
        1_000,
        2_000,
    );
    let target = Target::Organization("org");
    assert!(!grant_covers(&g, &target, 999));
    assert!(grant_covers(&g, &target, 1_000));
    assert!(grant_covers(&g, &target, 1_999));
    assert!(
        !grant_covers(&g, &target, 2_000),
        "valid_until is the first second without the permission"
    );
    assert!(!grant_covers(&g, &target, 5_000));
}

#[test]
fn grant_scope_must_cover_the_asset() {
    let target_asset = asset(Some("site-a"), &["edge", "lab"]);
    let target = Target::Asset {
        organization_id: "org",
        asset: &target_asset,
    };
    let at = |scope| grant(GrantCapability::AssetDelete, scope, 0, 10);

    assert!(grant_covers(&at(Scope::Organization), &target, 5));
    assert!(grant_covers(&at(Scope::Site("site-a".into())), &target, 5));
    assert!(!grant_covers(&at(Scope::Site("site-b".into())), &target, 5));
    assert!(grant_covers(&at(Scope::Tag("edge".into())), &target, 5));
    assert!(!grant_covers(&at(Scope::Tag("core".into())), &target, 5));
    assert!(!grant_covers(&at(Scope::Tag("EDGE".into())), &target, 5));
    assert!(grant_covers(
        &at(Scope::Asset("asset-1".into())),
        &target,
        5
    ));
    assert!(!grant_covers(
        &at(Scope::Asset("asset-2".into())),
        &target,
        5
    ));
}

#[test]
fn an_asset_without_site_or_tags_is_covered_only_by_organization_or_asset_scope() {
    let bare = asset(None, &[]);
    let target = Target::Asset {
        organization_id: "org",
        asset: &bare,
    };
    let at = |scope| grant(GrantCapability::AssetDelete, scope, 0, 10);
    assert!(grant_covers(&at(Scope::Organization), &target, 5));
    assert!(!grant_covers(&at(Scope::Site(String::new())), &target, 5));
    assert!(!grant_covers(&at(Scope::Tag(String::new())), &target, 5));
    assert!(grant_covers(
        &at(Scope::Asset("asset-1".into())),
        &target,
        5
    ));
}

#[test]
fn an_organization_level_gate_accepts_any_scope_but_a_wrong_capability_never_matches() {
    // The gate asks "may this person ever do X here?"; the per-asset target then narrows it.
    let gate = Target::Organization("org");
    let site = grant(GrantCapability::AssetDelete, Scope::Site("s".into()), 0, 10);
    assert!(grant_covers(&site, &gate, 5));

    let other_capability = grant(GrantCapability::CollectionRun, Scope::Organization, 0, 10);
    assert!(
        !tarantula_server::authorization::grant_authorizes(
            &other_capability,
            GrantCapability::AssetDelete,
            &gate,
            5
        ),
        "a collection grant must never authorize a deletion"
    );
}

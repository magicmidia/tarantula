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
fn organization_administrator_manages_the_local_scope_policies_included_but_not_organizations() {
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
        Capability::PolicyManage,
    ] {
        assert_eq!(role_rule(admin, allowed), RoleRule::Allowed, "{allowed:?}");
    }
    // DEC-073: no creating, suspending or renaming organizations.
    assert_eq!(
        role_rule(admin, Capability::OrganizationManage),
        RoleRule::Denied
    );
    // DEC-126 #4: operations on equipment are NOT implied by the administrator role either; they
    // take the same explicit grant as an operator's, with scope and validity.
    for (capability, grant) in [
        (Capability::CollectionRun, GrantCapability::CollectionRun),
        (Capability::DiscoveryRun, GrantCapability::DiscoveryRun),
        (Capability::TerminalOpen, GrantCapability::TerminalOpen),
        (Capability::ChangeApply, GrantCapability::ChangeApply),
    ] {
        assert_eq!(
            role_rule(admin, capability),
            RoleRule::NeedsGrant(grant),
            "{capability:?}"
        );
    }
}

/// Every capability that operates equipment needs a grant from every local role that may hold one,
/// and no role is a shortcut (a new operation added to `is_operation` cannot slip through).
#[test]
fn no_local_role_runs_an_operation_without_a_grant() {
    for capability in Capability::ALL.iter().copied().filter(|c| c.is_operation()) {
        for role in [
            OrganizationRole::OrganizationAdministrator,
            OrganizationRole::Operator,
        ] {
            assert!(
                matches!(role_rule(role, capability), RoleRule::NeedsGrant(_)),
                "{role:?} {capability:?}"
            );
        }
        assert_eq!(
            role_rule(OrganizationRole::Reader, capability),
            RoleRule::Denied
        );
    }
}

#[test]
fn agents_are_visible_to_every_member_and_labelled_only_by_administrators() {
    for role in [
        OrganizationRole::OrganizationAdministrator,
        OrganizationRole::Operator,
        OrganizationRole::Reader,
    ] {
        assert_eq!(role_rule(role, Capability::AgentRead), RoleRule::Allowed);
    }
    assert_eq!(
        role_rule(
            OrganizationRole::OrganizationAdministrator,
            Capability::AgentManage
        ),
        RoleRule::Allowed
    );
    for role in [OrganizationRole::Operator, OrganizationRole::Reader] {
        assert_eq!(role_rule(role, Capability::AgentManage), RoleRule::Denied);
    }
}

#[test]
fn credential_profiles_belong_to_organization_administrators_alone() {
    for capability in [
        Capability::CredentialRead,
        Capability::CredentialManage,
        Capability::HostKeyRead,
        Capability::HostKeyManage,
    ] {
        assert_eq!(
            role_rule(OrganizationRole::OrganizationAdministrator, capability),
            RoleRule::Allowed
        );
        for role in [OrganizationRole::Operator, OrganizationRole::Reader] {
            assert_eq!(
                role_rule(role, capability),
                RoleRule::Denied,
                "{capability:?}"
            );
        }
        assert!(!capability.is_operation());
        assert_eq!(capability.grant_capability(), None);
    }
}

#[test]
fn transport_policy_is_read_by_every_member_and_changed_by_administrators_alone() {
    for role in [
        OrganizationRole::OrganizationAdministrator,
        OrganizationRole::Operator,
        OrganizationRole::Reader,
    ] {
        assert_eq!(
            role_rule(role, Capability::TransportPolicyRead),
            RoleRule::Allowed,
            "{role:?}"
        );
    }
    assert_eq!(
        role_rule(
            OrganizationRole::OrganizationAdministrator,
            Capability::TransportPolicyManage
        ),
        RoleRule::Allowed
    );
    // DEC-038/DEC-074: neither switching a transport nor having it switched on is an operation or
    // a grantable permission; an operator never gets to turn Telnet on, grants or not.
    for role in [OrganizationRole::Operator, OrganizationRole::Reader] {
        assert_eq!(
            role_rule(role, Capability::TransportPolicyManage),
            RoleRule::Denied
        );
    }
    for capability in [
        Capability::TransportPolicyRead,
        Capability::TransportPolicyManage,
    ] {
        assert!(!capability.is_operation());
        assert_eq!(capability.grant_capability(), None);
    }
}

#[test]
fn retention_is_read_by_every_member_and_run_by_administrators_alone() {
    for role in [
        OrganizationRole::OrganizationAdministrator,
        OrganizationRole::Operator,
        OrganizationRole::Reader,
    ] {
        assert_eq!(
            role_rule(role, Capability::RetentionRead),
            RoleRule::Allowed,
            "{role:?}"
        );
    }
    assert_eq!(
        role_rule(
            OrganizationRole::OrganizationAdministrator,
            Capability::RetentionManage
        ),
        RoleRule::Allowed
    );
    // It deletes data: no grant, whatever its scope, makes an operator able to run it.
    for role in [OrganizationRole::Operator, OrganizationRole::Reader] {
        assert_eq!(
            role_rule(role, Capability::RetentionManage),
            RoleRule::Denied,
            "{role:?}"
        );
    }
    for capability in [Capability::RetentionRead, Capability::RetentionManage] {
        assert!(!capability.is_operation());
        assert_eq!(capability.grant_capability(), None);
    }
    assert_eq!(Capability::RetentionRead.name(), "retention.read");
    assert_eq!(Capability::RetentionManage.name(), "retention.manage");
}

#[test]
fn the_git_export_is_the_administrators_alone_and_never_a_grantable_operation() {
    for capability in [Capability::GitExportRead, Capability::GitExportManage] {
        assert_eq!(
            role_rule(OrganizationRole::OrganizationAdministrator, capability),
            RoleRule::Allowed,
            "{capability:?}"
        );
        // It sends configurations out of the SERVER: no grant, whatever its scope, opens it to an
        // operator, and the reader never sees the destination.
        for role in [OrganizationRole::Operator, OrganizationRole::Reader] {
            assert_eq!(
                role_rule(role, capability),
                RoleRule::Denied,
                "{role:?} {capability:?}"
            );
        }
        assert!(!capability.is_operation());
        assert_eq!(capability.grant_capability(), None);
    }
    assert_eq!(Capability::GitExportRead.name(), "git_export.read");
    assert_eq!(Capability::GitExportManage.name(), "git_export.manage");
}

#[test]
fn the_credential_delivery_policy_is_the_administrators_alone_and_not_an_operation() {
    assert_eq!(
        role_rule(
            OrganizationRole::OrganizationAdministrator,
            Capability::CredentialPolicyManage
        ),
        RoleRule::Allowed
    );
    for role in [OrganizationRole::Operator, OrganizationRole::Reader] {
        assert_eq!(
            role_rule(role, Capability::CredentialPolicyManage),
            RoleRule::Denied,
            "{role:?}"
        );
    }
    assert!(!Capability::CredentialPolicyManage.is_operation());
    assert_eq!(Capability::CredentialPolicyManage.grant_capability(), None);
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

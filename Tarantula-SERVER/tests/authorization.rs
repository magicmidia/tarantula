use tarantula_server::authorization::{
    Action, Authorization, OrganizationRole, Principal, authorize,
};

fn principal(role: OrganizationRole, organization: &str) -> Principal {
    Principal::organization_user(role, organization)
}

#[test]
fn linked_reader_can_read_organization_without_global_audit() {
    let decision = authorize(
        &principal(OrganizationRole::Reader, "org-a"),
        "org-a",
        Action::ReadAssets,
        true,
    );

    assert_eq!(
        decision,
        Ok(Authorization {
            audit_required: false
        })
    );
}

#[test]
fn membership_in_another_organization_never_grants_cross_access() {
    let decision = authorize(
        &principal(OrganizationRole::OrganizationAdministrator, "org-a"),
        "org-b",
        Action::ReadAssets,
        true,
    );

    assert!(decision.is_err());
}

#[test]
fn global_cross_organization_access_is_explicit_and_audited() {
    let decision = authorize(
        &Principal::global_administrator(),
        "org-b",
        Action::ReadAssets,
        true,
    );

    assert_eq!(
        decision,
        Ok(Authorization {
            audit_required: true
        })
    );
}

#[test]
fn organization_administrator_can_manage_members_but_not_policies() {
    let admin = principal(OrganizationRole::OrganizationAdministrator, "org-a");

    assert!(authorize(&admin, "org-a", Action::ManageMembership, true).is_ok());
    assert!(authorize(&admin, "org-a", Action::ManagePolicies, true).is_err());
    assert!(authorize(&admin, "org-a", Action::SuspendOrganization, true).is_err());
}

#[test]
fn operator_inventory_delete_needs_a_separate_explicit_grant() {
    let operator = principal(OrganizationRole::Operator, "org-a");

    assert!(authorize(&operator, "org-a", Action::CreateAsset, true).is_ok());
    assert!(authorize(&operator, "org-a", Action::DeleteAsset, false).is_err());
    assert!(authorize(&operator, "org-a", Action::DeleteAsset, true).is_ok());
}

#[test]
fn operator_actions_require_explicit_grants_and_reader_cannot_mutate() {
    let operator = principal(OrganizationRole::Operator, "org-a");
    let reader = principal(OrganizationRole::Reader, "org-a");

    assert!(authorize(&operator, "org-a", Action::Collect, false).is_err());
    assert!(authorize(&operator, "org-a", Action::Collect, true).is_ok());
    assert!(authorize(&reader, "org-a", Action::CreateAsset, true).is_err());
}

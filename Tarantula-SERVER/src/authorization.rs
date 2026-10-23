#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrganizationRole {
    OrganizationAdministrator,
    Operator,
    Reader,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    ReadAssets,
    CreateAsset,
    UpdateAsset,
    DeleteAsset,
    ManageMembership,
    AssignLocalRole,
    ManagePolicies,
    ManageOrganization,
    SuspendOrganization,
    Collect,
    OpenTerminal,
    Discover,
    RequestManualCorrection,
    ConfirmManualCorrection,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Principal {
    role: PrincipalRole,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PrincipalRole {
    GlobalAdministrator,
    Organization { role: OrganizationRole, id: String },
}

impl Principal {
    pub fn global_administrator() -> Self {
        Self {
            role: PrincipalRole::GlobalAdministrator,
        }
    }

    pub fn organization_user(role: OrganizationRole, organization_id: impl Into<String>) -> Self {
        Self {
            role: PrincipalRole::Organization {
                role,
                id: organization_id.into(),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Authorization {
    pub audit_required: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    OrganizationScope,
    MissingPermission,
}

pub fn authorize(
    principal: &Principal,
    target_organization: &str,
    action: Action,
    explicit_grant: bool,
) -> Result<Authorization, Denial> {
    match &principal.role {
        PrincipalRole::GlobalAdministrator => Ok(Authorization {
            audit_required: true,
        }),
        PrincipalRole::Organization { id, .. } if id != target_organization => {
            Err(Denial::OrganizationScope)
        }
        PrincipalRole::Organization { role, .. } => {
            let allowed = match (role, action) {
                (OrganizationRole::OrganizationAdministrator, Action::ReadAssets)
                | (OrganizationRole::OrganizationAdministrator, Action::CreateAsset)
                | (OrganizationRole::OrganizationAdministrator, Action::UpdateAsset)
                | (OrganizationRole::OrganizationAdministrator, Action::ManageMembership)
                | (OrganizationRole::OrganizationAdministrator, Action::AssignLocalRole)
                | (OrganizationRole::Operator, Action::ReadAssets)
                | (OrganizationRole::Operator, Action::CreateAsset)
                | (OrganizationRole::Operator, Action::UpdateAsset)
                | (OrganizationRole::Reader, Action::ReadAssets) => true,
                (OrganizationRole::Operator, Action::DeleteAsset)
                | (OrganizationRole::Operator, Action::Collect)
                | (OrganizationRole::Operator, Action::OpenTerminal)
                | (OrganizationRole::Operator, Action::Discover)
                | (OrganizationRole::Operator, Action::RequestManualCorrection)
                | (OrganizationRole::Operator, Action::ConfirmManualCorrection) => explicit_grant,
                _ => false,
            };

            if allowed {
                Ok(Authorization {
                    audit_required: false,
                })
            } else {
                Err(Denial::MissingPermission)
            }
        }
    }
}

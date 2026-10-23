//! The fixed role catalog (01R-T4, DEC-066/069/122): `GET /roles`. The v1 has four system roles and
//! no custom ones, so this is data, not configuration. The permissions of each role are COMPUTED
//! from the matrix of the `authorization` module (`authorization::authorize`). That module is not
//! yet what every route checks (each route still applies its own rule until the central
//! authorization of 01R-T5), so the catalog describes the approved matrix, not a guarantee about
//! each operation. `assignable_local_role` is also what a membership accepts, so there is one list
//! of roles to assign.
//!
//! The only coupling to the matrix is `access`; when `authorization` is reworked (01R-T5) that
//! function is the single place to adapt.

use axum::{Json, Router, extract::State, http::HeaderMap, routing::get};
use serde::Serialize;

use crate::{
    auth::{authenticate, bearer_hash, refresh_session, set_context},
    authorization::{Action, OrganizationRole, Principal, authorize},
    http::{AppState, Problem},
};

pub fn routes() -> Router<AppState> {
    Router::new().route("/roles", get(list_roles))
}

struct RoleDef {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    scope: &'static str,
    /// The local role a membership takes (`OrganizationRole`); `None` for the global administrator.
    local: Option<OrganizationRole>,
}

/// In the order the catalog shows them (DEC-069).
const ROLES: [RoleDef; 4] = [
    RoleDef {
        id: "global_administrator",
        name: "Administrador global",
        description: "Administra a instalação inteira e acessa qualquer organização; o acesso sem vínculo é auditado.",
        scope: "installation",
        local: None,
    },
    RoleDef {
        id: "organization_administrator",
        name: "Administrador da organização",
        description: "Gerencia membros, papéis locais e o inventário da própria organização; não cria nem suspende organizações.",
        scope: "organization",
        local: Some(OrganizationRole::OrganizationAdministrator),
    },
    RoleDef {
        id: "operator",
        name: "Operador",
        description: "Consulta, cria e edita ativos no escopo; coleta, terminal, descoberta e ações manuais só com permissão explícita, escopo e validade.",
        scope: "organization",
        local: Some(OrganizationRole::Operator),
    },
    RoleDef {
        id: "reader",
        name: "Leitor",
        description: "Consulta os dados autorizados da organização; sem alterações.",
        scope: "organization",
        local: Some(OrganizationRole::Reader),
    },
];

/// Stable permission ids and labels, in the order of the catalog.
const PERMISSIONS: [(Action, &str, &str); 14] = [
    (Action::ReadAssets, "asset.read", "Consultar ativos"),
    (Action::CreateAsset, "asset.create", "Cadastrar ativos"),
    (Action::UpdateAsset, "asset.update", "Editar ativos"),
    (Action::DeleteAsset, "asset.delete", "Excluir ativos"),
    (
        Action::ManageMembership,
        "membership.manage",
        "Gerenciar membros",
    ),
    (
        Action::AssignLocalRole,
        "membership.assign_role",
        "Atribuir papéis locais",
    ),
    (
        Action::ManagePolicies,
        "policy.manage",
        "Gerenciar políticas",
    ),
    (
        Action::ManageOrganization,
        "organization.manage",
        "Administrar a organização",
    ),
    (
        Action::SuspendOrganization,
        "organization.suspend",
        "Suspender organizações",
    ),
    (Action::Collect, "collection.run", "Executar coletas"),
    (
        Action::OpenTerminal,
        "terminal.open",
        "Abrir terminal remoto",
    ),
    (Action::Discover, "discovery.run", "Iniciar descoberta"),
    (
        Action::RequestManualCorrection,
        "correction.request",
        "Solicitar correção manual",
    ),
    (
        Action::ConfirmManualCorrection,
        "correction.confirm",
        "Confirmar correção manual",
    ),
];

/// Whether a membership may take this role: the roles of the catalog that are local.
pub(crate) fn assignable_local_role(id: &str) -> bool {
    ROLES
        .iter()
        .any(|role| role.id == id && role.local.is_some())
}

#[derive(Serialize)]
struct PermissionView {
    id: &'static str,
    label: &'static str,
    /// `allowed` or `grant_required` (an explicit grant with scope and validity, DEC-074).
    access: &'static str,
    /// Cross-organization use is audited (global administrator, DEC-060).
    audited: bool,
}

#[derive(Serialize)]
struct RoleView {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    scope: &'static str,
    assignable: bool,
    permissions: Vec<PermissionView>,
}

#[derive(Serialize)]
struct Catalog {
    data: Vec<RoleView>,
}

/// What the matrix says about `principal` for `action`: allowed, allowed only with an explicit
/// grant, or not at all.
fn access(principal: &Principal, action: Action) -> Option<(&'static str, bool)> {
    match (
        authorize(principal, "catalog", action, false),
        authorize(principal, "catalog", action, true),
    ) {
        (Ok(decision), _) => Some(("allowed", decision.audit_required)),
        (Err(_), Ok(decision)) => Some(("grant_required", decision.audit_required)),
        (Err(_), Err(_)) => None,
    }
}

fn catalog() -> Catalog {
    Catalog {
        data: ROLES
            .iter()
            .map(|role| {
                let principal = match role.local {
                    None => Principal::global_administrator(),
                    Some(local) => Principal::organization_user(local, "catalog"),
                };
                RoleView {
                    id: role.id,
                    name: role.name,
                    description: role.description,
                    scope: role.scope,
                    assignable: role.local.is_some(),
                    permissions: PERMISSIONS
                        .iter()
                        .filter_map(|(action, id, label)| {
                            access(&principal, *action).map(|(access, audited)| PermissionView {
                                id,
                                label,
                                access,
                                audited,
                            })
                        })
                        .collect(),
                }
            })
            .collect(),
    }
}

async fn list_roles(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Catalog>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(catalog()))
}

#[cfg(test)]
mod tests {
    use super::{ROLES, assignable_local_role, catalog};

    #[test]
    fn four_fixed_roles_and_only_the_local_ones_are_assignable() {
        assert_eq!(ROLES.len(), 4);
        assert!(assignable_local_role("organization_administrator"));
        assert!(assignable_local_role("operator"));
        assert!(assignable_local_role("reader"));
        assert!(!assignable_local_role("global_administrator"));
        assert!(!assignable_local_role("superuser"));
        assert!(!assignable_local_role(""));
        let ids: Vec<&str> = catalog().data.iter().map(|role| role.id).collect();
        assert_eq!(
            ids,
            [
                "global_administrator",
                "organization_administrator",
                "operator",
                "reader"
            ]
        );
    }
}

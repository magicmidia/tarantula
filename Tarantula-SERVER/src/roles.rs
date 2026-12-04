//! The fixed role catalog (01R-T4, DEC-066/069/122): `GET /roles`. The v1 has four system roles and
//! no custom ones, so this is data, not configuration. The permissions of each role are COMPUTED
//! from the very table the SERVER enforces (`authorization::role_rule`, used by
//! `authorization::require`), so the catalog cannot drift from what the routes decide.
//! `assignable_local_role` is also what a membership accepts, so there is one list of roles to
//! assign.

use axum::{Json, Router, extract::State, http::HeaderMap, routing::get};
use serde::Serialize;

use crate::{
    auth::{authenticate, bearer_hash, refresh_session, set_context},
    authorization::{Capability, OrganizationRole, RoleRule, role_rule},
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
        description: "Administra a instalação inteira e acessa qualquer organização; o acesso sem vínculo é auditado. Coleta, descoberta, terminal e mudanças em equipamentos exigem permissão explícita concedida por outro administrador.",
        scope: "installation",
        local: None,
    },
    RoleDef {
        id: "organization_administrator",
        name: "Administrador da organização",
        description: "Gerencia membros, papéis locais e o inventário da própria organização; não cria nem suspende organizações. Operações em equipamentos exigem permissão explícita concedida por outro administrador.",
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

/// The Portuguese label of each capability; its stable id is `Capability::name`.
fn label(capability: Capability) -> &'static str {
    match capability {
        Capability::AssetRead => "Consultar ativos",
        Capability::AssetCreate => "Cadastrar ativos",
        Capability::AssetUpdate => "Editar ativos",
        Capability::AssetDelete => "Excluir ativos",
        Capability::AssetRestore => "Restaurar ativos excluídos",
        Capability::AssetReclassify => "Alterar tags e site de ativos existentes",
        Capability::AssetListDeleted => "Listar ativos excluídos",
        Capability::SiteRead => "Consultar sites",
        Capability::SiteManage => "Gerenciar sites",
        Capability::StatusScheduleManage => "Gerenciar agendas de status",
        Capability::OperatorGrantManage => "Conceder permissões de operador",
        Capability::MembershipManage => "Gerenciar membros e papéis locais",
        Capability::PolicyManage => "Gerenciar políticas",
        Capability::PolicyRead => "Consultar políticas, revisões, rascunhos e exceções",
        Capability::OrganizationManage => "Administrar organizações",
        Capability::AuditRead => "Consultar a auditoria",
        Capability::AgentRead => "Consultar AGENTs e presença",
        Capability::AgentManage => {
            "Gerenciar AGENTs (rótulo, revogar o vínculo, reconfirmar e reinscrever)"
        }
        Capability::AgentIdentityRevoke => {
            "Revogar a identidade de um AGENT (todas as organizações)"
        }
        Capability::CredentialRead => "Consultar perfis de credencial e vínculos",
        Capability::CredentialManage => "Gerenciar perfis de credencial e vínculos",
        Capability::HostKeyRead => "Consultar chaves de host SSH dos ativos",
        Capability::HostKeyManage => "Aprovar e revogar chaves de host SSH dos ativos",
        Capability::CredentialPolicyManage => "Autorizar a cópia local de credenciais nos AGENTs",
        Capability::TransportPolicyRead => "Consultar a política de transporte (Telnet)",
        Capability::TransportPolicyManage => "Gerenciar a política de transporte (Telnet)",
        Capability::ArtifactRead => "Consultar configurações coletadas (versão sanitizada)",
        Capability::ArtifactReadRaw => "Consultar configurações coletadas brutas ou normalizadas",
        Capability::RetentionRead => "Consultar a política de retenção de configurações",
        Capability::RetentionManage => {
            "Gerenciar a retenção de configurações (política, execução e proteção de versões)"
        }
        Capability::CollectionRead => "Consultar coletas solicitadas e o andamento dos jobs",
        Capability::CollectionRun => "Executar coletas",
        Capability::GitExportRead => {
            "Consultar a exportação Git de configurações (destinos e estado)"
        }
        Capability::GitExportManage => {
            "Gerenciar a exportação Git de configurações (destinos, execução e divergência)"
        }
        Capability::ScheduleRead => "Consultar agendas de coleta e o histórico de execuções",
        Capability::ScheduleManage => {
            "Gerenciar agendas de coleta (criar, pausar, executar agora, remover e autorizar)"
        }
        Capability::DiscoveryRun => "Iniciar descoberta",
        Capability::TerminalOpen => "Abrir terminal remoto",
        Capability::ChangeApply => "Aplicar mudanças",
        Capability::AlertRead => "Consultar alertas e o histórico de cada um",
        Capability::AlertAcknowledge => {
            "Reconhecer, silenciar e resolver à mão alertas (silêncio de operador até 7 dias)"
        }
        Capability::AlertConfigManage => "Configurar tipos e limiares de alerta",
        Capability::AgentLogRead => "Consultar e baixar os logs dos AGENTs",
        Capability::ProblemReportCreate => "Gerar e baixar o próprio relatório de problema",
        Capability::ProblemReportReadAll => {
            "Consultar e baixar os relatórios de problema de todos da organização"
        }
        Capability::NotificationManage => {
            "Configurar canais, regras e entregas das notificações externas (e-mail e webhook)"
        }
        Capability::NotificationRead => {
            "Consultar e marcar como lidas as próprias notificações (sino)"
        }
        Capability::ChangeRead => "Consultar mudanças em equipamentos e bloqueios de ciclo",
        Capability::ChangeManage => "Cancelar mudanças de outros e decidir mudanças incertas",
        Capability::WritePolicyManage => {
            "Gerenciar a política de escrita (TOTP da confirmação, escrita offline e tetos)"
        }
        Capability::AutomationManage => {
            "Gerenciar a automação de correções e liberar bloqueios de ciclo"
        }
        Capability::ServiceAccountRead => {
            "Consultar contas de serviço e os metadados de seus tokens"
        }
        Capability::ServiceAccountManage => {
            "Gerenciar contas de serviço (criar, reduzir escopo, adotar, revogar) e emitir ou revogar seus tokens"
        }
        Capability::DiscoveryRead => {
            "Consultar escopos, execuções e candidatos da descoberta de rede (operador: só os sites das suas permissões)"
        }
        Capability::DiscoveryScopeManage => {
            "Gerenciar escopos de descoberta (faixas, exclusões, protocolos, limites, janela e credenciais SNMP)"
        }
        Capability::DiscoveryTriage => {
            "Ignorar, restaurar e registrar candidatos da descoberta no inventário"
        }
        Capability::TopologyRead => {
            "Consultar a topologia (grafo, enlaces, nós e vizinhos de um ativo)"
        }
        Capability::TopologyLinkManage => {
            "Gerenciar a topologia (enlaces manuais, decisão sobre conflitos, vínculo de vizinhos e obsolescência)"
        }
        Capability::TerminalSessionRead => {
            "Consultar as sessões do terminal remoto (administrador: todas; operador: só as próprias)"
        }
        Capability::TerminalSessionTerminate => "Encerrar sessões de terminal de outras pessoas",
        Capability::TerminalRecordingRead => "Baixar a gravação de uma sessão de terminal",
        Capability::TerminalPolicyManage => {
            "Gerenciar o terminal (Telnet, gravação e limites de inatividade e duração)"
        }
    }
}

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
    /// 06-T2: a service token may be scoped to it (`Capability::service_eligible`). The clients build the choice of
    /// scopes from this, so the rule is the SERVER's alone.
    service_eligible: bool,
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

/// What the SERVER enforces for `role` and `capability`: allowed, allowed only with an explicit
/// grant, or not at all. The global administrator (`None`) is admitted for every administrative
/// capability and its cross-organization use is audited (DEC-060); operations on equipment need an
/// explicit grant from it too (DEC-126 #4, `authorization::require`).
fn access(role: Option<OrganizationRole>, capability: Capability) -> Option<(&'static str, bool)> {
    match role {
        None if capability.is_operation() => Some(("grant_required", true)),
        None => Some(("allowed", true)),
        Some(role) => match role_rule(role, capability) {
            RoleRule::Allowed => Some(("allowed", false)),
            RoleRule::NeedsGrant(_) => Some(("grant_required", false)),
            RoleRule::Denied => None,
        },
    }
}

fn catalog() -> Catalog {
    Catalog {
        data: ROLES
            .iter()
            .map(|role| RoleView {
                id: role.id,
                name: role.name,
                description: role.description,
                scope: role.scope,
                assignable: role.local.is_some(),
                permissions: Capability::ALL
                    .iter()
                    .filter_map(|capability| {
                        access(role.local, *capability).map(|(access, audited)| PermissionView {
                            id: capability.name(),
                            label: label(*capability),
                            access,
                            audited,
                            service_eligible: capability.service_eligible(),
                        })
                    })
                    .collect(),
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

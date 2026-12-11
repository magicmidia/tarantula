//! O registro de telas da TUI (06-T5): o menu da WEB (`NAV` de `AppLayout.vue` e as secoes de `SettingsLayout.vue`) e,
//! para cada tela, a operacao principal e como abrir uma linha. O que cada tela FAZ vem do manifesto
//! `parity.json` (campo `tui` = `tela:classe`), a mesma fonte que a ponta Python da paridade le: um teste liga os
//! dois lados (toda tela citada no manifesto existe aqui e vice-versa). Nada aqui decide regra.

use std::{collections::BTreeMap, sync::OnceLock};

use serde::Deserialize;

use crate::table::{COMMANDS, Cmd};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Open {
    /// Enter mostra a propria linha (nao ha operacao de detalhe).
    Row,
    /// Enter abre outra tela, com a linha ligada ao parametro de caminho dela.
    Screen(&'static str),
    /// Enter chama a operacao de detalhe da mesma tela.
    Op(&'static str),
}

#[derive(Debug)]
pub struct Screen {
    pub id: &'static str,
    pub title: &'static str,
    /// O item do menu a que pertence ("" = so se chega a ela por outra tela).
    pub group: &'static str,
    /// A operacao que carrega a tela (lista, leitura ou, nas telas so de acao, a propria acao).
    pub primary: &'static str,
    pub open: Open,
    /// A tela de que esta e uma secao contextual (por exemplo `devices.versions` de `devices.detail`).
    pub parent: &'static str,
}

/// Os 10 itens do menu da WEB, na ordem do `NAV` (e a TUI nao mostra "Em breve": item sem tela nao existe).
pub const GROUPS: &[(&str, &str)] = &[
    ("overview", "Visão geral"),
    ("devices", "Dispositivos"),
    ("topology", "Topologia"),
    ("compliance", "Conformidade"),
    ("credentials", "Credenciais"),
    ("schedules", "Agendamentos"),
    ("tools", "Ferramentas"),
    ("alerts", "Alertas"),
    ("users", "Usuários"),
    ("settings", "Configurações"),
];

const fn s(
    id: &'static str,
    title: &'static str,
    group: &'static str,
    primary: &'static str,
    open: Open,
    parent: &'static str,
) -> Screen {
    Screen {
        id,
        title,
        group,
        primary,
        open,
        parent,
    }
}

pub static SCREENS: &[Screen] = &[
    s(
        "overview",
        "Visão geral",
        "overview",
        "summarizeOrganizationAssets",
        Open::Row,
        "",
    ),
    // 07-T15 (DEC-134): a busca global do topo da WEB; o texto entra pelo filtro (`/`), o SERVER decide o que se pode ler.
    s("search", "Busca", "overview", "searchGlobal", Open::Row, ""),
    s(
        "devices.list",
        "Dispositivos",
        "devices",
        "listOrganizationAssets",
        Open::Screen("devices.detail"),
        "",
    ),
    s(
        "devices.collections",
        "Coletas",
        "devices",
        "listCollections",
        Open::Op("getCollection"),
        "",
    ),
    s(
        "devices.import",
        "Importar ativos",
        "devices",
        "importOrganizationAssets",
        Open::Row,
        "",
    ),
    s(
        "devices.detail",
        "Dispositivo",
        "",
        "getOrganizationAsset",
        Open::Row,
        "",
    ),
    s(
        "devices.versions",
        "Versões",
        "",
        "listAssetVersions",
        Open::Op("getAssetVersion"),
        "devices.detail",
    ),
    s(
        "devices.facts",
        "Fatos",
        "",
        "listAssetFacts",
        Open::Row,
        "devices.detail",
    ),
    s(
        "devices.configuration",
        "Configuração",
        "",
        "getAssetConfiguration",
        Open::Row,
        "devices.detail",
    ),
    s(
        "devices.compliance",
        "Conformidade do ativo",
        "",
        "listAssetCompliance",
        Open::Row,
        "devices.detail",
    ),
    s(
        "devices.credentials",
        "Credenciais do ativo",
        "",
        "getAssetCredentials",
        Open::Row,
        "devices.detail",
    ),
    s(
        "devices.hostkeys",
        "Chaves de host",
        "",
        "listAssetHostKeys",
        Open::Row,
        "devices.detail",
    ),
    s(
        "devices.snmpengine",
        "Engine ID SNMPv3",
        "",
        "getAssetSnmpEngine",
        Open::Row,
        "devices.detail",
    ),
    s(
        "devices.resttrust",
        "Confiança REST",
        "",
        "getAssetRestTrust",
        Open::Row,
        "devices.detail",
    ),
    s(
        "devices.transport",
        "Transporte do ativo",
        "",
        "getAssetTransportPolicy",
        Open::Row,
        "devices.detail",
    ),
    s(
        "devices.neighbors",
        "Vizinhos",
        "",
        "getAssetNeighbors",
        Open::Row,
        "devices.detail",
    ),
    s(
        "topology.graph",
        "Grafo",
        "topology",
        "getTopologyGraph",
        Open::Row,
        "",
    ),
    s(
        "topology.links",
        "Enlaces",
        "topology",
        "listTopologyLinks",
        Open::Op("getTopologyLink"),
        "",
    ),
    s(
        "topology.nodes",
        "Nós",
        "topology",
        "listTopologyNodes",
        Open::Row,
        "",
    ),
    s(
        "topology.settings",
        "Ajustes da topologia",
        "topology",
        "getTopologySettings",
        Open::Row,
        "",
    ),
    s(
        "compliance.overview",
        "Resumo",
        "compliance",
        "getComplianceSummary",
        Open::Row,
        "",
    ),
    s(
        "compliance.policies",
        "Políticas",
        "compliance",
        "listPolicies",
        Open::Screen("compliance.policy"),
        "",
    ),
    s(
        "compliance.changes",
        "Correções",
        "compliance",
        "listChanges",
        Open::Op("getChange"),
        "",
    ),
    s(
        "compliance.settings",
        "Ajustes de escrita",
        "compliance",
        "getChangeSettings",
        Open::Row,
        "",
    ),
    s(
        "compliance.policy",
        "Política",
        "",
        "getPolicy",
        Open::Row,
        "",
    ),
    s(
        "credentials.list",
        "Credenciais",
        "credentials",
        "listCredentials",
        Open::Op("getCredential"),
        "",
    ),
    s(
        "schedules.list",
        "Agendas",
        "schedules",
        "listSchedules",
        Open::Screen("schedules.detail"),
        "",
    ),
    s(
        "schedules.windows",
        "Janelas de mudança",
        "schedules",
        "listChangeWindows",
        Open::Op("getChangeWindow"),
        "",
    ),
    s(
        "schedules.status",
        "Verificação de portas",
        "schedules",
        "listStatusSchedules",
        Open::Row,
        "",
    ),
    s(
        "schedules.runs",
        "Execuções do SERVER",
        "schedules",
        "listServerRuns",
        Open::Row,
        "",
    ),
    s(
        "schedules.detail",
        "Agenda",
        "",
        "getSchedule",
        Open::Row,
        "",
    ),
    s(
        "tools.scopes",
        "Escopos de descoberta",
        "tools",
        "listDiscoveryScopes",
        Open::Op("getDiscoveryScope"),
        "",
    ),
    s(
        "tools.runs",
        "Execuções de descoberta",
        "tools",
        "listDiscoveryRuns",
        Open::Op("getDiscoveryRun"),
        "",
    ),
    s(
        "tools.candidates",
        "Candidatos",
        "tools",
        "listDiscoveryCandidates",
        Open::Op("getDiscoveryCandidate"),
        "",
    ),
    s(
        "tools.port-checks",
        "Verificador de portas",
        "tools",
        "listPortChecks",
        Open::Op("getPortCheck"),
        "",
    ),
    s(
        "alerts.list",
        "Alertas",
        "alerts",
        "listAlerts",
        Open::Screen("alerts.detail"),
        "",
    ),
    s(
        "alerts.agent-logs",
        "Logs do AGENT",
        "alerts",
        "getAgentLogs",
        Open::Row,
        "",
    ),
    s(
        "alerts.settings",
        "Tipos e limiares",
        "alerts",
        "getAlertSettings",
        Open::Row,
        "",
    ),
    s("alerts.detail", "Alerta", "", "getAlert", Open::Row, ""),
    s(
        "users.list",
        "Usuários",
        "users",
        "listUsers",
        Open::Screen("users.detail"),
        "",
    ),
    s("users.detail", "Usuário", "", "getUser", Open::Row, ""),
    s(
        "settings.general",
        "Geral",
        "settings",
        "getInstanceSettings",
        Open::Row,
        "",
    ),
    s(
        "settings.retention",
        "Retenção",
        "settings",
        "getRetentionPolicy",
        Open::Row,
        "",
    ),
    s(
        "settings.git-export",
        "Exportação Git",
        "settings",
        "listGitDestinations",
        Open::Op("getGitDestination"),
        "",
    ),
    s(
        "settings.notifications",
        "Notificações",
        "settings",
        "listNotificationChannels",
        Open::Op("getNotificationChannel"),
        "",
    ),
    s(
        "settings.notification-destinations",
        "Destinos de webhook",
        "settings",
        "listNotificationDestinations",
        Open::Row,
        "",
    ),
    s(
        "settings.security",
        "Segurança",
        "settings",
        "getCurrentIdentity",
        Open::Row,
        "",
    ),
    s(
        "settings.credential-policy",
        "Entrega de credenciais",
        "settings",
        "getCredentialDeliveryPolicy",
        Open::Row,
        "",
    ),
    s(
        "settings.organizations",
        "Organizações",
        "settings",
        "listOrganizations",
        Open::Op("getOrganization"),
        "",
    ),
    s(
        "settings.agents",
        "Agentes",
        "settings",
        "listAgents",
        Open::Op("getAgent"),
        "",
    ),
    s(
        "settings.sites",
        "Sites",
        "settings",
        "listSites",
        Open::Op("getSite"),
        "",
    ),
    s(
        "settings.activity",
        "Atividade",
        "settings",
        "listOrganizationAuditEvents",
        Open::Row,
        "",
    ),
    s(
        "settings.service-accounts",
        "Contas de serviço",
        "settings",
        "listServiceAccounts",
        Open::Op("getServiceAccount"),
        "",
    ),
    s(
        "reports.problem",
        "Relatar problema",
        "settings",
        "listProblemReports",
        Open::Op("getProblemReport"),
        "",
    ),
    s(
        "about.changelog",
        "Sobre",
        "settings",
        "getChangelog",
        Open::Row,
        "",
    ),
    s(
        "tools.terminal-sessions",
        "Sessões de terminal",
        "tools",
        "listTerminalSessions",
        Open::Op("getTerminalSession"),
        "",
    ),
    s(
        "settings.terminal",
        "Terminal",
        "settings",
        "getTerminalSettings",
        Open::Row,
        "",
    ),
    s(
        "devices.terminal",
        "Terminal do ativo",
        "",
        "getTerminalAvailability",
        Open::Row,
        "devices.detail",
    ),
    s(
        "bell",
        "Notificações (sino)",
        "",
        "listNotifications",
        Open::Row,
        "",
    ),
    s("auth.login", "Sessão", "", "login", Open::Row, ""),
];

/// As telas de um item do menu, na ordem do registro.
pub fn sections(group: &str) -> Vec<&'static Screen> {
    SCREENS.iter().filter(|s| s.group == group).collect()
}

pub fn screen(id: &str) -> Option<&'static Screen> {
    SCREENS.iter().find(|s| s.id == id)
}

/// As secoes contextuais de uma tela de detalhe.
pub fn children(parent: &str) -> Vec<&'static Screen> {
    SCREENS.iter().filter(|s| s.parent == parent).collect()
}

pub fn cmd(op: &str) -> Option<&'static Cmd> {
    COMMANDS.iter().find(|c| c.op == op)
}

/// A classe de uma acao (a segunda metade de `tela:classe` do manifesto).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    List,
    View,
    Form,
    Doc,
    Confirm,
    Secret,
}

impl Class {
    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "list" => Self::List,
            "view" => Self::View,
            "form" => Self::Form,
            "doc" => Self::Doc,
            "confirm" => Self::Confirm,
            "secret" => Self::Secret,
            _ => return None,
        })
    }
}

#[derive(Debug, Deserialize)]
struct Manifest {
    operations: BTreeMap<String, Entry>,
}

#[derive(Debug, Deserialize)]
struct Entry {
    #[serde(default)]
    tui: Option<String>,
    #[serde(default)]
    exempt: Option<BTreeMap<String, String>>,
}

pub const MANIFEST: &str = include_str!("../../parity.json");

/// `(operationId, tela, classe)` de cada operacao com tela, na ordem do manifesto.
pub fn manifest_ops() -> &'static [(String, String, Class)] {
    static OPS: OnceLock<Vec<(String, String, Class)>> = OnceLock::new();
    OPS.get_or_init(|| {
        let manifest: Manifest = serde_json::from_str(MANIFEST).unwrap_or(Manifest {
            operations: BTreeMap::new(),
        });
        manifest
            .operations
            .into_iter()
            .filter_map(|(op, entry)| {
                let (screen, class) = entry
                    .tui?
                    .split_once(':')
                    .map(|(a, b)| (a.to_owned(), b.to_owned()))?;
                Some((op, screen, Class::parse(&class)?))
            })
            .collect()
    })
}

/// As operacoes isentas de tela (`E-TUI-1`): a TUI nao as mostra.
pub fn exempt_ops() -> Vec<String> {
    let manifest: Manifest = serde_json::from_str(MANIFEST).unwrap_or(Manifest {
        operations: BTreeMap::new(),
    });
    manifest
        .operations
        .into_iter()
        .filter(|(_, e)| e.exempt.as_ref().is_some_and(|m| m.contains_key("tui")))
        .map(|(op, _)| op)
        .collect()
}

/// As acoes de uma tela: `(comando, classe)`, na ordem da tabela de comandos.
pub fn actions_of(screen_id: &str) -> Vec<(&'static Cmd, Class)> {
    let mut out: Vec<(&'static Cmd, Class)> = manifest_ops()
        .iter()
        .filter(|(_, screen, _)| screen == screen_id)
        .filter_map(|(op, _, class)| Some((cmd(op)?, *class)))
        .collect();
    out.sort_by_key(|(cmd, _)| {
        COMMANDS
            .iter()
            .position(|c| c.op == cmd.op)
            .unwrap_or(usize::MAX)
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_screen_of_the_manifest_is_registered_and_every_registered_screen_is_in_the_manifest() {
        let in_manifest: std::collections::BTreeSet<&str> =
            manifest_ops().iter().map(|(_, s, _)| s.as_str()).collect();
        let registered: std::collections::BTreeSet<&str> = SCREENS.iter().map(|s| s.id).collect();
        let missing: Vec<_> = in_manifest.difference(&registered).collect();
        let phantom: Vec<_> = registered.difference(&in_manifest).collect();
        assert!(
            missing.is_empty(),
            "telas do manifesto sem registro: {missing:?}"
        );
        assert!(
            phantom.is_empty(),
            "telas registradas fora do manifesto: {phantom:?}"
        );
    }

    #[test]
    fn the_primary_and_the_open_operation_of_each_screen_belong_to_that_screen_in_the_manifest() {
        for screen in SCREENS {
            let ops: Vec<&str> = actions_of(screen.id).iter().map(|(c, _)| c.op).collect();
            assert!(
                ops.contains(&screen.primary),
                "{}: a operação principal {} não está no manifesto da tela",
                screen.id,
                screen.primary
            );
            if let Open::Op(op) = screen.open {
                assert!(ops.contains(&op), "{}: {op} fora da tela", screen.id);
            }
            if let Open::Screen(target) = screen.open {
                assert!(
                    super::screen(target).is_some(),
                    "{}: destino {target}",
                    screen.id
                );
            }
            if !screen.parent.is_empty() {
                assert!(super::screen(screen.parent).is_some());
            }
        }
    }

    #[test]
    fn every_operation_is_reachable_from_a_screen_or_exempt() {
        let screened: std::collections::BTreeSet<&str> = manifest_ops()
            .iter()
            .map(|(op, _, _)| op.as_str())
            .collect();
        let exempt = exempt_ops();
        for cmd in COMMANDS {
            assert!(
                screened.contains(cmd.op) || exempt.iter().any(|e| e == cmd.op),
                "{} não tem tela nem isenção: complete a coluna tui do parity.json",
                cmd.op
            );
        }
    }

    #[test]
    fn the_menu_has_the_ten_items_of_the_web_nav_and_every_item_has_a_screen() {
        assert_eq!(GROUPS.len(), 10);
        for (id, _) in GROUPS {
            assert!(!sections(id).is_empty(), "item de menu sem tela: {id}");
        }
    }
}

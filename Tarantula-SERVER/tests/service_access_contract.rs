//! 06-T2: what a service token may reach is written TWICE, on purpose, and this suite makes the two agree without a
//! database: `x-service-access` of every operation of `protocol/admin.openapi.yaml` and the table `service_routes::ROUTES`
//! that the gate of the router reads. A new operation nobody classified, a route listed in one and not in the other, or
//! a classification that differs, fails here (the lint of the OpenAPI fails first for a missing `x-service-access`).
//! It also ties the vocabulary of the scopes in the migration to `Capability::service_eligible`, and pins the operations
//! that must stay closed to a token whatever the table says elsewhere.

use std::{collections::BTreeMap, fs, path::Path};

use tarantula_server::{
    authorization::{Capability, OrganizationRole, RoleRule, role_rule},
    service_routes::{Access, ROUTES, normalize},
};

const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];

fn read(relative: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)).expect("file")
}

#[derive(Debug)]
struct Operation {
    id: String,
    access: String,
}

/// `(METHOD, normalized path)` -> operation, from the text of the OpenAPI document.
fn operations() -> BTreeMap<(String, String), Operation> {
    let text = read("protocol/admin.openapi.yaml");
    let mut found = BTreeMap::new();
    let mut in_paths = false;
    let mut path = String::new();
    let mut current: Option<(String, String)> = None;
    let mut id = String::new();
    for line in text.lines() {
        if line == "paths:" {
            in_paths = true;
            continue;
        }
        if !in_paths {
            continue;
        }
        if !line.starts_with(' ') && !line.is_empty() {
            break;
        }
        if let Some(key) = line.strip_prefix("  /").and_then(|k| k.strip_suffix(':')) {
            path = format!("/{key}");
            current = None;
        } else if let Some(method) = line.strip_prefix("    ").and_then(|m| m.strip_suffix(':'))
            && METHODS.contains(&method)
        {
            current = Some((method.to_uppercase(), normalize(&path)));
            id.clear();
        } else if let Some(value) = line.strip_prefix("      operationId: ") {
            id = value.trim().to_owned();
        } else if let Some(value) = line.strip_prefix("      x-service-access: ")
            && let Some(key) = current.clone()
        {
            found.insert(
                key,
                Operation {
                    id: id.clone(),
                    access: value.trim().to_owned(),
                },
            );
        }
    }
    found
}

fn class(access: Access) -> &'static str {
    match access {
        Access::Role(_) => "role",
        Access::Denied => "denied",
        Access::SelfOnly => "self",
    }
}

#[test]
fn the_table_of_the_gate_and_the_openapi_classify_every_operation_the_same_way() {
    let described = operations();
    let table: BTreeMap<(String, String), Access> = ROUTES
        .iter()
        .map(|(method, template, access)| (((*method).to_owned(), normalize(template)), *access))
        .collect();
    assert_eq!(table.len(), ROUTES.len(), "a route is listed twice");
    for (key, operation) in &described {
        let Some(access) = table.get(key) else {
            panic!(
                "{} {} ({}) is in the OpenAPI and not in service_routes",
                key.0, key.1, operation.id
            );
        };
        assert_eq!(
            class(*access),
            operation.access,
            "{} {} ({}): the table says {access:?}, the OpenAPI says {}",
            key.0,
            key.1,
            operation.id,
            operation.access
        );
    }
    for key in table.keys() {
        assert!(
            described.contains_key(key),
            "{} {} is in service_routes and not in the OpenAPI",
            key.0,
            key.1
        );
    }
    // Controle positivo: the two sides are not both empty.
    assert!(described.len() >= 224, "{} operations", described.len());
    assert!(described.values().any(|o| o.access == "role"));
    assert!(described.values().any(|o| o.access == "denied"));
    assert_eq!(described.values().filter(|o| o.access == "self").count(), 1);
}

#[test]
fn what_must_stay_closed_to_a_token_is_denied() {
    let described = operations();
    // Everything outside /organizations/{organizationId}: identity, sessions, users, instance, models, the notification
    // destinations of the installation, the audit of the installation, the changelog, the role catalog, the recovery.
    for ((method, path), operation) in &described {
        let under = path.starts_with("/organizations/{}") || path == "/auth/service-token";
        if !under {
            assert_eq!(
                operation.access, "denied",
                "{method} {path} ({})",
                operation.id
            );
        }
    }
    // The confirmation by TOTP (a token has none), the data of the PERSON, and the accounts themselves.
    let denied_by_id = [
        "confirmChange",
        "resolveChange",
        "putChangeSettings",
        "putWritePolicy",
        "listNotifications",
        "getUnreadNotificationCount",
        "readAllNotifications",
        "readNotification",
        "listProblemReports",
        "createProblemReport",
        "getProblemReport",
        "downloadProblemReport",
        "listServiceAccounts",
        "createServiceAccount",
        "getServiceAccount",
        "updateServiceAccount",
        "revokeServiceAccount",
        "adoptServiceAccount",
        "listServiceAccountTokens",
        "issueServiceAccountToken",
        "revokeServiceAccountToken",
        // 05-T2 review: a scope decides what the network may be probed with, an act of a person.
        "createDiscoveryScope",
        "updateDiscoveryScope",
        "removeDiscoveryScope",
        "createDiscoveryRun",
        "registerDiscoveryCandidate",
    ];
    for id in denied_by_id {
        let operation = described
            .values()
            .find(|operation| operation.id == id)
            .unwrap_or_else(|| panic!("{id} is not in the OpenAPI"));
        assert_eq!(operation.access, "denied", "{id}");
    }
    let own = described
        .values()
        .find(|operation| operation.id == "getOwnServiceToken")
        .expect("getOwnServiceToken");
    assert_eq!(own.access, "self");
}

/// Names between `ARRAY[` and `]::text[]` for the role that follows `WHEN 'reader' THEN` / `ELSE`.
fn vocabulary(sql: &str, after: &str) -> Vec<String> {
    let from = sql.find(after).expect("marker") + after.len();
    let rest = &sql[from..];
    let open = rest.find("ARRAY[").expect("array") + "ARRAY[".len();
    let close = rest[open..].find(']').expect("end of array");
    rest[open..open + close]
        .split(',')
        .map(|name| name.trim().trim_matches('\'').to_owned())
        .filter(|name| !name.is_empty())
        .collect()
}

#[test]
fn the_vocabulary_of_the_scopes_in_the_database_is_the_eligible_list_of_the_code() {
    // The vocabulary is the one of the LAST migration that writes it (0502 added `topology.read` to the one of 0500).
    let sql = read("migrations/0502_service_scopes_topology.sql");
    let mut reader = vocabulary(&sql, "WHEN 'reader' THEN");
    let mut operator = vocabulary(&sql, "ELSE");
    reader.sort();
    operator.sort();
    let mut expected_operator: Vec<String> = Capability::ALL
        .iter()
        .filter(|capability| capability.service_eligible())
        .map(|capability| capability.name().to_owned())
        .collect();
    let mut expected_reader: Vec<String> = Capability::ALL
        .iter()
        .filter(|capability| {
            capability.service_eligible()
                && !matches!(
                    role_rule(OrganizationRole::Reader, **capability),
                    RoleRule::Denied
                )
        })
        .map(|capability| capability.name().to_owned())
        .collect();
    expected_operator.sort();
    expected_reader.sort();
    assert_eq!(
        operator, expected_operator,
        "operator vocabulary of migration 0502"
    );
    assert_eq!(
        reader, expected_reader,
        "reader vocabulary of migration 0502"
    );
    // Controle positivo: the lists are not empty and the reader list is a strict subset.
    assert!(reader.len() >= 11 && operator.len() > reader.len());
}

#[test]
fn an_eligible_capability_is_never_an_administration_nor_something_only_a_person_can_do() {
    for capability in Capability::ALL
        .iter()
        .copied()
        .filter(|c| c.service_eligible())
    {
        // The owner is an administrator: a scope is only worth anything if the OPERATOR role holds it at least with a grant.
        assert!(
            !matches!(
                role_rule(OrganizationRole::Operator, capability),
                RoleRule::Denied
            ),
            "{capability:?} is eligible but denied to the operator"
        );
    }
    for capability in [
        Capability::AssetDelete,
        Capability::AssetRestore,
        Capability::AssetReclassify,
        Capability::AssetListDeleted,
        Capability::ArtifactReadRaw,
        Capability::TerminalOpen,
        Capability::DiscoveryRun,
        Capability::NotificationRead,
        Capability::ProblemReportCreate,
        Capability::ProblemReportReadAll,
        Capability::AutomationManage,
        Capability::WritePolicyManage,
        Capability::ChangeManage,
        Capability::ServiceAccountRead,
        Capability::ServiceAccountManage,
        Capability::MembershipManage,
        Capability::OperatorGrantManage,
        Capability::CredentialRead,
        Capability::CredentialManage,
        Capability::AuditRead,
    ] {
        assert!(!capability.service_eligible(), "{capability:?}");
    }
    // The two new capabilities are administrative: administrators only, no grant behind them.
    for capability in [
        Capability::ServiceAccountRead,
        Capability::ServiceAccountManage,
    ] {
        assert_eq!(
            role_rule(OrganizationRole::OrganizationAdministrator, capability),
            RoleRule::Allowed
        );
        assert_eq!(
            role_rule(OrganizationRole::Operator, capability),
            RoleRule::Denied
        );
        assert_eq!(
            role_rule(OrganizationRole::Reader, capability),
            RoleRule::Denied
        );
        assert!(!capability.is_operation());
        assert_eq!(capability.grant_capability(), None);
    }
}

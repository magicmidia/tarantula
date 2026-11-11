//! Coverage of the OpenAPI by the client (06-T3), without a database: `protocol/admin.openapi.yaml` is read
//! with the same line reader style as `Tarantula-SERVER/tests/contract.rs` (no YAML crate) and the table of
//! operations, and the methods of `Client`, are compared with it in both directions. A new operation in the
//! OpenAPI without a row and a method here, a row without an operation, a route, a method or a header that
//! differs, a method that is not wired to its own row, or a method with the wrong idea about `If-Match`: each
//! fails this suite. (`tools/check_parity.py`, 06-T7, checks the same set from outside.)

use std::{collections::BTreeMap, fs, path::PathBuf};

use tarantula_api_client::{Operation, operations::OPERATIONS};

const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];

#[derive(Debug, Default, PartialEq)]
struct Described {
    method: String,
    path: String,
    idempotency_key: bool,
    if_match: bool,
    natural: bool,
    read_only: bool,
    authenticated: bool,
    access: String,
}

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// operationId -> what the OpenAPI says, read line by line (the document is formatted by hand and by lint).
fn openapi() -> BTreeMap<String, Described> {
    let text = fs::read_to_string(crate_root().join("../../protocol/admin.openapi.yaml"))
        .expect("the OpenAPI document");
    let mut found = BTreeMap::new();
    let mut in_paths = false;
    let mut path = String::new();
    let mut path_level = (false, false); // Idempotency-Key, If-Match declared for every method of the path
    let mut section = String::new(); // the key at 6 spaces being read ("parameters", "security", ...)
    let mut path_section = String::new(); // the key at 4 spaces
    let mut current: Option<(String, Described)> = None;
    let mut path_items: Vec<(String, Described)> = Vec::new();

    let flush = |current: &mut Option<(String, Described)>,
                 items: &mut Vec<(String, Described)>| {
        if let Some(done) = current.take() {
            items.push(done);
        }
    };
    let mut finish_path = |items: &mut Vec<(String, Described)>, level: (bool, bool)| {
        for (id, mut described) in items.drain(..) {
            described.idempotency_key |= level.0;
            described.if_match |= level.1;
            found.insert(id, described);
        }
    };

    for line in text.lines() {
        if line == "paths:" {
            in_paths = true;
            continue;
        }
        if !in_paths {
            continue;
        }
        if !line.starts_with(' ') && !line.is_empty() {
            break; // `components:`
        }
        if let Some(key) = line.strip_prefix("  /").and_then(|k| k.strip_suffix(':')) {
            flush(&mut current, &mut path_items);
            finish_path(&mut path_items, path_level);
            path = format!("/{key}");
            path_level = (false, false);
            path_section.clear();
            continue;
        }
        if let Some(rest) = line.strip_prefix("    ")
            && !rest.starts_with(' ')
        {
            // A key at 4 spaces: a method, or the path-level `parameters`.
            let key = rest.trim_end_matches(':');
            path_section = key.to_owned();
            if METHODS.contains(&key) {
                flush(&mut current, &mut path_items);
                current = Some((
                    String::new(),
                    Described {
                        method: key.to_uppercase(),
                        path: path.clone(),
                        ..Described::default()
                    },
                ));
                section.clear();
            }
            continue;
        }
        if path_section == "parameters" {
            path_level.0 |= declares_key(line);
            path_level.1 |= declares_match(line);
            continue;
        }
        let Some((id, described)) = current.as_mut() else {
            continue;
        };
        if let Some(rest) = line.strip_prefix("      ")
            && !rest.starts_with(' ')
            && !rest.starts_with('-')
        {
            let (key, value) = rest.split_once(':').unwrap_or((rest, ""));
            let value = value.trim();
            section = key.to_owned();
            match key {
                "operationId" => *id = value.to_owned(),
                "x-service-access" => described.access = value.to_owned(),
                "x-idempotent-by-nature" => described.natural = true,
                "x-read-only" => described.read_only = value.starts_with("true"),
                "security" => described.authenticated = value.contains("bearerAuth"),
                _ => {}
            }
            continue;
        }
        match section.as_str() {
            "parameters" => {
                described.idempotency_key |= declares_key(line);
                described.if_match |= declares_match(line);
            }
            "security" => described.authenticated |= line.contains("bearerAuth"),
            _ => {}
        }
    }
    flush(&mut current, &mut path_items);
    finish_path(&mut path_items, path_level);
    found
}

fn declares_key(line: &str) -> bool {
    line.contains("parameters/IdempotencyKey")
        || line.to_ascii_lowercase().contains("name: idempotency-key")
}

fn declares_match(line: &str) -> bool {
    line.contains("parameters/IfMatch") || line.to_ascii_lowercase().contains("name: if-match")
}

/// `listOrganizationAssets` -> `list_organization_assets`.
fn snake(id: &str) -> String {
    let chars: Vec<char> = id.chars().collect();
    let mut out = String::new();
    for (index, ch) in chars.iter().enumerate() {
        if ch.is_ascii_uppercase() {
            let previous_lower = index > 0
                && (chars[index - 1].is_ascii_lowercase() || chars[index - 1].is_ascii_digit());
            let acronym_end = index > 0
                && chars[index - 1].is_ascii_uppercase()
                && chars
                    .get(index + 1)
                    .is_some_and(|next| next.is_ascii_lowercase());
            if previous_lower || acronym_end {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(*ch);
        }
    }
    out
}

fn api_sources() -> Vec<String> {
    let dir = crate_root().join("src/api");
    let mut files: Vec<_> = fs::read_dir(dir)
        .expect("src/api")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|path| fs::read_to_string(path).expect("source"))
        .collect()
}

/// `name` -> the source of the method (from its `pub async fn` up to the next one).
fn methods() -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    for source in api_sources() {
        let mut starts: Vec<(usize, String)> = Vec::new();
        for (at, _) in source.match_indices("pub async fn ") {
            let rest = &source[at + "pub async fn ".len()..];
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            starts.push((at, name));
        }
        for (index, (at, name)) in starts.iter().enumerate() {
            let end = starts.get(index + 1).map_or(source.len(), |next| next.0);
            assert!(
                found
                    .insert(name.clone(), source[*at..end].to_owned())
                    .is_none(),
                "{name} is defined twice"
            );
        }
    }
    found
}

/// What differs between the OpenAPI and a table of rows (empty when they agree).
fn differences(described: &BTreeMap<String, Described>, rows: &[&Operation]) -> Vec<String> {
    let table: BTreeMap<&str, _> = rows.iter().map(|op| (op.id, *op)).collect();
    let mut problems = Vec::new();
    if table.len() != rows.len() {
        problems.push("an operationId appears twice in the table".to_owned());
    }
    for (id, expected) in described {
        let Some(row) = table.get(id.as_str()) else {
            problems.push(format!("{id}: the OpenAPI has it, the client has no row"));
            continue;
        };
        let actual = Described {
            method: row.method.to_owned(),
            path: row.path.to_owned(),
            idempotency_key: row.idempotency_key,
            if_match: row.if_match,
            natural: row.idempotent_by_nature,
            read_only: row.read_only,
            authenticated: row.authenticated,
            access: row.service_access.to_owned(),
        };
        if actual != *expected {
            problems.push(format!("{id}: client {actual:?} but OpenAPI {expected:?}"));
        }
    }
    for id in table.keys() {
        if !described.contains_key(*id) {
            problems.push(format!(
                "{id}: the client has a row, the OpenAPI has no such operation"
            ));
        }
    }
    problems
}

#[test]
fn the_table_is_the_openapi() {
    let described = openapi();
    assert!(
        described.len() >= 224,
        "the reader found only {} operations",
        described.len()
    );
    let problems = differences(&described, OPERATIONS);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn a_drift_between_the_table_and_the_openapi_is_detected() {
    let described = openapi();
    let leaked = |op: &Operation, change: &dyn Fn(&mut Operation)| -> &'static Operation {
        let mut copy = Operation { ..*op };
        change(&mut copy);
        Box::leak(Box::new(copy))
    };
    let site = OPERATIONS
        .iter()
        .find(|op| op.id == "updateSite")
        .expect("updateSite");
    let others: Vec<&Operation> = OPERATIONS
        .iter()
        .copied()
        .filter(|op| op.id != "updateSite")
        .collect();
    let with = |row: &'static Operation| {
        let mut rows = others.clone();
        rows.push(row);
        differences(&described, &rows)
    };
    // Control: the unchanged row agrees.
    assert!(with(leaked(site, &|_| {})).is_empty());
    // Each kind of drift is caught, one at a time.
    assert!(!with(leaked(site, &|op| op.method = "PUT")).is_empty());
    assert!(
        !with(leaked(site, &|op| op.path =
            "/organizations/{organizationId}/sites"))
        .is_empty()
    );
    assert!(!with(leaked(site, &|op| op.if_match = false)).is_empty());
    assert!(!with(leaked(site, &|op| op.idempotency_key = false)).is_empty());
    assert!(!with(leaked(site, &|op| op.authenticated = false)).is_empty());
    assert!(!with(leaked(site, &|op| op.service_access = "denied")).is_empty());
    // A missing row and an extra row.
    assert!(!differences(&described, &others).is_empty());
    let mut extra = others.clone();
    extra.push(leaked(site, &|_| {}));
    extra.push(leaked(site, &|op| op.id = "doesNotExist"));
    assert!(
        differences(&described, &extra)
            .iter()
            .any(|p| p.contains("doesNotExist"))
    );
}

#[test]
fn the_flags_the_reader_finds_are_the_ones_the_contract_documents() {
    // Spot checks of the reader itself against facts of the document (also covers its `x-` keys).
    let described = openapi();
    let get = |id: &str| described.get(id).unwrap_or_else(|| panic!("{id}"));
    assert!(!get("login").authenticated, "login has no credential");
    assert!(get("getOrganization").authenticated);
    assert!(get("updateSite").if_match && get("updateSite").idempotency_key);
    assert!(get("createUser").idempotency_key && !get("createUser").if_match);
    assert!(get("compareTexts").read_only);
    assert!(get("logout").natural);
    assert_eq!(get("getOwnServiceToken").access, "self");
    assert_eq!(get("confirmChange").access, "denied");
}

#[test]
fn every_operation_has_its_own_method_wired_to_its_own_row() {
    let methods = methods();
    let mut problems = Vec::new();
    for op in OPERATIONS {
        let name = snake(op.id);
        let Some(source) = methods.get(&name) else {
            problems.push(format!("{}: no method `{name}`", op.id));
            continue;
        };
        // The method uses ITS row (not another operation's) ...
        let constant = format!("operations::{}", name.to_uppercase());
        let uses = source
            .match_indices("operations::")
            .map(|(at, _)| {
                source[at..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_'))
                    .collect::<String>()
            })
            .collect::<Vec<_>>();
        if uses != [constant.clone()] {
            problems.push(format!(
                "{}: the method uses {uses:?}, expected only {constant}",
                op.id
            ));
        }
        // ... and takes the revision exactly when the operation requires `If-Match`.
        let takes_revision = source.contains("revision: &Revision");
        if takes_revision != op.if_match {
            problems.push(format!(
                "{}: If-Match is {} but the method {} a Revision",
                op.id,
                op.if_match,
                if takes_revision {
                    "takes"
                } else {
                    "does not take"
                }
            ));
        }
        if op.if_match && !source.contains(".if_match(revision)") {
            problems.push(format!(
                "{}: the method takes a Revision and never sends it",
                op.id
            ));
        }
    }
    for name in methods.keys() {
        if !OPERATIONS.iter().any(|op| &snake(op.id) == name) {
            problems.push(format!("method `{name}` has no operation"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn the_table_lists_every_static_and_nothing_else() {
    let source = fs::read_to_string(crate_root().join("src/operations.rs")).expect("operations.rs");
    let statics = source.matches("pub static ").count() - 1; // OPERATIONS itself
    assert_eq!(
        statics,
        OPERATIONS.len(),
        "a row is defined but not listed in OPERATIONS (or the reverse)"
    );
}

#[test]
fn the_snake_case_of_the_ids_is_what_the_methods_use() {
    for (id, name) in [
        ("listOrganizationAssets", "list_organization_assets"),
        ("getOwnServiceToken", "get_own_service_token"),
        ("login", "login"),
    ] {
        assert_eq!(snake(id), name);
    }
}

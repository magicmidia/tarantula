//! A saida: envelopes JSON versionados (`tarantula.cli.*/v1`) e texto para pessoas. Tudo que vem do SERVER passa
//! pelo sanitizador de terminal no texto (regra 9); no JSON o escape e o do proprio JSON, mais o dos caracteres de
//! controle que o JSON deixa passar (DEL, C1) e dos invisiveis/bidi. Sem cor (`--no-color` e aceito e e um no-op).

use serde_json::{Map, Value, json};
use tarantula_api_client::sanitize_for_terminal;

use crate::error::Report;

pub const SCHEMA_RESULT: &str = "tarantula.cli.result/v1";
pub const SCHEMA_LIST: &str = "tarantula.cli.list/v1";
pub const SCHEMA_ACCEPTED: &str = "tarantula.cli.accepted/v1";
pub const SCHEMA_EMPTY: &str = "tarantula.cli.empty/v1";
pub const SCHEMA_ERROR: &str = "tarantula.cli.error/v1";
pub const SCHEMA_WHOAMI: &str = "tarantula.cli.whoami/v1";
pub const SCHEMA_DOCTOR: &str = "tarantula.cli.doctor/v1";

pub fn clean(text: &str) -> String {
    sanitize_for_terminal(text)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Human,
    Json,
    Ndjson,
}

#[derive(Clone, Copy, Debug)]
pub struct Style {
    pub format: Format,
    pub pretty: bool,
    pub quiet: bool,
}

#[derive(Debug)]
pub struct Check {
    pub id: &'static str,
    /// `ok`, `warn`, `fail` ou `skipped`.
    pub status: &'static str,
    pub detail_code: &'static str,
}

/// O que um comando mostra em caso de sucesso.
#[derive(Debug)]
pub enum Shown {
    Result {
        status: u16,
        data: Value,
        etag: Option<String>,
    },
    List {
        data: Vec<Value>,
        next_cursor: Option<String>,
        truncated: bool,
    },
    Accepted {
        receipt: Value,
        location: Option<String>,
        final_state: Option<String>,
    },
    Empty {
        status: u16,
    },
    Whoami {
        kind: &'static str,
        data: Value,
    },
    Doctor {
        checks: Vec<Check>,
    },
}

/// Uma pagina do SERVER (`data` + `next_cursor`) vira lista; qualquer outra coisa e resultado.
pub fn from_value(status: u16, value: Value, etag: Option<String>) -> Shown {
    if let Value::Object(map) = &value
        && matches!(map.get("data"), Some(Value::Array(_)))
        && map.contains_key("next_cursor")
    {
        let Value::Object(mut map) = value else {
            unreachable!()
        };
        let data = match map.remove("data") {
            Some(Value::Array(items)) => items,
            _ => Vec::new(),
        };
        let next_cursor = match map.remove("next_cursor") {
            Some(Value::String(cursor)) => Some(cursor),
            _ => None,
        };
        return Shown::List {
            data,
            next_cursor,
            truncated: false,
        };
    }
    Shown::Result {
        status,
        data: value,
        etag,
    }
}

pub fn envelope(shown: &Shown) -> Value {
    match shown {
        Shown::Result { status, data, etag } => {
            json!({"schema": SCHEMA_RESULT, "status": status, "data": data, "etag": etag})
        }
        Shown::List {
            data,
            next_cursor,
            truncated,
        } => {
            json!({"schema": SCHEMA_LIST, "data": data, "next_cursor": next_cursor, "truncated": truncated})
        }
        Shown::Accepted {
            receipt,
            location,
            final_state,
        } => json!({
            "schema": SCHEMA_ACCEPTED, "status": 202, "receipt": receipt, "location": location, "final_state": final_state
        }),
        Shown::Empty { status } => json!({"schema": SCHEMA_EMPTY, "status": status}),
        Shown::Whoami { kind, data } => {
            json!({"schema": SCHEMA_WHOAMI, "kind": kind, "data": data})
        }
        Shown::Doctor { checks } => json!({
            "schema": SCHEMA_DOCTOR,
            "checks": checks.iter().map(|c| json!({"id": c.id, "status": c.status, "detail_code": c.detail_code})).collect::<Vec<_>>()
        }),
    }
}

pub fn error_envelope(report: &Report) -> Value {
    json!({
        "schema": SCHEMA_ERROR,
        "exit_code": report.exit_code,
        "status": report.status,
        "code": report.code,
        "title": report.title,
        "detail": report.detail,
        "errors": report.errors,
        "retry_after_seconds": report.retry_after_seconds,
        "outcome_unknown": report.outcome_unknown,
        "idempotency_key": report.idempotency_key,
    })
}

/// JSON em uma linha (ou indentado) com os caracteres perigosos para um terminal escritos como `\uXXXX`.
pub fn json_text(value: &Value, pretty: bool) -> String {
    let text = if pretty {
        serde_json::to_string_pretty(value)
    } else {
        serde_json::to_string(value)
    }
    .unwrap_or_else(|_| "{}".to_owned());
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let safe = if c.is_ascii() {
            c != '\u{7f}'
        } else {
            let mut buffer = [0_u8; 4];
            !c.is_control() && sanitize_for_terminal(c.encode_utf8(&mut buffer)) == c.to_string()
        };
        if safe {
            out.push(c);
        } else {
            let mut units = [0_u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

pub fn emit(io: &mut dyn crate::io::Io, style: Style, shown: &Shown) {
    match style.format {
        Format::Json => io.out(&(json_text(&envelope(shown), style.pretty) + "\n")),
        Format::Ndjson => match shown {
            Shown::List { data, .. } => {
                for item in data {
                    io.out(&(json_text(item, false) + "\n"));
                }
            }
            other => io.out(&(json_text(&envelope(other), false) + "\n")),
        },
        Format::Human => {
            if !style.quiet {
                io.out(&human(shown));
            }
        }
    }
}

pub fn emit_error(io: &mut dyn crate::io::Io, style: Style, report: &Report) {
    match style.format {
        Format::Human => io.err(&format!("{report}\n")),
        _ => io.err(&(json_text(&error_envelope(report), style.pretty) + "\n")),
    }
}

// ---- texto para pessoas --------------------------------------------------------------------------------------

pub fn human(shown: &Shown) -> String {
    let mut out = String::new();
    match shown {
        Shown::Result { data, etag, .. } => {
            tree(data, 0, "", &mut out);
            if let Some(etag) = etag {
                out.push_str(&format!("revisão (ETag): {}\n", clean(etag)));
            }
        }
        Shown::List {
            data,
            next_cursor,
            truncated,
        } => {
            if data.is_empty() {
                out.push_str("(nenhum item)\n");
            } else {
                out.push_str(&table(data));
            }
            if let Some(cursor) = next_cursor {
                out.push_str(&format!(
                    "há mais itens; use --cursor {} ou --all\n",
                    clean(cursor)
                ));
            }
            if *truncated {
                out.push_str("[TRUNCADO] a lista passou do limite de --max-items\n");
            }
        }
        Shown::Accepted {
            receipt,
            location,
            final_state,
        } => {
            out.push_str("[ACEITO] o SERVER aceitou o trabalho; isto NÃO é conclusão\n");
            tree(receipt, 0, "", &mut out);
            if let Some(location) = location {
                out.push_str(&format!("acompanhe em: {}\n", clean(location)));
            }
            if let Some(state) = final_state {
                out.push_str(&format!("estado final lido do SERVER: {}\n", clean(state)));
            }
        }
        Shown::Empty { .. } => out.push_str("[OK] concluído\n"),
        Shown::Whoami { kind, data } => {
            out.push_str(&format!("tipo de credencial: {kind}\n"));
            tree(data, 0, "", &mut out);
        }
        Shown::Doctor { checks } => {
            for check in checks {
                let label = match check.status {
                    "ok" => "[OK]",
                    "warn" => "[ALERTA]",
                    "fail" => "[FALHA]",
                    _ => "[PULADO]",
                };
                out.push_str(&format!("{label} {} ({})\n", check.id, check.detail_code));
            }
        }
    }
    out
}

/// Rotulo textual do estado (regra 10: nunca so por cor; aqui nao ha cor).
fn state_label(text: &str) -> Option<&'static str> {
    Some(match text {
        "ok" | "active" | "completed" | "compliant" | "enabled" | "applied" | "healthy"
        | "online" => "[OK]",
        "warning" | "warn" | "partial" | "pending" | "queued" | "running" | "degraded" => {
            "[ALERTA]"
        }
        "critical" | "crit" => "[CRIT]",
        "failed" | "error" | "revoked" | "expired" | "rejected" | "offline" | "non_compliant" => {
            "[FALHA]"
        }
        "uncertain" | "unknown" => "[INCERTO]",
        _ => return None,
    })
}

fn is_state_key(key: &str) -> bool {
    matches!(
        key,
        "state" | "status" | "outcome" | "severity" | "observed_status"
    )
}

/// Segundos Unix em `YYYY-MM-DDTHH:MM:SSZ` (UTC), sem dependencia de calendario.
pub fn iso_utc(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    // Algoritmo de H. Hinnant (civil_from_days).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

fn scalar(value: &Value, key: &str) -> String {
    match value {
        Value::Null => "-".to_owned(),
        Value::Bool(true) => "sim".to_owned(),
        Value::Bool(false) => "não".to_owned(),
        Value::Number(number) => match number.as_i64() {
            Some(seconds)
                if key.ends_with("_unix_seconds")
                    || key.ends_with("_at") && seconds > 1_000_000_000 =>
            {
                iso_utc(seconds)
            }
            _ => number.to_string(),
        },
        Value::String(text) => {
            let shown = clean(text);
            match state_label(text).filter(|_| is_state_key(key)) {
                Some(label) => format!("{shown} {label}"),
                None => shown,
            }
        }
        Value::Array(items) if items.iter().all(|i| !i.is_object() && !i.is_array()) => items
            .iter()
            .map(|i| scalar(i, key))
            .collect::<Vec<_>>()
            .join(", "),
        other => clean(&json_text(other, false)),
    }
}

fn is_scalar(value: &Value) -> bool {
    match value {
        Value::Object(_) => false,
        Value::Array(items) => items.iter().all(|i| !i.is_object() && !i.is_array()),
        _ => true,
    }
}

fn tree(value: &Value, depth: usize, key: &str, out: &mut String) {
    let pad = "  ".repeat(depth);
    match value {
        Value::Object(map) => {
            for (name, inner) in map {
                if is_scalar(inner) {
                    out.push_str(&format!("{pad}{}: {}\n", clean(name), scalar(inner, name)));
                } else {
                    out.push_str(&format!("{pad}{}:\n", clean(name)));
                    tree(inner, depth + 1, name, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                if is_scalar(item) {
                    out.push_str(&format!("{pad}- {}\n", scalar(item, key)));
                } else {
                    out.push_str(&format!("{pad}-\n"));
                    tree(item, depth + 1, key, out);
                }
            }
        }
        other => out.push_str(&format!("{pad}{}\n", scalar(other, key))),
    }
}

const MAX_COLUMNS: usize = 6;
const MAX_CELL: usize = 40;

/// As colunas e as linhas da tabela: os campos escalares do primeiro item que algum item preenche (ate 6; id,
/// nome e estado primeiro), com o texto ja sanitizado e o estado com rotulo. `None` quando o primeiro item nao e
/// um objeto ou nenhum campo serve. A TUI (06-T5) usa as mesmas colunas da CLI.
pub(crate) fn table_parts(items: &[Value]) -> Option<(Vec<String>, Vec<Vec<String>>)> {
    const FIRST: [&str; 7] = [
        "id", "name", "title", "state", "status", "severity", "outcome",
    ];
    let columns: Vec<String> = match items.first() {
        Some(Value::Object(map)) => {
            // So campos escalares que algum item preenche (as colunas todas `-` nao dizem nada).
            let useful = |k: &&String| {
                !matches!(map.get(*k), Some(Value::Object(_) | Value::Array(_)))
                    && items
                        .iter()
                        .any(|item| !matches!(item.get(k.as_str()), None | Some(Value::Null)))
            };
            let mut keys: Vec<&String> = map.keys().filter(useful).collect();
            // Os campos que identificam e dizem o estado vem primeiro; o resto na ordem do SERVER.
            keys.sort_by_key(|k| FIRST.iter().position(|f| f == k).unwrap_or(FIRST.len()));
            keys.into_iter().take(MAX_COLUMNS).cloned().collect()
        }
        _ => Vec::new(),
    };
    if columns.is_empty() {
        return None;
    }
    let cell = |item: &Value, column: &str| {
        let text =
            scalar(item.get(column).unwrap_or(&Value::Null), column).replace(['\n', '\t'], " ");
        if text.chars().count() > MAX_CELL {
            text.chars().take(MAX_CELL - 1).collect::<String>() + "…"
        } else {
            text
        }
    };
    let rows = items
        .iter()
        .map(|item| columns.iter().map(|c| cell(item, c)).collect())
        .collect();
    Some((
        columns.iter().map(|c| clean(&c.to_uppercase())).collect(),
        rows,
    ))
}

fn table(items: &[Value]) -> String {
    let Some((columns, rows)) = table_parts(items) else {
        let mut out = String::new();
        for item in items {
            tree(item, 0, "", &mut out);
        }
        return out;
    };
    let widths: Vec<usize> = columns
        .iter()
        .enumerate()
        .map(|(i, name)| {
            rows.iter()
                .map(|r| r[i].chars().count())
                .chain([name.chars().count()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let line = |cells: &[String]| {
        let mut text = String::new();
        for (i, cell) in cells.iter().enumerate() {
            let pad = widths[i].saturating_sub(cell.chars().count());
            text.push_str(cell);
            if i + 1 < cells.len() {
                text.push_str(&" ".repeat(pad + 2));
            }
        }
        text + "\n"
    };
    let mut out = line(&columns);
    for row in &rows {
        out.push_str(&line(row));
    }
    out
}

/// Valor de `Map` ja pronto (usado pelos comandos locais).
pub fn object(pairs: &[(&str, Value)]) -> Value {
    let mut map = Map::new();
    for (key, value) in pairs {
        map.insert((*key).to_owned(), value.clone());
    }
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_iso_utc() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(iso_utc(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn hostile_text_is_inert_in_human_and_escaped_in_json() {
        let hostile = "ap\u{1b}]52;c;ZXZpbA==\u{7}\u{1b}[2Jx\u{9b}31m\u{202e}";
        let shown = Shown::Result {
            status: 200,
            data: json!({"name": hostile}),
            etag: None,
        };
        let text = human(&shown);
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{9b}') && !text.contains('\u{202e}'),
            "{text:?}"
        );
        let encoded = json_text(&envelope(&shown), false);
        assert!(encoded.is_ascii(), "{encoded}");
        assert!(!encoded.contains('\u{1b}'));
        let back: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(
            back["data"]["name"], hostile,
            "o JSON preserva o texto exato"
        );
    }

    #[test]
    fn a_page_becomes_a_list_and_other_objects_stay_results() {
        let page = json!({"data": [{"id": "a"}], "next_cursor": "c"});
        assert!(matches!(from_value(200, page, None), Shown::List { .. }));
        assert!(matches!(
            from_value(200, json!({"id": "a"}), None),
            Shown::Result { .. }
        ));
    }

    #[test]
    fn states_carry_a_textual_label() {
        let text = human(&Shown::Result {
            status: 200,
            data: json!({"state": "failed", "name": "failed"}),
            etag: None,
        });
        assert!(text.contains("state: failed [FALHA]"), "{text}");
        assert!(text.contains("name: failed\n"), "{text}");
    }
}

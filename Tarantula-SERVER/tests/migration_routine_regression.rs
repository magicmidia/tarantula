//! Contrato das migrações (05-FIA2, achado A1): quem refaz uma rotina SQL parte da ÚLTIMA definição.
//!
//! A 0453 refez `issue_credential_delivery` a partir da 0410 e perdeu o `p.purpose = 'discovery'` que a 0411 tinha posto
//! (a rotina ficou entregando perfil re-finalizado). Este teste lê todas as migrações, agrupa as definições de cada
//! `FUNCTION` por nome e falha se a última definição perdeu um predicado de FINALIDADE (`purpose = '...'`) que uma
//! definição anterior tinha. Só `purpose`: é a cláusula que separa o que cada credencial pode servir; a regra não tenta
//! provar equivalência geral entre definições (reescritas legítimas mudam muito mais que isso). Perder de propósito um
//! predicado de finalidade exige que a migração nova ainda o nomeie ou que este contrato seja ampliado com o motivo.

use std::{collections::BTreeMap, fs, path::Path};

/// Definições `(arquivo, corpo)` por nome de rotina, na ordem dos arquivos.
fn definitions(files: &[(String, String)]) -> BTreeMap<String, Vec<(String, String)>> {
    let mut by_name: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (file, text) in files {
        let upper = text.to_ascii_uppercase(); // mesmos deslocamentos de byte que `text`
        let mut from = 0;
        while let Some(at) = upper[from..].find("FUNCTION ").map(|i| i + from) {
            from = at + "FUNCTION ".len();
            let head = upper[..at].trim_end();
            if !(head.ends_with("CREATE") || head.ends_with("REPLACE")) {
                continue; // `DROP FUNCTION`, `ALTER FUNCTION`, `EXECUTE FUNCTION`, comentário…
            }
            let Some(open) = text[from..].find('(').map(|i| i + from) else {
                continue;
            };
            let name = text[from..open].trim().to_string();
            let Some(start) = text[open..].find("$$").map(|i| i + open + 2) else {
                continue;
            };
            let Some(end) = text[start..].find("$$").map(|i| i + start) else {
                continue;
            };
            by_name
                .entry(name)
                .or_default()
                .push((file.clone(), text[start..end].to_string()));
            from = end;
        }
    }
    by_name
}

/// Literais de `purpose = '...'` num corpo.
fn purposes(body: &str) -> Vec<String> {
    let mut found = Vec::new();
    let bytes = body.as_bytes();
    for (i, _) in body.match_indices("purpose") {
        if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
            continue; // `old_purpose`, `by_purpose`…
        }
        let rest = body[i + "purpose".len()..].trim_start();
        if let Some(rest) = rest.strip_prefix('=')
            && let Some(rest) = rest.trim_start().strip_prefix('\'')
            && let Some(end) = rest.find('\'')
        {
            found.push(rest[..end].to_string());
        }
    }
    found
}

/// Uma mensagem por (rotina, finalidade) que a última definição deixou de exigir.
fn lost_purposes(files: &[(String, String)]) -> Vec<String> {
    let mut lost = Vec::new();
    for (name, defs) in definitions(files) {
        let Some((last_file, last_body)) = defs.last() else {
            continue;
        };
        let kept = purposes(last_body);
        for (file, body) in &defs[..defs.len() - 1] {
            for purpose in purposes(body) {
                if !kept.contains(&purpose) {
                    lost.push(format!(
                        "{name}: `purpose = '{purpose}'` de {file} sumiu em {last_file}"
                    ));
                }
            }
        }
    }
    lost.sort();
    lost.dedup();
    lost
}

fn migrations() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let mut files: Vec<(String, String)> = fs::read_dir(&dir)
        .expect("a pasta de migrações existe")
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "sql"))
        .map(|e| {
            let text = fs::read_to_string(e.path()).expect("migração legível");
            (e.file_name().to_string_lossy().into_owned(), text)
        })
        .collect();
    files.sort();
    files
}

#[test]
fn no_routine_loses_a_purpose_predicate_in_a_later_definition() {
    let lost = lost_purposes(&migrations());
    assert!(
        lost.is_empty(),
        "regressão de finalidade:\n{}",
        lost.join("\n")
    );
}

#[test]
fn the_check_flags_a_later_definition_that_drops_the_purpose() {
    let first =
        "CREATE FUNCTION t.f(a int) RETURNS int AS $$ SELECT 1 WHERE p.purpose = 'discovery' $$;";
    let dropped =
        "CREATE OR REPLACE FUNCTION t.f(a int) RETURNS int AS $$ SELECT 1 WHERE p.id = 1 $$;";
    let kept = "CREATE OR REPLACE FUNCTION t.f(a int) RETURNS int AS $$ SELECT 1 WHERE p.purpose='discovery' $$;";
    let files = |last: &str| {
        vec![
            ("0001.sql".to_string(), first.to_string()),
            ("0002.sql".to_string(), last.to_string()),
        ]
    };
    assert_eq!(lost_purposes(&files(dropped)).len(), 1);
    assert!(
        lost_purposes(&files(kept)).is_empty(),
        "controle: a cláusula mantida passa"
    );
}

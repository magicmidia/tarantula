//! 07-T15: `tarantula search` em processo contra o SERVER falso: o que vai na consulta (texto codificado, tipo,
//! organização), que a organização do `-o` vale quando `--organization-id` não veio, que o texto é obrigatório e que a
//! CLI não filtra nem decide nada (devolve o que o SERVER devolveu, e `--all` segue o cursor).

#[path = "../../api-client/tests/support/mod.rs"]
mod support;
mod support_io;

use serde_json::Value;
use support::{Answer, Fake, Plan, TOKEN};
use support_io::{ORG, TestIo, cli, token_file};

const ROW: &str = r#"{"type":"asset","id":"a1","title":"core-1","subtitle":"10.0.0.1","status":"planned","organization_id":"00000000-0000-0000-0000-000000000001","organization_name":"Matriz"}"#;

async fn run(url: &str, dir: &std::path::Path, extra: &[&str]) -> (i32, TestIo) {
    let token = token_file(dir, TOKEN);
    let mut io = TestIo::plain();
    let mut args = vec!["search", "--server", url, "--token-file", &token];
    args.extend_from_slice(extra);
    let code = cli(&mut io, dir, &args).await;
    (code, io)
}

#[tokio::test]
async fn the_text_travels_encoded_with_the_type_and_the_organization_and_the_answer_is_not_touched()
{
    let dir = support_io::private_dir();
    let fake = Fake::start(|_| {
        Plan::Answer(Answer::json(
            200,
            &format!(r#"{{"data":[{ROW}],"next_cursor":null}}"#),
        ))
    })
    .await;
    // `-o` (a global flag) is the organization of the search when `--organization-id` is absent.
    let (code, io) = run(
        &fake.url(),
        dir.path(),
        &[
            "--q", "50% core", "--type", "asset", "-o", ORG, "--output", "json",
        ],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);
    let seen = fake.requests();
    assert_eq!(
        seen.len(),
        1,
        "one call: the organization id needs no lookup"
    );
    assert!(
        seen[0].target.starts_with("/api/v1/search?"),
        "{}",
        seen[0].target
    );
    assert_eq!(seen[0].query("q").as_deref(), Some("50%25%20core"));
    assert_eq!(seen[0].query("type").as_deref(), Some("asset"));
    assert_eq!(seen[0].query("organization_id").as_deref(), Some(ORG));
    let out: Value = serde_json::from_str(io.out.trim()).expect("json");
    assert_eq!(out["data"][0]["title"], "core-1", "{out}");

    // The explicit flag wins over `-o`; and without either the search carries no organization (the installation).
    let (code, _) = run(
        &fake.url(),
        dir.path(),
        &["--q", "core", "--organization-id", "other-org", "-o", ORG],
    )
    .await;
    assert_eq!(code, 0);
    assert_eq!(
        fake.requests()[1].query("organization_id").as_deref(),
        Some("other-org")
    );
    let (code, _) = run(&fake.url(), dir.path(), &["--q", "core"]).await;
    assert_eq!(code, 0);
    assert_eq!(fake.requests()[2].query("organization_id"), None);
}

#[tokio::test]
async fn without_the_text_nothing_is_sent_and_all_follows_the_cursor() {
    let dir = support_io::private_dir();
    let fake = Fake::start(|n| {
        Plan::Answer(Answer::json(
            200,
            &if n == 0 {
                format!(r#"{{"data":[{ROW}],"next_cursor":"c1"}}"#)
            } else {
                format!(
                    r#"{{"data":[{}],"next_cursor":null}}"#,
                    ROW.replace("a1", "a2")
                )
            },
        ))
    })
    .await;
    let (code, io) = run(&fake.url(), dir.path(), &[]).await;
    assert_eq!(code, 2, "falta --q é erro de uso: {}", io.err);
    assert!(fake.requests().is_empty(), "nada foi enviado");

    let (code, io) = run(
        &fake.url(),
        dir.path(),
        &["--q", "core", "--all", "--output", "json"],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);
    let seen = fake.requests();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].query("cursor").as_deref(), Some("c1"));
    let out: Value = serde_json::from_str(io.out.trim()).expect("json");
    assert_eq!(out["data"].as_array().map(Vec::len), Some(2), "{out}");
}

//! A CLI contra o SERVER REAL: o `router()` do SERVER num soquete de loopback, um PostgreSQL descartavel
//! (`TARANTULA_TEST_REQUIRE_DB=1`) e a CLI em processo. Sem mock do SERVER. O harness e o do proprio SERVER
//! (`tests/common`, `tests/org_fixture`), incluido por caminho, como em `api-client/tests/live.rs`.

#[path = "../../../tests/common/mod.rs"]
mod common;
#[path = "../../../tests/org_fixture/mod.rs"]
mod org_fixture;
mod support_io;

use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
};

use org_fixture::{Env, Person};
use serde_json::Value;
use support_io::{TestIo, cli, token_file};
use tarantula_api_client::{
    Client, Config, Secret,
    models::{ServiceAccountInput, ServiceAccountInputRole, ServiceTokenIssue},
};
use tarantula_cli::store::{self, StoreKind};

static SLOTS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();

struct Scene {
    _slot: tokio::sync::OwnedSemaphorePermit,
    env: Env,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    org: String,
    admin: Person,
    dir: tempfile::TempDir,
}

async fn scene() -> Option<Scene> {
    let slot = SLOTS
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(3)))
        .clone()
        .acquire_owned()
        .await
        .expect("slot");
    let mut env = Env::new().await?;
    env.app = common::app_with_state(env.db.runtime.clone(), |state| state);
    let org = env.org("cli").await;
    let admin = env
        .person("cli-admin", Some((&org, "organization_administrator")))
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("address");
    let app = env.app.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    Some(Scene {
        _slot: slot,
        env,
        addr,
        server,
        org,
        admin,
        dir: tempfile::tempdir().unwrap(),
    })
}

impl Scene {
    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// `tarantula <args> --server URL --token-file F -o ORG`, sem TTY.
    async fn run(&self, who: &Person, args: &[&str]) -> (i32, TestIo) {
        let file = token_file(self.dir.path(), &who.token);
        let url = self.url();
        let mut line: Vec<&str> = args.to_vec();
        line.extend(["--server", &url, "--token-file", &file, "-o", &self.org]);
        let mut io = TestIo::plain();
        let code = cli(&mut io, self.dir.path(), &line).await;
        (code, io)
    }
}

fn json(io: &TestIo) -> Value {
    serde_json::from_str(&io.out)
        .unwrap_or_else(|_| panic!("stdout nao e JSON: {:?} / {:?}", io.out, io.err))
}

fn error(io: &TestIo) -> Value {
    serde_json::from_str(io.err.trim())
        .unwrap_or_else(|_| panic!("stderr nao e JSON: {:?}", io.err))
}

#[tokio::test]
async fn login_stores_only_the_session_whoami_uses_it_and_logout_kills_it_on_the_server() {
    let Some(scene) = scene().await else { return };
    let dir = scene.dir.path();
    let url = scene.url();
    let mut io = TestIo::plain();
    assert_eq!(
        cli(&mut io, dir, &["profile", "add", "lab", "--server", &url]).await,
        0,
        "{}",
        io.err
    );
    // Senha e TOTP so por prompt mascarado (secrets), o login pelo flag nao-secreto.
    let totp = common::totp_code(&scene.admin.username, common::now());
    let mut io = TestIo::tty(&[], &[common::PASSWORD, &totp]);
    let code = cli(
        &mut io,
        dir,
        &[
            "login",
            "--profile",
            "lab",
            "--username",
            &scene.admin.username,
            "--output",
            "json",
        ],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);
    assert_eq!(
        io.prompts,
        ["Senha", "Código TOTP"],
        "so a senha e o TOTP sao perguntados"
    );
    let out = json(&io);
    assert_eq!(out["data"]["profile"], "lab");
    assert!(
        !io.out.contains(common::PASSWORD)
            && !io.err.contains(common::PASSWORD)
            && !io.out.contains(&totp)
    );
    // Guardou so o token da sessao, para a origem do SERVER.
    let kind = StoreKind::platform_default();
    let stored = store::load_credential(dir, "lab", kind)
        .unwrap()
        .expect("credencial guardada");
    assert_eq!(stored.kind, "session");
    assert_eq!(stored.origin, url);
    let token = stored.credential.expose().to_owned();
    #[cfg(windows)]
    {
        let blob = std::fs::read(store::credential_path(dir, "lab", kind)).unwrap();
        assert!(
            !blob.windows(token.len()).any(|w| w == token.as_bytes()),
            "token em claro no arquivo"
        );
    }
    // `whoami` e `sites list` usam a credencial guardada, sem TTY e sem pergunta.
    let mut io = TestIo::plain();
    let code = cli(&mut io, dir, &["whoami", "--profile", "lab"]).await;
    assert_eq!(code, 0, "{}", io.err);
    let who = json(&io);
    assert_eq!(who["schema"], "tarantula.cli.whoami/v1");
    assert_eq!(
        (who["kind"].clone(), who["data"]["username"].clone()),
        ("session".into(), scene.admin.username.clone().into())
    );
    assert!(!io.asked);
    let mut io = TestIo::plain();
    assert_eq!(
        cli(
            &mut io,
            dir,
            &["sites", "list", "--profile", "lab", "-o", &scene.org]
        )
        .await,
        0,
        "{}",
        io.err
    );
    // Um TOTP errado: 401 -> codigo 4, e a credencial guardada nao muda.
    let mut io = TestIo::tty(&[], &[common::PASSWORD, "000000"]);
    let code = cli(
        &mut io,
        dir,
        &[
            "login",
            "--profile",
            "lab",
            "--username",
            &scene.admin.username,
            "--output",
            "json",
        ],
    )
    .await;
    assert_eq!(code, 4, "{}", io.err);
    assert_eq!(
        store::load_credential(dir, "lab", kind)
            .unwrap()
            .unwrap()
            .credential
            .expose(),
        token
    );
    // `logout`: apaga localmente E encerra no SERVER (o token antigo passa a dar 401).
    let mut io = TestIo::plain();
    assert_eq!(
        cli(&mut io, dir, &["logout", "--profile", "lab"]).await,
        0,
        "{}",
        io.err
    );
    assert!(store::load_credential(dir, "lab", kind).unwrap().is_none());
    let mut io = TestIo::plain();
    assert_eq!(cli(&mut io, dir, &["whoami", "--profile", "lab"]).await, 4);
    let old = token_file(dir, &token);
    let mut io = TestIo::plain();
    let code = cli(
        &mut io,
        dir,
        &["whoami", "--server", &url, "--token-file", &old],
    )
    .await;
    assert_eq!(
        code, 4,
        "o SERVER tem de recusar a sessao encerrada: {}",
        io.err
    );
    assert_eq!(error(&io)["status"], 401);
}

#[tokio::test]
async fn the_real_servers_refusals_map_to_the_contract_exit_codes() {
    let Some(scene) = scene().await else { return };
    let reader = scene
        .env
        .person("cli-reader", Some((&scene.org, "reader")))
        .await;
    // 0: o administrador cria e le.
    let (code, io) = scene
        .run(&scene.admin, &["sites", "create", "--set", "name=Matriz"])
        .await;
    assert_eq!(code, 0, "{}", io.err);
    let site = json(&io)["data"].clone();
    let id = site["id"].as_str().unwrap().to_owned();
    // 403: o leitor nao cria (controle: o mesmo comando como administrador acabou de passar).
    let (code, io) = scene
        .run(&reader, &["sites", "create", "--set", "name=Filial"])
        .await;
    assert_eq!(
        (code, error(&io)["status"].clone()),
        (5, 403.into()),
        "{}",
        io.err
    );
    // 404: ativo/site que nao existe; e o de OUTRA organizacao e igualmente 404 (IDOR).
    let (code, _) = scene
        .run(
            &scene.admin,
            &["sites", "get", "00000000-0000-0000-0000-0000000000aa"],
        )
        .await;
    assert_eq!(code, 6);
    // 409: o mesmo nome (sem chave igual) conflita.
    let (code, io) = scene
        .run(&scene.admin, &["sites", "create", "--set", "name=Matriz"])
        .await;
    assert_eq!(
        (code, error(&io)["code"].clone()),
        (7, "site_name_exists".into()),
        "{}",
        io.err
    );
    // 401: token que nao existe.
    let nobody = Person {
        id: String::new(),
        username: String::new(),
        token: "0".repeat(64),
    };
    let (code, io) = scene.run(&nobody, &["sites", "list"]).await;
    assert_eq!(
        (code, error(&io)["status"].clone()),
        (4, 401.into()),
        "{}",
        io.err
    );
    // 400: corpo recusado pelo SERVER (cidr invalido) -> 3 (422/400).
    let (code, io) = scene
        .run(
            &scene.admin,
            &[
                "sites",
                "create",
                "--set",
                "name=Ruim",
                "--set",
                "cidrs=[\"nao-e-cidr\"]",
            ],
        )
        .await;
    assert_eq!(code, 3, "{}", io.err);
    // 412: revisao antiga. Atualiza com a revisao certa (passa), depois com a ANTIGA (7, e nada muda).
    let (code, io) = scene.run(&scene.admin, &["sites", "get", &id]).await;
    assert_eq!(code, 0);
    let etag = json(&io)["etag"].as_str().unwrap().to_owned();
    let (code, io) = scene
        .run(
            &scene.admin,
            &[
                "sites",
                "update",
                &id,
                "--set",
                "name=Matriz 2",
                "--if-match",
                &etag,
            ],
        )
        .await;
    assert_eq!(code, 0, "{}", io.err);
    let (code, io) = scene
        .run(
            &scene.admin,
            &[
                "sites",
                "update",
                &id,
                "--set",
                "name=Perdido",
                "--if-match",
                &etag,
            ],
        )
        .await;
    assert_eq!(
        (code, error(&io)["status"].clone()),
        (7, 412.into()),
        "{}",
        io.err
    );
    let (_, io) = scene.run(&scene.admin, &["sites", "get", &id]).await;
    assert_eq!(
        json(&io)["data"]["name"],
        "Matriz 2",
        "a atualizacao de revisao antiga nao pode alterar nada"
    );
    // 9: SERVER parado.
    scene.server.abort();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let (code, io) = scene.run(&scene.admin, &["sites", "list"]).await;
    assert_eq!(
        (code, error(&io)["code"].clone()),
        (9, "unavailable".into()),
        "{}",
        io.err
    );
}

#[tokio::test]
async fn the_same_idempotency_key_is_one_effect_and_a_list_walks_every_page() {
    let Some(scene) = scene().await else { return };
    let key = format!("cli-{}", common::random_hex());
    for _ in 0..2 {
        let (code, io) = scene
            .run(
                &scene.admin,
                &[
                    "sites",
                    "create",
                    "--set",
                    "name=Uma vez",
                    "--idempotency-key",
                    &key,
                ],
            )
            .await;
        assert_eq!(code, 0, "{}", io.err);
    }
    let (_, io) = scene.run(&scene.admin, &["sites", "list", "--all"]).await;
    assert_eq!(
        json(&io)["data"].as_array().unwrap().len(),
        1,
        "duas chamadas, uma chave, um efeito"
    );
    // A mesma chave com OUTRO corpo: conflito (7), nada novo.
    let (code, _) = scene
        .run(
            &scene.admin,
            &[
                "sites",
                "create",
                "--set",
                "name=Outro corpo",
                "--idempotency-key",
                &key,
            ],
        )
        .await;
    assert_eq!(code, 7);
    for n in 1..=4 {
        let name = format!("name=S{n}");
        let (code, io) = scene
            .run(&scene.admin, &["sites", "create", "--set", &name])
            .await;
        assert_eq!(code, 0, "{}", io.err);
    }
    // 5 itens com paginas de 2: tres paginas, sem repetir nem pular.
    let (code, io) = scene
        .run(&scene.admin, &["sites", "list", "--all", "--limit", "2"])
        .await;
    assert_eq!(code, 0, "{}", io.err);
    let out = json(&io);
    let mut names: Vec<&str> = out["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["S1", "S2", "S3", "S4", "Uma vez"]);
    // `--max-items 3`: truncado, 13, e a lista diz que truncou.
    let (code, io) = scene
        .run(
            &scene.admin,
            &["sites", "list", "--all", "--limit", "2", "--max-items", "3"],
        )
        .await;
    assert_eq!(code, 13, "{}", io.err);
    assert_eq!(
        (
            json(&io)["truncated"].clone(),
            json(&io)["data"].as_array().unwrap().len()
        ),
        (true.into(), 3)
    );
}

#[tokio::test]
async fn a_service_token_is_a_credential_for_the_cli_and_whoami_says_so() {
    let Some(scene) = scene().await else { return };
    let admin = Client::new(
        Config::new(&scene.url())
            .unwrap()
            .credential(Secret::new(scene.admin.token.clone()), None)
            .unwrap(),
    )
    .unwrap();
    let account = admin
        .create_service_account(
            &scene.org,
            &ServiceAccountInput {
                name: "ci".into(),
                description: None,
                role: ServiceAccountInputRole::Reader,
                scopes: vec!["site.read".into()],
            },
        )
        .await
        .expect("conta");
    let mut tx = scene.env.owner().await;
    sqlx::query("UPDATE tarantula.users SET last_totp_step=0 WHERE id=$1")
        .bind(&scene.admin.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let issued = admin
        .issue_service_account_token(
            &scene.org,
            &account.value.id,
            &ServiceTokenIssue {
                label: None,
                expires_in_seconds: None,
                totp_code: Secret::new(common::totp_code(&scene.admin.username, common::now())),
            },
        )
        .await
        .expect("token");
    let token = issued.token.expect("valor uma vez").expose().to_owned();
    let dir = scene.dir.path();
    let file = token_file(dir, &token);
    let url = scene.url();
    // Sem TTY, com o token: roda; `whoami` mostra que e um token de servico.
    let mut io = TestIo::plain();
    let code = cli(
        &mut io,
        dir,
        &["whoami", "--server", &url, "--token-file", &file],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);
    let who = json(&io);
    assert_eq!(
        (
            who["kind"].clone(),
            who["data"]["service_account_id"].clone()
        ),
        ("service_token".into(), account.value.id.clone().into())
    );
    let mut io = TestIo::plain();
    assert_eq!(
        cli(
            &mut io,
            dir,
            &[
                "sites",
                "list",
                "--server",
                &url,
                "--token-file",
                &file,
                "-o",
                &scene.org
            ]
        )
        .await,
        0,
        "{}",
        io.err
    );
    // O token (leitor, so `site.read`) nao cria site: 403 -> 5.
    let mut io = TestIo::plain();
    let code = cli(
        &mut io,
        dir,
        &[
            "sites",
            "create",
            "--set",
            "name=Nao",
            "--server",
            &url,
            "--token-file",
            &file,
            "-o",
            &scene.org,
        ],
    )
    .await;
    assert_eq!(code, 5, "{}", io.err);
    // `token store` guarda o token de servico no armazenamento protegido e o uso dispensa o arquivo.
    let mut io = TestIo::plain();
    assert_eq!(
        cli(
            &mut io,
            dir,
            &["profile", "add", "ci", "--server", &url, "-o", &scene.org]
        )
        .await,
        0
    );
    let mut io = TestIo::plain().with_stdin(format!("{token}\n").as_bytes());
    assert_eq!(
        cli(
            &mut io,
            dir,
            &["token", "store", "--profile", "ci", "--token-stdin"]
        )
        .await,
        0,
        "{}",
        io.err
    );
    let mut io = TestIo::plain();
    assert_eq!(
        cli(&mut io, dir, &["sites", "list", "--profile", "ci"]).await,
        0,
        "{}",
        io.err
    );
}

/// O segredo TOTP novo que a CLI mostrou em stderr (`base32: XXXX`) vira o codigo que o autenticador daria em `at`.
fn code_from_shown_secret(err: &str, at: u64) -> String {
    let b32 = err
        .lines()
        .find_map(|l| l.trim().strip_prefix("base32:"))
        .expect("a CLI nao mostrou o segredo")
        .trim()
        .to_owned();
    let secret = totp_rs::Secret::try_from_base32(&b32).expect("base32 valido");
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.as_bytes().to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name("carol".to_owned())
        .build()
        .expect("totp")
        .generate(at)
        .to_string()
}

fn totp_for_new_secret(label: &str, err: &str) -> Option<String> {
    label
        .contains("segredo novo")
        .then(|| code_from_shown_secret(err, common::now()))
}

#[tokio::test]
async fn a_new_users_totp_secret_is_generated_here_shown_once_and_registered_and_a_password_change_revokes_sessions()
 {
    let Some(scene) = scene().await else { return };
    let global = scene.env.global_person("cli-global").await;
    let dir = scene.dir.path();
    let url = scene.url();
    let file = token_file(dir, &global.token);
    let pw = "carol correct horse battery staple";
    let mut io = TestIo::tty(&[], &[pw, pw]);
    io.hook = Some(totp_for_new_secret);
    let code = cli(
        &mut io,
        dir,
        &[
            "users",
            "create",
            "--set",
            "username=carol",
            "--set",
            "display_name=Carol",
            "--server",
            &url,
            "--token-file",
            &file,
            "--output",
            "json",
        ],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);
    let shown = io
        .err
        .lines()
        .find_map(|l| l.trim().strip_prefix("base32:"))
        .expect("segredo mostrado")
        .trim()
        .to_owned();
    assert!(
        io.err.contains("otpauth://totp/Tarantula:carol?secret="),
        "{}",
        io.err
    );
    assert!(
        !io.out.contains(&shown) && !io.out.contains(pw),
        "o segredo e a senha nunca vao a saida JSON"
    );
    assert_eq!(json(&io)["data"]["username"], "carol");
    // O segredo mostrado e o que o SERVER registrou: o login de carol com o codigo dele passa. (A marca anti-replay do
    // SERVER impede reutilizar um passo de 30 s; o teste a recua para usar o codigo de "agora" de cada passo.)
    let carol = json(&io)["data"]["id"].as_str().expect("id").to_owned();
    let reset = || async {
        let mut tx = scene.env.owner().await;
        sqlx::query("UPDATE tarantula.users SET last_totp_step=0 WHERE id=$1")
            .bind(&carol)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    };
    let login = |password: &str, code: String| {
        let (url, dir, password) = (url.clone(), dir.to_path_buf(), password.to_owned());
        async move {
            let mut io = TestIo::tty(&[], &[&password, &code]);
            let code = cli(
                &mut io,
                &dir,
                &[
                    "login",
                    "--profile",
                    "carol",
                    "--server",
                    &url,
                    "--username",
                    "carol",
                    "--output",
                    "json",
                ],
            )
            .await;
            (code, io)
        }
    };
    reset().await;
    let (code, io2) = login(pw, code_from_shown_secret(&io.err, common::now())).await;
    assert_eq!(code, 0, "{}", io2.err);
    // Troca de senha (TTY: atual, nova duas vezes, TOTP): o SERVER encerra TODAS as sessoes, inclusive a desta CLI.
    let newpw = "another correct horse battery staple";
    reset().await;
    let mut change = TestIo::tty(
        &[],
        &[
            pw,
            newpw,
            newpw,
            &code_from_shown_secret(&io.err, common::now()),
        ],
    );
    let code = cli(
        &mut change,
        dir,
        &["account", "password", "change", "--profile", "carol"],
    )
    .await;
    assert_eq!(code, 0, "{}", change.err);
    let mut who = TestIo::plain();
    assert_eq!(
        cli(&mut who, dir, &["whoami", "--profile", "carol"]).await,
        4,
        "a sessao antiga morreu com a troca de senha"
    );
    // A senha antiga nao serve mais (4); a nova serve.
    reset().await;
    let (code, _) = login(pw, code_from_shown_secret(&io.err, common::now())).await;
    assert_eq!(code, 4);
    reset().await;
    let (code, io3) = login(newpw, code_from_shown_secret(&io.err, common::now())).await;
    assert_eq!(code, 0, "{}", io3.err);
}

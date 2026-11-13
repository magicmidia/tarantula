//! 06-T8, DEC-033: a administracao continua sem a WEB, com o BINARIO `tarantula` (o executavel compilado, como
//! processo) contra o SERVER REAL em loopback e um PostgreSQL descartavel (`TARANTULA_TEST_REQUIRE_DB=1`). Nao existe
//! processo PHP nem porta da WEB: a "WEB retomada" e uma SEGUNDA sessao da mesma conta, sobre OUTRO roteador no mesmo
//! banco, lendo por HTTP como a WEB leria. A autenticacao e o token de sessao por `--token-file` (sem TTY); o que exige
//! TTY (`users create`, `changes confirm`, `tokens issue`) roda em processo em `live.rs` e, no pty, em Linux (impedido
//! no Windows: 06-T8, "Dividas"). O mesmo cenario por HTTP, domínio a dominio, esta em
//! `tests/administration_without_web.rs` do SERVER.

#[path = "../../../tests/common/mod.rs"]
mod common;
#[path = "../../../tests/org_fixture/mod.rs"]
mod org_fixture;
#[path = "../../api-client/tests/support/mod.rs"]
mod support;

use std::{
    io::Write,
    net::SocketAddr,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use axum::{Router, http::HeaderMap};
use org_fixture::{Env, Person, call_on};
use serde_json::{Value, json};
use support::{Fake, Plan};
use tarantula_server::artifact_store::{ArtifactBackend, LocalBackend};

/// O que um processo da CLI deixou: codigo, saidas, a linha de comando que ele tinha e o que um observador viu dela.
struct Out {
    code: i32,
    out: String,
    err: String,
    samples: Vec<String>,
}

impl Out {
    /// O envelope de sucesso (`tarantula.cli.result/v1` ou `accepted/v1`).
    fn json(&self) -> Value {
        serde_json::from_str(&self.out)
            .unwrap_or_else(|_| panic!("stdout nao e JSON: {:?} / {:?}", self.out, self.err))
    }

    fn data(&self) -> Value {
        self.json()["data"].clone()
    }

    fn etag(&self) -> Option<String> {
        self.json()["etag"].as_str().map(str::to_owned)
    }

    /// Sucesso: codigo 0 e stdout e JSON com o `schema` esperado (uma lista tambem vale como "resultado").
    fn ok(self, schema: &str) -> Self {
        assert_eq!(self.code, 0, "{}", self.err);
        let got = self.json()["schema"].clone();
        assert!(
            got == schema
                || (schema == "tarantula.cli.result/v1" && got == "tarantula.cli.list/v1"),
            "{got} / {}",
            self.out
        );
        self
    }

    /// Falha: o codigo pedido, stdout VAZIO e o erro em JSON de uma linha em stderr (regra 8).
    fn fail(&self, code: i32) -> Value {
        assert_eq!(self.code, code, "{} / {}", self.out, self.err);
        assert!(
            self.out.is_empty(),
            "stdout de erro nao e vazio: {:?}",
            self.out
        );
        let error: Value = serde_json::from_str(self.err.trim())
            .unwrap_or_else(|_| panic!("stderr nao e JSON: {:?}", self.err));
        assert_eq!(error["schema"], "tarantula.cli.error/v1");
        assert_eq!(error["exit_code"], code);
        error
    }
}

/// A linha de comando de um processo, como o sistema operacional a mostra a qualquer outro processo do usuario
/// (`/proc/<pid>/cmdline` em Linux; `Win32_Process.CommandLine` em Windows).
fn command_line(pid: u32) -> String {
    #[cfg(unix)]
    {
        let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        String::from_utf8_lossy(&bytes).replace('\0', " ")
    }
    #[cfg(windows)]
    {
        let script =
            format!("(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine");
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .expect("powershell");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

/// Um processo auxiliar com o segredo COMO ARGUMENTO: o observador TEM de acha-lo (controle positivo).
fn spawn_with_secret_in_argv(secret: &str) -> std::process::Child {
    #[cfg(unix)]
    let mut command = {
        let mut c = Command::new("sh");
        c.args(["-c", "sleep 8; exit 0", "tarantula-aux", secret]);
        c
    };
    #[cfg(windows)]
    let mut command = {
        let mut c = Command::new("cmd");
        c.args([
            "/C",
            "ping",
            "-n",
            "9",
            "127.0.0.1",
            ">nul",
            "&",
            "rem",
            secret,
        ]);
        c
    };
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("aux")
}

/// Roda o binario ate o fim, SEM bloquear o SERVER do teste (que roda no mesmo runtime). Com `poll`, um observador
/// le a linha de comando do processo (a cada 10 ms em Unix; em Windows cada leitura custa uma consulta ao WMI).
fn spawn(args: Vec<String>, dir: PathBuf, stdin: Option<String>, poll: bool) -> Out {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tarantula"))
        .args(&args)
        .env("TARANTULA_CONFIG_DIR", &dir)
        .env_remove("TARANTULA_PROFILE")
        .env_remove("TARANTULA_SERVER")
        .env_remove("TARANTULA_TOKEN_FILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let pid = child.id();
    let samples = Arc::new(Mutex::new(Vec::new()));
    let done = Arc::new(AtomicBool::new(false));
    let observer = poll.then(|| {
        let (samples, done) = (samples.clone(), done.clone());
        thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                let line = command_line(pid);
                if !line.trim().is_empty() {
                    samples.lock().unwrap().push(line);
                }
                thread::sleep(Duration::from_millis(10));
            }
        })
    });
    let mut pipe = child.stdin.take().expect("stdin");
    if let Some(text) = stdin {
        let _ = pipe.write_all(text.as_bytes());
    }
    drop(pipe);
    let output = child.wait_with_output().expect("wait");
    done.store(true, Ordering::SeqCst);
    if let Some(observer) = observer {
        observer.join().unwrap();
    }
    let samples = samples.lock().unwrap().clone();
    Out {
        code: output.status.code().expect("codigo de saida"),
        out: String::from_utf8_lossy(&output.stdout).into_owned(),
        err: String::from_utf8_lossy(&output.stderr).into_owned(),
        samples,
    }
}

struct Scene {
    env: Env,
    /// Outro roteador (outro "processo") sobre o mesmo banco: o que a WEB retomada usaria.
    web: Router,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    org: String,
    other_org: String,
    admin: Person,
    other_admin: Person,
    global: Person,
    dir: tempfile::TempDir,
    _artifacts: tempfile::TempDir,
    /// Tudo que cada processo imprimiu e a linha de comando que ele tinha: a varredura de segredo le isto.
    log: Mutex<Vec<String>>,
    /// So o que cada processo IMPRIMIU (stdout e stderr), sem a linha de comando: a varredura de resposta.
    outputs: Mutex<Vec<String>>,
    /// Quantas linhas de comando o observador leu no total (em Unix cada invocacao do cenario e observada).
    sampled: std::sync::atomic::AtomicUsize,
}

async fn scene() -> Option<Scene> {
    let mut env = Env::new().await?;
    let artifacts = tempfile::tempdir().unwrap();
    let backend: Arc<dyn ArtifactBackend> =
        Arc::new(LocalBackend::open(artifacts.path().join("artifacts"), &[0x5A; 32]).unwrap());
    env.app = common::app_with_state(env.db.runtime.clone(), |state| {
        state.with_artifact_backend(backend)
    });
    let org = env.org("nowebcli-a").await;
    let other_org = env.org("nowebcli-b").await;
    let admin = env
        .person("nowebcli-admin", Some((&org, "organization_administrator")))
        .await;
    let other_admin = env
        .person(
            "nowebcli-b-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    let global = env.global_person("nowebcli-global").await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = env.app.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    let web = common::app(env.db.runtime.clone());
    Some(Scene {
        env,
        web,
        addr,
        server,
        org,
        other_org,
        admin,
        other_admin,
        global,
        dir: tempfile::tempdir().unwrap(),
        _artifacts: artifacts,
        log: Mutex::default(),
        outputs: Mutex::default(),
        sampled: Default::default(),
    })
}

impl Scene {
    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Um arquivo de token que a CLI aceita (0600 em Unix), um por token.
    fn token_file(&self, token: &str) -> String {
        let path = self.dir.path().join(format!("token-{}.txt", &token[..8]));
        std::fs::write(&path, format!("{token}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path.to_string_lossy().into_owned()
    }

    /// `tarantula <args> --server S --token-file F [-o ORG]`. `server`/`org` trocados quando o teste precisa.
    async fn raw(
        &self,
        token: &str,
        org: Option<&str>,
        server: Option<String>,
        stdin: Option<String>,
        poll: bool,
        args: &[&str],
    ) -> Out {
        let mut line: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        line.extend(["--server".into(), server.unwrap_or_else(|| self.url())]);
        line.extend(["--token-file".into(), self.token_file(token)]);
        if let Some(org) = org {
            line.extend(["-o".into(), org.to_owned()]);
        }
        let dir = self.dir.path().to_path_buf();
        let argv = line.join(" ");
        let out = tokio::task::spawn_blocking(move || spawn(line, dir, stdin, poll))
            .await
            .unwrap();
        self.sampled.fetch_add(out.samples.len(), Ordering::SeqCst);
        self.outputs
            .lock()
            .unwrap()
            .push(format!("{}\n{}", out.out, out.err));
        self.log.lock().unwrap().push(format!(
            "{argv}\n{}\n{}\n{}",
            out.out,
            out.err,
            out.samples.join("\n")
        ));
        out
    }

    /// Como `person` na organizacao A.
    async fn run(&self, who: &Person, args: &[&str]) -> Out {
        self.raw(
            &who.token,
            Some(&self.org.clone()),
            None,
            None,
            cfg!(unix),
            args,
        )
        .await
    }

    async fn run_in(&self, who: &Person, org: &str, args: &[&str]) -> Out {
        self.raw(&who.token, Some(org), None, None, cfg!(unix), args)
            .await
    }

    /// Uma leitura "da WEB": por HTTP, com a SEGUNDA sessao, sobre outro roteador.
    async fn web_get(&self, token: &str, path: &str) -> (u16, HeaderMap, Value) {
        let (status, headers, body) = call_on(
            &self.web,
            "GET",
            &format!("/api/v1{path}"),
            Some(token),
            &[],
            Value::Null,
        )
        .await;
        (status.as_u16(), headers, body)
    }

    /// Mutacao feita pela WEB (HTTP puro), para o cruzamento "a WEB altera, a CLI percebe".
    async fn web_call(
        &self,
        token: &str,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (u16, Value) {
        let (status, _, body) = call_on(
            &self.web,
            method,
            &format!("/api/v1{path}"),
            Some(token),
            headers,
            body,
        )
        .await;
        (status.as_u16(), body)
    }

    /// Algum processo IMPRIMIU (stdout/stderr) `needle`?
    fn sweep_outputs(&self, needle: &str) -> bool {
        self.outputs
            .lock()
            .unwrap()
            .iter()
            .any(|text| text.contains(needle))
    }

    fn sweep(&self, needle: &str) -> bool {
        self.log
            .lock()
            .unwrap()
            .iter()
            .any(|text| text.contains(needle))
    }

    /// Os arquivos que a CLI deixou no diretorio de configuracao alem dos arquivos de token do proprio teste.
    fn files_left_by_the_cli(&self) -> Vec<String> {
        let mut found: Vec<String> = std::fs::read_dir(self.dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| !name.starts_with("token-"))
            .collect();
        found.sort();
        found
    }
}

fn etag_of(headers: &HeaderMap) -> Option<String> {
    headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// As tabelas do schema cujas linhas, como texto, tem `needle` (o catalogo decide quais existem; `credential_secrets`
/// entra). `bytea` aparece como hex: segredo em claro numa coluna `bytea` NAO casa (a cifra em repouso e de
/// `credentials.rs`). Igual a do teste do SERVER: os dois pacotes de teste nao compartilham modulo.
async fn tables_holding(env: &Env, needle: &str) -> Vec<String> {
    let mut tx = env.owner().await;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables WHERE table_schema='tarantula' AND table_type='BASE TABLE' ORDER BY 1",
    )
    .fetch_all(&mut *tx)
    .await
    .expect("as tabelas do schema");
    assert!(tables.len() > 50, "o catalogo nao foi lido: {tables:?}");
    let mut found = Vec::new();
    for table in tables {
        let hit: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT coalesce(bool_or(position($1 in t::text) > 0), false) FROM tarantula.\"{table}\" t"
        )))
        .bind(needle)
        .fetch_one(&mut *tx)
        .await
        .unwrap_or_else(|error| panic!("varredura de {table}: {error}"));
        if hit {
            found.push(table);
        }
    }
    tx.commit().await.expect("commit da varredura");
    found
}

fn unique(label: &str) -> String {
    format!("{label}-{}", common::random_hex())
}

fn id_of(out: &Out) -> String {
    out.data()["id"]
        .as_str()
        .unwrap_or_else(|| panic!("sem id: {}", out.out))
        .to_owned()
}

/// A CLI mostra o recurso (`get`) e a WEB retomada o le: o mesmo `data` e a mesma `ETag`.
async fn same_as_web(scene: &Scene, token: &str, cli_get: &[&str], web_path: &str) -> Value {
    let by_cli = scene
        .run(&scene.admin, cli_get)
        .await
        .ok("tarantula.cli.result/v1");
    let (status, headers, body) = scene
        .web_get(token, &format!("/organizations/{}{web_path}", scene.org))
        .await;
    assert_eq!(status, 200, "{web_path}: {body}");
    let shown = by_cli.json();
    let seen = if shown["schema"] == "tarantula.cli.list/v1" {
        json!({"data": shown["data"], "next_cursor": shown["next_cursor"]})
    } else {
        shown["data"].clone()
    };
    // Igualdade exata, com os `null` e os membros que o modelo tipado nao conhece: `data` e o corpo do SERVER (regra 8).
    assert_eq!(seen, body, "{web_path}: a WEB leu outro registro");
    assert_eq!(by_cli.etag(), etag_of(&headers), "{web_path}: outra ETag");
    body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_binary_administers_each_domain_and_a_resumed_web_reads_the_same_records() {
    let Some(s) = scene().await else { return };
    let web = s.env.session(&s.admin.id).await;
    let planted = format!("S3cr3t-{}", common::random_hex());
    // Um marcador num campo que a API DEVOLVE (o nome da credencial): as varreduras abaixo tem de ACHA-LO na resposta
    // impressa pelo binario e na tabela, ou uma varredura que nao acha nada nao prova nada sobre o segredo.
    let marker = format!("Marc-{}", common::random_hex());
    let mut domains: Vec<&str> = Vec::new();

    // Sites e credenciais (o segredo entra por stdin, uma vez, e nunca volta).
    let site = id_of(
        &s.run(
            &s.admin,
            &[
                "sites",
                "create",
                "--set",
                "name=Matriz",
                "--set",
                r#"cidrs=["10.0.0.0/8"]"#,
            ],
        )
        .await
        .ok("tarantula.cli.result/v1"),
    );
    assert_eq!(
        same_as_web(
            &s,
            &web,
            &["sites", "get", &site],
            &format!("/sites/{site}")
        )
        .await["name"],
        "Matriz"
    );
    domains.push("sites");
    let secret_json = format!(r#"{{"password":"{planted}"}}"#);
    let credential = id_of(
        &s.raw(
            &s.admin.token,
            Some(&s.org),
            None,
            Some(secret_json),
            false,
            &[
                "credentials",
                "create",
                "--set",
                &format!("name={marker}"),
                "--set",
                "type=ssh_password",
                "--set",
                "username=admin",
                "--secret-stdin",
            ],
        )
        .await
        .ok("tarantula.cli.result/v1"),
    );
    let read = same_as_web(
        &s,
        &web,
        &["credentials", "get", &credential],
        &format!("/credentials/{credential}"),
    )
    .await;
    assert_eq!(read["name"], marker);
    // Controle positivo REAL: o marcador volta na resposta que o binario imprimiu (nao so na linha de comando).
    assert!(
        s.sweep_outputs(&marker),
        "a varredura das saidas tem de achar o nome que o SERVER devolveu"
    );
    domains.push("credentials");

    // Vinculo e concessao a um operador (administrador nao concede a si).
    let guest = s.env.person("guest", None).await;
    s.run(
        &s.admin,
        &[
            "members",
            "add",
            "--set",
            &format!("username={}", guest.username),
            "--set",
            "role=reader",
        ],
    )
    .await
    .ok("tarantula.cli.result/v1");
    let members = same_as_web(&s, &web, &["members", "list"], "/memberships").await;
    assert!(members.to_string().contains(&guest.id));
    domains.push("members");
    let operator = s
        .env
        .person("nowebcli-op", Some((&s.org, "operator")))
        .await;
    let grant = id_of(
        &s.run(
            &s.admin,
            &[
                "operator-grants",
                "create",
                "--set",
                &format!("user_id={}", operator.id),
                "--set",
                "capability=collection.run",
                "--set",
                r#"scope={"kind":"organization"}"#,
                "--set",
                &format!("valid_until_unix_seconds={}", common::now() + 3600),
                "--set",
                "reason=amostra da trilha CLI3",
            ],
        )
        .await
        .ok("tarantula.cli.result/v1"),
    );
    same_as_web(
        &s,
        &web,
        &["operator-grants", "get", &grant],
        &format!("/operator-grants/{grant}"),
    )
    .await;
    domains.push("operator-grants");

    // Singletons: a CLI le a revisao, escreve com `If-Match`, os dois leem a revisao 2.
    for (group, get, set, path, body_args) in [
        (
            "retention",
            vec!["retention", "policy", "get"],
            vec!["retention", "policy", "set"],
            "/retention-policy",
            vec!["--set", "enabled=true", "--set", "max_age_days=90"],
        ),
        (
            "alert-settings",
            vec!["alert-settings", "get"],
            vec!["alert-settings", "set"],
            "/alert-settings",
            vec![
                "--set",
                r#"settings=[{"type":"agent_offline","enabled":true,"threshold":30}]"#,
            ],
        ),
        (
            "transport-policy",
            vec!["transport-policy", "get"],
            vec!["transport-policy", "set"],
            "/transport-policy",
            vec!["--set", "telnet_enabled=false"],
        ),
        (
            "topology",
            vec!["topology", "settings", "get"],
            vec!["topology", "settings", "set"],
            "/topology-settings",
            vec!["--set", "stale_after_seconds=86400"],
        ),
    ] {
        let current = s.run(&s.admin, &get).await.ok("tarantula.cli.result/v1");
        let etag = current.etag().expect("ETag da revisao 1");
        let mut line = set.clone();
        line.extend(["--if-match", &etag]);
        line.extend(body_args);
        s.run(&s.admin, &line).await.ok("tarantula.cli.result/v1");
        let read = same_as_web(&s, &web, &get, path).await;
        assert_eq!(read["revision"], 2, "{group}: {read}");
        domains.push(group);
    }

    // Notificacao, janela, politica (e a simulacao que fica "aceita"), conta de servico.
    let channel = id_of(
        &s.run(
            &s.admin,
            &[
                "notification-channels",
                "create",
                "--set",
                "schema=tarantula.channel/v1",
                "--set",
                "name=NOC",
                "--set",
                "kind=email",
                "--set",
                r#"email={"to":["noc@example.net"]}"#,
            ],
        )
        .await
        .ok("tarantula.cli.result/v1"),
    );
    same_as_web(
        &s,
        &web,
        &["notification-channels", "get", &channel],
        &format!("/notification-channels/{channel}"),
    )
    .await;
    domains.push("notification-channels");
    let window = id_of(
        &s.run(
            &s.admin,
            &[
                "change-windows",
                "create",
                "--set",
                "name=Madrugada",
                "--set",
                r#"scope={"kind":"all"}"#,
                "--set",
                "cron=0 2 * * *",
                "--set",
                "time_zone=UTC",
                "--set",
                "duration_minutes=60",
            ],
        )
        .await
        .ok("tarantula.cli.result/v1"),
    );
    same_as_web(
        &s,
        &web,
        &["change-windows", "get", &window],
        &format!("/change-windows/{window}"),
    )
    .await;
    domains.push("change-windows");
    let policy_file = s._artifacts.path().join("policy.json");
    std::fs::write(
        &policy_file,
        json!({
            "schema": "tarantula.policy/v1", "name": unique("Baseline"), "scope": {"tags_any": ["core"]},
            "mode": "alert", "frequency_seconds": 3600, "default_severity": "medium",
            "rules": [{"id": "ntp1", "title": "NTP", "kind": "lines_present", "lines": [{"text": "ntp server 192.0.2.1", "match": "exact"}]}]
        })
        .to_string(),
    )
    .unwrap();
    let policy = id_of(
        &s.run(
            &s.admin,
            &[
                "policies",
                "create",
                "--data-file",
                policy_file.to_str().unwrap(),
            ],
        )
        .await
        .ok("tarantula.cli.result/v1"),
    );
    same_as_web(
        &s,
        &web,
        &["policies", "get", &policy],
        &format!("/policies/{policy}"),
    )
    .await;
    domains.push("policies");
    let account = id_of(
        &s.run(
            &s.admin,
            &[
                "service-accounts",
                "create",
                "--set",
                "name=ci",
                "--set",
                "role=reader",
                "--set",
                r#"scopes=["site.read"]"#,
            ],
        )
        .await
        .ok("tarantula.cli.result/v1"),
    );
    same_as_web(
        &s,
        &web,
        &["service-accounts", "get", &account],
        &format!("/service-accounts/{account}"),
    )
    .await;
    domains.push("service-accounts");

    // Instalacao (global, sem organizacao): `instance set` como o administrador global.
    let global_web = s.env.session(&s.global.id).await;
    let instance = s
        .raw(
            &s.global.token,
            None,
            None,
            None,
            false,
            &["instance", "get"],
        )
        .await
        .ok("tarantula.cli.result/v1");
    s.raw(
        &s.global.token,
        None,
        None,
        None,
        false,
        &[
            "instance",
            "set",
            "--if-match",
            &instance.etag().unwrap(),
            "--set",
            "instance_name=Tarantula T8",
        ],
    )
    .await
    .ok("tarantula.cli.result/v1");
    let (status, headers, body) = s.web_get(&global_web, "/instance").await;
    let by_cli = s
        .raw(
            &s.global.token,
            None,
            None,
            None,
            false,
            &["instance", "get"],
        )
        .await
        .ok("tarantula.cli.result/v1");
    assert_eq!(
        (status, &body["instance_name"]),
        (200, &json!("Tarantula T8"))
    );
    assert_eq!((by_cli.data(), by_cli.etag()), (body, etag_of(&headers)));
    domains.push("instance");

    // Aceito nao e concluido: `policies simulate` sai 0 dizendo "aceito" (202, recibo); com `--wait` e sem ninguem
    // para processar, o tempo acaba e o codigo e 12; a simulacao nao esta concluida para a WEB retomada.
    // Sem TTY e sem `--yes` a CLI nao pergunta e nao envia: 11 (controle do `--yes` logo abaixo).
    s.run(
        &s.admin,
        &["policies", "simulate", &policy, "--set", "source=draft"],
    )
    .await
    .fail(11);
    let accepted = s
        .run(
            &s.admin,
            &[
                "policies",
                "simulate",
                &policy,
                "--set",
                "source=draft",
                "--yes",
            ],
        )
        .await
        .ok("tarantula.cli.accepted/v1");
    let accepted = accepted.json();
    assert_eq!(accepted["status"], 202);
    assert_ne!(accepted["final_state"], "completed", "{accepted}");
    let receipt = accepted["receipt"]["id"]
        .as_str()
        .expect("recibo")
        .to_owned();
    let (status, _, body) = s
        .web_get(
            &web,
            &format!(
                "/organizations/{}/policies/{policy}/simulations/{receipt}",
                s.org
            ),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_ne!(body["status"], "completed", "{body}");
    // Uma simulacao por politica (429 `simulation_busy` na segunda): outra politica para o `--wait`.
    s.run(
        &s.admin,
        &[
            "policies",
            "simulate",
            &policy,
            "--set",
            "source=draft",
            "--yes",
        ],
    )
    .await
    .fail(8);
    std::fs::write(
        &policy_file,
        json!({
            "schema": "tarantula.policy/v1", "name": unique("Outra"), "scope": {"tags_any": ["core"]},
            "mode": "alert", "frequency_seconds": 3600, "default_severity": "medium",
            "rules": [{"id": "ntp1", "title": "NTP", "kind": "lines_present", "lines": [{"text": "ntp server 192.0.2.1", "match": "exact"}]}]
        })
        .to_string(),
    )
    .unwrap();
    let second = id_of(
        &s.run(
            &s.admin,
            &[
                "policies",
                "create",
                "--data-file",
                policy_file.to_str().unwrap(),
            ],
        )
        .await
        .ok("tarantula.cli.result/v1"),
    );
    let waited = s
        .run(
            &s.admin,
            &[
                "policies",
                "simulate",
                &second,
                "--set",
                "source=draft",
                "--yes",
                "--wait",
                "--wait-timeout",
                "2",
            ],
        )
        .await;
    // 12: o tempo acabou antes do fim. O recibo e impresso (e o que foi aceito), com o estado em que parou, e o
    // estado NUNCA e "completed".
    assert_eq!(waited.code, 12, "{} / {}", waited.out, waited.err);
    let shown = waited.json();
    assert_eq!(shown["schema"], "tarantula.cli.accepted/v1");
    assert_ne!(shown["final_state"], "completed", "{shown}");

    // Operacao em equipamento exige grant de todos os papeis: o administrador sem grant leva 5 (e nada nasce);
    // o operador COM o grant que a CLI criou acima passa da autorizacao (o corpo e que e recusado: modelo
    // inexistente), a prova de que a recusa anterior era o grant. O 202 com recibo da coleta esta no teste do SERVER.
    let target = s.env.asset_with_ip(&s.org).await;
    let body_args = [
        "--set",
        &format!("model_sha256={}", "0".repeat(64)),
        "--set",
        &format!("asset_id={target}"),
    ];
    let mut line = vec!["collections", "create", "--yes"];
    line.extend(body_args);
    s.run(&s.admin, &line).await.fail(5);
    let by_operator = s.run(&operator, &line).await;
    let refused = by_operator.fail(3);
    assert_eq!(
        (refused["status"].as_u64(), refused["code"].as_str()),
        (Some(422), Some("model_not_found")),
        "passou da autorizacao e o corpo e que foi recusado: {refused}"
    );

    // A trilha de auditoria pela CLI mostra o que foi feito, com o ator certo e sem segredo.
    let audit = s
        .run(&s.admin, &["audit", "list", "--limit", "100"])
        .await
        .ok("tarantula.cli.result/v1");
    let text = audit.out.clone();
    assert!(
        audit.data().as_array().is_some_and(|a| a.len() >= 8),
        "{text}"
    );
    assert!(
        text.contains(&s.admin.id),
        "o ator da CLI nao esta na trilha: {text}"
    );
    domains.push("audit");

    // Nenhum segredo: nem em stdout/stderr/argv de nenhum processo, nem em arquivo da CLI, nem na trilha do banco.
    let trail: String = s
        .env
        .audit(&s.org)
        .await
        .iter()
        .map(|(a, d)| format!("{a} {d}"))
        .collect::<Vec<_>>()
        .join("\n");
    // O que NUNCA pode voltar: o segredo da credencial e as sessoes (um token na linha de comando ou numa saida).
    let sessions = [
        &s.admin.token,
        &s.other_admin.token,
        &s.global.token,
        &operator.token,
        &web,
    ];
    assert!(
        !s.sweep(&planted),
        "o segredo plantado apareceu numa saida ou linha de comando"
    );
    for token in sessions {
        assert!(
            !s.sweep(token),
            "uma sessao apareceu numa saida ou linha de comando"
        );
    }
    assert!(!trail.contains(&planted) && !text.contains(&planted));
    let tables = tables_holding(&s.env, &planted).await;
    assert!(
        tables.is_empty(),
        "o segredo plantado esta em {tables:?} (varredura de todas as tabelas do banco de teste)"
    );
    // Controles positivos REAIS (o que a API devolve ou grava e achado onde esta, pelas mesmas varreduras):
    // o nome da credencial esta na resposta impressa e na tabela; a trilha grava o id e a acao do que foi feito.
    assert!(
        s.sweep_outputs(&marker),
        "a varredura das saidas nao acha o nome"
    );
    let holding = tables_holding(&s.env, &marker).await;
    assert!(
        holding.iter().any(|t| t == "credential_profiles"),
        "a varredura das tabelas nao acha o nome onde ele esta: {holding:?}"
    );
    assert!(
        trail.contains(&credential) && text.contains("credential.created"),
        "a varredura da trilha nao acha o que ela registra"
    );
    // Controle positivo do observador de linha de comando, para um TOKEN de sessao (o do segredo esta no teste 7).
    let mut aux = spawn_with_secret_in_argv(&s.admin.token);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let seen = command_line(aux.id());
    let _ = aux.kill();
    let _ = aux.wait();
    assert!(
        seen.contains(&s.admin.token),
        "o observador tem de achar um token em argv: {seen:?}"
    );
    // Em Unix o observador leu a linha de comando de cada invocacao do cenario (a cada 10 ms): nenhuma tem segredo.
    assert!(
        !cfg!(unix) || s.sampled.load(Ordering::SeqCst) > 0,
        "o observador nao leu nenhuma linha de comando"
    );
    assert!(
        s.files_left_by_the_cli().is_empty(),
        "a CLI deixou arquivos: {:?}",
        s.files_left_by_the_cli()
    );

    // O manifesto: cada grupo da CLI e amostrado aqui, ou esta no teste HTTP do SERVER (que justifica o resto).
    let manifest: Value = serde_json::from_str(include_str!("../parity.json")).unwrap();
    let groups: std::collections::BTreeSet<&str> = manifest["operations"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|e| e["cli"].as_str())
        .filter_map(|w| w.split(' ').next())
        .collect();
    for domain in &domains {
        assert!(groups.contains(domain), "`{domain}` nao e um grupo da CLI");
    }
    assert!(
        domains.len() >= 14,
        "amostra menor que o esperado: {domains:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_access_that_ends_stops_the_next_command_and_organizations_do_not_see_each_other() {
    let Some(s) = scene().await else { return };
    let member = s.env.person("nowebcli-m", Some((&s.org, "operator"))).await;
    s.env.link(&member.id, &s.other_org, "reader").await;
    let global_web = s.env.session(&s.global.id).await;

    // Controle: o mesmo comando, antes de qualquer revogacao, sai 0 nas duas organizacoes.
    s.run(&member, &["sites", "list"])
        .await
        .ok("tarantula.cli.result/v1");
    s.run_in(&member, &s.other_org, &["sites", "list"])
        .await
        .ok("tarantula.cli.result/v1");

    // Sessoes revogadas por outro administrador (a "WEB"): o PROXIMO comando sai 4, e uma sessao nova vive.
    let (status, _) = s
        .web_call(
            &global_web,
            "DELETE",
            &format!("/users/{}/sessions", member.id),
            &[("Idempotency-Key", &unique("sessions"))],
            Value::Null,
        )
        .await;
    assert_eq!(status, 204);
    let denied = s.run(&member, &["sites", "list"]).await.fail(4);
    assert_eq!(denied["status"], 401);
    let fresh = Person {
        token: s.env.session(&member.id).await,
        ..member.clone()
    };
    s.run(&fresh, &["sites", "list"])
        .await
        .ok("tarantula.cli.result/v1");

    // Vinculo a A revogado: A fecha com 6 (404, nunca 5: sem oraculo) e B segue aberta para a mesma sessao.
    let admin_web = s.env.session(&s.admin.id).await;
    let (status, body) = s
        .web_call(
            &admin_web,
            "PATCH",
            &format!("/organizations/{}/memberships/{}", s.org, member.id),
            &[
                ("If-Match", "\"1\""),
                ("Idempotency-Key", &unique("revoke")),
            ],
            json!({"role": "operator", "status": "revoked"}),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    s.run(&fresh, &["sites", "list"]).await.fail(6);
    s.run_in(&fresh, &s.other_org, &["sites", "list"])
        .await
        .ok("tarantula.cli.result/v1");
    // Troca de organizacao em sequencia com a MESMA credencial: nada herdado da invocacao anterior.
    s.run_in(&fresh, &s.other_org, &["sites", "list"])
        .await
        .ok("tarantula.cli.result/v1");
    s.run_in(&fresh, &s.org, &["sites", "list"]).await.fail(6);

    // Isolamento: o administrador de B nao alcanca o ativo de A nem por A nem por B (6 nas duas, nunca 5).
    let site = id_of(
        &s.run(
            &s.admin,
            &["sites", "create", "--set", &format!("name={}", unique("A"))],
        )
        .await
        .ok("tarantula.cli.result/v1"),
    );
    s.run_in(&s.other_admin, &s.org, &["sites", "get", &site])
        .await
        .fail(6);
    s.run_in(&s.other_admin, &s.other_org, &["sites", "get", &site])
        .await
        .fail(6);
    s.run(&s.admin, &["sites", "get", &site])
        .await
        .ok("tarantula.cli.result/v1");

    // Formulario antigo: a "WEB" guarda a ETag, a CLI altera, a atualizacao da WEB (412) nao muda nada; e o inverso.
    let (_, headers, _) = s
        .web_get(
            &admin_web,
            &format!("/organizations/{}/sites/{site}", s.org),
        )
        .await;
    let stale = etag_of(&headers).unwrap();
    s.run(
        &s.admin,
        &[
            "sites",
            "update",
            &site,
            "--if-match",
            &stale,
            "--set",
            "name=Pela CLI",
        ],
    )
    .await
    .ok("tarantula.cli.result/v1");
    let (status, _) = s
        .web_call(
            &admin_web,
            "PATCH",
            &format!("/organizations/{}/sites/{site}", s.org),
            &[("If-Match", &stale), ("Idempotency-Key", &unique("web"))],
            json!({"name": "Pela WEB"}),
        )
        .await;
    assert_eq!(status, 412);
    let kept = s
        .run(&s.admin, &["sites", "get", &site])
        .await
        .ok("tarantula.cli.result/v1");
    assert_eq!(
        kept.data()["name"],
        "Pela CLI",
        "o formulario antigo sobrescreveu a CLI"
    );
    let current = kept.etag().unwrap();
    let (status, _) = s
        .web_call(
            &admin_web,
            "PATCH",
            &format!("/organizations/{}/sites/{site}", s.org),
            &[("If-Match", &current), ("Idempotency-Key", &unique("web2"))],
            json!({"name": "Pela WEB"}),
        )
        .await;
    assert_eq!(status, 200);
    let error = s
        .run(
            &s.admin,
            &[
                "sites",
                "update",
                &site,
                "--if-match",
                &current,
                "--set",
                "name=Perdido",
            ],
        )
        .await
        .fail(7);
    assert_eq!(error["status"], 412);
    assert_eq!(
        s.run(&s.admin, &["sites", "get", &site]).await.data()["name"],
        "Pela WEB"
    );

    // Replay: a mesma chave e o mesmo corpo pela CLI e depois pela "WEB" sao UM efeito; corpo diferente e 7.
    let once = unique("once");
    let name = unique("Uma vez");
    let first = s
        .run(
            &s.admin,
            &[
                "sites",
                "create",
                "--set",
                &format!("name={name}"),
                "--idempotency-key",
                &once,
            ],
        )
        .await
        .ok("tarantula.cli.result/v1");
    let (status, replay) = s
        .web_call(
            &admin_web,
            "POST",
            &format!("/organizations/{}/sites", s.org),
            &[("Idempotency-Key", &once)],
            json!({"name": name}),
        )
        .await;
    assert_eq!((status, &replay["id"]), (201, &first.data()["id"]));
    let all = s
        .run(&s.admin, &["sites", "list", "--all"])
        .await
        .ok("tarantula.cli.result/v1");
    assert_eq!(
        all.data()
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x["name"] == json!(name))
            .count(),
        1
    );
    s.run(
        &s.admin,
        &[
            "sites",
            "create",
            "--set",
            "name=Outro corpo",
            "--idempotency-key",
            &once,
        ],
    )
    .await
    .fail(7);

    // Um token de servico de A (leitor, `site.read`): le A, e na organizacao B ele e 6; revogado pela "WEB", o
    // PROXIMO comando e 4 (nada de cache do cliente); o dono continua com a sua sessao.
    let totp = common::totp_code(&s.admin.username, common::now());
    let (status, issued) = s
        .web_call(
            &admin_web,
            "POST",
            &format!("/organizations/{}/service-accounts", s.org),
            &[("Idempotency-Key", &unique("sa"))],
            json!({"name": "ci", "role": "reader", "scopes": ["site.read"]}),
        )
        .await;
    assert_eq!(status, 201, "{issued}");
    let account = issued["id"].as_str().unwrap().to_owned();
    let (status, token) = s
        .web_call(
            &admin_web,
            "POST",
            &format!("/organizations/{}/service-accounts/{account}/tokens", s.org),
            &[("Idempotency-Key", &unique("tok"))],
            json!({"totp_code": totp}),
        )
        .await;
    assert!(status == 200 || status == 201, "{token}");
    let service = Person {
        id: String::new(),
        username: String::new(),
        token: token["token"].as_str().unwrap().to_owned(),
    };
    s.run(&service, &["sites", "list"])
        .await
        .ok("tarantula.cli.result/v1");
    s.run_in(&service, &s.other_org, &["sites", "list"])
        .await
        .fail(6);
    s.run(&service, &["sites", "create", "--set", "name=Por token"])
        .await
        .fail(5);
    let token_id = token["id"].as_str().unwrap();
    let (status, _) = s
        .web_call(
            &admin_web,
            "DELETE",
            &format!(
                "/organizations/{}/service-accounts/{account}/tokens/{token_id}",
                s.org
            ),
            &[("Idempotency-Key", &unique("rev"))],
            Value::Null,
        )
        .await;
    assert!(status == 200 || status == 204);
    s.run(&service, &["sites", "list"]).await.fail(4);
    s.run(&s.admin, &["sites", "list"])
        .await
        .ok("tarantula.cli.result/v1");
    assert!(
        s.files_left_by_the_cli().is_empty(),
        "{:?}",
        s.files_left_by_the_cli()
    );
}

/// Um proxy que entrega o pedido ao SERVER, espera ele responder e DERRUBA a conexao sem devolver a resposta ao
/// cliente: o SERVER persistiu, o cliente nao sabe.
async fn proxy_that_drops_the_answer(
    upstream: SocketAddr,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut server = TcpStream::connect(upstream).await.unwrap();
                let mut buffer = [0_u8; 8192];
                // O pedido inteiro: ate o cliente ficar 300 ms sem enviar (ele agora espera a resposta).
                while let Ok(Ok(n)) =
                    timeout(Duration::from_millis(300), client.read(&mut buffer)).await
                {
                    if n == 0 {
                        return;
                    }
                    server.write_all(&buffer[..n]).await.unwrap();
                }
                // A resposta do SERVER chegou aqui (ele ja persistiu): descarta e fecha sem entrega-la.
                let _ = timeout(Duration::from_secs(5), server.read(&mut buffer)).await;
            });
        }
    });
    (addr, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cli_never_queues_a_mutation_and_a_dropped_answer_is_reported_as_unknown_not_as_done() {
    let Some(s) = scene().await else { return };
    let name = unique("Fila");
    let key = unique("fila");
    let line: Vec<String> = [
        "sites",
        "create",
        "--set",
        &format!("name={name}"),
        "--idempotency-key",
        &key,
    ]
    .map(str::to_owned)
    .to_vec();
    let refs: Vec<&str> = line.iter().map(String::as_str).collect();
    let listed = |s: &Scene| {
        let (web, org) = (s.web.clone(), s.org.clone());
        let token = s.admin.token.clone();
        let name = name.clone();
        async move {
            let (_, _, body) = call_on(
                &web,
                "GET",
                &format!("/api/v1/organizations/{org}/sites?limit=100"),
                Some(&token),
                &[],
                Value::Null,
            )
            .await;
            body["data"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|x| x["name"] == json!(name))
                .count()
        }
    };

    // SERVER parado: a CLI sai 9, NADA foi criado e ela NAO guardou a mutacao para depois (o diretorio de
    // configuracao continua sem arquivo algum).
    s.server.abort();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let down = s.run(&s.admin, &refs).await;
    let error = down.fail(9);
    assert_eq!(
        error["outcome_unknown"], false,
        "o pedido nem saiu: {error}"
    );
    assert_eq!(s.files_left_by_the_cli(), Vec::<String>::new());
    assert_eq!(listed(&s).await, 0, "nada pode ter sido criado");

    // Religado (outro soquete, o mesmo banco): repetir com a mesma chave produz UM efeito.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = s.env.app.clone();
    let _again = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    // A resposta se perde no caminho: o SERVER persiste e a CLI diz `outcome_unknown` COM a chave, sem dizer "feito".
    let (proxy, _task) = proxy_that_drops_the_answer(addr).await;
    let dropped = s
        .raw(
            &s.admin.token,
            Some(&s.org),
            Some(format!("http://{proxy}")),
            None,
            false,
            &refs,
        )
        .await;
    let error = dropped.fail(9);
    assert_eq!(error["code"], "outcome_unknown", "{error}");
    assert_eq!(error["outcome_unknown"], true);
    assert_eq!(error["idempotency_key"], json!(key));
    assert_eq!(listed(&s).await, 1, "o SERVER persistiu mesmo sem resposta");
    // A repeticao com a chave devolve o mesmo resultado e nao duplica.
    let repeated = s
        .raw(
            &s.admin.token,
            Some(&s.org),
            Some(format!("http://{addr}")),
            None,
            false,
            &refs,
        )
        .await
        .ok("tarantula.cli.result/v1");
    assert_eq!(repeated.data()["name"], json!(name));
    assert_eq!(listed(&s).await, 1, "uma chave, um efeito");
    assert_eq!(s.files_left_by_the_cli(), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_secret_shows_in_the_command_line_of_a_running_invocation() {
    let Some(s) = scene().await else { return };
    // Um SERVER que le o pedido e nunca responde: o processo fica vivo, com o segredo ja lido da entrada padrao.
    let hang = Fake::start(|_| Plan::Hang).await;
    let planted = format!("S3cr3t-{}", common::random_hex());
    let stdin = format!(r#"{{"password":"{planted}"}}"#);
    let run = s.raw(
        &s.admin.token,
        Some(&s.org),
        Some(hang.url()),
        Some(stdin),
        true,
        &[
            "credentials",
            "create",
            "--set",
            "name=cofre",
            "--set",
            "type=ssh_password",
            "--secret-stdin",
            "--timeout",
            "3",
        ],
    );
    let out = run.await;
    // O observador viu o processo (a linha dele tem o comando) e nenhuma amostra tem o segredo nem o token.
    assert!(!out.samples.is_empty(), "o observador nao viu o processo");
    assert!(
        out.samples.iter().any(|l| l.contains("--secret-stdin")),
        "{:?}",
        out.samples
    );
    for line in &out.samples {
        assert!(
            !line.contains(&planted) && !line.contains(&s.admin.token),
            "segredo na linha de comando: {line}"
        );
    }
    // O segredo chegou ao SERVER (no corpo) e a saida de erro nao o devolve.
    assert!(
        hang.requests()
            .iter()
            .any(|r| String::from_utf8_lossy(&r.body).contains(&planted)),
        "o segredo nao chegou ao SERVER"
    );
    assert!(!out.out.contains(&planted) && !out.err.contains(&planted));
    // Controle positivo: o MESMO observador acha o segredo quando ele e passado como argumento.
    let mut aux = spawn_with_secret_in_argv(&planted);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let seen = command_line(aux.id());
    let _ = aux.kill();
    let _ = aux.wait();
    assert!(
        seen.contains(&planted),
        "o observador tem de achar o segredo plantado em argv: {seen:?}"
    );
}

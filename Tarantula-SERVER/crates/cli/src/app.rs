//! O nucleo: le a linha de comando, resolve perfil e credencial, monta os argumentos da operacao, confirma, chama o
//! `api-client`, trata o que o SERVER devolve (pagina, aceito, arquivo, segredo emitido) e imprime. Comando local
//! (login, perfis, doctor...) e de `local.rs`. Nada aqui decide regra: o SERVER decide.

use std::{
    io::Write as _,
    path::{Path, PathBuf},
    time::Duration,
};

use clap::{ArgMatches, parser::ValueSource};
use serde_json::{Map, Value};
use tarantula_api_client::{
    Client, Config, Download, IdempotencyKey, Page, Polled, Revision, Secret, Timeouts,
    collect_pages, poll_until,
};
use tokio::io::AsyncWriteExt;

use crate::{
    args::{Args, Out},
    dispatch,
    error::{CliError, EXIT_NOT_CONCLUDED, EXIT_OK, EXIT_TRUNCATED, EXIT_USAGE},
    io::{Io, one_line, secret_from_stdin},
    render::{self, Format, Shown, Style},
    store::{self, Profile, StoreKind},
    table::{self, CONFIRM, Cmd, Q, Ret, SPECIAL, TOTP, TTY},
    tree::{self, Leaf},
};

pub const DEFAULT_MAX_ITEMS: usize = 10_000;
const DATA_LIMIT: usize = 32 * 1024 * 1024;

/// O que vem do ambiente do processo (e dos testes). Nenhuma variavel carrega segredo: so caminhos e nomes.
#[derive(Clone, Debug, Default)]
pub struct Env {
    pub config_dir: Option<PathBuf>,
    pub appdata: Option<String>,
    pub xdg_config_home: Option<String>,
    pub home: Option<String>,
    pub profile: Option<String>,
    pub server: Option<String>,
    pub token_file: Option<String>,
}

impl Env {
    pub fn from_process() -> Self {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        Self {
            config_dir: var("TARANTULA_CONFIG_DIR").map(PathBuf::from),
            appdata: var("APPDATA"),
            xdg_config_home: var("XDG_CONFIG_HOME"),
            home: var("HOME"),
            profile: var("TARANTULA_PROFILE"),
            server: var("TARANTULA_SERVER"),
            token_file: var("TARANTULA_TOKEN_FILE"),
        }
    }

    pub fn dir(&self) -> Result<PathBuf, CliError> {
        if let Some(dir) = &self.config_dir {
            return Ok(dir.clone());
        }
        let missing = || {
            CliError::Input(
                "não foi possível achar o diretório de configuração (defina TARANTULA_CONFIG_DIR)"
                    .into(),
            )
        };
        if cfg!(windows) {
            Ok(PathBuf::from(self.appdata.as_ref().ok_or_else(missing)?)
                .join("Tarantula")
                .join("cli"))
        } else if let Some(xdg) = &self.xdg_config_home {
            Ok(PathBuf::from(xdg).join("tarantula"))
        } else {
            Ok(PathBuf::from(self.home.as_ref().ok_or_else(missing)?)
                .join(".config")
                .join("tarantula"))
        }
    }
}

pub struct Ctx<'a> {
    pub env: &'a Env,
    pub io: &'a mut dyn Io,
    pub m: &'a ArgMatches,
    pub style: Style,
    pub explicit_output: bool,
    /// A credencial usada e um token de servico (`tsa_`), nao uma sessao.
    pub service_token: bool,
}

impl Ctx<'_> {
    pub fn flag(&self, name: &str) -> bool {
        self.m
            .try_get_one::<bool>(name)
            .ok()
            .flatten()
            .copied()
            .unwrap_or(false)
    }

    pub fn text(&self, name: &str) -> Option<&str> {
        self.m
            .try_get_one::<String>(name)
            .ok()
            .flatten()
            .map(String::as_str)
    }

    pub fn number(&self, name: &str) -> Option<u64> {
        self.m.try_get_one::<u64>(name).ok().flatten().copied()
    }

    pub fn require_tty(&self, what: &str) -> Result<(), CliError> {
        if self.io.is_tty() {
            Ok(())
        } else {
            Err(CliError::Interaction(format!(
                "{what} exige uma pessoa no terminal (TTY); sem TTY a CLI nunca pergunta"
            )))
        }
    }

    /// `[s/N]` (padrao nao). `--yes` dispensa; sem TTY e sem `--yes` e codigo 11.
    pub fn confirm(&mut self, question: &str) -> Result<(), CliError> {
        if self.flag("yes") {
            return Ok(());
        }
        if !self.io.is_tty() {
            return Err(CliError::Interaction(
                "confirmação necessária e não há TTY: repita com --yes".into(),
            ));
        }
        let answer = self
            .io
            .prompt_line(&format!("{question} [s/N]"))
            .map_err(|_| CliError::Interaction("confirmação não lida".into()))?;
        if matches!(answer.trim().to_lowercase().as_str(), "s" | "sim") {
            Ok(())
        } else {
            Err(CliError::Interaction(
                "confirmação recusada: nada foi enviado".into(),
            ))
        }
    }

    pub fn emit(&mut self, shown: &Shown) {
        let style = self.style;
        render::emit(self.io, style, shown);
    }

    pub fn dir(&self) -> Result<PathBuf, CliError> {
        self.env.dir()
    }

    pub fn profile_name(&self, profiles: &store::Profiles) -> Option<String> {
        self.text("profile")
            .map(str::to_owned)
            .or_else(|| self.env.profile.clone())
            .or_else(|| profiles.default.clone())
    }

    /// Perfil, URL do SERVER e a credencial (se houver) -> cliente. `need_credential = false` so para o que roda sem
    /// sessao (login, handshake).
    pub fn client(&mut self, need_credential: bool) -> Result<(Client, Option<String>), CliError> {
        let dir = self.dir()?;
        let profiles = store::load_profiles(&dir)?;
        let name = self.profile_name(&profiles);
        // Um perfil que ainda nao existe so e aceito com `--server` (o `login` o cria); sem credencial guardada.
        let has_server = self.text("server").is_some() || self.env.server.is_some();
        let profile = match &name {
            Some(n) => match profiles.profiles.get(n) {
                Some(profile) => Some(profile),
                None if has_server => None,
                None => {
                    return Err(CliError::Input(format!(
                        "o perfil '{}' não existe",
                        render::clean(n)
                    )));
                }
            },
            None => None,
        };
        let server = self
            .text("server")
            .map(str::to_owned)
            .or_else(|| self.env.server.clone())
            .or_else(|| profile.map(|p| p.server.clone()))
            .ok_or_else(|| {
                CliError::Input(
                    "informe o SERVER: --server URL ou crie um perfil (`tarantula profile add`)"
                        .into(),
                )
            })?;
        let mut config = Config::new(&server)?;
        // O CA e a organizacao do perfil valem para o SERVER do perfil: com `--server` de outra origem nao sao
        // herdados (a credencial tambem nao: ela leva a origem e o cliente recusa a troca).
        let inherited = profile.filter(|p| same_origin(&p.server, &server));
        let ca_file = self
            .text("ca-file")
            .map(str::to_owned)
            .or_else(|| inherited.and_then(|p| p.ca_file.clone()));
        if let Some(path) = ca_file {
            config = config.ca_pem(
                std::fs::read(&path)
                    .map_err(|_| CliError::Input("arquivo de CA ilegível".into()))?,
            );
        }
        if let Some(seconds) = self.number("timeout") {
            config = config.timeouts(Timeouts {
                response: Duration::from_secs(seconds.max(1)),
                ..Timeouts::default()
            });
        }
        if need_credential {
            let (secret, origin) = self.credential(profile, name.as_deref(), &dir)?;
            config = config.credential(secret, origin.as_deref())?;
        }
        let org = self
            .text("organization")
            .map(str::to_owned)
            .or_else(|| inherited.and_then(|p| p.organization.clone()));
        Ok((Client::new(config)?, org))
    }

    /// `--token-stdin` > `--token-file`/`TARANTULA_TOKEN_FILE` > credencial armazenada. Sem nenhuma: codigo 4, sem perguntar.
    fn credential(
        &mut self,
        profile: Option<&Profile>,
        name: Option<&str>,
        dir: &Path,
    ) -> Result<(Secret, Option<String>), CliError> {
        if self.flag("token-stdin") {
            let secret = secret_from_stdin(self.io)?;
            self.service_token = secret.expose().starts_with("tsa_");
            return Ok((secret, None));
        }
        let file = self
            .text("token-file")
            .map(str::to_owned)
            .or_else(|| self.env.token_file.clone());
        if let Some(path) = file {
            let bytes = store::read_private(Path::new(&path))?;
            let secret = one_line(&bytes)?;
            self.service_token = secret.expose().starts_with("tsa_");
            return Ok((secret, None));
        }
        if let (Some(profile), Some(name)) = (profile, name) {
            let kind = StoreKind::parse(&profile.credential_store)?;
            if let Some(stored) = store::load_credential(dir, name, kind)? {
                self.service_token = stored.kind == "service_token";
                return Ok((stored.credential, Some(stored.origin)));
            }
        }
        Err(CliError::NoCredential)
    }
}

/// As duas URLs apontam para a mesma origem (`esquema://host:porta` normalizado)? URL invalida nunca e igual.
pub(crate) fn same_origin(a: &str, b: &str) -> bool {
    match (Config::new(a), Config::new(b)) {
        (Ok(a), Ok(b)) => a.origin() == b.origin(),
        _ => false,
    }
}

fn looks_like_id(text: &str) -> bool {
    text.len() == 36 && text.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// `--organization`: o ID, ou o nome exato (unico sem distincao de caixa), resolvido por `organizations list`.
pub(crate) async fn resolve_org(client: &Client, value: &str) -> Result<String, CliError> {
    if looks_like_id(value) {
        return Ok(value.to_owned());
    }
    let all = collect_pages(
        async |cursor| {
            let page = client
                .list_organizations(&tarantula_api_client::PageQuery {
                    cursor,
                    limit: Some(100),
                })
                .await?;
            Ok(Page {
                data: page.data,
                next_cursor: page.next_cursor,
            })
        },
        DEFAULT_MAX_ITEMS,
    )
    .await?;
    let wanted = value.to_lowercase();
    all.items
        .into_iter()
        .find(|o| o.name.to_lowercase() == wanted)
        .map(|o| o.id)
        .ok_or_else(|| {
            CliError::NotFound(format!(
                "organização '{}' não encontrada",
                render::clean(value)
            ))
        })
}

fn secretish(key: &str) -> bool {
    let key = key.to_lowercase();
    [
        "password",
        "secret",
        "token",
        "totp",
        "private",
        "community",
        "passphrase",
    ]
    .iter()
    .any(|w| key.contains(w))
}

fn read_data(ctx: &mut Ctx<'_>, path: &str) -> Result<Vec<u8>, CliError> {
    if path == "-" {
        return ctx
            .io
            .stdin_all(DATA_LIMIT)
            .map_err(|e| CliError::Input(format!("entrada padrão ilegível: {e}")));
    }
    let file = std::fs::File::open(path)
        .map_err(|_| CliError::Input("arquivo --data-file ilegível".into()))?;
    let mut data = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, DATA_LIMIT as u64 + 1),
        &mut data,
    )
    .map_err(|_| CliError::Input("arquivo --data-file ilegível".into()))?;
    if data.len() > DATA_LIMIT {
        return Err(CliError::Input(
            "o arquivo --data-file passa de 32 MiB".into(),
        ));
    }
    Ok(data)
}

/// O corpo JSON: `--data-file`, depois `--set chave=valor` (valor JSON ou texto). Nenhuma chave de segredo por
/// `--set` (iria para `argv`).
pub(crate) fn json_body(ctx: &mut Ctx<'_>) -> Result<Option<Value>, CliError> {
    let mut body = None;
    if let Some(path) = ctx.text("data-file").map(str::to_owned) {
        let bytes = read_data(ctx, &path)?;
        body = Some(
            serde_json::from_slice::<Value>(&bytes)
                .map_err(|_| CliError::Input("o corpo não é JSON válido".into()))?,
        );
    }
    let sets: Vec<String> = ctx
        .m
        .try_get_many::<String>("set")
        .ok()
        .flatten()
        .map(|v| v.cloned().collect())
        .unwrap_or_default();
    if !sets.is_empty() {
        let Value::Object(map) = body.get_or_insert_with(|| Value::Object(Map::new())) else {
            return Err(CliError::Input(
                "--set só vale quando o corpo é um objeto JSON".into(),
            ));
        };
        for pair in sets {
            let (key, value) = pair
                .split_once('=')
                .ok_or_else(|| CliError::Usage("--set espera CHAVE=VALOR".into()))?;
            if key.is_empty() || secretish(key) {
                return Err(CliError::Usage(
                    "--set não aceita campo de segredo (senha, token, TOTP...): o valor iria para a linha de comando; use o prompt, --secret-stdin ou --secret-file".into(),
                ));
            }
            let parsed = serde_json::from_str::<Value>(value)
                .unwrap_or_else(|_| Value::String(value.to_owned()));
            map.insert(key.to_owned(), parsed);
        }
    }
    Ok(body)
}

const SECRET_FIELDS: [&str; 8] = [
    "password",
    "private_key",
    "passphrase",
    "community",
    "token",
    "auth_password",
    "priv_password",
    "enable_secret",
];

/// O objeto `secret` de `credentials create`/`set-secret`: `--secret-stdin`, `--secret-file` ou prompt mascarado.
fn credential_secret(ctx: &mut Ctx<'_>) -> Result<Value, CliError> {
    let raw: Option<zeroize::Zeroizing<Vec<u8>>> = if ctx.flag("secret-stdin") {
        Some(zeroize::Zeroizing::new(
            ctx.io
                .stdin_all(crate::io::MAX_SECRET_BYTES)
                .map_err(|e| CliError::Input(format!("entrada padrão ilegível: {e}")))?,
        ))
    } else if let Some(path) = ctx.text("secret-file").map(str::to_owned) {
        Some(store::read_private(Path::new(&path))?)
    } else {
        None
    };
    if let Some(bytes) = raw {
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| {
            CliError::Input(
                "o segredo deve ser um objeto JSON (ex.: {\"password\":\"...\"})".into(),
            )
        })?;
        return Ok(value);
    }
    ctx.require_tty("informar o segredo da credencial sem --secret-stdin/--secret-file")?;
    let names = ctx
        .io
        .prompt_line(&format!(
            "Campos do segredo, separados por vírgula ({})",
            SECRET_FIELDS.join(", ")
        ))
        .map_err(|_| CliError::Interaction("campos não lidos".into()))?;
    let mut map = Map::new();
    for field in names.split(',').map(str::trim).filter(|f| !f.is_empty()) {
        if !SECRET_FIELDS.contains(&field) {
            return Err(CliError::Input(format!(
                "campo de segredo desconhecido: {}",
                render::clean(field)
            )));
        }
        let secret = ctx
            .io
            .prompt_secret(field)
            .map_err(|_| CliError::Interaction("segredo não lido".into()))?;
        map.insert(field.to_owned(), Value::String(secret.expose().to_owned()));
    }
    if map.is_empty() {
        return Err(CliError::Input("nenhum campo de segredo informado".into()));
    }
    Ok(Value::Object(map))
}

fn secret_output_field(op: &str) -> Option<&'static str> {
    match op {
        "issueAgentEnrollmentGrant" | "issueAgentReenrollmentGrant" => Some("enrollment_token"),
        "issueServiceAccountToken" => Some("token"),
        "createTerminalSession" => Some("ticket"),
        _ => None,
    }
}

/// Estados finais de `--wait`: `(operacao que le o estado, onde esta o estado)`. So o que o SERVER diz; nada inferido.
fn wait_spec(op: &str) -> Option<(&'static str, &'static str)> {
    match op {
        "createCollection" => Some(("getCollection", "jobs")),
        "createDiscoveryRun" => Some(("getDiscoveryRun", "state")),
        "createPortCheck" => Some(("getPortCheck", "state")),
        "simulatePolicy" => Some(("getPolicySimulation", "status")),
        _ => None,
    }
}

fn is_final(state: &str) -> bool {
    matches!(
        state,
        "completed" | "partial" | "failed" | "cancelled" | "expired" | "uncertain"
    )
}

/// `(final, estado em texto)` do recurso lido.
fn wait_state(value: &Value, field: &str) -> (bool, String) {
    if field == "jobs" {
        let states: Vec<&str> = value
            .get("jobs")
            .and_then(Value::as_array)
            .map(|jobs| {
                jobs.iter()
                    .filter_map(|j| j.get("state").and_then(Value::as_str))
                    .collect()
            })
            .unwrap_or_default();
        let done = !states.is_empty() && states.iter().all(|s| is_final(s));
        let shown = states
            .iter()
            .find(|s| **s != "completed")
            .or(states.first())
            .copied()
            .unwrap_or("unknown");
        return (done, shown.to_owned());
    }
    let state = value
        .get(field)
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    (is_final(state), state.to_owned())
}

/// Resultado do trabalho (por uma chamada): o que imprimir e o codigo de saida.
pub(crate) async fn run_api(ctx: &mut Ctx<'_>, cmd: &'static Cmd) -> Result<i32, CliError> {
    if cmd.flags & TTY != 0 {
        ctx.require_tty("esta operação (senha/TOTP)")?;
    }
    if ctx.flag("wait") && cmd.ret == Ret::Accepted && wait_spec(cmd.op).is_none() {
        return Err(CliError::Usage(
            "esta operação não tem consulta de estado final: --wait não é suportado nela".into(),
        ));
    }
    // Pela SAIDA padrao, nao por `is_tty()`: `cmd < /dev/null` num terminal nao tem TTY de entrada e a tela
    // continua sendo o destino dos bytes crus do SERVER (nome de ativo com OSC 52, por exemplo).
    if cmd.ret == Ret::Download && ctx.text("out").is_none() && ctx.io.stdout_is_tty() {
        return Err(CliError::Interaction(
            "informe --out ARQUIVO: o conteúdo não vai a um terminal".into(),
        ));
    }
    if let Some(path) = ctx.text("out")
        && std::fs::symlink_metadata(path).is_ok()
    {
        return Err(CliError::Input(
            "o arquivo --out já existe: escolha um caminho novo (nada foi enviado)".into(),
        ));
    }
    let out_secret = secret_output_field(cmd.op);
    if out_secret.is_some()
        && ctx.text("secret-out").is_none()
        && !ctx.io.is_tty()
        && !(ctx.explicit_output && ctx.style.format == Format::Json)
    {
        return Err(CliError::Interaction(
            "esta operação devolve um segredo uma única vez: use --secret-out ARQUIVO, um TTY ou --output json explícito (nada foi enviado)".into(),
        ));
    }
    // Antes de enviar: depois da emissao o valor so existe nesta resposta, entao o destino tem de estar garantido
    // (criado, `O_EXCL`) e sai do disco se o pedido falhar.
    let secret_out = match ctx.text("secret-out").map(str::to_owned) {
        Some(path) => Some(SecretOut::reserve(&path)?),
        None => None,
    };
    let (client, default_org) = ctx.client(true)?;
    let mut args = Args::default();
    if cmd.org {
        let org = ctx
            .text("organization")
            .map(str::to_owned)
            .or(default_org)
            .ok_or_else(|| {
                CliError::Usage(
                    "informe a organização: --organization ORG (ID ou nome) ou configure o perfil"
                        .into(),
                )
            })?;
        args.org = Some(resolve_org(&client, &org).await?);
    }
    for param in cmd.params {
        let value = ctx
            .m
            .try_get_one::<String>(&format!("p:{param}"))
            .ok()
            .flatten()
            .cloned()
            .unwrap_or_default();
        args.path.push(value);
    }
    for (name, kind) in cmd.query {
        let id = format!("q:{name}");
        let text = match kind {
            Q::Int => ctx
                .m
                .try_get_one::<i64>(&id)
                .ok()
                .flatten()
                .map(i64::to_string),
            Q::Bool => ctx
                .m
                .try_get_one::<bool>(&id)
                .ok()
                .flatten()
                .map(bool::to_string),
            _ => ctx.m.try_get_one::<String>(&id).ok().flatten().cloned(),
        };
        if let Some(text) = text {
            args.query.set(name, text);
        }
    }
    // 07-T15: a busca leva a organização como consulta; `--organization` (ID ou nome) vale quando `--organization-id` não veio.
    // O padrão do perfil não entra: o administrador global sem `--organization` busca na instalação inteira.
    if cmd.query.iter().any(|(name, _)| *name == "organization_id")
        && args.query.get("organization_id").is_none()
        && let Some(org) = ctx.text("organization").map(str::to_owned)
    {
        args.query
            .set("organization_id", resolve_org(&client, &org).await?);
    }
    if let Some(text) = ctx.text("if-match") {
        args.rev = Some(Revision::parse(text)?);
    }
    match cmd.body {
        table::Body::Json => args.body = json_body(ctx)?,
        table::Body::Csv => {
            let path = ctx.text("data-file").unwrap_or("-").to_owned();
            args.csv = Some(read_data(ctx, &path)?);
        }
        table::Body::None => {}
    }
    if matches!(cmd.op, "createCredential" | "replaceCredentialSecret") {
        let secret = credential_secret(ctx)?;
        let body = args.body.get_or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(map) = body {
            map.insert("secret".into(), secret);
        }
    }
    // Confirmacao antes de qualquer pedido que mude algo.
    if cmd.flags & SPECIAL != 0 {
        confirm_change(ctx, &client, &args).await?;
    } else if cmd.flags & CONFIRM != 0 {
        let question = format!("Confirma `{}` {}?", cmd.words, args.path.join(" "));
        ctx.confirm(&question)?;
    }
    if cmd.flags & TOTP != 0 {
        // DEC-139: a conta SEM segundo fator prova a reconfirmação com a senha atual (`current_password`), nas operações cujo
        // corpo a aceita; as demais (contas de serviço, a cerca) seguem exigindo o código (e o SERVER diz `mfa_required`).
        let by_password = takes_password_proof(cmd.op) && factor_is_off(&client).await;
        let (label, field) = if by_password {
            ("Senha atual", "current_password")
        } else {
            ("Código TOTP", "totp_code")
        };
        let proof = ctx
            .io
            .prompt_secret(label)
            .map_err(|_| CliError::Interaction("prova não lida".into()))?;
        let body = args.body.get_or_insert_with(|| Value::Object(Map::new()));
        match body {
            Value::Object(map) => {
                map.insert(field.into(), Value::String(proof.expose().to_owned()));
            }
            _ => return Err(CliError::Input("o corpo deve ser um objeto JSON".into())),
        }
    }
    let client = match ctx.text("idempotency-key") {
        Some(key) => client.with_idempotency_key(IdempotencyKey::new(key)?),
        None => client,
    };
    let all = cmd.paged && ctx.flag("all");
    if all {
        let max = ctx
            .number("max-items")
            .map_or(DEFAULT_MAX_ITEMS, |n| n as usize);
        let mut stash: Option<CliError> = None;
        let collected = collect_pages(
            async |cursor| {
                if let Some(cursor) = cursor {
                    args.query.set("cursor", cursor);
                }
                let value = match dispatch::call(&client, cmd.op, &args).await {
                    Ok(Out::Value(value)) => value,
                    Ok(_) => {
                        return Err(tarantula_api_client::Error::InvalidInput(
                            "a operação não devolveu uma página",
                        ));
                    }
                    Err(CliError::Api(error)) => return Err(error),
                    Err(other) => {
                        stash = Some(other);
                        return Err(tarantula_api_client::Error::InvalidInput("erro interno"));
                    }
                };
                serde_json::from_value::<Page<Value>>(value).map_err(|_| {
                    tarantula_api_client::Error::MalformedResponse(
                        tarantula_api_client::Malformed::InvalidJson,
                    )
                })
            },
            max,
        )
        .await;
        let collected = match (collected, stash) {
            (_, Some(error)) => return Err(error),
            (Ok(collected), None) => collected,
            (Err(error), None) => return Err(error.into()),
        };
        let truncated = collected.truncated;
        ctx.emit(&Shown::List {
            data: collected.items,
            next_cursor: None,
            truncated,
        });
        return Ok(if truncated { EXIT_TRUNCATED } else { EXIT_OK });
    }
    let out = dispatch::call(&client, cmd.op, &args).await?;
    let mut exit = EXIT_OK;
    let shown = match out {
        Out::Download(download) => {
            return save_download(ctx, download).await.map(|()| EXIT_OK);
        }
        Out::Empty => Shown::Empty { status: cmd.ok },
        Out::Value(value) => render::from_value(cmd.ok, value, None),
        Out::Versioned(value, etag) => render::from_value(cmd.ok, value, Some(etag)),
        Out::Accepted(receipt, location) => {
            let mut final_state = None;
            if ctx.flag("wait")
                && let Some((getter, field)) = wait_spec(cmd.op)
            {
                let id = receipt
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let mut getter_args = Args {
                    org: args.org.clone(),
                    ..Args::default()
                };
                if cmd.op == "simulatePolicy" {
                    getter_args.path.push(args.p(0).to_owned());
                }
                getter_args.path.push(id);
                let seconds = ctx.number("wait-timeout").unwrap_or(300);
                let polled = poll_until(
                    Duration::from_secs(2),
                    Duration::from_secs(seconds),
                    async || match dispatch::call(&client, getter, &getter_args).await {
                        Ok(Out::Value(v) | Out::Versioned(v, _)) => Ok(v),
                        Ok(_) => Err(tarantula_api_client::Error::InvalidInput(
                            "leitura sem corpo",
                        )),
                        Err(CliError::Api(error)) => Err(error),
                        Err(_) => Err(tarantula_api_client::Error::InvalidInput("erro interno")),
                    },
                    |value| wait_state(value, field).0,
                )
                .await?;
                let (value, done) = match polled {
                    Polled::Done(v) => (v, true),
                    Polled::TimedOut(v) => (v, false),
                };
                let (_, state) = wait_state(&value, field);
                if !done || state != "completed" {
                    exit = EXIT_NOT_CONCLUDED;
                }
                final_state = Some(state);
            }
            Shown::Accepted {
                receipt,
                location,
                final_state,
            }
        }
    };
    let shown = secret_delivery(ctx, cmd.op, secret_out, shown)?;
    ctx.emit(&shown);
    Ok(exit)
}

/// `changes confirm`: mostra o resumo lido do SERVER e exige digitar `CONFIRMAR` (`--yes` nao dispensa: DEC-019).
async fn confirm_change(ctx: &mut Ctx<'_>, client: &Client, args: &Args) -> Result<(), CliError> {
    ctx.require_tty("confirmar uma correção")?;
    let summary = match dispatch::call(client, "getChange", args).await? {
        Out::Versioned(v, etag) => {
            // O que a pessoa le e o que ela autoriza tem de ser a mesma revisao: o resumo vem do SERVER agora, o
            // `--if-match` e o que ela viu antes. Divergiu: nada e enviado.
            let shown = Revision::parse(&etag).ok();
            if shown.is_none() || shown.as_ref() != args.rev.as_ref() {
                return Err(CliError::Conflict(format!(
                    "a correção mudou desde a revisão informada em --if-match (agora {}): releia com `changes get` e confirme de novo (nada foi enviado)",
                    render::clean(&etag)
                )));
            }
            v
        }
        // Sem ETag nao ha o que comparar: falha fechada.
        _ => {
            return Err(CliError::Internal(
                "o SERVER não devolveu a revisão da correção".into(),
            ));
        }
    };
    let text = render::human(&Shown::Result {
        status: 200,
        data: summary,
        etag: None,
    });
    ctx.io.err(&format!(
        "A correção abaixo será aplicada ao equipamento:\n{text}"
    ));
    let typed = ctx
        .io
        .prompt_line("Digite CONFIRMAR para aplicar")
        .map_err(|_| CliError::Interaction("confirmação não lida".into()))?;
    if typed.trim() == "CONFIRMAR" {
        Ok(())
    } else {
        Err(CliError::Interaction(
            "confirmação recusada: nada foi enviado".into(),
        ))
    }
}

/// O destino de `--secret-out`, criado ANTES do pedido (`O_EXCL`, modo 0600 em Unix): o valor emitido so existe na
/// resposta, entao o lugar onde ele vai ficar tem de estar garantido antes de pedir. Um link simbolico (inclusive
/// quebrado), um diretorio ou uma pasta sem escrita falham aqui, antes de enviar. Sai do disco se o pedido ou a
/// gravacao falham; so `commit` o deixa. (Windows: o arquivo herda a ACL da pasta; nao ha exame de ACL.)
struct SecretOut {
    path: PathBuf,
    file: Option<std::fs::File>,
    keep: bool,
}

impl SecretOut {
    fn reserve(path: &str) -> Result<Self, CliError> {
        let file = create_new_private(Path::new(path)).map_err(|e| {
            CliError::Input(format!(
                "não foi possível criar o arquivo --secret-out (já existe? é um link? a pasta aceita escrita?): {e}; nada foi enviado"
            ))
        })?;
        Ok(Self {
            path: PathBuf::from(path),
            file: Some(file),
            keep: false,
        })
    }

    /// Grava e torna duravel; so entao o arquivo fica.
    fn commit(mut self, bytes: &[u8]) -> std::io::Result<()> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("arquivo já usado"))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        self.keep = true;
        Ok(())
    }
}

impl Drop for SecretOut {
    fn drop(&mut self) {
        if !self.keep {
            drop(self.file.take());
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Arquivo novo (recusa se existe), modo 0600 desde a criacao em Unix.
fn create_new_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// O que o operador precisa para REVOGAR um valor emitido que nao pode mais ser entregue (nunca o valor).
fn revoke_hint(op: &str, map: &Map<String, Value>) -> String {
    let get = |key: &str| {
        render::clean(
            map.get(key)
                .and_then(Value::as_str)
                .unwrap_or("(desconhecido)"),
        )
    };
    if op == "issueAgentEnrollmentGrant" || op == "issueAgentReenrollmentGrant" {
        let id = get("grant_id");
        format!("revogue o pedido {id} com `tarantula agents enrollment-grants revoke {id}`")
    } else if op == "createTerminalSession" {
        let id = get("id");
        format!("encerre a sessão {id} com `tarantula terminal sessions close {id}`")
    } else {
        let (id, account) = (get("id"), get("service_account_id"));
        format!(
            "revogue o token {id} com `tarantula service-accounts tokens revoke {account} {id}`"
        )
    }
}

/// Grava o valor emitido no destino reservado. Se a gravacao falha o valor esta perdido: o erro diz o ID para
/// revogar (nunca o valor).
fn write_issued(out: SecretOut, secret: &str, hint: &str) -> Result<(), CliError> {
    let shown = render::clean(&out.path.to_string_lossy());
    out.commit(secret.as_bytes()).map_err(|error| {
        CliError::Input(format!(
            "o SERVER EMITIU o valor, mas ele não pôde ser gravado em {shown} ({error}) e foi perdido: {hint}"
        ))
    })
}

/// O segredo que a operacao devolve (uma vez): em arquivo novo 0600 (`--secret-out`, ja reservado), no TTY, ou no
/// JSON explicito. Replay (`null`) diz que o valor nao pode ser exibido de novo (e o destino reservado sai).
fn secret_delivery(
    ctx: &mut Ctx<'_>,
    op: &str,
    secret_out: Option<SecretOut>,
    mut shown: Shown,
) -> Result<Shown, CliError> {
    let Some(field) = secret_output_field(op) else {
        return Ok(shown);
    };
    let Shown::Result { data, .. } = &mut shown else {
        return Ok(shown);
    };
    let Some(map) = data.as_object_mut() else {
        return Ok(shown);
    };
    match map.get(field).cloned() {
        Some(Value::String(secret)) => {
            let secret = zeroize::Zeroizing::new(secret);
            if let Some(out) = secret_out {
                map.remove(field);
                let hint = revoke_hint(op, map);
                let path = out.path.clone();
                write_issued(out, &secret, &hint)?;
                ctx.io.err(&format!(
                    "O valor emitido foi gravado em {} (modo 0600 em Unix) e não será exibido de novo.\n",
                    render::clean(&path.to_string_lossy())
                ));
            } else {
                ctx.io.err(
                    "ATENÇÃO: o valor abaixo é exibido UMA vez e não poderá ser lido de novo.\n",
                );
            }
        }
        _ => ctx.io.err(
            "O valor não pode ser exibido de novo (resposta repetida de uma emissão anterior).\n",
        ),
    }
    Ok(shown)
}

/// O conteudo de um download: em arquivo novo (`--out`) ou na saida padrao quando ela nao e um terminal. O arquivo
/// e gravado num temporario ao lado (`.NOME.PID.part`) e so recebe o nome final por `rename` depois de gravado e
/// sincronizado: transferencia que cai ou disco cheio nunca deixam arquivo curto com o nome final.
async fn save_download(ctx: &mut Ctx<'_>, mut download: Download) -> Result<(), CliError> {
    if let Some(path) = ctx.text("out").map(str::to_owned) {
        let target = PathBuf::from(&path);
        let name = target
            .file_name()
            .ok_or_else(|| CliError::Input("--out deve ser o caminho de um arquivo".into()))?
            .to_string_lossy()
            .into_owned();
        let temp = target.with_file_name(format!(".{name}.{}.part", std::process::id()));
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .await
            .map_err(|_| {
                CliError::Input(
                    "não foi possível criar o arquivo --out (já existe? a pasta aceita escrita?)"
                        .into(),
                )
            })?;
        let result: Result<u64, CliError> = async {
            let mut total = 0_u64;
            while let Some(chunk) = download.next_chunk().await? {
                file.write_all(&chunk)
                    .await
                    .map_err(|e| CliError::Input(format!("falha ao gravar: {e}")))?;
                total += chunk.len() as u64;
            }
            file.flush()
                .await
                .map_err(|e| CliError::Input(format!("falha ao gravar: {e}")))?;
            file.sync_all()
                .await
                .map_err(|e| CliError::Input(format!("falha ao gravar: {e}")))?;
            Ok(total)
        }
        .await;
        drop(file);
        let result = result.and_then(|total| {
            // O que apareceu com este nome durante a transferencia nao e tocado.
            if std::fs::symlink_metadata(&target).is_ok() {
                return Err(CliError::Input(
                    "o arquivo --out passou a existir durante a transferência: nada foi sobrescrito"
                        .into(),
                ));
            }
            std::fs::rename(&temp, &target)
                .map(|()| total)
                .map_err(|e| CliError::Input(format!("falha ao gravar: {e}")))
        });
        match result {
            Ok(total) => ctx.io.err(&format!(
                "{total} bytes gravados em {}\n",
                render::clean(&path)
            )),
            Err(error) => {
                let _ = std::fs::remove_file(&temp);
                return Err(error);
            }
        }
    } else {
        while let Some(chunk) = download.next_chunk().await? {
            ctx.io
                .out_bytes(&chunk)
                .map_err(|_| CliError::Input("falha ao escrever na saída padrão".into()))?;
        }
    }
    Ok(())
}

fn leaf_of(matches: &ArgMatches) -> (Vec<String>, &ArgMatches) {
    let mut words = Vec::new();
    let mut current = matches;
    while let Some((name, sub)) = current.subcommand() {
        words.push(name.to_owned());
        current = sub;
    }
    (words, current)
}

/// Executa uma linha de comando e devolve o codigo de saida. `args[0]` e o nome do programa.
pub async fn run(args: &[String], env: &Env, io: &mut dyn Io) -> i32 {
    let matches = match tree::build().try_get_matches_from(args) {
        Ok(matches) => matches,
        Err(error) => {
            use clap::error::ErrorKind;
            return match error.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    io.out(&error.render().to_string());
                    EXIT_OK
                }
                _ => {
                    io.err(&format!("{}\n", error.render()));
                    EXIT_USAGE
                }
            };
        }
    };
    let (words, leaf) = leaf_of(&matches);
    let explicit_output = leaf.value_source("output") == Some(ValueSource::CommandLine);
    let format = match leaf.get_one::<String>("output").map(String::as_str) {
        Some("json") => Format::Json,
        Some("ndjson") => Format::Ndjson,
        Some(_) => Format::Human,
        None if io.is_tty() => Format::Human,
        None => Format::Json,
    };
    let style = Style {
        format,
        pretty: leaf.get_flag("pretty"),
        quiet: leaf.get_flag("quiet"),
    };
    let mut ctx = Ctx {
        env,
        io,
        m: leaf,
        style,
        explicit_output,
        service_token: false,
    };
    let joined = words.join(" ");
    // O comando tem `--idempotency-key`? (a folha do `clap` a define so nas operacoes que a aceitam)
    let can_repeat_with_key = leaf.try_contains_id("idempotency-key").is_ok();
    let result = match tree::leaves()
        .into_iter()
        .find(|(w, _)| *w == joined)
        .map(|(_, leaf)| leaf)
    {
        Some(Leaf::Api(cmd)) if crate::local::handles(cmd.op) => {
            crate::local::run_op(&mut ctx, cmd).await
        }
        Some(Leaf::Api(cmd)) => run_api(&mut ctx, cmd).await,
        Some(Leaf::Local(words)) => crate::local::run_local(&mut ctx, words).await,
        None => Err(CliError::Internal("comando sem implementação".into())),
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            let report = error.report_for(can_repeat_with_key);
            let style = ctx.style;
            render::emit_error(ctx.io, style, &report);
            report.exit_code
        }
    }
}

/// As operações cujo corpo aceita `current_password` no lugar do código (DEC-139, 07-T19b).
fn takes_password_proof(op: &str) -> bool {
    matches!(
        op,
        "confirmChange"
            | "resolveChange"
            | "putChangeSettings"
            | "putWritePolicy"
            | "putTerminalCredentials"
            | "putTerminalSettings"
            | "putAutomationSettings"
            | "changeMaintenance"
            | "revokeAgentBinding"
            | "revokeAgentIdentity"
            | "reconfirmAgentBinding"
            | "issueAgentReenrollmentGrant"
            | "changeOrganizationSecondFactorPolicy"
    )
}

/// O segundo fator da conta está DESLIGADO? Pergunta ao SERVER (`GET /auth/me`); qualquer falha (token de serviço, rede) vale
/// "ligado": pergunta o código, como antes, e o SERVER decide.
async fn factor_is_off(client: &tarantula_api_client::Client) -> bool {
    client
        .get_current_identity()
        .await
        .is_ok_and(|identity| !identity.value.mfa_enabled)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn reserved(path: &Path, writable: bool) -> SecretOut {
        let file = if writable {
            create_new_private(path).unwrap()
        } else {
            // Um arquivo que ja existe, aberto so para leitura: gravar nele falha (disco cheio, quota, I/O).
            std::fs::write(path, b"").unwrap();
            std::fs::OpenOptions::new().read(true).open(path).unwrap()
        };
        SecretOut {
            path: path.to_path_buf(),
            file: Some(file),
            keep: false,
        }
    }

    #[test]
    fn a_write_that_fails_after_the_issue_names_what_to_revoke_never_the_secret_and_leaves_no_file()
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("emitido.secret");
        let secret = "planted-issued-secret-9f3";
        let ids = json!({"grant_id": "g-77", "id": "tok-5", "service_account_id": "sa-9"});
        let map = ids.as_object().unwrap();
        let hint = revoke_hint("issueAgentEnrollmentGrant", map);
        let error = write_issued(reserved(&path, false), secret, &hint).unwrap_err();
        let text = error.report().title;
        assert!(text.contains("EMITIU"), "{text}");
        assert!(
            text.contains("enrollment-grants revoke g-77"),
            "o ID para revogar tem de aparecer: {text}"
        );
        assert!(!text.contains(secret), "o valor nunca vai na mensagem");
        assert!(!path.exists(), "o arquivo da gravacao que falhou sobrou");
        // O token de servico: a conta e o token, na ordem que o comando de revogacao pede.
        let hint = revoke_hint("issueServiceAccountToken", map);
        assert!(hint.contains("tokens revoke sa-9 tok-5"), "{hint}");
        // Controle positivo: com o arquivo gravavel o valor fica la, e o arquivo tambem.
        write_issued(reserved(&path, true), secret, &hint).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), secret);
    }

    #[test]
    fn a_reserved_destination_that_is_dropped_without_commit_leaves_the_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reservado.secret");
        let out = SecretOut::reserve(&path.to_string_lossy()).unwrap();
        assert!(path.exists());
        // Um segundo pedido para o mesmo caminho e recusado enquanto a reserva existe (`O_EXCL`).
        assert!(SecretOut::reserve(&path.to_string_lossy()).is_err());
        drop(out);
        assert!(!path.exists());
    }
}

//! Os comandos que nao sao uma chamada generica: login/logout (sessao), `whoami`, os que pedem senha ou TOTP
//! (`account password change`, `account totp rotate`, `users create`), perfis, `token store`, `doctor`, `status`,
//! `version` e `sync`. Segredo so por prompt mascarado no TTY (ou `--*-stdin`/`--*-file` onde o contrato permite);
//! nunca em `argv`.

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use tarantula_api_client::{
    Config, Secret,
    models::{
        ChangeCurrentPasswordRequest, CreateUserRequest, DisableOwnMfaRequest, EnableOwnMfaRequest,
        LoginRequest, RotateCurrentTotpRequest,
    },
};

use crate::{
    app::{Ctx, run_api, same_origin},
    args::{Args, Out},
    dispatch,
    error::{CliError, EXIT_OK},
    render::{self, Check, Shown, object},
    store::{self, Profile, Profiles, StoreKind, Stored, valid_profile_name},
    table::{COMMANDS, Cmd},
};

/// As operacoes da API que a CLI trata aqui em vez do despacho generico.
pub fn handles(op: &str) -> bool {
    matches!(
        op,
        "login"
            | "logout"
            | "getCurrentIdentity"
            | "getOwnServiceToken"
            | "createUser"
            | "changeCurrentPassword"
            | "rotateCurrentTotp"
            | "disableOwnMfa"
            | "enableOwnMfa"
    )
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

pub async fn run_op(ctx: &mut Ctx<'_>, cmd: &'static Cmd) -> Result<i32, CliError> {
    match cmd.op {
        "login" => login(ctx).await,
        "logout" => logout(ctx).await,
        "getCurrentIdentity" | "getOwnServiceToken" => whoami(ctx).await,
        "createUser" => create_user(ctx).await,
        "changeCurrentPassword" => change_password(ctx).await,
        "rotateCurrentTotp" => rotate_totp(ctx).await,
        "disableOwnMfa" => disable_mfa(ctx).await,
        "enableOwnMfa" => enable_mfa(ctx).await,
        other => Err(CliError::Internal(format!(
            "operação local sem código: {other}"
        ))),
    }
}

pub async fn run_local(ctx: &mut Ctx<'_>, words: &str) -> Result<i32, CliError> {
    match words {
        "version" => {
            ctx.emit(&Shown::Result {
                status: 200,
                data: object(&[("version", json!(env!("CARGO_PKG_VERSION")))]),
                etag: None,
            });
            Ok(EXIT_OK)
        }
        "profile add" => profile_add(ctx),
        "profile list" => profile_list(ctx),
        "profile use" => profile_use(ctx),
        "profile remove" => profile_remove(ctx),
        "token store" => token_store(ctx),
        "token forget" => token_forget(ctx),
        "doctor" => doctor(ctx).await,
        "status" => status(ctx).await,
        "tui" => crate::tui::run(ctx).await,
        "sync" => {
            let cmd = COMMANDS
                .iter()
                .find(|c| c.op == "createCollection")
                .ok_or_else(|| CliError::Internal("createCollection ausente".into()))?;
            run_api(ctx, cmd).await
        }
        other => Err(CliError::Internal(format!(
            "comando local sem código: {other}"
        ))),
    }
}

// ---- sessao ------------------------------------------------------------------------------------------------

fn prompt_text(ctx: &mut Ctx<'_>, label: &str) -> Result<String, CliError> {
    ctx.io
        .prompt_line(label)
        .map_err(|_| CliError::Interaction("entrada não lida".into()))
}

fn prompt_secret(ctx: &mut Ctx<'_>, label: &str) -> Result<Secret, CliError> {
    ctx.io
        .prompt_secret(label)
        .map_err(|_| CliError::Interaction("entrada não lida".into()))
}

/// O codigo TOTP so e exigido pelo SERVER enquanto o segundo fator da conta esta ligado (DEC-139): vazio = nao enviado.
fn optional_totp(ctx: &mut Ctx<'_>) -> Result<Option<Secret>, CliError> {
    ctx.io.err(
        "Deixe o código TOTP em branco se o segundo fator da conta estiver desligado.
",
    );
    let code = prompt_secret(ctx, "Código TOTP")?;
    Ok((!code.expose().is_empty()).then_some(code))
}

/// Senha nova pedida duas vezes (o eco esta desligado).
fn new_password(ctx: &mut Ctx<'_>) -> Result<Secret, CliError> {
    let first = prompt_secret(ctx, "Senha nova")?;
    let second = prompt_secret(ctx, "Repita a senha nova")?;
    if first != second {
        return Err(CliError::Input("as duas senhas não conferem".into()));
    }
    Ok(first)
}

/// Onde a sessao nova sera guardada: o perfil (criado se o `--server` o pede), o que ele tinha antes e o aviso de
/// que passou a apontar para outra origem. Definido ANTES de qualquer prompt: a senha so e digitada sabendo para
/// onde ela vai. A TUI (06-T5) usa o mesmo caminho para reautenticar.
pub(crate) struct SessionTarget {
    dir: std::path::PathBuf,
    pub name: String,
    profile: Profile,
    profiles: Profiles,
    pub moved_from: Option<String>,
}

pub(crate) fn session_target(ctx: &Ctx<'_>) -> Result<SessionTarget, CliError> {
    let dir = ctx.dir()?;
    let mut profiles = store::load_profiles(&dir)?;
    let name = ctx
        .profile_name(&profiles)
        .unwrap_or_else(|| "default".to_owned());
    if !valid_profile_name(&name) {
        return Err(CliError::Input(
            "nome de perfil inválido (use a-z, 0-9, - e _)".into(),
        ));
    }
    let server = ctx
        .text("server")
        .map(str::to_owned)
        .or_else(|| ctx.env.server.clone());
    let new_profile = |server: String, credential_store: String| Profile {
        server,
        ca_file: ctx.text("ca-file").map(str::to_owned),
        organization: ctx.text("organization").map(str::to_owned),
        credential_store,
    };
    let (profile, moved_from) = match (profiles.profiles.remove(&name), server) {
        // Outro SERVER: o CA e a organizacao do perfil antigo valem para o antigo e NAO sao herdados.
        (Some(existing), Some(server)) if !same_origin(&existing.server, &server) => {
            let from = existing.server.clone();
            (new_profile(server, existing.credential_store), Some(from))
        }
        (Some(mut existing), Some(server)) => {
            existing.server = server;
            (existing, None)
        }
        (Some(existing), None) => (existing, None),
        (None, Some(server)) => (
            new_profile(server, StoreKind::platform_default().name().to_owned()),
            None,
        ),
        (None, None) => {
            return Err(CliError::Input(
                "informe --server URL para criar o perfil".into(),
            ));
        }
    };
    Ok(SessionTarget {
        dir,
        name,
        profile,
        profiles,
        moved_from,
    })
}

/// So o token da sessao fica guardado (nunca a senha nem o TOTP), com a origem para a qual foi emitido.
pub(crate) fn save_session(
    mut target: SessionTarget,
    origin: &str,
    response: &tarantula_api_client::models::LoginResponse,
) -> Result<(), CliError> {
    let kind = StoreKind::parse(&target.profile.credential_store)?;
    let stored = Stored {
        origin: origin.to_owned(),
        kind: "session".into(),
        credential: response.token.clone(),
        expires_at_unix_seconds: Some(now() + response.expires_in),
    };
    store::save_credential(&target.dir, &target.name, kind, &stored)?;
    target
        .profiles
        .profiles
        .insert(target.name.clone(), target.profile);
    target
        .profiles
        .default
        .get_or_insert_with(|| target.name.clone());
    store::save_profiles(&target.dir, &target.profiles)
}

async fn login(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    ctx.require_tty("o login")?;
    let (client, _) = ctx.client(false)?;
    // O perfil e a ORIGEM ficam definidos e mostrados ANTES de qualquer prompt.
    let target = session_target(ctx)?;
    let name = target.name.clone();
    ctx.io.err(&format!(
        "Entrando em {} (perfil '{name}').\n",
        render::clean(client.origin())
    ));
    if let Some(from) = &target.moved_from {
        ctx.io.err(&format!(
            "ATENÇÃO: o perfil '{name}' apontava para {}; passa a apontar para a origem acima. O CA e a organização do perfil anterior NÃO foram mantidos (informe --ca-file e --organization se precisar).\n",
            render::clean(from)
        ));
    }
    let username = match ctx.text("username") {
        Some(name) => name.to_owned(),
        None => prompt_text(ctx, "Login")?,
    };
    let password = prompt_secret(ctx, "Senha")?;
    let totp = optional_totp(ctx)?;
    let info = format!(
        "tarantula-cli {} {}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS
    );
    let response = client
        .login(
            Some(&info),
            &LoginRequest {
                username,
                password,
                totp,
            },
        )
        .await?;
    save_session(target, client.origin(), &response)?;
    if response.must_change_password {
        ctx.io
            .err("A senha precisa ser trocada: execute `tarantula account password change`.\n");
    }
    ctx.emit(&Shown::Result {
        status: 200,
        data: object(&[
            ("profile", json!(name)),
            ("origin", json!(client.origin())),
            ("expires_in_seconds", json!(response.expires_in)),
            ("must_change_password", json!(response.must_change_password)),
        ]),
        etag: None,
    });
    Ok(EXIT_OK)
}

/// Encerra a sessao no SERVER e apaga a credencial local **mesmo se o SERVER nao responder** (avisa).
async fn logout(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    let dir = ctx.dir()?;
    let profiles = store::load_profiles(&dir)?;
    let name = ctx.profile_name(&profiles);
    let notified = match ctx.client(true) {
        Ok((client, _)) => match client.logout().await {
            Ok(()) => true,
            Err(error) => {
                ctx.io.err(&format!("Aviso: o SERVER não confirmou o logout ({}); a sessão pode seguir válida lá até expirar.\n", CliError::Api(error).report().title));
                false
            }
        },
        Err(error) => {
            ctx.io.err(&format!("Aviso: {}\n", error.report().title));
            false
        }
    };
    if let Some(name) = &name {
        store::forget_credential(&dir, name)?;
    }
    ctx.emit(&Shown::Result {
        status: 200,
        data: object(&[
            ("logged_out_locally", json!(name.is_some())),
            ("server_notified", json!(notified)),
        ]),
        etag: None,
    });
    Ok(EXIT_OK)
}

async fn whoami(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    let (client, _) = ctx.client(true)?;
    let (kind, data) = if ctx.service_token {
        (
            "service_token",
            crate::args::val(client.get_own_service_token().await?)?,
        )
    } else {
        (
            "session",
            crate::args::ver(client.get_current_identity().await?)?,
        )
    };
    let (Out::Value(data) | Out::Versioned(data, _)) = data else {
        return Err(CliError::Internal("whoami sem corpo".into()));
    };
    ctx.emit(&Shown::Whoami { kind, data });
    Ok(EXIT_OK)
}

async fn change_password(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    ctx.require_tty("a troca de senha")?;
    let (client, _) = ctx.client(true)?;
    let current = prompt_secret(ctx, "Senha atual")?;
    let new = new_password(ctx)?;
    let totp = optional_totp(ctx)?;
    client
        .change_current_password(&ChangeCurrentPasswordRequest {
            current_password: current,
            new_password: new,
            totp,
        })
        .await?;
    ctx.emit(&Shown::Empty { status: 204 });
    Ok(EXIT_OK)
}

/// Mostra o segredo TOTP novo UMA vez (base32 e URI `otpauth://`); sem QR (crate nova). Nunca vai a arquivo nem a JSON.
fn show_new_totp(ctx: &mut Ctx<'_>, account: &str, secret: &str) {
    let account: String = account
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    ctx.io.err(&format!(
        "Segredo TOTP novo (aparece UMA vez; cadastre-o no autenticador):\n  base32: {secret}\n  uri:    otpauth://totp/Tarantula:{account}?secret={secret}&issuer=Tarantula\n"
    ));
}

async fn rotate_totp(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    ctx.require_tty("a troca do TOTP")?;
    let (client, _) = ctx.client(true)?;
    let current_password = prompt_secret(ctx, "Senha atual")?;
    let current_totp = prompt_secret(ctx, "Código TOTP atual")?;
    let secret = totp_rs::Secret::generate().to_base32();
    show_new_totp(ctx, "conta", &secret);
    let new_totp = prompt_secret(ctx, "Código TOTP do segredo novo")?;
    client
        .rotate_current_totp(&RotateCurrentTotpRequest {
            current_password,
            current_totp,
            new_secret_base32: Secret::new(secret),
            new_totp,
        })
        .await?;
    ctx.emit(&Shown::Empty { status: 204 });
    Ok(EXIT_OK)
}

/// DEC-139: desliga o segundo fator da PROPRIA conta (senha atual e um codigo novo; o SERVER encerra as outras sessoes).
async fn disable_mfa(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    ctx.require_tty("desligar o segundo fator")?;
    let (client, _) = ctx.client(true)?;
    let current_password = prompt_secret(ctx, "Senha atual")?;
    let totp = prompt_secret(ctx, "Código TOTP atual")?;
    client
        .disable_own_mfa(&DisableOwnMfaRequest {
            current_password,
            totp,
        })
        .await?;
    ctx.emit(&Shown::Empty { status: 204 });
    Ok(EXIT_OK)
}

/// DEC-139: liga de novo com um segredo NOVO (mostrado uma vez) provado por um codigo do autenticador novo.
async fn enable_mfa(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    ctx.require_tty("ligar o segundo fator")?;
    let (client, _) = ctx.client(true)?;
    let current_password = prompt_secret(ctx, "Senha atual")?;
    let secret = totp_rs::Secret::generate().to_base32();
    show_new_totp(ctx, "conta", &secret);
    let new_totp = prompt_secret(ctx, "Código TOTP do segredo novo")?;
    client
        .enable_own_mfa(&EnableOwnMfaRequest {
            current_password,
            new_secret_base32: Secret::new(secret),
            new_totp,
        })
        .await?;
    ctx.emit(&Shown::Empty { status: 204 });
    Ok(EXIT_OK)
}

async fn create_user(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    ctx.require_tty("criar um usuário (senha e TOTP novos)")?;
    let (client, _) = ctx.client(true)?;
    let mut args = Args::default();
    // login, nome, e-mail e `is_global_administrator` vem do corpo (--data-file/--set); a senha e o TOTP, do prompt.
    let mut body = crate::app::json_body(ctx)?.unwrap_or_else(|| Value::Object(Map::new()));
    let Value::Object(map) = &mut body else {
        return Err(CliError::Input("o corpo deve ser um objeto JSON".into()));
    };
    map.entry("is_global_administrator")
        .or_insert(Value::Bool(false));
    let username = map
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or("novo-usuario")
        .to_owned();
    let password = new_password(ctx)?;
    let secret = totp_rs::Secret::generate().to_base32();
    show_new_totp(ctx, &username, &secret);
    let code = prompt_secret(ctx, "Código TOTP do segredo novo")?;
    let Value::Object(map) = &mut body else {
        unreachable!()
    };
    map.insert(
        "password".into(),
        Value::String(password.expose().to_owned()),
    );
    map.insert("totp_secret_base32".into(), Value::String(secret));
    map.insert("totp_code".into(), Value::String(code.expose().to_owned()));
    args.body = Some(body);
    let request: CreateUserRequest = args.body()?;
    let account = client.create_user(&request).await?;
    let data = serde_json::to_value(account)
        .map_err(|_| CliError::Internal("resposta não serializável".into()))?;
    ctx.emit(&render::from_value(201, data, None));
    Ok(EXIT_OK)
}

// ---- perfis e token ----------------------------------------------------------------------------------------

fn named(ctx: &Ctx<'_>) -> Result<String, CliError> {
    let name = ctx.text("name").unwrap_or_default().to_owned();
    if valid_profile_name(&name) {
        Ok(name)
    } else {
        Err(CliError::Usage(
            "nome de perfil inválido (use a-z, 0-9, - e _; até 32)".into(),
        ))
    }
}

fn profile_add(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    let name = named(ctx)?;
    let server = ctx
        .text("server")
        .ok_or_else(|| CliError::Usage("falta --server URL".into()))?
        .to_owned();
    Config::new(&server)?; // so a forma da URL (https://, ou http:// de loopback)
    let kind = match ctx.text("credential-store") {
        Some(text) => StoreKind::parse(text)?,
        None => StoreKind::platform_default(),
    };
    let dir = ctx.dir()?;
    let mut profiles = store::load_profiles(&dir)?;
    profiles.profiles.insert(
        name.clone(),
        Profile {
            server,
            ca_file: ctx.text("ca-file").map(str::to_owned),
            organization: ctx.text("organization").map(str::to_owned),
            credential_store: kind.name().to_owned(),
        },
    );
    profiles.default.get_or_insert(name.clone());
    store::save_profiles(&dir, &profiles)?;
    ctx.emit(&Shown::Result {
        status: 200,
        data: object(&[
            ("profile", json!(name)),
            ("credential_store", json!(kind.name())),
        ]),
        etag: None,
    });
    Ok(EXIT_OK)
}

fn profile_list(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    let profiles = store::load_profiles(&ctx.dir()?)?;
    let data = profiles
        .profiles
        .iter()
        .map(|(name, p)| {
            json!({"name": name, "server": p.server, "organization": p.organization, "credential_store": p.credential_store, "default": profiles.default.as_deref() == Some(name)})
        })
        .collect();
    ctx.emit(&Shown::List {
        data,
        next_cursor: None,
        truncated: false,
    });
    Ok(EXIT_OK)
}

fn profile_use(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    let name = named(ctx)?;
    let dir = ctx.dir()?;
    let mut profiles = store::load_profiles(&dir)?;
    if !profiles.profiles.contains_key(&name) {
        return Err(CliError::NotFound(format!("o perfil '{name}' não existe")));
    }
    profiles.default = Some(name.clone());
    store::save_profiles(&dir, &profiles)?;
    ctx.emit(&Shown::Result {
        status: 200,
        data: object(&[("default", json!(name))]),
        etag: None,
    });
    Ok(EXIT_OK)
}

fn profile_remove(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    let name = named(ctx)?;
    let dir = ctx.dir()?;
    let mut profiles = store::load_profiles(&dir)?;
    if profiles.profiles.remove(&name).is_none() {
        return Err(CliError::NotFound(format!("o perfil '{name}' não existe")));
    }
    if profiles.default.as_deref() == Some(&name) {
        profiles.default = None;
    }
    store::forget_credential(&dir, &name)?;
    store::save_profiles(&dir, &profiles)?;
    ctx.emit(&Shown::Result {
        status: 200,
        data: object(&[("removed", json!(name))]),
        etag: None,
    });
    Ok(EXIT_OK)
}

fn profile_of<'a>(
    ctx: &Ctx<'_>,
    profiles: &'a Profiles,
) -> Result<(String, &'a Profile), CliError> {
    let name = ctx.profile_name(profiles).ok_or_else(|| {
        CliError::Input("nenhum perfil: crie um com `tarantula profile add`".into())
    })?;
    let profile = profiles.profiles.get(&name).ok_or_else(|| {
        CliError::NotFound(format!("o perfil '{}' não existe", render::clean(&name)))
    })?;
    Ok((name, profile))
}

/// `token store`: guarda um token de servico (`--token-stdin` ou `--token-file`) para o perfil.
fn token_store(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    if ctx.flag("token-stdin") == ctx.text("token-file").is_some() && ctx.env.token_file.is_none() {
        return Err(CliError::Usage(
            "informe exatamente uma fonte do token: --token-stdin ou --token-file".into(),
        ));
    }
    let dir = ctx.dir()?;
    let profiles = store::load_profiles(&dir)?;
    let (name, profile) = profile_of(ctx, &profiles)?;
    let server = ctx
        .text("server")
        .map_or_else(|| profile.server.clone(), str::to_owned);
    let kind = StoreKind::parse(&profile.credential_store)?;
    let token = if ctx.flag("token-stdin") {
        crate::io::secret_from_stdin(ctx.io)?
    } else {
        let path = ctx
            .text("token-file")
            .map(str::to_owned)
            .or_else(|| ctx.env.token_file.clone())
            .unwrap_or_default();
        crate::io::one_line(&store::read_private(std::path::Path::new(&path))?)?
    };
    // Confere a forma e a origem antes de guardar: `Config::credential` recusa o que nao e sessao nem token de servico.
    let config = Config::new(&server)?.credential(token.clone(), None)?;
    let stored = Stored {
        origin: config.origin(),
        kind: "service_token".into(),
        credential: token,
        expires_at_unix_seconds: None,
    };
    store::save_credential(&dir, &name, kind, &stored)?;
    ctx.emit(&Shown::Result {
        status: 200,
        data: object(&[("profile", json!(name)), ("origin", json!(stored.origin))]),
        etag: None,
    });
    Ok(EXIT_OK)
}

fn token_forget(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    let dir = ctx.dir()?;
    let profiles = store::load_profiles(&dir)?;
    let (name, _) = profile_of(ctx, &profiles)?;
    store::forget_credential(&dir, &name)?;
    ctx.emit(&Shown::Result {
        status: 200,
        data: object(&[("forgotten", json!(name))]),
        etag: None,
    });
    Ok(EXIT_OK)
}

// ---- doctor e status ---------------------------------------------------------------------------------------

/// Diagnostico do CLIENTE (nao e o `tarantula-server doctor`): perfil, URL, credencial, TLS/alcance, versao da API.
async fn doctor(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    let mut checks: Vec<(Check, i32)> = Vec::new();
    let mut push =
        |id: &'static str, status: &'static str, detail_code: &'static str, exit: i32| {
            checks.push((
                Check {
                    id,
                    status,
                    detail_code,
                },
                exit,
            ))
        };
    let dir = ctx.dir()?;
    match store::load_profiles(&dir) {
        Ok(profiles) => match ctx.profile_name(&profiles) {
            Some(name) if profiles.profiles.contains_key(&name) => {
                push("profile", "ok", "profile_found", 0)
            }
            Some(_) => push("profile", "fail", "profile_missing", 3),
            None => push("profile", "warn", "no_profile", 0),
        },
        Err(error) => push("profile", "fail", "profiles_unreadable", error.exit_code()),
    }
    let client = ctx.client(true);
    let anonymous = ctx.client(false);
    match &anonymous {
        Ok(_) => push("server_url", "ok", "url_valid", 0),
        Err(error) => push("server_url", "fail", "url_invalid", error.exit_code()),
    }
    match &client {
        Ok(_) => {
            push("credential", "ok", "credential_present", 0);
            push("store_permissions", "ok", "store_private", 0);
        }
        Err(CliError::NoCredential) => push("credential", "fail", "no_credential", 4),
        Err(CliError::StoreInsecure(_)) => {
            push("store_permissions", "fail", "credential_store_insecure", 4)
        }
        Err(error) => push(
            "credential",
            "fail",
            "credential_unusable",
            error.exit_code(),
        ),
    }
    if let Ok((api, _)) = &anonymous {
        match api.api_info().await {
            Ok(info) if info.api_version == "v1" => push("api_version", "ok", "api_v1", 0),
            Ok(_) => push("api_version", "fail", "unsupported_api_version", 10),
            Err(error) => {
                let report = CliError::Api(error).report();
                push(
                    "api_version",
                    "fail",
                    if report.code == "unavailable" {
                        "server_unreachable"
                    } else {
                        "api_unreadable"
                    },
                    report.exit_code,
                );
            }
        }
    } else {
        push("api_version", "skipped", "no_server", 0);
    }
    push("clock", "skipped", "date_header_unavailable", 0);
    if let Ok((api, _)) = &client {
        let checked = if ctx.service_token {
            api.get_own_service_token().await.map(drop)
        } else {
            api.get_current_identity().await.map(drop)
        };
        match checked {
            Ok(()) => push("authenticated", "ok", "credential_accepted", 0),
            Err(error) => push(
                "authenticated",
                "fail",
                "credential_rejected",
                CliError::Api(error).exit_code(),
            ),
        }
    } else {
        push("authenticated", "skipped", "no_credential", 0);
    }
    let exit = checks
        .iter()
        .find(|(c, _)| c.status == "fail")
        .map_or(EXIT_OK, |(_, exit)| *exit);
    ctx.emit(&Shown::Doctor {
        checks: checks.into_iter().map(|(c, _)| c).collect(),
    });
    Ok(exit)
}

/// Resumo: SERVER (handshake), agentes e ativos. `GET /healthz/ready` nao esta no `api-client`: o handshake `GET /api/v1`
/// faz as vezes (divida declarada).
async fn status(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    let (client, org) = ctx.client(true)?;
    let info = client.api_info().await?;
    let mut data = Map::new();
    data.insert(
        "server".into(),
        json!({"name": info.name, "api_version": info.api_version}),
    );
    if let Some(org) = org {
        let org = crate::app::resolve_org(&client, &org).await?;
        let args = Args {
            org: Some(org),
            ..Args::default()
        };
        for (key, op) in [
            ("agents", "listStatusAgents"),
            ("assets", "summarizeOrganizationAssets"),
        ] {
            if let Out::Value(value) | Out::Versioned(value, _) =
                dispatch::call(&client, op, &args).await?
            {
                data.insert(key.into(), value);
            }
        }
    }
    ctx.emit(&Shown::Result {
        status: 200,
        data: Value::Object(data),
        etag: None,
    });
    Ok(EXIT_OK)
}

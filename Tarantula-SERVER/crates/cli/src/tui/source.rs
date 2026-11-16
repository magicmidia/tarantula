//! De onde a TUI tira os dados: a mesma camada de despacho da CLI (`dispatch::call`) sobre o `api-client`. Nenhum
//! outro caminho de rede. O trait existe para os testes trocarem o SERVER por um falso sem rede.

use tarantula_api_client::{
    Client, IdempotencyKey, Secret,
    models::{
        ChangeCurrentPasswordRequest, CreateUserRequest, DisableOwnMfaRequest, EnableOwnMfaRequest,
        LoginRequest, RotateCurrentTotpRequest,
    },
};

use crate::{
    app::Ctx,
    args::{Args, Out, val, ver},
    dispatch,
    error::CliError,
    local, store,
};

/// O que o login devolve alem do sucesso (a CLI o avisa em `tarantula login`).
#[derive(Clone, Copy, Debug, Default)]
pub struct LoginDone {
    pub must_change_password: bool,
}

#[allow(async_fn_in_trait)]
pub trait Source {
    /// A origem para a qual as credenciais valem (mostrada antes de pedir a senha).
    fn origin(&self) -> String;
    /// Chama uma operacao. `key` reaproveita a chave de idempotencia de uma tentativa de desfecho desconhecido.
    async fn call(&mut self, op: &str, args: &Args, key: Option<&str>) -> Result<Out, CliError>;
    /// Autentica e guarda a sessao (como `tarantula login`); a TUI passa a usar a credencial nova.
    async fn login(
        &mut self,
        username: String,
        password: Secret,
        totp: Secret,
    ) -> Result<LoginDone, CliError>;
    /// Encerra a sessao no SERVER e apaga a credencial local mesmo se o SERVER nao responder.
    async fn logout(&mut self) -> Result<(), CliError>;
}

/// Um cliente ja autenticado (ou nao): os testes e a TUI sem perfil gravavel usam este.
pub struct ClientSource {
    pub client: Client,
}

impl ClientSource {
    pub fn new(client: Client) -> Self {
        Self { client }
    }
}

/// As operacoes que a CLI trata em `local.rs` em vez de `dispatch` (o corpo das de segredo vem montado pela TUI).
async fn call_with(client: &Client, op: &str, args: &Args) -> Result<Out, CliError> {
    match op {
        "getCurrentIdentity" => ver(client.get_current_identity().await?),
        "getOwnServiceToken" => val(client.get_own_service_token().await?),
        "changeCurrentPassword" => {
            let request: ChangeCurrentPasswordRequest = args.body()?;
            client.change_current_password(&request).await?;
            Ok(Out::Empty)
        }
        "rotateCurrentTotp" => {
            let request: RotateCurrentTotpRequest = args.body()?;
            client.rotate_current_totp(&request).await?;
            Ok(Out::Empty)
        }
        "disableOwnMfa" => {
            let request: DisableOwnMfaRequest = args.body()?;
            client.disable_own_mfa(&request).await?;
            Ok(Out::Empty)
        }
        "enableOwnMfa" => {
            let request: EnableOwnMfaRequest = args.body()?;
            client.enable_own_mfa(&request).await?;
            Ok(Out::Empty)
        }
        "createUser" => {
            let request: CreateUserRequest = args.body()?;
            val(client.create_user(&request).await?)
        }
        "logout" => {
            client.logout().await?;
            Ok(Out::Empty)
        }
        _ => dispatch::call(client, op, args).await,
    }
}

async fn run(client: &Client, op: &str, args: &Args, key: Option<&str>) -> Result<Out, CliError> {
    match key {
        Some(key) => {
            let with_key = client.with_idempotency_key(IdempotencyKey::new(key)?);
            call_with(&with_key, op, args).await
        }
        None => call_with(client, op, args).await,
    }
}

impl Source for ClientSource {
    fn origin(&self) -> String {
        self.client.origin().to_owned()
    }

    async fn call(&mut self, op: &str, args: &Args, key: Option<&str>) -> Result<Out, CliError> {
        run(&self.client, op, args, key).await
    }

    async fn login(&mut self, _: String, _: Secret, _: Secret) -> Result<LoginDone, CliError> {
        Err(CliError::Interaction(
            "esta TUI não tem perfil para guardar a sessão: use `tarantula login`".into(),
        ))
    }

    async fn logout(&mut self) -> Result<(), CliError> {
        self.client.logout().await.map_err(CliError::from)
    }
}

/// A fonte real: o cliente do perfil, e o perfil e o armazenamento protegido da CLI para reautenticar.
pub struct CtxSource<'a, 'b> {
    pub ctx: &'a mut Ctx<'b>,
    pub client: Client,
}

impl Source for CtxSource<'_, '_> {
    fn origin(&self) -> String {
        self.client.origin().to_owned()
    }

    async fn call(&mut self, op: &str, args: &Args, key: Option<&str>) -> Result<Out, CliError> {
        run(&self.client, op, args, key).await
    }

    async fn login(
        &mut self,
        username: String,
        password: Secret,
        totp: Secret,
    ) -> Result<LoginDone, CliError> {
        // Como `tarantula login`: o perfil e a origem ficam definidos antes; so o token da sessao e guardado.
        let (anonymous, _) = self.ctx.client(false)?;
        let target = local::session_target(self.ctx)?;
        let info = format!(
            "tarantula-tui {} {}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS
        );
        let response = anonymous
            .login(
                Some(&info),
                &LoginRequest {
                    username,
                    password,
                    // Vazio = sem codigo (o segundo fator da conta esta desligado, DEC-139).
                    totp: (!totp.expose().is_empty()).then_some(totp),
                },
            )
            .await?;
        local::save_session(target, anonymous.origin(), &response)?;
        self.client = self.ctx.client(true)?.0;
        Ok(LoginDone {
            must_change_password: response.must_change_password,
        })
    }

    async fn logout(&mut self) -> Result<(), CliError> {
        let notified = self.client.logout().await;
        let dir = self.ctx.dir()?;
        let profiles = store::load_profiles(&dir)?;
        if let Some(name) = self.ctx.profile_name(&profiles) {
            store::forget_credential(&dir, &name)?;
        }
        // A sessao acabou aqui, o SERVER tendo confirmado ou nao: o cliente em memoria deixa de levar o token (a
        // proxima chamada vai sem credencial e o proximo login poe o novo).
        self.client = self.ctx.client(false)?.0;
        notified.map_err(CliError::from)
    }
}

//! `tarantula tui` (06-T5): a interface de terminal do SERVER. Cliente puro da API comum, como a CLI: usa o mesmo
//! despacho (`dispatch::call`) sobre o `api-client`, sem regra propria, sem cache de autorizacao e sem fila de
//! mudancas. A estrutura do menu e a da WEB; a aparencia nao (nenhuma mudanca visual e decidida aqui).
//!
//! - `registry`: as telas e o manifesto `parity.json` (`tui` = `tela:classe`);
//! - `app`: estado e teclado, sem rede nem terminal (testavel com teclas simuladas);
//! - `view`: o desenho com `ratatui` (backend de teste nos testes);
//! - `forms`/`input`: formularios tipados e campos mascarados;
//! - `source`: de onde vem os dados (o `api-client`); `term`: o terminal real e a restauracao.

pub mod app;
pub mod forms;
mod forms_data;
pub mod input;
pub mod registry;
pub mod source;
pub mod term;
pub mod text;
pub mod view;

#[cfg(test)]
mod tests;

use std::{io, time::Duration};

use ratatui_core::{backend::Backend, terminal::Terminal};
use ratatui_crossterm::CrosstermBackend;

use self::{
    app::{App, Outcome, Overlay, Task},
    source::{CtxSource, Source},
    term::{CrosstermControl, CrosstermEvents, Events, Guard},
    text::Theme,
};
use crate::{app::Ctx, error::CliError};

/// Executa uma tarefa no SERVER e devolve o resultado.
pub async fn execute<S: Source>(source: &mut S, task: Task) -> Outcome {
    match task {
        Task::Call(request) => {
            let result = source
                .call(request.op, &request.args, request.key.as_deref())
                .await;
            Outcome::Call(request, result)
        }
        Task::Login {
            username,
            password,
            totp,
        } => Outcome::Login(source.login(username, password, totp).await),
        Task::Logout => Outcome::Logout(source.logout().await),
    }
}

/// Executa a cadeia de tarefas que um evento (ou o inicio) disparou ate nao haver mais nenhuma; `draw` mostra o
/// estado "carregando" antes de cada chamada. Devolve se chamou o SERVER (a entrada pendente deve ser descartada).
pub async fn drain<S: Source>(
    app: &mut App,
    source: &mut S,
    first: Option<Task>,
    mut draw: impl FnMut(&App),
) -> bool {
    let mut task = first;
    let mut ran = false;
    while let Some(current) = task.take() {
        ran = true;
        draw(app);
        let outcome = execute(source, current).await;
        task = app.finish(outcome);
        if task.is_none() {
            task = app.background();
        }
    }
    ran
}

/// Entrada que ja chegou e nao foi lida nao vale: durante uma chamada sincrona ao SERVER a TUI nao le teclas, e o que
/// foi digitado (ou colado, no console que entrega a colagem como teclas) seria tratado DEPOIS, como resposta a uma
/// tela que a pessoa nunca viu, inclusive a uma confirmacao `[s/N]`. Descarta tambem ao abrir uma confirmacao. Um
/// Ctrl+C entre as descartadas nao se perde: a pessoa quis sair.
fn settle<E: Events>(app: &mut App, events: &mut E, ran: bool) -> io::Result<()> {
    if (ran || matches!(app.overlay, Overlay::Confirm(_))) && events.discard_pending()? {
        app.quit = Some(0);
    }
    Ok(())
}

/// O laco: desenha, espera uma tecla (200 ms) e trata. Sai com o codigo de `App::quit`.
pub async fn event_loop<B, S, E>(
    terminal: &mut Terminal<B>,
    app: &mut App,
    source: &mut S,
    events: &mut E,
    first: Option<Task>,
) -> io::Result<i32>
where
    B: Backend,
    B::Error: std::fmt::Display,
    S: Source,
    E: Events,
{
    let failure: std::cell::RefCell<Option<io::Error>> = std::cell::RefCell::new(None);
    let mut draw = |app: &App| {
        if let Err(error) = terminal.draw(|frame| view::draw(frame, app)) {
            *failure.borrow_mut() = Some(io::Error::other(error.to_string()));
        }
    };
    let ran = drain(app, source, first, &mut draw).await;
    settle(app, events, ran)?;
    loop {
        draw(app);
        if let Some(error) = failure.borrow_mut().take() {
            return Err(error);
        }
        if let Some(code) = app.quit {
            return Ok(code);
        }
        // O poll curto faz o desenho acompanhar o redimensionamento mesmo quando o terminal nao avisa (conhost).
        if let Some(event) = events.next(Duration::from_millis(200))? {
            let task = app.handle(&event);
            let ran = drain(app, source, task, &mut draw).await;
            settle(app, events, ran)?;
        }
    }
}

/// O ponto de entrada de `tarantula tui`.
pub async fn run(ctx: &mut Ctx<'_>) -> Result<i32, CliError> {
    if !ctx.io.is_tty() {
        return Err(CliError::Interaction(
            "a TUI exige um terminal (TTY) na entrada e na saída; para automação use a CLI (`tarantula --help`)".into(),
        ));
    }
    let term = std::env::var("TERM").unwrap_or_default();
    if term == "dumb" {
        return Err(CliError::Interaction(
            "TERM=dumb: este terminal não suporta a TUI; use a CLI (`tarantula --help`)".into(),
        ));
    }
    let theme = Theme::from_env(ctx.flag("no-color"), &|name| std::env::var(name).ok());
    let (client, org, needs_login) = match ctx.client(true) {
        Ok((client, org)) => (client, org, false),
        // Sem credencial a TUI abre no login (com a origem a vista); qualquer outro erro e do perfil e para aqui.
        Err(CliError::NoCredential) => {
            let (client, org) = ctx.client(false)?;
            (client, org, true)
        }
        Err(error) => return Err(error),
    };
    let mut app = App::new(theme, org, client.origin().to_owned());
    if needs_login {
        // Como `tarantula login`: se o perfil apontava para outra origem, o aviso sai ANTES da senha.
        app.moved_from = crate::local::session_target(ctx)
            .ok()
            .and_then(|target| target.moved_from);
    }
    let first = app.start(needs_login);
    let mut source = CtxSource { ctx, client };
    term::install_panic_hook();
    let internal = |error: io::Error| CliError::Internal(format!("falha de terminal: {error}"));
    let guard = Guard::enter(CrosstermControl).map_err(internal)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout())).map_err(internal)?;
    let result = event_loop(
        &mut terminal,
        &mut app,
        &mut source,
        &mut CrosstermEvents,
        first,
    )
    .await;
    drop(terminal);
    drop(guard);
    result.map_err(internal)
}

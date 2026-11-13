//! A TUI contra o SERVER REAL (06-T5): o `router()` do SERVER num soquete de loopback, um PostgreSQL descartavel
//! (`TARANTULA_TEST_REQUIRE_DB=1`) e o estado da TUI (`App`) dirigido por teclas simuladas sobre o `api-client`
//! verdadeiro, desenhado em `TestBackend`. Sem mock do SERVER: o `403`, o `412` e o segredo emitido sao os dele.

#[path = "../../../tests/common/mod.rs"]
mod common;
#[path = "../../../tests/org_fixture/mod.rs"]
mod org_fixture;

use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
};

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use org_fixture::{Env, Person};
use ratatui_core::{backend::TestBackend, terminal::Terminal};
use serde_json::{Value, json};
use tarantula_api_client::{Client, Config, Revision, Secret};
use tarantula_cli::{
    args::{Args, Out},
    tui::{
        app::{App, Overlay, State},
        drain,
        forms::Role,
        registry,
        source::{ClientSource, Source},
        text::Theme,
        view,
    },
};

static SLOTS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();

struct Scene {
    _slot: tokio::sync::OwnedSemaphorePermit,
    env: Env,
    addr: SocketAddr,
    _server: tokio::task::JoinHandle<()>,
    org: String,
    admin: Person,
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
    let org = env.org("tui").await;
    let admin = env
        .person("tui-admin", Some((&org, "organization_administrator")))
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
        _server: server,
        org,
        admin,
    })
}

impl Scene {
    fn client(&self, token: &str) -> Client {
        Client::new(
            Config::new(&format!("http://{}", self.addr))
                .unwrap()
                .credential(Secret::new(token), None)
                .unwrap(),
        )
        .unwrap()
    }

    /// O TOTP e de uso unico por passo: liberamos o passo do usuario antes de cada uso que o consome.
    async fn free_totp(&self, who: &Person) {
        let mut tx = self.env.owner().await;
        sqlx::query("UPDATE tarantula.users SET last_totp_step=0 WHERE id=$1")
            .bind(&who.id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

struct Tui {
    app: App,
    src: ClientSource,
}

fn key(code: KeyCode) -> Event {
    Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
}

impl Tui {
    async fn open(scene: &Scene, who: &Person) -> Self {
        let src = ClientSource::new(scene.client(&who.token));
        let mut app = App::new(Theme::PLAIN, Some(scene.org.clone()), src.origin());
        let first = app.start(false);
        let mut tui = Self { app, src };
        drain(&mut tui.app, &mut tui.src, first, |_| {}).await;
        tui
    }

    async fn send(&mut self, event: Event) {
        let task = self.app.handle(&event);
        drain(&mut self.app, &mut self.src, task, |_| {}).await;
    }

    async fn press(&mut self, code: KeyCode) {
        self.send(key(code)).await;
    }

    async fn chars(&mut self, text: &str) {
        for c in text.chars() {
            self.press(KeyCode::Char(c)).await;
        }
    }

    async fn ctrl(&mut self, c: char) {
        self.send(Event::Key(KeyEvent::new(
            KeyCode::Char(c),
            KeyModifiers::CONTROL,
        )))
        .await;
    }

    async fn section(&mut self, group: &str, screen: &str) {
        let g = registry::GROUPS
            .iter()
            .position(|(id, _)| *id == group)
            .unwrap();
        let s = registry::sections(group)
            .iter()
            .position(|s| s.id == screen)
            .unwrap();
        let task = self.app.enter_group(g, s);
        drain(&mut self.app, &mut self.src, task, |_| {}).await;
    }

    async fn pick_action(&mut self, words: &str) {
        self.press(KeyCode::Char('a')).await;
        let index = self
            .app
            .actions()
            .iter()
            .position(|(c, _)| c.words == words)
            .unwrap_or_else(|| panic!("ação {words} não existe"));
        for _ in 0..index {
            self.press(KeyCode::Down).await;
        }
        self.press(KeyCode::Enter).await;
    }

    async fn focus(&mut self, label: &str) {
        for _ in 0..40 {
            let focused = match &self.app.overlay {
                Overlay::Form(form) => form.fields[form.focus].label == label,
                _ => panic!("sem formulário:\n{}", self.screen()),
            };
            if focused {
                return;
            }
            self.press(KeyCode::Tab).await;
        }
        panic!("campo {label} não achado");
    }

    fn screen(&self) -> String {
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|f| view::draw(f, &self.app)).unwrap();
        view::rows_of(terminal.backend().buffer()).join("\n")
    }
}

fn args(org: &str, path: &[&str]) -> Args {
    Args {
        org: Some(org.to_owned()),
        path: path.iter().map(|p| (*p).to_owned()).collect(),
        ..Args::default()
    }
}

#[tokio::test]
async fn an_asset_edited_while_another_session_changed_it_gets_a_412_and_nothing_is_overwritten() {
    let Some(scene) = scene().await else { return };
    let mut t = Tui::open(&scene, &scene.admin).await;
    // Cria o ativo pela TUI (o SERVER responde 201; "concluido" so aparece depois disso).
    t.section("devices", "devices.list").await;
    t.pick_action("assets create").await;
    t.focus("hostname").await;
    t.chars("sw-live").await;
    t.ctrl('s').await;
    let text = t.screen();
    assert!(
        text.contains("[OK] concluído (confirmado pelo SERVER)"),
        "{text}"
    );
    t.press(KeyCode::Enter).await; // fecha e recarrega
    assert!(t.screen().contains("sw-live"), "{}", t.screen());
    t.press(KeyCode::Enter).await; // abre o item
    let id = t.app.top().unwrap().ctx["asset-id"].clone();
    // Outra sessao da mesma pessoa altera o ativo depois que a TUI o leu.
    let other_token = scene.env.session(&scene.admin.id).await;
    let mut other = ClientSource::new(scene.client(&other_token));
    let current = other
        .call(
            "getOrganizationAsset",
            &args(&scene.org, &[id.as_str()]),
            None,
        )
        .await
        .unwrap();
    let Out::Versioned(_, etag) = current else {
        panic!("sem ETag")
    };
    let mut update = args(&scene.org, &[id.as_str()]);
    update.rev = Some(Revision::parse(&etag).unwrap());
    update.body = Some(json!({"display_name": "da outra sessao"}));
    other
        .call("updateOrganizationAsset", &update, None)
        .await
        .expect("a outra sessão atualiza");
    // A TUI edita com a revisao que leu: o SERVER recusa (412) e a TUI diz isso.
    t.pick_action("assets update").await;
    t.focus("display_name").await;
    t.chars("da TUI").await;
    t.ctrl('s').await;
    let text = t.screen();
    assert!(
        text.contains("412") && text.contains("Alterado por outra pessoa"),
        "{text}"
    );
    // Nada foi sobrescrito: o SERVER guarda o valor da outra sessao.
    let Out::Versioned(stored, _) = other
        .call(
            "getOrganizationAsset",
            &args(&scene.org, &[id.as_str()]),
            None,
        )
        .await
        .unwrap()
    else {
        panic!("sem ETag")
    };
    assert_eq!(stored["display_name"], "da outra sessao");
    // Fechar recarrega; a edicao seguinte parte da revisao nova e passa (controle positivo).
    t.press(KeyCode::Enter).await;
    assert!(t.screen().contains("da outra sessao"), "{}", t.screen());
    t.pick_action("assets update").await;
    t.focus("display_name").await;
    t.send(Event::Key(KeyEvent::new(
        KeyCode::Char('u'),
        KeyModifiers::CONTROL,
    )))
    .await;
    t.chars("da TUI").await;
    t.ctrl('s').await;
    assert!(t.screen().contains("[OK] concluído"), "{}", t.screen());
    let Out::Versioned(stored, _) = other
        .call(
            "getOrganizationAsset",
            &args(&scene.org, &[id.as_str()]),
            None,
        )
        .await
        .unwrap()
    else {
        panic!("sem ETag")
    };
    assert_eq!(stored["display_name"], "da TUI");
}

#[tokio::test]
async fn revoking_another_session_from_the_security_screen_ends_it_on_the_server() {
    let Some(scene) = scene().await else { return };
    let other_token = scene.env.session(&scene.admin.id).await;
    let mut other = ClientSource::new(scene.client(&other_token));
    other
        .call("getCurrentIdentity", &Args::default(), None)
        .await
        .expect("controle positivo: a outra sessão vale");
    let mut t = Tui::open(&scene, &scene.admin).await;
    t.section("settings", "settings.security").await;
    t.pick_action("account sessions list").await;
    // Escolhe a linha que nao e a sessao atual.
    let view = t.app.top().unwrap();
    let State::List(list) = &view.state else {
        panic!("sem lista:\n{}", t.screen())
    };
    assert!(list.items.len() >= 2, "{}", t.screen());
    let index = list
        .items
        .iter()
        .position(|s| s["current"] == Value::Bool(false))
        .expect("a outra sessão");
    for _ in 0..index {
        t.press(KeyCode::Down).await;
    }
    t.pick_action("account sessions revoke").await;
    assert!(t.screen().contains("Confirma? [s/N]"), "{}", t.screen());
    t.press(KeyCode::Char('s')).await;
    assert!(t.screen().contains("[OK] concluído"), "{}", t.screen());
    let Err(denied) = other
        .call("getCurrentIdentity", &Args::default(), None)
        .await
    else {
        panic!("a sessão revogada ainda vale")
    };
    assert_eq!(denied.report().exit_code, 4, "o SERVER encerrou a sessão");
    // A sessao da TUI segue valida (revogou outra, nao a propria).
    let mut check = Tui::open(&scene, &scene.admin).await;
    assert!(check.app.identity.is_some());
    check.press(KeyCode::Char('q')).await;
}

#[tokio::test]
async fn an_issued_service_token_is_shown_once_and_the_second_look_does_not_have_it() {
    let Some(scene) = scene().await else { return };
    let mut admin = ClientSource::new(scene.client(&scene.admin.token));
    let mut create = args(&scene.org, &[]);
    create.body = Some(json!({"name": "ci", "role": "reader", "scopes": ["site.read"]}));
    admin
        .call("createServiceAccount", &create, None)
        .await
        .expect("conta de serviço");
    scene.free_totp(&scene.admin).await;
    let mut t = Tui::open(&scene, &scene.admin).await;
    t.section("settings", "settings.service-accounts").await;
    assert!(t.screen().contains("ci"), "{}", t.screen());
    t.pick_action("service-accounts tokens issue").await;
    t.focus("Código TOTP").await;
    t.chars(&common::totp_code(&scene.admin.username, common::now()))
        .await;
    t.ctrl('s').await;
    let text = t.screen();
    assert!(text.contains("UMA vez") && text.contains("tsa_"), "{text}");
    // O valor vem em linha propria (sem prefixo) e inteiro em 80 colunas.
    let token: String = text
        .lines()
        .find_map(|l| l.find("tsa_").map(|i| &l[i..]))
        .unwrap()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    // (Um token cortado nao valeria: o controle positivo abaixo o usa contra o SERVER real.)
    assert!(token.starts_with("tsa_"), "{token:?}");
    // Controle positivo: o valor mostrado e um token de verdade.
    let mut service = ClientSource::new(scene.client(&token));
    service
        .call("getOwnServiceToken", &Args::default(), None)
        .await
        .expect("o token mostrado vale");
    // Fechar e olhar de novo: nenhuma tela traz o valor.
    t.press(KeyCode::Enter).await;
    assert!(!t.screen().contains(&token), "{}", t.screen());
    t.press(KeyCode::Enter).await; // abre a conta (detalhe)
    t.pick_action("service-accounts tokens list").await;
    assert!(
        !t.screen().contains(&token),
        "a listagem nunca traz o valor"
    );
}

#[tokio::test]
async fn the_server_denies_a_reader_with_403_and_the_tui_shows_the_403() {
    let Some(scene) = scene().await else { return };
    let reader = scene
        .env
        .person("tui-reader", Some((&scene.org, "reader")))
        .await;
    let mut t = Tui::open(&scene, &reader).await;
    t.section("settings", "settings.sites").await;
    t.pick_action("sites create").await;
    t.focus("name").await;
    t.chars("Filial").await;
    t.ctrl('s').await;
    let text = t.screen();
    assert!(text.contains("[FALHA]") && text.contains("403"), "{text}");
    assert!(text.contains("negou"), "{text}");
    // Controle positivo: o administrador cria o mesmo site.
    let mut admin = Tui::open(&scene, &scene.admin).await;
    admin.section("settings", "settings.sites").await;
    admin.pick_action("sites create").await;
    admin.focus("name").await;
    admin.chars("Filial").await;
    admin.ctrl('s').await;
    assert!(
        admin.screen().contains("[OK] concluído"),
        "{}",
        admin.screen()
    );
    let _ = Role::Rev;
}

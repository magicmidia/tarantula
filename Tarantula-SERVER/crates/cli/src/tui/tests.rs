//! Testes da TUI (06-T5): teclas simuladas sobre o estado (`App`), um SERVER de mentira (`Fake`, que registra cada
//! chamada) e o desenho em `TestBackend` (texto, sem cor). O que importa aqui e o que a TUI ENVIA e o que ela MOSTRA
//! em falha de negocio, seguranca e perda de dado; nada cosmetico.

use std::{cell::RefCell, collections::VecDeque, io, rc::Rc};

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui_core::{backend::TestBackend, terminal::Terminal};
use serde_json::{Value, json};
use tarantula_api_client::{
    Error, IdempotencyKey, Problem, ProblemKind, Secret, TransportError, TransportKind,
};

use super::{
    app::{App, Overlay, Task},
    drain,
    source::{LoginDone, Source},
    term::{Control, Events, Guard},
    text::Theme,
    view,
};
use crate::{
    args::{Args, Out},
    error::CliError,
};

#[derive(Clone, Debug)]
struct Call {
    op: String,
    args: Args,
    key: Option<String>,
}

type Handler = Box<dyn FnMut(&str, &Args) -> Option<Result<Out, CliError>>>;

struct Fake {
    log: Rc<RefCell<Vec<Call>>>,
    handler: Handler,
    login_result: Option<Result<LoginDone, CliError>>,
}

impl Source for Fake {
    fn origin(&self) -> String {
        "http://127.0.0.1:9".into()
    }

    async fn call(&mut self, op: &str, args: &Args, key: Option<&str>) -> Result<Out, CliError> {
        self.log.borrow_mut().push(Call {
            op: op.to_owned(),
            args: args.clone(),
            key: key.map(str::to_owned),
        });
        if let Some(answer) = (self.handler)(op, args) {
            return answer;
        }
        base(op, args)
    }

    async fn login(&mut self, _: String, _: Secret, _: Secret) -> Result<LoginDone, CliError> {
        self.login_result
            .take()
            .unwrap_or_else(|| Ok(LoginDone::default()))
    }

    async fn logout(&mut self) -> Result<(), CliError> {
        Ok(())
    }
}

fn page(items: Vec<Value>, next: Option<&str>) -> Out {
    Out::Value(json!({"data": items, "next_cursor": next}))
}

fn doc(value: Value, etag: &str) -> Out {
    Out::Versioned(value, etag.to_owned())
}

fn problem(status: u16, code: &str, title: &str, errors: &[(&str, &str)]) -> CliError {
    CliError::Api(Error::Problem(Box::new(Problem {
        status,
        kind: ProblemKind::BadRequest,
        code: code.to_owned(),
        title: title.to_owned(),
        detail: String::new(),
        errors: errors
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        extra: Default::default(),
        retry_after: None,
    })))
}

/// O que o SERVER de mentira responde quando o teste nao diz nada: a identidade, as organizacoes e telas vazias.
fn base(op: &str, _: &Args) -> Result<Out, CliError> {
    Ok(match op {
        "getCurrentIdentity" => doc(
            json!({"username": "ana", "is_global_administrator": true, "display_name": "Ana"}),
            "\"1\"",
        ),
        "listOrganizations" => page(
            vec![
                json!({"id": "org-1", "name": "Matriz", "status": "active", "revision": 1}),
                json!({"id": "org-2", "name": "Filial", "status": "active", "revision": 1}),
            ],
            None,
        ),
        "getUnreadNotificationCount" => Out::Value(json!({"unread": 3})),
        o if o.starts_with("list") => page(Vec::new(), None),
        _ => Out::Value(json!({})),
    })
}

fn key(code: KeyCode) -> Event {
    Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
}

fn ctrl(c: char) -> Event {
    Event::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL))
}

struct T {
    app: App,
    src: Fake,
    log: Rc<RefCell<Vec<Call>>>,
    width: u16,
    height: u16,
}

impl T {
    async fn open(global: bool, handler: Handler) -> Self {
        Self::open_with(Theme::PLAIN, global, handler).await
    }

    async fn open_with(theme: Theme, global: bool, handler: Handler) -> Self {
        Self::open_full(theme, None, global, handler).await
    }

    /// `hint` e a organizacao do perfil (`--organization`).
    async fn open_full(theme: Theme, hint: Option<&str>, global: bool, handler: Handler) -> Self {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut src = Fake {
            log: log.clone(),
            handler,
            login_result: None,
        };
        let mut app = App::new(theme, hint.map(str::to_owned), src.origin());
        let first = app.start(false);
        // A identidade do falso diz se e administrador global.
        if !global {
            let previous = std::mem::replace(&mut src.handler, Box::new(|_, _| None));
            let mut previous = previous;
            src.handler = Box::new(move |op, args| {
                if op == "getCurrentIdentity" {
                    return Some(Ok(doc(
                        json!({"username": "ana", "is_global_administrator": false}),
                        "\"1\"",
                    )));
                }
                previous(op, args)
            });
        }
        drain(&mut app, &mut src, first, |_| {}).await;
        Self {
            app,
            src,
            log,
            width: 80,
            height: 24,
        }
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
        self.send(ctrl(c)).await;
    }

    /// Entra no item do menu pelo indice (o mesmo que Enter no menu).
    async fn group(&mut self, group: usize) {
        let task = self.app.enter_group(group, 0);
        drain(&mut self.app, &mut self.src, task, |_| {}).await;
    }

    fn lines(&self) -> Vec<String> {
        let mut terminal = Terminal::new(TestBackend::new(self.width, self.height)).unwrap();
        terminal.draw(|f| view::draw(f, &self.app)).unwrap();
        view::rows_of(terminal.backend().buffer())
    }

    fn screen(&self) -> String {
        self.lines().join("\n")
    }

    fn calls(&self, op: &str) -> Vec<Call> {
        self.log
            .borrow()
            .iter()
            .filter(|c| c.op == op)
            .cloned()
            .collect()
    }

    fn mutations(&self) -> Vec<String> {
        self.log
            .borrow()
            .iter()
            .filter(|c| {
                let cmd = crate::tui::registry::cmd(&c.op);
                cmd.is_some_and(|c| c.method != "GET")
            })
            .map(|c| c.op.clone())
            .collect()
    }
}

fn assets(n: usize) -> Vec<Value> {
    (1..=n)
        .map(|i| {
            json!({"id": format!("a-{i}"), "hostname": format!("sw-{i}"), "status": "active",
                   "observed_status": if i % 2 == 0 { "offline" } else { "online" }})
        })
        .collect()
}

// ---- menu e telas -----------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_menu_is_the_web_nav_and_users_is_for_the_global_administrator_only() {
    let global = T::open(true, Box::new(|_, _| None)).await;
    let text = global.screen();
    for label in [
        "Visão geral",
        "Dispositivos",
        "Topologia",
        "Conformidade",
        "Credenciais",
        "Agendamentos",
        "Ferramentas",
        "Alertas",
        "Usuários",
        "Configurações",
    ] {
        assert!(text.contains(label), "falta {label}:\n{text}");
    }
    let operator = T::open(false, Box::new(|_, _| None)).await;
    let text = operator.screen();
    assert!(!text.contains("Usuários"), "{text}");
    assert!(text.contains("Dispositivos"));
    assert!(
        !text.contains("Em breve"),
        "item sem tela não aparece, nem como 'Em breve'"
    );
}

#[tokio::test]
async fn the_server_still_answers_403_to_a_menu_item_the_screen_showed() {
    // A WEB esconde o que o SERVER negaria; a TUI tambem, mas quem decide e o SERVER e o 403 aparece como 403.
    let mut t = T::open(
        true,
        Box::new(|op, _| {
            (op == "listUsers").then(|| Err(problem(403, "forbidden", "Forbidden", &[])))
        }),
    )
    .await;
    let users = super::registry::GROUPS
        .iter()
        .position(|(id, _)| *id == "users")
        .unwrap();
    t.group(users).await;
    let text = t.screen();
    assert!(text.contains("[FALHA]") && text.contains("403"), "{text}");
    assert!(text.contains("forbidden"));
}

#[tokio::test]
async fn the_header_shows_organization_login_bell_and_connection_with_text() {
    let t = T::open(true, Box::new(|_, _| None)).await;
    let header = &t.lines()[0];
    assert!(header.contains("org: (todas)"), "{header}");
    assert!(header.contains("ana"));
    assert!(
        header.contains("sino [-]"),
        "sem organização não há contador: {header}"
    );
    assert!(header.contains("conexão: ok"));
    // Sem ser administrador global a organizacao e a primeira a que se tem acesso, e o sino conta as nao lidas.
    let t = T::open(false, Box::new(|_, _| None)).await;
    let header = &t.lines()[0];
    assert!(
        header.contains("org: Matriz") && header.contains("sino [3]"),
        "{header}"
    );
}

#[tokio::test]
async fn a_screen_that_needs_an_organization_says_so_and_sends_nothing() {
    let mut t = T::open(true, Box::new(|_, _| None)).await;
    t.group(1).await; // Dispositivos, sem organizacao escolhida
    assert!(
        t.screen().contains("Selecione uma organização"),
        "{}",
        t.screen()
    );
    assert!(t.calls("listOrganizationAssets").is_empty());
}

// ---- listas: tabela, paginacao, filtro ---------------------------------------------------------------------------

async fn devices(handler: Handler) -> T {
    let mut t = T::open(false, handler).await;
    t.group(1).await;
    t
}

#[tokio::test]
async fn a_list_shows_columns_state_labels_and_the_page_without_color() {
    let t = devices(Box::new(|op, _| {
        (op == "listOrganizationAssets").then(|| Ok(page(assets(2), None)))
    }))
    .await;
    let text = t.screen();
    assert!(text.contains("Dispositivos · página 1"), "{text}");
    assert!(text.contains("HOSTNAME") || text.contains("ID"), "{text}");
    assert!(text.contains("sw-1") && text.contains("sw-2"));
    // Estado com rotulo textual: o tema de teste nao tem cor.
    assert!(text.contains("offline [FALHA]"), "{text}");
    assert!(text.contains("active [OK]"), "{text}");
    assert!(text.contains("última página"));
    assert!(
        text.contains("> "),
        "a linha selecionada leva marcador, não só estilo"
    );
}

#[tokio::test]
async fn an_empty_list_says_so_and_a_filter_that_empties_it_says_the_filter_is_applied() {
    let mut t = devices(Box::new(|_, _| None)).await;
    assert!(t.screen().contains("(nenhum item)"));
    t.press(KeyCode::Char('/')).await;
    t.chars("zzz").await;
    t.ctrl('s').await;
    let text = t.screen();
    assert!(text.contains("filtro: q=zzz"), "{text}");
    assert!(
        text.contains("O filtro aplicado não devolveu itens"),
        "{text}"
    );
}

#[tokio::test]
async fn paging_keeps_a_stack_of_cursors_and_goes_back_to_the_same_pages() {
    let mut t = devices(Box::new(|op, args| {
        if op != "listOrganizationAssets" {
            return None;
        }
        let cursor = args.query.get("cursor");
        Some(Ok(match cursor {
            None => page(assets(1), Some("C1")),
            Some("C1") => page(vec![json!({"id": "b-1", "hostname": "sw-b"})], Some("C2")),
            _ => page(vec![json!({"id": "c-1", "hostname": "sw-c"})], None),
        }))
    }))
    .await;
    assert!(t.screen().contains("sw-1") && t.screen().contains("há mais itens"));
    t.press(KeyCode::Char('n')).await;
    assert!(
        t.screen().contains("página 2") && t.screen().contains("sw-b"),
        "{}",
        t.screen()
    );
    t.press(KeyCode::Char('n')).await;
    assert!(t.screen().contains("página 3") && t.screen().contains("sw-c"));
    assert!(t.screen().contains("última página"));
    t.press(KeyCode::Char('n')).await; // não há próxima: nada é pedido
    let calls = t.calls("listOrganizationAssets");
    assert_eq!(calls.len(), 3, "um pedido por página, nenhum a mais");
    t.press(KeyCode::Char('p')).await;
    t.press(KeyCode::Char('p')).await;
    let calls = t.calls("listOrganizationAssets");
    let cursors: Vec<Option<&str>> = calls.iter().map(|c| c.args.query.get("cursor")).collect();
    assert_eq!(cursors, [None, Some("C1"), Some("C2"), Some("C1"), None]);
    assert!(t.screen().contains("página 1") && t.screen().contains("sw-1"));
    t.press(KeyCode::Char('p')).await; // já na primeira
    assert_eq!(t.calls("listOrganizationAssets").len(), 5);
}

#[tokio::test]
async fn the_filter_goes_to_the_server_and_the_page_is_never_filtered_in_the_client() {
    // O SERVER devolve 3 itens e nenhum casa com "zzz": a TUI mostra os 3 (quem filtra e o SERVER).
    let mut t = devices(Box::new(|op, _| {
        (op == "listOrganizationAssets").then(|| Ok(page(assets(3), None)))
    }))
    .await;
    t.press(KeyCode::Char('/')).await;
    t.chars("zzz").await;
    t.ctrl('s').await;
    let calls = t.calls("listOrganizationAssets");
    assert_eq!(calls.last().unwrap().args.query.get("q"), Some("zzz"));
    let text = t.screen();
    assert!(
        text.contains("sw-1") && text.contains("sw-2") && text.contains("sw-3"),
        "{text}"
    );
}

#[tokio::test]
async fn the_search_asks_for_the_text_first_then_sends_it_with_the_active_organization() {
    // 07-T15: a tela de busca não chama o SERVER sem o texto (a consulta obrigatória) e depois o leva com a organização ativa.
    let mut t = T::open(
        false,
        Box::new(|op, _| {
            (op == "searchGlobal").then(|| {
                Ok(page(
                    vec![json!({"type": "asset", "id": "a-1", "title": "core-sw-9", "subtitle": "10.0.0.9",
                                "status": "planned", "organization_id": "org-1", "organization_name": "Matriz"})],
                    None,
                ))
            })
        }),
    )
    .await;
    let task = t.app.enter_group(0, 1); // Visão geral > Busca
    drain(&mut t.app, &mut t.src, task, |_| {}).await;
    assert!(
        t.calls("searchGlobal").is_empty(),
        "sem texto nada vai ao SERVER"
    );
    assert!(t.screen().contains("Informe q"), "{}", t.screen());
    t.press(KeyCode::Char('/')).await;
    t.chars("core").await;
    t.ctrl('s').await;
    let sent = t.calls("searchGlobal");
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].args.query.get("q"), Some("core"));
    assert_eq!(sent[0].args.query.get("organization_id"), Some("org-1"));
    assert!(t.screen().contains("core-sw-9"), "{}", t.screen());
}

#[tokio::test]
async fn a_filter_resets_the_cursors_so_the_new_filter_starts_on_page_one() {
    let mut t = devices(Box::new(|op, args| {
        (op == "listOrganizationAssets").then(|| {
            Ok(if args.query.get("cursor").is_none() {
                page(assets(1), Some("C1"))
            } else {
                page(assets(1), None)
            })
        })
    }))
    .await;
    t.press(KeyCode::Char('n')).await;
    t.press(KeyCode::Char('/')).await;
    t.chars("x").await;
    t.ctrl('s').await;
    let last = t.calls("listOrganizationAssets").pop().unwrap();
    assert_eq!(last.args.query.get("q"), Some("x"));
    assert_eq!(
        last.args.query.get("cursor"),
        None,
        "filtro novo = primeira página"
    );
    assert!(t.screen().contains("página 1"));
}

// ---- erros -------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_401_opens_the_login_and_resends_nothing() {
    // So a primeira leitura leva 401 (a sessao venceu); depois do login o SERVER atende.
    let expired = Rc::new(RefCell::new(false));
    let e = expired.clone();
    let mut t = devices(Box::new(move |op, _| {
        (op == "listOrganizationAssets" && !std::mem::replace(&mut *e.borrow_mut(), true))
            .then(|| Err(problem(401, "unauthenticated", "Unauthorized", &[])))
    }))
    .await;
    let text = t.screen();
    assert!(
        text.contains("Entrar") && text.contains("sessão expirada"),
        "{text}"
    );
    assert!(
        text.contains("Entrando em http://127.0.0.1:9"),
        "a origem é mostrada antes da senha"
    );
    // Digitar e entrar: o login roda, depois a TUI recomeca (identidade, organizacoes, tela). Nada foi reenviado.
    let before = t.calls("listOrganizationAssets").len();
    // O login ja vem com o usuario da sessao e o foco na senha.
    assert!(t.screen().contains("ana"));
    t.chars("hunter2-planted").await;
    let masked = t.screen();
    assert!(
        !masked.contains("hunter2"),
        "a senha digitada nunca aparece"
    );
    assert!(masked.contains("***************"));
    t.press(KeyCode::Tab).await;
    t.chars("123456").await;
    assert!(!t.screen().contains("123456"), "{}", t.screen());
    t.ctrl('s').await;
    assert!(!matches!(t.app.overlay, Overlay::Form(_)), "o login fechou");
    assert!(
        t.calls("getCurrentIdentity").len() >= 2,
        "depois do login a TUI recomeça"
    );
    assert!(t.calls("listOrganizationAssets").len() > before);
}

#[tokio::test]
async fn a_failed_login_reopens_the_form_with_the_reason_and_without_the_secrets() {
    let mut t = T::open(true, Box::new(|_, _| None)).await;
    t.src.login_result = Some(Err(problem(
        401,
        "invalid_credentials",
        "Invalid credentials",
        &[],
    )));
    t.app.open_login("teste");
    t.chars("ana").await;
    t.press(KeyCode::Tab).await;
    t.chars("errada-planted").await;
    t.press(KeyCode::Tab).await;
    t.chars("000000").await;
    t.ctrl('s').await;
    let text = t.screen();
    assert!(
        text.contains("Entrar") && text.contains("[FALHA]"),
        "{text}"
    );
    assert!(!text.contains("errada-planted") && !text.contains("000000"));
}

#[tokio::test]
async fn a_403_is_shown_as_a_403_not_hidden_as_another_failure() {
    let mut t = devices(Box::new(|op, _| match op {
        "listOrganizationAssets" => Some(Ok(page(assets(1), None))),
        "getOrganizationAsset" => Some(Ok(doc(json!({"id": "a-1", "hostname": "sw-1"}), "\"2\""))),
        "deleteOrganizationAsset" => Some(Err(problem(403, "forbidden", "Forbidden", &[]))),
        _ => None,
    }))
    .await;
    t.press(KeyCode::Enter).await; // abre o item
    t.press(KeyCode::Char('a')).await;
    let items = actions_text(&t);
    let delete = items
        .iter()
        .position(|l| l.contains("assets delete"))
        .unwrap();
    for _ in 0..delete {
        t.press(KeyCode::Down).await;
    }
    t.press(KeyCode::Enter).await; // escolhe a acao
    t.press(KeyCode::Char('s')).await; // confirma
    let text = t.screen();
    assert!(text.contains("[FALHA]") && text.contains("403"), "{text}");
    assert!(text.contains("negou"), "{text}");
}

fn actions_text(t: &T) -> Vec<String> {
    t.app
        .actions()
        .iter()
        .map(|(c, class)| format!("{class:?} {}", c.words))
        .collect()
}

// ---- acoes destrutivas, edicao, conflito -----------------------------------------------------------------------

async fn pick_action(t: &mut T, words: &str) {
    t.press(KeyCode::Char('a')).await;
    let index = t
        .app
        .actions()
        .iter()
        .position(|(c, _)| c.words == words)
        .unwrap_or_else(|| panic!("ação {words} não existe"));
    for _ in 0..index {
        t.press(KeyCode::Down).await;
    }
    t.press(KeyCode::Enter).await;
}

fn asset_handler() -> Handler {
    Box::new(|op, _| match op {
        "listOrganizationAssets" => Some(Ok(page(assets(2), None))),
        "getOrganizationAsset" => Some(Ok(doc(
            json!({"id": "a-1", "hostname": "sw-1", "display_name": "Core", "status": "active"}),
            "\"3\"",
        ))),
        "deleteOrganizationAsset" => Some(Ok(Out::Empty)),
        _ => None,
    })
}

#[tokio::test]
async fn a_destructive_action_sends_nothing_until_the_confirmation_and_only_s_confirms() {
    let mut t = devices(asset_handler()).await;
    t.press(KeyCode::Enter).await;
    pick_action(&mut t, "assets delete").await;
    let text = t.screen();
    assert!(
        text.contains("Confirma? [s/N]") && text.contains("asset-id: a-1"),
        "{text}"
    );
    assert!(
        t.mutations().is_empty(),
        "nada enviado antes da confirmação"
    );
    // Enter, `n` e Esc recusam: nada é enviado.
    for code in [KeyCode::Enter, KeyCode::Char('n'), KeyCode::Esc] {
        pick_action(&mut t, "assets delete").await;
        t.press(code).await;
        assert!(t.mutations().is_empty(), "{code:?} recusa");
        assert!(t.screen().contains("recusado: nada foi enviado"));
    }
    // Controle positivo: `s` envia, uma vez, e o resultado só aparece depois da resposta do SERVER.
    pick_action(&mut t, "assets delete").await;
    t.press(KeyCode::Char('s')).await;
    assert_eq!(t.mutations(), ["deleteOrganizationAsset"]);
    let text = t.screen();
    assert!(
        text.contains("[OK] concluído (confirmado pelo SERVER)"),
        "{text}"
    );
    // Fechar volta para a lista e recarrega.
    let before = t.calls("listOrganizationAssets").len();
    t.press(KeyCode::Enter).await;
    assert!(t.calls("listOrganizationAssets").len() > before);
    assert!(t.screen().contains("Dispositivos · página 1"));
}

#[tokio::test]
async fn an_edit_sends_only_what_changed_with_the_revision_read_and_a_412_never_overwrites() {
    let etag = Rc::new(RefCell::new("\"3\"".to_owned()));
    let name = Rc::new(RefCell::new("Core".to_owned()));
    let (e, n) = (etag.clone(), name.clone());
    let mut t = devices(Box::new(move |op, args| match op {
        "listOrganizationAssets" => Some(Ok(page(assets(1), None))),
        "getOrganizationAsset" => Some(Ok(doc(
            json!({"id": "a-1", "hostname": "sw-1", "display_name": n.borrow().clone()}),
            &e.borrow(),
        ))),
        "updateOrganizationAsset" => {
            // Outra pessoa mudou o ativo: a revisao do SERVER ja e a 4.
            assert_eq!(args.rev.as_ref().map(|r| r.as_header()), Some("\"3\""));
            *e.borrow_mut() = "\"4\"".into();
            *n.borrow_mut() = "Outra pessoa".into();
            Some(Err(problem(
                412,
                "revision_conflict",
                "Precondition Failed",
                &[],
            )))
        }
        _ => None,
    }))
    .await;
    t.press(KeyCode::Enter).await;
    pick_action(&mut t, "assets update").await;
    assert!(t.screen().contains("3"), "{}", t.screen());
    // Muda só o display_name.
    let form_has = |t: &T, label: &str| t.screen().contains(label);
    assert!(form_has(&t, "display_name"));
    focus_field(&mut t, "display_name").await;
    t.send(ctrl('u')).await;
    t.chars("Meu nome").await;
    t.ctrl('s').await;
    let update = t.calls("updateOrganizationAsset").pop().unwrap();
    assert_eq!(
        update.args.body,
        Some(json!({"display_name": "Meu nome"})),
        "só o que mudou"
    );
    let text = t.screen();
    assert!(
        text.contains("Alterado por outra pessoa") && text.contains("[FALHA]"),
        "{text}"
    );
    assert!(text.contains("nada foi sobrescrito"));
    assert_eq!(
        t.mutations().len(),
        1,
        "um único envio; nenhuma repetição às cegas"
    );
    // Fechar recarrega o item; a edição seguinte parte da revisão NOVA (nunca reutiliza a antiga).
    t.press(KeyCode::Enter).await;
    assert!(t.screen().contains("Outra pessoa"), "{}", t.screen());
    pick_action(&mut t, "assets update").await;
    let form = match &t.app.overlay {
        Overlay::Form(form) => form,
        _ => panic!("o formulário de edição deveria estar aberto"),
    };
    let rev = form
        .fields
        .iter()
        .find(|f| f.role == super::forms::Role::Rev)
        .unwrap();
    assert_eq!(
        rev.input.text(),
        "\"4\"",
        "a revisão é a lida agora, não a antiga"
    );
}

async fn focus_field(t: &mut T, label: &str) {
    for _ in 0..40 {
        let focused = match &t.app.overlay {
            Overlay::Form(form) => form.fields[form.focus].label == label,
            _ => panic!("sem formulário"),
        };
        if focused {
            return;
        }
        t.press(KeyCode::Tab).await;
    }
    panic!("campo {label} não achado");
}

#[tokio::test]
async fn a_field_error_from_the_server_comes_back_next_to_the_field_and_the_form_stays_open() {
    let mut t = T::open(
        true,
        Box::new(|op, _| {
            (op == "createSite").then(|| {
                Err(problem(
                    400,
                    "invalid_request",
                    "Invalid",
                    &[("name", "site_name_exists")],
                ))
            })
        }),
    )
    .await;
    let settings = super::registry::GROUPS
        .iter()
        .position(|(id, _)| *id == "settings")
        .unwrap();
    // Organizacao: a primeira.
    t.app.org = Some(super::app::Org {
        id: "org-1".into(),
        name: "Matriz".into(),
    });
    let task = t.app.enter_group(settings, 0);
    drain(&mut t.app, &mut t.src, task, |_| {}).await;
    // Sites esta na secao "Sites".
    let position = super::registry::sections("settings")
        .iter()
        .position(|s| s.id == "settings.sites")
        .unwrap();
    let task = t.app.enter_group(settings, position);
    drain(&mut t.app, &mut t.src, task, |_| {}).await;
    pick_action(&mut t, "sites create").await;
    t.chars("Matriz").await;
    t.ctrl('s').await;
    let text = t.screen();
    assert!(text.contains("site_name_exists"), "{text}");
    assert!(
        matches!(t.app.overlay, Overlay::Form(_)),
        "o formulário continua aberto para corrigir"
    );
    assert_eq!(t.calls("createSite").len(), 1);
}

// ---- segredo, TOTP, confirmacao de correcao -----------------------------------------------------------------------

fn change_handler(shown_etag: &'static str, current_etag: &'static str) -> Handler {
    Box::new(move |op, _| match op {
        "listChanges" => Some(Ok(page(
            vec![json!({"id": "c-1", "state": "pending"})],
            None,
        ))),
        "getChange" => Some(Ok(doc(
            json!({"id": "c-1", "digest": "d-1", "reason": "janela", "state": "pending"}),
            if shown_etag == current_etag {
                shown_etag
            } else {
                current_etag
            },
        ))),
        "confirmChange" => Some(Ok(doc(json!({"id": "c-1", "state": "applied"}), "\"9\""))),
        _ => None,
    })
}

async fn changes(handler: Handler) -> T {
    let mut t = T::open(false, handler).await;
    let group = super::registry::GROUPS
        .iter()
        .position(|(id, _)| *id == "compliance")
        .unwrap();
    let position = super::registry::sections("compliance")
        .iter()
        .position(|s| s.id == "compliance.changes")
        .unwrap();
    let task = t.app.enter_group(group, position);
    drain(&mut t.app, &mut t.src, task, |_| {}).await;
    t
}

#[tokio::test]
async fn confirming_a_change_needs_the_typed_word_and_the_totp_and_rereads_the_revision() {
    let mut t = changes(change_handler("\"5\"", "\"5\"")).await;
    t.press(KeyCode::Enter).await; // abre a correção (getChange)
    pick_action(&mut t, "changes confirm").await;
    let text = t.screen();
    assert!(
        text.contains("APLICADA ao equipamento") && text.contains("CONFIRMAR"),
        "{text}"
    );
    // Sem a palavra e sem o TOTP: nada é enviado.
    t.ctrl('s').await;
    assert!(t.mutations().is_empty());
    focus_field(&mut t, "Código TOTP").await;
    t.chars("123456").await;
    assert!(!t.screen().contains("123456"), "o TOTP é mascarado");
    focus_field(&mut t, "digite CONFIRMAR para aplicar").await;
    t.chars("confirmar").await;
    t.ctrl('s').await;
    assert!(
        t.mutations().is_empty(),
        "minúsculas não confirmam: {}",
        t.screen()
    );
    t.send(ctrl('u')).await;
    t.chars("CONFIRMAR").await;
    t.ctrl('s').await;
    // Antes do POST a TUI releu a correção; só então enviou, com o TOTP no corpo.
    let sequence: Vec<String> = t.log.borrow().iter().map(|c| c.op.clone()).collect();
    let tail: Vec<&str> = sequence.iter().rev().take(2).map(String::as_str).collect();
    assert_eq!(tail, ["confirmChange", "getChange"], "{sequence:?}");
    let post = t.calls("confirmChange").pop().unwrap();
    let body = post.args.body.unwrap();
    assert_eq!(body["totp_code"], "123456");
    assert_eq!(body["digest"], "d-1");
    assert_eq!(post.args.rev.as_ref().map(|r| r.as_header()), Some("\"5\""));
    assert!(!t.screen().contains("123456"));
}

#[tokio::test]
async fn a_change_that_moved_since_the_screen_was_read_is_not_confirmed() {
    // Lida com a revisao 5; ao confirmar o SERVER ja mostra a 6.
    let moved = Rc::new(RefCell::new(false));
    let m = moved.clone();
    let mut t = changes(Box::new(move |op, _| match op {
        "listChanges" => Some(Ok(page(vec![json!({"id": "c-1"})], None))),
        "getChange" => Some(Ok(doc(
            json!({"id": "c-1", "digest": "d-1", "reason": "janela"}),
            if *m.borrow() { "\"6\"" } else { "\"5\"" },
        ))),
        "confirmChange" => Some(Ok(doc(json!({"id": "c-1"}), "\"9\""))),
        _ => None,
    }))
    .await;
    t.press(KeyCode::Enter).await;
    pick_action(&mut t, "changes confirm").await;
    focus_field(&mut t, "Código TOTP").await;
    t.chars("123456").await;
    focus_field(&mut t, "digite CONFIRMAR para aplicar").await;
    t.chars("CONFIRMAR").await;
    *moved.borrow_mut() = true;
    t.ctrl('s').await;
    assert!(t.mutations().is_empty(), "nenhum POST: a revisão mudou");
    assert!(t.screen().contains("A correção mudou"), "{}", t.screen());
}

#[tokio::test]
async fn an_issued_token_is_shown_once_and_never_again() {
    let issue = Rc::new(RefCell::new(0_u32));
    let i = issue.clone();
    let mut t = T::open(false, Box::new(move |op, _| match op {
        "listServiceAccounts" => Some(Ok(page(vec![json!({"id": "sa-1", "name": "ci"})], None))),
        "issueServiceAccountToken" => {
            *i.borrow_mut() += 1;
            Some(Ok(Out::Value(if *i.borrow() == 1 {
                json!({"id": "tok-1", "service_account_id": "sa-1", "token": "tsa_PLANTED-TOKEN-123"})
            } else {
                json!({"id": "tok-1", "service_account_id": "sa-1", "token": null})
            })))
        }
        _ => None,
    }))
    .await;
    let settings = super::registry::GROUPS
        .iter()
        .position(|(id, _)| *id == "settings")
        .unwrap();
    let position = super::registry::sections("settings")
        .iter()
        .position(|s| s.id == "settings.service-accounts")
        .unwrap();
    let task = t.app.enter_group(settings, position);
    drain(&mut t.app, &mut t.src, task, |_| {}).await;
    pick_action(&mut t, "service-accounts tokens issue").await;
    focus_field(&mut t, "Código TOTP").await;
    t.chars("123456").await;
    t.ctrl('s').await;
    let shown = t.screen();
    assert!(
        shown.contains("tsa_PLANTED-TOKEN-123"),
        "controle positivo: o valor aparece uma vez\n{shown}"
    );
    assert!(shown.contains("UMA vez"));
    assert_eq!(
        shown.matches("tsa_PLANTED-TOKEN-123").count(),
        1,
        "o valor aparece uma única vez na tela, não repetido no resultado\n{shown}"
    );
    // Fechar: o valor some e nao volta em nenhuma tela seguinte.
    t.press(KeyCode::Enter).await;
    assert!(!t.screen().contains("tsa_PLANTED"), "{}", t.screen());
    let task = t.app.enter_group(settings, position);
    drain(&mut t.app, &mut t.src, task, |_| {}).await;
    assert!(!t.screen().contains("tsa_PLANTED"));
    // A emissao repetida (o SERVER nao devolve o valor de novo): a TUI diz isso e nao inventa o valor.
    pick_action(&mut t, "service-accounts tokens issue").await;
    focus_field(&mut t, "Código TOTP").await;
    t.chars("123456").await;
    t.ctrl('s').await;
    assert!(
        t.screen().contains("não pode ser exibido de novo"),
        "{}",
        t.screen()
    );
    assert!(!t.screen().contains("tsa_PLANTED"));
}

#[tokio::test]
async fn changing_the_password_needs_both_entries_to_match_and_sends_nothing_otherwise() {
    let mut t = T::open(false, Box::new(|_, _| None)).await;
    let settings = super::registry::GROUPS
        .iter()
        .position(|(id, _)| *id == "settings")
        .unwrap();
    let position = super::registry::sections("settings")
        .iter()
        .position(|s| s.id == "settings.security")
        .unwrap();
    let task = t.app.enter_group(settings, position);
    drain(&mut t.app, &mut t.src, task, |_| {}).await;
    pick_action(&mut t, "account password change").await;
    t.chars("antiga-planted").await;
    t.press(KeyCode::Tab).await;
    t.chars("nova-planted-1").await;
    t.press(KeyCode::Tab).await;
    t.chars("nova-planted-2").await;
    t.press(KeyCode::Tab).await;
    t.chars("654321").await;
    t.ctrl('s').await;
    assert!(t.mutations().is_empty(), "senhas diferentes: nada enviado");
    let text = t.screen();
    assert!(text.contains("as duas senhas não conferem"), "{text}");
    assert!(!text.contains("planted"), "nenhuma senha na tela");
    focus_field(&mut t, "repita a senha nova").await;
    t.send(ctrl('u')).await;
    t.chars("nova-planted-1").await;
    t.ctrl('s').await;
    let sent = t.calls("changeCurrentPassword").pop().unwrap();
    assert_eq!(
        sent.args.body,
        Some(
            json!({"current_password": "antiga-planted", "new_password": "nova-planted-1", "totp": "654321"})
        )
    );
}

#[tokio::test]
async fn creating_a_user_shows_the_generated_totp_secret_once_and_sends_it() {
    let mut t = T::open(true, Box::new(|_, _| None)).await;
    let users = super::registry::GROUPS
        .iter()
        .position(|(id, _)| *id == "users")
        .unwrap();
    t.group(users).await;
    pick_action(&mut t, "users create").await;
    let text = t.screen();
    assert!(
        text.contains("Segredo TOTP novo") && text.contains("base32:"),
        "{text}"
    );
    let base32 = text
        .lines()
        .find_map(|l| l.split("base32: ").nth(1))
        .and_then(|s| s.split_whitespace().next())
        .map(str::to_owned)
        .unwrap();
    assert!(base32.len() >= 26, "{base32}");
    for (label, value) in [("username", "bia"), ("display_name", "Bia")] {
        focus_field(&mut t, label).await;
        t.chars(value).await;
    }
    focus_field(&mut t, "senha").await;
    t.chars("senha-planted-9").await;
    focus_field(&mut t, "repita a senha").await;
    t.chars("senha-planted-9").await;
    focus_field(&mut t, "Código TOTP").await;
    t.chars("111111").await;
    t.ctrl('s').await;
    let sent = t.calls("createUser").pop().unwrap().args.body.unwrap();
    assert_eq!(
        sent["totp_secret_base32"],
        base32.as_str(),
        "o segredo enviado é o que foi mostrado"
    );
    assert_eq!(sent["username"], "bia");
    assert_eq!(sent["is_global_administrator"], false);
    assert!(!t.screen().contains("senha-planted"));
}

/// DEC-139: the second factor of the account is switched from the security screen, with the password and a code; nothing
/// is sent without both, and the password never reaches the screen.
#[tokio::test]
async fn turning_the_second_factor_off_needs_the_password_and_a_code_and_sends_nothing_without_them()
 {
    let mut t = T::open(false, Box::new(|_, _| None)).await;
    let settings = super::registry::GROUPS
        .iter()
        .position(|(id, _)| *id == "settings")
        .unwrap();
    let position = super::registry::sections("settings")
        .iter()
        .position(|s| s.id == "settings.security")
        .unwrap();
    let task = t.app.enter_group(settings, position);
    drain(&mut t.app, &mut t.src, task, |_| {}).await;
    pick_action(&mut t, "account mfa disable").await;
    t.chars("antiga-planted").await;
    t.ctrl('s').await;
    assert!(t.mutations().is_empty(), "sem o código: nada enviado");
    assert!(t.screen().contains("obrigatório"), "{}", t.screen());
    focus_field(&mut t, "Código TOTP").await;
    t.chars("654321").await;
    t.ctrl('s').await;
    let sent = t.calls("disableOwnMfa").pop().unwrap();
    assert_eq!(
        sent.args.body,
        Some(json!({"current_password": "antiga-planted", "totp": "654321"}))
    );
    assert!(!t.screen().contains("planted"), "nenhuma senha na tela");
}

#[tokio::test]
async fn turning_the_second_factor_on_shows_the_new_secret_once_and_sends_that_one() {
    let mut t = T::open(false, Box::new(|_, _| None)).await;
    let settings = super::registry::GROUPS
        .iter()
        .position(|(id, _)| *id == "settings")
        .unwrap();
    let position = super::registry::sections("settings")
        .iter()
        .position(|s| s.id == "settings.security")
        .unwrap();
    let task = t.app.enter_group(settings, position);
    drain(&mut t.app, &mut t.src, task, |_| {}).await;
    pick_action(&mut t, "account mfa enable").await;
    let text = t.screen();
    assert!(
        text.contains("Segredo TOTP novo") && text.contains("base32:"),
        "{text}"
    );
    let base32 = text
        .lines()
        .find_map(|l| l.split("base32: ").nth(1))
        .and_then(|s| s.split_whitespace().next())
        .map(str::to_owned)
        .unwrap();
    t.chars("antiga-planted").await;
    focus_field(&mut t, "código do segredo novo").await;
    t.chars("111111").await;
    t.ctrl('s').await;
    let sent = t.calls("enableOwnMfa").pop().unwrap().args.body.unwrap();
    assert_eq!(sent["new_secret_base32"], base32.as_str());
    assert_eq!(sent["new_totp"], "111111");
    assert_eq!(sent["current_password"], "antiga-planted");
    assert!(!t.screen().contains("planted"));
}

// ---- falha ambigua -----------------------------------------------------------------------------------------------

fn unknown_outcome(key: &str) -> CliError {
    CliError::Api(Error::OutcomeUnknown {
        key: Some(IdempotencyKey::new(key).unwrap()),
        cause: TransportError {
            kind: TransportKind::Protocol,
            request_may_have_been_sent: true,
        },
        later: None,
    })
}

#[tokio::test]
async fn an_unknown_outcome_offers_only_a_retry_with_the_same_key_never_a_fresh_one() {
    let attempts = Rc::new(RefCell::new(0_u32));
    let a = attempts.clone();
    let mut t = devices(Box::new(move |op, _| match op {
        "listOrganizationAssets" => Some(Ok(page(assets(1), None))),
        "getOrganizationAsset" => Some(Ok(doc(json!({"id": "a-1", "hostname": "sw-1"}), "\"3\""))),
        "deleteOrganizationAsset" => {
            *a.borrow_mut() += 1;
            Some(if *a.borrow() == 1 {
                Err(unknown_outcome("chave-0001"))
            } else {
                Ok(Out::Empty)
            })
        }
        _ => None,
    }))
    .await;
    t.press(KeyCode::Enter).await;
    pick_action(&mut t, "assets delete").await;
    t.press(KeyCode::Char('s')).await;
    let text = t.screen();
    assert!(
        text.contains("[INCERTO]") && text.contains("chave-0001"),
        "{text}"
    );
    assert!(text.contains("t: repetir com a MESMA chave"), "{text}");
    assert!(
        text.contains("vencido"),
        "o aviso de TOTP vencido falta: {text}"
    );
    assert_eq!(
        t.calls("deleteOrganizationAsset").len(),
        1,
        "nada reenviado sozinho"
    );
    assert_eq!(t.calls("deleteOrganizationAsset")[0].key, None);
    t.press(KeyCode::Char('t')).await;
    let retried = t.calls("deleteOrganizationAsset");
    assert_eq!(retried.len(), 2);
    assert_eq!(
        retried[1].key.as_deref(),
        Some("chave-0001"),
        "a mesma chave"
    );
    assert!(t.screen().contains("[OK] concluído"));
}

#[tokio::test]
async fn an_applied_but_unreadable_answer_says_it_was_applied_and_offers_no_retry() {
    let mut t = devices(Box::new(|op, _| match op {
        "listOrganizationAssets" => Some(Ok(page(assets(1), None))),
        "getOrganizationAsset" => Some(Ok(doc(json!({"id": "a-1"}), "\"3\""))),
        "deleteOrganizationAsset" => Some(Err(CliError::Api(Error::AppliedUnreadable {
            key: Some(IdempotencyKey::new("k-7").unwrap()),
            status: 200,
            cause: tarantula_api_client::Unreadable::Malformed(
                tarantula_api_client::Malformed::InvalidJson,
            ),
        }))),
        _ => None,
    }))
    .await;
    t.press(KeyCode::Enter).await;
    pick_action(&mut t, "assets delete").await;
    t.press(KeyCode::Char('s')).await;
    let text = t.screen();
    assert!(
        text.contains("APLICADA") && text.contains("repita"),
        "{text}"
    );
    assert!(!text.contains("t: repetir"), "{text}");
}

// ---- organizacao, secoes, acoes de leitura ------------------------------------------------------------------------

#[tokio::test]
async fn choosing_an_organization_changes_every_following_request() {
    let mut t = devices(Box::new(|_, _| None)).await;
    assert_eq!(
        t.calls("listOrganizationAssets")
            .last()
            .unwrap()
            .args
            .org
            .as_deref(),
        Some("org-1")
    );
    t.press(KeyCode::Char('o')).await;
    assert!(t.screen().contains("Organização"));
    t.press(KeyCode::Down).await;
    t.press(KeyCode::Enter).await;
    assert_eq!(
        t.calls("listOrganizationAssets")
            .last()
            .unwrap()
            .args
            .org
            .as_deref(),
        Some("org-2")
    );
    assert!(t.lines()[0].contains("org: Filial"));
}

#[tokio::test]
async fn a_detail_opens_its_sections_with_the_ids_it_already_knows() {
    let mut t = devices(asset_handler()).await;
    t.press(KeyCode::Enter).await;
    t.press(KeyCode::Char('s')).await;
    let text = t.screen();
    assert!(
        text.contains("Versões") && text.contains("Fatos") && text.contains("Vizinhos"),
        "{text}"
    );
    t.press(KeyCode::Enter).await; // Versões
    let call = t.calls("listAssetVersions").pop().unwrap();
    assert_eq!(call.args.path, ["a-1"]);
    assert_eq!(call.args.org.as_deref(), Some("org-1"));
    // Esc volta ao detalhe.
    t.press(KeyCode::Esc).await;
    assert!(t.screen().contains("Dispositivo"));
}

#[tokio::test]
async fn an_action_that_needs_an_id_the_screen_does_not_know_asks_for_it() {
    let mut t = T::open(false, Box::new(|_, _| None)).await;
    let group = super::registry::GROUPS
        .iter()
        .position(|(id, _)| *id == "alerts")
        .unwrap();
    let position = super::registry::sections("alerts")
        .iter()
        .position(|s| s.id == "alerts.agent-logs")
        .unwrap();
    let task = t.app.enter_group(group, position);
    drain(&mut t.app, &mut t.src, task, |_| {}).await;
    assert!(t.screen().contains("Informe agent-id"), "{}", t.screen());
    assert!(t.calls("getAgentLogs").is_empty());
    t.press(KeyCode::Enter).await;
    t.chars("ag-9").await;
    t.ctrl('s').await;
    assert_eq!(t.calls("getAgentLogs").pop().unwrap().args.path, ["ag-9"]);
}

// ---- terminal: texto hostil, tamanho, tema -----------------------------------------------------------------------

const HOSTILE: &str = "sw\u{1b}[2J\u{1b}]52;c;ZXZpbA==\u{7}evil\r\u{9b}31m\u{202e}fim";

#[tokio::test]
async fn hostile_text_from_the_server_is_inert_in_the_list_the_detail_and_the_raw_output() {
    let mut t = devices(Box::new(|op, _| match op {
        "listOrganizationAssets" => Some(Ok(page(
            vec![json!({"id": "a-1", "hostname": HOSTILE})],
            None,
        ))),
        "getOrganizationAsset" => Some(Ok(doc(json!({"id": "a-1", "hostname": HOSTILE}), "\"1\""))),
        _ => None,
    }))
    .await;
    for step in 0..2 {
        let text = t.screen();
        assert!(text.contains("evil"), "o texto aparece, inerte: {text}");
        assert!(
            !text.contains("ZXZpbA"),
            "o payload do OSC 52 não chega à tela: {text}"
        );
        for control in ['\u{1b}', '\u{7}', '\r', '\u{9b}', '\u{202e}'] {
            assert!(!text.contains(control), "controle {control:?} na tela");
        }
        if step == 0 {
            t.press(KeyCode::Enter).await; // o detalhe
        }
    }
    // A saida bruta de verdade (o que o crossterm escreveria): sem BEL, sem OSC, sem limpar a tela.
    let mut raw = Vec::new();
    {
        let backend = ratatui_crossterm::CrosstermBackend::new(&mut raw);
        // Viewport fixo: `Terminal::new` consultaria o tamanho do terminal (ioctl), que falha sem TTY (CI Linux).
        let options = ratatui_core::terminal::TerminalOptions {
            viewport: ratatui_core::terminal::Viewport::Fixed(ratatui_core::layout::Rect::new(
                0, 0, 80, 24,
            )),
        };
        let mut terminal = Terminal::with_options(backend, options).unwrap();
        terminal.draw(|f| view::draw(f, &t.app)).unwrap();
    }
    let raw = String::from_utf8_lossy(&raw).into_owned();
    assert!(
        !raw.contains('\u{7}') && !raw.contains("\u{1b}]"),
        "sem OSC nem BEL"
    );
    assert!(!raw.contains("ZXZpbA"), "o payload não chega ao terminal");
    assert!(
        !raw.contains("\u{1b}[2J"),
        "o texto hostil não limpa a tela"
    );
    // Controle positivo: o mesmo texto, sem passar pela TUI, TEM essas sequencias na saida do mesmo backend.
    let mut unsafe_raw = Vec::new();
    {
        use std::io::Write;
        unsafe_raw.write_all(HOSTILE.as_bytes()).unwrap();
    }
    let unsafe_raw = String::from_utf8_lossy(&unsafe_raw).into_owned();
    assert!(unsafe_raw.contains("\u{1b}]52") && unsafe_raw.contains('\u{7}'));
}

#[tokio::test]
async fn the_view_buffer_never_carries_a_control_even_if_a_widget_wrote_it() {
    // A ultima barreira (scrub) atua no desenho completo: injetamos uma celula hostil depois do desenho.
    let t = devices(Box::new(|_, _| None)).await;
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    terminal
        .draw(|f| {
            view::draw(f, &t.app);
            f.buffer_mut()[(3, 3)].set_symbol("\u{1b}]52;c;ZXZpbA==\u{7}");
            super::text::scrub(f.buffer_mut());
        })
        .unwrap();
    for cell in &terminal.backend().buffer().content {
        assert!(!cell.symbol().chars().any(char::is_control));
    }
}

#[tokio::test]
async fn a_terminal_smaller_than_80x24_shows_only_the_notice_and_no_data() {
    let mut t = devices(Box::new(|op, _| {
        (op == "listOrganizationAssets").then(|| Ok(page(assets(2), None)))
    }))
    .await;
    t.width = 60;
    t.height = 20;
    let text = t.screen();
    assert!(text.contains("terminal pequeno: 80x24 ou mais"), "{text}");
    assert!(!text.contains("sw-1") && !text.contains("Menu"), "{text}");
    t.width = 120;
    t.height = 40;
    let text = t.screen();
    assert!(
        text.contains("sw-1") && text.contains("Menu"),
        "o 120x40 também desenha"
    );
    assert_eq!(t.lines().len(), 40);
}

#[tokio::test]
async fn the_ascii_theme_draws_with_ascii_only_and_the_state_stays_readable() {
    let theme = Theme {
        unicode: false,
        color: false,
        high_contrast: true,
    };
    let mut t = T::open_with(
        theme,
        false,
        Box::new(|op, _| (op == "listOrganizationAssets").then(|| Ok(page(assets(2), None)))),
    )
    .await;
    t.group(1).await;
    let text = t.screen();
    assert!(text.contains("offline [FALHA]"), "{text}");
    // So as letras acentuadas do portugues podem passar; caixas, setas e reticencias nao.
    let outside: String = text
        .chars()
        .filter(|c| !c.is_ascii() && !c.is_alphabetic())
        .collect();
    assert!(
        outside.is_empty(),
        "tema ASCII: caracteres fora do ASCII: {outside:?}"
    );
    assert!(text.contains('+') && text.contains('|'));
}

#[tokio::test]
async fn the_colored_theme_never_replaces_the_text_label() {
    let theme = Theme {
        unicode: true,
        color: true,
        high_contrast: false,
    };
    let mut t = T::open_with(
        theme,
        false,
        Box::new(|op, _| (op == "listOrganizationAssets").then(|| Ok(page(assets(2), None)))),
    )
    .await;
    t.group(1).await;
    let colored = t.screen();
    let mut plain = T::open(
        false,
        Box::new(|op, _| (op == "listOrganizationAssets").then(|| Ok(page(assets(2), None)))),
    )
    .await;
    plain.group(1).await;
    assert_eq!(colored, plain.screen(), "o texto é o mesmo com e sem cor");
    // E com cor ha estilo no buffer (controle positivo: a cor existe, o rotulo continua la).
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    terminal.draw(|f| view::draw(f, &t.app)).unwrap();
    assert!(
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .any(|c| c.fg != ratatui_core::style::Color::Reset)
    );
}

// ---- Ctrl+C e restauracao ----------------------------------------------------------------------------------------

struct Script(VecDeque<Event>);

impl Events for Script {
    fn next(&mut self, _: std::time::Duration) -> io::Result<Option<Event>> {
        self.0
            .pop_front()
            .map(Some)
            .ok_or_else(|| io::Error::other("o roteiro acabou sem Ctrl+C"))
    }
}

struct Spy(Rc<RefCell<(u32, u32)>>);

impl Control for Spy {
    fn enter(&mut self) -> io::Result<()> {
        self.0.borrow_mut().0 += 1;
        Ok(())
    }

    fn leave(&mut self) {
        self.0.borrow_mut().1 += 1;
    }
}

#[tokio::test]
async fn ctrl_c_in_the_middle_of_a_form_sends_nothing_and_restores_the_terminal() {
    let log = Rc::new(RefCell::new(Vec::new()));
    let mut src = Fake {
        log: log.clone(),
        handler: Box::new(|_, _| None),
        login_result: None,
    };
    let mut app = App::new(Theme::PLAIN, None, src.origin());
    app.org = Some(super::app::Org {
        id: "org-1".into(),
        name: "Matriz".into(),
    });
    let first = app.start(false);
    // Roteiro: foca o conteudo, abre as acoes de Dispositivos, escolhe `assets create`, digita e Ctrl+C.
    let mut events: VecDeque<Event> = VecDeque::new();
    events.extend([
        key(KeyCode::Esc),
        key(KeyCode::Down),
        key(KeyCode::Enter),
        key(KeyCode::Char('a')),
    ]);
    let spy = Rc::new(RefCell::new((0, 0)));
    let mut script = Script(events);
    let code = {
        let _guard = Guard::enter(Spy(spy.clone())).unwrap();
        // Primeira parte: ate o formulario aberto; depois digita e Ctrl+C.
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        // A lista de acoes abre; Enter na primeira acao (`collections create`... o que vier) abre o formulario.
        script
            .0
            .extend([key(KeyCode::Enter), key(KeyCode::Char('x')), ctrl('c')]);
        super::event_loop(&mut terminal, &mut app, &mut src, &mut script, first)
            .await
            .unwrap()
    };
    assert_eq!(code, 0, "sair com Ctrl+C não é erro");
    assert_eq!(*spy.borrow(), (1, 1), "o terminal entrou e saiu uma vez");
    assert!(
        log.borrow()
            .iter()
            .all(|c| crate::tui::registry::cmd(&c.op).is_some_and(|c| c.method == "GET")),
        "nada foi enviado além de leituras: {:?}",
        log.borrow()
            .iter()
            .map(|c| c.op.clone())
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn the_loop_returns_the_quit_code_and_the_guard_restores_even_when_the_loop_fails() {
    let spy = Rc::new(RefCell::new((0, 0)));
    let log = Rc::new(RefCell::new(Vec::new()));
    let mut src = Fake {
        log,
        handler: Box::new(|_, _| None),
        login_result: None,
    };
    let mut app = App::new(Theme::PLAIN, None, src.origin());
    let first = app.start(false);
    let mut script = Script(VecDeque::new());
    let result = {
        let _guard = Guard::enter(Spy(spy.clone())).unwrap();
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        super::event_loop(&mut terminal, &mut app, &mut src, &mut script, first).await
    };
    assert!(
        result.is_err(),
        "o roteiro vazio faz a leitura de teclas falhar"
    );
    assert_eq!(*spy.borrow(), (1, 1), "restaurado também na falha");
}

#[test]
fn a_task_is_never_produced_by_a_key_while_a_form_is_only_being_typed() {
    // Digitar num formulario nao envia nada: so Ctrl+S (ou Enter no ultimo campo) o faz.
    let mut app = App::new(Theme::PLAIN, None, "http://x".into());
    app.open_login("teste");
    for c in "ana".chars() {
        assert!(app.handle(&key(KeyCode::Char(c))).is_none());
    }
    assert!(app.handle(&key(KeyCode::Tab)).is_none());
    assert!(
        app.handle(&ctrl('s')).is_none(),
        "campos obrigatórios vazios: nada enviado"
    );
}

/// O golden e um arquivo de texto (`golden/`): `TARANTULA_UPDATE_GOLDEN=1 cargo test` o regrava para revisao no diff.
fn golden(name: &str, actual: &str) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/tui/golden")
        .join(name);
    if std::env::var_os("TARANTULA_UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, format!("{actual}\n")).unwrap();
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("falta {name}: rode com TARANTULA_UPDATE_GOLDEN=1"));
    // O Git pode trocar o fim de linha do arquivo no Windows: comparamos so o texto.
    assert_eq!(
        actual.trim_end_matches('\n'),
        expected.replace("\r\n", "\n").trim_end_matches('\n'),
        "golden {name}"
    );
}

#[tokio::test]
async fn golden_of_the_devices_list_at_80x24_and_120x40() {
    let mut t = devices(Box::new(|op, _| {
        (op == "listOrganizationAssets").then(|| Ok(page(assets(2), Some("C1"))))
    }))
    .await;
    golden("devices_list_80x24.txt", &t.screen());
    t.width = 120;
    t.height = 40;
    golden("devices_list_120x40.txt", &t.screen());
}

#[tokio::test]
async fn golden_of_an_error_a_confirmation_and_a_form() {
    let mut t = devices(asset_handler()).await;
    t.press(KeyCode::Enter).await;
    golden("device_detail_80x24.txt", &t.screen());
    pick_action(&mut t, "assets update").await;
    golden("device_edit_form_80x24.txt", &t.screen());
    t.press(KeyCode::Esc).await;
    pick_action(&mut t, "assets delete").await;
    golden("device_delete_confirm_80x24.txt", &t.screen());
}

#[tokio::test]
async fn the_keyboard_alone_walks_menu_list_detail_and_back() {
    let mut t = T::open(false, asset_handler()).await;
    // Comeca na Visao geral com o foco no conteudo; Esc volta ao menu, Baixo escolhe, Enter abre.
    t.press(KeyCode::Esc).await;
    t.press(KeyCode::Down).await;
    t.press(KeyCode::Enter).await;
    assert!(
        t.screen().contains("Dispositivos · página 1"),
        "{}",
        t.screen()
    );
    // `]` e `[` percorrem as secoes do item (Dispositivos, Coletas, Importar ativos).
    t.press(KeyCode::Char(']')).await;
    assert!(t.screen().contains("[Coletas]"), "{}", t.screen());
    t.press(KeyCode::Char('[')).await;
    assert!(t.screen().contains("[Dispositivos]"));
    t.press(KeyCode::Enter).await; // detalhe
    assert!(t.screen().contains("revisão (ETag)"));
    t.press(KeyCode::Esc).await; // volta para a lista
    assert!(t.screen().contains("Dispositivos · página 1"));
    t.press(KeyCode::Esc).await; // volta para o menu
    assert!(t.screen().contains("> Dispositivos"), "{}", t.screen());
}

#[tokio::test]
async fn help_lists_the_keys_and_any_key_closes_it() {
    let mut t = devices(Box::new(|_, _| None)).await;
    t.press(KeyCode::Char('?')).await;
    let text = t.screen();
    assert!(
        text.contains("Ctrl+S envia") && text.contains("[s/N]"),
        "{text}"
    );
    t.press(KeyCode::Char('x')).await;
    assert!(!t.screen().contains("Ctrl+S envia"));
    assert!(t.mutations().is_empty());
}

#[tokio::test]
async fn a_resource_that_failed_to_load_retries_with_enter_and_shows_the_problem() {
    let failing = Rc::new(RefCell::new(true));
    let f = failing.clone();
    let mut t = devices(Box::new(move |op, _| {
        (op == "listOrganizationAssets").then(|| {
            if *f.borrow() {
                Err(problem(503, "unavailable", "Service Unavailable", &[]))
            } else {
                Ok(page(assets(1), None))
            }
        })
    }))
    .await;
    let text = t.screen();
    assert!(text.contains("[FALHA]") && text.contains("503"), "{text}");
    assert!(text.contains("Enter ou r tenta de novo"));
    *failing.borrow_mut() = false;
    t.press(KeyCode::Enter).await;
    assert!(t.screen().contains("sw-1"), "{}", t.screen());
}

#[tokio::test]
async fn an_unreachable_server_marks_the_connection_offline_with_text() {
    let mut t = devices(Box::new(|op, _| {
        (op == "listOrganizationAssets").then(|| {
            Err(CliError::Api(Error::Transport(TransportError {
                kind: TransportKind::Protocol,
                request_may_have_been_sent: false,
            })))
        })
    }))
    .await;
    let text = t.screen();
    assert!(text.contains("conexão: OFFLINE [FALHA]"), "{text}");
    t.press(KeyCode::Char('r')).await;
    assert!(t.screen().contains("conexão: OFFLINE"));
}

// ---- terminal: administracao sim, terminal interativo nao (E-TUI-2) ---------------------------------------------

#[tokio::test]
async fn terminal_administration_is_on_screen_but_the_interactive_terminal_and_the_recording_are_not()
 {
    let mut t = T::open(
        false,
        Box::new(|op, _| match op {
            "listTerminalSessions" => Some(Ok(page(
                vec![json!({"id": "ts-1", "asset_id": "a-1", "state": "open", "mode": "read"})],
                None,
            ))),
            "getTerminalSession" => Some(Ok(Out::Value(
                json!({"id": "ts-1", "state": "open", "mode": "read"}),
            ))),
            "closeTerminalSession" => {
                Some(Ok(Out::Value(json!({"id": "ts-1", "state": "closing"}))))
            }
            _ => None,
        }),
    )
    .await;
    let group = super::registry::GROUPS
        .iter()
        .position(|(id, _)| *id == "tools")
        .unwrap();
    let position = super::registry::sections("tools")
        .iter()
        .position(|s| s.id == "tools.terminal-sessions")
        .unwrap();
    let task = t.app.enter_group(group, position);
    drain(&mut t.app, &mut t.src, task, |_| {}).await;
    assert!(
        t.screen().contains("ts-1") && t.screen().contains("open"),
        "{}",
        t.screen()
    );
    t.press(KeyCode::Enter).await; // a sessao (getTerminalSession)
    let words: Vec<&str> = t.app.actions().iter().map(|(c, _)| c.words).collect();
    assert!(words.contains(&"terminal sessions close"), "{words:?}");
    assert!(
        !words
            .iter()
            .any(|w| w.contains("recording") || w.contains("create")),
        "a gravação (arquivo, E-TUI-1) e o terminal interativo (E-TUI-2) não aparecem: {words:?}"
    );
    // Encerrar e destrutivo: so depois do `s`.
    pick_action(&mut t, "terminal sessions close").await;
    assert!(t.screen().contains("Confirma? [s/N]"));
    assert!(t.mutations().is_empty());
    t.press(KeyCode::Char('s')).await;
    let close = t.calls("closeTerminalSession").pop().unwrap();
    assert_eq!(close.args.path, ["ts-1"]);
    assert!(t.screen().contains("closing"));
}

#[tokio::test]
async fn the_terminal_credentials_of_an_asset_need_the_totp_and_the_settings_are_a_screen_of_settings()
 {
    let mut t = devices(asset_handler()).await;
    t.press(KeyCode::Enter).await;
    t.press(KeyCode::Char('s')).await;
    assert!(t.screen().contains("Terminal do ativo"), "{}", t.screen());
    let index = super::registry::children("devices.detail")
        .iter()
        .position(|s| s.id == "devices.terminal")
        .unwrap();
    for _ in 0..index {
        t.press(KeyCode::Down).await;
    }
    t.press(KeyCode::Enter).await;
    let call = t.calls("getTerminalAvailability").pop().unwrap();
    assert_eq!(call.args.path, ["a-1"]);
    let words: Vec<&str> = t.app.actions().iter().map(|(c, _)| c.words).collect();
    assert!(words.contains(&"terminal credentials set"), "{words:?}");
    // Os dois ajustes que mexem no terminal pedem o TOTP mascarado.
    for (screen, words) in [
        ("settings.terminal", "terminal settings set"),
        ("devices.terminal", "terminal credentials set"),
    ] {
        let cmd = super::registry::actions_of(screen)
            .into_iter()
            .find(|(c, _)| c.words == words)
            .unwrap()
            .0;
        assert!(cmd.flags & crate::table::TOTP != 0, "{words}");
    }
}

// ---- colar, texto adiantado e segredo por arquivo (TUI2, A1) ---------------------------------------------------------

fn paste(text: &str) -> Event {
    Event::Paste(text.to_owned())
}

async fn credential_form(handler: Handler) -> T {
    let mut t = T::open(false, handler).await;
    let group = super::registry::GROUPS
        .iter()
        .position(|(id, _)| *id == "credentials")
        .unwrap();
    t.group(group).await;
    pick_action(&mut t, "credentials create").await;
    t
}

fn field_text(t: &T, label: &str) -> String {
    match &t.app.overlay {
        Overlay::Form(form) => form
            .fields
            .iter()
            .find(|f| f.label == label)
            .unwrap_or_else(|| panic!("campo {label}"))
            .input
            .text()
            .to_owned(),
        _ => panic!("sem formulário"),
    }
}

#[tokio::test]
async fn a_pasted_private_key_is_text_never_keys_and_sends_nothing_or_triggers_a_shortcut() {
    let mut t = credential_form(Box::new(|_, _| None)).await;
    focus_field(&mut t, "name").await;
    // Controle positivo: uma linha colada entra no campo (o fim de linha final não).
    t.send(paste("cofre-1\n")).await;
    assert_eq!(field_text(&t, "name"), "cofre-1");
    // Uma chave privada colada, com `q`, `s`, `b`, `l` e quebras de linha: nada é enviado, nada vira atalho, o texto
    // de várias linhas não entra e a TUI avisa.
    let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nqbls\nsss\n-----END OPENSSH PRIVATE KEY-----\n";
    t.send(paste(key)).await;
    assert!(
        matches!(t.app.overlay, Overlay::Form(_)),
        "o formulário segue aberto"
    );
    assert!(t.app.quit.is_none(), "o `q` colado não sai");
    assert_eq!(field_text(&t, "name"), "cofre-1", "nada da chave entrou");
    assert!(t.mutations().is_empty());
    assert!(
        t.screen().contains("colar várias linhas não é aceito"),
        "{}",
        t.screen()
    );
    // Fora de um formulário a colagem é ignorada (nem `q` nem `s` saem ou confirmam).
    t.press(KeyCode::Esc).await;
    t.send(paste("q\ns\nl\n")).await;
    assert!(t.app.quit.is_none() && t.mutations().is_empty());
    assert!(matches!(t.app.overlay, Overlay::None));
}

#[tokio::test]
async fn a_paste_that_arrives_as_keys_cannot_send_a_form_with_a_secret_only_ctrl_s_does() {
    // No console que entrega a colagem como teclas, cada quebra de linha é um Enter.
    let mut t = T::open(true, Box::new(|_, _| None)).await;
    t.app.open_login("teste");
    for event in [
        key(KeyCode::Char('a')),
        key(KeyCode::Enter),
        key(KeyCode::Char('x')),
        key(KeyCode::Enter),
        key(KeyCode::Char('1')),
        key(KeyCode::Enter),
        key(KeyCode::Enter),
        key(KeyCode::Enter),
    ] {
        assert!(
            t.app.handle(&event).is_none(),
            "Enter em formulário com campo mascarado só avança"
        );
    }
    // Controle positivo: Ctrl+S envia o mesmo formulário.
    assert!(matches!(t.app.handle(&ctrl('s')), Some(Task::Login { .. })));
    // A chave privada colada como teclas no formulário de credencial: nenhum envio.
    let mut t = credential_form(Box::new(|_, _| None)).await;
    focus_field(&mut t, "arquivo do segredo (JSON)").await;
    for line in ["-----BEGIN KEY-----", "MIIEvQIBADAN", "-----END KEY-----"] {
        t.chars(line).await;
        t.press(KeyCode::Enter).await;
    }
    assert!(t.mutations().is_empty(), "{:?}", t.mutations());
    assert!(matches!(t.app.overlay, Overlay::Form(_)));
    // Controle positivo do outro lado: um formulário sem segredo (o filtro) envia com Enter no último campo.
    let mut t = devices(Box::new(|_, _| None)).await;
    t.press(KeyCode::Char('/')).await;
    let before = t.calls("listOrganizationAssets").len();
    for _ in 0..12 {
        t.press(KeyCode::Enter).await;
    }
    assert!(t.calls("listOrganizationAssets").len() > before);
}

#[tokio::test]
async fn a_credential_secret_is_read_from_a_private_file_and_is_never_typed_or_shown() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("segredo.json");
    std::fs::write(&file, r#"{"password":"hunter2-planted"}"#).unwrap();
    let array = dir.path().join("lista.json");
    std::fs::write(&array, "[1]").unwrap();
    #[cfg(unix)]
    for path in [&file, &array] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut t = credential_form(Box::new(|op, _| {
        (op == "createCredential").then(|| Ok(doc(json!({"id": "c-1", "name": "cofre"}), "\"1\"")))
    }))
    .await;
    assert!(
        matches!(&t.app.overlay, Overlay::Form(f) if !f.fields.iter().any(|x| x.input.masked)),
        "a credencial não tem campo de segredo para digitar"
    );
    focus_field(&mut t, "name").await;
    t.chars("cofre").await;
    focus_field(&mut t, "type").await;
    t.press(KeyCode::Char(' ')).await;
    focus_field(&mut t, "arquivo do segredo (JSON)").await;
    // Um arquivo que não existe e um JSON que não é objeto: nada é enviado e o motivo aparece.
    t.chars(&dir.path().join("nao-existe.json").to_string_lossy())
        .await;
    t.ctrl('s').await;
    assert!(t.calls("createCredential").is_empty());
    assert!(
        t.screen().contains("arquivo não encontrado"),
        "{}",
        t.screen()
    );
    t.send(ctrl('u')).await;
    t.chars(&array.to_string_lossy()).await;
    t.ctrl('s').await;
    assert!(t.calls("createCredential").is_empty());
    assert!(t.screen().contains("objeto JSON"), "{}", t.screen());
    // Controle positivo: o arquivo certo envia o segredo dentro de `secret`, sem mostrá-lo.
    t.send(ctrl('u')).await;
    t.chars(&file.to_string_lossy()).await;
    t.ctrl('s').await;
    let body = t
        .calls("createCredential")
        .pop()
        .unwrap()
        .args
        .body
        .unwrap();
    assert_eq!(body["secret"], json!({"password": "hunter2-planted"}));
    assert_eq!(body["name"], "cofre");
    assert!(!t.screen().contains("hunter2"), "{}", t.screen());
}

/// Eventos com horário de chegada: `Arrive` põe teclas na fila de pendentes (digitadas enquanto o SERVER respondia, ou
/// coladas), que só saem depois do roteiro; `discard_pending` as apaga como o terminal real.
enum Step {
    Ev(Event),
    Arrive(Vec<Event>),
}

struct Typing {
    steps: VecDeque<Step>,
    pending: VecDeque<Event>,
    discards: bool,
    discarded: usize,
}

impl Events for Typing {
    fn next(&mut self, _: std::time::Duration) -> io::Result<Option<Event>> {
        while let Some(Step::Arrive(_)) = self.steps.front() {
            if let Some(Step::Arrive(events)) = self.steps.pop_front() {
                self.pending.extend(events);
            }
        }
        match self.steps.pop_front() {
            Some(Step::Ev(event)) => Ok(Some(event)),
            _ => self
                .pending
                .pop_front()
                .map(Some)
                .ok_or_else(|| io::Error::other("o roteiro acabou sem Ctrl+C")),
        }
    }

    fn discard_pending(&mut self) -> io::Result<bool> {
        if !self.discards {
            return Ok(false);
        }
        let quit = self.pending.iter().any(super::app::is_ctrl_c);
        self.discarded += self.pending.len();
        self.pending.clear();
        Ok(quit)
    }
}

/// Abre o detalhe de um ativo e escolhe "assets delete" (abre a confirmação) com `s` e Ctrl+C já na fila.
async fn run_typed_ahead(discards: bool) -> (i32, Vec<String>, usize) {
    let index = {
        let mut t = devices(asset_handler()).await;
        t.press(KeyCode::Enter).await;
        t.app
            .actions()
            .iter()
            .position(|(c, _)| c.words == "assets delete")
            .unwrap()
    };
    let log = Rc::new(RefCell::new(Vec::new()));
    let mut src = Fake {
        log: log.clone(),
        handler: asset_handler(),
        login_result: None,
    };
    let mut app = App::new(Theme::PLAIN, Some("org-1".into()), src.origin());
    let first = app.start(false);
    let mut steps: VecDeque<Step> = VecDeque::new();
    steps.extend([
        Step::Ev(key(KeyCode::Esc)),
        Step::Ev(key(KeyCode::Down)),
        Step::Ev(key(KeyCode::Enter)), // Dispositivos
        Step::Ev(key(KeyCode::Enter)), // o item
        Step::Ev(key(KeyCode::Char('a'))),
    ]);
    steps.extend((0..index).map(|_| Step::Ev(key(KeyCode::Down))));
    steps.extend([
        Step::Arrive(vec![key(KeyCode::Char('s')), ctrl('c')]),
        Step::Ev(key(KeyCode::Enter)), // abre a confirmação
    ]);
    let mut events = Typing {
        steps,
        pending: VecDeque::new(),
        discards,
        discarded: 0,
    };
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    let code = super::event_loop(&mut terminal, &mut app, &mut src, &mut events, first)
        .await
        .unwrap();
    let mutations = log
        .borrow()
        .iter()
        .filter(|c| crate::tui::registry::cmd(&c.op).is_some_and(|c| c.method != "GET"))
        .map(|c| c.op.clone())
        .collect();
    (code, mutations, events.discarded)
}

#[tokio::test]
async fn keys_typed_ahead_before_a_confirmation_opens_are_discarded_and_ctrl_c_is_kept() {
    // Controle positivo: sem descartar, o `s` que já estava na fila confirma a exclusão que a pessoa nunca viu.
    let (code, mutations, _) = run_typed_ahead(false).await;
    assert_eq!(code, 0);
    assert_eq!(mutations, ["deleteOrganizationAsset"]);
    // Com o descarte: nada é enviado, e o Ctrl+C que estava entre as descartadas ainda encerra (código 0).
    let (code, mutations, discarded) = run_typed_ahead(true).await;
    assert_eq!(code, 0, "o Ctrl+C adiantado não se perde");
    assert!(mutations.is_empty(), "{mutations:?}");
    assert_eq!(discarded, 2);
}

// ---- login: origem trocada e senha a trocar (TUI2, B2) ---------------------------------------------------------------

#[tokio::test]
async fn the_login_shows_that_the_profile_moved_to_another_origin_before_the_password() {
    let mut t = T::open(true, Box::new(|_, _| None)).await;
    t.app.open_login("teste");
    assert!(
        !t.screen().contains("apontava para"),
        "controle: sem troca de origem não há aviso"
    );
    t.app.moved_from = Some("http://old.example:8443".into());
    t.app.open_login("teste");
    let text = t.screen();
    assert!(
        text.contains("http://old.example:8443") && text.contains("mantidos"),
        "{text}"
    );
    assert!(text.contains("Entrando em http://127.0.0.1:9"), "{text}");
}

#[tokio::test]
async fn a_login_that_asks_for_a_new_password_says_so_and_a_normal_one_does_not() {
    let mut t = T::open(true, Box::new(|_, _| None)).await;
    t.src.login_result = Some(Ok(LoginDone {
        must_change_password: true,
    }));
    t.app.open_login("teste");
    t.chars("ana").await;
    t.press(KeyCode::Tab).await;
    t.chars("senha-planted").await;
    t.press(KeyCode::Tab).await;
    t.chars("123456").await;
    t.ctrl('s').await;
    let text = t.screen();
    assert!(
        text.contains("a senha precisa ser trocada") && text.contains("account password change"),
        "{text}"
    );
    assert!(!text.contains("senha-planted"));
    // Controle: o login normal nao mostra o aviso.
    t.press(KeyCode::Enter).await;
    t.app.open_login("teste");
    t.chars("ana").await;
    t.press(KeyCode::Tab).await;
    t.chars("senha-planted").await;
    t.press(KeyCode::Tab).await;
    t.chars("123456").await;
    t.ctrl('s').await;
    assert!(
        !t.screen().contains("precisa ser trocada"),
        "{}",
        t.screen()
    );
}

// ---- changes confirm: a previa do SERVER antes do TOTP (TUI2, M2) ----------------------------------------------------

#[tokio::test]
async fn confirming_a_change_shows_the_servers_preview_before_asking_for_the_totp_at_80x24() {
    let mut t = changes(Box::new(|op, _| match op {
        "listChanges" => Some(Ok(page(vec![json!({"id": "c-1"})], None))),
        "getChange" => Some(Ok(doc(
            json!({"id": "c-1", "digest": "d-1", "reason": "janela", "asset_id": "a-77",
                   "action_type": "remediation", "origin": "approval", "state": "authorized",
                   "row_version": 5, "steps_count": 3,
                   "steps": [{"command": "PASSO-LONGO-DEMAIS"}], "events": [{"kind": "EVENTO"}]}),
            "\"5\"",
        ))),
        _ => None,
    }))
    .await;
    t.press(KeyCode::Enter).await;
    pick_action(&mut t, "changes confirm").await;
    let lines = t.lines();
    assert_eq!(lines.len(), 24);
    let text = lines.join("\n");
    for shown in [
        "Matriz",
        "a-77",
        "remediation",
        "approval",
        "authorized",
        "steps_count: 3",
        "row_version: 5",
    ] {
        assert!(text.contains(shown), "falta {shown:?} na prévia:\n{text}");
    }
    // A prévia vem antes do campo do TOTP e dos passos/eventos longos (que não cabem).
    assert!(text.find("a-77") < text.find("Código TOTP"), "{text}");
    assert!(
        !text.contains("PASSO-LONGO") && !text.contains("EVENTO"),
        "{text}"
    );
    assert!(t.mutations().is_empty());
}

// ---- segredo emitido nunca cortado em 80 colunas (TUI2, M3, B6) -------------------------------------------------------

async fn issue_secret(op: &'static str, field: &'static str, token: String, screen: &str) -> T {
    let mut t = T::open(
        false,
        Box::new(move |called, _| match called {
            "listServiceAccounts" => {
                Some(Ok(page(vec![json!({"id": "sa-1", "name": "ci"})], None)))
            }
            _ if called == op => Some(Ok(Out::Value(json!({"id": "x-1", field: token.clone()})))),
            _ => None,
        }),
    )
    .await;
    let settings = super::registry::GROUPS
        .iter()
        .position(|(id, _)| *id == "settings")
        .unwrap();
    let position = super::registry::sections("settings")
        .iter()
        .position(|s| s.id == screen)
        .unwrap();
    let task = t.app.enter_group(settings, position);
    drain(&mut t.app, &mut t.src, task, |_| {}).await;
    let words = crate::tui::registry::cmd(op).unwrap().words;
    pick_action(&mut t, words).await;
    if crate::tui::registry::cmd(op).unwrap().flags & crate::table::TOTP != 0 {
        focus_field(&mut t, "Código TOTP").await;
        t.chars("123456").await;
    }
    t.ctrl('s').await;
    t
}

#[tokio::test]
async fn an_issued_secret_is_never_cut_at_80_columns_and_warns_about_terminal_recording() {
    let enrollment = format!("TARENR_{}", "ab01".repeat(16)); // 7 + 64 = 71
    let service = format!("tsa_{}", "cd".repeat(36) + "e"); // 4 + 73 = 77
    assert_eq!((enrollment.len(), service.len()), (71, 77));
    for (op, field, token, screen) in [
        (
            "issueAgentEnrollmentGrant",
            "enrollment_token",
            enrollment,
            "settings.agents",
        ),
        (
            "issueServiceAccountToken",
            "token",
            service,
            "settings.service-accounts",
        ),
    ] {
        let t = issue_secret(op, field, token.clone(), screen).await;
        assert_eq!((t.width, t.height), (80, 24));
        let lines = t.lines();
        assert!(
            lines.iter().any(|l| l.contains(&token)),
            "{op}: o valor inteiro cabe em uma linha de 80 colunas:\n{}",
            lines.join("\n")
        );
        let text = lines.join("\n");
        assert_eq!(text.matches("VALOR").count(), 1, "{text}");
        assert!(text.contains("UMA vez"), "{text}");
        assert!(
            text.contains("tmux capture-pane") && text.contains("PuTTY"),
            "o aviso de gravação do terminal falta:\n{text}"
        );
    }
}

#[tokio::test]
async fn a_secret_longer_than_the_frame_is_broken_into_lines_never_cut() {
    let token = format!("tsa_{}", "x1".repeat(60)); // 124 > 78
    let t = issue_secret(
        "issueServiceAccountToken",
        "token",
        token.clone(),
        "settings.service-accounts",
    )
    .await;
    let lines = t.lines();
    for part in [&token[..78], &token[78..]] {
        assert!(
            lines.iter().any(|l| l.contains(part)),
            "falta o pedaço {part:?}:
{}",
            lines.join(
                "
"
            )
        );
    }
}

// ---- organizacao do perfil e seletor para alem das 100 primeiras (TUI2, M4) --------------------------------------------

fn org_handler() -> Handler {
    Box::new(|op, args| match op {
        "getOrganization" => Some(match args.org.as_deref() {
            Some("org-99") => Ok(doc(
                json!({"id": "org-99", "name": "Distante", "status": "active"}),
                "\"1\"",
            )),
            _ => Err(problem(404, "not_found", "Not Found", &[])),
        }),
        "listOrganizationAssets" => Some(Ok(page(assets(1), None))),
        _ => None,
    })
}

#[tokio::test]
async fn the_profile_organization_outside_the_first_page_is_resolved_by_id_never_replaced_by_the_first()
 {
    // A dica nao esta nas 100 primeiras (o falso lista so Matriz e Filial): o SERVER a resolve pelo id.
    let mut t = T::open_full(Theme::PLAIN, Some("org-99"), false, org_handler()).await;
    assert_eq!(
        t.calls("getOrganization")
            .pop()
            .unwrap()
            .args
            .org
            .as_deref(),
        Some("org-99")
    );
    assert!(t.lines()[0].contains("org: Distante"), "{}", t.lines()[0]);
    t.group(1).await;
    assert_eq!(
        t.calls("listOrganizationAssets")
            .last()
            .unwrap()
            .args
            .org
            .as_deref(),
        Some("org-99")
    );
    // Dica que o SERVER tambem nao conhece: sem organizacao, com mensagem; nada vai a "org-1" (a primeira da lista).
    let mut t = T::open_full(Theme::PLAIN, Some("org-404"), false, org_handler()).await;
    assert!(t.lines()[0].contains("org: (todas)"), "{}", t.lines()[0]);
    assert!(
        t.screen().contains("não foi encontrada") && t.screen().contains("org-404"),
        "{}",
        t.screen()
    );
    t.group(1).await;
    assert!(t.screen().contains("Selecione uma organização"));
    assert!(t.calls("listOrganizationAssets").is_empty());
    // Controle: a dica que esta na lista (por nome, sem diferenciar maiusculas) nao precisa do SERVER.
    let t = T::open_full(Theme::PLAIN, Some("filial"), false, org_handler()).await;
    assert!(t.lines()[0].contains("org: Filial"));
    assert!(t.calls("getOrganization").is_empty());
}

#[tokio::test]
async fn the_organization_picker_pages_with_n_and_p_and_goes_by_id_with_a_slash() {
    let mut t = T::open(
        true,
        Box::new(|op, args| match op {
            "listOrganizations" => Some(Ok(match args.query.get("cursor") {
                None => page(vec![json!({"id": "org-1", "name": "Matriz"})], Some("N1")),
                Some(_) => page(vec![json!({"id": "org-z", "name": "Zeta"})], None),
            })),
            "getOrganization" => Some(Ok(doc(json!({"id": "org-77", "name": "Setenta"}), "\"1\""))),
            "listOrganizationAssets" => Some(Ok(page(assets(1), None))),
            _ => None,
        }),
    )
    .await;
    t.press(KeyCode::Char('o')).await;
    assert!(t.screen().contains("Matriz") && !t.screen().contains("Zeta"));
    assert!(t.screen().contains("n próxima"), "{}", t.screen());
    t.press(KeyCode::Char('n')).await;
    assert!(
        t.screen().contains("Zeta") && !t.screen().contains("Matriz"),
        "{}",
        t.screen()
    );
    // Ultima pagina: `n` nao pede nada; `p` volta a primeira.
    let before = t.calls("listOrganizations").len();
    t.press(KeyCode::Char('n')).await;
    assert_eq!(t.calls("listOrganizations").len(), before);
    t.press(KeyCode::Char('p')).await;
    assert!(t.screen().contains("Matriz") && !t.screen().contains("Zeta"));
    let cursors: Vec<Option<String>> = t
        .calls("listOrganizations")
        .iter()
        .map(|c| c.args.query.get("cursor").map(str::to_owned))
        .collect();
    assert_eq!(cursors, [None, Some("N1".to_owned()), None]);
    // Escolher uma organizacao da segunda pagina.
    t.press(KeyCode::Char('n')).await;
    t.press(KeyCode::Down).await; // "(todas as organizações)" -> Zeta
    t.press(KeyCode::Enter).await;
    assert!(t.lines()[0].contains("org: Zeta"), "{}", t.lines()[0]);
    // `/`: vai direto por identificador (o SERVER resolve; nada e filtrado no cliente).
    t.press(KeyCode::Char('o')).await;
    t.press(KeyCode::Char('/')).await;
    t.chars("org-77").await;
    t.ctrl('s').await;
    assert_eq!(
        t.calls("getOrganization")
            .pop()
            .unwrap()
            .args
            .org
            .as_deref(),
        Some("org-77")
    );
    assert!(t.lines()[0].contains("org: Setenta"), "{}", t.lines()[0]);
}

// ---- TOTP gerado e reenvio, Debug sem segredo, repeticao (TUI2, M5, B1, B3) -----------------------------------------

#[tokio::test]
async fn a_rejected_user_creation_keeps_the_generated_totp_secret_for_the_resend() {
    let attempts = Rc::new(RefCell::new(0_u32));
    let a = attempts.clone();
    let mut t = T::open(
        true,
        Box::new(move |op, _| {
            (op == "createUser").then(|| {
                *a.borrow_mut() += 1;
                if *a.borrow() == 1 {
                    Err(problem(
                        422,
                        "invalid_request",
                        "Invalid",
                        &[("username", "user_exists")],
                    ))
                } else {
                    Ok(Out::Value(json!({"id": "u-1"})))
                }
            })
        }),
    )
    .await;
    let users = super::registry::GROUPS
        .iter()
        .position(|(id, _)| *id == "users")
        .unwrap();
    t.group(users).await;
    pick_action(&mut t, "users create").await;
    let base32 = t
        .screen()
        .lines()
        .find_map(|l| l.split("base32: ").nth(1))
        .and_then(|s| s.split_whitespace().next())
        .map(str::to_owned)
        .unwrap();
    for (label, value) in [("username", "bia"), ("display_name", "Bia")] {
        focus_field(&mut t, label).await;
        t.chars(value).await;
    }
    for label in ["senha", "repita a senha"] {
        focus_field(&mut t, label).await;
        t.chars("senha-planted-9").await;
    }
    focus_field(&mut t, "Código TOTP").await;
    t.chars("111111").await;
    t.ctrl('s').await;
    // O SERVER recusou o username (422): o formulário volta aberto, com o erro ao lado do campo e o MESMO segredo.
    assert!(matches!(t.app.overlay, Overlay::Form(_)), "{}", t.screen());
    assert!(t.screen().contains("user_exists"), "{}", t.screen());
    assert!(
        t.screen().contains(&base32),
        "o segredo que a pessoa já cadastrou continua à vista"
    );
    focus_field(&mut t, "username").await;
    t.send(ctrl('u')).await;
    t.chars("bia2").await;
    t.ctrl('s').await;
    let calls = t.calls("createUser");
    assert_eq!(calls.len(), 2);
    for call in &calls {
        assert_eq!(
            call.args.body.as_ref().unwrap()["totp_secret_base32"],
            base32.as_str(),
            "o reenvio leva o mesmo segredo mostrado (não nulo, não outro)"
        );
    }
    assert_eq!(calls[1].args.body.as_ref().unwrap()["username"], "bia2");
}

#[tokio::test]
async fn debug_output_never_carries_a_password_a_totp_or_an_issued_token() {
    let args = Args {
        body: Some(json!({"password": "hunter2-planted", "totp_code": "654321"})),
        ..Args::default()
    };
    // Controle positivo: o corpo realmente tem o segredo.
    assert!(format!("{:?}", args.body).contains("hunter2-planted"));
    let request = super::app::Request {
        id: 1,
        op: "createUser",
        args,
        key: None,
        purpose: super::app::Purpose::Whoami,
    };
    let shown = format!("{request:?}{:?}", Task::Call(request.clone()));
    assert!(
        !shown.contains("hunter2") && !shown.contains("654321"),
        "{shown}"
    );
    let mut t = T::open(true, Box::new(|_, _| None)).await;
    t.app.overlay = Overlay::Notice(Box::new(super::app::Notice {
        title: "t".into(),
        lines: vec!["ATENÇÃO".into()],
        kind: super::app::NoticeKind::Ok,
        secret: Some(zeroize::Zeroizing::new("tsa_PLANTED-TOKEN".into())),
        reload: false,
        retry: Some(request),
        scroll: 0,
    }));
    assert!(
        t.screen().contains("tsa_PLANTED-TOKEN"),
        "controle: a tela o mostra"
    );
    let Overlay::Notice(notice) = &t.app.overlay else {
        panic!()
    };
    let shown = format!("{notice:?}");
    assert!(
        !shown.contains("PLANTED") && !shown.contains("hunter2"),
        "{shown}"
    );
}

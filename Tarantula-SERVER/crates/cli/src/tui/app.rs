//! O estado da TUI e o tratamento das teclas (06-T5). Nada aqui toca rede nem terminal: `handle` recebe um evento e
//! devolve, no maximo, uma `Task` (uma chamada ao SERVER, o login, o logout); o laco de `mod.rs` a executa e devolve
//! o resultado a `finish`. Assim cada tela e cada fluxo se testa com teclas simuladas e um SERVER de mentira.
//!
//! A TUI nao tem regra: "concluido" so aparece depois da resposta do SERVER, uma acao destrutiva so sai depois da
//! confirmacao, e todo texto vindo do SERVER chega aqui ja sanitizado (`render`) ou passa por `text::safe`.

use std::{collections::BTreeMap, fmt};

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use serde_json::{Map, Value};
use tarantula_api_client::{Revision, Secret};
use zeroize::Zeroizing;

use super::{
    forms::{Collected, Field, Form, FormKind, K, Role, fields_of},
    registry::{self, Class, GROUPS, Open, Screen},
    source::LoginDone,
    text::{Theme, safe},
};
use crate::{
    args::{Args, Out},
    error::{CliError, Report},
    render::{self, Shown},
    table::{Body, Cmd, Q, SPECIAL, TOTP},
};

pub const PAGE: i64 = 50;
const FILE_LIMIT: u64 = 32 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Org {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct Identity {
    pub login: String,
    pub global: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Focus {
    Menu,
    Content,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Conn {
    Unknown,
    Ok,
    Offline,
}

/// O que a TUI pede ao laco: uma chamada, o login ou o logout.
#[derive(Debug)]
pub enum Task {
    Call(Request),
    Login {
        username: String,
        password: Secret,
        totp: Secret,
    },
    Logout,
}

#[derive(Clone)]
pub struct Request {
    pub id: u64,
    pub op: &'static str,
    pub args: Args,
    /// A chave de idempotencia de uma repeticao (so depois de um desfecho desconhecido).
    pub key: Option<String>,
    pub purpose: Purpose,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // O corpo pode levar senha, TOTP ou segredo de credencial: nunca sai em `Debug`.
        f.debug_struct("Request")
            .field("id", &self.id)
            .field("op", &self.op)
            .field("args", &"<omitido>")
            .field("key", &self.key)
            .field("purpose", &self.purpose)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub enum Purpose {
    Whoami,
    Orgs,
    /// Uma pagina do seletor de organizacoes (`n`/`p`).
    OrgPage,
    /// `getOrganization` pelo id: a dica do perfil que nao esta na lista, ou "ir para" do seletor. `hint` e o texto
    /// do perfil (so ele); falhando, nunca se cai numa organizacao que ninguem escolheu.
    OrgById {
        hint: Option<String>,
    },
    Unread,
    /// Carrega (ou recarrega) a vista de numero de serie `view`.
    Load {
        view: u64,
    },
    /// Uma mudanca pedida pela pessoa.
    Mutate {
        cmd: &'static Cmd,
    },
    /// `changes confirm`: relê a correcao e so envia `next` se a revisao ainda e a que a pessoa viu.
    PreConfirm {
        next: Box<Request>,
        shown: String,
    },
}

#[allow(clippy::large_enum_variant)] // valor de vida curta: um por chamada
pub enum Outcome {
    Call(Request, Result<Out, CliError>),
    Login(Result<LoginDone, CliError>),
    Logout(Result<(), CliError>),
}

// ---- vistas ---------------------------------------------------------------------------------------------------

pub struct ListData {
    pub items: Vec<Value>,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub selected: usize,
    /// A pilha de cursores: `cursors[i]` e o cursor com que a pagina `i + 1` foi lida (a primeira e `None`).
    pub cursors: Vec<Option<String>>,
    pub next: Option<String>,
}

pub struct DocData {
    pub lines: Vec<String>,
    pub scroll: usize,
    pub etag: Option<String>,
    pub value: Value,
}

pub enum State {
    /// Nada a carregar ainda (falta organizacao ou parametro): a mensagem diz o que fazer.
    Waiting(String),
    Loading,
    Failed(Report),
    List(ListData),
    Doc(DocData),
}

pub struct View {
    pub screen: &'static Screen,
    pub cmd: &'static Cmd,
    /// Os identificadores de caminho ja conhecidos (`asset-id`...).
    pub ctx: BTreeMap<String, String>,
    pub title: String,
    pub state: State,
    pub serial: u64,
    /// Os filtros aplicados (enviados ao SERVER; nunca filtra no cliente).
    pub filter: Vec<(String, String)>,
}

impl View {
    pub fn page(&self) -> usize {
        match &self.state {
            State::List(list) => list.cursors.len().max(1),
            _ => 1,
        }
    }
}

// ---- sobreposicoes ----------------------------------------------------------------------------------------------

#[derive(Debug)]
pub enum Target {
    Action(usize),
    Section(&'static Screen),
    Org(Option<Org>),
}

#[derive(Debug)]
pub struct PickItem {
    pub label: String,
    pub target: Target,
}

#[derive(Debug)]
pub struct Picker {
    pub title: String,
    pub items: Vec<PickItem>,
    pub selected: usize,
    /// E o seletor de organizacoes (`n`/`p` mudam de pagina, `/` vai por identificador).
    pub orgs: bool,
}

#[derive(Debug)]
pub struct Confirm {
    pub title: String,
    pub lines: Vec<String>,
    pub request: Request,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoticeKind {
    Ok,
    Info,
    Error,
}

pub struct Notice {
    pub title: String,
    pub lines: Vec<String>,
    pub kind: NoticeKind,
    /// O valor que o SERVER emitiu e nao mostra de novo: exibido aqui uma vez e zerado ao fechar.
    pub secret: Option<Zeroizing<String>>,
    pub reload: bool,
    /// A mesma chamada, com a mesma chave de idempotencia (so depois de um desfecho desconhecido).
    pub retry: Option<Request>,
    pub scroll: usize,
}

impl fmt::Debug for Notice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // O valor emitido (token de inscricao ou de servico) nunca sai em `Debug`.
        f.debug_struct("Notice")
            .field("title", &self.title)
            .field("lines", &self.lines)
            .field("kind", &self.kind)
            .field("secret", &self.secret.as_ref().map(|_| "<oculto>"))
            .field("reload", &self.reload)
            .field("retry", &self.retry)
            .finish_non_exhaustive()
    }
}

impl Notice {
    fn new(title: &str, kind: NoticeKind, lines: Vec<String>, reload: bool) -> Box<Self> {
        Box::new(Self {
            title: title.to_owned(),
            lines,
            kind,
            secret: None,
            reload,
            retry: None,
            scroll: 0,
        })
    }
}

pub enum Overlay {
    None,
    Help,
    Picker(Picker),
    Form(Box<Form>),
    Confirm(Box<Confirm>),
    Notice(Box<Notice>),
}

pub struct App {
    pub theme: Theme,
    pub org_hint: Option<String>,
    pub identity: Option<Identity>,
    pub orgs: Vec<Org>,
    /// O cursor da proxima pagina de organizacoes e a pilha dos cursores ja lidos (a primeira pagina e `None`).
    pub orgs_next: Option<String>,
    pub org_cursors: Vec<Option<String>>,
    pub org: Option<Org>,
    pub unread: Option<u64>,
    pub conn: Conn,
    pub focus: Focus,
    pub menu_cursor: usize,
    pub group: usize,
    pub section: usize,
    pub stack: Vec<View>,
    pub overlay: Overlay,
    pub status: String,
    pub busy: Option<String>,
    pub quit: Option<i32>,
    pub origin: String,
    /// O perfil apontava para outra origem: o login a mostra (o CA e a organizacao antigos nao foram mantidos).
    pub moved_from: Option<String>,
    next_id: u64,
    want_unread: bool,
    /// O formulario enquanto a chamada dele esta em andamento (volta aberto se o SERVER recusar um campo).
    held_form: Option<Box<Form>>,
}

/// Ctrl+C (sair): vale em qualquer tela e tambem entre as teclas descartadas pelo laco.
pub fn is_ctrl_c(event: &Event) -> bool {
    matches!(event, Event::Key(key)
        if key.kind != KeyEventKind::Release
            && key.modifiers.contains(KeyModifiers::CONTROL)
            && key.code == KeyCode::Char('c'))
}

fn problem(report: &Report) -> String {
    let mut text = String::from("[FALHA]");
    if let Some(status) = report.status {
        text.push_str(&format!(" {status}"));
    }
    text.push_str(&format!(" {}", report.title));
    if !report.detail.is_empty() {
        text.push_str(&format!(" — {}", report.detail));
    }
    if !report.code.is_empty() && report.status.is_some() {
        text.push_str(&format!(" ({})", report.code));
    }
    text
}

fn lines_of(shown: &Shown) -> Vec<String> {
    render::human(shown).lines().map(str::to_owned).collect()
}

fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// Os identificadores de caminho que a navegacao ainda nao conhece, lidos da linha (ou do recurso) escolhida: pelo
/// nome do parametro (`version-id` -> `version_id`) e, numa lista, o ultimo que falta recebe o `id` da linha.
fn resolve_params(
    cmd: &Cmd,
    ctx: &BTreeMap<String, String>,
    row: Option<&Value>,
    id_fallback: bool,
) -> Vec<(String, String)> {
    let missing: Vec<&str> = cmd
        .params
        .iter()
        .copied()
        .filter(|p| !ctx.contains_key(*p))
        .collect();
    let mut out = Vec::new();
    for (i, param) in missing.iter().enumerate() {
        let key = param.replace('-', "_");
        let by_key = row.and_then(|r| r.get(&key)).and_then(scalar_text);
        let by_id = (id_fallback && i + 1 == missing.len())
            .then(|| row.and_then(|r| r.get("id")).and_then(scalar_text))
            .flatten();
        if let Some(value) = by_key.or(by_id) {
            out.push(((*param).to_owned(), value));
        }
    }
    out
}

fn secret_field(op: &str) -> Option<&'static str> {
    match op {
        "issueAgentEnrollmentGrant" | "issueAgentReenrollmentGrant" => Some("enrollment_token"),
        "issueServiceAccountToken" => Some("token"),
        _ => None,
    }
}

fn class_label(class: Class) -> &'static str {
    match class {
        Class::List => "[lista]",
        Class::View => "[ver]",
        Class::Form => "[form]",
        Class::Doc => "[doc]",
        Class::Confirm => "[confirma]",
        Class::Secret => "[segredo]",
    }
}

impl App {
    pub fn new(theme: Theme, org_hint: Option<String>, origin: String) -> Self {
        Self {
            theme,
            org_hint,
            identity: None,
            orgs: Vec::new(),
            orgs_next: None,
            org_cursors: vec![None],
            org: None,
            unread: None,
            conn: Conn::Unknown,
            focus: Focus::Menu,
            menu_cursor: 0,
            group: 0,
            section: 0,
            stack: Vec::new(),
            overlay: Overlay::None,
            status: String::new(),
            busy: None,
            quit: None,
            origin,
            moved_from: None,
            next_id: 1,
            want_unread: false,
            held_form: None,
        }
    }

    fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn call(&mut self, op: &'static str, args: Args, purpose: Purpose) -> Task {
        let id = self.id();
        self.busy = Some(registry::cmd(op).map_or(op, |c| c.words).to_owned());
        Task::Call(Request {
            id,
            op,
            args,
            key: None,
            purpose,
        })
    }

    /// A primeira tarefa: quem sou eu (e, sem credencial, o login).
    pub fn start(&mut self, needs_login: bool) -> Option<Task> {
        if needs_login {
            self.open_login("entre para continuar");
            None
        } else {
            Some(self.call("getCurrentIdentity", Args::default(), Purpose::Whoami))
        }
    }

    pub fn is_global(&self) -> bool {
        self.identity.as_ref().is_some_and(|i| i.global)
    }

    pub fn top(&self) -> Option<&View> {
        self.stack.last()
    }

    /// Os itens do menu que a pessoa ve: os 10 da WEB; "Usuarios" so para o administrador global (como a WEB; o
    /// SERVER decide de verdade e responde 403 a quem nao pode).
    pub fn menu(&self) -> Vec<(usize, &'static str)> {
        GROUPS
            .iter()
            .enumerate()
            .filter(|(_, (id, _))| *id != "users" || self.is_global())
            .map(|(i, (_, label))| (i, *label))
            .collect()
    }

    /// Trabalho de fundo quando nada esta em andamento: o contador do sino, uma vez por organizacao.
    pub fn background(&mut self) -> Option<Task> {
        if !self.want_unread {
            return None;
        }
        self.want_unread = false;
        let org = self.org.as_ref()?;
        let args = Args {
            org: Some(org.id.clone()),
            ..Args::default()
        };
        Some(self.call("getUnreadNotificationCount", args, Purpose::Unread))
    }

    // ---- resultados ---------------------------------------------------------------------------------------------

    /// Trata o resultado de uma tarefa; devolve a proxima, se houver.
    pub fn finish(&mut self, outcome: Outcome) -> Option<Task> {
        self.busy = None;
        match outcome {
            Outcome::Login(result) => self.finish_login(result),
            Outcome::Logout(result) => {
                if let Err(error) = result {
                    self.status = format!(
                        "o SERVER não confirmou o logout ({}); a credencial local foi apagada",
                        error.report().title
                    );
                }
                self.identity = None;
                self.stack.clear();
                self.open_login("sessão encerrada: entre de novo ou saia com Ctrl+C");
                None
            }
            Outcome::Call(request, result) => match result {
                Ok(out) => {
                    self.conn = Conn::Ok;
                    self.on_success(request, out)
                }
                Err(error) => self.on_error(request, &error),
            },
        }
    }

    fn finish_login(&mut self, result: Result<LoginDone, CliError>) -> Option<Task> {
        match result {
            Ok(done) => {
                self.overlay = Overlay::None;
                self.conn = Conn::Ok;
                self.moved_from = None;
                self.status = "[OK] sessão iniciada".into();
                if done.must_change_password {
                    self.overlay = Overlay::Notice(Notice::new(
                        "Troque a senha",
                        NoticeKind::Info,
                        vec![
                            "[ALERTA] a senha precisa ser trocada.".into(),
                            "Abra Configurações > Segurança e escolha \"account password change\" (na CLI: `tarantula account password change`).".into(),
                        ],
                        false,
                    ));
                }
                // Depois do login a TUI recomeca: identidade, organizacoes, tela.
                Some(self.call("getCurrentIdentity", Args::default(), Purpose::Whoami))
            }
            Err(error) => {
                let report = error.report();
                self.note_connection(&report);
                self.open_login(&problem(&report));
                None
            }
        }
    }

    fn note_connection(&mut self, report: &Report) {
        self.conn = if matches!(report.code.as_str(), "unavailable" | "outcome_unknown") {
            Conn::Offline
        } else {
            Conn::Ok
        };
    }

    fn on_success(&mut self, request: Request, out: Out) -> Option<Task> {
        match request.purpose {
            Purpose::Whoami => {
                if let Out::Value(v) | Out::Versioned(v, _) = &out {
                    self.identity = Some(Identity {
                        login: v
                            .get("username")
                            .and_then(Value::as_str)
                            .map_or_else(String::new, safe),
                        global: v
                            .get("is_global_administrator")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    });
                }
                let mut args = Args::default();
                args.query.set("limit", "100".into());
                Some(self.call("listOrganizations", args, Purpose::Orgs))
            }
            Purpose::Orgs => {
                self.want_unread = true;
                match self.take_orgs(&out) {
                    // A dica do perfil nao esta nas 100 primeiras: o SERVER a resolve pelo id (nunca a primeira da lista).
                    Some(hint) => {
                        let args = Args {
                            org: Some(hint.clone()),
                            ..Args::default()
                        };
                        Some(self.call(
                            "getOrganization",
                            args,
                            Purpose::OrgById { hint: Some(hint) },
                        ))
                    }
                    None => self.enter_group(self.group, self.section),
                }
            }
            Purpose::OrgPage => {
                self.read_org_page(&out);
                self.open_org_picker();
                None
            }
            Purpose::OrgById { .. } => {
                if let Out::Value(v) | Out::Versioned(v, _) = &out
                    && let Some(id) = v.get("id").and_then(Value::as_str)
                {
                    self.org = Some(Org {
                        id: id.to_owned(),
                        name: v
                            .get("name")
                            .and_then(Value::as_str)
                            .map_or_else(|| safe(id), safe),
                    });
                }
                self.unread = None;
                self.want_unread = true;
                self.enter_group(self.group, self.section)
            }
            Purpose::Unread => {
                if let Out::Value(v) | Out::Versioned(v, _) = &out {
                    self.unread = v
                        .get("unread")
                        .or_else(|| v.get("count"))
                        .and_then(Value::as_u64);
                }
                None
            }
            Purpose::Load { view } => {
                self.load_into(view, out);
                None
            }
            Purpose::Mutate { cmd } => {
                self.held_form = None;
                self.after_mutation(cmd, out)
            }
            Purpose::PreConfirm { next, shown } => {
                let current = match &out {
                    Out::Versioned(_, etag) => Revision::parse(etag).ok(),
                    _ => None,
                };
                // O que a pessoa leu e o que ela autoriza tem de ser a mesma revisao.
                if current.is_some() && current == Revision::parse(&shown).ok() {
                    self.busy = Some("changes confirm".into());
                    Some(Task::Call(*next))
                } else {
                    self.held_form = None;
                    self.overlay = Overlay::Notice(Notice::new(
                        "A correção mudou",
                        NoticeKind::Error,
                        vec![
                            "[FALHA] a correção mudou desde que você a abriu; nada foi enviado."
                                .into(),
                            "Releia a correção e confirme de novo.".into(),
                        ],
                        true,
                    ));
                    None
                }
            }
        }
    }

    /// Le uma pagina de organizacoes para o seletor.
    fn read_org_page(&mut self, out: &Out) {
        let Out::Value(v) = out else { return };
        if let Shown::List {
            data, next_cursor, ..
        } = render::from_value(200, v.clone(), None)
        {
            self.orgs = data
                .iter()
                .filter_map(|o| {
                    Some(Org {
                        id: o.get("id")?.as_str()?.to_owned(),
                        name: safe(o.get("name")?.as_str()?),
                    })
                })
                .collect();
            self.orgs_next = next_cursor;
        }
    }

    /// Escolhe a organizacao inicial. Sem dica: a primeira de quem nao e administrador global. Com dica (do perfil):
    /// a da lista com esse id ou nome; se nao esta nas 100 primeiras devolve a dica para o SERVER a resolver pelo id.
    /// Uma dica que nao se resolve NUNCA cai na primeira da lista: fica sem organizacao, com mensagem.
    fn take_orgs(&mut self, out: &Out) -> Option<String> {
        self.org_cursors = vec![None];
        self.read_org_page(out);
        if self.org.is_some() {
            return None;
        }
        let Some(hint) = self.org_hint.clone() else {
            if !self.is_global() {
                self.org = self.orgs.first().cloned();
            }
            return None;
        };
        let found = self
            .orgs
            .iter()
            .find(|o| o.id == hint || o.name.eq_ignore_ascii_case(&hint))
            .cloned();
        if found.is_some() {
            self.org = found;
            return None;
        }
        Some(hint)
    }

    fn on_error(&mut self, request: Request, error: &CliError) -> Option<Task> {
        let report = error.report_for(false);
        self.note_connection(&report);
        if matches!(request.purpose, Purpose::Unread) {
            return None; // o sino e opcional (um token nao o tem)
        }
        if report.exit_code == 4 {
            // DEC-061: 15 min de inatividade ou 8 h absolutas. Nao reenvia nada sozinho.
            self.held_form = None;
            self.open_login("sessão expirada ou ausente: entre de novo (nada foi reenviado)");
            return None;
        }
        match request.purpose.clone() {
            Purpose::Load { view } => {
                if let Some(v) = self.stack.iter_mut().find(|v| v.serial == view) {
                    v.state = State::Failed(report);
                }
                None
            }
            Purpose::Whoami => {
                self.status = problem(&report);
                None
            }
            Purpose::Orgs => {
                self.status = problem(&report);
                self.enter_group(self.group, self.section)
            }
            Purpose::OrgPage => {
                // Volta a pagina que estava (o cursor empurrado nao valeu).
                if self.org_cursors.len() > 1 {
                    self.org_cursors.pop();
                }
                self.status = problem(&report);
                None
            }
            Purpose::OrgById { hint: Some(hint) } => {
                self.org = None;
                self.status = format!(
                    "[ALERTA] a organização do perfil ({}) não foi encontrada ({}): escolha uma com a tecla o",
                    safe(&hint),
                    report.status.map_or(report.code.clone(), |s| s.to_string())
                );
                self.enter_group(self.group, self.section)
            }
            Purpose::OrgById { hint: None } => {
                self.status = problem(&report);
                None
            }
            Purpose::Mutate { .. } => self.failed_mutation(request, &report),
            Purpose::PreConfirm { next, .. } => self.failed_mutation(*next, &report),
            Purpose::Unread => None,
        }
    }

    fn failed_mutation(&mut self, request: Request, report: &Report) -> Option<Task> {
        // 400/422 com erro de campo: o formulario volta aberto, com o erro ao lado do campo.
        if let (Some(mut form), Some(errors)) = (self.held_form.take(), report.errors.as_ref())
            && form.apply_server_errors(errors)
        {
            form.error = Some(problem(report));
            self.overlay = Overlay::Form(form);
            return None;
        }
        self.held_form = None;
        let mut lines = vec![problem(report)];
        let mut reload = false;
        let mut retry = None;
        match report.status {
            Some(412) => {
                lines.push(
                    "Alterado por outra pessoa desde que você leu: nada foi sobrescrito.".into(),
                );
                lines.push(
                    "Feche para recarregar o item e refaça a edição com a revisão nova.".into(),
                );
                reload = true;
            }
            Some(403) => lines.push("O SERVER negou esta ação para o seu papel ou escopo.".into()),
            Some(409) => {
                lines.push(
                    "Conflito de estado ou de chave: releia o recurso antes de tentar de novo."
                        .into(),
                );
            }
            _ => {}
        }
        if report.outcome_unknown {
            lines.push(
                "[INCERTO] não se sabe se a operação foi aplicada. Consulte o recurso antes de repetir.".into(),
            );
            if let Some(key) = &report.idempotency_key {
                lines.push(format!("Chave de idempotência: {}", safe(key)));
                lines.push(
                    "t: repetir com a MESMA chave (um só efeito, mesmo se já foi aplicada).".into(),
                );
                lines.push(
                    "Se a ação pediu TOTP, o código pode ter vencido: a repetição o reenvia como estava e o SERVER pode recusá-lo."
                        .into(),
                );
                let mut again = request;
                again.key = Some(key.clone());
                retry = Some(again);
            }
            reload = true;
        }
        if report.code == "applied_unreadable" {
            lines.push(
                "[ALERTA] a operação foi APLICADA; a resposta não pôde ser lida. Não repita."
                    .into(),
            );
            reload = true;
        }
        let mut notice = Notice::new("A ação não foi concluída", NoticeKind::Error, lines, reload);
        notice.retry = retry;
        self.overlay = Overlay::Notice(notice);
        None
    }

    fn after_mutation(&mut self, cmd: &'static Cmd, out: Out) -> Option<Task> {
        let mut lines = Vec::new();
        let mut secret = None;
        let mut title = "Concluído";
        match out {
            Out::Empty => lines.push("[OK] concluído (confirmado pelo SERVER)".into()),
            Out::Accepted(receipt, location) => {
                title = "Aceito, não concluído";
                lines.extend(lines_of(&Shown::Accepted {
                    receipt,
                    location,
                    final_state: None,
                }));
                lines.push(
                    "Acompanhe o estado pela tela (r recarrega); nada foi dado como concluído."
                        .into(),
                );
            }
            Out::Value(mut v) | Out::Versioned(mut v, _) => {
                if let Some(field) = secret_field(cmd.op) {
                    match v.get_mut(field).map(Value::take) {
                        Some(Value::String(value)) => {
                            secret = Some(Zeroizing::new(value));
                            lines.push(
                                "ATENÇÃO: o valor abaixo é exibido UMA vez e não poderá ser lido de novo.".into(),
                            );
                            lines.push(
                                "Não grave este terminal agora: tmux capture-pane, log do PuTTY ou `script` guardam o valor.".into(),
                            );
                        }
                        _ => lines.push(
                            "O valor não pode ser exibido de novo (resposta repetida de uma emissão anterior)."
                                .into(),
                        ),
                    }
                    if let Value::Object(map) = &mut v {
                        map.remove(field);
                    }
                } else {
                    lines.push("[OK] concluído (confirmado pelo SERVER)".into());
                }
                lines.extend(lines_of(&Shown::Result {
                    status: cmd.ok,
                    data: v,
                    etag: None,
                }));
            }
            Out::Download(_) => lines.push("Arquivo recebido: use a CLI para gravá-lo.".into()),
        }
        let mut notice = Notice::new(title, NoticeKind::Ok, lines, true);
        notice.secret = secret;
        self.overlay = Overlay::Notice(notice);
        // Um recurso excluido some da tela de detalhe: volta para a lista.
        if cmd.method == "DELETE"
            && self.stack.len() > 1
            && self.top().is_some_and(|v| {
                !cmd.params.is_empty() && cmd.params.iter().all(|p| v.ctx.contains_key(*p))
            })
        {
            self.stack.pop();
        }
        None
    }

    fn load_into(&mut self, serial: u64, out: Out) {
        let Some(index) = self.stack.iter().position(|v| v.serial == serial) else {
            return; // resposta atrasada de uma tela que ja saiu
        };
        let cmd = self.stack[index].cmd;
        let cursors = match &self.stack[index].state {
            State::List(list) => list.cursors.clone(),
            _ => vec![None],
        };
        let state = match out {
            Out::Value(value) => match render::from_value(cmd.ok, value.clone(), None) {
                Shown::List {
                    data, next_cursor, ..
                } => {
                    let (columns, rows) = render::table_parts(&data).unwrap_or_default();
                    State::List(ListData {
                        items: data,
                        columns,
                        rows,
                        selected: 0,
                        cursors,
                        next: next_cursor,
                    })
                }
                shown => State::Doc(DocData {
                    lines: lines_of(&shown),
                    scroll: 0,
                    etag: None,
                    value,
                }),
            },
            Out::Versioned(value, etag) => {
                let shown = render::from_value(cmd.ok, value.clone(), Some(etag.clone()));
                State::Doc(DocData {
                    lines: lines_of(&shown),
                    scroll: 0,
                    etag: Some(etag),
                    value,
                })
            }
            Out::Accepted(receipt, location) => State::Doc(DocData {
                lines: lines_of(&Shown::Accepted {
                    receipt: receipt.clone(),
                    location,
                    final_state: None,
                }),
                scroll: 0,
                etag: None,
                value: receipt,
            }),
            Out::Empty => State::Doc(DocData {
                lines: vec!["[OK] concluído".into()],
                scroll: 0,
                etag: None,
                value: Value::Null,
            }),
            Out::Download(_) => State::Waiting("conteúdo em arquivo: use a CLI".into()),
        };
        self.stack[index].state = state;
    }

    // ---- carregar vistas ----------------------------------------------------------------------------------------

    /// Monta a chamada de leitura de uma vista; `Err` e o que falta (organizacao, parametro).
    fn read_args(&self, view: &View) -> Result<Args, String> {
        let mut args = Args::default();
        if view.cmd.org {
            match &self.org {
                Some(org) => args.org = Some(org.id.clone()),
                None => {
                    return Err(
                        "Selecione uma organização (tecla o): esta tela é por organização.".into(),
                    );
                }
            }
        }
        for param in view.cmd.params {
            match view.ctx.get(*param) {
                Some(value) => args.path.push(value.clone()),
                None => return Err(format!("Informe {param}: Enter abre o formulário.")),
            }
        }
        for (name, value) in &view.filter {
            args.query.set(name, value.clone());
        }
        // 07-T15: a consulta obrigatória que ainda não foi informada (o texto da busca) pede o filtro; não chama o SERVER.
        if let Some((name, _)) = view.cmd.query.iter().find(|(name, kind)| {
            matches!(kind, Q::Req) && !view.filter.iter().any(|(n, v)| n == name && !v.is_empty())
        }) {
            return Err(format!("Informe {name}: a tecla / abre o filtro."));
        }
        // A busca vale na organização ativa da TUI (o filtro pode dizer outra); sem organização ativa, na instalação.
        if view.cmd.query.iter().any(|(n, _)| *n == "organization_id")
            && args.query.get("organization_id").is_none()
            && let Some(org) = &self.org
        {
            args.query.set("organization_id", org.id.clone());
        }
        if view.cmd.query.iter().any(|(n, _)| *n == "limit") {
            args.query.set("limit", PAGE.to_string());
        }
        // O cursor da pagina atual (a pilha e da lista: `n`/`p` a empurram/tiram antes de carregar).
        if let State::List(list) = &view.state
            && let Some(Some(cursor)) = list.cursors.last()
        {
            let key = if view.cmd.query.iter().any(|(n, _)| *n == "after") {
                "after"
            } else {
                "cursor"
            };
            args.query.set(key, cursor.clone());
        }
        Ok(args)
    }

    /// (Re)carrega a vista do topo.
    fn load_top(&mut self) -> Option<Task> {
        let index = self.stack.len().checked_sub(1)?;
        let args = match self.read_args(&self.stack[index]) {
            Ok(args) => args,
            Err(message) => {
                self.stack[index].state = State::Waiting(message);
                return None;
            }
        };
        let serial = self.id();
        let view = &mut self.stack[index];
        view.serial = serial;
        let op = view.cmd.op;
        if !matches!(view.state, State::List(_)) {
            view.state = State::Loading;
        }
        self.busy = Some(registry::cmd(op).map_or(op, |c| c.words).to_owned());
        Some(Task::Call(Request {
            id: serial,
            op,
            args,
            key: None,
            purpose: Purpose::Load { view: serial },
        }))
    }

    /// Entra num item do menu: a vista raiz da secao.
    pub fn enter_group(&mut self, group: usize, section: usize) -> Option<Task> {
        self.group = group;
        self.menu_cursor = group;
        self.section = section;
        self.focus = Focus::Content;
        let screens = registry::sections(GROUPS[group].0);
        let screen = screens.get(section).or_else(|| screens.first())?;
        self.stack.clear();
        self.push_view(screen, screen.primary, BTreeMap::new(), Vec::new())
    }

    fn push_view(
        &mut self,
        screen: &'static Screen,
        op: &str,
        ctx: BTreeMap<String, String>,
        filter: Vec<(String, String)>,
    ) -> Option<Task> {
        let cmd = registry::cmd(op)?;
        let title = if op == screen.primary {
            screen.title.to_owned()
        } else {
            format!("{} · {}", screen.title, cmd.words)
        };
        self.stack.push(View {
            screen,
            cmd,
            ctx,
            title,
            state: State::Loading,
            serial: 0,
            filter,
        });
        self.load_top()
    }

    // ---- teclado -------------------------------------------------------------------------------------------------

    /// Colagem delimitada: o texto entra no campo em foco como TEXTO (nunca como teclas: nenhuma quebra de linha vira
    /// Enter, nenhuma letra vira atalho). So um formulario a recebe; em qualquer outro lugar e ignorada.
    fn paste(&mut self, text: &str) {
        let Overlay::Form(form) = &mut self.overlay else {
            return;
        };
        if let Some(field) = form.fields.get_mut(form.focus)
            && !field.is_cycle()
        {
            field.error = field.input.paste(text).err().map(|_| {
                "colar várias linhas não é aceito aqui (segredo ou documento: use o caminho de arquivo)"
                    .to_owned()
            });
        }
    }

    pub fn handle(&mut self, event: &Event) -> Option<Task> {
        let key = match event {
            Event::Key(key) => key,
            Event::Paste(text) => {
                self.paste(text);
                return None;
            }
            _ => return None,
        };
        if key.kind == KeyEventKind::Release {
            return None;
        }
        // Ctrl+C sai de qualquer lugar (a tela e restaurada pelo laco): em forma nenhuma nada e enviado.
        if is_ctrl_c(event) {
            self.quit = Some(0);
            return None;
        }
        match &self.overlay {
            Overlay::None => self.key_screen(key),
            Overlay::Help => {
                self.overlay = Overlay::None;
                None
            }
            Overlay::Picker(_) => self.key_picker(key),
            Overlay::Form(_) => self.key_form(key),
            Overlay::Confirm(_) => self.key_confirm(key),
            Overlay::Notice(_) => self.key_notice(key),
        }
    }

    fn key_screen(&mut self, key: &KeyEvent) -> Option<Task> {
        let code = key.code;
        match code {
            KeyCode::Char('q') => {
                self.quit = Some(0);
                return None;
            }
            KeyCode::Char('?') => {
                self.overlay = Overlay::Help;
                return None;
            }
            KeyCode::Char('o') => {
                self.open_org_picker();
                return None;
            }
            KeyCode::Char('b') => return self.open_bell(),
            KeyCode::Char('l') => {
                self.ask_logout();
                return None;
            }
            _ => {}
        }
        if self.focus == Focus::Menu {
            let items = self.menu();
            let position = items
                .iter()
                .position(|(i, _)| *i == self.menu_cursor)
                .unwrap_or(0);
            match code {
                KeyCode::Up | KeyCode::Char('k') if position > 0 => {
                    self.menu_cursor = items[position - 1].0;
                }
                KeyCode::Down | KeyCode::Char('j') if position + 1 < items.len() => {
                    self.menu_cursor = items[position + 1].0;
                }
                KeyCode::Enter | KeyCode::Right => {
                    let group = self.menu_cursor;
                    return self.enter_group(group, 0);
                }
                _ => {}
            }
            return None;
        }
        self.key_content(key)
    }

    fn key_content(&mut self, key: &KeyEvent) -> Option<Task> {
        match key.code {
            KeyCode::Esc | KeyCode::Left | KeyCode::Backspace => {
                if self.stack.len() > 1 {
                    self.stack.pop();
                    self.status.clear();
                } else {
                    self.focus = Focus::Menu;
                }
                None
            }
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::PageUp => self.move_selection(-10),
            KeyCode::PageDown => self.move_selection(10),
            KeyCode::Home => self.move_selection(i64::MIN / 2),
            KeyCode::End => self.move_selection(i64::MAX / 2),
            KeyCode::Enter | KeyCode::Right => self.open_selected(),
            KeyCode::Char('r') => self.load_top(),
            KeyCode::Char('n') => self.next_page(),
            KeyCode::Char('p') => self.prev_page(),
            KeyCode::Char('/') => {
                self.open_filter();
                None
            }
            KeyCode::Char('a') => {
                self.open_actions();
                None
            }
            KeyCode::Char('s') => {
                self.open_sections();
                None
            }
            KeyCode::Char(']') => self.step_section(1),
            KeyCode::Char('[') => self.step_section(-1),
            _ => None,
        }
    }

    fn move_selection(&mut self, delta: i64) -> Option<Task> {
        let view = self.stack.last_mut()?;
        match &mut view.state {
            State::List(list) => {
                let last = list.items.len().saturating_sub(1) as i64;
                list.selected = (list.selected as i64 + delta).clamp(0, last) as usize;
            }
            State::Doc(doc) => {
                let last = doc.lines.len().saturating_sub(1) as i64;
                doc.scroll = (doc.scroll as i64 + delta).clamp(0, last) as usize;
            }
            _ => {}
        }
        None
    }

    fn next_page(&mut self) -> Option<Task> {
        let view = self.stack.last_mut()?;
        let State::List(list) = &mut view.state else {
            return None;
        };
        let next = list.next.clone()?;
        list.cursors.push(Some(next));
        self.load_top()
    }

    fn prev_page(&mut self) -> Option<Task> {
        let view = self.stack.last_mut()?;
        let State::List(list) = &mut view.state else {
            return None;
        };
        if list.cursors.len() <= 1 {
            return None;
        }
        list.cursors.pop();
        self.load_top()
    }

    fn step_section(&mut self, delta: i64) -> Option<Task> {
        if self.stack.len() > 1 {
            return None;
        }
        let screens = registry::sections(GROUPS[self.group].0);
        if screens.len() < 2 {
            return None;
        }
        let next = (self.section as i64 + delta).rem_euclid(screens.len() as i64) as usize;
        self.enter_group(self.group, next)
    }

    fn open_selected(&mut self) -> Option<Task> {
        let view = self.stack.last()?;
        match &view.state {
            State::Waiting(_) => {
                let cmd = view.cmd;
                let class = registry::actions_of(view.screen.id)
                    .into_iter()
                    .find(|(c, _)| c.op == cmd.op)
                    .map_or(Class::View, |(_, class)| class);
                self.start_action(cmd, class)
            }
            State::Failed(_) => self.load_top(),
            State::List(list) => {
                let row = list.items.get(list.selected)?.clone();
                let screen = view.screen;
                let ctx = view.ctx.clone();
                let open = if view.cmd.op == screen.primary {
                    screen.open
                } else {
                    Open::Row
                };
                match open {
                    Open::Row => {
                        let lines = lines_of(&Shown::Result {
                            status: 200,
                            data: row,
                            etag: None,
                        });
                        self.overlay =
                            Overlay::Notice(Notice::new("Item", NoticeKind::Info, lines, false));
                        None
                    }
                    Open::Screen(id) => {
                        let target = registry::screen(id)?;
                        self.open_detail(target, target.primary, ctx, &row)
                    }
                    Open::Op(op) => self.open_detail(screen, op, ctx, &row),
                }
            }
            _ => None,
        }
    }

    fn open_detail(
        &mut self,
        screen: &'static Screen,
        op: &str,
        mut ctx: BTreeMap<String, String>,
        row: &Value,
    ) -> Option<Task> {
        let cmd = registry::cmd(op)?;
        for (name, value) in resolve_params(cmd, &ctx, Some(row), true) {
            ctx.insert(name, value);
        }
        if cmd.params.iter().any(|p| !ctx.contains_key(*p)) {
            self.status = "[FALHA] o item não tem identificador".into();
            return None;
        }
        self.push_view(screen, op, ctx, Vec::new())
    }

    // ---- listas: filtro --------------------------------------------------------------------------------------

    fn open_filter(&mut self) {
        let Some(view) = self.stack.last() else {
            return;
        };
        let mut form = Form::blank(&format!("Filtro de {}", view.title), FormKind::Filter);
        for (name, kind) in view.cmd.query {
            if matches!(*name, "cursor" | "limit" | "after") {
                continue;
            }
            let k = match kind {
                Q::Int => K::Int,
                Q::Bool => K::Bool,
                _ => K::Str,
            };
            let mut field = Field::new(name, Role::Query((*name).to_owned()), k, false);
            if let Some((_, value)) = view.filter.iter().find(|(n, _)| n == name) {
                field.input.set(value);
            }
            form.fields.push(field);
        }
        if form.fields.is_empty() {
            self.status = "esta tela não tem filtros".into();
            return;
        }
        form.notes.push(
            "O filtro é enviado ao SERVER (nunca se filtra no cliente). Vazio = sem filtro.".into(),
        );
        self.overlay = Overlay::Form(Box::new(form));
    }

    // ---- organizacao, sino, sessao ------------------------------------------------------------------------------

    fn open_org_picker(&mut self) {
        let mut items = Vec::new();
        if self.is_global() {
            items.push(PickItem {
                label: "(todas as organizações)".into(),
                target: Target::Org(None),
            });
        }
        for org in &self.orgs {
            items.push(PickItem {
                label: org.name.clone(),
                target: Target::Org(Some(org.clone())),
            });
        }
        if items.is_empty() {
            self.status = "nenhuma organização disponível".into();
            return;
        }
        let selected = self
            .org
            .as_ref()
            .and_then(|o| {
                items
                    .iter()
                    .position(|i| matches!(&i.target, Target::Org(Some(x)) if x == o))
            })
            .unwrap_or(0);
        let page = self.org_cursors.len();
        let title = if self.orgs_next.is_some() || page > 1 {
            format!("Organização · página {page} (n próxima · p anterior)")
        } else {
            "Organização".to_owned()
        };
        self.overlay = Overlay::Picker(Picker {
            title,
            items,
            selected,
            orgs: true,
        });
    }

    fn open_bell(&mut self) -> Option<Task> {
        let screen = registry::screen("bell")?;
        self.focus = Focus::Content;
        self.want_unread = true;
        self.push_view(screen, screen.primary, BTreeMap::new(), Vec::new())
    }

    fn ask_logout(&mut self) {
        let Some(cmd) = registry::cmd("logout") else {
            return;
        };
        let id = self.id();
        self.overlay = Overlay::Confirm(Box::new(Confirm {
            title: "Sair da sessão".into(),
            lines: vec![
                "Encerra a sessão no SERVER e apaga a credencial local.".into(),
                "Depois a TUI pede o login de novo.".into(),
            ],
            request: Request {
                id,
                op: cmd.op,
                args: Args::default(),
                key: None,
                purpose: Purpose::Mutate { cmd },
            },
        }));
    }

    pub fn open_login(&mut self, reason: &str) {
        let mut form = Form::blank("Entrar", FormKind::Login);
        form.notes
            .push(format!("Entrando em {}", safe(&self.origin)));
        if let Some(from) = &self.moved_from {
            form.notes.push(format!(
                "ATENÇÃO: o perfil apontava para {}; passa a apontar para a origem acima. O CA e a organização do perfil anterior NÃO foram mantidos (informe --ca-file e --organization se precisar).",
                safe(from)
            ));
        }
        form.notes.push(safe(reason));
        let mut user = Field::new("login", Role::Own("username"), K::Str, true);
        if let Some(identity) = &self.identity {
            user.input.set(&identity.login);
            form.focus = 1;
        }
        form.fields.push(user);
        form.fields.push(Field::masked(
            "senha",
            Role::Secret("password".into()),
            true,
        ));
        // DEC-139: o codigo so e pedido pelo SERVER enquanto o segundo fator da conta esta ligado.
        form.add_totp_optional();
        self.overlay = Overlay::Form(Box::new(form));
    }

    // ---- secoes e acoes -----------------------------------------------------------------------------------------

    fn open_sections(&mut self) {
        let Some(view) = self.stack.last() else {
            return;
        };
        let children = registry::children(view.screen.id);
        let (title, screens) = if children.is_empty() {
            ("Seções", registry::sections(GROUPS[self.group].0))
        } else {
            ("Seções do item", children)
        };
        if screens.is_empty() {
            return;
        }
        self.overlay = Overlay::Picker(Picker {
            title: title.into(),
            items: screens
                .into_iter()
                .map(|s| PickItem {
                    label: s.title.to_owned(),
                    target: Target::Section(s),
                })
                .collect(),
            selected: 0,
            orgs: false,
        });
    }

    /// As acoes da vista: as operacoes da tela, menos a que a propria vista mostra.
    pub fn actions(&self) -> Vec<(&'static Cmd, Class)> {
        let Some(view) = self.top() else {
            return Vec::new();
        };
        registry::actions_of(view.screen.id)
            .into_iter()
            .filter(|(cmd, _)| {
                cmd.op != view.cmd.op
                    && !(view.cmd.op == view.screen.primary
                        && matches!(view.screen.open, Open::Op(op) if op == cmd.op))
            })
            .collect()
    }

    fn open_actions(&mut self) {
        let actions = self.actions();
        if actions.is_empty() {
            self.status = "esta tela não tem ações".into();
            return;
        }
        let items = actions
            .iter()
            .enumerate()
            .map(|(i, (cmd, class))| PickItem {
                label: format!("{:<10} {}", class_label(*class), cmd.words),
                target: Target::Action(i),
            })
            .collect();
        self.overlay = Overlay::Picker(Picker {
            title: "Ações".into(),
            items,
            selected: 0,
            orgs: false,
        });
    }

    fn key_picker(&mut self, key: &KeyEvent) -> Option<Task> {
        let Overlay::Picker(picker) = &mut self.overlay else {
            return None;
        };
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => {
                self.overlay = Overlay::None;
                None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                picker.selected = picker.selected.saturating_sub(1);
                None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                picker.selected = (picker.selected + 1).min(picker.items.len().saturating_sub(1));
                None
            }
            KeyCode::Char('/') if picker.orgs => {
                self.open_org_by_id();
                None
            }
            KeyCode::Char('n') if picker.orgs => self.org_page(true),
            KeyCode::Char('p') if picker.orgs => self.org_page(false),
            KeyCode::Enter => {
                let Overlay::Picker(picker) = std::mem::replace(&mut self.overlay, Overlay::None)
                else {
                    return None;
                };
                let item = picker.items.into_iter().nth(picker.selected)?;
                self.pick(item.target)
            }
            _ => None,
        }
    }

    /// `n`/`p` no seletor: a pagina seguinte (cursor do SERVER) ou a anterior (pilha de cursores).
    fn org_page(&mut self, forward: bool) -> Option<Task> {
        if forward {
            let next = self.orgs_next.clone()?;
            self.org_cursors.push(Some(next));
        } else {
            if self.org_cursors.len() <= 1 {
                return None;
            }
            self.org_cursors.pop();
        }
        let mut args = Args::default();
        args.query.set("limit", "100".into());
        if let Some(Some(cursor)) = self.org_cursors.last() {
            args.query.set("cursor", cursor.clone());
        }
        Some(self.call("listOrganizations", args, Purpose::OrgPage))
    }

    /// `/` no seletor: o SERVER nao filtra a lista de organizacoes (e a TUI nunca filtra no cliente uma pagina
    /// parcial); a saida para alem das 100 primeiras e `n`/`p` ou ir direto por identificador.
    fn open_org_by_id(&mut self) {
        let mut form = Form::blank("Ir para a organização", FormKind::OrgById);
        form.notes
            .push("O SERVER resolve o identificador; nenhum filtro é aplicado no cliente.".into());
        form.fields.push(Field::new(
            "id da organização",
            Role::Own("org_id"),
            K::Str,
            true,
        ));
        self.overlay = Overlay::Form(Box::new(form));
    }

    fn pick(&mut self, target: Target) -> Option<Task> {
        match target {
            Target::Org(org) => {
                self.org = org;
                self.unread = None;
                self.want_unread = true;
                self.enter_group(self.group, self.section)
            }
            Target::Section(screen) => {
                if screen.parent.is_empty() {
                    let position = registry::sections(GROUPS[self.group].0)
                        .iter()
                        .position(|s| s.id == screen.id)
                        .unwrap_or(0);
                    self.enter_group(self.group, position)
                } else {
                    let ctx = self.top()?.ctx.clone();
                    self.push_view(screen, screen.primary, ctx, Vec::new())
                }
            }
            Target::Action(index) => {
                let (cmd, class) = *self.actions().get(index)?;
                self.start_action(cmd, class)
            }
        }
    }

    // ---- acoes ---------------------------------------------------------------------------------------------------

    fn start_action(&mut self, cmd: &'static Cmd, class: Class) -> Option<Task> {
        let view = self.top()?;
        let (row, prefill, etag) = match &view.state {
            State::List(list) => (list.items.get(list.selected).cloned(), None, None),
            State::Doc(doc) => (
                Some(doc.value.clone()),
                Some(doc.value.clone()),
                doc.etag.clone(),
            ),
            _ => (None, None, None),
        };
        let from_list = matches!(view.state, State::List(_));
        let mut resolved = view.ctx.clone();
        for (name, value) in resolve_params(cmd, &view.ctx, row.as_ref(), from_list) {
            resolved.insert(name, value);
        }
        // Editar exige a revisao lida: na lista, abra o item antes.
        if cmd.rev && etag.is_none() {
            self.status = "Abra o item (Enter): a edição usa a revisão lida (If-Match).".into();
            return None;
        }
        match cmd.op {
            "changeCurrentPassword" => return self.open_dedicated(FormKind::ChangePassword),
            "rotateCurrentTotp" => return self.open_dedicated(FormKind::RotateTotp),
            "disableOwnMfa" => return self.open_dedicated(FormKind::DisableMfa),
            "enableOwnMfa" => return self.open_dedicated(FormKind::EnableMfa),
            "createUser" => return self.open_dedicated(FormKind::CreateUser),
            _ => {}
        }
        let fields = fields_of(cmd.op);
        let file_only = class == Class::Doc
            && (cmd.body == Body::Csv
                || (fields.is_empty() && cmd.body == Body::Json)
                || fields
                    .iter()
                    .any(|f| matches!(f.kind, K::Json) || matches!(f.name, "left" | "right")));
        let has_query = cmd
            .query
            .iter()
            .any(|(n, _)| !matches!(*n, "cursor" | "limit" | "after"));
        let secret_form = matches!(cmd.op, "createCredential" | "replaceCredentialSecret");
        let secret_required = cmd.op == "replaceCredentialSecret";
        let needs_form = cmd.params.iter().any(|p| !resolved.contains_key(*p))
            || has_query
            || !fields.is_empty()
            || file_only
            || cmd.flags & (TOTP | SPECIAL) != 0
            || secret_form;
        if !needs_form {
            return match class {
                Class::List | Class::View => self.open_read(cmd, &resolved, Vec::new()),
                _ => {
                    let request = self.mutation(cmd, &resolved, Collected::default()).ok()?;
                    self.ask_confirm(cmd, &resolved, request, &Collected::default());
                    None
                }
            };
        }
        let use_prefill = cmd.rev || matches!(cmd.op, "confirmChange" | "resolveChange");
        let mut form = Form::for_action(
            cmd,
            cmd.words,
            &resolved,
            if use_prefill { prefill.as_ref() } else { None },
            if cmd.rev { etag.as_deref() } else { None },
            file_only,
        );
        form.resolved = resolved;
        form.class = Some(class);
        if secret_form {
            form.add_secret_file(secret_required);
        }
        if cmd.flags & SPECIAL != 0 {
            form.notes.push(
                "A correção será APLICADA ao equipamento: confira ativo, ação, origem e versão (DEC-019).".into(),
            );
            // A prévia vem do SERVER (a correção lida agora), ANTES do TOTP e da palavra: a pessoa autoriza o que viu.
            if let Some(change) = &prefill {
                form.notes.extend(self.change_preview(change));
            }
        }
        if cmd.flags & TOTP != 0 {
            form.add_totp();
        }
        if cmd.flags & SPECIAL != 0 {
            form.add_confirm_word();
        }
        if !cmd.summary.is_empty() {
            form.notes.push(safe(cmd.summary));
        }
        self.overlay = Overlay::Form(Box::new(form));
        None
    }

    /// O resumo da correcao que sera aplicada (ativo, organizacao, acao, origem, estado, versao, impacto): so o que o
    /// SERVER devolveu, sem os passos e eventos (cabem em 80x24 ao lado dos campos).
    fn change_preview(&self, change: &Value) -> Vec<String> {
        let mut shown = Map::new();
        for key in [
            "asset_id",
            "action_type",
            "origin",
            "state",
            "row_version",
            "steps_count",
        ] {
            if let Some(value) = change.get(key) {
                shown.insert(key.to_owned(), value.clone());
            }
        }
        let mut lines = vec!["Prévia do SERVER (releia antes de confirmar):".to_owned()];
        if let Some(org) = &self.org {
            lines.push(format!("organização: {}", org.name));
        }
        lines.extend(lines_of(&Shown::Result {
            status: 200,
            data: Value::Object(shown),
            etag: None,
        }));
        lines
    }

    /// Abre uma leitura (`view`/`list`) como nova vista: os identificadores e filtros vieram do formulario.
    fn open_read(
        &mut self,
        cmd: &'static Cmd,
        resolved: &BTreeMap<String, String>,
        filter: Vec<(String, String)>,
    ) -> Option<Task> {
        let screen = self.top()?.screen;
        self.push_view(screen, cmd.op, resolved.clone(), filter)
    }

    fn open_dedicated(&mut self, kind: FormKind) -> Option<Task> {
        let mut form = Form::blank(
            match kind {
                FormKind::ChangePassword => "Trocar a senha",
                FormKind::RotateTotp => "Trocar o TOTP",
                FormKind::DisableMfa => "Desligar o segundo fator",
                FormKind::EnableMfa => "Ligar o segundo fator",
                _ => "Criar usuário",
            },
            kind,
        );
        form.class = Some(Class::Secret);
        match kind {
            FormKind::ChangePassword => {
                form.fields.push(Field::masked(
                    "senha atual",
                    Role::Secret("current_password".into()),
                    true,
                ));
                form.fields.push(Field::masked(
                    "senha nova",
                    Role::Secret("new_password".into()),
                    true,
                ));
                form.fields.push(Field::masked(
                    "repita a senha nova",
                    Role::Own("repeat"),
                    true,
                ));
                form.add_totp_optional();
            }
            FormKind::RotateTotp => {
                form.generated_totp = Some(Zeroizing::new(totp_rs::Secret::generate().to_base32()));
                form.fields.push(Field::masked(
                    "senha atual",
                    Role::Secret("current_password".into()),
                    true,
                ));
                form.fields.push(Field::masked(
                    "código TOTP atual",
                    Role::Own("current_totp"),
                    true,
                ));
                form.fields
                    .push(Field::masked("código do segredo novo", Role::Totp, true));
            }
            FormKind::DisableMfa => {
                form.fields.push(Field::masked(
                    "senha atual",
                    Role::Secret("current_password".into()),
                    true,
                ));
                form.add_totp();
            }
            FormKind::EnableMfa => {
                form.generated_totp = Some(Zeroizing::new(totp_rs::Secret::generate().to_base32()));
                form.fields.push(Field::masked(
                    "senha atual",
                    Role::Secret("current_password".into()),
                    true,
                ));
                form.fields
                    .push(Field::masked("código do segredo novo", Role::Totp, true));
            }
            _ => {
                form.generated_totp = Some(Zeroizing::new(totp_rs::Secret::generate().to_base32()));
                form.fields.push(Field::new(
                    "username",
                    Role::Body("username".into()),
                    K::Str,
                    true,
                ));
                form.fields.push(Field::new(
                    "display_name",
                    Role::Body("display_name".into()),
                    K::Str,
                    true,
                ));
                form.fields.push(Field::new(
                    "email",
                    Role::Body("email".into()),
                    K::Str,
                    false,
                ));
                let mut admin = Field::new(
                    "is_global_administrator",
                    Role::Body("is_global_administrator".into()),
                    K::Bool,
                    true,
                );
                admin.input.set("false");
                form.fields.push(admin);
                form.fields.push(Field::masked(
                    "senha",
                    Role::Secret("password".into()),
                    true,
                ));
                form.fields
                    .push(Field::masked("repita a senha", Role::Own("repeat"), true));
                form.add_totp();
            }
        }
        self.overlay = Overlay::Form(Box::new(form));
        None
    }

    /// Monta o pedido de uma mudanca a partir do formulario lido.
    fn mutation(
        &mut self,
        cmd: &'static Cmd,
        resolved: &BTreeMap<String, String>,
        collected: Collected,
    ) -> Result<Request, String> {
        let mut args = Args::default();
        if cmd.org {
            args.org = Some(
                self.org
                    .as_ref()
                    .ok_or("Selecione uma organização (tecla o).")?
                    .id
                    .clone(),
            );
        }
        for param in cmd.params {
            let value = collected
                .path
                .get(*param)
                .or_else(|| resolved.get(*param))
                .ok_or_else(|| format!("falta {param}"))?;
            args.path.push(value.clone());
        }
        for (name, value) in &collected.query {
            args.query.set(name, value.clone());
        }
        if let Some(rev) = &collected.rev {
            args.rev = Some(
                Revision::parse(rev)
                    .map_err(|_| "a revisão (If-Match) deve ser um inteiro positivo".to_owned())?,
            );
        }
        match cmd.body {
            Body::Json => {
                let mut map = match &collected.file {
                    Some(path) => match read_file(path)? {
                        (_, Value::Object(map)) => map,
                        _ => return Err("o documento deve ser um objeto JSON".into()),
                    },
                    None => collected.body,
                };
                if let Some(path) = &collected.secret_file {
                    map.insert("secret".into(), read_secret_file(path)?);
                }
                if let Some(totp) = &collected.totp {
                    map.insert("totp_code".into(), Value::String(totp.clone()));
                }
                args.body = Some(Value::Object(map));
            }
            Body::Csv => {
                let path = collected
                    .file
                    .as_deref()
                    .ok_or("informe o caminho do arquivo")?;
                args.csv = Some(read_file_bytes(path)?);
            }
            Body::None => {}
        }
        let id = self.id();
        Ok(Request {
            id,
            op: cmd.op,
            args,
            key: None,
            purpose: Purpose::Mutate { cmd },
        })
    }

    fn ask_confirm(
        &mut self,
        cmd: &'static Cmd,
        resolved: &BTreeMap<String, String>,
        request: Request,
        collected: &Collected,
    ) {
        let mut lines = vec![format!("Operação: {}", cmd.words)];
        if !cmd.summary.is_empty() {
            lines.push(safe(cmd.summary));
        }
        if let Some(org) = &self.org
            && cmd.org
        {
            lines.push(format!("organização: {}", org.name));
        }
        for param in cmd.params {
            if let Some(value) = collected.path.get(*param).or_else(|| resolved.get(*param)) {
                lines.push(format!("{param}: {}", safe(value)));
            }
        }
        for (key, value) in &collected.body {
            lines.push(format!(
                "{key}: {}",
                super::forms::text_of(value)
                    .chars()
                    .take(80)
                    .collect::<String>()
            ));
        }
        self.overlay = Overlay::Confirm(Box::new(Confirm {
            title: format!("Confirmar: {}", cmd.words),
            lines,
            request,
        }));
    }

    fn key_confirm(&mut self, key: &KeyEvent) -> Option<Task> {
        // `[s/N]`: so `s` confirma; qualquer outra tecla (Enter incluido) recusa e nada e enviado.
        let Overlay::Confirm(confirm) = std::mem::replace(&mut self.overlay, Overlay::None) else {
            return None;
        };
        if !matches!(key.code, KeyCode::Char('s' | 'S')) {
            self.status = "recusado: nada foi enviado".into();
            return None;
        }
        let request = confirm.request;
        if request.op == "logout" {
            self.busy = Some("logout".into());
            return Some(Task::Logout);
        }
        self.busy = Some(
            registry::cmd(request.op)
                .map_or(request.op, |c| c.words)
                .to_owned(),
        );
        Some(Task::Call(request))
    }

    fn key_notice(&mut self, key: &KeyEvent) -> Option<Task> {
        let Overlay::Notice(notice) = &mut self.overlay else {
            return None;
        };
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                notice.scroll = notice.scroll.saturating_sub(1);
                None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                notice.scroll = (notice.scroll + 1).min(notice.lines.len().saturating_sub(1));
                None
            }
            KeyCode::Char('t') if notice.retry.is_some() => {
                let Overlay::Notice(mut notice) =
                    std::mem::replace(&mut self.overlay, Overlay::None)
                else {
                    return None;
                };
                let request = notice.retry.take()?;
                self.busy = Some(request.op.to_owned());
                Some(Task::Call(request))
            }
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q' | ' ') => {
                let Overlay::Notice(notice) = std::mem::replace(&mut self.overlay, Overlay::None)
                else {
                    return None;
                };
                // `notice` sai de escopo aqui: o segredo emitido e zerado (`Zeroizing`) e some da tela.
                let reload = notice.reload;
                drop(notice);
                if reload { self.load_top() } else { None }
            }
            _ => None,
        }
    }

    // ---- formularios ------------------------------------------------------------------------------------------------

    fn key_form(&mut self, key: &KeyEvent) -> Option<Task> {
        let Overlay::Form(form) = &mut self.overlay else {
            return None;
        };
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => {
                // Cancelar: nada e enviado; o formulario (e os segredos nele) e apagado.
                self.overlay = Overlay::None;
                None
            }
            KeyCode::Char('s') if ctrl => self.submit_form(),
            KeyCode::Tab | KeyCode::Down => {
                form.next();
                None
            }
            KeyCode::BackTab | KeyCode::Up => {
                form.prev();
                None
            }
            KeyCode::Enter => {
                if form.focus + 1 < form.fields.len() {
                    form.next();
                    None
                } else if form.only_ctrl_s_submits() {
                    None // segredo, TOTP ou confirmacao: so Ctrl+S envia (uma colagem em teclas traz Enter)
                } else {
                    self.submit_form()
                }
            }
            code => {
                if let Some(field) = form.fields.get_mut(form.focus) {
                    if field.is_cycle() {
                        match code {
                            KeyCode::Char(' ') | KeyCode::Right => field.cycle(true),
                            KeyCode::Left => field.cycle(false),
                            _ => {}
                        }
                    } else {
                        field.input.handle(key);
                    }
                }
                None
            }
        }
    }

    fn submit_form(&mut self) -> Option<Task> {
        let Overlay::Form(mut form) = std::mem::replace(&mut self.overlay, Overlay::None) else {
            return None;
        };
        let Ok(collected) = form.collect() else {
            form.error = Some("corrija os campos marcados (nada foi enviado)".into());
            self.overlay = Overlay::Form(form);
            return None;
        };
        form.error = None;
        match form.kind {
            FormKind::Filter => {
                let filter = collected.query;
                let view = self.stack.last_mut()?;
                view.filter = filter;
                view.state = State::Loading;
                self.load_top()
            }
            FormKind::OrgById => {
                let id = collected.own.get("org_id").cloned().unwrap_or_default();
                let args = Args {
                    org: Some(id),
                    ..Args::default()
                };
                Some(self.call("getOrganization", args, Purpose::OrgById { hint: None }))
            }
            FormKind::Login => {
                let username = collected.own.get("username").cloned().unwrap_or_default();
                let password = collected
                    .secrets
                    .get("password")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let totp = collected.totp.unwrap_or_default();
                self.busy = Some("login".into());
                Some(Task::Login {
                    username,
                    password: Secret::new(password),
                    totp: Secret::new(totp),
                })
            }
            FormKind::ChangePassword
            | FormKind::RotateTotp
            | FormKind::DisableMfa
            | FormKind::EnableMfa
            | FormKind::CreateUser => self.submit_dedicated(form, collected),
            FormKind::Action => self.submit_action(form, collected),
        }
    }

    fn submit_dedicated(&mut self, form: Box<Form>, collected: Collected) -> Option<Task> {
        let secret = |name: &str| collected.secrets.get(name).cloned().unwrap_or(Value::Null);
        let totp = collected
            .totp
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null);
        let (op, body) = match form.kind {
            FormKind::ChangePassword => {
                if collected.own.get("repeat").map(String::as_str)
                    != secret("new_password").as_str()
                {
                    return self.back_to_form(
                        form,
                        "repita a senha nova",
                        "as duas senhas não conferem",
                    );
                }
                let mut map = Map::new();
                map.insert("current_password".into(), secret("current_password"));
                map.insert("new_password".into(), secret("new_password"));
                map.insert("totp".into(), totp);
                ("changeCurrentPassword", map)
            }
            FormKind::RotateTotp => {
                let mut map = Map::new();
                map.insert("current_password".into(), secret("current_password"));
                map.insert(
                    "current_totp".into(),
                    collected
                        .own
                        .get("current_totp")
                        .cloned()
                        .map_or(Value::Null, Value::String),
                );
                map.insert(
                    "new_secret_base32".into(),
                    form.generated_totp
                        .as_ref()
                        .map_or(Value::Null, |s| Value::String(s.to_string())),
                );
                map.insert("new_totp".into(), totp);
                ("rotateCurrentTotp", map)
            }
            FormKind::DisableMfa => {
                let mut map = Map::new();
                map.insert("current_password".into(), secret("current_password"));
                map.insert("totp".into(), totp);
                ("disableOwnMfa", map)
            }
            FormKind::EnableMfa => {
                let mut map = Map::new();
                map.insert("current_password".into(), secret("current_password"));
                map.insert(
                    "new_secret_base32".into(),
                    form.generated_totp
                        .as_ref()
                        .map_or(Value::Null, |s| Value::String(s.to_string())),
                );
                map.insert("new_totp".into(), totp);
                ("enableOwnMfa", map)
            }
            _ => {
                if collected.own.get("repeat").map(String::as_str) != secret("password").as_str() {
                    return self.back_to_form(
                        form,
                        "repita a senha",
                        "as duas senhas não conferem",
                    );
                }
                let mut map = collected.body.clone();
                map.insert("password".into(), secret("password"));
                map.insert(
                    "totp_secret_base32".into(),
                    form.generated_totp
                        .as_ref()
                        .map_or(Value::Null, |s| Value::String(s.to_string())),
                );
                map.insert("totp_code".into(), totp);
                ("createUser", map)
            }
        };
        let cmd = registry::cmd(op)?;
        let id = self.id();
        let request = Request {
            id,
            op: cmd.op,
            args: Args {
                body: Some(Value::Object(body)),
                ..Args::default()
            },
            key: None,
            purpose: Purpose::Mutate { cmd },
        };
        // O segredo TOTP gerado fica no formulario ate o SERVER aceitar: um 422 reabre o formulario e o reenvio leva o
        // MESMO segredo que a pessoa ja cadastrou no autenticador (o formulario so e descartado no sucesso).
        self.held_form = Some(form);
        self.busy = Some(cmd.words.to_owned());
        Some(Task::Call(request))
    }

    fn back_to_form(&mut self, mut form: Box<Form>, label: &str, message: &str) -> Option<Task> {
        if let Some(field) = form.fields.iter_mut().find(|f| f.label == label) {
            field.error = Some(message.to_owned());
        }
        form.error = Some("corrija os campos marcados (nada foi enviado)".into());
        self.overlay = Overlay::Form(form);
        None
    }

    fn submit_action(&mut self, mut form: Box<Form>, collected: Collected) -> Option<Task> {
        let cmd = form.cmd?;
        let class = form.class.unwrap_or(Class::Form);
        let resolved = form.resolved.clone();
        if matches!(class, Class::List | Class::View) {
            let mut ctx = resolved;
            ctx.extend(collected.path);
            return self.open_read(cmd, &ctx, collected.query);
        }
        let shown_rev = collected.rev.clone();
        let request = match self.mutation(cmd, &resolved, collected.clone()) {
            Ok(request) => request,
            Err(message) => {
                form.error = Some(message);
                self.overlay = Overlay::Form(form);
                return None;
            }
        };
        if class == Class::Confirm {
            self.ask_confirm(cmd, &resolved, request, &collected);
            return None;
        }
        if cmd.flags & SPECIAL != 0 {
            // `changes confirm`: relê a correcao e so envia se a revisao ainda e a que a pessoa viu.
            let shown = shown_rev?;
            let id = self.id();
            let args = Args {
                org: request.args.org.clone(),
                path: request.args.path.clone(),
                ..Args::default()
            };
            let check = Request {
                id,
                op: "getChange",
                args,
                key: None,
                purpose: Purpose::PreConfirm {
                    next: Box::new(request),
                    shown,
                },
            };
            self.held_form = Some(form);
            self.busy = Some("changes get".into());
            return Some(Task::Call(check));
        }
        self.held_form = Some(form);
        self.busy = Some(cmd.words.to_owned());
        Some(Task::Call(request))
    }
}

/// O segredo de uma credencial, lido do arquivo como `--secret-file` da CLI (`store::read_private`: regular e, em
/// Unix, sem acesso de grupo/outros e do proprio usuario). O JSON e um objeto; o valor nunca aparece em mensagem.
fn read_secret_file(path: &str) -> Result<Value, String> {
    let bytes = crate::store::read_private(std::path::Path::new(path))
        .map_err(|error| error.report().title)?;
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(value @ Value::Object(_)) => Ok(value),
        _ => Err("o segredo deve ser um objeto JSON (ex.: {\"password\":\"...\"})".into()),
    }
}

fn read_file_bytes(path: &str) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|_| "arquivo ilegível".to_owned())?;
    let mut data = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, FILE_LIMIT + 1), &mut data)
        .map_err(|_| "arquivo ilegível".to_owned())?;
    if data.len() as u64 > FILE_LIMIT {
        return Err("o arquivo passa de 32 MiB".into());
    }
    Ok(data)
}

fn read_file(path: &str) -> Result<(Vec<u8>, Value), String> {
    let bytes = read_file_bytes(path)?;
    let value =
        serde_json::from_slice(&bytes).map_err(|_| "o arquivo não é JSON válido".to_owned())?;
    Ok((bytes, value))
}

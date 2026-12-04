//! Formularios da TUI (classes `form`, `doc`, `secret`): campos tipados a partir da tabela gerada da OpenAPI
//! (`forms_data.rs`), campos mascarados para segredo e TOTP, e a leitura do valor de volta em JSON. A TUI so valida a
//! forma (inteiro, valor do enum, JSON); quem valida de verdade e o SERVER, e o erro dele volta ao lado do campo.

use std::{collections::BTreeMap, fmt};

use serde_json::{Map, Number, Value};

use super::{input::Input, registry::Class, text::safe};
use crate::table::{Cmd, Q};

#[derive(Clone, Copy, Debug)]
pub enum K {
    Str,
    Int,
    Bool,
    Enum(&'static [&'static str]),
    /// Lista de textos separados por virgula.
    List,
    IntList,
    /// JSON cru (objeto ou lista de objetos).
    Json,
}

#[derive(Clone, Copy, Debug)]
pub struct F {
    pub name: &'static str,
    pub kind: K,
    pub required: bool,
    pub nullable: bool,
}

pub fn fields_of(op: &str) -> &'static [F] {
    super::forms_data::FORMS
        .iter()
        .find(|(id, _)| *id == op)
        .map_or(&[], |(_, fields)| *fields)
}

/// O papel de um campo: de onde vem o valor e para onde ele vai.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Role {
    /// Identificador de caminho que a tela nao soube preencher.
    Path(String),
    Query(String),
    Body(String),
    /// Campo mascarado que vai ao corpo (senha, segredo de credencial).
    Secret(String),
    Totp,
    /// A palavra `CONFIRMAR` de `changes confirm` (DEC-019): nao vai ao corpo, so libera o envio.
    ConfirmWord,
    /// Caminho de um arquivo (documento JSON ou CSV).
    File,
    /// Caminho do arquivo do segredo de uma credencial (JSON, so do proprio usuario: `store::read_private`, como o
    /// `--secret-file` da CLI). O segredo nunca e digitado nem colado na TUI.
    SecretFile,
    /// `If-Match`.
    Rev,
    /// Campo que so a tela propria le (login, repeticao de senha...).
    Own(&'static str),
}

#[derive(Debug)]
pub struct Field {
    pub label: String,
    pub role: Role,
    pub kind: K,
    pub required: bool,
    pub nullable: bool,
    pub input: Input,
    pub error: Option<String>,
    /// O texto de partida (o valor lido do recurso, sem controle): num PATCH so vai o que mudou.
    pub original: Option<String>,
    /// O valor lido do recurso, BRUTO e nunca desenhado: num PUT, o campo que ninguem editou volta como veio (o texto
    /// limpo que a tela mostra nao pode trocar os bytes que o SERVER guarda).
    pub raw: Option<Value>,
}

impl Field {
    pub fn new(label: &str, role: Role, kind: K, required: bool) -> Self {
        let masked = matches!(role, Role::Secret(_) | Role::Totp);
        Self {
            label: label.to_owned(),
            role,
            kind,
            required,
            nullable: false,
            input: Input::new(masked),
            error: None,
            original: None,
            raw: None,
        }
    }

    pub fn masked(label: &str, role: Role, required: bool) -> Self {
        let mut field = Self::new(label, role, K::Str, required);
        field.input.masked = true;
        field
    }

    pub fn is_cycle(&self) -> bool {
        matches!(self.kind, K::Bool | K::Enum(_))
    }

    /// Bool e enum nao se digitam: Espaco/setas percorrem os valores (e o vazio, se nao e obrigatorio).
    pub fn cycle(&mut self, forward: bool) {
        let options: Vec<&str> = match self.kind {
            K::Bool => vec!["true", "false"],
            K::Enum(values) => values.to_vec(),
            _ => return,
        };
        let mut all: Vec<&str> = Vec::new();
        if !self.required {
            all.push("");
        }
        all.extend(options);
        let now = all
            .iter()
            .position(|v| *v == self.input.text())
            .unwrap_or(0);
        let next = if forward {
            (now + 1) % all.len()
        } else {
            (now + all.len() - 1) % all.len()
        };
        self.input.set(all[next]);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FormKind {
    /// Uma operacao da API (o corpo vem dos campos ou do arquivo).
    Action,
    /// Os filtros de uma lista (so consulta, nada muda).
    Filter,
    /// "Ir para a organizacao" pelo identificador (o SERVER nao filtra a lista de organizacoes).
    OrgById,
    Login,
    ChangePassword,
    RotateTotp,
    /// DEC-139: desliga o segundo fator da propria conta (senha atual + codigo).
    DisableMfa,
    /// DEC-139: liga de novo com um segredo novo (gerado aqui, mostrado uma vez) provado por um codigo.
    EnableMfa,
    CreateUser,
}

pub struct Form {
    pub title: String,
    pub kind: FormKind,
    pub cmd: Option<&'static Cmd>,
    pub fields: Vec<Field>,
    pub focus: usize,
    /// Linhas fixas acima dos campos (aviso, segredo TOTP novo mostrado uma vez, resumo).
    pub notes: Vec<String>,
    /// Erro geral (nao de campo) da ultima tentativa.
    pub error: Option<String>,
    /// O segredo TOTP gerado no cliente (base32): mostrado uma vez e enviado no corpo; zerado ao fechar.
    pub generated_totp: Option<zeroize::Zeroizing<String>>,
    pub patch: bool,
    /// Os identificadores de caminho que a navegacao ja conhecia quando o formulario abriu.
    pub resolved: BTreeMap<String, String>,
    pub class: Option<Class>,
}

impl fmt::Debug for Form {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // O segredo TOTP gerado nunca sai em `Debug`.
        f.debug_struct("Form")
            .field("title", &self.title)
            .field("kind", &self.kind)
            .field("cmd", &self.cmd.map(|c| c.op))
            .field("fields", &self.fields)
            .field("focus", &self.focus)
            .field("notes", &self.notes)
            .field("error", &self.error)
            .field(
                "generated_totp",
                &self.generated_totp.as_ref().map(|_| "<oculto>"),
            )
            .field("patch", &self.patch)
            .field("class", &self.class)
            .finish_non_exhaustive()
    }
}

/// O que a leitura do formulario produz quando tudo e valido.
#[derive(Clone, Default)]
pub struct Collected {
    pub path: BTreeMap<String, String>,
    pub query: Vec<(String, String)>,
    pub body: Map<String, Value>,
    pub secrets: Map<String, Value>,
    pub totp: Option<String>,
    pub file: Option<String>,
    pub secret_file: Option<String>,
    pub rev: Option<String>,
    pub confirmed: bool,
    /// Os campos que so a tela propria le (login, repeticao da senha).
    pub own: BTreeMap<String, String>,
}

impl fmt::Debug for Collected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Segredo, TOTP e os campos proprios (senha repetida) nunca saem em `Debug`: so os nomes.
        f.debug_struct("Collected")
            .field("path", &self.path)
            .field("query", &self.query)
            .field("body", &self.body.keys().collect::<Vec<_>>())
            .field("secrets", &self.secrets.keys().collect::<Vec<_>>())
            .field("totp", &self.totp.as_ref().map(|_| "<oculto>"))
            .field("file", &self.file)
            .field("secret_file", &self.secret_file)
            .field("rev", &self.rev)
            .field("confirmed", &self.confirmed)
            .field("own", &self.own.keys().collect::<Vec<_>>())
            .finish()
    }
}

pub fn text_of(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => safe(text),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) if items.iter().all(|i| !i.is_object() && !i.is_array()) => {
            items.iter().map(text_of).collect::<Vec<_>>().join(", ")
        }
        other => safe(&other.to_string()),
    }
}

impl Form {
    pub fn blank(title: &str, kind: FormKind) -> Self {
        Self {
            title: title.to_owned(),
            kind,
            cmd: None,
            fields: Vec::new(),
            focus: 0,
            notes: Vec::new(),
            error: None,
            generated_totp: None,
            patch: false,
            resolved: BTreeMap::new(),
            class: None,
        }
    }

    pub fn next(&mut self) {
        if !self.fields.is_empty() {
            self.focus = (self.focus + 1) % self.fields.len();
        }
    }

    pub fn prev(&mut self) {
        if !self.fields.is_empty() {
            self.focus = (self.focus + self.fields.len() - 1) % self.fields.len();
        }
    }

    pub fn field_mut(&mut self, role: &Role) -> Option<&mut Field> {
        self.fields.iter_mut().find(|f| &f.role == role)
    }

    /// O formulario de uma operacao da API.
    ///
    /// - `resolved`: os identificadores de caminho que a navegacao ja conhece;
    /// - `prefill`: o recurso lido (o formulario de edicao parte dele; num PATCH so o que mudou e enviado);
    /// - `etag`: a revisao lida, em `If-Match`.
    pub fn for_action(
        cmd: &'static Cmd,
        title: &str,
        resolved: &BTreeMap<String, String>,
        prefill: Option<&Value>,
        etag: Option<&str>,
        file_only: bool,
    ) -> Self {
        let mut form = Self::blank(title, FormKind::Action);
        form.cmd = Some(cmd);
        form.patch = cmd.method == "PATCH";
        for param in cmd.params {
            if !resolved.contains_key(*param) {
                form.fields.push(Field::new(
                    param,
                    Role::Path((*param).to_owned()),
                    K::Str,
                    true,
                ));
            }
        }
        for (name, kind) in cmd.query {
            if matches!(*name, "cursor" | "limit" | "after") {
                continue;
            }
            let kind = match kind {
                Q::Int => K::Int,
                Q::Bool => K::Bool,
                _ => K::Str,
            };
            form.fields.push(Field::new(
                name,
                Role::Query((*name).to_owned()),
                kind,
                matches!(kinds_required(cmd, name), Some(true)),
            ));
        }
        if file_only {
            form.fields
                .push(Field::new("caminho do arquivo", Role::File, K::Str, true));
        } else {
            for f in fields_of(cmd.op) {
                let mut field =
                    Field::new(f.name, Role::Body(f.name.to_owned()), f.kind, f.required);
                field.nullable = f.nullable;
                if let Some(value) = prefill.and_then(|p| p.get(f.name)) {
                    let text = text_of(value);
                    field.input.set(&text);
                    field.original = Some(text);
                    field.raw = Some(value.clone());
                    if hides_controls(value) {
                        form.notes.push(format!(
                            "{}: o texto tem caracteres de controle que não são exibidos; salvar sem editar preserva o original.",
                            f.name
                        ));
                    }
                    if matches!(f.kind, K::List) && has_comma_item(value) {
                        form.notes.push(format!(
                            "{}: um item tem vírgula; editar este campo o dividiria em dois (salvar sem editar preserva o original).",
                            f.name
                        ));
                    }
                }
                form.fields.push(field);
            }
        }
        if cmd.rev {
            let mut field = Field::new("If-Match (revisão lida)", Role::Rev, K::Str, true);
            if let Some(etag) = etag {
                field.input.set(&safe(etag));
            }
            form.fields.push(field);
        }
        form
    }

    /// Segredo de credencial: um caminho de arquivo, nunca texto digitado ou colado (uma chave privada tem varias
    /// linhas e, colada como teclas, cada quebra seria um Enter).
    pub fn add_secret_file(&mut self, required: bool) {
        self.notes.push(
            "O segredo vai por ARQUIVO JSON (como --secret-file da CLI), ex.: {\"password\":\"...\"}; em Unix só do seu usuário (modo 0600). A TUI não aceita segredo digitado ou colado.".into(),
        );
        self.fields.push(Field::new(
            "arquivo do segredo (JSON)",
            Role::SecretFile,
            K::Str,
            required,
        ));
    }

    /// Formulario em que so `Ctrl+S` envia (Enter apenas avanca): o que tem campo mascarado, caminho de segredo ou e
    /// da classe `secret`/`confirm`. Uma colagem que chegue como teclas traz quebras de linha (Enter) e nao pode
    /// virar envio.
    pub fn only_ctrl_s_submits(&self) -> bool {
        matches!(self.class, Some(Class::Secret | Class::Confirm))
            || self
                .fields
                .iter()
                .any(|f| f.input.masked || f.role == Role::SecretFile)
    }

    pub fn add_totp(&mut self) {
        self.fields
            .push(Field::masked("Código TOTP", Role::Totp, true));
    }

    /// DEC-139: o SERVER so exige o codigo enquanto o segundo fator da conta esta ligado; vazio = nao enviado.
    pub fn add_totp_optional(&mut self) {
        self.fields
            .push(Field::masked("Código TOTP", Role::Totp, false));
        self.notes.push(
            "Código TOTP: deixe em branco se o segundo fator da conta estiver desligado."
                .to_owned(),
        );
    }

    pub fn add_confirm_word(&mut self) {
        self.fields.push(Field::new(
            "digite CONFIRMAR para aplicar",
            Role::ConfirmWord,
            K::Str,
            true,
        ));
    }

    /// Valida e le os campos. Em caso de erro, marca o campo e devolve `Err(())` (nada e enviado).
    #[allow(clippy::result_unit_err)]
    pub fn collect(&mut self) -> Result<Collected, ()> {
        let mut out = Collected::default();
        let mut ok = true;
        for field in &mut self.fields {
            field.error = None;
            // Segredo e senha vao EXATAMENTE como digitados (um espaco no fim faz parte dela); so o TOTP e o texto
            // comum perdem os espacos das pontas.
            let exact = matches!(field.role, Role::Secret(_))
                || field.input.masked && field.role != Role::Totp;
            let text = if exact {
                field.input.text().to_owned()
            } else {
                field.input.text().trim().to_owned()
            };
            if text.is_empty() {
                if field.required {
                    field.error = Some("obrigatório".into());
                    ok = false;
                }
                continue;
            }
            match &field.role {
                Role::Path(name) => {
                    out.path.insert(name.clone(), text);
                }
                Role::Query(name) => {
                    out.query.push((name.clone(), text));
                }
                Role::Rev => out.rev = Some(text),
                Role::File => out.file = Some(text),
                Role::SecretFile => out.secret_file = Some(text),
                Role::Totp => out.totp = Some(text),
                Role::ConfirmWord => out.confirmed = text == "CONFIRMAR",
                Role::Secret(name) => {
                    out.secrets.insert(name.clone(), Value::String(text));
                }
                Role::Own(name) => {
                    out.own.insert((*name).to_owned(), text);
                }
                Role::Body(name) => {
                    if field.original.as_deref().map(str::trim) == Some(text.as_str()) {
                        // Ninguem editou o campo: PATCH nao o envia; PUT o devolve como o SERVER o deu (bruto).
                        if !self.patch
                            && let Some(raw) = &field.raw
                        {
                            out.body.insert(name.clone(), raw.clone());
                        }
                        continue;
                    }
                    match parse(field.kind, &text, field.nullable) {
                        Ok(value) => {
                            out.body.insert(name.clone(), value);
                        }
                        Err(message) => {
                            field.error = Some(message);
                            ok = false;
                        }
                    }
                }
            }
        }
        if self.fields.iter().any(|f| f.role == Role::ConfirmWord) && !out.confirmed {
            if let Some(field) = self.fields.iter_mut().find(|f| f.role == Role::ConfirmWord) {
                field.error = Some("digite exatamente CONFIRMAR".into());
            }
            ok = false;
        }
        if ok { Ok(out) } else { Err(()) }
    }

    /// Mostra o erro de campo que o SERVER devolveu (`errors`) ao lado do campo que tem esse nome.
    pub fn apply_server_errors(&mut self, errors: &BTreeMap<String, String>) -> bool {
        let mut any = false;
        for (key, message) in errors {
            let key = key.trim_start_matches('/').trim_start_matches("body.");
            for field in &mut self.fields {
                let name = match &field.role {
                    Role::Body(n) | Role::Secret(n) | Role::Path(n) | Role::Query(n) => n.as_str(),
                    Role::SecretFile => "secret",
                    Role::Totp => "totp_code",
                    Role::Rev => "if_match",
                    _ => "",
                };
                if !name.is_empty() && (name == key || key.ends_with(&format!(".{name}"))) {
                    field.error = Some(safe(message));
                    any = true;
                }
            }
        }
        any
    }
}

/// O texto lido tem controle que `text_of` remove (e a tela por isso nao mostra)?
fn hides_controls(value: &Value) -> bool {
    match value {
        Value::String(text) => safe(text) != *text,
        Value::Array(items) => items.iter().any(hides_controls),
        _ => false,
    }
}

fn has_comma_item(value: &Value) -> bool {
    matches!(value, Value::Array(items) if items.iter().any(|i| i.as_str().is_some_and(|t| t.contains(','))))
}

fn kinds_required(cmd: &Cmd, name: &str) -> Option<bool> {
    cmd.query
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, q)| matches!(q, Q::Req))
}

fn parse(kind: K, text: &str, nullable: bool) -> Result<Value, String> {
    if nullable && text == "null" {
        return Ok(Value::Null);
    }
    match kind {
        K::Str => Ok(Value::String(text.to_owned())),
        K::Int => text
            .parse::<i64>()
            .map(|n| Value::Number(Number::from(n)))
            .map_err(|_| "deve ser um número inteiro".to_owned()),
        K::Bool => match text {
            "true" | "sim" => Ok(Value::Bool(true)),
            "false" | "não" | "nao" => Ok(Value::Bool(false)),
            _ => Err("deve ser true ou false".to_owned()),
        },
        K::Enum(values) => {
            if values.contains(&text) {
                Ok(Value::String(text.to_owned()))
            } else {
                Err(format!("um de: {}", values.join(", ")))
            }
        }
        K::List => Ok(Value::Array(
            text.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| Value::String(item.to_owned()))
                .collect(),
        )),
        K::IntList => text
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(|item| {
                item.parse::<i64>()
                    .map(|n| Value::Number(Number::from(n)))
                    .map_err(|_| "lista de números inteiros separados por vírgula".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        K::Json => serde_json::from_str::<Value>(text).map_err(|_| "JSON inválido".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::tui::registry::cmd;

    fn form(op: &str, prefill: Option<&Value>) -> Form {
        let cmd = cmd(op).unwrap();
        let resolved = cmd
            .params
            .iter()
            .map(|p| ((*p).to_owned(), "id-1".to_owned()))
            .collect();
        Form::for_action(cmd, op, &resolved, prefill, Some("\"3\""), false)
    }

    fn set(form: &mut Form, name: &str, text: &str) {
        let field = form
            .fields
            .iter_mut()
            .find(|f| f.label == name)
            .unwrap_or_else(|| panic!("campo {name}"));
        field.input.set(text);
    }

    #[test]
    fn a_create_form_has_the_fields_of_the_openapi_and_types_the_values() {
        let mut f = form("createSite", None);
        let labels: Vec<&str> = f.fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels, ["name", "description", "cidrs"]);
        assert!(f.collect().is_err(), "name é obrigatório");
        assert_eq!(f.fields[0].error.as_deref(), Some("obrigatório"));
        set(&mut f, "name", "Matriz");
        set(&mut f, "cidrs", "10.0.0.0/8, 192.168.0.0/16");
        let collected = f.collect().unwrap();
        assert_eq!(
            Value::Object(collected.body),
            json!({"name": "Matriz", "cidrs": ["10.0.0.0/8", "192.168.0.0/16"]})
        );
    }

    #[test]
    fn a_patch_form_sends_only_what_changed_and_carries_the_revision_read() {
        let current = json!({"name": "Matriz", "description": "antiga", "cidrs": ["10.0.0.0/8"]});
        let mut f = form("updateSite", Some(&current));
        assert_eq!(
            f.fields.last().unwrap().input.text(),
            "\"3\"",
            "If-Match vem do ETag lido"
        );
        set(&mut f, "description", "nova");
        let collected = f.collect().unwrap();
        assert_eq!(
            Value::Object(collected.body),
            json!({"description": "nova"})
        );
        assert_eq!(collected.rev.as_deref(), Some("\"3\""));
        // Sem a revisão, nada é enviado (controle: com ela passa, acima).
        let mut f = Form::for_action(
            cmd("updateSite").unwrap(),
            "x",
            &BTreeMap::from([("site-id".to_owned(), "id-1".to_owned())]),
            Some(&current),
            None,
            false,
        );
        assert!(f.collect().is_err());
    }

    #[test]
    fn values_that_do_not_fit_their_type_are_refused_before_sending() {
        let mut f = form("setOperatorGrantLimit", None);
        set(&mut f, "max_seconds", "muito");
        assert!(f.collect().is_err());
        assert!(
            f.fields
                .iter()
                .any(|f| f.error.as_deref() == Some("deve ser um número inteiro"))
        );
        let mut f = form("registerAssetHostKey", None);
        set(&mut f, "algorithm", "rsa-1");
        set(&mut f, "fingerprint", "SHA256:abc");
        assert!(f.collect().is_err(), "o enum recusa valor fora da lista");
    }

    #[test]
    fn the_confirm_word_gates_the_form_and_never_reaches_the_body() {
        let mut f = form("confirmChange", None);
        f.add_confirm_word();
        f.add_totp();
        set(&mut f, "digest", "abc");
        set(&mut f, "reason", "janela");
        set(&mut f, "Código TOTP", "123456");
        set(&mut f, "digite CONFIRMAR para aplicar", "confirmar");
        assert!(f.collect().is_err(), "minúsculas não valem");
        set(&mut f, "digite CONFIRMAR para aplicar", "CONFIRMAR");
        let collected = f.collect().unwrap();
        assert!(collected.confirmed);
        assert_eq!(collected.totp.as_deref(), Some("123456"));
        assert!(
            !collected.body.contains_key("totp_code"),
            "o TOTP vai por campo próprio, não pelo corpo do formulário"
        );
    }

    #[test]
    fn the_error_of_a_field_comes_back_next_to_that_field() {
        let mut f = form("createSite", None);
        let errors = BTreeMap::from([("name".to_owned(), "já existe".to_owned())]);
        assert!(f.apply_server_errors(&errors));
        assert_eq!(f.fields[0].error.as_deref(), Some("já existe"));
    }

    #[test]
    fn prefilled_text_from_the_server_is_sanitized() {
        let hostile = json!({"name": "a\u{1b}[2Jb\u{1b}]52;c;ZXZpbA==\u{7}c"});
        let f = form("updateSite", Some(&hostile));
        assert_eq!(f.fields[0].input.text(), "abc");
    }

    #[test]
    fn every_json_operation_has_form_fields_or_is_one_of_the_few_with_only_secret_fields() {
        use crate::table::Body;
        // Telas dedicadas (segredo e TOTP gerado) e operacoes cujo unico campo de corpo e secreto (TOTP, segredo).
        let without_generic_fields = [
            "login",
            "changeCurrentPassword",
            "rotateCurrentTotp",
            "disableOwnMfa",
            "enableOwnMfa",
            "createUser",
            "adoptServiceAccount",
            "replaceCredentialSecret",
            "revokeAgentBinding",
            "revokeAgentIdentity",
            "reconfirmAgentBinding",
        ];
        for cmd in crate::table::COMMANDS {
            if cmd.body == Body::Json && !without_generic_fields.contains(&cmd.op) {
                assert!(
                    !fields_of(cmd.op).is_empty(),
                    "{} tem corpo JSON e nenhum campo de formulário: rode tools/gen_tui_forms.py",
                    cmd.op
                );
            }
        }
        // E o inverso: a tabela gerada so fala de operacoes que existem (nada de campo para operacao removida).
        for (op, _) in super::super::forms_data::FORMS {
            assert!(crate::table::COMMANDS.iter().any(|c| c.op == *op), "{op}");
        }
    }

    #[test]
    fn a_masked_secret_goes_exactly_as_typed_while_plain_text_loses_the_edge_spaces() {
        let mut f = form("createSite", None);
        f.fields.push(Field::masked(
            "senha",
            Role::Secret("password".into()),
            false,
        ));
        set(&mut f, "name", "  Matriz  ");
        set(&mut f, "senha", "  com espaços  ");
        let collected = f.collect().unwrap();
        assert_eq!(collected.body["name"], "Matriz");
        assert_eq!(collected.secrets["password"], "  com espaços  ");
    }

    #[test]
    fn a_credential_secret_is_a_file_path_and_the_form_is_sent_only_by_ctrl_s() {
        let mut f = form("createCredential", None);
        assert!(
            !f.only_ctrl_s_submits(),
            "controle: sem segredo, Enter envia"
        );
        f.add_secret_file(false);
        assert!(f.only_ctrl_s_submits());
        assert!(
            !f.fields.iter().any(|x| x.input.masked),
            "nenhum campo de segredo para digitar: só o caminho"
        );
        set(&mut f, "name", "cofre");
        set(&mut f, "type", "ssh_password");
        set(&mut f, "arquivo do segredo (JSON)", "  /tmp/segredo.json ");
        let collected = f.collect().unwrap();
        assert_eq!(collected.secret_file.as_deref(), Some("/tmp/segredo.json"));
        assert!(collected.secrets.is_empty());
    }

    #[test]
    fn a_put_returns_an_unedited_field_exactly_as_the_server_gave_it() {
        let current = json!({"name": "a\u{1b}[2Jb", "cidrs": ["a,b", "c"]});
        let mut f = form("updateSite", Some(&current));
        f.patch = false; // como um PUT: todos os campos vao
        assert_eq!(
            f.fields[0].input.text(),
            "ab",
            "a tela mostra o texto limpo"
        );
        let warnings = f.notes.join("\n");
        assert!(
            warnings.contains("name: o texto tem caracteres de controle"),
            "{warnings}"
        );
        assert!(
            warnings.contains("cidrs: um item tem vírgula"),
            "{warnings}"
        );
        let sent = f.collect().unwrap().body;
        assert_eq!(sent["name"], "a\u{1b}[2Jb", "o original bruto, não o limpo");
        assert_eq!(
            sent["cidrs"],
            json!(["a,b", "c"]),
            "item com vírgula não vira dois"
        );
        // Controle positivo: editado, vai o texto digitado (e a lista se divide pela vírgula).
        set(&mut f, "name", "novo");
        set(&mut f, "cidrs", "x,y");
        let sent = f.collect().unwrap().body;
        assert_eq!(sent["name"], "novo");
        assert_eq!(sent["cidrs"], json!(["x", "y"]));
        // E um PATCH nao envia o campo que ninguem editou.
        let mut f = form("updateSite", Some(&current));
        assert!(f.collect().unwrap().body.is_empty());
    }

    #[test]
    fn a_form_never_debugs_the_generated_totp() {
        let mut f = form("createSite", None);
        f.generated_totp = Some(zeroize::Zeroizing::new("BASE32-PLANTED".to_owned()));
        assert_eq!(
            f.generated_totp.as_deref().map(String::as_str),
            Some("BASE32-PLANTED")
        );
        let shown = format!("{f:?}");
        assert!(!shown.contains("PLANTED"), "{shown}");
    }

    #[test]
    fn collected_never_debugs_its_secrets() {
        let mut collected = Collected::default();
        collected
            .secrets
            .insert("password".into(), Value::String("hunter2-planted".into()));
        collected.totp = Some("123456".into());
        collected
            .own
            .insert("repeat".into(), "hunter2-planted".into());
        // Controle positivo: o valor esta mesmo la.
        assert_eq!(collected.secrets["password"], "hunter2-planted");
        let shown = format!("{collected:?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("123456"),
            "{shown}"
        );
    }
}

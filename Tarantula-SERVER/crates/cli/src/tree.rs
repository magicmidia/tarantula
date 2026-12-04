//! A arvore de comandos do `clap`, montada da tabela (`table.rs`): um comando folha por operacao mais os comandos
//! locais. Sem `derive`: a tabela e a unica fonte, e o teste liga arvore, tabela, OpenAPI e `parity.json`.
//!
//! Regra de segredo (contrato, "Segredos nunca em argv"): nenhum argumento aceita o VALOR de senha, TOTP, segredo ou
//! token. Existem so os de FONTE: `--token-stdin`, `--secret-stdin` (booleanos) e `--token-file`, `--secret-file`,
//! `--secret-out` (caminhos). O teste `no_argument_takes_a_secret_value` varre esta arvore.

use std::collections::BTreeMap;

use clap::{Arg, ArgAction, Command, value_parser};

use crate::table::{Body, COMMANDS, Cmd, Q, Ret};

/// Os comandos que nao sao uma chamada generica (ou que a envolvem).
pub const LOCAL: &[(&str, &str)] = &[
    ("version", "mostra a versão da CLI"),
    (
        "profile add",
        "cria ou atualiza um perfil (SERVER, CA, organização padrão, armazenamento)",
    ),
    ("profile list", "lista os perfis"),
    ("profile use", "define o perfil padrão"),
    ("profile remove", "remove um perfil e a credencial dele"),
    (
        "token store",
        "guarda um token de serviço no armazenamento protegido (--token-stdin ou --token-file)",
    ),
    ("token forget", "apaga a credencial armazenada do perfil"),
    (
        "doctor",
        "diagnostica o cliente: URL, TLS, credencial, versão da API",
    ),
    ("status", "estado resumido: SERVER, agentes e ativos"),
    (
        "sync",
        "atalho de `collections create` (coleta em lote por filtro)",
    ),
    (
        "tui",
        "interface de terminal (TUI): o menu da WEB, tabelas, formulários e confirmações (06-T5)",
    ),
];

pub enum Leaf {
    Api(&'static Cmd),
    Local(&'static str),
}

#[derive(Default)]
struct Node {
    leaf: Option<Leaf>,
    kids: BTreeMap<String, Node>,
}

fn insert(root: &mut Node, words: &str, leaf: Leaf) {
    let mut node = root;
    for word in words.split(' ') {
        node = node.kids.entry(word.to_owned()).or_default();
    }
    if node.leaf.is_none() {
        node.leaf = Some(leaf);
    }
}

fn arg(id: impl Into<clap::Id>) -> Arg {
    Arg::new(id)
}

fn globals(root: Command) -> Command {
    root.arg(
        arg("profile")
            .long("profile")
            .value_name("NOME")
            .global(true)
            .help("perfil (padrão: o do profiles.json)"),
    )
    .arg(
        arg("server")
            .long("server")
            .value_name("URL")
            .global(true)
            .help("URL do SERVER (https://, ou http:// só em loopback)"),
    )
    .arg(
        arg("organization")
            .short('o')
            .long("organization")
            .value_name("ORG")
            .global(true)
            .help("organização: o ID ou o nome exato"),
    )
    .arg(
        arg("output")
            .long("output")
            .value_name("FORMATO")
            .value_parser(["human", "json", "ndjson"])
            .global(true)
            .help("human (padrão em TTY), json (padrão sem TTY) ou ndjson"),
    )
    .arg(
        arg("pretty")
            .long("pretty")
            .action(ArgAction::SetTrue)
            .global(true)
            .help("JSON indentado"),
    )
    .arg(
        arg("no-color")
            .long("no-color")
            .action(ArgAction::SetTrue)
            .global(true)
            .help("sem cor (a saída já não usa cor)"),
    )
    .arg(
        arg("quiet")
            .long("quiet")
            .action(ArgAction::SetTrue)
            .global(true)
            .help("não imprime o resultado em texto"),
    )
    .arg(
        arg("timeout")
            .long("timeout")
            .value_name("SEG")
            .value_parser(value_parser!(u64))
            .global(true)
            .help("tempo máximo de uma resposta em segundos"),
    )
    .arg(
        arg("ca-file")
            .long("ca-file")
            .value_name("CAMINHO")
            .global(true)
            .help("PEM de uma autoridade adicional (sem isto só valem as raízes embutidas)"),
    )
    .arg(
        arg("yes")
            .long("yes")
            .action(ArgAction::SetTrue)
            .global(true)
            .help("dispensa a confirmação [s/N] (não dispensa `changes confirm`)"),
    )
    .arg(
        arg("wait")
            .long("wait")
            .action(ArgAction::SetTrue)
            .global(true)
            .help("em operação aceita (202), espera o estado final lido do SERVER"),
    )
    .arg(
        arg("wait-timeout")
            .long("wait-timeout")
            .value_name("SEG")
            .value_parser(value_parser!(u64))
            .global(true)
            .help("teto do --wait (padrão 300)"),
    )
    .arg(
        arg("token-file")
            .long("token-file")
            .value_name("CAMINHO")
            .global(true)
            .help("arquivo com o token (modo 0600 em Unix)"),
    )
    .arg(
        arg("token-stdin")
            .long("token-stdin")
            .action(ArgAction::SetTrue)
            .global(true)
            .help("lê o token (uma linha) da entrada padrão"),
    )
}

fn query_arg(name: &'static str, kind: Q) -> Arg {
    let flag = name.replace('_', "-");
    let base = arg(format!("q:{name}"))
        .long(flag.clone())
        .value_name(flag.to_uppercase());
    match kind {
        Q::Str => base,
        Q::Int => base.value_parser(value_parser!(i64)),
        Q::Bool => base
            .value_parser(value_parser!(bool))
            .num_args(0..=1)
            .default_missing_value("true"),
        Q::Req => base.required(true),
    }
}

fn api_leaf(name: &str, cmd: &'static Cmd) -> Command {
    let mut c = Command::new(name.to_owned()).about(cmd.summary);
    for param in cmd.params {
        c = c.arg(
            arg(format!("p:{param}"))
                .value_name(param.to_uppercase())
                .required(true),
        );
    }
    for (name, kind) in cmd.query {
        c = c.arg(query_arg(name, *kind));
    }
    if cmd.paged {
        c = c
            .arg(
                arg("all")
                    .long("all")
                    .action(ArgAction::SetTrue)
                    .conflicts_with("q:cursor")
                    .help("junta todas as páginas"),
            )
            .arg(
                arg("max-items")
                    .long("max-items")
                    .value_name("N")
                    .value_parser(value_parser!(u64))
                    .requires("all")
                    .help("teto de itens do --all (padrão 10000; ao atingi-lo sai com 13)"),
            );
    }
    if cmd.rev {
        c = c.arg(
            arg("if-match")
                .long("if-match")
                .value_name("REVISÃO")
                .required(true)
                .help("a revisão lida (ETag) do recurso"),
        );
    }
    if cmd.idem {
        c = c.arg(
            arg("idempotency-key")
                .long("idempotency-key")
                .value_name("CHAVE")
                .help("chave para retomar uma mutação incerta (1 a 128 caracteres)"),
        );
    }
    match cmd.body {
        Body::Json => {
            c = c
                .arg(
                    arg("data-file")
                        .long("data-file")
                        .value_name("ARQUIVO")
                        .help("corpo JSON (- lê a entrada padrão)"),
                )
                .arg(
                    arg("set")
                        .long("set")
                        .value_name("CHAVE=VALOR")
                        .action(ArgAction::Append)
                        .help("campo de topo do corpo (valor JSON ou texto); nunca para segredo"),
                );
        }
        Body::Csv => {
            c = c.arg(
                arg("data-file")
                    .long("data-file")
                    .value_name("ARQUIVO.csv")
                    .required(true)
                    .help("CSV (- lê a entrada padrão)"),
            );
        }
        Body::None => {}
    }
    if cmd.ret == Ret::Download {
        c = c.arg(arg("out").long("out").value_name("ARQUIVO").help("grava o conteúdo num arquivo novo (sem isto, só vai à saída padrão se ela não for um terminal)"));
    }
    match cmd.op {
        "login" => {
            c = c.arg(
                arg("username")
                    .long("username")
                    .value_name("LOGIN")
                    .help("o login (a senha e o TOTP vêm por prompt mascarado)"),
            );
        }
        "createCredential" | "replaceCredentialSecret" => {
            c = c
                .arg(
                    arg("secret-stdin")
                        .long("secret-stdin")
                        .action(ArgAction::SetTrue)
                        .help("lê o segredo (JSON de uma linha) da entrada padrão"),
                )
                .arg(
                    arg("secret-file")
                        .long("secret-file")
                        .value_name("ARQUIVO")
                        .help("arquivo com o segredo (JSON; modo 0600 em Unix)"),
                );
        }
        "issueAgentEnrollmentGrant"
        | "issueAgentReenrollmentGrant"
        | "issueServiceAccountToken"
        | "createTerminalSession" => {
            c = c.arg(
                arg("secret-out")
                    .long("secret-out")
                    .value_name("ARQUIVO")
                    .help("grava o valor emitido (uma só vez) num arquivo novo 0600"),
            );
        }
        _ => {}
    }
    c
}

fn local_leaf(name: &str, words: &'static str, about: &'static str) -> Command {
    let c = Command::new(name.to_owned()).about(about);
    match words {
        "profile add" => c.arg(arg("name").value_name("NOME").required(true)).arg(
            arg("credential-store")
                .long("credential-store")
                .value_name("TIPO")
                .help("dpapi (Windows), file ou systemd-creds (Unix)"),
        ),
        "profile use" | "profile remove" => c.arg(arg("name").value_name("NOME").required(true)),
        "sync" => c
            .arg(
                arg("data-file")
                    .long("data-file")
                    .value_name("ARQUIVO")
                    .help("corpo JSON (filtro) (- lê a entrada padrão)"),
            )
            .arg(
                arg("set")
                    .long("set")
                    .value_name("CHAVE=VALOR")
                    .action(ArgAction::Append),
            )
            .arg(
                arg("idempotency-key")
                    .long("idempotency-key")
                    .value_name("CHAVE"),
            ),
        _ => c,
    }
}

fn to_command(name: &str, node: &Node) -> Command {
    if node.kids.is_empty() {
        return match &node.leaf {
            Some(Leaf::Api(cmd)) => api_leaf(name, cmd),
            Some(Leaf::Local(words)) => {
                let about = LOCAL
                    .iter()
                    .find(|(w, _)| w == words)
                    .map_or("", |(_, a)| *a);
                local_leaf(name, words, about)
            }
            None => Command::new(name.to_owned()),
        };
    }
    let mut c = Command::new(name.to_owned())
        .subcommand_required(true)
        .arg_required_else_help(true);
    for (kid, child) in &node.kids {
        c = c.subcommand(to_command(kid, child));
    }
    c
}

fn tree() -> Node {
    let mut root = Node::default();
    for cmd in COMMANDS {
        insert(&mut root, cmd.words, Leaf::Api(cmd));
    }
    for (words, _) in LOCAL {
        insert(&mut root, words, Leaf::Local(words));
    }
    root
}

pub fn build() -> Command {
    let root = tree();
    let mut command = globals(
        Command::new("tarantula")
            .version(env!("CARGO_PKG_VERSION"))
            .about("Administração do Tarântula pela API comum do SERVER (DEC-029/033/034)")
            .subcommand_required(true)
            .arg_required_else_help(true)
            .disable_help_subcommand(true),
    );
    for (name, node) in &root.kids {
        command = command.subcommand(to_command(name, node));
    }
    command
}

/// Cada folha da arvore (as palavras do comando) e se vem da tabela ou e local.
pub fn leaves() -> Vec<(String, Leaf)> {
    fn walk(prefix: &str, node: &Node, out: &mut Vec<(String, Leaf)>) {
        if node.kids.is_empty() {
            if let Some(leaf) = &node.leaf {
                out.push((
                    prefix.to_owned(),
                    match leaf {
                        Leaf::Api(cmd) => Leaf::Api(cmd),
                        Leaf::Local(words) => Leaf::Local(words),
                    },
                ));
            }
            return;
        }
        for (name, kid) in &node.kids {
            let next = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix} {name}")
            };
            walk(&next, kid, out);
        }
    }
    let mut out = Vec::new();
    walk("", &tree(), &mut out);
    out
}

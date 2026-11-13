//! `tarantula-cli` (06-T4): a CLI administrativa, cliente puro da API comum do SERVER (`tarantula-api-client`).
//! Sem banco, sem fila local, sem regra de negocio: valida so a forma antes de enviar e o SERVER decide.
//! Segredo nunca em `argv`, ambiente, URL, log ou saida; sem TTY a CLI nunca pergunta; texto vindo do SERVER e
//! sanitizado antes de chegar ao terminal.

pub mod app;
pub mod args;
pub mod dispatch;
pub mod error;
pub mod io;
pub mod local;
mod queries;
pub mod render;
pub mod store;
pub mod table;
pub mod tree;
pub mod tui;

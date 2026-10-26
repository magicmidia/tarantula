//! Motor de coleta do AGENT (OND-03, 03-T4): interpreta um modelo publicado `tarantula.model/v1`
//! (`tarantula-device-model`) sobre um transporte ABSTRATO de sessao de texto. Nao ha transporte
//! real aqui (SSH/Telnet/REST/SNMP sao 03-T5..T8), nem shell local, nem entrega ao SERVER.
//!
//! Contrato de seguranca (a saida do equipamento e dado hostil, nunca instrucao):
//! * todo teto e finito: bytes, linhas, paginas, tempo do passo e do fluxo; estouro e erro tipado
//!   (`CollectError`) e o resultado parcial volta DENTRO de `CollectFailure`, nunca como sucesso;
//! * nenhuma credencial entra em erro, log de passos ou `Debug`; valores de `password` e
//!   `enable_secret` (6 caracteres ou mais) sao trocados por `********` de TODA saida retida,
//!   inclusive a bruta;
//! * so se interpola `{{nome}}`: credenciais em fluxos, parametros tipados (via `Param::accepts`)
//!   em comandos de acao; o resultado nunca contem controle nem quebra de linha.

mod engine;
mod expect;
mod facts;
pub mod host_keys;
mod normalize;
pub mod rest;
mod sanitize;
pub mod snmp;
pub mod ssh;
pub mod telnet;

use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    time::Duration,
};

use zeroize::Zeroizing;

pub use engine::{Collector, EngineConfig, render_action_command};
pub use facts::MAX_FACT_VALUE_CHARS;
pub use normalize::{normalize_text, render};

/// Falha do transporte. Texto estatico: nunca carrega dados do equipamento nem credenciais.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    /// Nada chegou dentro do prazo pedido.
    Timeout,
    /// O outro lado encerrou a sessao.
    Closed,
    /// Erro de E/S ou de protocolo (`codigo` estavel, sem conteudo).
    Io(&'static str),
}

/// Sessao de texto (SSH ou Telnet) vista pelo motor. Quem implementa NUNCA registra os argumentos
/// de `send_line` (podem ser senhas) e acrescenta o fim de linha proprio do protocolo.
///
/// **Cancel-safety (obrigatoria):** o motor impoe os prazos por conta propria e descarta (`drop`)
/// o futuro de qualquer metodo que passe do prazo; cancelar `read_chunk` nunca pode perder bytes
/// ja recebidos do equipamento (eles tem de ficar no transporte para a leitura seguinte) e
/// cancelar `send_line`/`send_key` nao pode deixar a sessao em estado inconsistente. Depois de
/// qualquer erro o motor abandona a sessao.
pub trait Transport: Send {
    /// Envia `line` seguida do fim de linha do transporte.
    fn send_line(&mut self, line: &str) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Envia teclas SEM fim de linha (continuacao de paginacao).
    fn send_key(&mut self, key: &str) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Devolve ate `max_bytes` bytes (pelo menos 1) ou `Timeout` depois de `timeout`; `Closed` no
    /// fim da sessao. A busca por prompt/padrao e do motor (ele precisa ver bytes parciais).
    /// **Deve ser cancel-safe** (ver o trait). O motor nao confia no relogio do transporte: um
    /// `Timeout` devolvido antes de `timeout` ter passado (no relogio do motor) e tratado como
    /// leitura perdida e a leitura e repetida com o tempo restante.
    fn read_chunk(
        &mut self,
        max_bytes: usize,
        timeout: Duration,
    ) -> impl Future<Output = Result<Vec<u8>, TransportError>> + Send;

    fn close(&mut self) -> impl Future<Output = ()> + Send;
}

/// Credenciais de uma coleta. `Debug` nao mostra valores; a memoria e zerada ao descartar.
#[derive(Default)]
pub struct Credentials {
    pub username: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
    pub enable_secret: Option<Zeroizing<String>>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Credentials(<redacted>)")
    }
}

/// Qual teto foi estourado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitKind {
    Bytes,
    Lines,
    Pages,
    /// Duracao total do fluxo (`limits.max_duration_ms`).
    Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollectError {
    UnknownFlow,
    /// O fluxo usa `rest`/`snmp`: nao e de sessao de texto (03-T5..T8).
    UnsupportedTransport,
    /// Expressao do modelo recusada na compilacao do AGENT (fora dos tetos).
    PatternRejected,
    MissingCredential(&'static str),
    InvalidCredential(&'static str),
    /// Passo com `{{password}}`/`{{enable_secret}}` sem `secret: true`.
    SecretFlagRequired,
    /// Falha de interpolacao (`codigo` estavel, sem valores).
    Interpolation(&'static str),
    /// Valor de parametro recusado por `Param::accepts` (so o NOME do parametro).
    ParamRejected(String),
    /// Prazo do passo esgotado.
    Timeout {
        step: usize,
    },
    LimitExceeded {
        limit: LimitKind,
        step: usize,
    },
    Transport(TransportError),
}

impl CollectError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownFlow => "unknown_flow",
            Self::UnsupportedTransport => "unsupported_transport",
            Self::PatternRejected => "pattern_rejected",
            Self::MissingCredential(_) => "missing_credential",
            Self::InvalidCredential(_) => "invalid_credential",
            Self::SecretFlagRequired => "secret_flag_required",
            Self::Interpolation(code) => code,
            Self::ParamRejected(_) => "param_rejected",
            Self::Timeout { .. } => "step_timeout",
            Self::LimitExceeded { limit, .. } => match limit {
                LimitKind::Bytes => "limit_bytes",
                LimitKind::Lines => "limit_lines",
                LimitKind::Pages => "limit_pages",
                LimitKind::Duration => "limit_duration",
            },
            Self::Transport(TransportError::Closed) => "transport_closed",
            Self::Transport(TransportError::Timeout) => "transport_timeout",
            Self::Transport(TransportError::Io(code)) => code,
        }
    }
}

impl fmt::Display for CollectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCredential(name) | Self::InvalidCredential(name) => {
                write!(formatter, "{}: {name}", self.code())
            }
            Self::ParamRejected(name) => write!(formatter, "param_rejected: {name}"),
            Self::Timeout { step } | Self::LimitExceeded { step, .. } => {
                write!(formatter, "{} (step {step})", self.code())
            }
            _ => formatter.write_str(self.code()),
        }
    }
}

impl std::error::Error for CollectError {}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hashes {
    pub raw: [u8; 32],
    pub normalized: [u8; 32],
    pub sanitized: [u8; 32],
}

impl fmt::Debug for Hashes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Hashes(raw={} normalized={} sanitized={})",
            tarantula_device_model::hex(&self.raw),
            tarantula_device_model::hex(&self.normalized),
            tarantula_device_model::hex(&self.sanitized),
        )
    }
}

/// Uma captura (`capture` do modelo) nas tres representacoes. `raw` pode conter dados sensiveis do
/// equipamento: o `Debug` mostra so tamanhos e hashes.
#[derive(Clone, PartialEq, Eq)]
pub struct Capture {
    pub name: String,
    /// `false` na captura interrompida por um erro (saida PARCIAL).
    pub complete: bool,
    /// Bytes recebidos na captura (eco, prompt, marcas de pagina, ANSI), com credenciais trocadas
    /// por `********` e, se a captura foi interrompida, tambem o sufixo que seja prefixo delas.
    pub raw: Vec<u8>,
    /// Quantos trechos de credencial conhecida foram trocados (bruta, normalizada e sanitizada).
    /// Diferente de zero = o texto retido NAO e o que o equipamento enviou (a restauracao futura,
    /// OND-04, deve recusar uma captura alterada).
    pub scrubbed: u32,
    /// Sem ANSI/controles, fim de linha unico, sem eco/prompt/marcas de pagina, sem espaco final,
    /// sem linhas volateis e sem linhas em branco nas pontas. Cada linha termina em `\n`.
    pub normalized: String,
    /// `normalized` apos as redacoes do modelo (por linha).
    pub sanitized: String,
    pub hashes: Hashes,
}

impl fmt::Debug for Capture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Capture({} complete={} scrubbed={} raw={}B normalized={}B sanitized={}B {:?})",
            self.name,
            self.complete,
            self.scrubbed,
            self.raw.len(),
            self.normalized.len(),
            self.sanitized.len(),
            self.hashes
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    SessionInit,
    Flow,
}

/// Linha do registro de passos: so operacao, contadores e codigo de erro. Nunca saida do
/// equipamento nem valor de credencial; `detail` e o MODELO do texto (`{{password}}` literal) ou
/// `<secret>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepRecord {
    pub phase: Phase,
    pub index: usize,
    pub op: &'static str,
    pub detail: String,
    pub bytes: u64,
    pub lines: u64,
    pub pages: u32,
    pub elapsed_ms: u64,
    pub error: Option<&'static str>,
    /// Aviso sem dado sensivel (`short_secret_not_scrubbed`: ha credencial curta demais para ser
    /// apagada por valor; so as regras `sanitization` do modelo a protegem).
    pub note: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Complete,
    /// Execucao interrompida; o conteudo NAO e uma coleta completa.
    Partial(CollectError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionOutcome {
    pub model_id: String,
    pub model_sha256: [u8; 32],
    pub flow: String,
    pub captures: Vec<Capture>,
    /// Fatos extraidos (valores curtos, sem controle, vindos do texto sanitizado).
    pub facts: BTreeMap<String, String>,
    /// Fatos do fluxo sem valor aceitavel (nao encontrado, longo demais, com controle).
    pub missing_facts: Vec<String>,
    pub steps_log: Vec<StepRecord>,
    pub status: Status,
}

/// Erro de uma execucao com o que existia no momento da falha (`partial.status` e `Partial`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectFailure {
    pub error: CollectError,
    pub partial: CollectionOutcome,
}

impl fmt::Display for CollectFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(formatter)
    }
}

impl std::error::Error for CollectFailure {}

/// O que o `FakeTransport` recebeu do motor (em texto claro: e dado de teste).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sent {
    Line(String),
    Key(String),
}

/// Passo do roteiro de um `FakeTransport`. O tempo e o do runtime do tokio (nos testes,
/// `start_paused`: sleeps instantaneos e deterministicos).
#[derive(Debug, Clone)]
pub enum Event {
    /// Bytes que o "equipamento" envia (quebrados conforme `max_bytes` do pedido de leitura).
    Data(Vec<u8>),
    /// Silencio: a leitura espera o `timeout` PEDIDO e expira (como um transporte correto).
    Quiet,
    /// Transporte defeituoso: devolve `Timeout` na hora, sem esperar o prazo pedido.
    EarlyTimeout,
    /// A sessao e encerrada.
    Eof,
    /// A leitura nunca retorna (prova que o motor impoe o prazo sozinho).
    Stall,
    /// O mesmo bloco para sempre (prova dos tetos).
    Endless(Vec<u8>),
    /// Pausa do equipamento (ignora o prazo pedido; o motor a cancela se passar do dele).
    Delay(Duration),
    /// Nada mais e entregue ate o motor ter enviado `n` itens (linhas + teclas) no total; ate la
    /// as leituras esperam o prazo e expiram.
    AfterSends(usize),
}

/// Transporte roteirizado para testes. Fica no crate (e nao em `cfg(test)`) para os testes de
/// integracao e para os testes dos transportes reais reusarem. Esgotado o roteiro, o equipamento
/// fica em silencio (cada leitura espera o prazo pedido e expira).
#[derive(Debug, Default)]
pub struct FakeTransport {
    script: VecDeque<Event>,
    pending: Vec<u8>,
    pub sent: Vec<Sent>,
    pub closed: bool,
}

impl FakeTransport {
    pub fn new(script: impl IntoIterator<Item = Event>) -> Self {
        Self {
            script: script.into_iter().collect(),
            ..Self::default()
        }
    }

    async fn next_read(
        &mut self,
        max: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        if !self.pending.is_empty() {
            let mut pending = std::mem::take(&mut self.pending);
            let out = take(&mut pending, max);
            self.pending = pending;
            return Ok(out);
        }
        loop {
            match self.script.front().cloned() {
                None => {
                    tokio::time::sleep(timeout).await;
                    return Err(TransportError::Timeout);
                }
                Some(Event::Quiet) => {
                    tokio::time::sleep(timeout).await;
                    self.script.pop_front();
                    return Err(TransportError::Timeout);
                }
                Some(Event::EarlyTimeout) => {
                    self.script.pop_front();
                    return Err(TransportError::Timeout);
                }
                Some(Event::Eof) => return Err(TransportError::Closed),
                Some(Event::Stall) => std::future::pending::<()>().await,
                Some(Event::Endless(block)) => {
                    let mut block = block;
                    return Ok(take(&mut block, max));
                }
                Some(Event::Delay(wait)) => {
                    tokio::time::sleep(wait).await;
                    self.script.pop_front();
                }
                Some(Event::AfterSends(n)) => {
                    if self.sent.len() < n {
                        tokio::time::sleep(timeout).await;
                        return Err(TransportError::Timeout);
                    }
                    self.script.pop_front();
                }
                Some(Event::Data(mut data)) => {
                    self.script.pop_front();
                    if data.is_empty() {
                        continue;
                    }
                    let out = take(&mut data, max);
                    self.pending = data;
                    return Ok(out);
                }
            }
        }
    }
}

fn take(data: &mut Vec<u8>, max: usize) -> Vec<u8> {
    let n = data.len().min(max.max(1));
    data.drain(..n).collect()
}

impl Transport for FakeTransport {
    async fn send_line(&mut self, line: &str) -> Result<(), TransportError> {
        self.sent.push(Sent::Line(line.to_owned()));
        Ok(())
    }

    async fn send_key(&mut self, key: &str) -> Result<(), TransportError> {
        self.sent.push(Sent::Key(key.to_owned()));
        Ok(())
    }

    async fn read_chunk(
        &mut self,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        self.next_read(max_bytes, timeout).await
    }

    async fn close(&mut self) {
        self.closed = true;
    }
}

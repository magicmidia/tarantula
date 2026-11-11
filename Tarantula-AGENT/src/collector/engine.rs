//! Execucao de `session_init` e dos fluxos de sessao de texto de um modelo publicado.

use std::{borrow::Cow, collections::BTreeMap, time::Duration};

use regex::Regex;
use tarantula_device_model::{
    Published, is_name,
    model::{EffectiveLimits, Flow, Param, Step},
    pattern, sha256,
};
use tokio::time::{Instant, timeout};
use zeroize::Zeroizing;

use super::{
    Capture, CollectError, CollectFailure, CollectionOutcome, Credentials, Hashes, LimitKind,
    Phase, Status, StepRecord, Transport, TransportError,
    expect::{MIN_SCRUB_CHARS, Reader, anchored_line, scrub},
    facts::Extractor,
    normalize::{self, is_hidden},
    sanitize::Redactor,
};

/// Folga entre o prazo pedido ao transporte e o corte imposto pelo motor.
const GRACE: Duration = Duration::from_millis(50);
/// Pausa entre leituras repetidas apos um `Timeout` precoce (evita girar sem parar).
const RETRY_PAUSE: Duration = Duration::from_millis(1);
/// Tetos do texto interpolado (bytes) e de uma credencial (caracteres).
const MAX_RENDERED_BYTES: usize = 4096;
const MAX_CREDENTIAL_CHARS: usize = 256;

#[derive(Debug, Clone, Copy)]
pub struct EngineConfig {
    /// Silencio, MEDIDO PELO RELOGIO DO MOTOR, exigido apos um possivel prompt/marca de pagina
    /// antes de aceita-lo. Compromisso: um prompt falso que chegue em duas leituras separadas por
    /// mais que isto e aceito; cada pagina custa este tempo. O esquema do modelo nao tem campo para
    /// isto (proposta em `agent-coletor.md`): por ora so aqui.
    pub settle: Duration,
    /// Maximo pedido ao transporte por leitura.
    pub chunk_bytes: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            settle: Duration::from_millis(300),
            chunk_bytes: 8192,
        }
    }
}

struct Plan {
    main: Option<Regex>,
    page: Option<Regex>,
}

fn plan_steps(steps: &[Step]) -> Result<Vec<Plan>, CollectError> {
    steps
        .iter()
        .map(|step| {
            Ok(match step {
                Step::Expect { pattern, .. } => Plan {
                    main: Some(anchored_line(pattern)?),
                    page: None,
                },
                Step::Capture {
                    until, paginate, ..
                } => Plan {
                    main: Some(anchored_line(until)?),
                    page: paginate
                        .as_ref()
                        .map(|page| anchored_line(&page.pattern))
                        .transpose()?,
                },
                _ => Plan {
                    main: None,
                    page: None,
                },
            })
        })
        .collect()
}

/// Estado de UMA execucao (`session_init` ou fluxo): prazo global, contadores e registros.
struct Run {
    deadline: Instant,
    eff: EffectiveLimits,
    bytes: u64,
    lines: u64,
    records: Vec<StepRecord>,
    captures: Vec<Capture>,
}

impl Run {
    fn new(eff: EffectiveLimits) -> Self {
        Self {
            deadline: Instant::now() + Duration::from_millis(u64::from(eff.max_duration_ms)),
            eff,
            bytes: 0,
            lines: 0,
            records: Vec::new(),
            captures: Vec::new(),
        }
    }

    fn timeout_error(&self, step: usize) -> CollectError {
        if Instant::now() >= self.deadline {
            CollectError::LimitExceeded {
                limit: LimitKind::Duration,
                step,
            }
        } else {
            CollectError::Timeout { step }
        }
    }
}

struct Page<'a> {
    marker: &'a Regex,
    key: &'a str,
    max_pages: u32,
}

struct Spec<'a> {
    index: usize,
    until: &'a Regex,
    /// Prompt aprendido no `session_init`: o fim da captura exige igualdade com ele.
    exact_prompt: Option<&'a str>,
    page: Option<Page<'a>>,
    deadline: Instant,
    max_bytes: u64,
    max_lines: u64,
}

enum Got {
    Data,
    Quiet,
}

pub struct Collector<'m, T: Transport> {
    published: &'m Published,
    transport: T,
    credentials: Credentials,
    config: EngineConfig,
    volatile: Vec<Regex>,
    redactor: Redactor,
    /// fato -> (fluxo, captura, extrator)
    facts: BTreeMap<String, (String, String, Extractor)>,
    initialized: bool,
    /// Linha em andamento (renderizada) vista no ultimo `expect` do `session_init`.
    learned_prompt: Option<String>,
    /// Depois de qualquer falha a sessao esta em estado desconhecido (sobras no transporte).
    aborted: bool,
}

impl<'m, T: Transport> Collector<'m, T> {
    /// Compila de uma vez as expressoes do modelo que valem para qualquer fluxo; recusa o modelo
    /// inteiro se alguma exceder os tetos do contrato.
    pub fn new(
        published: &'m Published,
        transport: T,
        credentials: Credentials,
        config: EngineConfig,
    ) -> Result<Self, CollectError> {
        let model = &published.model;
        let volatile = model
            .normalization
            .volatile_lines
            .iter()
            .map(|source| pattern::compile(source).map_err(|_| CollectError::PatternRejected))
            .collect::<Result<_, _>>()?;
        let mut facts = BTreeMap::new();
        for (name, fact) in &model.facts {
            let (flow, capture) = fact
                .from
                .split_once('.')
                .ok_or(CollectError::PatternRejected)?;
            facts.insert(
                name.clone(),
                (
                    flow.to_owned(),
                    capture.to_owned(),
                    Extractor::new(&fact.extract)?,
                ),
            );
        }
        Ok(Self {
            published,
            transport,
            credentials,
            config: EngineConfig {
                chunk_bytes: config.chunk_bytes.max(1),
                ..config
            },
            volatile,
            redactor: Redactor::new(model)?,
            facts,
            initialized: false,
            learned_prompt: None,
            aborted: false,
        })
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub async fn close(&mut self) {
        self.transport.close().await;
    }

    /// Executa `session_init` (uma vez por sessao) e o fluxo `name`. Qualquer erro devolve o que
    /// existia (`CollectFailure.partial`, status `Partial`) e inutiliza a sessao.
    pub async fn run_flow(&mut self, name: &str) -> Result<CollectionOutcome, CollectFailure> {
        let published = self.published;
        let model = &published.model;
        let mut run = Run::new(model.limits.effective());
        let result = match (self.aborted, model.flows.get(name)) {
            (true, _) => Err(CollectError::Transport(TransportError::Closed)),
            (false, None) => Err(CollectError::UnknownFlow),
            (false, Some(flow)) if !flow.transport.is_session() => {
                Err(CollectError::UnsupportedTransport)
            }
            (false, Some(flow)) => self.run_inner(flow, &mut run).await,
        };
        match result {
            Ok(()) => {
                let (facts, missing_facts) = self.collect_facts(name, &run);
                Ok(self.outcome(name, run, facts, missing_facts, Status::Complete))
            }
            Err(error) => {
                self.aborted = true;
                let partial = self.outcome(
                    name,
                    run,
                    BTreeMap::new(),
                    Vec::new(),
                    Status::Partial(error.clone()),
                );
                Err(CollectFailure { error, partial })
            }
        }
    }

    /// Writes (04-T6): hands ONE already-rendered command line to the transport and reads up to `prompt`
    /// (the regular expression, at the end of the line, where THIS command ends: a configuration mode has
    /// another prompt than the one `session_init` learned, so the learned prompt is not required here). The
    /// line is sent as it is and never interpolated again: a value that carries `{{password}}` stays text.
    /// The answer is the capture without the echo and the prompt, credentials scrubbed. Any error makes the
    /// session unusable (the caller records the doubt; nothing is sent again).
    pub async fn run_command(
        &mut self,
        line: &str,
        prompt: &str,
        timeout_ms: Option<u32>,
    ) -> Result<Capture, CollectError> {
        if self.aborted {
            return Err(CollectError::Transport(TransportError::Closed));
        }
        let mut run = Run::new(self.published.model.limits.effective());
        let result = self.command_inner(line, prompt, timeout_ms, &mut run).await;
        if result.is_err() {
            self.aborted = true;
        }
        result
    }

    async fn command_inner(
        &mut self,
        line: &str,
        prompt: &str,
        timeout_ms: Option<u32>,
        run: &mut Run,
    ) -> Result<Capture, CollectError> {
        let published = self.published;
        if !self.initialized {
            let steps = &published.model.session_init;
            let plans = plan_steps(steps)?;
            self.exec(Phase::SessionInit, steps, &plans, run).await?;
            self.initialized = true;
        }
        let step = Step::Capture {
            name: "answer".to_owned(),
            until: prompt.to_owned(),
            max_bytes: None,
            max_lines: None,
            timeout_ms,
            paginate: None,
        };
        let plans = plan_steps(std::slice::from_ref(&step))?;
        let wait = Duration::from_millis(u64::from(timeout_ms.unwrap_or(run.eff.step_timeout_ms)));
        let sent = timeout(
            wait.min(run.deadline.saturating_duration_since(Instant::now())),
            self.transport.send_line(line),
        )
        .await;
        settle_send(sent, run, 0)?;
        let mut last_command = Some(line.to_owned());
        let mut record = StepRecord {
            phase: Phase::Flow,
            index: 0,
            op: "",
            detail: String::new(),
            bytes: 0,
            lines: 0,
            pages: 0,
            elapsed_ms: 0,
            error: None,
            note: None,
        };
        let learned = self.learned_prompt.take();
        let result = self
            .exec_step(0, &step, &plans[0], run, &mut record, &mut last_command)
            .await;
        self.learned_prompt = learned;
        result?;
        run.captures.pop().ok_or(CollectError::PatternRejected)
    }

    async fn run_inner(&mut self, flow: &Flow, run: &mut Run) -> Result<(), CollectError> {
        let published = self.published;
        if !self.initialized {
            let steps = &published.model.session_init;
            let plans = plan_steps(steps)?;
            self.exec(Phase::SessionInit, steps, &plans, run).await?;
            self.initialized = true;
        }
        let plans = plan_steps(&flow.steps)?;
        self.exec(Phase::Flow, &flow.steps, &plans, run).await
    }

    fn collect_facts(&self, flow: &str, run: &Run) -> (BTreeMap<String, String>, Vec<String>) {
        let mut facts = BTreeMap::new();
        let mut missing = Vec::new();
        for (name, (fact_flow, capture, extractor)) in &self.facts {
            if fact_flow != flow {
                continue;
            }
            let value = run
                .captures
                .iter()
                .find(|candidate| candidate.complete && candidate.name == *capture)
                .and_then(|found| extractor.extract(&found.sanitized));
            match value {
                Some(value) => {
                    facts.insert(name.clone(), value);
                }
                None => missing.push(name.clone()),
            }
        }
        (facts, missing)
    }

    fn outcome(
        &self,
        flow: &str,
        run: Run,
        facts: BTreeMap<String, String>,
        missing_facts: Vec<String>,
        status: Status,
    ) -> CollectionOutcome {
        CollectionOutcome {
            model_id: self.published.model.id.clone(),
            model_sha256: self.published.sha256,
            flow: flow.to_owned(),
            captures: run.captures,
            facts,
            missing_facts,
            steps_log: run.records,
            status,
        }
    }

    async fn exec(
        &mut self,
        phase: Phase,
        steps: &[Step],
        plans: &[Plan],
        run: &mut Run,
    ) -> Result<(), CollectError> {
        let mut last_command: Option<String> = None;
        for (index, (step, plan)) in steps.iter().zip(plans).enumerate() {
            let started = Instant::now();
            let mut record = StepRecord {
                phase,
                index,
                op: "",
                detail: String::new(),
                bytes: 0,
                lines: 0,
                pages: 0,
                elapsed_ms: 0,
                error: None,
                note: None,
            };
            let result = self
                .exec_step(index, step, plan, run, &mut record, &mut last_command)
                .await;
            record.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            record.error = result.as_ref().err().map(CollectError::code);
            run.records.push(record);
            result?;
        }
        Ok(())
    }

    async fn exec_step(
        &mut self,
        index: usize,
        step: &Step,
        plan: &Plan,
        run: &mut Run,
        record: &mut StepRecord,
        last_command: &mut Option<String>,
    ) -> Result<(), CollectError> {
        let default_timeout = run.eff.step_timeout_ms;
        let step_timeout = |timeout_ms: Option<u32>| {
            Instant::now() + Duration::from_millis(u64::from(timeout_ms.unwrap_or(default_timeout)))
        };
        match step {
            Step::Send { text, secret } => {
                record.op = "send";
                record.detail = if *secret {
                    "<secret>".to_owned()
                } else {
                    text.clone()
                };
                let line = render_step_text(text, *secret, &self.credentials)?;
                let deadline = step_timeout(None).min(run.deadline);
                let sent = timeout(
                    deadline.saturating_duration_since(Instant::now()),
                    self.transport.send_line(&line),
                )
                .await;
                *last_command = (!*secret).then(|| line.to_string());
                settle_send(sent, run, index)
            }
            Step::Expect {
                pattern,
                timeout_ms,
            } => {
                record.op = "expect";
                record.detail = pattern.clone();
                let spec = Spec {
                    index,
                    until: plan.main.as_ref().ok_or(CollectError::PatternRejected)?,
                    exact_prompt: None,
                    page: None,
                    deadline: step_timeout(*timeout_ms),
                    max_bytes: u64::from(run.eff.max_bytes),
                    max_lines: u64::from(run.eff.max_lines),
                };
                let mut reader = Reader::new(false);
                let result = self.read_loop(&mut reader, &spec, run).await;
                record.bytes = reader.bytes;
                record.lines = reader.lines;
                if result.is_ok() && record.phase == Phase::SessionInit {
                    self.learned_prompt = Some(reader.tail_text());
                }
                result.map(|_| ())
            }
            Step::Capture {
                name,
                max_bytes,
                max_lines,
                timeout_ms,
                paginate,
                ..
            } => {
                record.op = "capture";
                record.detail = name.clone();
                let until_regex = plan.main.as_ref().ok_or(CollectError::PatternRejected)?;
                let page = match (paginate, plan.page.as_ref()) {
                    (Some(paginate), Some(marker)) => Some(Page {
                        marker,
                        key: &paginate.send,
                        max_pages: paginate.max_pages,
                    }),
                    _ => None,
                };
                // So vale se o prompt aprendido e do mesmo tipo que este passo espera.
                let learned = self
                    .learned_prompt
                    .clone()
                    .filter(|prompt| until_regex.is_match(prompt));
                let spec = Spec {
                    index,
                    until: until_regex,
                    exact_prompt: learned.as_deref(),
                    page,
                    deadline: step_timeout(*timeout_ms),
                    max_bytes: u64::from(
                        max_bytes
                            .unwrap_or(run.eff.max_bytes)
                            .min(run.eff.max_bytes),
                    ),
                    max_lines: u64::from(
                        max_lines
                            .unwrap_or(run.eff.max_lines)
                            .min(run.eff.max_lines),
                    ),
                };
                let mut reader = Reader::new(true);
                let result = self.read_loop(&mut reader, &spec, run).await;
                record.bytes = reader.bytes;
                record.lines = reader.lines;
                let complete = result.is_ok();
                if let Ok(pages) = &result {
                    record.pages = *pages;
                }
                if self.has_short_secret() {
                    record.note = Some("short_secret_not_scrubbed");
                }
                let echo = last_command.take();
                let (capture, finish_error) = self.finish_capture(
                    name,
                    reader,
                    until_regex,
                    echo.as_deref(),
                    complete,
                    index,
                    run.eff.max_bytes,
                );
                run.captures.push(capture);
                // O erro original da leitura tem prioridade; a captura nunca se perde.
                result?;
                finish_error.map_or(Ok(()), Err)
            }
            Step::Request { .. } | Step::SnmpGet { .. } | Step::SnmpWalk { .. } => {
                record.op = "unsupported";
                Err(CollectError::UnsupportedTransport)
            }
        }
    }

    /// Le ate o padrao do passo aparecer no fim da linha em andamento (e o silencio confirmar),
    /// avancando paginas. Devolve quantas teclas de pagina foram enviadas.
    async fn read_loop(
        &mut self,
        reader: &mut Reader,
        spec: &Spec<'_>,
        run: &mut Run,
    ) -> Result<u32, CollectError> {
        let mut pages = 0_u32;
        loop {
            let tail = reader.tail_text();
            // Uma linha que nao cabe na janela nunca e prompt nem marca de pagina.
            let candidate = !reader.tail_truncated();
            let at_prompt = candidate
                && spec.until.is_match(&tail)
                && spec.exact_prompt.is_none_or(|prompt| prompt == tail);
            let at_page = candidate
                && !at_prompt
                && spec
                    .page
                    .as_ref()
                    .is_some_and(|page| page.marker.is_match(&tail));
            let tentative = at_prompt || at_page;
            let cap = tentative.then_some(self.config.settle);
            if let Got::Data = self.read_more(reader, spec, run, cap).await? {
                continue;
            }
            if at_prompt {
                return Ok(pages);
            }
            let Some(page) = spec.page.as_ref().filter(|_| at_page) else {
                continue;
            };
            if pages >= page.max_pages {
                return Err(CollectError::LimitExceeded {
                    limit: LimitKind::Pages,
                    step: spec.index,
                });
            }
            reader.page_sent();
            let deadline = spec.deadline.min(run.deadline);
            let sent = timeout(
                deadline.saturating_duration_since(Instant::now()),
                self.transport.send_key(page.key),
            )
            .await;
            settle_send(sent, run, spec.index)?;
            pages += 1;
        }
    }

    async fn read_more(
        &mut self,
        reader: &mut Reader,
        spec: &Spec<'_>,
        run: &mut Run,
        settle: Option<Duration>,
    ) -> Result<Got, CollectError> {
        let now = Instant::now();
        if now >= run.deadline || now >= spec.deadline {
            return Err(run.timeout_error(spec.index));
        }
        let mut wait = spec.deadline.min(run.deadline) - now;
        if let Some(settle) = settle {
            wait = wait.min(settle);
        }
        let allowed = spec
            .max_bytes
            .saturating_sub(reader.bytes)
            .min(u64::from(run.eff.max_bytes).saturating_sub(run.bytes));
        // +1: um byte alem do teto prova o estouro sem guardar mais que isso.
        let want = usize::try_from(allowed)
            .unwrap_or(usize::MAX)
            .saturating_add(1)
            .min(self.config.chunk_bytes);
        // O silencio e medido AQUI: um `Timeout` antes de `wait` ter passado no relogio do motor
        // (transporte defeituoso) so repete a leitura com o tempo restante. `Closed` durante a
        // espera de confirmacao e erro: um prompt nunca e aceito sobre uma sessao encerrada.
        let started = Instant::now();
        let chunk = loop {
            let remaining = wait.saturating_sub(started.elapsed());
            let read = timeout(
                remaining + GRACE,
                self.transport.read_chunk(want, remaining),
            )
            .await;
            match read {
                Ok(Ok(chunk)) => break chunk,
                Ok(Err(TransportError::Timeout)) | Err(_) => {
                    if started.elapsed() >= wait {
                        return if settle.is_some() {
                            Ok(Got::Quiet)
                        } else {
                            Err(run.timeout_error(spec.index))
                        };
                    }
                    tokio::time::sleep(remaining.min(RETRY_PAUSE)).await;
                }
                Ok(Err(error)) => return Err(CollectError::Transport(error)),
            }
        };
        if chunk.is_empty() {
            return Err(CollectError::Transport(TransportError::Io("empty_read")));
        }
        if chunk.len() > want {
            return Err(CollectError::Transport(TransportError::Io(
                "oversized_read",
            )));
        }
        let lines_before = reader.lines;
        reader.push(&chunk);
        run.bytes += chunk.len() as u64;
        run.lines += reader.lines - lines_before;
        let exceeded = if reader.bytes > spec.max_bytes || run.bytes > u64::from(run.eff.max_bytes)
        {
            Some(LimitKind::Bytes)
        } else if reader.lines > spec.max_lines || run.lines > u64::from(run.eff.max_lines) {
            Some(LimitKind::Lines)
        } else {
            None
        };
        match exceeded {
            Some(limit) => Err(CollectError::LimitExceeded {
                limit,
                step: spec.index,
            }),
            None => Ok(Got::Data),
        }
    }

    fn secret_values(&self) -> impl Iterator<Item = &str> {
        [&self.credentials.password, &self.credentials.enable_secret]
            .into_iter()
            .flatten()
            .map(|secret| secret.as_str())
            .filter(|secret| !secret.is_empty())
    }

    /// Credenciais com tamanho para serem trocadas por valor.
    fn secrets(&self) -> Vec<&[u8]> {
        self.secret_values()
            .filter(|secret| secret.chars().count() >= MIN_SCRUB_CHARS)
            .map(str::as_bytes)
            .collect()
    }

    /// Ha credencial curta demais: so as regras `sanitization` do modelo a protegem.
    fn has_short_secret(&self) -> bool {
        self.secret_values()
            .any(|secret| secret.chars().count() < MIN_SCRUB_CHARS)
    }

    /// Nunca perde a captura: se a redacao estourar o teto devolve a captura `complete = false`
    /// (sanitizada vazia) e o erro, que o chamador so usa se nao houver erro de leitura.
    #[allow(clippy::too_many_arguments)]
    fn finish_capture(
        &self,
        name: &str,
        mut reader: Reader,
        until: &Regex,
        echo: Option<&str>,
        complete: bool,
        step: usize,
        max_bytes: u32,
    ) -> (Capture, Option<CollectError>) {
        let secrets = self.secrets();
        let partial = !complete;
        let plain = std::mem::take(&mut reader.buf);
        // Os cortes de marca de pagina valem para os bytes ORIGINAIS: aplicam-se antes de trocar
        // segredos (a troca muda os tamanhos).
        let body_plain = (!reader.cuts.is_empty()).then(|| {
            let mut body = Vec::with_capacity(plain.len());
            let mut from = 0;
            for &(start, end) in &reader.cuts {
                body.extend_from_slice(&plain[from..start]);
                from = end;
            }
            body.extend_from_slice(&plain[from..]);
            body
        });
        let (raw, raw_count) = scrub_all(plain, &secrets, partial);
        let (body, body_count) = match body_plain {
            Some(body) => {
                let (body, count) = scrub_all(body, &secrets, partial);
                (Cow::Owned(body), count)
            }
            None => (Cow::Borrowed(raw.as_slice()), raw_count),
        };
        let mut lines = normalize::render(&body);
        drop(body);
        if complete && lines.last().is_some_and(|last| until.is_match(last)) {
            lines.pop();
        }
        if let Some(command) = echo.map(str::trim).filter(|command| !command.is_empty())
            && lines.len() > 1
            && lines[0].trim_end().ends_with(command)
        {
            lines.remove(0);
        }
        let (normalized, normalized_count) =
            scrub_text(normalize::normalize_lines(&lines, &self.volatile), &secrets);
        let (sanitized, redacted) = match self.redactor.apply(&normalized, max_bytes as usize) {
            Some(text) => (text, true),
            None => (String::new(), false),
        };
        let (sanitized, sanitized_count) = scrub_text(sanitized, &secrets);
        let hashes = Hashes {
            raw: sha256(&raw),
            normalized: sha256(normalized.as_bytes()),
            sanitized: sha256(sanitized.as_bytes()),
        };
        let error = (!redacted).then_some(CollectError::LimitExceeded {
            limit: LimitKind::Bytes,
            step,
        });
        let capture = Capture {
            name: name.to_owned(),
            complete: complete && redacted,
            raw,
            scrubbed: raw_count
                .max(body_count)
                .saturating_add(normalized_count)
                .saturating_add(sanitized_count),
            normalized,
            sanitized,
            hashes,
        };
        (capture, error)
    }
}

/// Troca todas as credenciais conhecidas; `partial` tambem apaga o sufixo que seja prefixo delas.
fn scrub_all(mut buf: Vec<u8>, secrets: &[&[u8]], partial: bool) -> (Vec<u8>, u32) {
    let mut total = 0_u32;
    for secret in secrets {
        let (next, count) = scrub(buf, secret, partial);
        buf = next;
        total = total.saturating_add(count);
    }
    (buf, total)
}

/// Segunda barreira: o segredo pode ter chegado intercalado com ANSI e so aparecer depois da
/// renderizacao.
fn scrub_text(text: String, secrets: &[&[u8]]) -> (String, u32) {
    let (bytes, count) = scrub_all(text.into_bytes(), secrets, false);
    let text = String::from_utf8(bytes)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned());
    (text, count)
}

fn settle_send(
    sent: Result<Result<(), TransportError>, tokio::time::error::Elapsed>,
    run: &Run,
    step: usize,
) -> Result<(), CollectError> {
    match sent {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(CollectError::Transport(error)),
        Err(_) => Err(run.timeout_error(step)),
    }
}

fn credential(
    value: &Option<Zeroizing<String>>,
    name: &'static str,
) -> Result<Zeroizing<String>, CollectError> {
    let value = value
        .as_ref()
        .ok_or(CollectError::MissingCredential(name))?;
    let length = value.chars().count();
    if length == 0 || length > MAX_CREDENTIAL_CHARS || value.chars().any(is_hidden) {
        return Err(CollectError::InvalidCredential(name));
    }
    Ok(Zeroizing::new(value.to_string()))
}

/// Acrescenta `piece` conferindo o teto ANTES: o `String` nunca realoca (uma realocacao deixaria
/// uma copia do segredo sem zerar).
fn push_checked(out: &mut Zeroizing<String>, piece: &str) -> Result<(), CollectError> {
    if out.len() + piece.len() > MAX_RENDERED_BYTES {
        return Err(CollectError::Interpolation("rendered_too_long"));
    }
    out.push_str(piece);
    Ok(())
}

/// Substitui cada `{{nome}}` UMA vez (o valor inserido nunca e reexpandido). O resultado e
/// zerado ao ser descartado e nunca contem controle nem quebra de linha.
fn interpolate(
    template: &str,
    mut value_of: impl FnMut(&str) -> Result<Zeroizing<String>, CollectError>,
) -> Result<Zeroizing<String>, CollectError> {
    let mut out = Zeroizing::new(String::with_capacity(MAX_RENDERED_BYTES));
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        push_checked(&mut out, &rest[..start])?;
        let after = &rest[start + 2..];
        let end = after
            .find("}}")
            .ok_or(CollectError::Interpolation("placeholder_unterminated"))?;
        let value = value_of(&after[..end])?;
        push_checked(&mut out, &value)?;
        rest = &after[end + 2..];
    }
    push_checked(&mut out, rest)?;
    if out.chars().any(is_hidden) {
        return Err(CollectError::Interpolation("control_character"));
    }
    Ok(out)
}

/// Texto de `send`: so credenciais; `password`/`enable_secret` exigem `secret: true`.
fn render_step_text(
    template: &str,
    secret: bool,
    credentials: &Credentials,
) -> Result<Zeroizing<String>, CollectError> {
    interpolate(template, |name| match name {
        "username" => credential(&credentials.username, "username"),
        "password" if secret => credential(&credentials.password, "password"),
        "enable_secret" if secret => credential(&credentials.enable_secret, "enable_secret"),
        "password" | "enable_secret" => Err(CollectError::SecretFlagRequired),
        _ => Err(CollectError::Interpolation("unknown_placeholder")),
    })
}

/// Comando de acao (OND-04): cada `{{nome}}` precisa de um parametro declarado e de um valor que
/// `Param::accepts` aceite; fora disso nada e interpolado. O erro leva so o NOME do parametro.
pub fn render_action_command(
    template: &str,
    params: &BTreeMap<String, Param>,
    values: &BTreeMap<String, String>,
) -> Result<String, CollectError> {
    interpolate(template, |name| {
        if !is_name(name) {
            return Err(CollectError::Interpolation("invalid_placeholder_name"));
        }
        let param = params
            .get(name)
            .ok_or(CollectError::Interpolation("unknown_placeholder"))?;
        match values.get(name) {
            Some(value) if param.accepts(value) => Ok(Zeroizing::new(value.clone())),
            _ => Err(CollectError::ParamRejected(name.to_owned())),
        }
    })
    .map(|rendered| rendered.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> Result<Zeroizing<String>, CollectError> {
        Ok(Zeroizing::new(text.to_owned()))
    }

    #[test]
    fn push_checked_refuses_before_writing_and_never_reallocates() {
        let mut out = Zeroizing::new(String::with_capacity(MAX_RENDERED_BYTES));
        let capacity = out.capacity();
        assert_eq!(
            push_checked(&mut out, &"a".repeat(MAX_RENDERED_BYTES + 1)),
            Err(CollectError::Interpolation("rendered_too_long"))
        );
        assert_eq!((out.len(), out.capacity()), (0, capacity));
        push_checked(&mut out, &"a".repeat(MAX_RENDERED_BYTES)).expect("cabe exatamente");
        assert_eq!(
            push_checked(&mut out, "b"),
            Err(CollectError::Interpolation("rendered_too_long"))
        );
        assert_eq!((out.len(), out.capacity()), (MAX_RENDERED_BYTES, capacity));
    }

    #[test]
    fn literals_values_and_the_tail_are_all_bounded() {
        let long = "a".repeat(MAX_RENDERED_BYTES + 1);
        for template in [
            long.clone(),
            format!("x{{{{v}}}}{long}"),
            format!("{long}{{{{v}}}}"),
        ] {
            assert_eq!(
                interpolate(&template, |_| value("v"))
                    .as_deref()
                    .map(String::as_str),
                Err(&CollectError::Interpolation("rendered_too_long")),
                "{}",
                template.len()
            );
        }
        assert!(interpolate("{{v}}", |_| value(&long)).is_err());
    }

    #[test]
    fn a_value_with_a_line_break_or_control_never_survives_interpolation() {
        for hostile in ["a\nb", "a\rb", "a\u{1b}b", "a\0b", "a\u{202e}b"] {
            assert_eq!(
                interpolate("x {{v}}", |_| value(hostile))
                    .as_deref()
                    .map(String::as_str),
                Err(&CollectError::Interpolation("control_character")),
                "{hostile:?}"
            );
        }
        assert_eq!(
            interpolate("x {{v}} y", |_| value("ok"))
                .as_deref()
                .map(String::as_str),
            Ok("x ok y")
        );
    }
}

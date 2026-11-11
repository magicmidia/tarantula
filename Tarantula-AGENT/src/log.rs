//! Logs estruturados do AGENT: uma linha JSON por evento, em stderr (o gerenciador
//! de servico coleta). A API so aceita nome de evento estatico, chaves estaticas
//! e valores tipados; chamadores passam identificadores e codigos, nunca
//! conteudo de eventos, chaves, tokens ou o `Debug` de erros que carreguem dados.

use std::{
    io::Write,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::{Map, Value};

use crate::log_shipper::LogHub;

const MAX_STRING_CHARS: usize = 200;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

#[derive(Clone, Copy)]
pub enum Field<'a> {
    Str(&'a str),
    Num(u64),
    Bool(bool),
}

#[derive(Clone)]
pub struct Logger {
    sink: Sink,
    /// 04-T11: when present, every event is also SANITIZED to the vocabulary and staged for the ring
    /// that ships to the SERVER. The raw line above stays local (stderr).
    hub: Option<Arc<LogHub>>,
    /// The organization an event of this logger belongs to when it does not name one itself (the
    /// logger of a collection): a code of an organization is shipped only with its organization.
    organization: Option<Arc<str>>,
}

#[derive(Clone)]
enum Sink {
    Stderr,
    Memory(Arc<Mutex<Vec<u8>>>),
}

impl Logger {
    pub fn stderr() -> Self {
        Self {
            sink: Sink::Stderr,
            hub: None,
            organization: None,
        }
    }

    /// The same logger, also feeding the shipping ring (04-T11).
    pub fn with_hub(mut self, hub: Arc<LogHub>) -> Self {
        self.hub = Some(hub);
        self
    }

    /// The same logger for the work of ONE organization: its events carry that organization (an event
    /// that names one keeps its own), so the collectors, which know nothing of organizations, never ship
    /// an entry of an organization that does not say whose it is.
    pub fn scoped(&self, organization: &str) -> Self {
        Self {
            organization: Some(Arc::from(organization)),
            ..self.clone()
        }
    }

    pub fn hub(&self) -> Option<Arc<LogHub>> {
        self.hub.clone()
    }

    /// Logger em memoria para testes.
    pub fn memory() -> (Self, Arc<Mutex<Vec<u8>>>) {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                sink: Sink::Memory(Arc::clone(&buffer)),
                hub: None,
                organization: None,
            },
            buffer,
        )
    }

    pub fn log(&self, level: Level, event: &'static str, fields: &[(&'static str, Field<'_>)]) {
        let owner = self
            .organization
            .as_deref()
            .filter(|_| !fields.iter().any(|(key, _)| *key == "organization"));
        if let Some(hub) = &self.hub {
            match owner {
                Some(organization) => {
                    let mut all = fields.to_vec();
                    all.push(("organization", Field::Str(organization)));
                    hub.record(level, event, &all);
                }
                None => hub.record(level, event, fields),
            }
        }
        let mut record = Map::new();
        // Hora local so para correlacao humana; nao e prova de tempo (DEC-036).
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis() as u64);
        record.insert("ts_ms".into(), millis.into());
        record.insert("level".into(), level.as_str().into());
        record.insert("event".into(), event.into());
        if let Some(organization) = owner {
            record.insert("organization".into(), organization.into());
        }
        for (key, value) in fields {
            let value = match value {
                Field::Str(text) => {
                    Value::from(text.chars().take(MAX_STRING_CHARS).collect::<String>())
                }
                Field::Num(number) => Value::from(*number),
                Field::Bool(flag) => Value::from(*flag),
            };
            record.entry(*key).or_insert(value);
        }
        let Ok(mut line) = serde_json::to_vec(&Value::Object(record)) else {
            return;
        };
        line.push(b'\n');
        match &self.sink {
            Sink::Stderr => {
                let _ = std::io::stderr().lock().write_all(&line);
            }
            Sink::Memory(buffer) => {
                if let Ok(mut buffer) = buffer.lock() {
                    buffer.extend_from_slice(&line);
                }
            }
        }
    }

    pub fn info(&self, event: &'static str, fields: &[(&'static str, Field<'_>)]) {
        self.log(Level::Info, event, fields);
    }

    pub fn warn(&self, event: &'static str, fields: &[(&'static str, Field<'_>)]) {
        self.log(Level::Warn, event, fields);
    }

    pub fn error(&self, event: &'static str, fields: &[(&'static str, Field<'_>)]) {
        self.log(Level::Error, event, fields);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_event_is_one_json_line_with_typed_fields_and_bounded_strings() {
        let (logger, buffer) = Logger::memory();
        logger.warn(
            "sync_unavailable",
            &[
                ("organization", Field::Str("org-a")),
                ("pending", Field::Num(3)),
                ("retry", Field::Bool(true)),
                ("long", Field::Str(&"x\n\"y".repeat(500))),
            ],
        );
        let text = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
        assert_eq!(text.lines().count(), 1, "embedded newlines must be escaped");
        let record: Value = serde_json::from_str(text.trim_end()).unwrap();
        assert_eq!(record["level"], "warn");
        assert_eq!(record["event"], "sync_unavailable");
        assert_eq!(record["organization"], "org-a");
        assert_eq!(record["pending"], 3);
        assert_eq!(record["retry"], true);
        assert_eq!(
            record["long"].as_str().unwrap().chars().count(),
            MAX_STRING_CHARS
        );
        assert!(record["ts_ms"].as_u64().unwrap() > 0);
    }

    #[test]
    fn fields_cannot_override_the_reserved_keys() {
        let (logger, buffer) = Logger::memory();
        logger.info(
            "started",
            &[("event", Field::Str("spoofed")), ("level", Field::Str("x"))],
        );
        let text = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
        let record: Value = serde_json::from_str(text.trim_end()).unwrap();
        assert_eq!(record["event"], "started");
        assert_eq!(record["level"], "info");
    }
}

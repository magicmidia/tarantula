//! Medidas do gerador: latências por operação (percentis exatos sobre as amostras), contadores, erros por classe e uma
//! linha do tempo por segundo. Sem histograma aproximado: uma amostra é `(segundo, microssegundos)`.

use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Mutex,
        atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};

#[derive(Clone, Copy)]
pub enum Metric {
    /// TCP + TLS 1.3 mTLS + HTTP/2 até o canal pronto.
    Connect = 0,
    /// `stream_session` até receber `SessionAccepted`.
    Open = 1,
    /// Um evento enviado até o seu recibo durável.
    Event = 2,
    /// `JobPoll` até a oferta.
    Poll = 3,
    /// A sessão inteira (conexão, hello, eventos, poll), sem a espera de retenção.
    Session = 4,
    /// Um artefato (uma representação): pedido de ticket até o commit durável do envio.
    Upload = 5,
    /// Um job de coleta: `JobStart` até o `JobReply` do `JobFinish`.
    Job = 6,
}
const METRICS: [(Metric, &str); 7] = [
    (Metric::Connect, "connect"),
    (Metric::Open, "open"),
    (Metric::Event, "event_receipt"),
    (Metric::Poll, "job_poll"),
    (Metric::Session, "session"),
    (Metric::Upload, "artifact_upload"),
    (Metric::Job, "job_total"),
];

/// Colunas da linha do tempo.
#[derive(Clone, Copy)]
pub enum Col {
    SessionOk = 0,
    SessionErr = 1,
    EventOk = 2,
    EventErr = 3,
    EventsCreated = 4,
}

pub struct Stats {
    pub t0: Instant,
    samples: [Mutex<Vec<(u32, u32)>>; 7],
    errors: Mutex<BTreeMap<String, u64>>,
    timeline: Vec<[AtomicU32; 5]>,
    pub created: AtomicU64,
    pub confirmed: AtomicU64,
    pub bytes_sent: AtomicU64,
    pub sessions_ok: AtomicU64,
    pub sessions_err: AtomicU64,
    pub open_now: AtomicU64,
    pub open_peak: AtomicU64,
    pub jobs_ok: AtomicU64,
    pub jobs_err: AtomicU64,
    pub upload_bytes: AtomicU64,
}

impl Stats {
    pub fn new(max_secs: usize) -> Self {
        Self {
            t0: Instant::now(),
            samples: Default::default(),
            errors: Mutex::new(BTreeMap::new()),
            timeline: (0..max_secs.max(1)).map(|_| Default::default()).collect(),
            created: AtomicU64::new(0),
            confirmed: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            sessions_ok: AtomicU64::new(0),
            sessions_err: AtomicU64::new(0),
            open_now: AtomicU64::new(0),
            open_peak: AtomicU64::new(0),
            jobs_ok: AtomicU64::new(0),
            jobs_err: AtomicU64::new(0),
            upload_bytes: AtomicU64::new(0),
        }
    }

    pub fn secs(&self) -> u32 {
        u32::try_from(self.t0.elapsed().as_secs()).unwrap_or(u32::MAX)
    }

    pub fn tick(&self, col: Col, n: u32) {
        let t = (self.secs() as usize).min(self.timeline.len() - 1);
        self.timeline[t][col as usize].fetch_add(n, Relaxed);
    }

    pub fn record(&self, metric: Metric, started: Instant) {
        let micros = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
        if let Ok(mut v) = self.samples[metric as usize].lock() {
            v.push((self.secs(), micros));
        }
    }

    pub fn error(&self, class: &str) {
        if let Ok(mut m) = self.errors.lock() {
            *m.entry(class.to_owned()).or_default() += 1;
        }
    }

    pub fn open_delta(&self, up: bool) {
        if up {
            let now = self.open_now.fetch_add(1, Relaxed) + 1;
            self.open_peak.fetch_max(now, Relaxed);
        } else {
            self.open_now.fetch_sub(1, Relaxed);
        }
    }

    /// Percentis das amostras com `t >= from_secs` (aquecimento descartado), em milissegundos.
    fn summary(&self, metric: Metric, from_secs: u32) -> Value {
        let mut v: Vec<u32> = self.samples[metric as usize]
            .lock()
            .map(|s| {
                s.iter()
                    .filter(|(t, _)| *t >= from_secs)
                    .map(|(_, us)| *us)
                    .collect()
            })
            .unwrap_or_default();
        v.sort_unstable();
        let pick = |q: f64| -> Value {
            if v.is_empty() {
                return Value::Null;
            }
            let i = ((v.len() as f64 - 1.0) * q).round() as usize;
            json!(f64::from(v[i]) / 1000.0)
        };
        json!({"n": v.len(), "p50_ms": pick(0.50), "p95_ms": pick(0.95), "p99_ms": pick(0.99), "max_ms": pick(1.0)})
    }

    pub fn report(&self, from_secs: u32) -> Value {
        let mut latency = serde_json::Map::new();
        for (metric, name) in METRICS {
            latency.insert(name.to_owned(), self.summary(metric, from_secs));
        }
        let last = self.secs() as usize;
        let timeline: Vec<Value> = self.timeline[..=last.min(self.timeline.len() - 1)]
            .iter()
            .enumerate()
            .map(|(t, c)| {
                json!([
                    t,
                    c[0].load(Relaxed),
                    c[1].load(Relaxed),
                    c[2].load(Relaxed),
                    c[3].load(Relaxed),
                    c[4].load(Relaxed)
                ])
            })
            .collect();
        json!({
            "latency": latency,
            "errors": self.errors.lock().map(|m| m.clone()).unwrap_or_default(),
            "events_created": self.created.load(Relaxed),
            "events_confirmed": self.confirmed.load(Relaxed),
            "bytes_sent": self.bytes_sent.load(Relaxed),
            "sessions_ok": self.sessions_ok.load(Relaxed),
            "sessions_err": self.sessions_err.load(Relaxed),
            "open_peak": self.open_peak.load(Relaxed),
            "jobs_ok": self.jobs_ok.load(Relaxed),
            "jobs_err": self.jobs_err.load(Relaxed),
            "upload_bytes": self.upload_bytes.load(Relaxed),
            "timeline_columns": ["t", "sessions_ok", "sessions_err", "events_ok", "events_err", "events_created"],
            "timeline": timeline,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_are_exact_over_the_samples_after_the_warmup() {
        let s = Stats::new(10);
        {
            let mut v = s.samples[Metric::Event as usize].lock().unwrap();
            // 1..=100 ms, a partir do segundo 5; as amostras do aquecimento (t=0) valem 9999 ms e nao entram.
            v.extend((1..=100).map(|ms| (5, ms * 1000)));
            v.extend((0..10).map(|_| (0, 9_999_000)));
        }
        let r = s.summary(Metric::Event, 3);
        assert_eq!(r["n"], 100);
        assert_eq!(r["p50_ms"], 51.0);
        assert_eq!(r["p99_ms"], 99.0);
        assert_eq!(r["max_ms"], 100.0);
        assert!(s.summary(Metric::Poll, 0)["p50_ms"].is_null());
    }

    #[test]
    fn errors_are_counted_by_class() {
        let s = Stats::new(2);
        s.error("connect");
        s.error("connect");
        s.error("timeout");
        let r = s.report(0);
        assert_eq!(r["errors"]["connect"], 2);
        assert_eq!(r["errors"]["timeout"], 1);
    }
}

//! `tarantula-loadgen` (07-T8): frota virtual de AGENTs falando o protocolo REAL com o SERVER.
//!
//!   tarantula-loadgen enroll --tokens T.jsonl --out FROTA.jsonl --ca CA.pem [--count N] [--per-min 540] ...
//!   tarantula-loadgen run    --fleet FROTA.jsonl --ca CA.pem --out R.json [--count N] [--sync-secs 30] ...
//!
//! Ferramenta de LABORATORIO contra um SERVER descartavel em loopback; nunca contra rede ou ativo real. O orquestrador
//! (`tools/loadgen/run.py`) monta o ambiente e interpreta os resultados; este binario so gera carga e mede o lado do cliente.

mod agent;
mod collect;
mod enroll;
mod fleet;
mod stats;

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::watch;

fn args() -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    let mut it = std::env::args().skip(2);
    while let Some(key) = it.next() {
        let name = key
            .strip_prefix("--")
            .ok_or_else(|| format!("argumento inesperado: {key}"))?;
        map.insert(
            name.to_owned(),
            it.next().ok_or_else(|| format!("--{name} sem valor"))?,
        );
    }
    Ok(map)
}

fn get<T: std::str::FromStr>(
    m: &HashMap<String, String>,
    key: &str,
    default: T,
) -> Result<T, String> {
    match m.get(key) {
        None => Ok(default),
        Some(v) => v.parse().map_err(|_| format!("--{key}: valor invalido")),
    }
}

/// O gerador so fala com um SERVER descartavel de laboratorio: `https://` e hospedeiro de loopback, nada mais.
fn is_loopback_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?']).next().unwrap_or("");
    let host = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn path(m: &HashMap<String, String>, key: &str) -> Result<PathBuf, String> {
    m.get(key)
        .map(PathBuf::from)
        .ok_or_else(|| format!("--{key} e obrigatorio"))
}

fn secs(m: &HashMap<String, String>, key: &str, default: u64) -> Result<Duration, String> {
    Ok(Duration::from_secs(get(m, key, default)?))
}

fn opt_secs(m: &HashMap<String, String>, key: &str) -> Result<Option<Duration>, String> {
    m.get(key)
        .map(|v| {
            v.parse()
                .map(Duration::from_secs)
                .map_err(|_| format!("--{key}: valor invalido"))
        })
        .transpose()
}

#[tokio::main]
async fn main() {
    let command = std::env::args().nth(1).unwrap_or_default();
    let result = match command.as_str() {
        "enroll" => enroll_command().await,
        "run" => run_command().await,
        _ => Err("uso: tarantula-loadgen <enroll|run> --opcao valor ...".to_owned()),
    };
    if let Err(e) = result {
        eprintln!("erro: {e}");
        std::process::exit(2);
    }
}

async fn enroll_command() -> Result<(), String> {
    let m = args()?;
    let opts = enroll::Opts {
        tokens: path(&m, "tokens")?,
        out: path(&m, "out")?,
        addr: get(&m, "addr", "127.0.0.1:7444".parse().map_err(|_| "addr")?)?,
        ca: path(&m, "ca")?,
        server_name: get(&m, "server-name", "localhost".to_owned())?,
        per_min: get(&m, "per-min", 540)?,
        concurrency: get(&m, "concurrency", 32)?,
        start_index: get(&m, "start-index", 0)?,
    };
    let count = get(&m, "count", u64::MAX)?;
    enroll::run(opts, count).await
}

async fn run_command() -> Result<(), String> {
    let m = args()?;
    let fleet_all = fleet::read(&path(&m, "fleet")?)?;
    let offset: usize = get(&m, "offset", 0)?;
    let count: usize = get(&m, "count", fleet_all.len())?;
    let members: Vec<_> = fleet_all.into_iter().skip(offset).take(count).collect();
    if members.is_empty() {
        return Err("frota vazia (veja --fleet/--offset/--count)".into());
    }
    let sync = secs(&m, "sync-secs", 30)?;
    let server: String = get(&m, "server", "https://127.0.0.1:7443".to_owned())?;
    if !is_loopback_url(&server) {
        return Err("--server deve ser https:// em loopback (127.0.0.1, localhost ou [::1]): o gerador nunca fala com rede real".into());
    }
    let cfg = agent::Cfg {
        server,
        ca_pem: std::fs::read(path(&m, "ca")?).map_err(|e| format!("ca: {e}"))?,
        server_name: get(&m, "server-name", "localhost".to_owned())?,
        sync,
        ramp: secs(&m, "ramp-secs", sync.as_secs())?,
        duration: secs(&m, "duration-secs", 120)?,
        drain: secs(&m, "drain-secs", 0)?,
        status_interval: m
            .get("status-interval-secs")
            .map(|v| v.parse())
            .transpose()
            .map_err(|_| "--status-interval-secs")?,
        data_bytes: get(&m, "data-bytes", 0)?,
        data_every: get(&m, "data-every-secs", 0)?,
        minor: get(&m, "minor", 5)?,
        collect_bytes: get(&m, "collect-bytes", 0)?,
        hold: secs(&m, "hold-secs", 0)?,
        src_ips: get(&m, "src-ips", 64)?,
        offline_at: opt_secs(&m, "offline-at-secs")?,
        offline_for: secs(&m, "offline-for-secs", 0)?,
        offline_backlog: get(&m, "offline-backlog", 0)?,
        storm_at: opt_secs(&m, "storm-at-secs")?,
        sync_timeout: secs(&m, "sync-timeout-secs", 30)?,
        reuse_channel: get(&m, "reuse-channel", 0_u8)? != 0,
    };
    let out = path(&m, "out")?;
    let label = get(&m, "label", "run".to_owned())?;
    let total_secs = (cfg.ramp + cfg.duration + cfg.drain).as_secs() as usize + 120;
    let st = Arc::new(stats::Stats::new(total_secs));
    let cfg = Arc::new(cfg);
    let (storm_tx, storm_rx) = watch::channel(0_u32);
    let n = members.len() as u64;
    let start = Instant::now();
    // Alinha a linha do tempo do orquestrador (falhas injetadas) com a do gerador.
    println!(
        "START {}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis())
    );
    let mut tasks = tokio::task::JoinSet::new();
    for (rank, member) in members.into_iter().enumerate() {
        tasks.spawn(agent::run_agent(
            member,
            rank as u64,
            n,
            cfg.clone(),
            st.clone(),
            start,
            storm_rx.clone(),
        ));
    }
    if let Some(at) = cfg.storm_at {
        tokio::spawn(async move {
            tokio::time::sleep_until((start + at).into()).await;
            let _ = storm_tx.send(1);
            // O `Sender` precisa viver ate o fim para o `changed()` dos agentes nao acusar fechamento.
            std::future::pending::<()>().await;
        });
    } else {
        std::mem::forget(storm_tx);
    }
    // Progresso a cada 10 s no stderr (o orquestrador o repassa); nenhum segredo.
    let progress = {
        let st = st.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                eprintln!(
                    "t={}s sessoes ok={} erro={} eventos criados={} confirmados={} abertas agora={}",
                    st.secs(),
                    st.sessions_ok.load(std::sync::atomic::Ordering::Relaxed),
                    st.sessions_err.load(std::sync::atomic::Ordering::Relaxed),
                    st.created.load(std::sync::atomic::Ordering::Relaxed),
                    st.confirmed.load(std::sync::atomic::Ordering::Relaxed),
                    st.open_now.load(std::sync::atomic::Ordering::Relaxed),
                );
            }
        })
    };
    let (mut pending, mut dropped, mut finished) = (0_u64, 0_u64, 0_u64);
    while let Some(done) = tasks.join_next().await {
        if let Ok(Some(f)) = done {
            pending += f.pending as u64;
            dropped += f.dropped;
            finished += 1;
        }
    }
    progress.abort();
    let warmup = (cfg.ramp.as_secs() as u32).min(st.secs());
    let mut report = st.report(warmup);
    report["label"] = label.into();
    report["agents"] = n.into();
    report["agents_finished"] = finished.into();
    report["events_pending_at_end"] = pending.into();
    report["events_dropped_non_retryable"] = dropped.into();
    report["wall_secs"] = start.elapsed().as_secs_f64().into();
    report["warmup_secs"] = warmup.into();
    report["config"] = serde_json::json!({
        "sync_secs": cfg.sync.as_secs(), "ramp_secs": cfg.ramp.as_secs(), "duration_secs": cfg.duration.as_secs(),
        "drain_secs": cfg.drain.as_secs(), "status_interval_secs": cfg.status_interval, "data_bytes": cfg.data_bytes,
        "data_every_secs": cfg.data_every, "minor": cfg.minor, "hold_secs": cfg.hold.as_secs(), "src_ips": cfg.src_ips,
        "offline_at_secs": cfg.offline_at.map(|d| d.as_secs()), "offline_for_secs": cfg.offline_for.as_secs(),
        "offline_backlog": cfg.offline_backlog, "collect_bytes": cfg.collect_bytes, "storm_at_secs": cfg.storm_at.map(|d| d.as_secs()),
        "sync_timeout_secs": cfg.sync_timeout.as_secs(), "reuse_channel": cfg.reuse_channel,
    });
    std::fs::write(
        &out,
        serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("gravar {}: {e}", out.display()))?;
    println!(
        "{}",
        serde_json::json!({"out": out, "agents": n, "events_created": report["events_created"], "events_confirmed": report["events_confirmed"], "pending_at_end": pending})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::is_loopback_url;

    #[test]
    fn only_https_loopback_servers_are_accepted() {
        for ok in [
            "https://127.0.0.1:7443",
            "https://localhost:7443",
            "https://[::1]:7443",
            "https://localhost",
        ] {
            assert!(is_loopback_url(ok), "{ok}");
        }
        for bad in [
            "http://127.0.0.1:7443",
            "https://10.0.0.5:7443",
            "https://example.com",
            "https://127.0.0.1.evil.test:1",
            "https://localhost.evil.test",
            "127.0.0.1:7443",
            "https://user@10.0.0.5:1",
        ] {
            assert!(!is_loopback_url(bad), "{bad}");
        }
    }
}

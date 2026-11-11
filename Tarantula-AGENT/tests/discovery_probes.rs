//! 05-T3, as sondas: taxa e concorrencia (relogio virtual do `tokio`, rede espia), cancelamento, prazo, janela e
//! disco cheio (resultado parcial honesto), ICMP indisponivel, SNMP so em host vivo e v2c so com a marca, MAC sem
//! memoria entre execucoes, lotes dentro do teto e aceitos pelo parser do SERVER; e, em loopback sob a politica de
//! laboratorio, a entrada hostil (banner de 1 MiB sem fim de linha, inundacao de IAC, servidor mudo), o listener de
//! controle que nao recebe conexao de endereco excluido e o agente SNMP simulado.

mod collector_snmp_support;
mod discovery_support;

use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use collector_snmp_support::{FakeAgent, Security, V3Config, lab_mib};
use discovery_support::{
    IcmpMode, Kind, MemorySink, SpyNet, admitted, entry, request, run_plain, run_with,
};
use tarantula_agent::{
    collector::snmp::usm::{AuthProto, SecurityLevel},
    discovery::{
        Ended, Plan, SnmpCredential, SnmpFacts, SnmpSecret, SystemNet, run, ssh_banner_text,
    },
    discovery_scope::{ScopePolicy, WindowState, admit},
};
use tarantula_contracts::{
    discovery_batch::{parse_batch, parse_summary},
    discovery_result::{MAX_BATCH_BYTES, MAX_BATCH_HOSTS},
};
use tokio::{net::TcpListener, sync::Semaphore};
use zeroize::Zeroizing;

fn hosts(batches: &[(u64, Vec<u8>)]) -> Vec<tarantula_contracts::discovery_batch::Host> {
    batches
        .iter()
        .flat_map(|(_, payload)| parse_batch(payload).expect("the SERVER parses it").hosts)
        .collect()
}

// ---- taxa e concorrencia (relogio virtual) ----------------------------------------------------

/// O maior numero de inicios de host em qualquer janela de 1 s.
fn busiest_second(net: &SpyNet) -> usize {
    let mut starts: std::collections::BTreeMap<Ipv4Addr, tokio::time::Instant> =
        std::collections::BTreeMap::new();
    for call in net.calls() {
        let at = starts.entry(call.ip).or_insert(call.at);
        *at = (*at).min(call.at);
    }
    let mut times: Vec<_> = starts.values().copied().collect();
    times.sort_unstable();
    times
        .iter()
        .map(|first| {
            times
                .iter()
                .filter(|other| **other >= *first && **other < *first + Duration::from_secs(1))
                .count()
        })
        .max()
        .unwrap_or(0)
}

#[tokio::test(start_paused = true)]
async fn host_starts_never_exceed_the_rate_and_the_stricter_limit_prevails() {
    for (scope_rate, asked, expected) in [(50, 0, 50), (50, 10, 10), (10, 0, 10), (10, 50, 10)] {
        let net = Arc::new(SpyNet::new());
        let mut package = entry();
        package.rate_hosts_per_second = scope_rate;
        let mut ask = request(&["10.0.0.0/24"], &["tcp"], &[22]);
        ask.rate_hosts_per_second = asked;
        let (outcome, _) = run_plain(&net, admitted(&package, &ask)).await;
        assert_eq!(outcome.summary.probed, 255, "256 addresses, one excluded");
        let busiest = busiest_second(&net);
        assert!(
            busiest <= expected,
            "{scope_rate}/{asked}: {busiest} starts in a second, limit {expected}"
        );
        // Control: the limiter is not just idle, the run actually used the rate it was given.
        assert!(
            busiest + 1 >= expected,
            "{scope_rate}/{asked}: only {busiest}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn probes_in_flight_never_exceed_the_scope_the_agent_or_the_shared_semaphore() {
    // (scope concurrency, permits of the AGENT, the highest in flight that must be reached)
    for (scope, agent, expected) in [(64, 64, 64), (5, 64, 5), (64, 3, 3)] {
        let mut net = SpyNet::new();
        net.delay = Duration::from_secs(2);
        let net = Arc::new(net);
        let mut package = entry();
        package.concurrency = scope;
        package.rate_hosts_per_second = 50;
        let ask = request(&["10.0.0.0/25"], &["tcp"], &[22]);
        let (_, _) = run_with(
            &net,
            admitted(&package, &ask),
            Vec::new(),
            Semaphore::new(agent),
            std::future::pending(),
        )
        .await;
        assert_eq!(
            net.max_in_flight(),
            expected,
            "scope {scope}, agent {agent}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn cancelling_stops_new_addresses_keeps_what_was_learned_and_ends_cancelled() {
    let net = Arc::new(SpyNet::new());
    let mut package = entry();
    package.rate_hosts_per_second = 10;
    let ask = request(&["10.0.0.0/24"], &["tcp"], &[22]);
    let cancel = async {
        tokio::time::sleep(Duration::from_millis(2_450)).await;
    };
    let started = tokio::time::Instant::now();
    let (outcome, batches) = run_with(
        &net,
        admitted(&package, &ask),
        Vec::new(),
        Semaphore::new(64),
        cancel,
    )
    .await;
    assert_eq!(outcome.ended, Ended::Cancelled);
    assert_eq!(outcome.summary.stopped_reason, None);
    // About 25 addresses were started in 2.45 s at 10/s; none after the cancel (the call times prove it).
    let limit = started + Duration::from_millis(2_450);
    assert!(
        net.calls().iter().all(|call| call.at <= limit),
        "a probe began after the cancel"
    );
    let probed = outcome.summary.probed;
    assert!((20..=30).contains(&probed), "{probed}");
    // The partial result is delivered: every host learned before the cancel is in a batch.
    assert_eq!(hosts(&batches).len() as u32, outcome.summary.alive);
    assert_eq!(outcome.summary.alive, probed);
    // Control: without the cancel the whole range is probed.
    let net = Arc::new(SpyNet::new());
    let (outcome, _) = run_plain(&net, admitted(&package, &ask)).await;
    assert_eq!(outcome.ended, Ended::Finished);
    assert_eq!(outcome.summary.probed, 255);
}

#[tokio::test(start_paused = true)]
async fn after_a_cancel_the_attempts_of_hosts_already_started_are_denied_too() {
    // Each attempt takes a second. The hosts start in the first instants, the cancel comes at half a second, and the
    // TCP attempts that would follow the ICMP echo of each host must be denied by the gate, not just not-enumerated.
    let mut spy = SpyNet::new();
    spy.delay = Duration::from_secs(1);
    let net = Arc::new(spy);
    let mut package = entry();
    package.rate_hosts_per_second = 50;
    let ask = request(&["10.0.0.0/29"], &["icmp", "tcp"], &[22]);
    let cancel = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let (outcome, _) = run_with(
        &net,
        admitted(&package, &ask),
        Vec::new(),
        Semaphore::new(64),
        cancel,
    )
    .await;
    assert_eq!(outcome.ended, Ended::Cancelled);
    let icmp = net
        .calls()
        .iter()
        .filter(|call| call.kind == Kind::Icmp)
        .count();
    let tcp = net
        .calls()
        .iter()
        .filter(|call| matches!(call.kind, Kind::Tcp(_)))
        .count();
    assert!(icmp >= 1, "control: hosts had started");
    assert_eq!(tcp, 0, "an attempt began after the cancel");
    // Control: without the cancel the same hosts do reach their TCP attempt.
    let net = Arc::new({
        let mut spy = SpyNet::new();
        spy.delay = Duration::from_secs(1);
        spy
    });
    run_plain(&net, admitted(&package, &ask)).await;
    assert!(
        net.calls()
            .iter()
            .any(|call| matches!(call.kind, Kind::Tcp(_)))
    );
}

#[tokio::test(start_paused = true)]
async fn an_attempt_that_waited_for_a_permit_is_asked_again_by_the_gate() {
    // One permit for the whole AGENT and one second per attempt: the hosts queue for it. The cancel comes at half a
    // second; when the permit is released the queued attempts must find the gate closed, not run on a stale decision.
    let mut spy = SpyNet::new();
    spy.delay = Duration::from_secs(1);
    let net = Arc::new(spy);
    let mut package = entry();
    package.rate_hosts_per_second = 50;
    let ask = request(&["10.0.0.0/29"], &["tcp"], &[22]);
    let started = tokio::time::Instant::now();
    let cancel = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let (outcome, _) = run_with(
        &net,
        admitted(&package, &ask),
        Vec::new(),
        Semaphore::new(1),
        cancel,
    )
    .await;
    assert_eq!(outcome.ended, Ended::Cancelled);
    let calls = net.calls();
    assert!(!calls.is_empty(), "control: the first attempt did run");
    assert!(
        calls
            .iter()
            .all(|call| call.at <= started + Duration::from_millis(500)),
        "an attempt that waited for the permit ran after the cancel: {calls:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn the_deadline_the_window_and_a_full_disk_stop_early_with_their_own_reason() {
    let ask = request(&["10.0.0.0/24"], &["tcp"], &[22]);
    let mut package = entry();
    package.rate_hosts_per_second = 10;

    // Deadline.
    let net = Arc::new(SpyNet::new());
    let mut admission = admitted(&package, &ask);
    admission.deadline = Duration::from_secs(3);
    let (outcome, _) = run_plain(&net, admission).await;
    assert_eq!(outcome.summary.stopped_reason.as_deref(), Some("deadline"));
    assert!(outcome.summary.probed >= 20 && outcome.summary.probed < 255);

    // Window: open for two ticks, then closed (or no longer provable).
    for closed in [WindowState::Closed, WindowState::Unproven] {
        let net = Arc::new(SpyNet::new());
        let ticks = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&ticks);
        let (sink, _) = MemorySink::new();
        let outcome = run(
            Arc::clone(&net),
            Arc::new(Semaphore::new(64)),
            Plan {
                admission: admitted(&package, &ask),
                credentials: Vec::new(),
                window: Some(Box::new(move || {
                    if counter.fetch_add(1, Ordering::SeqCst) < 2 {
                        WindowState::Open
                    } else {
                        closed
                    }
                })),
            },
            sink,
            std::future::pending(),
            std::future::pending(),
        )
        .await;
        assert_eq!(
            outcome.summary.stopped_reason.as_deref(),
            Some("window_closed"),
            "{closed:?}"
        );
        assert!(outcome.summary.probed > 0 && outcome.summary.probed < 255);
    }

    // A full disk: the first batch cannot be kept, the run stops honestly partial (never silently complete).
    let net = Arc::new(SpyNet::new());
    package.rate_hosts_per_second = 50;
    let wide = request(&["10.0.0.0/24"], &["tcp"], &[22]);
    let (mut sink, kept) = MemorySink::new();
    sink.fail_from = Some(1);
    let outcome = run(
        Arc::clone(&net),
        Arc::new(Semaphore::new(64)),
        Plan {
            admission: admitted(&package, &wide),
            credentials: Vec::new(),
            window: None,
        },
        sink,
        std::future::pending(),
        std::future::pending(),
    )
    .await;
    assert_eq!(
        outcome.summary.stopped_reason.as_deref(),
        Some("agent_limit")
    );
    assert!(kept.lock().unwrap().is_empty());
    assert!(
        outcome.summary.probed < 255,
        "the run stopped when it could not keep what it learned"
    );
}

// ---- vivacidade, SNMP, MAC --------------------------------------------------------------------

#[tokio::test]
async fn liveness_by_icmp_by_tcp_by_reset_and_the_icmp_that_is_not_available() {
    let ask = request(&["10.0.0.0/29"], &["icmp", "tcp"], &[22]);
    // ICMP answers: via icmp; the open port is evidence too.
    let net = Arc::new(SpyNet::new());
    let (outcome, batches) = run_plain(&net, admitted(&entry(), &ask)).await;
    let found = hosts(&batches);
    assert_eq!(outcome.summary.alive, 8);
    assert!(
        found
            .iter()
            .all(|host| host.via == "icmp" && host.ports == [22])
    );
    assert!(!outcome.summary.icmp_unavailable);

    // ICMP unavailable (no ping socket / no permission): TCP carries the run and the summary SAYS so.
    let mut unavailable = SpyNet::new();
    unavailable.icmp = IcmpMode::Unavailable;
    let net = Arc::new(unavailable);
    let (outcome, batches) = run_plain(&net, admitted(&entry(), &ask)).await;
    assert!(outcome.summary.icmp_unavailable);
    assert_eq!(outcome.summary.alive, 8);
    assert!(hosts(&batches).iter().all(|host| host.via == "tcp"));

    // A reset (closed port) is a live host; silence on everything is not, and nothing is invented.
    let mut reset = SpyNet::new();
    reset.icmp = IcmpMode::Silent;
    reset.open_ports = Vec::new();
    reset.alive = Box::new(|ip| ip.octets()[3] % 2 == 0);
    let net = Arc::new(reset);
    let (outcome, batches) = run_plain(&net, admitted(&entry(), &ask)).await;
    assert_eq!(outcome.summary.probed, 8);
    assert_eq!(outcome.summary.alive, 4);
    assert!(
        hosts(&batches)
            .iter()
            .all(|host| host.ports.is_empty() && host.via == "tcp")
    );
}

fn v2c(id: &str) -> SnmpCredential {
    SnmpCredential {
        id: id.into(),
        secret: SnmpSecret::V2c(Zeroizing::new("comunidade".into())),
    }
}

fn facts() -> SnmpFacts {
    SnmpFacts {
        sys_object_id: Some("1.3.6.1.4.1.9.1.2290".into()),
        sys_name: Some("SW-1".into()),
        ..Default::default()
    }
}

#[tokio::test]
async fn snmp_runs_only_on_a_live_host_one_attempt_per_credential_and_v2c_only_with_the_mark() {
    let ask = request(&["10.0.0.0/30"], &["icmp", "snmp"], &[]);
    // 1. Only the live hosts are asked (the dead ones never see a community).
    let mut spy = SpyNet::new();
    spy.alive = Box::new(|ip| ip.octets()[3] < 2);
    spy.snmp = Box::new(|_, _| Ok(facts()));
    let net = Arc::new(spy);
    let mut package = entry();
    package.allow_snmp_v2c = true;
    let (_, batches) = run_with(
        &net,
        admitted(&package, &ask),
        vec![v2c("c-1")],
        Semaphore::new(64),
        std::future::pending(),
    )
    .await;
    let asked: Vec<Ipv4Addr> = net
        .calls()
        .iter()
        .filter(|c| matches!(c.kind, Kind::Snmp(_)))
        .map(|c| c.ip)
        .collect();
    assert_eq!(asked.len(), 2, "only the two live hosts: {asked:?}");
    assert!(asked.iter().all(|ip| ip.octets()[3] < 2));
    assert!(hosts(&batches).iter().all(|host| {
        host.snmp
            .as_ref()
            .is_some_and(|snmp| snmp.version == "v2c" && snmp.credential_id == "c-1")
    }));

    // 2. v2c without the mark of the scope: the credential is not even tried (control: the same with the mark).
    let mut spy = SpyNet::new();
    spy.snmp = Box::new(|_, _| Ok(facts()));
    let net = Arc::new(spy);
    package.allow_snmp_v2c = false;
    run_with(
        &net,
        admitted(&package, &ask),
        vec![v2c("c-1")],
        Semaphore::new(64),
        std::future::pending(),
    )
    .await;
    assert!(
        !net.calls().iter().any(|c| matches!(c.kind, Kind::Snmp(_))),
        "v2c without the mark sends nothing"
    );

    // 3. Credentials in order, ONE attempt each, stop at the first that answers.
    let mut spy = SpyNet::new();
    spy.snmp = Box::new(|credential, _| {
        if credential.id == "c-2" {
            Ok(facts())
        } else {
            Err("snmp_failed")
        }
    });
    let net = Arc::new(spy);
    package.allow_snmp_v2c = true;
    let one = request(&["10.0.0.1/32"], &["icmp", "snmp"], &[]);
    let (_, batches) = run_with(
        &net,
        admitted(&package, &one),
        vec![v2c("c-1"), v2c("c-2"), v2c("c-3")],
        Semaphore::new(64),
        std::future::pending(),
    )
    .await;
    let tried: Vec<String> = net
        .calls()
        .iter()
        .filter_map(|c| match &c.kind {
            Kind::Snmp(id) => Some(id.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        tried,
        ["c-1", "c-2"],
        "c-3 is never tried and c-1 only once"
    );
    assert_eq!(
        hosts(&batches)[0].snmp.as_ref().unwrap().credential_id,
        "c-2"
    );
    // All fail: every credential exactly once, and the host is still reported (live, without SNMP).
    let net = Arc::new(SpyNet::new());
    let (_, batches) = run_with(
        &net,
        admitted(&package, &one),
        vec![v2c("c-1"), v2c("c-2")],
        Semaphore::new(64),
        std::future::pending(),
    )
    .await;
    assert_eq!(
        net.calls()
            .iter()
            .filter(|c| matches!(c.kind, Kind::Snmp(_)))
            .count(),
        2
    );
    assert!(hosts(&batches)[0].snmp.is_none());
}

#[tokio::test]
async fn the_mac_is_asked_only_for_live_hosts_of_the_run_and_nothing_is_remembered_between_runs() {
    let ask = request(&["10.0.0.0/30"], &["icmp"], &[]);
    let mut spy = SpyNet::new();
    spy.alive = Box::new(|ip| ip.octets()[3] != 2);
    spy.mac = Some([0xaa, 0xbb, 0xcc, 0, 0, 1]);
    let first = Arc::new(spy);
    let (_, batches) = run_plain(&first, admitted(&entry(), &ask)).await;
    let asked: Vec<Ipv4Addr> = first
        .calls()
        .iter()
        .filter(|c| c.kind == Kind::Mac)
        .map(|c| c.ip)
        .collect();
    assert_eq!(
        asked.len(),
        3,
        "the dead host never has its MAC read: {asked:?}"
    );
    let found = hosts(&batches);
    assert!(
        found
            .iter()
            .all(|h| h.mac.as_deref() == Some("aa:bb:cc:00:00:01")
                && h.mac_source.as_deref() == Some("os_neighbor_cache"))
    );
    // A later run (another organization of the same AGENT, the same range): the OS knows nothing now, and nothing
    // of the first run comes back.
    let second = Arc::new(SpyNet::new());
    let (_, batches) = run_plain(&second, admitted(&entry(), &ask)).await;
    assert!(
        hosts(&batches)
            .iter()
            .all(|h| h.mac.is_none() && h.mac_source.is_none())
    );
}

// ---- lotes ------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn batches_stay_inside_the_ceilings_and_every_one_is_accepted_by_the_parser_of_the_server() {
    // 450 live hosts: 200 + 200 + 50, in order, seq 1..3.
    let mut package = entry();
    package.allow = vec!["10.0.0.0/22".into()];
    package.exclude.clear();
    package.max_hosts = 1_024;
    package.rate_hosts_per_second = 50;
    let ask = request(&["10.0.0.0/23"], &["icmp"], &[]);
    // (512 addresses: only the first 450 are alive)
    let mut spy = SpyNet::new();
    spy.alive = Box::new(|ip| u32::from(ip) - u32::from(Ipv4Addr::new(10, 0, 0, 0)) < 450);
    let net = Arc::new(spy);
    let (outcome, batches) = run_plain(&net, admitted(&package, &ask)).await;
    assert_eq!(outcome.summary.alive, 450);
    let sizes: Vec<usize> = batches
        .iter()
        .map(|(_, payload)| parse_batch(payload).unwrap().hosts.len())
        .collect();
    assert_eq!(sizes, [MAX_BATCH_HOSTS, MAX_BATCH_HOSTS, 50]);
    assert_eq!(
        batches.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
        [1, 2, 3]
    );
    // The summary the AGENT closes with is the one the SERVER parses.
    let report = tarantula_agent::discovery::summary_report(&outcome.summary);
    assert_eq!(parse_summary(&report).unwrap().alive, 450);

    // Hosts with a banner and SNMP text at the ceilings: the batch closes by BYTES before the ceiling.
    let mut fat = SpyNet::new();
    fat.open_ports = vec![22];
    fat.banner = Some(format!("SSH-2.0-{}\n", "x".repeat(240)).into_bytes());
    fat.snmp = Box::new(|_, _| {
        Ok(SnmpFacts {
            sys_descr: Some("d".repeat(500)),
            sys_name: Some("n".repeat(120)),
            serial: Some("s".repeat(60)),
            chassis_id: Some("c".repeat(60)),
            sys_object_id: Some("1.3.6.1.4.1.9.1.2290".into()),
        })
    });
    let net = Arc::new(fat);
    let mut with_snmp = package.clone();
    with_snmp.allow_snmp_v2c = true;
    let ask = request(
        &["10.0.0.0/24"],
        &["icmp", "tcp", "ssh_banner", "snmp"],
        &[22],
    );
    let (outcome, batches) = run_with(
        &net,
        admitted(&with_snmp, &ask),
        vec![v2c("c-1")],
        Semaphore::new(64),
        std::future::pending(),
    )
    .await;
    assert_eq!(outcome.summary.alive, 256);
    assert!(
        batches.len() > 1,
        "the bytes, not the count, closed the batches"
    );
    for (_, payload) in &batches {
        assert!(payload.len() <= MAX_BATCH_BYTES, "{}", payload.len());
        parse_batch(payload).expect("accepted by the SERVER's parser");
    }
    assert_eq!(hosts(&batches).len(), 256);
}

// ---- loopback: entrada hostil, listener de controle, SNMP simulado ----------------------------

/// Escopo de laboratorio em loopback (a politica de producao nega 127/8).
fn lab(
    targets: &[&str],
    protocols: &[&str],
    ports: &[u32],
) -> tarantula_agent::discovery_scope::Admission {
    let mut package = entry();
    package.allow = vec!["127.0.0.0/24".into()];
    package.exclude.clear();
    package.tcp_ports = ports.to_vec();
    package.protocols = protocols.iter().map(|p| (*p).to_owned()).collect();
    package.allow_snmp_v2c = true;
    admit(
        Some(&package),
        &request(targets, protocols, ports),
        &ScopePolicy::lab_loopback(),
    )
    .expect("lab scope")
}

/// A port of 127.0.0.1 that accepts (and drops) connections for the rest of the test.
async fn open_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { while listener.accept().await.is_ok() {} });
    port
}

async fn serve_once(payload: Vec<u8>, then_silence: bool) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.write_all(&payload).await;
            if then_silence {
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    });
    (port, handle)
}

#[tokio::test]
async fn hostile_banners_are_read_with_a_ceiling_and_never_panic() {
    // The ports are the real ones the engine reads banners on (22 and 23): the listener is bound on a free port
    // and the scope names it, so the engine's port->banner rule is exercised through `connect` directly.
    for (name, payload, then_silence) in [
        ("1 MiB without a newline", vec![b'A'; 1 << 20], true),
        ("a flood of IAC", vec![255_u8; 4096], true),
        (
            "binary noise",
            (0..4096_u32).map(|n| (n * 97 % 251) as u8).collect(),
            true,
        ),
        ("a server that says nothing", Vec::new(), true),
    ] {
        let (port, server) = serve_once(payload, then_silence).await;
        let admission = lab(
            &["127.0.0.1/32"],
            &["tcp", "ssh_banner"],
            &[u32::from(port)],
        );
        let target = admission
            .scope
            .permit("127.0.0.1".parse().unwrap())
            .unwrap();
        let started = std::time::Instant::now();
        let reply = tarantula_agent::discovery::connect(
            &target,
            port,
            Duration::from_secs(2),
            tarantula_agent::discovery::Banner::Ssh,
        )
        .await;
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "{name}: bounded in time"
        );
        match reply {
            tarantula_agent::discovery::TcpReply::Open { banner, .. } => {
                let text = banner.as_deref().and_then(ssh_banner_text);
                assert!(text.as_deref().is_none_or(|t| t.len() <= 255), "{name}");
                assert!(
                    banner.as_ref().is_none_or(|b| b.len() <= 256),
                    "{name}: at most the ceiling was read"
                );
            }
            other => panic!("{name}: {other:?}"),
        }
        server.abort();
    }
}

#[tokio::test]
async fn a_listener_of_control_sees_the_live_address_and_never_the_excluded_one() {
    let allowed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = allowed.local_addr().unwrap().port();
    let Ok(excluded) = TcpListener::bind(("127.0.0.2", port)).await else {
        eprintln!("NAO executado: 127.0.0.2 indisponivel neste sistema");
        return;
    };
    let (seen_allowed, seen_excluded) =
        (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    for (listener, counter) in [
        (allowed, Arc::clone(&seen_allowed)),
        (excluded, Arc::clone(&seen_excluded)),
    ] {
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
    }
    let mut package = entry();
    package.allow = vec!["127.0.0.0/24".into()];
    package.exclude = vec!["127.0.0.2/32".into()];
    package.tcp_ports = vec![u32::from(port)];
    package.protocols = vec!["tcp".into()];
    let ask = request(&["127.0.0.0/30"], &["tcp"], &[u32::from(port)]);
    let admission = admit(Some(&package), &ask, &ScopePolicy::lab_loopback()).unwrap();
    let (sink, batches) = MemorySink::new();
    let outcome = run(
        Arc::new(SystemNet::new()),
        Arc::new(Semaphore::new(64)),
        Plan {
            admission,
            credentials: Vec::new(),
            window: None,
        },
        sink,
        std::future::pending(),
        std::future::pending(),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        seen_excluded.load(Ordering::SeqCst),
        0,
        "the excluded address got a connection"
    );
    assert!(
        seen_allowed.load(Ordering::SeqCst) >= 1,
        "control: the permitted address was probed"
    );
    let found = hosts(&batches.lock().unwrap());
    assert!(
        found
            .iter()
            .any(|h| h.ip == "127.0.0.1" && h.ports == [port as u32])
    );
    assert!(found.iter().all(|h| h.ip != "127.0.0.2"));
    assert_eq!(outcome.summary.stopped_reason, None);
}

#[tokio::test]
async fn the_simulated_snmp_agent_answers_a_live_host_and_receives_nothing_without_the_mark_or_a_live_host()
 {
    let agent = FakeAgent::start(Security::V2c("comunidade-lab".into()), lab_mib()).await;
    let snmp_port = agent.addr.port();
    // An open TCP port makes 127.0.0.1 live. (A RESET would too, but Windows retries a connect to a closed
    // loopback port for about two seconds, so a closed port is a poor control on this system.)
    let closed = open_port().await;
    let community = || SnmpCredential {
        id: "c-1".into(),
        secret: SnmpSecret::V2c(Zeroizing::new("comunidade-lab".into())),
    };
    let run_it = |admission, allow_v2c_net: u16| async move {
        let (sink, batches) = MemorySink::new();
        let outcome = run(
            Arc::new(SystemNet::with_snmp_port(allow_v2c_net)),
            Arc::new(Semaphore::new(64)),
            Plan {
                admission,
                credentials: vec![community()],
                window: None,
            },
            sink,
            std::future::pending(),
            std::future::pending(),
        )
        .await;
        let kept = batches.lock().unwrap().clone();
        (outcome, kept)
    };
    // With the mark: the facts come back.
    let (outcome, batches) = run_it(
        lab(&["127.0.0.1/32"], &["tcp", "snmp"], &[u32::from(closed)]),
        snmp_port,
    )
    .await;
    assert_eq!(outcome.summary.alive, 1);
    let snmp = hosts(&batches)[0].snmp.clone().expect("snmp facts");
    assert_eq!(
        (snmp.version.as_str(), snmp.sys_name.as_deref()),
        ("v2c", Some("SIM-IOS-01"))
    );
    assert_eq!(snmp.sys_object_id.as_deref(), Some("1.3.6.1.4.1.9.1.2290"));
    let received = agent.knobs.requests.load(Ordering::SeqCst);
    assert_eq!(received, 1, "one attempt");
    // Without the mark of the scope: not a datagram reaches the agent.
    let mut package = entry();
    package.allow = vec!["127.0.0.0/24".into()];
    package.exclude.clear();
    package.tcp_ports = vec![u32::from(closed)];
    package.protocols = vec!["tcp".into(), "snmp".into()];
    package.allow_snmp_v2c = false;
    let admission = admit(
        Some(&package),
        &request(&["127.0.0.1/32"], &["tcp", "snmp"], &[u32::from(closed)]),
        &ScopePolicy::lab_loopback(),
    )
    .unwrap();
    let (outcome, batches) = run_it(admission, snmp_port).await;
    assert_eq!(outcome.summary.alive, 1);
    assert!(hosts(&batches)[0].snmp.is_none());
    assert_eq!(
        agent.knobs.requests.load(Ordering::SeqCst),
        received,
        "v2c without the mark sends nothing"
    );
}

#[tokio::test]
async fn snmp_v3_auth_priv_sha256_is_read_from_a_live_host() {
    let config = V3Config {
        user: "tester".into(),
        proto: AuthProto::Sha256,
        auth_pw: "senha-auth-0123".into(),
        priv_pw: "senha-priv-4567".into(),
        level: SecurityLevel::AuthPriv,
    };
    let agent = FakeAgent::start(Security::V3(config), lab_mib()).await;
    let closed = open_port().await;
    let credential = || SnmpCredential {
        id: "c-v3".into(),
        secret: SnmpSecret::V3 {
            user: "tester".into(),
            auth: Some(Zeroizing::new("senha-auth-0123".into())),
            privacy: Some(Zeroizing::new("senha-priv-4567".into())),
        },
    };
    // A live host (reset): the v3 session reads it.
    let (sink, batches) = MemorySink::new();
    let outcome = run(
        Arc::new(SystemNet::with_snmp_port(agent.addr.port())),
        Arc::new(Semaphore::new(64)),
        Plan {
            admission: lab(&["127.0.0.1/32"], &["tcp", "snmp"], &[u32::from(closed)]),
            credentials: vec![credential()],
            window: None,
        },
        sink,
        std::future::pending(),
        std::future::pending(),
    )
    .await;
    assert_eq!(outcome.summary.alive, 1);
    let snmp = hosts(&batches.lock().unwrap())[0]
        .snmp
        .clone()
        .expect("v3 facts");
    assert_eq!(
        (snmp.version.as_str(), snmp.sys_name.as_deref()),
        ("v3", Some("SIM-IOS-01"))
    );
}

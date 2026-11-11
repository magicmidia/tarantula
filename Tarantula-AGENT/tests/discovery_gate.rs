//! 05-T3, o portao de escopo (A3-1, A3-2, A3-3, A3-9): o pedido do SERVER e uma PROPOSTA que o AGENT cruza com o
//! escopo do pacote ASSINADO; um alvo fora do escopo recusa o job inteiro sem abrir socket (a rede ESPIA conta cada
//! tentativa), a lista de negacao e as exclusoes sao absolutas mesmo com um pacote forjado, e a revisao do pacote
//! decide entre executar, recusar e `scope_changed`. Cada recusa tem o controle positivo no mesmo cenario.

mod discovery_support;

use std::sync::Arc;

use discovery_support::{SpyNet, admitted, entry, request, run_plain, seen};
use tarantula_agent::discovery_scope::{Refusal, ScopePolicy, admit};

#[tokio::test]
async fn one_target_outside_the_scope_refuses_the_whole_job_with_zero_attempts_and_the_same_request_inside_runs()
 {
    let net = Arc::new(SpyNet::new());
    // Forged: the first target is inside, the second is not. Nothing is trimmed, nothing is probed.
    let forged = request(&["10.0.0.0/30", "10.0.1.0/30"], &["tcp"], &[22]);
    assert_eq!(
        admit(Some(&entry()), &forged, &ScopePolicy::production()).err(),
        Some(Refusal::OutOfScope)
    );
    assert_eq!(net.count(), 0, "a refused job opens no socket");
    // Control: the same request without the target outside is admitted and DOES probe (the spy is wired).
    let allowed = request(&["10.0.0.0/30"], &["tcp"], &[22]);
    let (outcome, _) = run_plain(&net, admitted(&entry(), &allowed)).await;
    assert!(net.count() > 0);
    assert_eq!(outcome.summary.probed, 4);
}

#[tokio::test]
async fn a_forged_package_cannot_make_the_deny_list_or_a_public_range_probeable() {
    // The package is SIGNED by the SERVER, but the AGENT does not trust what it should never contain.
    for allow in [
        "127.0.0.0/8",
        "127.0.0.1/32",
        "169.254.0.0/16",
        "169.254.169.254/32",
        "100.100.100.0/24",
        "100.64.0.0/10",
        "224.0.0.0/4",
        "0.0.0.0/8",
        "240.0.0.0/4",
        "8.8.8.0/24",
        "0.0.0.0/0",
    ] {
        let mut package = entry();
        package.allow = vec![allow.into()];
        package.exclude.clear();
        let ask = request(&[allow], &["tcp"], &[22]);
        assert_eq!(
            admit(Some(&package), &ask, &ScopePolicy::production()).err(),
            Some(Refusal::OutOfScope),
            "{allow}"
        );
    }
    // Control: a private range that does not touch the list is admitted with the same shape.
    let mut package = entry();
    package.allow = vec!["100.100.101.0/24".into()];
    package.exclude.clear();
    assert!(
        admit(
            Some(&package),
            &request(&["100.100.101.0/24"], &["tcp"], &[22]),
            &ScopePolicy::production()
        )
        .is_ok()
    );
}

#[tokio::test]
async fn exclusions_are_never_probed_and_without_them_the_address_is() {
    let net = Arc::new(SpyNet::new());
    let ask = request(&["10.0.0.8/30"], &["icmp", "tcp"], &[22, 80]);
    let (outcome, _) = run_plain(&net, admitted(&entry(), &ask)).await;
    assert_eq!(seen(&net), ["10.0.0.8", "10.0.0.10", "10.0.0.11"]);
    assert!(
        !seen(&net).contains(&"10.0.0.9".to_owned()),
        "the excluded address is never probed"
    );
    assert_eq!(outcome.summary.probed, 3);

    // Control: the same target on a scope WITHOUT the exclusion probes the address.
    let net = Arc::new(SpyNet::new());
    let mut open = entry();
    open.exclude.clear();
    let (_, _) = run_plain(&net, admitted(&open, &ask)).await;
    assert!(seen(&net).contains(&"10.0.0.9".to_owned()));
}

#[tokio::test]
async fn a_stopped_run_probes_no_new_address_and_an_unstopped_one_does() {
    let ask = request(&["10.0.0.0/29"], &["tcp"], &[22]);
    let net = Arc::new(SpyNet::new());
    let admission = admitted(&entry(), &ask);
    // The run was cancelled (or its window closed) before the first address: the gate itself denies.
    admission.scope.stop();
    let (outcome, batches) = run_plain(&net, admission).await;
    assert_eq!(net.count(), 0);
    assert_eq!(outcome.summary.probed, 0);
    assert!(batches.is_empty());
    // Control.
    let net = Arc::new(SpyNet::new());
    run_plain(&net, admitted(&entry(), &ask)).await;
    assert!(net.count() >= 8);
}

#[tokio::test]
async fn the_revision_of_the_package_decides_and_two_refusals_open_nothing() {
    let net = Arc::new(SpyNet::new());
    let ask = request(&["10.0.0.0/30"], &["tcp"], &[22]);
    for (held, expected) in [
        (2, Some(Refusal::PackageOlder)),
        (4, Some(Refusal::ScopeChanged)),
        (3, None),
    ] {
        let mut package = entry();
        package.revision = held;
        match admit(Some(&package), &ask, &ScopePolicy::production()) {
            Err(refusal) => {
                assert_eq!(Some(refusal), expected, "held {held}");
                assert_eq!(net.count(), 0, "refused at revision {held}: no socket");
            }
            Ok(admission) => {
                assert_eq!(expected, None, "held {held}");
                run_plain(&net, admission).await;
                assert!(net.count() > 0, "the equal revision executes");
            }
        }
    }
}

#[tokio::test]
async fn the_same_range_in_two_organizations_never_shares_a_gate_or_a_stop() {
    // Two organizations of one shared AGENT hold the SAME range in their own packages: the gates are separate
    // values, and stopping one run never stops the other.
    let ask = request(&["10.0.0.0/30"], &["tcp"], &[22]);
    let first = admitted(&entry(), &ask);
    let second = admitted(&entry(), &ask);
    first.scope.stop();
    let (a, b) = (Arc::new(SpyNet::new()), Arc::new(SpyNet::new()));
    run_plain(&a, first).await;
    run_plain(&b, second).await;
    assert_eq!(a.count(), 0);
    assert!(b.count() > 0);
}

//! Dispatcher do SCM: roda o corpo do servico e traduz Stop/Shutdown em UM sinal de parada que o
//! corpo trata pelo mesmo caminho do Ctrl+C/SIGTERM. O corpo recebe o canal de parada e os
//! argumentos de partida (`sc start nome <args>`) e devolve o codigo de saida do processo.

use std::{
    ffi::OsString,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    thread,
    time::Duration,
};

use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};

use crate::{Error, logging};

pub type Body = Box<dyn FnOnce(Receiver<()>, Vec<OsString>) -> u32 + Send>;

static PENDING: Mutex<Option<(String, Body)>> = Mutex::new(None);

/// Bloqueia ate o servico parar. Chamar so quando o processo foi iniciado pelo SCM; fora dele o
/// SCM recusa (erro 1063) e nada do corpo executa.
pub fn run(
    name: &str,
    body: impl FnOnce(Receiver<()>, Vec<OsString>) -> u32 + Send + 'static,
) -> Result<(), Error> {
    *PENDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((name.to_owned(), Box::new(body)));
    service_dispatcher::start(name, ffi_service_main)?;
    Ok(())
}

define_windows_service!(ffi_service_main, service_main);

fn status(
    state: ServiceState,
    accept: ServiceControlAccept,
    code: u32,
    checkpoint: u32,
    hint: Duration,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: if code == 0 {
            ServiceExitCode::NO_ERROR
        } else {
            ServiceExitCode::ServiceSpecific(code)
        },
        checkpoint,
        wait_hint: hint,
        process_id: None,
    }
}

fn service_main(arguments: Vec<OsString>) {
    let Some((name, body)) = PENDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    else {
        return;
    };
    let (stop_tx, stop_rx) = mpsc::channel();
    let handle_cell: Arc<OnceLock<ServiceStatusHandle>> = Arc::new(OnceLock::new());
    let stopping = Arc::new(AtomicBool::new(false));
    let handler = {
        let (handle_cell, stopping) = (Arc::clone(&handle_cell), Arc::clone(&stopping));
        move |control| match control {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if !stopping.swap(true, Ordering::SeqCst) {
                    if let Some(handle) = handle_cell.get() {
                        let _ = handle.set_service_status(status(
                            ServiceState::StopPending,
                            ServiceControlAccept::empty(),
                            0,
                            1,
                            Duration::from_secs(30),
                        ));
                    }
                    // Mesma parada do Ctrl+C/SIGTERM; o encerramento limpo e do corpo.
                    let _ = stop_tx.send(());
                }
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let Ok(handle) = service_control_handler::register(&name, handler) else {
        logging::event(
            &name,
            true,
            3,
            "the service control handler could not be registered",
        );
        return;
    };
    let _ = handle_cell.set(handle);
    let accept = ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN;
    let _ = handle.set_service_status(status(ServiceState::Running, accept, 0, 0, Duration::ZERO));
    logging::event(&name, false, 1, "service started");

    // Enquanto o corpo encerra, o checkpoint anda: um desligamento limpo longo nao e dado como travado.
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let heartbeat = {
        let stopping = Arc::clone(&stopping);
        thread::spawn(move || {
            let mut checkpoint = 2;
            // `Timeout` = o corpo ainda roda; qualquer outro resultado = o corpo terminou.
            while done_rx.recv_timeout(Duration::from_secs(5))
                == Err(mpsc::RecvTimeoutError::Timeout)
            {
                if stopping.load(Ordering::SeqCst) {
                    let _ = handle.set_service_status(status(
                        ServiceState::StopPending,
                        ServiceControlAccept::empty(),
                        0,
                        checkpoint,
                        Duration::from_secs(30),
                    ));
                    checkpoint += 1;
                }
            }
        })
    };
    let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(stop_rx, arguments)))
        .unwrap_or(1);
    drop(done_tx);
    let _ = heartbeat.join();
    if code == 0 {
        logging::event(&name, false, 2, "service stopped");
    } else {
        logging::event(
            &name,
            true,
            3,
            &format!("service stopped with exit code {code}"),
        );
    }
    let _ = handle.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        code,
        0,
        Duration::ZERO,
    ));
}

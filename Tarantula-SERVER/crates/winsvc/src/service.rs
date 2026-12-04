//! Instalar, remover, iniciar, parar e consultar o servico no SCM.

use std::{
    ffi::{OsStr, OsString},
    path::Path,
    thread,
    time::{Duration, Instant},
};

use windows_service::{
    service::{
        Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl,
        ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
        ServiceSidType, ServiceStartType, ServiceState, ServiceType,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
};

use crate::{Error, acl};

pub struct Spec<'a> {
    pub name: &'a str,
    pub display: &'a str,
    pub description: &'a str,
    /// Argumentos do processo (`run --service --config ...`); o executavel e o deste processo.
    pub args: Vec<OsString>,
    /// `None` = conta virtual `NT SERVICE\<nome>` (sem senha, sem privilegios de SYSTEM).
    pub account: Option<&'a str>,
}

/// So `[A-Za-z0-9_-]`, 1 a 64: o nome vira conta virtual, chave de registro e fonte do Event Log.
pub fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager, Error> {
    Ok(ServiceManager::local_computer(None::<&str>, access)?)
}

fn open(name: &str, access: ServiceAccess) -> Result<Service, Error> {
    if !valid_name(name) {
        return Err(Error::Invalid("service name"));
    }
    Ok(manager(ServiceManagerAccess::CONNECT)?.open_service(name, access)?)
}

/// Registra o servico (partida automatica, reinicio em falha conservador) e aplica a ACL restrita
/// em cada caminho de `protect`. Se a ACL falhar o servico e removido: nada fica instalado sem ela.
pub fn install(spec: &Spec, protect: &[&Path]) -> Result<(), Error> {
    if !valid_name(spec.name) {
        return Err(Error::Invalid("service name"));
    }
    let account = spec
        .account
        .map_or_else(|| format!("NT SERVICE\\{}", spec.name), str::to_owned);
    let info = ServiceInfo {
        name: spec.name.into(),
        display_name: spec.display.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe()?,
        launch_arguments: spec.args.clone(),
        dependencies: vec![],
        account_name: Some(OsString::from(&account)),
        account_password: None,
    };
    let manager = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let service = manager.create_service(&info, ServiceAccess::ALL_ACCESS)?;
    let configured = configure(&service, spec.description).and_then(|()| {
        protect
            .iter()
            .try_for_each(|path| acl::restrict(path, &account))
    });
    if let Err(error) = configured {
        let _ = service.delete();
        return Err(error);
    }
    Ok(())
}

fn configure(service: &Service, description: &str) -> Result<(), Error> {
    service.set_description(description)?;
    // A conta virtual precisa do SID do servico no token para a ACL por nome valer.
    service.set_config_service_sid_info(ServiceSidType::Unrestricted)?;
    // Falha = reiniciar com espera crescente (30 s, 2 min, 10 min; a ultima se repete); o contador
    // zera depois de 1 dia sem falha. Saida com erro (nao so crash) tambem conta.
    let restart = |seconds| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(seconds),
    };
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(30), restart(120), restart(600)]),
    })?;
    service.set_failure_actions_on_non_crash_failures(true)?;
    Ok(())
}

/// Para (se rodando) e remove o servico. Nao toca nos dados nem na ACL.
pub fn uninstall(name: &str) -> Result<(), Error> {
    let service = open(
        name,
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
    )?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        let _ = service.stop();
        wait_for(
            &service,
            ServiceState::Stopped,
            Duration::from_secs(60),
            "the service to stop",
        )?;
    }
    service.delete()?;
    Ok(())
}

fn exit_code(code: ServiceExitCode) -> u32 {
    match code {
        ServiceExitCode::Win32(code) | ServiceExitCode::ServiceSpecific(code) => code,
    }
}

fn wait_for(
    service: &Service,
    target: ServiceState,
    limit: Duration,
    what: &'static str,
) -> Result<(), Error> {
    let deadline = Instant::now() + limit;
    loop {
        let status = service.query_status()?;
        if status.current_state == target {
            return Ok(());
        }
        // Parou sozinho quando se esperava outra coisa: o corpo falhou (codigo do processo).
        if status.current_state == ServiceState::Stopped {
            return Err(Error::Stopped(exit_code(status.exit_code)));
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout(what));
        }
        thread::sleep(Duration::from_millis(250));
    }
}

/// Inicia e espera `Running`. Se o servico cair logo (config invalida, ACL, segredo ausente),
/// devolve `Stopped(codigo)`.
pub fn start(name: &str) -> Result<(), Error> {
    let service = open(name, ServiceAccess::START | ServiceAccess::QUERY_STATUS)?;
    service.start::<&OsStr>(&[])?;
    wait_for(
        &service,
        ServiceState::Running,
        Duration::from_secs(30),
        "the service to start",
    )?;
    // `Running` e imediato: um corpo que falha no primeiro passo ainda esta a caminho de `Stopped`.
    thread::sleep(Duration::from_secs(2));
    match service.query_status()? {
        status if status.current_state == ServiceState::Stopped => {
            Err(Error::Stopped(exit_code(status.exit_code)))
        }
        _ => Ok(()),
    }
}

/// Pede a parada e espera `Stopped` (ate 60 s; um desligamento limpo longo anda por checkpoints).
pub fn stop(name: &str) -> Result<(), Error> {
    let service = open(name, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        service.stop()?;
    }
    wait_for(
        &service,
        ServiceState::Stopped,
        Duration::from_secs(60),
        "the service to stop",
    )
}

/// `init` do AGENT: inicia o servico UMA vez com o argumento de partida `--init-master-key` (nao
/// persiste na configuracao) e espera ele terminar. O corpo cria o segredo mestre sob a conta do
/// servico (DPAPI e por conta) e para; o codigo de saida e o do `init`.
pub fn run_init(name: &str) -> Result<(), Error> {
    let service = open(name, ServiceAccess::START | ServiceAccess::QUERY_STATUS)?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        return Err(Error::Invalid("the service must be stopped to run init"));
    }
    service.start(&[INIT_ARGUMENT])?;
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let status = service.query_status()?;
        if status.current_state == ServiceState::Stopped {
            return match exit_code(status.exit_code) {
                0 => Ok(()),
                code => Err(Error::Stopped(code)),
            };
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout("init to finish"));
        }
        thread::sleep(Duration::from_millis(250));
    }
}

/// Argumento de partida (`StartService`) que pede so a criacao do segredo mestre.
pub const INIT_ARGUMENT: &str = "--init-master-key";

/// Estado legivel: `running`, `stopped (exit code N)`, ...
pub fn status(name: &str) -> Result<String, Error> {
    let status = open(name, ServiceAccess::QUERY_STATUS)?.query_status()?;
    let state = match status.current_state {
        ServiceState::Stopped => "stopped",
        ServiceState::StartPending => "start_pending",
        ServiceState::StopPending => "stop_pending",
        ServiceState::Running => "running",
        ServiceState::ContinuePending => "continue_pending",
        ServiceState::PausePending => "pause_pending",
        ServiceState::Paused => "paused",
    };
    Ok(match (status.current_state, exit_code(status.exit_code)) {
        (ServiceState::Stopped, code) if code != 0 => format!("{state} (exit code {code})"),
        _ => state.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::valid_name;

    #[test]
    fn only_plain_names_become_services_and_accounts() {
        assert!(valid_name("tarantula-agent-teste_1"));
        for bad in [
            "",
            "a b",
            "a\\b",
            "a\"b",
            "a/b",
            "NT SERVICE\\x",
            &"x".repeat(65),
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }
}

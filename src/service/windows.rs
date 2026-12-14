use std::ffi::OsString;
use std::path::Path;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use tokio_util::sync::CancellationToken;
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::ServiceMode;

type ServiceRunner = Box<dyn FnOnce(CancellationToken) -> Result<()> + Send + 'static>;

static SERVICE_RUNNER: Mutex<Option<ServiceRunner>> = Mutex::new(None);
static SERVICE_NAME: Mutex<Option<String>> = Mutex::new(None);

/// Low-level SCM entry point. Arguments are passed on the binary command line
/// (from the service registration), so the ServiceMain arguments are not needed.
extern "system" fn ffi_service_main(_argc: u32, _argv: *mut *mut u16) {
    service_main();
}

fn map_service_error(context: &str, err: windows_service::Error) -> anyhow::Error {
    if let windows_service::Error::Winapi(io_err) = &err {
        match io_err.raw_os_error() {
            Some(5) => {
                return anyhow!(
                    "{context}: access denied; run this command from an elevated (Administrator) prompt"
                );
            }
            Some(1056) => return anyhow!("{context}: service is already running"),
            Some(1060) => return anyhow!("{context}: service not found"),
            Some(1061) => return anyhow!("{context}: service is already stopping"),
            Some(1062) => return anyhow!("{context}: service is not started"),
            Some(1063) => {
                return anyhow!(
                    "{context}: not started by the Windows Service Control Manager; use `portlink service install` and manage it with `portlink service start`"
                );
            }
            Some(1072) => {
                return anyhow!(
                    "{context}: service is marked for deletion; close other service handles and try again"
                );
            }
            Some(1073) => {
                return anyhow!(
                    "{context}: service already exists; uninstall it first or choose another --name"
                );
            }
            _ => {}
        }
    }
    anyhow!("{context}: {err}")
}

fn raw_os_error(err: &windows_service::Error) -> Option<i32> {
    match err {
        windows_service::Error::Winapi(io_err) => io_err.raw_os_error(),
        _ => None,
    }
}

pub fn run_service_entry<F>(name: &str, run: F) -> Result<()>
where
    F: FnOnce(CancellationToken) -> Result<()> + Send + 'static,
{
    {
        let mut slot = SERVICE_RUNNER.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            bail!("service runner was already initialized");
        }
        *slot = Some(Box::new(run));
    }
    {
        let mut slot = SERVICE_NAME.lock().unwrap_or_else(|e| e.into_inner());
        *slot = Some(name.to_owned());
    }

    service_dispatcher::start(name, ffi_service_main)
        .map_err(|e| map_service_error("failed to start Windows service dispatcher", e))
}

fn service_main() {
    if let Err(err) = run_dispatched_service() {
        eprintln!("PortLink service error: {err:#}");
    }
}

fn run_dispatched_service() -> Result<()> {
    let name = SERVICE_NAME
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| anyhow!("service name was not initialized"))?;
    let runner = SERVICE_RUNNER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .ok_or_else(|| anyhow!("service runner was not initialized"))?;

    let shutdown = CancellationToken::new();
    let handler_shutdown = shutdown.clone();
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                handler_shutdown.cancel();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(name.as_str(), event_handler)
        .map_err(|e| map_service_error("failed to register service control handler", e))?;

    status_handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::NO_ERROR,
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })
        .map_err(|e| map_service_error("failed to report running status", e))?;

    let result = runner(shutdown);

    let exit_code = if result.is_ok() {
        ServiceExitCode::NO_ERROR
    } else {
        ServiceExitCode::Win32(1)
    };
    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    result
}

fn open_manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access)
        .map_err(|e| map_service_error("failed to open Service Control Manager", e))
}

fn open_service(name: &str, access: ServiceAccess) -> Result<Service> {
    let manager = open_manager(ServiceManagerAccess::CONNECT)?;
    manager
        .open_service(name, access)
        .map_err(|e| map_service_error(&format!("failed to open service '{name}'"), e))
}

fn wait_for_state(service: &Service, target: ServiceState, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let status = service
            .query_status()
            .map_err(|e| map_service_error("failed to query service status", e))?;
        if status.current_state == target {
            return Ok(());
        }
        if target == ServiceState::Running && status.current_state == ServiceState::Stopped {
            bail!(
                "service stopped instead of starting (exit code: {:?})",
                status.exit_code
            );
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out waiting for service to become {:?} (current state: {:?})",
                target,
                status.current_state
            );
        }
        thread::sleep(Duration::from_millis(200));
    }
}

pub fn install(mode: ServiceMode, config: &Path, name: &str) -> Result<()> {
    let exe = std::env::current_exe().context("failed to locate the portlink executable")?;
    let manager =
        open_manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;

    let display_name = format!(
        "PortLink {}",
        match mode {
            ServiceMode::Server => "Server",
            ServiceMode::Client => "Client",
        }
    );
    let service_info = ServiceInfo {
        name: OsString::from(name),
        display_name: OsString::from(display_name),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![
            OsString::from("service"),
            OsString::from("run"),
            OsString::from("--mode"),
            OsString::from(mode.as_str()),
            OsString::from("--config"),
            config.as_os_str().to_os_string(),
            OsString::from("--name"),
            OsString::from(name),
        ],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };

    let service = manager
        .create_service(
            &service_info,
            ServiceAccess::START | ServiceAccess::QUERY_STATUS | ServiceAccess::CHANGE_CONFIG,
        )
        .map_err(|e| map_service_error(&format!("failed to create service '{name}'"), e))?;

    let actions = vec![
        ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(5),
        },
        ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(15),
        },
        ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(30),
        },
    ];
    let _ = service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(actions),
    });
    let _ = service.set_failure_actions_on_non_crash_failures(true);

    service
        .start::<OsString>(&[])
        .map_err(|e| map_service_error(&format!("failed to start service '{name}'"), e))?;
    wait_for_state(&service, ServiceState::Running, Duration::from_secs(20))
        .with_context(|| format!("service '{name}' did not start"))?;

    println!("Installed and started Windows service '{name}' (automatic start at boot)");
    println!("Status: portlink service status --name {name}");
    Ok(())
}

pub fn uninstall(name: &str) -> Result<()> {
    let service = open_service(
        name,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    )?;
    stop_if_running(&service)?;
    service
        .delete()
        .map_err(|e| map_service_error(&format!("failed to delete service '{name}'"), e))?;
    println!("Removed Windows service '{name}'");
    Ok(())
}

fn stop_if_running(service: &Service) -> Result<()> {
    let status = service
        .query_status()
        .map_err(|e| map_service_error("failed to query service status", e))?;
    if status.current_state == ServiceState::Stopped {
        return Ok(());
    }
    match service.stop() {
        Ok(_) => {}
        Err(err) if matches!(raw_os_error(&err), Some(1061 | 1062)) => {}
        Err(err) => return Err(map_service_error("failed to stop service", err)),
    }
    wait_for_state(service, ServiceState::Stopped, Duration::from_secs(20))
        .context("service did not stop in time")
}

pub fn start(name: &str) -> Result<()> {
    let service = open_service(name, ServiceAccess::QUERY_STATUS | ServiceAccess::START)?;
    let status = service
        .query_status()
        .map_err(|e| map_service_error("failed to query service status", e))?;
    if matches!(
        status.current_state,
        ServiceState::Running | ServiceState::StartPending
    ) {
        println!("Service '{name}' is already running");
        return Ok(());
    }
    match service.start::<OsString>(&[]) {
        Ok(()) => {}
        Err(err) if raw_os_error(&err) == Some(1056) => {
            println!("Service '{name}' is already running");
            return Ok(());
        }
        Err(err) => {
            return Err(map_service_error(
                &format!("failed to start service '{name}'"),
                err,
            ));
        }
    }
    wait_for_state(&service, ServiceState::Running, Duration::from_secs(20))
        .with_context(|| format!("service '{name}' did not start"))?;
    println!("Started Windows service '{name}'");
    Ok(())
}

pub fn stop(name: &str) -> Result<()> {
    let service = open_service(name, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)?;
    let status = service
        .query_status()
        .map_err(|e| map_service_error("failed to query service status", e))?;
    if status.current_state == ServiceState::Stopped {
        println!("Service '{name}' is already stopped");
        return Ok(());
    }
    stop_if_running(&service)?;
    println!("Stopped Windows service '{name}'");
    Ok(())
}

pub fn restart(name: &str) -> Result<()> {
    let service = open_service(
        name,
        ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP,
    )?;
    stop_if_running(&service)?;
    match service.start::<OsString>(&[]) {
        Ok(()) => {}
        Err(err) if raw_os_error(&err) == Some(1056) => {}
        Err(err) => {
            return Err(map_service_error(
                &format!("failed to start service '{name}'"),
                err,
            ));
        }
    }
    wait_for_state(&service, ServiceState::Running, Duration::from_secs(20))
        .with_context(|| format!("service '{name}' did not start"))?;
    println!("Restarted Windows service '{name}'");
    Ok(())
}

pub fn status(name: &str) -> Result<()> {
    let service = open_service(name, ServiceAccess::QUERY_STATUS)?;
    let status = service
        .query_status()
        .map_err(|e| map_service_error("failed to query service status", e))?;
    let state = match status.current_state {
        ServiceState::Stopped => "stopped",
        ServiceState::StartPending => "start pending",
        ServiceState::StopPending => "stop pending",
        ServiceState::Running => "running",
        ServiceState::ContinuePending => "continue pending",
        ServiceState::PausePending => "pause pending",
        ServiceState::Paused => "paused",
    };
    match status.process_id {
        Some(pid) => println!("Service '{name}': {state} (pid {pid})"),
        None => println!("Service '{name}': {state}"),
    }
    Ok(())
}

//! FileGuard Windows service.
//!
//! Modes:
//!   fileguard-service            - runs under the Service Control Manager
//!                                  (service name `FileGuardService`)
//!   fileguard-service --console  - runs as a plain foreground/background
//!                                  process for development and tests

#![cfg(windows)]

mod driver;
mod ipc;
mod state;
mod storage;
mod users;

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::{define_windows_service, Result as WinServiceResult};

use state::{db_path, harden_data_dir, log_line, Core, SERVICE_VERSION};
use storage::Storage;

const SERVICE_NAME: &str = "FileGuardService";

define_windows_service!(ffi_service_main, service_main_impl);

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--console" || a == "-c") {
        let stop = Arc::new(AtomicBool::new(false));
        match spawn_worker(stop) {
            Ok(handle) => {
                let _ = handle.join();
            }
            Err(e) => {
                eprintln!("Не удалось запустить службу FileGuard: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        Ok(()) => {}
        Err(e) => {
            eprintln!(
                "Не удалось подключиться к диспетчеру служб ({e}). \
                 Запустите службу через sc start FileGuardService или используйте --console."
            );
            std::process::exit(1);
        }
    }
}

fn service_main_impl(_arguments: Vec<OsString>) {
    if let Err(e) = run_service() {
        log_line(&format!("Критическая ошибка службы: {e}"));
    }
}

fn status(state: ServiceState, controls: ServiceControlAccept, exit: ServiceExitCode, checkpoint: u32, wait_hint: Duration) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: controls,
        exit_code: exit,
        process_id: None,
        checkpoint,
        wait_hint,
    }
}

fn run_service() -> WinServiceResult<()> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_for_handler = stop.clone();
    let event_handler = move |control| -> ServiceControlHandlerResult {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                stop_for_handler.store(true, Ordering::SeqCst);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;
    status_handle.set_service_status(status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
        1,
        Duration::from_secs(5),
    ))?;

    let worker = match spawn_worker(stop.clone()) {
        Ok(h) => h,
        Err(e) => {
            log_line(&format!("Ошибка запуска: {e}"));
            status_handle.set_service_status(status(
                ServiceState::Stopped,
                ServiceControlAccept::empty(),
                ServiceExitCode::ServiceSpecific(1),
                0,
                Duration::from_secs(0),
            ))?;
            return Ok(());
        }
    };

    status_handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ServiceExitCode::Win32(0),
        0,
        Duration::from_secs(0),
    ))?;

    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
    }

    status_handle.set_service_status(status(
        ServiceState::StopPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
        1,
        Duration::from_secs(5),
    ))?;
    let _ = worker.join();
    status_handle.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
        0,
        Duration::from_secs(0),
    ))?;
    Ok(())
}

/// Opens storage, starts the IPC listener and the driver polling worker.
fn spawn_worker(stop: Arc<AtomicBool>) -> Result<std::thread::JoinHandle<()>, String> {
    harden_data_dir();
    let path = db_path();
    let storage = Arc::new(Storage::open(&path)?);
    let core = Arc::new(Mutex::new(Core::new(storage)));
    ipc::spawn_listener(core.clone());

    let handle = std::thread::Builder::new()
        .name("fg-worker".into())
        .spawn(move || {
            log_line(&format!(
                "FileGuardService {SERVICE_VERSION} запущен (PID {}), БД: {}",
                std::process::id(),
                path.display()
            ));
            while !stop.load(Ordering::SeqCst) {
                let note = {
                    let mut c = core.lock().unwrap_or_else(|e| e.into_inner());
                    c.worker_tick()
                };
                if let Some(n) = note {
                    log_line(&n);
                }
                for _ in 0..8 {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            log_line("FileGuardService остановлен");
        })
        .map_err(|e| format!("Не удалось создать рабочий поток: {e}"))?;
    Ok(handle)
}

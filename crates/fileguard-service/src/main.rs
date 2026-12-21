//! FileGuard Windows service.
//!
//! Modes:
//!   fileguard-service            - runs under the Service Control Manager
//!                                  (service name `FileGuardService`)
//!   fileguard-service --console  - runs as a plain foreground/background
//!                                  process for development and tests

#![cfg(windows)]

mod driver;
mod eventlog;
mod ipc;
mod protect;
mod state;
mod storage;
mod users;

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::{define_windows_service, Result as WinServiceResult};

use state::{db_path, harden_data_dir, log_line, Core, SERVICE_VERSION};
use storage::{now_ms, Storage};

const SERVICE_NAME: &str = "FileGuardService";

define_windows_service!(ffi_service_main, service_main_impl);

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--console" || a == "-c") {
        let stop = Arc::new(AtomicBool::new(false));
        match spawn_worker(stop, false) {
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
            // Only OS shutdown is accepted. `sc stop`, Task Manager and
            // `ControlService(STOP)` are rejected by the SCM because STOP is
            // not advertised in `controls_accepted` below; the handler also
            // refuses it explicitly. A system shutdown still stops the
            // service cleanly (data is flushed, worker joins).
            ServiceControl::Shutdown => {
                stop_for_handler.store(true, Ordering::SeqCst);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Stop => ServiceControlHandlerResult::NotImplemented,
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

    let worker = match spawn_worker(stop.clone(), true) {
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

    // Advertise SHUTDOWN only: rejecting STOP means `sc stop`/Task Manager
    // fail with "service cannot accept control" even independently of the
    // hardened service DACL.
    status_handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::SHUTDOWN,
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
///
/// `self_protect` is true only when running under the SCM as LocalSystem.
/// In `--console` mode it is false: the worker never touches SCM services,
/// never clears the maintenance marker and never applies self-protection.
fn spawn_worker(
    stop: Arc<AtomicBool>,
    self_protect: bool,
) -> Result<std::thread::JoinHandle<()>, String> {
    harden_data_dir();
    eventlog::init();
    let path = db_path();
    let storage = Arc::new(Storage::open(&path)?);
    let core = Arc::new(Mutex::new(Core::new(storage)));
    // Clear a stale maintenance marker and apply self-protection BEFORE
    // serving IPC clients, so the service is hardened as early as possible.
    if self_protect {
        protect::clear_maintenance_marker();
        protect::apply_all();
    }
    ipc::spawn_listener(core.clone());

    let handle = std::thread::Builder::new()
        .name("fg-worker".into())
        .spawn(move || {
            let started = format!(
                "FileGuardService {SERVICE_VERSION} запущен (PID {}), БД: {}",
                std::process::id(),
                path.display()
            );
            log_line(&started);
            eventlog::write(&eventlog::service_started(
                now_ms(),
                SERVICE_VERSION,
                std::process::id(),
                &path.display().to_string(),
            ));
            let mut last_watchdog = Instant::now();
            while !stop.load(Ordering::SeqCst) {
                let note = {
                    let mut c = core.lock().unwrap_or_else(|e| e.into_inner());
                    c.worker_tick()
                };
                if let Some(n) = note {
                    log_line(&n);
                }
                if self_protect && last_watchdog.elapsed() >= Duration::from_secs(2) {
                    // Never called while holding the Core lock.
                    protect::watchdog_tick();
                    last_watchdog = Instant::now();
                }
                for _ in 0..8 {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            log_line("FileGuardService остановлен");
            eventlog::write(&eventlog::service_stopped(now_ms()));
            eventlog::shutdown();
        })
        .map_err(|e| format!("Не удалось создать рабочий поток: {e}"))?;
    Ok(handle)
}

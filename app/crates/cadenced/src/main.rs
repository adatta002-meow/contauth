//! `cadenced` — Cadence Guard daemon.
//!
//! ```text
//! cadenced service                 privileged service (Windows SCM / macOS LaunchDaemon)
//! cadenced agent                   per-session agent (spawned by the service / LaunchAgent)
//! cadenced lock-now                lock the current GUI session immediately
//! cadenced install | uninstall     register / remove the Windows service
//! cadenced retrain                 force a model retrain (service must be stopped)
//! cadenced export-training-data F  write verified owner windows to CSV (admin/root)
//! cadenced disable | enable         EMERGENCY OFF SWITCH (admin): never lock / allow locking again
//! cadenced selftest [--lock]       verify every OS integration from the user session
//! cadenced replay DATA OUT ...     replay a recorded keystroke dataset into feature windows
//! cadenced evaluate ...            measure EER, false locks/h and time-to-lock on real data
//! ```

mod ml;
mod runtime;
mod security;

use runtime::service::{Service, ServiceConfig, Supervisor};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn service_config() -> ServiceConfig {
    let state_dir = cadence_platform::state_dir();
    #[cfg(windows)]
    let private = cadence_platform::windows::keystore::private_dir();
    #[cfg(not(windows))]
    let private = state_dir.join("private");
    ServiceConfig {
        vault_path: private.join("vault.db"),
        model_path: state_dir.join("models").join("embedding.onnx"),
        dev_mode: std::env::var_os("CADENCE_DEV").is_some() && !cfg!(any(windows, target_os = "macos")),
        state_dir,
    }
}

fn init_logging(to_file: bool) {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_env("CADENCE_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    if to_file {
        let cfg = service_config();
        if let Some(dir) = cfg.vault_path.parent() {
            let _ = std::fs::create_dir_all(dir);
            if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("cadenced.log")) {
                tracing_subscriber::fmt().with_env_filter(filter).with_ansi(false).with_writer(std::sync::Mutex::new(f)).init();
                return;
            }
        }
    }
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();
}

// ---------------------------------------------------------------- supervisors

#[cfg(windows)]
struct WindowsSupervisor {
    exe: PathBuf,
    child: Option<cadence_platform::windows::service::ChildProcess>,
    wake: Arc<AtomicBool>,
}

#[cfg(windows)]
impl Supervisor for WindowsSupervisor {
    fn ensure_agent(&mut self) {
        use cadence_platform::windows::service::{active_console_session, spawn_in_session};
        let Some(sid) = active_console_session() else { return };
        let respawn = self.wake.swap(false, Ordering::AcqRel)
            || match &self.child {
                Some(c) => c.has_exited() || c.session_id != sid,
                None => true,
            };
        if !respawn {
            return;
        }
        if let Some(old) = self.child.take() {
            if !old.has_exited() {
                old.kill();
            }
        }
        match spawn_in_session(sid, &self.exe, "agent") {
            Ok(c) => {
                tracing::info!("agent started in session {sid} (pid {})", c.pid);
                self.child = Some(c);
            }
            Err(e) => tracing::warn!("starting agent in session {sid}: {e}"),
        }
    }
    fn session_locked(&mut self) -> Option<bool> {
        let sid = cadence_platform::windows::service::active_console_session()?;
        cadence_platform::windows::session_locked(sid).ok()
    }
    fn fallback_lock(&mut self) -> Result<(), String> {
        let sid = cadence_platform::windows::service::active_console_session().ok_or("no console session")?;
        cadence_platform::windows::service::disconnect_session(sid).map_err(|e| e.to_string())
    }
    fn user_session_active(&mut self) -> bool {
        self.session_locked() == Some(false)
    }
}

#[cfg(target_os = "macos")]
struct MacSupervisor {
    exe: PathBuf,
    last_kick: std::time::Instant,
}

#[cfg(target_os = "macos")]
impl Supervisor for MacSupervisor {
    fn ensure_agent(&mut self) {
        if self.last_kick.elapsed() < std::time::Duration::from_secs(10) {
            return;
        }
        self.last_kick = std::time::Instant::now();
        if cadence_platform::macos::session::console_uid().is_some() {
            if let Err(e) = cadence_platform::macos::session::kickstart_agent("com.cadenceguard.agent") {
                tracing::debug!("kickstart agent: {e}");
            }
        }
    }
    fn fallback_lock(&mut self) -> Result<(), String> {
        cadence_platform::macos::session::run_as_console_user(&self.exe, &["lock-now"]).map_err(|e| e.to_string())
    }
    fn user_session_active(&mut self) -> bool {
        cadence_platform::macos::session::console_uid().is_some()
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
struct DevSupervisor;

#[cfg(not(any(windows, target_os = "macos")))]
impl Supervisor for DevSupervisor {
    fn fallback_lock(&mut self) -> Result<(), String> {
        Err("session locking is not supported on this platform".into())
    }
}

// ---------------------------------------------------------------- service

fn run_service_foreground(stop: Arc<AtomicBool>, mut sup: Box<dyn Supervisor>) -> Result<(), String> {
    let svc = Service::start(service_config())?;
    svc.spawn_ipc().map_err(|e| e.to_string())?;
    svc.maybe_train(false);
    svc.run_watchdog(sup.as_mut(), &|| stop.load(Ordering::Relaxed));
    Ok(())
}

#[cfg(windows)]
fn run_service() -> Result<(), String> {
    use cadence_platform::windows::service::{run_service, ServiceEvent};
    run_service(|rx| {
        let stop = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(AtomicBool::new(true));
        {
            let stop = stop.clone();
            let wake = wake.clone();
            std::thread::spawn(move || {
                while let Ok(ev) = rx.recv() {
                    match ev {
                        ServiceEvent::Stop => {
                            stop.store(true, Ordering::Relaxed);
                            break;
                        }
                        ServiceEvent::SessionLogon(_) | ServiceEvent::ConsoleConnect(_) => wake.store(true, Ordering::Relaxed),
                        ServiceEvent::SessionLock(_) | ServiceEvent::SessionUnlock(_) | ServiceEvent::SessionLogoff(_) => {}
                    }
                }
            });
        }
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("cadenced.exe"));
        let sup = Box::new(WindowsSupervisor { exe, child: None, wake });
        if let Err(e) = run_service_foreground(stop, sup) {
            tracing::error!("service failed: {e}");
        }
    })
    .map_err(|e| e.to_string())
}

#[cfg(target_os = "macos")]
fn run_service() -> Result<(), String> {
    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handlers(stop.clone());
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let sup = Box::new(MacSupervisor { exe, last_kick: std::time::Instant::now() - std::time::Duration::from_secs(60) });
    run_service_foreground(stop, sup)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn run_service() -> Result<(), String> {
    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handlers(stop.clone());
    run_service_foreground(stop, Box::new(DevSupervisor))
}

#[cfg(unix)]
fn install_signal_handlers(stop: Arc<AtomicBool>) {
    static STOP: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();
    let _ = STOP.set(stop);
    extern "C" fn on_signal(_: i32) {
        if let Some(s) = STOP.get() {
            s.store(true, Ordering::Relaxed);
        }
    }
    extern "C" {
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    }
    // SAFETY: the handler only performs an atomic store.
    unsafe {
        signal(15, on_signal); // SIGTERM (launchd stop)
        signal(2, on_signal); // SIGINT
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    init_logging(cmd == "service");
    let result: Result<(), String> = match cmd {
        "service" => run_service(),
        "agent" => runtime::agent::run_agent(),
        "lock-now" => runtime::agent::lock_now(),
        #[cfg(windows)]
        "install" => std::env::current_exe()
            .map_err(|e| e.to_string())
            .and_then(|exe| cadence_platform::windows::service::install(&exe).map_err(|e| e.to_string())),
        #[cfg(windows)]
        "uninstall" => cadence_platform::windows::service::uninstall().map_err(|e| e.to_string()),
        #[cfg(not(windows))]
        "install" | "uninstall" => Err("use packaging/macos/install.sh (launchd) on macOS".into()),
        "retrain" => Service::start(service_config()).map(|s| s.maybe_train(true)),
        "export-training-data" => match args.get(2) {
            Some(out) => Service::start(service_config())
                .and_then(|s| s.export_training_csv(&PathBuf::from(out)))
                .map(|n| println!("exported {n} verified windows to {out}")),
            None => Err("usage: cadenced export-training-data <out.csv>".into()),
        },
        "disable" => {
            let f = cadence_platform::state_dir().join("DISABLE");
            std::fs::create_dir_all(cadence_platform::state_dir())
                .and_then(|_| std::fs::write(&f, b"Cadence Guard will not lock while this file exists.\n"))
                .map(|_| println!("Emergency off switch ON: Cadence Guard will not lock this computer.\n({})", f.display()))
                .map_err(|e| format!("{e} — run as administrator (Windows) or with sudo (macOS)"))
        }
        "enable" => {
            let f = cadence_platform::state_dir().join("DISABLE");
            match std::fs::remove_file(&f) {
                Ok(()) => {
                    println!("Emergency off switch removed. Locking still has to be turned on in the dashboard.");
                    Ok(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    println!("The emergency off switch was not set.");
                    Ok(())
                }
                Err(e) => Err(format!("{e} — run as administrator (Windows) or with sudo (macOS)")),
            }
        }
        "selftest" => runtime::tools::cmd_selftest(&args),
        "replay" => runtime::tools::cmd_replay(&args),
        "evaluate" => runtime::tools::cmd_evaluate(&args),
        "version" | "--version" => {
            println!("cadenced {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            eprintln!(
                "usage: cadenced <service|agent|lock-now|install|uninstall|retrain|export-training-data FILE|disable|enable|selftest|replay|evaluate|version>"
            );
            Ok(())
        }
    };
    if let Err(e) = result {
        tracing::error!("{e}");
        eprintln!("cadenced: {e}");
        std::process::exit(1);
    }
}

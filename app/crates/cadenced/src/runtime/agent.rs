//! Per-session agent: runs inside the logged-in user's GUI session (spawned by
//! the Windows service / launchd LaunchAgent). Owns the input hooks, the ring
//! buffer and the feature extractor; raw events never leave this process —
//! only 56-dimensional window vectors are sent to the service.

use cadence_core::ipc::protocol::{AgentCommand, ClientMsg, Role, ServerMsg};
use cadence_core::ml::context::ModeClassifier;
use cadence_core::ml::features::{ExtractorConfig, FeatureExtractor};
use cadence_core::ring::{ring, Consumer};
use cadence_core::InputEvent;
use cadence_platform::hooks::{start_input_hooks, HookConfig, HookStats};
use cadence_platform::ipc_client::{connect, Client};
use cadence_platform::{hardware_profile, MonoClock, StepUpOutcome};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const RING_CAPACITY: usize = 8192;
const LOOP_SLEEP: Duration = Duration::from_millis(50);

pub fn run_agent() -> ! {
    // Start capture first and keep it across reconnects: the service treats an
    // agent that was online and then vanished as tampering, so we only connect
    // once the hooks are really running.
    let mut capture = loop {
        match Capture::start() {
            Ok(c) => break c,
            Err(e) => {
                tracing::error!("cannot start input capture: {e}; retrying in 10 s");
                std::thread::sleep(Duration::from_secs(10));
            }
        }
    };
    let mut backoff = Duration::from_secs(1);
    loop {
        match connect(Role::Agent) {
            Ok(ch) => {
                backoff = Duration::from_secs(1);
                let mut s = Session::new(ch, &mut capture);
                if let Err(e) = s.run() {
                    tracing::warn!("agent session ended: {e}");
                }
            }
            Err(e) => tracing::warn!("cannot reach service: {e}"),
        }
        capture.discard();
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_secs(15));
    }
}

/// Lock the current GUI session immediately (`cadenced lock-now`).
pub fn lock_now() -> Result<(), String> {
    cadence_platform::lock_session_now().map_err(|e| e.to_string())
}

fn ui_executable() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("CADENCE_UI_PATH") {
        return Some(PathBuf::from(p));
    }
    let candidates: Vec<PathBuf> = if cfg!(windows) {
        let pf = std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        vec![pf.join("Cadence Guard").join("cadence-guard.exe")]
    } else if cfg!(target_os = "macos") {
        vec![PathBuf::from("/Applications/Cadence Guard.app/Contents/MacOS/cadence-guard")]
    } else {
        vec![PathBuf::from("/usr/bin/cadence-guard")]
    };
    candidates.into_iter().find(|p| p.exists())
}

/// Hooks, ring buffer and extractor: lives for the whole agent process.
struct Capture {
    consumer: Consumer<InputEvent>,
    clock: MonoClock,
    stats: Arc<HookStats>,
    secure: Arc<AtomicBool>,
    _paused: Arc<AtomicBool>,
    _hooks: cadence_platform::hooks::HookHandle,
    fx: FeatureExtractor,
    mode: ModeClassifier,
    last_input_us: u64,
}

impl Capture {
    fn start() -> Result<Self, String> {
        let clock = MonoClock::new();
        let (producer, consumer) = ring::<InputEvent>(RING_CAPACITY);
        let secure = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(HookStats::default());
        if let Err(e) = cadence_platform::spawn_secure_input_watcher(secure.clone()) {
            tracing::warn!("secure-input watcher: {e}");
        }
        let mut salt = [0u8; 4];
        getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
        let hooks = start_input_hooks(
            producer,
            HookConfig {
                clock,
                secure_input: secure.clone(),
                paused: paused.clone(),
                app_salt: u32::from_le_bytes(salt),
                stats: stats.clone(),
            },
        )
        .map_err(|e| format!("input hooks: {e}"))?;
        Ok(Self {
            consumer,
            clock,
            stats,
            secure,
            _paused: paused,
            _hooks: hooks,
            fx: FeatureExtractor::new(ExtractorConfig::default()),
            mode: ModeClassifier::default(),
            last_input_us: 0,
        })
    }

    fn discard(&mut self) {
        let n = self.consumer.clear();
        self.fx.discard_window();
        tracing::debug!("discarded {n} queued events");
    }
}

struct Session<'a> {
    ch: Client,
    cap: &'a mut Capture,
    hw: u64,
    step_tx: mpsc::Sender<(u64, bool, String)>,
    step_rx: mpsc::Receiver<(u64, bool, String)>,
    step_in_flight: Arc<AtomicBool>,
    otp_prompt_deadline: i64,
}

impl<'a> Session<'a> {
    fn new(ch: Client, cap: &'a mut Capture) -> Self {
        let (step_tx, step_rx) = mpsc::channel();
        Self {
            ch,
            cap,
            hw: u64::MAX,
            step_tx,
            step_rx,
            step_in_flight: Arc::new(AtomicBool::new(false)),
            otp_prompt_deadline: 0,
        }
    }

    fn call(&mut self, msg: ClientMsg) -> Result<(), String> {
        let mut queue: VecDeque<AgentCommand> = VecDeque::new();
        match self.ch.call::<_, ServerMsg>(&msg).map_err(|e| e.to_string())? {
            ServerMsg::Commands(c) => queue.extend(c),
            ServerMsg::Error { message } => return Err(message),
            _ => {}
        }
        // Commands may produce follow-up messages (e.g. Locked) whose replies carry more commands.
        let mut guard = 0;
        while let Some(cmd) = queue.pop_front() {
            guard += 1;
            if guard > 64 {
                break;
            }
            if let Some(follow) = self.execute(cmd) {
                if let ServerMsg::Commands(c) = self.ch.call::<_, ServerMsg>(&follow).map_err(|e| e.to_string())? {
                    queue.extend(c);
                }
            }
        }
        Ok(())
    }

    fn discard(&mut self) {
        self.cap.discard();
    }

    fn execute(&mut self, cmd: AgentCommand) -> Option<ClientMsg> {
        match cmd {
            AgentCommand::Lock { reason } => {
                let t0 = Instant::now();
                let r = cadence_platform::lock_session_now();
                let latency_us = t0.elapsed().as_micros() as u64;
                self.discard();
                tracing::warn!("locked session: {reason}");
                Some(match r {
                    Ok(()) => ClientMsg::Locked { ok: true, latency_us, detail: reason },
                    Err(e) => ClientMsg::Locked { ok: false, latency_us, detail: e.to_string() },
                })
            }
            AgentCommand::StepUp { id, reason, .. } => {
                if !self.step_in_flight.swap(true, Ordering::AcqRel) {
                    let tx = self.step_tx.clone();
                    let flag = self.step_in_flight.clone();
                    std::thread::spawn(move || {
                        let res = match cadence_platform::step_up(&reason) {
                            Ok(StepUpOutcome::Verified) => (true, "verified".to_string()),
                            Ok(StepUpOutcome::Denied(d)) => (false, d),
                            Ok(StepUpOutcome::Unavailable(d)) => (false, format!("unavailable: {d}")),
                            Err(e) => (false, format!("unavailable: {e}")),
                        };
                        flag.store(false, Ordering::Release);
                        let _ = tx.send((id, res.0, res.1));
                    });
                }
                None
            }
            AgentCommand::SetSampling { fast } => {
                self.cap.fx.set_fast_sampling(fast);
                None
            }
            AgentCommand::DiscardBuffers => {
                self.discard();
                None
            }
            AgentCommand::ShowOtpPrompt { deadline_ms, .. } => {
                if deadline_ms != self.otp_prompt_deadline {
                    self.otp_prompt_deadline = deadline_ms;
                    match ui_executable() {
                        Some(ui) => {
                            if let Err(e) = std::process::Command::new(&ui).arg("--otp").arg(deadline_ms.to_string()).spawn() {
                                tracing::error!("launching OTP prompt {}: {e}", ui.display());
                            }
                        }
                        None => tracing::error!("Cadence Guard UI not found; set CADENCE_UI_PATH"),
                    }
                }
                None
            }
        }
    }

    fn poll_devices(&mut self) -> Result<(), String> {
        let devs = cadence_platform::enumerate_input_devices().map_err(|e| e.to_string())?;
        let p = hardware_profile(&devs);
        // The keyboard layout is shown for information only. It is deliberately NOT part
        // of the profile id: switching Bangla ↔ English must never look like new hardware.
        let id = p.id;
        let label = match cadence_platform::keyboard_layout() {
            Some(l) => format!("{} · layout {l}", p.label),
            None => p.label,
        };
        if id != self.hw {
            let first = self.hw == u64::MAX;
            self.hw = id;
            self.call(ClientMsg::DeviceChange { hw_profile: id, label, new_unknown: !first })?;
        }
        Ok(())
    }

    fn run(&mut self) -> Result<(), String> {
        if let Err(e) = self.poll_devices() {
            tracing::warn!("device enumeration: {e}");
            self.hw = 0;
        }
        let mut last_hb = Instant::now() - Duration::from_secs(2);
        let mut step_up_ok = cadence_platform::step_up_available();
        let mut last_stepup_probe = Instant::now();
        let mut last_dev = Instant::now();
        loop {
            let now = self.cap.clock.now_us();
            let mut last = self.cap.last_input_us;
            let Capture { consumer, fx, .. } = &mut *self.cap;
            consumer.drain(|ev| {
                last = ev.ts_us();
                fx.ingest(&ev);
            });
            self.cap.last_input_us = last;

            if self.cap.fx.should_emit(now) {
                if let Some(w) = self.cap.fx.emit(now) {
                    let mode = self.cap.mode.update(&w);
                    let hw = self.hw;
                    self.call(ClientMsg::Window { features: w, mode, hw_profile: hw })?;
                }
            }
            if last_hb.elapsed() >= Duration::from_secs(1) {
                last_hb = Instant::now();
                let locked = cadence_platform::is_session_locked().unwrap_or(false);
                let idle_ms = (now.saturating_sub(self.cap.last_input_us) / 1000) as i64;
                if last_stepup_probe.elapsed() >= Duration::from_secs(60) {
                    last_stepup_probe = Instant::now();
                    step_up_ok = cadence_platform::step_up_available();
                }
                let msg = ClientMsg::Heartbeat {
                    session_locked: locked,
                    secure_input: self.cap.secure.load(Ordering::Relaxed),
                    idle_ms,
                    mode: self.cap.mode.current(),
                    dropped_events: self.cap.stats.queue_dropped.swap(0, Ordering::Relaxed),
                    step_up_available: step_up_ok,
                };
                self.call(msg)?;
            }
            while let Ok((id, ok, detail)) = self.step_rx.try_recv() {
                self.call(ClientMsg::StepUpResult { id, ok, detail })?;
            }
            if last_dev.elapsed() >= Duration::from_secs(3) {
                last_dev = Instant::now();
                if let Err(e) = self.poll_devices() {
                    tracing::debug!("device poll: {e}");
                }
            }
            std::thread::sleep(LOOP_SLEEP);
        }
    }
}

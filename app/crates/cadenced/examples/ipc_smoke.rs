//! IPC smoke test against a running `cadenced service` (dev host):
//!
//! ```sh
//! CADENCE_DEV=1 CADENCE_STATE_DIR=/tmp/cg cadenced service &
//! CADENCE_STATE_DIR=/tmp/cg cargo run -p cadenced --example ipc_smoke
//! ```
//! Exercises the Noise handshake, role separation, agent heartbeats/windows,
//! the guest-mode step-up path, OTP rejection and the audit log.

use cadence_core::ipc::protocol::*;
use cadence_core::ml::context::InteractionMode;
use cadence_core::ml::features::{WindowFeatures, FEATURE_DIM};
use cadence_platform::ipc_client::connect;

fn main() -> Result<(), String> {
    let mut ui = connect(Role::Ui)?;
    let mut agent = connect(Role::Agent)?;

    // Role separation: UI may not submit agent windows.
    let w = WindowFeatures {
        start_us: 0,
        end_us: 5_000_000,
        vector: vec![0.5; FEATURE_DIM],
        keystrokes: 35,
        mouse_events: 20,
        clicks: 1,
        scrolls: 0,
        space_nav_frac: 0.1,
        fullscreen_frac: 0.0,
        switches_per_min: 0.0,
        bot: None,
    };
    match ui.call::<_, ServerMsg>(&ClientMsg::Window { features: w.clone(), mode: InteractionMode::WorkActive, hw_profile: 0 }) {
        Ok(ServerMsg::Error { message }) => println!("✓ role separation: {message}"),
        other => return Err(format!("UI was allowed to send a window: {other:?}")),
    }

    let r: ServerMsg = agent
        .call(&ClientMsg::DeviceChange { hw_profile: 0, label: "Built-in".into(), new_unknown: false })
        .map_err(|e| e.to_string())?;
    println!("✓ device change → {r:?}");
    let r: ServerMsg = agent
        .call(&ClientMsg::Heartbeat { session_locked: false, secure_input: false, idle_ms: 0, mode: InteractionMode::WorkActive, dropped_events: 0, step_up_available: true })
        .map_err(|e| e.to_string())?;
    println!("✓ heartbeat → {r:?}");
    for _ in 0..3 {
        let r: ServerMsg = agent
            .call(&ClientMsg::Window { features: w.clone(), mode: InteractionMode::WorkActive, hw_profile: 0 })
            .map_err(|e| e.to_string())?;
        println!("✓ window → {r:?}");
    }

    // Guest mode requires a step-up delivered to the agent on its next reply.
    let r: ServerMsg = ui.call(&ClientMsg::SetGuestMode { enable: true, minutes: 30 }).map_err(|e| e.to_string())?;
    println!("✓ guest request → {r:?}");
    let r: ServerMsg = agent
        .call(&ClientMsg::Heartbeat { session_locked: false, secure_input: false, idle_ms: 10, mode: InteractionMode::WorkActive, dropped_events: 0, step_up_available: true })
        .map_err(|e| e.to_string())?;
    let id = match &r {
        ServerMsg::Commands(c) => c.iter().find_map(|c| if let AgentCommand::StepUp { id, .. } = c { Some(*id) } else { None }),
        _ => None,
    }
    .ok_or(format!("no step-up command: {r:?}"))?;
    println!("✓ step-up {id} delivered to agent");
    let r: ServerMsg = agent.call(&ClientMsg::StepUpResult { id, ok: true, detail: "verified".into() }).map_err(|e| e.to_string())?;
    println!("✓ step-up result → {r:?}");

    // Safety: a fresh install is monitor-only; enabling locking requires a verified step-up.
    match ui.call::<_, ServerMsg>(&ClientMsg::GetStatus).map_err(|e| e.to_string())? {
        ServerMsg::Status(s) if !s.protection_enabled => println!("✓ fresh install is monitor-only"),
        other => return Err(format!("protection unexpectedly on: {other:?}")),
    }
    let r: ServerMsg = ui.call(&ClientMsg::SetProtection { enabled: true }).map_err(|e| e.to_string())?;
    println!("✓ enable request → {r:?}");
    let r: ServerMsg = agent
        .call(&ClientMsg::Heartbeat { session_locked: false, secure_input: false, idle_ms: 10, mode: InteractionMode::WorkActive, dropped_events: 0, step_up_available: true })
        .map_err(|e| e.to_string())?;
    let pid = match &r {
        ServerMsg::Commands(c) => c.iter().find_map(|c| if let AgentCommand::StepUp { id, purpose: StepUpPurpose::EnableProtection, .. } = c { Some(*id) } else { None }),
        _ => None,
    }
    .ok_or(format!("no EnableProtection step-up: {r:?}"))?;
    let _: ServerMsg = agent.call(&ClientMsg::StepUpResult { id: pid, ok: false, detail: "Canceled".into() }).map_err(|e| e.to_string())?;
    match ui.call::<_, ServerMsg>(&ClientMsg::GetStatus).map_err(|e| e.to_string())? {
        ServerMsg::Status(s) if !s.protection_enabled => println!("✓ cancelled biometric check → locking stays off"),
        other => return Err(format!("{other:?}")),
    }

    let r: ServerMsg = ui.call(&ClientMsg::VerifyOtp { code: "000000".into() }).map_err(|e| e.to_string())?;
    println!("✓ OTP without pending code → {r:?}");

    match ui.call::<_, ServerMsg>(&ClientMsg::GetStatus).map_err(|e| e.to_string())? {
        ServerMsg::Status(s) => {
            println!(
                "✓ status: trust {:.1}, stage {:?}, model {}, guest until {:?}, agent connected {}",
                s.trust, s.stage, s.model_kind, s.guest_until_ms, s.agent_connected
            );
            if s.guest_until_ms.is_none() {
                return Err("guest mode not active after verified step-up".into());
            }
        }
        other => return Err(format!("unexpected: {other:?}")),
    }
    match ui.call::<_, ServerMsg>(&ClientMsg::GetCalibration).map_err(|e| e.to_string())? {
        ServerMsg::Calibration(c) => println!("✓ calibration: {}", c.next_stage_hint),
        other => return Err(format!("unexpected: {other:?}")),
    }
    match ui.call::<_, ServerMsg>(&ClientMsg::GetAuditLog { limit: 20, before_id: None }).map_err(|e| e.to_string())? {
        ServerMsg::AuditLog(entries) => {
            println!("✓ audit log ({} entries):", entries.len());
            for e in entries.iter().take(8) {
                println!("    #{:<3} {:<18} {:?}  {}", e.id, e.kind, e.severity, e.detail);
            }
        }
        other => return Err(format!("unexpected: {other:?}")),
    }
    Ok(())
}

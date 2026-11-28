//! Command-line tools: `evaluate`, `replay`, `selftest`.

use cadence_core::ipc::protocol::{ClientMsg, Role, ServerMsg};
use cadence_core::ml::eval::{evaluate, evaluate_all, EvalReport, SubjectData};
use cadence_core::ml::features::FEATURE_DIM;
use cadence_core::ml::replay::{parse, replay, Columns};
use std::path::{Path, PathBuf};

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn flag_list(args: &[String], name: &str) -> Vec<String> {
    match args.iter().position(|a| a == name) {
        Some(i) => args[i + 1..].iter().take_while(|a| !a.starts_with("--")).cloned().collect(),
        None => vec![],
    }
}

/// Load a `cadenced export-training-data` / `cadenced replay` CSV.
pub fn load_export(path: &Path) -> Result<SubjectData, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut lines = text.lines();
    let head: Vec<&str> = lines.next().ok_or("empty file")?.split(',').collect();
    let col = |n: &str| head.iter().position(|h| *h == n);
    let fcols: Vec<usize> = (0..FEATURE_DIM)
        .map(|i| col(&format!("f{i}")).ok_or(format!("{}: missing column f{i}", path.display())))
        .collect::<Result<_, _>>()?;
    let kcol = col("keystrokes");
    let mut windows = Vec::new();
    for line in lines.filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split(',').collect();
        let v: Option<Vec<f32>> = fcols.iter().map(|&i| f.get(i).and_then(|x| x.parse().ok())).collect();
        if let Some(v) = v {
            let k = kcol.and_then(|i| f.get(i)).and_then(|x| x.parse().ok()).unwrap_or(30);
            windows.push((v, k));
        }
    }
    let name = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    Ok(SubjectData { name, windows })
}

fn print_report(r: &EvalReport) {
    println!("── owner: {} ──", r.owner);
    println!("  windows: train {}, owner test {}, impostor {}", r.owner_train_windows, r.owner_test_windows, r.impostor_windows);
    println!("  window-level EER (Stage-2 IF+LOF): {:.2} %  (similarity threshold {:.3})", r.window_eer * 100.0, r.eer_similarity_threshold);
    println!(
        "  owner stream: {:.2} h simulated → {:.2} false locks/h, {:.2} step-ups/h",
        r.owner_hours_simulated, r.false_locks_per_hour, r.step_ups_per_hour
    );
    println!(
        "  takeovers: {} sessions, locked {:.1} %, time-to-lock median {} / p90 {}",
        r.impostor_sessions,
        r.impostor_lock_rate * 100.0,
        r.median_time_to_lock_s.map(|v| format!("{v:.0} s")).unwrap_or("–".into()),
        r.p90_time_to_lock_s.map(|v| format!("{v:.0} s")).unwrap_or("–".into())
    );
}

/// `cadenced evaluate --owner owner.csv --others a.csv b.csv` or `cadenced evaluate --all DIR` [--json out.json]
pub fn cmd_evaluate(args: &[String]) -> Result<(), String> {
    let reports: Vec<EvalReport> = if let Some(dir) = flag(args, "--all") {
        let mut subjects = Vec::new();
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map_err(|e| format!("{dir}: {e}"))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().map(|x| x == "csv").unwrap_or(false))
            .collect();
        entries.sort();
        for p in entries {
            subjects.push(load_export(&p)?);
        }
        println!("{} subjects loaded from {dir}", subjects.len());
        evaluate_all(&subjects, 1)
    } else {
        let owner = load_export(Path::new(&flag(args, "--owner").ok_or("--owner FILE or --all DIR required")?))?;
        let others: Vec<SubjectData> =
            flag_list(args, "--others").iter().map(|p| load_export(Path::new(p))).collect::<Result<_, _>>()?;
        if others.is_empty() {
            return Err("--others FILE... required (exports from other consenting people)".into());
        }
        evaluate(&owner, &others, 1).into_iter().collect()
    };
    if reports.is_empty() {
        return Err("not enough data: each owner needs ≥ 92 windows (≈ 8 min of activity)".into());
    }
    for r in &reports {
        print_report(r);
    }
    if reports.len() > 1 {
        let n = reports.len() as f64;
        let mean = |f: &dyn Fn(&EvalReport) -> f64| reports.iter().map(f).sum::<f64>() / n;
        println!("══ mean over {} owners ══", reports.len());
        println!("  EER {:.2} %", mean(&|r| r.window_eer as f64) * 100.0);
        println!("  false locks/h {:.2}, step-ups/h {:.2}", mean(&|r| r.false_locks_per_hour), mean(&|r| r.step_ups_per_hour));
        println!("  takeover lock rate {:.1} %", mean(&|r| r.impostor_lock_rate as f64) * 100.0);
    }
    if let Some(out) = flag(args, "--json") {
        std::fs::write(&out, serde_json::to_string_pretty(&reports).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        println!("JSON report written to {out}");
    }
    Ok(())
}

/// `cadenced replay DATA.csv OUT_DIR --subject COL --keycode COL (--press COL --release COL | --timestamp COL --event COL)`
pub fn cmd_replay(args: &[String]) -> Result<(), String> {
    let input = args.get(2).ok_or("usage: cadenced replay DATA.csv OUT_DIR --subject COL --keycode COL ...")?;
    let out_dir = PathBuf::from(args.get(3).ok_or("OUT_DIR required")?);
    let cols = Columns {
        subject: flag(args, "--subject").ok_or("--subject COL required")?,
        keycode: flag(args, "--keycode").ok_or("--keycode COL required")?,
        timestamp: flag(args, "--timestamp"),
        event: flag(args, "--event"),
        press: flag(args, "--press"),
        release: flag(args, "--release"),
    };
    let text = std::fs::read_to_string(input).map_err(|e| format!("{input}: {e}"))?;
    let (subjects, skipped) = parse(&text, &cols)?;
    std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    let mut written = 0;
    for (subject, keys) in &subjects {
        let windows = replay(keys);
        if windows.is_empty() {
            continue;
        }
        let mut s = String::from("ts_ms,slot,weekend,hw,keystrokes");
        for i in 0..FEATURE_DIM {
            s.push_str(&format!(",f{i}"));
        }
        s.push('\n');
        for w in &windows {
            s.push_str(&format!("{},0,0,0,{}", w.end_us / 1000, w.keystrokes));
            for v in &w.vector {
                s.push_str(&format!(",{v}"));
            }
            s.push('\n');
        }
        let safe: String = subject.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
        std::fs::write(out_dir.join(format!("{safe}.csv")), s).map_err(|e| e.to_string())?;
        written += 1;
    }
    println!("{} subjects parsed ({skipped} rows skipped); {written} subject files written to {}", subjects.len(), out_dir.display());
    println!("next: cadenced evaluate --all {}", out_dir.display());
    Ok(())
}

/// `cadenced selftest [--lock]` — run inside the user's session to verify every OS integration.
pub fn cmd_selftest(args: &[String]) -> Result<(), String> {
    use cadence_core::ring::ring;
    use cadence_platform::hooks::{start_input_hooks, HookConfig, HookStats};
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    let mut fails = 0;
    let mut check = |name: &str, r: Result<String, String>, critical: bool| match r {
        Ok(m) => println!("  [PASS] {name:<28} {m}"),
        Err(e) => {
            if critical {
                fails += 1;
            }
            println!("  [{}] {name:<28} {e}", if critical { "FAIL" } else { "WARN" });
        }
    };
    println!("Cadence Guard self-test\n");

    let (producer, mut consumer) = ring(4096);
    let stats = Arc::new(HookStats::default());
    let hooks = start_input_hooks(
        producer,
        HookConfig {
            clock: cadence_platform::MonoClock::new(),
            secure_input: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(AtomicBool::new(false)),
            app_salt: 1,
            stats: stats.clone(),
        },
    );
    match hooks {
        Ok(h) => {
            println!("  … move the mouse / type for 3 seconds");
            std::thread::sleep(std::time::Duration::from_secs(3));
            let n = consumer.clear();
            #[allow(clippy::drop_non_drop)] // HookHandle unhooks on drop on Windows/macOS
            drop(h);
            check(
                "input hooks",
                if n > 0 { Ok(format!("{n} events captured (keys reduced to zones)")) } else { Err("installed, but no events seen — did you move the mouse?".into()) },
                false,
            );
        }
        Err(e) => check("input hooks", Err(e.to_string()), true),
    }
    let flag_ = Arc::new(AtomicBool::new(false));
    check("password-field detection", cadence_platform::spawn_secure_input_watcher(flag_.clone()).map(|_| "watcher running".into()).map_err(|e| e.to_string()), true);
    check(
        "input devices",
        cadence_platform::enumerate_input_devices()
            .map(|d| format!("{} device(s): {}", d.len(), cadence_platform::hardware_profile(&d).label))
            .map_err(|e| e.to_string()),
        false,
    );
    check("keyboard layout", cadence_platform::keyboard_layout().ok_or("unknown".to_string()), false);
    check(
        "foreground app",
        cadence_platform::foreground_app(1).map(|a| format!("{:?}, fullscreen {}", a.category, a.fullscreen)).ok_or("unavailable".to_string()),
        false,
    );
    check("session lock state", cadence_platform::is_session_locked().map(|l| format!("locked = {l}")).map_err(|e| e.to_string()), true);
    check(
        "Windows Hello / Touch ID",
        if cadence_platform::step_up_available() { Ok("available".into()) } else { Err("not set up — step-ups fall back to the OS lock screen".into()) },
        false,
    );
    check(
        "service connection",
        cadence_platform::ipc_client::connect(Role::Ui).and_then(|mut c| match c.call::<_, ServerMsg>(&ClientMsg::GetStatus) {
            Ok(ServerMsg::Status(s)) => Ok(format!("stage {:?}, trust {:.0}, agent connected {}", s.stage, s.trust, s.agent_connected)),
            Ok(o) => Err(format!("unexpected reply {o:?}")),
            Err(e) => Err(e.to_string()),
        }),
        true,
    );
    if args.iter().any(|a| a == "--lock") {
        check("session lock", cadence_platform::lock_session_now().map(|_| "locked".into()).map_err(|e| e.to_string()), true);
    } else {
        println!("  [SKIP] session lock                 run `cadenced selftest --lock` to test locking");
    }
    println!();
    if fails == 0 {
        println!("All critical checks passed.");
        Ok(())
    } else {
        Err(format!("{fails} critical check(s) failed"))
    }
}

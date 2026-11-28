//! Cadence Guard single-file installer / uninstaller for Windows.
//!
//! * `CadenceGuard-Windows-x64.exe`              install (or upgrade) and start
//! * `CadenceGuard-Windows-x64.exe --uninstall`  remove (keeps the encrypted vault unless `--purge`)
//!
//! The embedded manifest requests elevation, so Windows shows the UAC prompt on launch.
#![cfg_attr(not(windows), allow(dead_code))]

const CADENCED: &[u8] = include_bytes!(concat!(env!("CADENCE_PAYLOAD_DIR"), "/cadenced.exe"));
const DASHBOARD: &[u8] = include_bytes!(concat!(env!("CADENCE_PAYLOAD_DIR"), "/cadence-guard.exe"));
const WEBVIEW2: &[u8] = include_bytes!(concat!(env!("CADENCE_PAYLOAD_DIR"), "/WebView2Loader.dll"));

const VERSION: &str = "0.3.0";
const UNINSTALL_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CadenceGuard";

#[cfg(not(windows))]
fn main() {
    eprintln!("This installer only runs on Windows.");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let uninstall = args.iter().any(|a| a == "--uninstall");
    let purge = args.iter().any(|a| a == "--purge");
    let quiet = args.iter().any(|a| a == "--quiet");
    let result = if uninstall { win::uninstall(purge) } else { win::install() };
    match result {
        Ok(msg) => {
            println!("\n{msg}");
            if !quiet {
                win::message_box("Cadence Guard", &msg, false);
            }
        }
        Err(e) => {
            eprintln!("\nERROR: {e}");
            if !quiet {
                win::message_box("Cadence Guard Setup failed", &e, true);
            }
            std::process::exit(1);
        }
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(hwnd: *mut core::ffi::c_void, text: *const u16, caption: *const u16, kind: u32) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn message_box(title: &str, text: &str, error: bool) {
        let kind = if error { 0x10 } else { 0x40 }; // MB_ICONERROR / MB_ICONINFORMATION
        // SAFETY: valid NUL-terminated UTF-16 strings.
        unsafe { MessageBoxW(std::ptr::null_mut(), wide(text).as_ptr(), wide(title).as_ptr(), kind) };
    }

    fn program_dir() -> PathBuf {
        PathBuf::from(std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into())).join("Cadence Guard")
    }

    fn program_data() -> PathBuf {
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())).join("CadenceGuard")
    }

    fn shortcut_path() -> PathBuf {
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()))
            .join(r"Microsoft\Windows\Start Menu\Programs\Cadence Guard.lnk")
    }

    fn run(exe: &str, args: &[&str]) -> Result<(), String> {
        let st = Command::new(exe)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map_err(|e| format!("{exe}: {e}"))?;
        if st.success() {
            Ok(())
        } else {
            Err(format!("{exe} {} exited with {st}", args.join(" ")))
        }
    }

    fn step(s: &str) {
        println!("  • {s}");
    }

    fn stop_existing(dir: &Path) {
        let svc = dir.join("cadenced.exe");
        if svc.exists() {
            step("Stopping existing Cadence Guard service");
            let _ = run(&svc.to_string_lossy(), &["uninstall"]);
        }
        let _ = run("sc.exe", &["stop", "CadenceGuard"]);
        let _ = run("sc.exe", &["delete", "CadenceGuard"]);
        for p in ["cadenced.exe", "cadence-guard.exe"] {
            let _ = run("taskkill.exe", &["/F", "/IM", p]);
        }
        std::thread::sleep(std::time::Duration::from_millis(1500));
    }

    fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
        // Retry briefly: a just-killed process can hold the file for a moment.
        let mut last = String::new();
        for _ in 0..10 {
            match std::fs::write(path, bytes) {
                Ok(()) => return Ok(()),
                Err(e) => last = e.to_string(),
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        Err(format!("writing {}: {last}", path.display()))
    }

    pub fn install() -> Result<String, String> {
        println!("Cadence Guard Setup\n");
        let dir = program_dir();
        stop_existing(&dir);

        step(&format!("Copying files to {}", dir.display()));
        std::fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
        write(&dir.join("cadenced.exe"), CADENCED)?;
        write(&dir.join("cadence-guard.exe"), DASHBOARD)?;
        write(&dir.join("WebView2Loader.dll"), WEBVIEW2)?;
        let me = std::env::current_exe().map_err(|e| e.to_string())?;
        let uninstaller = dir.join("Uninstall Cadence Guard.exe");
        if me != uninstaller {
            std::fs::copy(&me, &uninstaller).map_err(|e| format!("copying uninstaller: {e}"))?;
        }

        step("Locking down program folder (standard users: read/execute only)");
        let d = dir.to_string_lossy().to_string();
        run(
            "icacls.exe",
            &[&d, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX"],
        )?;

        std::fs::create_dir_all(program_data().join("models")).map_err(|e| e.to_string())?;

        step("Registering and starting the Cadence Guard service");
        run(&dir.join("cadenced.exe").to_string_lossy(), &["install"])?;

        step("Creating Start menu shortcut");
        let ps = format!(
            "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{}');$s.TargetPath='{}';$s.WorkingDirectory='{}';$s.Description='Cadence Guard dashboard';$s.Save()",
            shortcut_path().display(),
            dir.join("cadence-guard.exe").display(),
            dir.display()
        );
        if let Err(e) = run("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", &ps]) {
            println!("    (shortcut skipped: {e})");
        }

        step("Registering in Settings › Apps");
        let un = format!("\"{}\" --uninstall", uninstaller.display());
        let icon = dir.join("cadence-guard.exe").to_string_lossy().to_string();
        for (name, kind, val) in [
            ("DisplayName", "REG_SZ", "Cadence Guard"),
            ("DisplayVersion", "REG_SZ", VERSION),
            ("Publisher", "REG_SZ", "Cadence Guard"),
            ("UninstallString", "REG_SZ", un.as_str()),
            ("DisplayIcon", "REG_SZ", icon.as_str()),
            ("InstallLocation", "REG_SZ", d.as_str()),
            ("NoModify", "REG_DWORD", "1"),
            ("NoRepair", "REG_DWORD", "1"),
        ] {
            let _ = run("reg.exe", &["add", UNINSTALL_KEY, "/v", name, "/t", kind, "/d", val, "/f"]);
        }

        step("Opening the dashboard");
        // explorer.exe launches it un-elevated, as the logged-in user.
        let _ = Command::new("explorer.exe").arg(dir.join("cadence-guard.exe")).spawn();

        Ok("Cadence Guard is installed in MONITOR-ONLY mode: it learns and shows what it would do, but it will NOT lock this PC.\n\n\
            • Locking stays off until you turn it on in the dashboard, and that requires Windows Hello (PIN/face/fingerprint).\n\
            • Safety limits: at most 3 automatic locks per 30 minutes, then it turns locking off by itself.\n\
            • Emergency off switch (administrator): \"C:\\Program Files\\Cadence Guard\\cadenced.exe\" disable — or start Windows in Safe Mode.\n\n\
            Before turning locking on, make sure you know your BitLocker recovery key (aka.ms/myrecoverykey).\n\
            Your normal Windows password always unlocks the PC. Uninstall from Settings › Apps."
            .into())
    }

    pub fn uninstall(purge: bool) -> Result<String, String> {
        println!("Removing Cadence Guard\n");
        let dir = program_dir();
        stop_existing(&dir);
        step("Removing shortcut and Apps entry");
        let _ = std::fs::remove_file(shortcut_path());
        let _ = run("reg.exe", &["delete", UNINSTALL_KEY, "/f"]);
        step("Deleting program files");
        for f in ["cadenced.exe", "cadence-guard.exe", "WebView2Loader.dll", "onnxruntime.dll"] {
            let _ = std::fs::remove_file(dir.join(f));
        }
        if purge {
            step("Deleting encrypted vault, sealed key and models");
            let _ = std::fs::remove_dir_all(program_data());
        }
        // This exe may be the uninstaller inside `dir`: delete it after we exit.
        let cmd = format!("ping 127.0.0.1 -n 3 >nul & rmdir /s /q \"{}\"", dir.display());
        let _ = Command::new("cmd.exe").args(["/C", &cmd]).creation_flags(CREATE_NO_WINDOW).spawn();
        Ok(if purge {
            "Cadence Guard and all its data were removed.".into()
        } else {
            "Cadence Guard was removed. Your encrypted profile was kept in C:\\ProgramData\\CadenceGuard (run with --uninstall --purge to delete it).".into()
        })
    }
}

// Embeds the payload (built by `cargo zigbuild --target x86_64-pc-windows-gnu`) and,
// for Windows targets, compiles the icon/manifest/version resource and links it.
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let payload = std::env::var("CADENCE_PAYLOAD_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| manifest_dir.join("../target/x86_64-pc-windows-gnu/release"));
    for f in ["cadenced.exe", "cadence-guard.exe", "WebView2Loader.dll"] {
        let p = payload.join(f);
        assert!(p.exists(), "payload file missing: {} (build the Windows binaries first)", p.display());
        println!("cargo:rerun-if-changed={}", p.display());
    }
    println!("cargo:rustc-env=CADENCE_PAYLOAD_DIR={}", payload.display());

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // Icon, version info and the requireAdministrator manifest. embed-resource uses
        // rc.exe on MSVC and windres on GNU/cross builds.
        embed_resource::compile("res/installer.rc", embed_resource::NONE)
            .manifest_required()
            .expect("compiling Windows resources");
        println!("cargo:rerun-if-changed=res");
    }
}

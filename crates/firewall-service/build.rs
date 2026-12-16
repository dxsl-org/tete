//! Place the YARA rule pack next to the built executables and stamp `tete-service.exe` with
//! its version resource.
//!
//! `tete-service` loads `tete-rules.pack` from its own directory (the pack is deliberately
//! not embedded in the exe, see `filescan::RULE_PACK_FILE`). Copying it into the profile
//! directory (`target/<profile>/`) makes `cargo run`, tests (`deps/`) and examples find it,
//! and gives packaging a single place to pick it up from.

use std::path::{Path, PathBuf};

const PACK_SOURCE: &str = "data/yara_pack.bin";
const PACK_NAME: &str = "tete-rules.pack";

fn main() {
    println!("cargo:rerun-if-changed={PACK_SOURCE}");
    println!("cargo:rerun-if-changed=build.rs");
    stamp_version("Tete firewall service");
    copy_pack();
}

/// Embed the Windows version resource. Code signing (SignPath) requires every signed binary to
/// carry the same ProductName and ProductVersion, so both come from here, not from the crate
/// name (`firewall-service`).
fn stamp_version(description: &str) {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let version = env!("CARGO_PKG_VERSION");
    let mut res = winresource::WindowsResource::new();
    res.set("ProductName", "Tete")
        .set("FileDescription", description)
        .set("CompanyName", "DXSL")
        .set(
            "LegalCopyright",
            "Copyright (c) 2025-2026 DXSL. MIT OR Apache-2.0",
        )
        .set("ProductVersion", version)
        .set("FileVersion", version);
    if let Err(e) = res.compile() {
        panic!("cannot embed the version resource (needs rc.exe from the Windows SDK): {e}");
    }
}

fn copy_pack() {
    let Some(out_dir) = std::env::var_os("OUT_DIR").map(PathBuf::from) else {
        println!("cargo:warning=OUT_DIR not set; {PACK_NAME} not copied");
        return;
    };
    // OUT_DIR = <target>/<profile>/build/<pkg>-<hash>/out
    let Some(profile_dir) = out_dir.ancestors().nth(3) else {
        println!("cargo:warning=unexpected OUT_DIR layout; {PACK_NAME} not copied");
        return;
    };
    let source = Path::new(PACK_SOURCE);
    if !source.is_file() {
        println!("cargo:warning={PACK_SOURCE} missing; YARA will only use built-in rules");
        return;
    }
    let target = profile_dir.join(PACK_NAME);
    if let Err(e) = std::fs::copy(source, &target) {
        println!(
            "cargo:warning=cannot copy {PACK_NAME} to {}: {e}",
            target.display()
        );
    }
}

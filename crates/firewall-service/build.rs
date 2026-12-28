//! Stamp `tete-service.exe` with its Windows version resource.
//!
//! The YARA rule pack is not part of the build: it is DRL-licensed, published separately in
//! `dxsl-org/tete-rules` and downloaded at run time (development builds also find a local
//! `data/yara_pack.bin`, see `filescan::rule_pack_path`).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    stamp_version("Tete Security service");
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
    res.set("ProductName", "Tete Security")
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

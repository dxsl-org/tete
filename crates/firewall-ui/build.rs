//! Stamp `tete.exe` with its Windows version resource.
//!
//! Code signing (SignPath) requires every signed binary to carry the same ProductName and
//! ProductVersion; keep this in sync with `crates/firewall-service/build.rs`.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let version = env!("CARGO_PKG_VERSION");
    let mut res = winresource::WindowsResource::new();
    res.set("ProductName", "Tete")
        .set("FileDescription", "Tete firewall")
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

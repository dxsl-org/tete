//! Place the YARA rule pack next to the built executables.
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

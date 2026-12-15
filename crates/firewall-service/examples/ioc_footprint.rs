//! Measure the cost of Tete's built-in IOC database: load time, process memory, scan speed.
//!
//! `cargo run --release -p firewall-service --example ioc_footprint -- [file-to-scan ...]`

use std::time::Instant;

use firewall_service::filescan::{scan_file, IocDatabase, ScanDepth};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::GetCurrentProcess;

fn private_mb() -> f64 {
    let mut c = PROCESS_MEMORY_COUNTERS {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    // SAFETY: `c` is a properly sized, writable PROCESS_MEMORY_COUNTERS and the pseudo handle
    // of the current process is always valid.
    let _ = unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) };
    c.PagefileUsage as f64 / 1048576.0
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--breakdown") {
        use firewall_service::filescan::{pack_cipher, rule_pack_path};
        use firewall_service::yara::RuleSet;
        let m0 = private_mb();
        let raw = std::fs::read(rule_pack_path().expect("pack")).expect("read");
        let text = String::from_utf8(pack_cipher(&raw)).expect("utf8");
        drop(raw);
        let m1 = private_mb();
        let (set, _) = RuleSet::compile(&[&text]);
        let m2 = private_mb();
        drop(text);
        let m3 = private_mb();
        println!(
            "source text +{:.1} MB, compiled set +{:.1} MB, after dropping text {:.1} MB ({} rules)",
            m1 - m0,
            m2 - m1,
            m3 - m0,
            set.rule_count()
        );
        let (ac, toks, n) = set.memory_report();
        println!(
            "automata {:.1} MB, pattern tokens {:.1} MB ({n} patterns)",
            ac as f64 / 1048576.0,
            toks as f64 / 1048576.0
        );
        return;
    }
    let before = private_mb();
    let t0 = Instant::now();
    let db = IocDatabase::builtin();
    let load = t0.elapsed();
    let after = private_mb();
    println!(
        "builtin: {} rules, {} hashes, load {:.0} ms, private memory +{:.1} MB",
        db.rule_count(),
        db.hash_count(),
        load.as_secs_f64() * 1000.0,
        after - before
    );
    for path in std::env::args().skip(1) {
        let t = Instant::now();
        let v = scan_file(std::path::Path::new(&path), &db, ScanDepth::Full);
        let len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        println!(
            "{path}: {:.1} MB in {:.0} ms → {v:?}",
            len as f64 / 1048576.0,
            t.elapsed().as_secs_f64() * 1000.0
        );
    }
}

//! Measure how much of a YARA rule collection Tete's YARA-lite engine accepts.
//!
//! Usage: `cargo run --release -p firewall-service --example yara_compat -- <dir> [--errors]`
//!
//! Prints the number of rules found / compiled and a histogram of rejection reasons, so the
//! engine can be extended where it matters most and seed rule packs can be filtered.

use std::collections::BTreeMap;
use std::path::Path;

use firewall_service::yara::{Bytes, RuleSet};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(dir) = args.next() else {
        eprintln!("usage: yara_compat <dir-with-.yar-files> [--errors]");
        std::process::exit(2);
    };
    let rest: Vec<String> = args.collect();
    let show_errors = rest.iter().any(|a| a == "--errors");
    let profile = rest
        .iter()
        .position(|a| a == "--profile")
        .and_then(|i| rest.get(i + 1).cloned());

    let mut all_sources: Vec<String> = Vec::new();
    let mut declared = 0usize;
    let mut compiled = 0usize;
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut files: Vec<_> = std::fs::read_dir(Path::new(&dir))
        .map(|rd| rd.filter_map(Result::ok).map(|e| e.path()).collect())
        .unwrap_or_default();
    files.sort();
    for path in files {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "yar" | "yara") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let src = String::from_utf8_lossy(&bytes);
        declared += src
            .lines()
            .map(str::trim_start)
            .filter(|l| {
                l.starts_with("rule ") || l.starts_with("private rule ") || l.starts_with("global ")
            })
            .count();
        let (set, errors) = RuleSet::compile(&[&src]);
        all_sources.push(src.clone().into_owned());
        compiled += set.rule_count();
        for e in errors {
            if show_errors {
                println!("{}: {e}", path.display());
            }
            let msg = e.split_once(": ").map_or(e.as_str(), |(_, m)| m);
            let msg = msg.split(" [rule ").next().unwrap_or(msg);
            // Collapse per-string details ("string $a is too long") into one bucket.
            let key: String = msg
                .split_whitespace()
                .map(|w| {
                    if w.starts_with('$') || w.starts_with('\'') {
                        "_"
                    } else {
                        w
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            *reasons.entry(key).or_default() += 1;
        }
    }
    println!("rules declared: {declared}, compiled: {compiled}");
    if let Some(target) = profile {
        let refs: Vec<&str> = all_sources.iter().map(String::as_str).collect();
        let (set, _) = RuleSet::compile(&refs);
        let data = std::fs::read(&target).expect("read profile target");
        let src = Bytes(&data);
        let t0 = std::time::Instant::now();
        let mut s = set.begin();
        for c in data.chunks(1 << 20) {
            s.feed(c, &src);
        }
        println!(
            "profile {target}: {:.2}s, aborted={}",
            t0.elapsed().as_secs_f64(),
            s.aborted()
        );
        for (rule, idx, cost) in s.hot_patterns(15) {
            println!("{cost:10}  {rule} string#{idx}");
        }
    }
    let mut sorted: Vec<_> = reasons.into_iter().collect();
    sorted.sort_by_key(|&(_, n)| std::cmp::Reverse(n));
    for (reason, n) in sorted.iter().take(40) {
        println!("{n:6}  {reason}");
    }
}

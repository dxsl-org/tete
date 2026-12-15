//! Build Tete's built-in YARA rule pack from a public rule collection, filtered for false
//! positives on a clean corpus.
//!
//! ```text
//! cargo run --release -p firewall-service --example yara_pack -- \
//!     --rules <dir-with-.yar> --clean <dir> [--clean <dir> ...] \
//!     [--max-files N] [--out crates/firewall-service/data]
//! ```
//!
//! Steps:
//! 1. keep rules YARA-lite compiles, whose license is the collection's default (rules with a
//!    different `license` meta are dropped) and which do not only target non-PE files;
//! 2. scan every file of the clean corpus (≤ 32 MiB each) and drop rules that fire on it,
//!    plus every rule depending on a dropped rule;
//! 3. write `yara_pack.bin` (rule text encrypted with `filescan::pack_cipher`, one section
//!    per source file, so Tete's exe never contains the plain signatures) and `yara_pack.txt` (the report: counts, timing,
//!    dropped rules).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use firewall_service::filescan::{pack_cipher, RULE_PACK_SEP as SEP};
use firewall_service::yara::{analyze, Bytes, RuleSet};

const MAX_FILE: u64 = 32 * 1024 * 1024;

/// Collection categories that do not target Windows executables.
const SKIP_PREFIXES: &[&str] = &["vul_", "log_"];
const SKIP_CONTAINS: &[&str] = &["webshell", "log4j"];

struct Src {
    file: String,
    text: String,
}

fn list(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>, max: usize) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.path());
    for e in entries {
        if out.len() >= max {
            return;
        }
        let p = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            list(&p, exts, out, max);
        } else if exts.is_empty()
            || p.extension()
                .and_then(|x| x.to_str())
                .is_some_and(|x| exts.iter().any(|e| e.eq_ignore_ascii_case(x)))
        {
            out.push(p);
        }
    }
}

fn main() {
    let mut rules_dir = None;
    let mut clean: Vec<PathBuf> = Vec::new();
    let mut max_files = 20_000usize;
    let mut out_dir = PathBuf::from("crates/firewall-service/data");
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--rules" => rules_dir = args.next().map(PathBuf::from),
            "--clean" => clean.extend(args.next().map(PathBuf::from)),
            "--max-files" => {
                max_files = args
                    .next()
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(max_files)
            }
            "--out" => out_dir = args.next().map(PathBuf::from).unwrap_or(out_dir),
            _ => {
                eprintln!("unknown argument {a}");
                std::process::exit(2);
            }
        }
    }
    let Some(rules_dir) = rules_dir else {
        eprintln!("--rules <dir> is required");
        std::process::exit(2);
    };

    // 1. Select rules per source file.
    let mut files = Vec::new();
    list(&rules_dir, &["yar", "yara"], &mut files, usize::MAX);
    let mut sources: Vec<Src> = Vec::new();
    let mut declared = 0;
    let mut skipped_license = 0;
    for f in files {
        let name = f
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if SKIP_PREFIXES.iter().any(|p| name.starts_with(p))
            || SKIP_CONTAINS.iter().any(|p| name.contains(p))
        {
            continue;
        }
        let Ok(bytes) = std::fs::read(&f) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let (infos, _errors) = analyze(&text);
        declared += infos.len();
        let mut keep: Vec<&str> = Vec::new();
        let ok: HashSet<&str> = infos
            .iter()
            .filter(|i| {
                let body = &text[i.span.clone()];
                let foreign =
                    body.contains("license =") && !body.contains("Detection Rule License");
                if foreign {
                    skipped_license += 1;
                }
                !foreign
            })
            .map(|i| i.name.as_str())
            .collect();
        for i in &infos {
            if ok.contains(i.name.as_str()) && i.deps.iter().all(|d| ok.contains(d.as_str())) {
                keep.push(&text[i.span.clone()]);
            }
        }
        if !keep.is_empty() {
            let imports = if text.contains("import \"pe\"") {
                "import \"pe\"\n"
            } else {
                ""
            };
            sources.push(Src {
                file: name,
                text: format!("{imports}{}", keep.join("\n")),
            });
        }
    }

    // 2. False-positive pass.
    let mut corpus = Vec::new();
    for d in &clean {
        list(
            d,
            &["exe", "dll", "sys", "scr", "cpl", "ocx", "com"],
            &mut corpus,
            max_files,
        );
    }
    let mut dropped: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let mut dropped_slow: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let mut scanned_bytes = 0u64;
    let mut scanned_files = 0usize;
    let mut scan_secs = 0f64;
    let mut ac_secs = 0f64;
    for round in 0..3 {
        let refs: Vec<&str> = sources.iter().map(|s| s.text.as_str()).collect();
        let t0 = Instant::now();
        let (set, errors) = RuleSet::compile(&refs);
        ac_secs = t0.elapsed().as_secs_f64();
        if !errors.is_empty() {
            eprintln!(
                "round {round}: {} compile errors (first: {})",
                errors.len(),
                errors[0]
            );
        }
        eprintln!(
            "round {round}: {} rules, compile {:.2}s, scanning {} clean files",
            set.rule_count(),
            ac_secs,
            corpus.len()
        );
        let mut fp: HashMap<String, (usize, String)> = HashMap::new();
        let mut slow: HashMap<String, (usize, String)> = HashMap::new();
        scanned_bytes = 0;
        scanned_files = 0;
        let t1 = Instant::now();
        for p in &corpus {
            let Ok(meta) = std::fs::metadata(p) else {
                continue;
            };
            if meta.len() > MAX_FILE || meta.len() == 0 {
                continue;
            }
            let Ok(data) = std::fs::read(p) else { continue };
            scanned_bytes += data.len() as u64;
            scanned_files += 1;
            let src = Bytes(&data);
            let mut s = set.begin();
            for c in data.chunks(1 << 20) {
                s.feed(c, &src);
            }
            if s.aborted() {
                eprintln!("  budget exhausted on {}", p.display());
            }
            // Strings too expensive on clean software are useless there: drop their rules.
            for name in s.degraded_rules() {
                let e = slow.entry(name).or_insert((0, p.display().to_string()));
                e.0 += 1;
            }
            for hit in s.finish(&src, Some(p)) {
                let e = fp.entry(hit.name).or_insert((0, p.display().to_string()));
                e.0 += 1;
            }
        }
        scan_secs = t1.elapsed().as_secs_f64();
        eprintln!(
            "  {} files, {:.0} MiB in {:.1}s, {} rules fired, {} rules too slow",
            scanned_files,
            scanned_bytes as f64 / 1048576.0,
            scan_secs,
            fp.len(),
            slow.len()
        );
        if fp.is_empty() && slow.is_empty() {
            break;
        }
        // Drop the noisy / slow rules (and dependants) and rebuild the sources.
        let bad: HashSet<String> = fp.keys().chain(slow.keys()).cloned().collect();
        dropped.extend(fp);
        dropped_slow.extend(slow);
        for s in &mut sources {
            let (infos, _) = analyze(&s.text);
            let mut gone: HashSet<&str> = infos
                .iter()
                .filter(|i| bad.contains(&i.name))
                .map(|i| i.name.as_str())
                .collect();
            loop {
                let before = gone.len();
                for i in &infos {
                    if i.deps.iter().any(|d| gone.contains(d.as_str())) {
                        gone.insert(i.name.as_str());
                    }
                }
                if gone.len() == before {
                    break;
                }
            }
            let imports = if s.text.starts_with("import \"pe\"") {
                "import \"pe\"\n"
            } else {
                ""
            };
            let kept: Vec<&str> = infos
                .iter()
                .filter(|i| !gone.contains(i.name.as_str()))
                .map(|i| &s.text[i.span.clone()])
                .collect();
            s.text = format!("{imports}{}", kept.join("\n"));
        }
        sources.retain(|s| s.text.contains("rule "));
    }

    // 3. Write the pack and report.
    let refs: Vec<&str> = sources.iter().map(|s| s.text.as_str()).collect();
    let (set, _) = RuleSet::compile(&refs);
    let mut pack = String::from(
        "// Tete built-in YARA-lite pack. Rules from Florian Roth's signature-base\n\
         // (https://github.com/Neo23x0/signature-base), licensed under the Detection Rule\n\
         // License 1.1 (https://github.com/Neo23x0/signature-base/blob/master/LICENSE).\n\
         // Rule authors are kept in each rule's meta and shown in Tete's match messages.\n",
    );
    for s in &sources {
        pack.push_str(SEP);
        pack.push_str(&s.file);
        pack.push('\n');
        pack.push_str(&s.text);
        pack.push('\n');
    }
    std::fs::create_dir_all(&out_dir).expect("create output dir");
    let masked = pack_cipher(pack.as_bytes());
    std::fs::write(out_dir.join("yara_pack.bin"), &masked).expect("write pack");

    let mut report = format!(
        "rules declared (PE-relevant files): {declared}\n\
         dropped for foreign license: {skipped_license}\n\
         dropped for false positives: {}\n\
         dropped as too slow on clean files: {}\n\
         shipped: {} rules in {} sources, {} KiB\n\
         compile: {ac_secs:.2}s\n\
         clean corpus: {scanned_files} files, {:.0} MiB scanned in {scan_secs:.1}s ({:.0} MiB/s)\n\n\
         false positives (rule: hits, first file):\n",
        dropped.len(),
        dropped_slow.len(),
        set.rule_count(),
        sources.len(),
        masked.len() / 1024,
        scanned_bytes as f64 / 1048576.0,
        scanned_bytes as f64 / 1048576.0 / scan_secs.max(0.001),
    );
    for (rule, (n, file)) in &dropped {
        report.push_str(&format!("  {rule}: {n} ({file})\n"));
    }
    report.push_str("\ntoo slow (rule: files, first file):\n");
    for (rule, (n, file)) in &dropped_slow {
        report.push_str(&format!("  {rule}: {n} ({file})\n"));
    }
    std::fs::write(out_dir.join("yara_pack.txt"), &report).expect("write report");
    print!("{report}");
}

//! Offline file IOC scanner: SHA-256 malware-hash lookup plus a lightweight YARA subset.
//!
//! Designed to be as cheap as possible while staying a *risk signal* (not an antivirus):
//! - only the images of running processes and autostart entries are scanned — never whole
//!   drives, never on access;
//! - Microsoft-signed files are skipped, vendor-signed files are only hashed, YARA rules run
//!   only on unsigned / invalidly signed files up to [`YARA_MAX_BYTES`];
//! - each file is read **once** in 1 MiB chunks: the same pass feeds SHA-256 and a single
//!   Aho-Corasick automaton built from the fixed "atoms" of every rule string;
//! - verdicts are cached per path and re-validated (size + mtime) at most every
//!   [`RECHECK_AFTER`]; the worker thread runs in Windows background mode (low CPU and I/O
//!   priority).
//!
//! Rules are evaluated by the in-house YARA-lite engine in [`crate::yara`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::platform::TrustVerifier;
use crate::trust_types::SignatureStatus;
use crate::yara::{BorrowedFileSource, RuleHit, RuleSet};

/// Files above this size are only hashed, never rule-scanned.
pub const YARA_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// Files above this size are skipped entirely.
pub const HASH_MAX_BYTES: u64 = 512 * 1024 * 1024;
/// How long a cached verdict is trusted before the file's size/mtime are checked again.
pub const RECHECK_AFTER: Duration = Duration::from_secs(120);

const CHUNK: usize = 1024 * 1024;
const CACHE_LIMIT: usize = 8192;
const QUEUE_LIMIT: usize = 512;
const MAX_IMPORT_TEXT_BYTES: usize = 4 * 1024 * 1024;
const MAX_USER_YARA_SOURCES: usize = 64;
/// Upper bound on stored hash IOCs (keeps memory around 40 MB worst case).
pub const MAX_HASHES: usize = 400_000;

/// Returns `true` only for local, non-UNC regular files (rejecting SMB UNC paths, Win32
/// device paths, POSIX FIFOs/pipes/sockets, and symlinks so the background worker can
/// never stall or leak NTLM hashes over the network).
fn is_safe_regular_local_file(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        // Allow local verbatim drive paths `\\?\C:\...`, reject `\\?\UNC\...` and `\\server\...`.
        let rest = trimmed.strip_prefix(r"\\?\");
        let is_local_drive = rest.is_some_and(|r| {
            let b = r.as_bytes();
            b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
        });
        if !is_local_drive {
            return false;
        }
    }
    std::fs::symlink_metadata(trimmed).is_ok_and(|m| m.file_type().is_file())
}

/// Conservative built-in rules. Strings are written as hex on purpose so Tete's own binary
/// never contains the plain-text signatures it hunts for.
const BUILTIN_RULES: &str = r#"
rule Tete_XMRig_CoinMiner {
  strings:
    $pool = { 73 74 72 61 74 75 6D 2B 74 63 70 3A 2F 2F }
    $donate = { 64 6F 6E 61 74 65 2D 6C 65 76 65 6C }
    $name = { 78 6D 72 69 67 }
    $algo = { 72 61 6E 64 6F 6D 78 }
  condition:
    uint16(0) == 0x5A4D and $pool and 2 of ($donate, $name, $algo)
}

rule Tete_Mimikatz_CredentialTheft {
  strings:
    $author = { 67 00 65 00 6E 00 74 00 69 00 6C 00 6B 00 69 00 77 00 69 00 }
    $module = { 73 00 65 00 6B 00 75 00 72 00 6C 00 73 00 61 00 }
    $cmd = { 6C 00 6F 00 67 00 6F 00 6E 00 50 00 61 00 73 00 73 00 77 00 6F 00 72 00 64 00 73 00 }
  condition:
    uint16(0) == 0x5A4D and 2 of them
}

rule Tete_CobaltStrike_Beacon {
  strings:
    $pipe = { 25 63 25 63 25 63 25 63 25 63 25 63 25 63 25 63 25 63 4D 53 53 45 2D 25 64 2D 73 65 72 76 65 72 }
    $loader = { 52 65 66 6C 65 63 74 69 76 65 4C 6F 61 64 65 72 }
  condition:
    uint16(0) == 0x5A4D and all of them
}
"#;

// ---------------------------------------------------------------------------------------
// IOC database (hashes + rules)
// ---------------------------------------------------------------------------------------

/// `true` for risk reasons produced by this module (hash IOC or YARA-lite hit).
pub fn is_ioc_reason(reason: &str) -> bool {
    reason.starts_with("Known malware hash") || reason.starts_with("YARA rule match: ")
}

/// `true` when `text` looks like YARA source rather than a list of indicators.
pub fn looks_like_yara(text: &str) -> bool {
    text.contains('{') && text.contains("condition") && text.split_whitespace().any(|w| w == "rule")
}

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn hex_prefix(d: &[u8; 32]) -> String {
    d[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// Seed hash pack embedded at build time: `sha256;tag` lines XOR-masked with [`SEED_MASK`]
/// so tool names never appear as plain strings in Tete's binary (AV false positives).
const SEED_HASHES_MASKED: &[u8] = include_bytes!("../../firewall-service/data/seed_hashes.bin");
const SEED_MASK: u8 = 0xA5;

/// File name of the YARA-lite rule pack (signature-base subset filtered for false positives by
/// `examples/yara_pack.rs`, encrypted with [`pack_cipher`]).
///
/// It is not part of Tete's source or release zip: the rules are under the Detection Rule
/// License, not an OSI license, so they live in the separate `dxsl-org/tete-rules` repository
/// and are downloaded on demand into `<data dir>/threat_feeds/` (see
/// [`crate::feeds::update_rule_pack`]). It is never embedded in the exe either: a 6 MB blob of
/// malware signatures gets Tete itself flagged by ML-based AV engines.
pub const RULE_PACK_FILE: &str = "tete-rules.pack";
/// Section separator inside the decrypted rule pack.
pub const RULE_PACK_SEP: &str = "\n//@@tete-source ";

/// Symmetric keystream cipher (xorshift64*) for embedded rule data. Not for secrecy: AV
/// engines brute-force single-byte XOR and would otherwise see thousands of malware
/// signatures inside Tete's own executable and flag it.
pub fn pack_cipher(data: &[u8]) -> Vec<u8> {
    let mut state: u64 = 0x7E7E_5EED_C0DE_F00D;
    data.iter()
        .map(|&b| {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            b ^ (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
        })
        .collect()
}

/// Where a downloaded rule pack is stored for the data directory `data_dir`.
pub fn downloaded_rule_pack_path(data_dir: &Path) -> PathBuf {
    data_dir.join("threat_feeds").join(RULE_PACK_FILE)
}

/// Rule pack without a data directory: in debug/test builds, falls back to the crate's
/// `data/yara_pack.bin` (git-ignored development fixture). Release builds never auto-load
/// an unverified pack sitting beside the executable.
pub fn rule_pack_path() -> Option<PathBuf> {
    find_rule_pack(None)
}

/// First existing rule pack: `<data_dir>/threat_feeds/tete-rules.pack`, plus the git-ignored
/// `data/yara_pack.bin` in test/debug builds.
fn find_rule_pack(data_dir: Option<&Path>) -> Option<PathBuf> {
    let downloaded = data_dir.map(downloaded_rule_pack_path);
    #[cfg(any(test, debug_assertions))]
    let dev = [
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../firewall-service/data")
            .join("yara_pack.bin"),
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("data")
            .join("yara_pack.bin"),
    ];
    #[cfg(not(any(test, debug_assertions)))]
    let dev: [PathBuf; 0] = [];

    downloaded.into_iter().chain(dev).find(|p| p.is_file())
}

/// Synthetic minimal clean PE buffer used by [`verify_rule_pack_canary`] to detect poisoned or
/// overly broad catch-all rule packs (e.g., `condition: true` or `$mz = "This program"`).
fn synthetic_clean_pe_canary() -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    buf[0] = b'M';
    buf[1] = b'Z';
    let msg = b"This program cannot be run in DOS mode.\r\r\n$";
    buf[0x4E..0x4E + msg.len()].copy_from_slice(msg);
    buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    buf[0x80..0x84].copy_from_slice(b"PE\0\0");
    // Machine = AMD64 (0x8664), NumberOfSections = 1, SizeOfOptionalHeader = 0xF0, Characteristics = 0x0022
    buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    buf[0x94..0x96].copy_from_slice(&0x00F0u16.to_le_bytes());
    buf[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
    // Optional header magic = PE32+ (0x20B)
    buf[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());
    buf
}

/// Synthetic minimal clean 64-bit ELF binary buffer so broad catch-all YARA rules are caught on
/// Linux/Unix hosts as well as Windows PE hosts.
fn synthetic_clean_elf_canary() -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (PIE)
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf
}

fn scan_canary_file(set: &RuleSet, path: &Path, label: &str) -> Result<(), String> {
    if !path.is_file() {
        return Ok(());
    }
    if let Ok(file) = std::fs::File::open(path) {
        if let Ok(md) = file.metadata() {
            let size = md.len();
            if size <= YARA_MAX_BYTES {
                let src = BorrowedFileSource::new(&file, size);
                let mut scan = set.begin();
                let mut buf = vec![0u8; CHUNK];
                let mut off = 0u64;
                while off < size {
                    let Ok(n) = file_read_at(&file, &mut buf, off) else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    scan.feed(&buf[..n], &src);
                    off += n as u64;
                }
                let hits = scan.finish(&src, Some(path));
                if let Some(first) = hits.first() {
                    return Err(format!(
                        "Rule pack failed {label} canary check (fired '{}')",
                        first.name
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Verify that a compiled YARA [`RuleSet`] does not false-match on a clean synthetic PE/ELF,
/// Tete's own executable, or `ntdll.dll`. Prevents poisoned catch-all rule packs from
/// triggering mass auto-quarantine.
pub fn verify_rule_pack_canary(set: &RuleSet) -> Result<(), String> {
    let canary = synthetic_clean_pe_canary();
    let hits = set.scan_bytes(&canary, Some(Path::new("canary.exe")));
    if let Some(first) = hits.first() {
        return Err(format!(
            "Rule pack failed clean-PE canary check (fired '{}')",
            first.name
        ));
    }

    let elf_canary = synthetic_clean_elf_canary();
    let elf_hits = set.scan_bytes(&elf_canary, Some(Path::new("/usr/bin/canary")));
    if let Some(first) = elf_hits.first() {
        return Err(format!(
            "Rule pack failed clean-ELF canary check (fired '{}')",
            first.name
        ));
    }

    #[cfg(windows)]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let ntdll = PathBuf::from(format!(r"{sys_root}\System32\ntdll.dll"));
        scan_canary_file(set, &ntdll, "ntdll.dll")?;
    }
    #[cfg(unix)]
    {
        let sys_elf = [Path::new("/usr/bin/env"), Path::new("/bin/sh")]
            .into_iter()
            .find(|p| p.is_file());
        if let Some(p) = sys_elf {
            scan_canary_file(set, p, "system-elf")?;
        }
    }
    Ok(())
}

/// Decrypt a rule pack and split it into its sources.
pub fn decode_rule_pack(masked: &[u8]) -> Vec<String> {
    let plain = pack_cipher(masked);
    let text = String::from_utf8_lossy(&plain);
    text.split(RULE_PACK_SEP)
        .skip(1)
        .map(|s| s.split_once('\n').map_or("", |(_, body)| body).to_string())
        .filter(|s| !s.trim().is_empty())
        .collect()
}

/// Decrypted rule pack split into its sources (empty when no pack is present).
fn rule_pack_sources(data_dir: Option<&Path>) -> Vec<String> {
    let Some(path) = find_rule_pack(data_dir) else {
        tracing::info!("YARA rule pack {RULE_PACK_FILE} not installed; using built-in rules only");
        return Vec::new();
    };
    match std::fs::read(&path) {
        Ok(masked) => decode_rule_pack(&masked),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "Cannot read YARA rule pack");
            Vec::new()
        }
    }
}

fn seed_hashes_text() -> String {
    let plain: Vec<u8> = SEED_HASHES_MASKED.iter().map(|b| b ^ SEED_MASK).collect();
    String::from_utf8_lossy(&plain).into_owned()
}

/// Parse one indicator line: plain SHA-256, `sha256 ; tag`, `sha256  file`, or a
/// MalwareBazaar CSV export row (`"first_seen","sha256",...,"signature",...`).
pub fn parse_hash_line(line: &str) -> Option<([u8; 32], String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let digest = line
        .split(|c: char| !c.is_ascii_alphanumeric())
        .find_map(decode_hex32)?;
    let tag = if let Some((_, t)) = line.split_once(';') {
        t.trim().to_string()
    } else if line.starts_with('"') {
        line.split(',')
            .nth(8)
            .map(|f| f.trim().trim_matches('"').trim().to_string())
            .filter(|f| !f.is_empty() && !f.eq_ignore_ascii_case("n/a"))
            .map(|f| format!("MalwareBazaar {f}"))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let tag = if tag.is_empty() {
        "Offline malware hash list".to_string()
    } else {
        tag
    };
    Some((digest, tag))
}

/// Immutable snapshot of loaded IOCs (swapped atomically on import).
#[derive(Debug, Clone, Default)]
pub struct IocDatabase {
    /// Digest → family tag. Tags are interned: thousands of hashes share a few family names.
    hashes: HashMap<[u8; 32], Arc<str>>,
    tag_pool: HashSet<Arc<str>>,
    /// User / feed YARA sources. The built-in sources are re-read from the pack on
    /// recompile instead of being kept in memory (~6 MB of text).
    yara_sources: Vec<String>,
    rules: RuleSet,
    generation: u64,
    /// Data directory whose `threat_feeds/` may hold a downloaded rule pack.
    data_dir: Option<PathBuf>,
}

impl IocDatabase {
    /// Built-in rules plus the seed hash pack (official releases of well-known hack tools
    /// and miners, generated by `tools/build_seed_hashes.py`).
    pub fn builtin() -> Self {
        let mut db = Self::default();
        for (d, tag) in seed_hashes_text().lines().filter_map(parse_hash_line) {
            db.insert_hash(d, tag);
        }
        db.recompile();
        db
    }

    /// Built-in rules plus every feed under `<dir>/threat_feeds`: `hash_iocs.txt`,
    /// `hashes/*.txt|*.csv` and `yara/*.yar|*.yara`.
    pub fn load(dir: &Path) -> Self {
        let mut db = Self::default();
        for (d, tag) in seed_hashes_text().lines().filter_map(parse_hash_line) {
            db.insert_hash(d, tag);
        }
        db.data_dir = Some(dir.to_path_buf());
        let feeds = dir.join("threat_feeds");
        let mut hash_files = vec![feeds.join("hash_iocs.txt")];
        hash_files.extend(list_files(&feeds.join("hashes"), &["txt", "csv"]));
        for f in hash_files {
            if let Ok(text) = std::fs::read_to_string(&f) {
                for (d, tag) in text.lines().filter_map(parse_hash_line) {
                    db.insert_hash(d, tag);
                }
            }
        }
        for f in list_files(&feeds.join("yara"), &["yar", "yara"]) {
            if let Ok(text) = std::fs::read_to_string(&f) {
                db.yara_sources.push(text);
            }
        }
        let errors = db.recompile();
        for e in errors {
            tracing::warn!(error = %e, "Skipped YARA-lite rule");
        }
        db
    }

    /// Add one hash (first tag wins). Returns `false` when it was known or the store is full.
    fn insert_hash(&mut self, digest: [u8; 32], tag: String) -> bool {
        if self.hashes.len() >= MAX_HASHES || self.hashes.contains_key(&digest) {
            return false;
        }
        let tag = match self.tag_pool.get(tag.as_str()) {
            Some(shared) => Arc::clone(shared),
            None => {
                let shared: Arc<str> = Arc::from(tag);
                self.tag_pool.insert(Arc::clone(&shared));
                shared
            }
        };
        self.hashes.insert(digest, tag);
        true
    }

    fn recompile(&mut self) -> Vec<String> {
        let pack = rule_pack_sources(self.data_dir.as_deref());
        let mut pack_valid = false;
        if !pack.is_empty() {
            let pack_refs: Vec<&str> = pack.iter().map(String::as_str).collect();
            let (pack_set, _) = RuleSet::compile(&pack_refs);
            match verify_rule_pack_canary(&pack_set) {
                Ok(()) => pack_valid = true,
                Err(e) => {
                    tracing::error!(error = %e, "Rejecting on-disk YARA rule pack; falling back to built-in rules");
                }
            }
        }
        let refs: Vec<&str> = std::iter::once(BUILTIN_RULES)
            .chain(
                if pack_valid { pack.as_slice() } else { &[] }
                    .iter()
                    .map(String::as_str),
            )
            .chain(self.yara_sources.iter().map(String::as_str))
            .collect();
        let (rules, errors) = RuleSet::compile(&refs);
        self.rules = rules;
        errors
    }

    pub fn hash_count(&self) -> usize {
        self.hashes.len()
    }

    pub fn rule_count(&self) -> usize {
        self.rules.rule_count()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty() && self.rules.is_empty()
    }

    pub fn lookup_hash(&self, digest: &[u8; 32]) -> Option<&str> {
        self.hashes.get(digest).map(|t| &**t)
    }
}

fn list_files(dir: &Path, exts: &[&str]) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| exts.iter().any(|x| x.eq_ignore_ascii_case(e)))
        })
        .collect();
    out.sort();
    out
}

// ---------------------------------------------------------------------------------------
// File scanning
// ---------------------------------------------------------------------------------------

/// Verdict for one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileVerdict {
    /// Signature verdict or background scan not available yet.
    Pending,
    Clean,
    /// Human-readable reasons (hash hit and/or YARA rule names).
    Malicious(Vec<String>),
}

impl FileVerdict {
    pub fn reasons(&self) -> &[String] {
        match self {
            FileVerdict::Malicious(r) => r,
            _ => &[],
        }
    }
}

/// How deep a file is scanned, derived from its signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanDepth {
    HashOnly,
    Full,
    /// Worker verifies the signature itself first (process-start events: the process may
    /// already be gone before the sampler sees it). Hits are reported via `drain_hits`.
    Auto,
}

/// True when `path_lower` resides inside a non-writable Windows or Program Files directory.
pub(crate) fn is_standard_program_dir(path_lower: &str) -> bool {
    let in_writable_win_subdir = path_lower.contains(r"\windows\temp\")
        || path_lower.contains(r"\windows\tasks\")
        || path_lower.contains(r"\windows\tracing\")
        || path_lower.contains(r"\windows\registration\crmlog\")
        || path_lower.contains(r"\spool\drivers\color\")
        || path_lower.contains(r"\syswow64\tasks\");
    (path_lower.starts_with(r"c:\windows\") && !in_writable_win_subdir)
        || path_lower.starts_with(r"c:\program files\")
        || path_lower.starts_with(r"c:\program files (x86)\")
}

/// `None` for Microsoft-signed files (skipped); `Some(Err(()))` while the signature is pending.
/// Vendor-signed binaries running outside standard Windows/Program Files roots receive full
/// YARA-lite scanning when `monitor_signed_apps` is enabled.
fn depth_for(
    sig: &SignatureStatus,
    path: &str,
    monitor_signed_apps: bool,
) -> Option<Result<ScanDepth, ()>> {
    match sig {
        SignatureStatus::Pending => Some(Err(())),
        SignatureStatus::Signed {
            is_microsoft: true, ..
        } => None,
        SignatureStatus::Signed {
            is_microsoft: false,
            ..
        } => {
            if monitor_signed_apps && !is_standard_program_dir(&path.to_lowercase()) {
                Some(Ok(ScanDepth::Full))
            } else {
                Some(Ok(ScanDepth::HashOnly))
            }
        }
        SignatureStatus::Unsigned | SignatureStatus::Invalid { .. } => Some(Ok(ScanDepth::Full)),
    }
}

/// Hash and (optionally) rule-scan one file in a single read pass over a single opened handle
/// (eliminating triple-open TOCTOU between metadata, streaming read, and YARA verification).
///
/// # Errors
/// Returns the I/O error when the file cannot be opened or read.
pub fn scan_file(path: &Path, db: &IocDatabase, depth: ScanDepth) -> std::io::Result<FileVerdict> {
    if !is_safe_regular_local_file(&path.to_string_lossy()) {
        return Ok(FileVerdict::Clean);
    }
    let file = std::fs::File::open(path)?;
    let size = file.metadata()?.len();
    scan_opened_file(path, &file, size, db, depth)
}

fn scan_opened_file(
    path: &Path,
    file: &std::fs::File,
    size: u64,
    db: &IocDatabase,
    depth: ScanDepth,
) -> std::io::Result<FileVerdict> {
    let run_rules = depth == ScanDepth::Full && !db.rules.is_empty() && size <= YARA_MAX_BYTES;
    if size > HASH_MAX_BYTES || (db.hashes.is_empty() && !run_rules) {
        return Ok(FileVerdict::Clean);
    }
    let src = BorrowedFileSource::new(file, size);
    let mut hasher = Sha256::new();
    let mut scan = run_rules.then(|| db.rules.begin());
    let mut buf = vec![0u8; CHUNK];
    let mut off = 0u64;
    while off < size {
        let n = file_read_at(file, &mut buf, off)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if let Some(s) = scan.as_mut() {
            s.feed(&buf[..n], &src);
        }
        off += n as u64;
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let mut reasons = Vec::new();
    if let Some(tag) = db.lookup_hash(&digest) {
        reasons.push(format!(
            "Known malware hash (SHA-256 {}…): {tag}",
            hex_prefix(&digest)
        ));
    }
    if let Some(s) = scan {
        for hit in s.finish(&src, Some(path)) {
            reasons.push(yara_reason(&hit));
        }
    }
    Ok(if reasons.is_empty() {
        FileVerdict::Clean
    } else {
        FileVerdict::Malicious(reasons)
    })
}

/// Risk reason for a rule hit. The rule author is kept in the message: the Detection Rule
/// License (used by most public rule sets) requires it for match messages.
pub fn yara_reason(hit: &RuleHit) -> String {
    match &hit.author {
        Some(a) if !a.is_empty() => format!("YARA rule match: {} (by {a})", hit.name),
        _ => format!("YARA rule match: {}", hit.name),
    }
}

fn file_read_at(file: &std::fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_read(buf, offset)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_at(buf, offset)
    }
}

/// Background-priority thread hook registered by the OS backend (e.g. Windows
/// `THREAD_MODE_BACKGROUND_BEGIN/END`). Returns a guard dropped when the worker exits.
pub type BackgroundGuardFactory = fn() -> Option<Box<dyn Send>>;

static BACKGROUND_GUARD_FACTORY: OnceLock<BackgroundGuardFactory> = OnceLock::new();
static DEFAULT_TRUST_VERIFIER: OnceLock<Arc<dyn TrustVerifier>> = OnceLock::new();

pub fn register_background_guard_factory(factory: BackgroundGuardFactory) {
    let _ = BACKGROUND_GUARD_FACTORY.set(factory);
}

pub fn register_default_trust_verifier(verifier: Arc<dyn TrustVerifier>) {
    let _ = DEFAULT_TRUST_VERIFIER.set(verifier);
}

struct UnsignedTrustVerifier;

impl TrustVerifier for UnsignedTrustVerifier {
    fn verify_signature(&self, _path: &Path) -> SignatureStatus {
        SignatureStatus::Unsigned
    }
}

/// RAII guard putting the current thread into OS background mode when a hook is registered.
struct BackgroundMode(#[allow(dead_code)] Option<Box<dyn Send>>);

impl BackgroundMode {
    fn enter() -> Self {
        Self(BACKGROUND_GUARD_FACTORY.get().and_then(|f| f()))
    }
}

struct CacheEntry {
    size: u64,
    mtime: u64,
    generation: u64,
    depth: ScanDepth,
    checked: Instant,
    verdict: FileVerdict,
}

/// Summary of an [`FileScanner::import_text`] call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportSummary {
    pub was_yara: bool,
    pub hashes_added: usize,
    pub rules_added: usize,
    pub errors: Vec<String>,
}

/// Work queue of the background scanner; priority jobs (new processes) go to the front.
#[derive(Default)]
struct WorkQueue {
    jobs: Mutex<VecDeque<(String, ScanDepth)>>,
    ready: Condvar,
    closed: AtomicBool,
}

impl WorkQueue {
    fn push(&self, job: (String, ScanDepth), priority: bool) -> bool {
        let Ok(mut q) = self.jobs.lock() else {
            return false;
        };
        if q.len() >= QUEUE_LIMIT {
            if !priority {
                return false;
            }
            q.pop_back();
        }
        if priority {
            q.push_front(job);
        } else {
            q.push_back(job);
        }
        self.ready.notify_one();
        true
    }

    /// Blocks until a job is available; `None` once the queue is closed.
    fn pop(&self) -> Option<(String, ScanDepth)> {
        let mut q = self.jobs.lock().ok()?;
        loop {
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            if let Some(job) = q.pop_front() {
                return Some(job);
            }
            q = self.ready.wait(q).ok()?;
        }
    }
}

struct Shared {
    db: RwLock<Arc<IocDatabase>>,
    cache: Mutex<HashMap<String, CacheEntry>>,
    inflight: Mutex<HashSet<String>>,
    /// Malicious verdicts of `Auto` jobs: (path, reasons).
    hits: Mutex<Vec<(String, Vec<String>)>>,
    queue: WorkQueue,
    feed_dir: Option<PathBuf>,
    self_paths: Vec<String>,
    monitor_signed_apps: AtomicBool,
    verifier: Arc<dyn TrustVerifier>,
}

/// Closes the work queue (stopping the worker thread) when the last scanner handle drops.
struct QueueCloser(Arc<Shared>);

impl Drop for QueueCloser {
    fn drop(&mut self) {
        self.0.queue.closed.store(true, Ordering::Release);
        // Take the lock so a worker between its `closed` check and `wait` cannot miss this.
        let _guard = self.0.queue.jobs.lock();
        self.0.queue.ready.notify_all();
    }
}

/// Cheap-to-clone handle to the shared IOC database, verdict cache and background worker.
#[derive(Clone)]
pub struct FileScanner {
    shared: Arc<Shared>,
    _closer: Arc<QueueCloser>,
}

impl FileScanner {
    /// Scanner with built-in rules only (no feed directory, imports are not persisted).
    pub fn builtin() -> Self {
        Self::with_database(IocDatabase::builtin(), None)
    }

    /// Scanner loading feeds from `<dir>/threat_feeds` and persisting imports there.
    pub fn load(dir: &Path) -> Self {
        Self::with_database(IocDatabase::load(dir), Some(dir.to_path_buf()))
    }

    pub fn with_database(db: IocDatabase, feed_dir: Option<PathBuf>) -> Self {
        let verifier = DEFAULT_TRUST_VERIFIER
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::new(UnsignedTrustVerifier));
        Self::with_database_and_verifier(db, feed_dir, verifier)
    }

    pub fn with_database_and_verifier(
        db: IocDatabase,
        feed_dir: Option<PathBuf>,
        verifier: Arc<dyn TrustVerifier>,
    ) -> Self {
        let mut self_paths = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            self_paths.push(exe.to_string_lossy().to_lowercase());
            if let Some(dir) = exe.parent() {
                for sibling in ["tete.exe", "tete-service.exe"] {
                    self_paths.push(dir.join(sibling).to_string_lossy().to_lowercase());
                }
            }
        }
        let shared = Arc::new(Shared {
            db: RwLock::new(Arc::new(db)),
            cache: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashSet::new()),
            hits: Mutex::new(Vec::new()),
            queue: WorkQueue::default(),
            feed_dir,
            self_paths,
            monitor_signed_apps: AtomicBool::new(true),
            verifier,
        });
        let worker = Arc::clone(&shared);
        let spawned = std::thread::Builder::new()
            .name("tete-file-scanner".into())
            .spawn(move || {
                let _bg = BackgroundMode::enter();
                while let Some((path, depth)) = worker.queue.pop() {
                    let key = path.to_lowercase();
                    if depth == ScanDepth::Auto {
                        scan_new_image_now(&worker, &path, &key);
                    } else {
                        scan_and_cache(&worker, &path, &key, depth);
                    }
                    if let Ok(mut inf) = worker.inflight.lock() {
                        inf.remove(&key);
                    }
                }
            });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "Failed to spawn file scanner thread");
        }
        Self {
            _closer: Arc::new(QueueCloser(Arc::clone(&shared))),
            shared,
        }
    }

    /// Directory holding `threat_feeds/` (`None` for the built-in-only scanner).
    pub fn feed_dir(&self) -> Option<&Path> {
        self.shared.feed_dir.as_deref()
    }

    fn db(&self) -> Arc<IocDatabase> {
        self.shared
            .db
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_default()
    }

    /// Number of loaded hash IOCs plus YARA rules.
    pub fn indicator_count(&self) -> usize {
        let db = self.db();
        db.hash_count() + db.rule_count()
    }

    fn is_self(&self, key: &str) -> bool {
        self.shared.self_paths.iter().any(|p| p == key)
    }

    fn cached(&self, key: &str, depth: ScanDepth, generation: u64) -> Option<(FileVerdict, bool)> {
        let cache = self.shared.cache.lock().ok()?;
        let e = cache.get(key)?;
        if e.generation != generation || e.depth != depth {
            return None;
        }
        Some((e.verdict.clone(), e.checked.elapsed() < RECHECK_AFTER))
    }

    /// Non-blocking verdict for a running image; unknown files are queued for the worker.
    pub fn lookup(&self, path: &str, sig: &SignatureStatus) -> FileVerdict {
        self.lookup_with(path, sig, false)
    }

    /// Like [`FileScanner::lookup`], but a file that still needs scanning jumps the queue
    /// (used for processes that started after the first inventory).
    pub fn lookup_priority(&self, path: &str, sig: &SignatureStatus) -> FileVerdict {
        self.lookup_with(path, sig, true)
    }

    /// Enable or disable full YARA-lite scanning for vendor-signed binaries outside trusted roots.
    pub fn set_monitor_signed_apps(&self, enabled: bool) {
        self.shared
            .monitor_signed_apps
            .store(enabled, Ordering::Relaxed);
    }

    fn lookup_with(&self, path: &str, sig: &SignatureStatus, priority: bool) -> FileVerdict {
        let monitor_signed = self.shared.monitor_signed_apps.load(Ordering::Relaxed);
        let depth = match depth_for(sig, path, monitor_signed) {
            None => return FileVerdict::Clean,
            Some(Err(())) => return FileVerdict::Pending,
            Some(Ok(d)) => d,
        };
        let key = path.to_lowercase();
        let db = self.db();
        if db.is_empty() || self.is_self(&key) {
            return FileVerdict::Clean;
        }
        let previous = match self.cached(&key, depth, db.generation) {
            Some((v, true)) => return v,
            Some((v, false)) => v,
            None => FileVerdict::Pending,
        };
        if let Ok(mut inf) = self.shared.inflight.lock() {
            if inf.insert(key.clone())
                && !self.shared.queue.push((path.to_string(), depth), priority)
            {
                inf.remove(&key);
            }
        }
        previous
    }

    /// Blocking verdict (used by the autoruns sweep, already on a worker thread).
    pub fn scan_blocking(&self, path: &str, sig: &SignatureStatus) -> FileVerdict {
        let monitor_signed = self.shared.monitor_signed_apps.load(Ordering::Relaxed);
        let depth = match depth_for(sig, path, monitor_signed) {
            None | Some(Err(())) => return FileVerdict::Clean,
            Some(Ok(d)) => d,
        };
        let key = path.to_lowercase();
        if self.is_self(&key) || self.db().is_empty() {
            return FileVerdict::Clean;
        }
        if let Some((v, true)) = self.cached(&key, depth, self.db().generation) {
            return v;
        }
        let _bg = BackgroundMode::enter();
        scan_and_cache(&self.shared, path, &key, depth)
    }

    /// Queue a just-started image at the front of the scan queue. The worker verifies the
    /// signature, scans at the matching depth and records malicious verdicts for
    /// [`FileScanner::drain_hits`]. Cheap no-op for Tete itself or an empty database.
    pub fn scan_new_image(&self, path: &str) {
        let key = path.to_lowercase();
        if self.is_self(&key) || self.db().is_empty() {
            return;
        }
        if let Ok(mut inf) = self.shared.inflight.lock() {
            if inf.insert(key.clone())
                && !self
                    .shared
                    .queue
                    .push((path.to_string(), ScanDepth::Auto), true)
            {
                inf.remove(&key);
            }
        }
    }

    /// Malicious verdicts produced by [`FileScanner::scan_new_image`] since the last call.
    pub fn drain_hits(&self) -> Vec<(String, Vec<String>)> {
        self.shared
            .hits
            .lock()
            .map(|mut h| std::mem::take(&mut *h))
            .unwrap_or_default()
    }

    /// Recompile the rules after the rule pack changed on disk (e.g. a fresh download).
    /// Builds the new `IocDatabase` outside the write lock so readers (`ProcessMonitor`) never stall.
    pub fn reload_rules(&self) -> usize {
        let mut next = (*self.db()).clone();
        for e in next.recompile() {
            tracing::warn!(error = %e, "Skipped YARA-lite rule");
        }
        let count = next.rule_count();
        if let Ok(mut guard) = self.shared.db.write() {
            next.generation = guard.generation + 1;
            *guard = Arc::new(next);
        }
        count
    }

    /// Merge hash IOCs (e.g. a downloaded feed) without holding the write lock during hashing/cloning.
    pub fn add_hashes(&self, items: impl IntoIterator<Item = ([u8; 32], String)>) -> usize {
        let collected: Vec<([u8; 32], String)> = items.into_iter().collect();
        let mut next = (*self.db()).clone();
        let mut added = 0usize;
        for (d, tag) in collected {
            if next.hashes.len() >= MAX_HASHES {
                break;
            }
            if next.insert_hash(d, tag) {
                added += 1;
            }
        }
        if added > 0 {
            if let Ok(mut guard) = self.shared.db.write() {
                next.generation = guard.generation + 1;
                *guard = Arc::new(next);
            }
        }
        added
    }

    /// Import pasted indicators: YARA source (compiled outside the write lock and appended to
    /// `yara/custom.yar`) or SHA-256 lines (appended to `hash_iocs.txt`).
    pub fn import_text(&self, text: &str, persist: bool) -> ImportSummary {
        let mut summary = ImportSummary {
            was_yara: looks_like_yara(text),
            ..Default::default()
        };
        if text.len() > MAX_IMPORT_TEXT_BYTES {
            summary
                .errors
                .push("Import text exceeds 4 MiB limit".into());
            return summary;
        }
        let mut next = (*self.db()).clone();
        let mut persisted = Vec::new();
        if summary.was_yara {
            if next.yara_sources.len() >= MAX_USER_YARA_SOURCES {
                summary.errors.push(format!(
                    "Maximum custom YARA source packs ({MAX_USER_YARA_SOURCES}) reached"
                ));
                return summary;
            }
            let (rules, errors) = RuleSet::compile(&[text]);
            summary.errors = errors;
            summary.rules_added = rules.rule_count();
            if summary.rules_added > 0 {
                if let Err(e) = verify_rule_pack_canary(&rules) {
                    summary.errors.push(e);
                    summary.rules_added = 0;
                    return summary;
                }
                next.yara_sources.push(text.to_string());
                summary.errors.extend(next.recompile());
                persisted.push(text.to_string());
            }
        } else {
            for line in text.lines() {
                if let Some((d, tag)) = parse_hash_line(line) {
                    if next.insert_hash(d, tag) {
                        summary.hashes_added += 1;
                        persisted.push(line.trim().to_string());
                    }
                }
            }
        }
        if summary.hashes_added + summary.rules_added == 0 {
            return summary;
        }
        if let Ok(mut guard) = self.shared.db.write() {
            next.generation = guard.generation + 1;
            *guard = Arc::new(next);
        } else {
            summary.errors.push("IOC database lock poisoned".into());
            return summary;
        }

        if let (true, Some(dir)) = (persist, self.shared.feed_dir.as_ref()) {
            let feeds = dir.join("threat_feeds");
            let target = if summary.was_yara {
                feeds.join("yara").join("custom.yar")
            } else {
                feeds.join("hash_iocs.txt")
            };
            if let Err(e) = append_lines(&target, &persisted) {
                summary
                    .errors
                    .push(format!("Could not persist to {}: {e}", target.display()));
            }
        }
        summary
    }
}

fn append_lines(target: &Path, lines: &[String]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(target)?;
    for l in lines {
        writeln!(f, "{l}")?;
    }
    Ok(())
}

fn scan_new_image_now(shared: &Shared, path: &str, key: &str) {
    let sig = shared.verifier.verify_signature(Path::new(path));
    let monitor_signed = shared.monitor_signed_apps.load(Ordering::Relaxed);
    let Some(Ok(depth)) = depth_for(&sig, path, monitor_signed) else {
        return;
    };
    if let FileVerdict::Malicious(reasons) = scan_and_cache(shared, path, key, depth) {
        if let Ok(mut hits) = shared.hits.lock() {
            if hits.len() < 256 {
                hits.push((path.to_string(), reasons));
            }
        }
    }
}

fn scan_and_cache(shared: &Shared, path: &str, key: &str, depth: ScanDepth) -> FileVerdict {
    if !is_safe_regular_local_file(path) {
        return FileVerdict::Clean;
    }
    let db = shared.db.read().map(|g| Arc::clone(&g)).unwrap_or_default();
    let Ok(file) = std::fs::File::open(path) else {
        return FileVerdict::Clean;
    };
    let Ok(md) = file.metadata() else {
        return FileVerdict::Clean;
    };
    let size = md.len();
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    if let Ok(mut cache) = shared.cache.lock() {
        if let Some(e) = cache.get_mut(key) {
            if e.size == size
                && e.mtime == mtime
                && e.generation == db.generation
                && e.depth == depth
            {
                e.checked = Instant::now();
                return e.verdict.clone();
            }
        }
    }
    let verdict = match scan_opened_file(Path::new(path), &file, size, &db, depth) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!(path, error = %e, "File IOC scan skipped");
            FileVerdict::Clean
        }
    };
    if let Ok(mut cache) = shared.cache.lock() {
        if cache.len() >= CACHE_LIMIT {
            cache.clear();
        }
        cache.insert(
            key.to_string(),
            CacheEntry {
                size,
                mtime,
                generation: db.generation,
                depth,
                checked: Instant::now(),
                verdict: verdict.clone(),
            },
        );
    }
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unsigned() -> SignatureStatus {
        SignatureStatus::Unsigned
    }

    #[test]
    fn builtin_rules_compile_and_detect_synthetic_samples() {
        let (set, errors) = RuleSet::compile(&[BUILTIN_RULES]);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(set.rule_count(), 3);
        let names = |data: &[u8]| -> Vec<String> {
            set.scan_bytes(data, None)
                .into_iter()
                .map(|h| h.name)
                .collect()
        };

        let mut miner = b"MZ\x90\x00".to_vec();
        miner.resize(miner.len() + 5000, 0);
        miner
            .extend_from_slice(b"pool=stratum+tcp://example:3333 --donate-level=1 RandomX randomx");
        assert_eq!(names(&miner), vec!["Tete_XMRig_CoinMiner".to_string()]);
        // Same strings without an MZ header (e.g. a text file) must not match.
        assert!(names(&miner[2..]).is_empty());

        let wide = |s: &str| s.bytes().flat_map(|b| [b, 0]).collect::<Vec<u8>>();
        let mut mimi = b"MZ".to_vec();
        mimi.extend(wide("gentilkiwi"));
        mimi.extend(wide("sekurlsa"));
        assert_eq!(
            names(&mimi),
            vec!["Tete_Mimikatz_CredentialTheft".to_string()]
        );
    }

    #[test]
    fn rule_pack_compiles_cleanly_and_is_masked() {
        // The pack is not in the source tree (DRL-licensed, published in dxsl-org/tete-rules);
        // CI downloads it first. Without it there is nothing to check.
        if rule_pack_path().is_none() {
            eprintln!("skipped: no rule pack (get it from dxsl-org/tete-rules)");
            return;
        }
        let sources = rule_pack_sources(None);
        assert!(sources.len() > 100, "rule pack looks empty");
        let refs: Vec<&str> = sources.iter().map(String::as_str).collect();
        let (set, errors) = RuleSet::compile(&refs);
        assert!(
            errors.is_empty(),
            "pack must only hold supported rules: {:?}",
            &errors[..errors.len().min(3)]
        );
        assert!(set.rule_count() > 1000);
        // No plain or single-byte-XOR rule text in the pack file (AV false positives).
        let masked = std::fs::read(rule_pack_path().expect("pack present")).expect("read pack");
        for key in 0..=255u8 {
            let probe: Vec<u8> = b"condition".iter().map(|b| b ^ key).collect();
            assert!(!masked.windows(9).any(|w| w == probe), "key {key}");
        }
        // Attribution: rule authors survive into match reasons.
        let hit = RuleHit {
            name: "X".into(),
            author: Some("Florian Roth".into()),
            score: None,
        };
        assert_eq!(yara_reason(&hit), "YARA rule match: X (by Florian Roth)");
        assert!(is_ioc_reason(&yara_reason(&hit)));
    }

    #[test]
    fn seed_pack_is_loaded() {
        let db = IocDatabase::builtin();
        let text = seed_hashes_text();
        assert!(text.starts_with("# Tete built-in seed hash pack"));
        let expected = text.lines().filter_map(parse_hash_line).count();
        assert!(expected > 100, "seed pack looks empty");
        assert_eq!(db.hash_count(), expected);
    }

    #[test]
    fn hash_tags_are_interned() {
        let mut db = IocDatabase::default();
        assert!(db.insert_hash([1; 32], "MalwareBazaar AgentTesla".into()));
        assert!(db.insert_hash([2; 32], "MalwareBazaar AgentTesla".into()));
        assert!(!db.insert_hash([2; 32], "Other".into()), "first tag wins");
        assert_eq!(db.tag_pool.len(), 1);
        let (a, b) = (&db.hashes[&[1; 32]], &db.hashes[&[2; 32]]);
        assert!(Arc::ptr_eq(a, b));
        assert_eq!(db.lookup_hash(&[2; 32]), Some("MalwareBazaar AgentTesla"));
    }

    #[test]
    fn hash_lines_plain_tagged_and_malwarebazaar_csv() {
        let h = "a".repeat(64);
        assert_eq!(
            parse_hash_line(&h).map(|(_, t)| t).as_deref(),
            Some("Offline malware hash list")
        );
        assert_eq!(
            parse_hash_line(&format!("{} ; AgentTesla", h.to_uppercase())).map(|(_, t)| t),
            Some("AgentTesla".to_string())
        );
        let csv = format!(
            r#""2024-01-01 00:00:00", "{h}", "{}", "{}", "user", "x.exe", "exe", "application/x-dosexec", "RedLineStealer", "n/a""#,
            "b".repeat(32),
            "c".repeat(40)
        );
        let (d, tag) = parse_hash_line(&csv).expect("csv row");
        assert_eq!(d, [0xaa; 32]);
        assert_eq!(tag, "MalwareBazaar RedLineStealer");
        assert!(parse_hash_line("# comment").is_none());
        assert!(parse_hash_line("deadbeef").is_none());
        assert!(looks_like_yara("rule X { condition: true }"));
        assert!(!looks_like_yara(&h));
    }

    #[test]
    fn scanner_hashes_rules_skips_microsoft_and_persists_imports() {
        let dir = std::env::temp_dir().join(format!("tete-filescan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sample = dir.join("dropper.bin");
        std::fs::write(&sample, b"MZ fake payload with tete-test-marker inside").unwrap();
        let sample_path = sample.to_string_lossy().to_string();

        let scanner = FileScanner::load(&dir);
        let base = IocDatabase::builtin();
        let builtin_count = base.hash_count() + base.rule_count();
        assert_eq!(scanner.indicator_count(), builtin_count);
        assert_eq!(
            scanner.scan_blocking(&sample_path, &unsigned()),
            FileVerdict::Clean
        );

        let digest = {
            let mut h = Sha256::new();
            h.update(std::fs::read(&sample).unwrap());
            let d: [u8; 32] = h.finalize().into();
            d.iter().map(|b| format!("{b:02x}")).collect::<String>()
        };
        let s = scanner.import_text(&format!("{digest} ; Test-Dropper"), true);
        assert_eq!(s.hashes_added, 1);
        let verdict = scanner.scan_blocking(&sample_path, &unsigned());
        assert!(verdict.reasons()[0].contains("Test-Dropper"), "{verdict:?}");

        let s = scanner.import_text(
            r#"rule Test_Marker { strings: $m = "tete-test-marker" condition: $m }"#,
            true,
        );
        assert_eq!((s.was_yara, s.rules_added), (true, 1), "{:?}", s.errors);
        let verdict = scanner.scan_blocking(&sample_path, &unsigned());
        assert_eq!(verdict.reasons().len(), 2, "{verdict:?}");

        // Vendor-signed outside standard roots runs Full YARA when monitor_signed_apps is on,
        // and HashOnly when turned off; standard Program Files roots stay HashOnly.
        let vendor = SignatureStatus::Signed {
            publisher: "Vendor".into(),
            is_microsoft: false,
            thumbprint: None,
        };
        assert_eq!(
            depth_for(&vendor, r"C:\Program Files\Acme\app.exe", true),
            Some(Ok(ScanDepth::HashOnly))
        );
        assert_eq!(
            depth_for(&vendor, r"C:\Users\bob\Downloads\loader.exe", true),
            Some(Ok(ScanDepth::Full))
        );
        assert_eq!(
            scanner.scan_blocking(&sample_path, &vendor).reasons().len(),
            2
        );
        scanner.set_monitor_signed_apps(false);
        assert_eq!(
            scanner.scan_blocking(&sample_path, &vendor).reasons().len(),
            1
        );
        scanner.set_monitor_signed_apps(true);
        let ms = SignatureStatus::Signed {
            publisher: "Microsoft Windows".into(),
            is_microsoft: true,
            thumbprint: None,
        };
        assert_eq!(scanner.scan_blocking(&sample_path, &ms), FileVerdict::Clean);
        assert_eq!(
            scanner.lookup(&sample_path, &SignatureStatus::Pending),
            FileVerdict::Pending
        );

        // Process-start path: Auto depth verifies the signature itself and reports hits.
        let fresh = FileScanner::load(&dir);
        fresh.scan_new_image(&sample_path);
        let mut hits = Vec::new();
        for _ in 0..200 {
            hits = fresh.drain_hits();
            if !hits.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(hits.len(), 1, "unsigned dropper must be reported");
        assert_eq!(hits[0].1.len(), 2);

        // Persisted feeds are picked up by a fresh scanner.
        let reloaded = FileScanner::load(&dir);
        assert_eq!(reloaded.indicator_count(), builtin_count + 1 + 1);
        let mut got = FileVerdict::Pending;
        for _ in 0..100 {
            got = reloaded.lookup(&sample_path, &unsigned());
            if got != FileVerdict::Pending {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(got.reasons().len(), 2, "{got:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

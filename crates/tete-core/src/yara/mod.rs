//! YARA-lite: a small, dependency-light YARA engine for Tete's file IOC scanner.
//!
//! Design goals (in order): never report a false match because of an unsupported feature,
//! stay cheap on CPU / RAM, and accept as much of the public rule ecosystem as possible.
//!
//! - **Strings**: text (`ascii`, `wide`, `nocase`, `fullword`, `private`) and hex strings
//!   (`??`, nibble wildcards `?A`/`A?`, `~XX`, jumps `[n]`, `[n-m]`, `[n-]`, alternatives
//!   `( A | B )`). Regexes, `xor` and `base64` change *what* matches and are rejected.
//! - **Matching**: every string variant contributes its most selective fixed run of bytes
//!   ("atom") to one of two Aho-Corasick automata; atom hits are verified against the full
//!   token sequence. The file is streamed once in chunks; verification reads around the hit
//!   through [`Source::read_at`], so memory stays bounded regardless of file size.
//! - **Conditions**: booleans, integer / float arithmetic, bitwise ops, comparisons, string
//!   operators (`contains`, `icontains`, `startswith`, `endswith`, `iequals`, …), `filesize`,
//!   `entrypoint`, `(u)int8/16/32(be)(expr)`, `$a at`, `$a in`, `#a`, `#a in`, `@a[i]`, `!a[i]`,
//!   `any/all/none/N/N% of`, `for … of … : (…)`, `for … in (range|list) : (…)`, rule
//!   references, `global` / `private` rules, `defined`, the LOKI externals `filename`,
//!   `filepath`, `extension`, and a `pe` subset (headers, sections, imports, exports,
//!   `imphash()`, signatures count when unsigned) and the `math` byte-distribution functions
//!   (`entropy`, `mean`, `deviation`, `count`, `percentage`, `mode`, `in_range`, `min`,
//!   `max`, `abs`, `to_number`).
//! - Anything else from a module (`math.serial_correlation`, `hash.*`, `pe.resources`, `matches /re/`, …)
//!   evaluates to *undefined* with Kleene logic, so it can only make a rule not match.

mod ordinals;
mod parse;
mod pe;

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Range;
use std::path::Path;

use aho_corasick::{AhoCorasick, MatchKind};

use parse::{
    best_atom, len_range, Anchor, BinOp, ByteTok, Expr, Ext, Iter, MathFn, PeExpr, PeField, Quant,
    SRef, SectionField, Tok,
};
use pe::PeInfo;

/// Matches kept per string; beyond this the string's counts / offsets become undefined.
const MAX_MATCHES_PER_STRING: usize = 4096;
/// Verification work allowed per pattern and file (candidate starts + jump expansions).
/// A pattern that exceeds it stops being verified and its string becomes *undefined*, so
/// one pathological string cannot slow the scan down nor flip any rule to a match.
const PATTERN_BUDGET: u64 = 200_000;
/// Hard cap for the whole file; past it the file gets no rule verdict at all.
const VERIFY_BUDGET: u64 = 40_000_000;
/// Largest range a `math.*` byte-distribution function reads; larger ones are undefined.
const MATH_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Byte histograms cached per scanned file (rules often repeat the same range).
const MATH_CACHE: usize = 8;

/// Count of each byte value in a range.
type Histogram = [u64; 256];
/// Cached histogram of `(offset, length)`; `None` = range undefined.
type HistEntry = ((i64, i64), Option<Box<Histogram>>);

/// Longest `for … in (a..b)` loop evaluated; longer loops are undefined.
const MAX_LOOP: i64 = 65_536;
/// Atoms are at most 8 bytes, so 7 carried bytes find atoms spanning chunk borders.
const ATOM_CARRY: usize = 7;

// ---------------------------------------------------------------------------------------
// Data sources
// ---------------------------------------------------------------------------------------

/// Random-access view of the scanned data.
pub trait Source {
    /// Fill `buf` from absolute offset `off`; returns the number of bytes read (short at EOF
    /// or on I/O errors).
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize;
    /// Total size in bytes.
    fn size(&self) -> u64;
}

/// In-memory data.
pub struct Bytes<'a>(pub &'a [u8]);

impl Source for Bytes<'_> {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let data = self.0;
        let Ok(o) = usize::try_from(off) else {
            return 0;
        };
        if o >= data.len() {
            return 0;
        }
        let n = buf.len().min(data.len() - o);
        buf[..n].copy_from_slice(&data[o..o + n]);
        n
    }

    fn size(&self) -> u64 {
        self.0.len() as u64
    }
}

/// File read through positioned reads (no shared cursor).
pub struct FileSource {
    file: std::fs::File,
    size: u64,
}

impl FileSource {
    /// Open `path` for scanning.
    ///
    /// # Errors
    /// Returns the I/O error when the file cannot be opened or its size read.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let file = std::fs::File::open(path)?;
        let size = file.metadata()?.len();
        Ok(Self { file, size })
    }

    /// Wrap an already-opened file handle and its known size.
    pub fn from_file(file: std::fs::File, size: u64) -> Self {
        Self { file, size }
    }
}

/// Borrowed positioned-read view over an already-opened `File` handle (zero extra `CreateFileW`).
pub struct BorrowedFileSource<'a> {
    file: &'a std::fs::File,
    size: u64,
}

impl<'a> BorrowedFileSource<'a> {
    pub fn new(file: &'a std::fs::File, size: u64) -> Self {
        Self { file, size }
    }
}

fn read_file_at(file: &std::fs::File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_read(buf, off)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_at(buf, off)
    }
}

impl Source for BorrowedFileSource<'_> {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let mut total = 0usize;
        while total < buf.len() {
            match read_file_at(self.file, &mut buf[total..], off + total as u64) {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
        total
    }

    fn size(&self) -> u64 {
        self.size
    }
}

impl Source for FileSource {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let mut done = 0;
        while done < buf.len() {
            match read_file_at(&self.file, &mut buf[done..], off + done as u64) {
                Ok(0) | Err(_) => break,
                Ok(n) => done += n,
            }
        }
        done
    }

    fn size(&self) -> u64 {
        self.size
    }
}

// ---------------------------------------------------------------------------------------
// Compiled rule set
// ---------------------------------------------------------------------------------------

/// Pattern body: plain bytes (most text strings) are stored as-is, everything else as
/// tokens. Keeps a 5 000-rule pack around 1 byte per pattern byte instead of 6.
#[derive(Debug, Clone)]
enum Body {
    Lit(Box<[u8]>),
    Toks(Box<[Tok]>),
}

#[derive(Debug, Clone)]
struct Pattern {
    string: u32,
    body: Body,
    nocase: bool,
    fullword: bool,
    wide: bool,
    atom_lo: u16,
    atom_hi: u16,
    max_len: u16,
}

impl Pattern {
    /// End of a match starting at `pos` in `data`, if any.
    fn match_at(
        &self,
        data: &[u8],
        pos: usize,
        budget: &mut u64,
        budget_limit: u64,
        hit_limit: &mut bool,
    ) -> Option<usize> {
        match &self.body {
            Body::Lit(lit) => {
                let hay = data.get(pos..pos + lit.len())?;
                let ok = if self.nocase {
                    hay.eq_ignore_ascii_case(lit)
                } else {
                    hay == &lit[..]
                };
                ok.then_some(pos + lit.len())
            }
            Body::Toks(toks) => match_toks(
                toks,
                data,
                pos,
                self.nocase,
                budget,
                budget_limit,
                0,
                hit_limit,
            ),
        }
    }
}

#[derive(Debug, Clone)]
struct Rule {
    name: String,
    author: Option<String>,
    score: Option<i64>,
    private: bool,
    global: bool,
    source: usize,
    base: usize,
    vars: usize,
    cond: Expr,
}

#[derive(Debug, Clone)]
struct Atoms {
    ac: AhoCorasick,
    /// Pattern index per automaton pattern.
    refs: Vec<usize>,
}

/// Compiled YARA-lite rules sharing two Aho-Corasick automata (case-sensitive / nocase).
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    rules: Vec<Rule>,
    patterns: Vec<Pattern>,
    string_count: usize,
    sources: usize,
    exact: Option<Atoms>,
    nocase: Option<Atoms>,
}

/// A rule that matched, with the attribution the rule author asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleHit {
    pub name: String,
    pub author: Option<String>,
    pub score: Option<i64>,
}

/// Static facts about one accepted rule (used by rule-pack tooling).
#[derive(Debug, Clone)]
pub struct RuleInfo {
    pub name: String,
    pub author: Option<String>,
    pub private: bool,
    pub global: bool,
    /// Byte range of the rule text in its source.
    pub span: Range<usize>,
    /// Condition uses fields / functions that always evaluate to undefined.
    pub uses_unknown: bool,
    pub uses_pe: bool,
    /// Names of rules this rule references (must ship alongside it).
    pub deps: Vec<String>,
}

/// Parse `src` and describe every rule YARA-lite accepts; errors list the rejected ones.
pub fn analyze(src: &str) -> (Vec<RuleInfo>, Vec<String>) {
    let mut names = HashMap::new();
    let (rules, errors) = parse::parse_rules(src, &mut names, 0);
    let by_index: Vec<String> = rules.iter().map(|r| r.name.clone()).collect();
    let infos = rules
        .into_iter()
        .map(|r| RuleInfo {
            deps: r
                .deps
                .iter()
                .filter_map(|&i| by_index.get(i).cloned())
                .collect(),
            name: r.name,
            author: r.author,
            private: r.private,
            global: r.global,
            span: r.span,
            uses_unknown: r.uses_unknown,
            uses_pe: r.uses_pe,
        })
        .collect();
    (infos, errors)
}

impl RuleSet {
    /// Compile every rule found in `sources` (each source is its own namespace); broken or
    /// unsupported rules are skipped and reported.
    pub fn compile(sources: &[&str]) -> (Self, Vec<String>) {
        let mut set = RuleSet::default();
        let mut errors = Vec::new();
        let mut exact_atoms: Vec<Vec<u8>> = Vec::new();
        let mut exact_refs = Vec::new();
        let mut nocase_atoms: Vec<Vec<u8>> = Vec::new();
        let mut nocase_refs = Vec::new();

        for (si, src) in sources.iter().enumerate() {
            let mut names = HashMap::new();
            let (parsed, errs) = parse::parse_rules(src, &mut names, set.rules.len());
            errors.extend(errs);
            for r in parsed {
                let base = set.string_count;
                for (local, variants) in r.strings.into_iter().enumerate() {
                    for p in variants {
                        let Some((atom_lo, atom_hi, atom)) = best_atom(&p.toks) else {
                            continue;
                        };
                        let pid = set.patterns.len();
                        if p.nocase {
                            nocase_atoms.push(atom.to_ascii_lowercase());
                            nocase_refs.push(pid);
                        } else {
                            exact_atoms.push(atom);
                            exact_refs.push(pid);
                        }
                        let max_len = len_range(&p.toks).1;
                        let body = if p
                            .toks
                            .iter()
                            .all(|t| matches!(t, Tok::Byte(b) if b.is_exact()))
                        {
                            Body::Lit(
                                p.toks
                                    .iter()
                                    .map(|t| match t {
                                        Tok::Byte(b) => b.val,
                                        Tok::Jump(..) => 0,
                                    })
                                    .collect(),
                            )
                        } else {
                            Body::Toks(p.toks.into_boxed_slice())
                        };
                        // Parser guarantees lengths ≤ MAX_STRING_LEN (< u16::MAX).
                        let narrow = |n: usize| u16::try_from(n).unwrap_or(u16::MAX);
                        set.patterns.push(Pattern {
                            string: (base + local) as u32,
                            max_len: narrow(max_len),
                            body,
                            nocase: p.nocase,
                            fullword: p.fullword,
                            wide: p.wide,
                            atom_lo: narrow(atom_lo),
                            atom_hi: narrow(atom_hi),
                        });
                    }
                }
                set.string_count += r.string_count;
                set.rules.push(Rule {
                    name: r.name,
                    author: r.author,
                    score: r.score,
                    private: r.private,
                    global: r.global,
                    source: si,
                    base,
                    vars: r.vars,
                    cond: r.cond,
                });
            }
        }
        set.sources = sources.len();

        let build = |atoms: Vec<Vec<u8>>, refs: Vec<usize>, ci: bool| {
            if atoms.is_empty() {
                return Ok(None);
            }
            AhoCorasick::builder()
                .match_kind(MatchKind::Standard)
                .ascii_case_insensitive(ci)
                .build(&atoms)
                .map(|ac| Some(Atoms { ac, refs }))
        };
        match (
            build(exact_atoms, exact_refs, false),
            build(nocase_atoms, nocase_refs, true),
        ) {
            (Ok(exact), Ok(nocase)) => {
                set.exact = exact;
                set.nocase = nocase;
            }
            (Err(e), _) | (_, Err(e)) => {
                errors.push(format!("cannot build string matcher: {e}"));
                return (RuleSet::default(), errors);
            }
        }
        (set, errors)
    }

    /// Approximate heap use in bytes: `(automata, pattern tokens, pattern count)`.
    pub fn memory_report(&self) -> (usize, usize, usize) {
        let ac = [&self.exact, &self.nocase]
            .into_iter()
            .flatten()
            .map(|a| a.ac.memory_usage() + a.refs.len() * std::mem::size_of::<usize>())
            .sum();
        let toks = self
            .patterns
            .iter()
            .map(|p| {
                std::mem::size_of::<Pattern>()
                    + match &p.body {
                        Body::Lit(l) => l.len(),
                        Body::Toks(t) => t.len() * std::mem::size_of::<Tok>(),
                    }
            })
            .sum();
        (ac, toks, self.patterns.len())
    }

    /// Number of compiled rules (private ones included).
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// `true` when no rule compiled.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Start a streaming scan; feed consecutive chunks with [`RuleScan::feed`].
    pub fn begin(&self) -> RuleScan<'_> {
        RuleScan {
            set: self,
            hits: HashMap::new(),
            window: Vec::new(),
            win_start: 0,
            budget: 0,
            aborted: false,
            cost: HashMap::new(),
        }
    }

    /// Scan a whole in-memory buffer (tests, small inputs).
    pub fn scan_bytes(&self, data: &[u8], path: Option<&Path>) -> Vec<RuleHit> {
        let src = Bytes(data);
        let mut s = self.begin();
        for c in data.chunks(1 << 20) {
            s.feed(c, &src);
        }
        s.finish(&src, path)
    }
}

// ---------------------------------------------------------------------------------------
// Streaming matcher
// ---------------------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Hits {
    /// `(offset, length)` of each match (sorted and deduplicated by `finish`).
    offs: Vec<(u64, u32)>,
    /// More than [`MAX_MATCHES_PER_STRING`] matches: the string matched, but counts and
    /// offsets are unknown.
    overflow: bool,
    /// Verification gave up (budget): matches may be missing, so "no match" is unknown.
    incomplete: bool,
}

/// In-progress scan of one file.
pub struct RuleScan<'r> {
    set: &'r RuleSet,
    hits: HashMap<usize, Hits>,
    window: Vec<u8>,
    win_start: u64,
    budget: u64,
    aborted: bool,
    /// Verification cost per pattern.
    cost: HashMap<usize, u64>,
}

fn byte_ok(b: &ByteTok, d: u8, nocase: bool) -> bool {
    let eq = if nocase && b.is_exact() {
        b.val.eq_ignore_ascii_case(&d)
    } else {
        (d & b.mask) == (b.val & b.mask)
    };
    eq != b.negate
}

/// Maximum variable-jump recursion depth per pattern match to prevent stack overflow.
const MAX_JUMP_RECURSION: usize = 64;

/// End position (in `data`) of a match of `toks` starting at `pos`; the shortest jumps win.
#[allow(clippy::too_many_arguments)]
fn match_toks(
    toks: &[Tok],
    data: &[u8],
    pos: usize,
    nocase: bool,
    budget: &mut u64,
    budget_limit: u64,
    depth: usize,
    hit_limit: &mut bool,
) -> Option<usize> {
    let mut i = pos;
    for (k, t) in toks.iter().enumerate() {
        match t {
            Tok::Byte(b) => {
                let &d = data.get(i)?;
                if !byte_ok(b, d, nocase) {
                    return None;
                }
                i += 1;
            }
            Tok::Jump(lo, hi) if lo == hi => i += *lo as usize,
            Tok::Jump(lo, hi) => {
                if depth >= MAX_JUMP_RECURSION {
                    *hit_limit = true;
                    return None;
                }
                for j in *lo..=*hi {
                    *budget += 1;
                    if *budget > budget_limit {
                        *hit_limit = true;
                        return None;
                    }
                    if i + j as usize > data.len() {
                        return None;
                    }
                    if let Some(end) = match_toks(
                        &toks[k + 1..],
                        data,
                        i + j as usize,
                        nocase,
                        budget,
                        budget_limit,
                        depth + 1,
                        hit_limit,
                    ) {
                        return Some(end);
                    }
                    if *hit_limit {
                        return None;
                    }
                }
                return None;
            }
        }
    }
    Some(i)
}

fn fullword_ok(data: &[u8], pos: usize, end: usize, wide: bool) -> bool {
    let alnum = |c: u8| c.is_ascii_alphanumeric();
    if wide {
        let before = pos >= 2 && alnum(data[pos - 2]) && data[pos - 1] == 0;
        let after = matches!((data.get(end), data.get(end + 1)), (Some(&a), Some(&0)) if alnum(a));
        !before && !after
    } else {
        let before = pos >= 1 && alnum(data[pos - 1]);
        let after = data.get(end).is_some_and(|&a| alnum(a));
        !before && !after
    }
}

impl RuleScan<'_> {
    /// Scan the next chunk (chunks must be consecutive, starting at offset 0). `src` gives
    /// access to the same data for verifying matches that extend beyond the chunk.
    pub fn feed(&mut self, chunk: &[u8], src: &dyn Source) {
        if self.aborted {
            return;
        }
        let carry = self.window.len();
        self.window.extend_from_slice(chunk);
        let window = std::mem::take(&mut self.window);
        let set = self.set;
        'outer: for atoms in [&set.exact, &set.nocase].into_iter().flatten() {
            for m in atoms.ac.find_overlapping_iter(&window) {
                if m.end() <= carry {
                    continue; // already reported while scanning the previous chunk
                }
                let pid = atoms.refs[m.pattern().as_usize()];
                self.verify(pid, self.win_start + m.start() as u64, &window, src);
                if self.aborted {
                    break 'outer;
                }
            }
        }
        self.window = window;
        let keep = ATOM_CARRY.min(self.window.len());
        let cut = self.window.len() - keep;
        self.window.drain(..cut);
        self.win_start += cut as u64;
    }

    fn verify(&mut self, pid: usize, atom_abs: u64, window: &[u8], src: &dyn Source) {
        let spent = self.cost.get(&pid).copied().unwrap_or(0);
        if spent > PATTERN_BUDGET {
            return;
        }
        let remaining_pat = PATTERN_BUDGET.saturating_sub(spent);
        let remaining_total = VERIFY_BUDGET.saturating_sub(self.budget);
        let local_limit = remaining_pat.min(remaining_total);
        let mut local_spent = 0u64;
        let mut hit_pat_limit = false;
        self.verify_inner(
            pid,
            atom_abs,
            window,
            src,
            &mut local_spent,
            local_limit,
            &mut hit_pat_limit,
        );
        self.budget = self.budget.saturating_add(local_spent);
        let total_pat = spent.saturating_add(local_spent).saturating_add(1);
        self.cost.insert(pid, total_pat);
        if hit_pat_limit || total_pat > PATTERN_BUDGET {
            let string = self.set.patterns[pid].string as usize;
            self.hits.entry(string).or_default().incomplete = true;
            if total_pat <= PATTERN_BUDGET {
                self.cost.insert(pid, PATTERN_BUDGET + 1);
            }
        }
        if self.budget > VERIFY_BUDGET {
            self.aborted = true;
        }
    }

    fn rule_of_string(&self, s: usize) -> Option<&Rule> {
        let i = self
            .set
            .rules
            .partition_point(|r| r.base <= s)
            .checked_sub(1)?;
        Some(&self.set.rules[i])
    }

    /// Most expensive patterns so far: `(rule name, string index in rule, cost)`.
    pub fn hot_patterns(&self, n: usize) -> Vec<(String, usize, u64)> {
        let mut v: Vec<_> = self.cost.iter().map(|(&p, &c)| (p, c)).collect();
        v.sort_by_key(|&(_, cost)| std::cmp::Reverse(cost));
        v.into_iter()
            .take(n)
            .filter_map(|(pid, cost)| {
                let s = self.set.patterns[pid].string as usize;
                let r = self.rule_of_string(s)?;
                Some((r.name.clone(), s - r.base, cost))
            })
            .collect()
    }

    /// Names of rules with at least one string that ran out of verification budget
    /// (those strings are undefined for this file).
    pub fn degraded_rules(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .cost
            .iter()
            .filter(|(_, &c)| c > PATTERN_BUDGET)
            .filter_map(|(&pid, _)| self.rule_of_string(self.set.patterns[pid].string as usize))
            .map(|r| r.name.clone())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_inner(
        &mut self,
        pid: usize,
        atom_abs: u64,
        window: &[u8],
        src: &dyn Source,
        local_spent: &mut u64,
        local_limit: u64,
        hit_pat_limit: &mut bool,
    ) {
        let p = &self.set.patterns[pid];
        let Some(s_hi) = atom_abs.checked_sub(p.atom_lo as u64) else {
            return;
        };
        let s_lo = atom_abs.saturating_sub(p.atom_hi as u64);
        let entry = self.hits.entry(p.string as usize).or_default();
        if entry.offs.len() >= MAX_MATCHES_PER_STRING * 2 {
            entry.overflow = true;
            return;
        }
        let from = s_lo.saturating_sub(2);
        let to = s_hi + p.max_len as u64 + 2;
        let win_end = self.win_start + window.len() as u64;
        let data: Cow<'_, [u8]> = if from >= self.win_start && to <= win_end {
            let a = (from - self.win_start) as usize;
            Cow::Borrowed(&window[a..a + (to - from) as usize])
        } else {
            let mut buf = vec![0u8; (to - from) as usize];
            let n = src.read_at(from, &mut buf);
            buf.truncate(n);
            Cow::Owned(buf)
        };
        for s in s_lo..=s_hi {
            *local_spent += 1;
            if *local_spent > local_limit {
                *hit_pat_limit = true;
                return;
            }
            let rel = (s - from) as usize;
            let Some(end) = p.match_at(&data, rel, local_spent, local_limit, hit_pat_limit) else {
                if *hit_pat_limit {
                    return;
                }
                continue;
            };
            if p.fullword && !fullword_ok(&data, rel, end, p.wide) {
                continue;
            }
            let entry = self.hits.entry(p.string as usize).or_default();
            entry.offs.push((s, (end - rel) as u32));
        }
    }

    /// `true` when the verification budget ran out (the scan yields no rule verdict).
    pub fn aborted(&self) -> bool {
        self.aborted
    }

    /// Evaluate all conditions and return the matching public rules. `path` feeds the
    /// `filename` / `filepath` / `extension` externals.
    pub fn finish(mut self, src: &dyn Source, path: Option<&Path>) -> Vec<RuleHit> {
        if self.aborted {
            return Vec::new();
        }
        for h in self.hits.values_mut() {
            h.offs.sort_unstable();
            h.offs.dedup_by_key(|o| o.0);
            if h.offs.len() > MAX_MATCHES_PER_STRING {
                h.offs.truncate(MAX_MATCHES_PER_STRING);
                h.overflow = true;
            }
        }
        let set = self.set;
        let mut ev = Ev {
            hits: &self.hits,
            src,
            path,
            pe: None,
            imphash: None,
            hists: Vec::new(),
            results: vec![false; set.rules.len()],
            base: 0,
            vars: Vec::new(),
            anon: Vec::new(),
            steps: 0,
            max_steps: 250_000,
        };
        // Evaluate every rule in declaration (topological) order so a `global rule`
        // referencing an earlier `private rule` sees its computed result, then gate
        // public rule emission by all `global` rules in that source.
        let mut source_ok = vec![true; set.sources];
        for (i, r) in set.rules.iter().enumerate() {
            let ok = source_ok[r.source] && ev.rule(r);
            ev.results[i] = ok;
            if r.global && !ok {
                source_ok[r.source] = false;
            }
        }
        let mut out = Vec::new();
        for (i, r) in set.rules.iter().enumerate() {
            if source_ok[r.source] && ev.results[i] && !r.private && !r.global {
                out.push(RuleHit {
                    name: r.name.clone(),
                    author: r.author.clone(),
                    score: r.score,
                });
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------------------
// Condition evaluation (three-valued: undefined ≈ YARA's UNDEFINED)
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum V {
    U,
    B(bool),
    I(i64),
    F(f64),
    S(Vec<u8>),
}

impl V {
    fn truth(&self) -> Option<bool> {
        match self {
            V::U => None,
            V::B(b) => Some(*b),
            V::I(n) => Some(*n != 0),
            V::F(f) => Some(*f != 0.0),
            V::S(s) => Some(!s.is_empty()),
        }
    }

    fn int(&self) -> Option<i64> {
        match self {
            V::I(n) => Some(*n),
            V::B(b) => Some(i64::from(*b)),
            _ => None,
        }
    }

    fn from_truth(t: Option<bool>) -> V {
        t.map_or(V::U, V::B)
    }
}

struct Ev<'a> {
    hits: &'a HashMap<usize, Hits>,
    src: &'a dyn Source,
    path: Option<&'a Path>,
    pe: Option<Option<PeInfo>>,
    imphash: Option<Option<String>>,
    /// `(offset, length)` → byte histogram (`None` = range undefined).
    hists: Vec<HistEntry>,
    results: Vec<bool>,
    base: usize,
    vars: Vec<i64>,
    anon: Vec<usize>,
    steps: u32,
    max_steps: u32,
}

const NO_HITS: &Hits = &Hits {
    offs: Vec::new(),
    overflow: false,
    incomplete: false,
};

fn quantify(q: &Quant, truths: &[Option<bool>], k: Option<i64>) -> V {
    let n = truths.len() as i64;
    let t = truths.iter().filter(|x| **x == Some(true)).count() as i64;
    let u = truths.iter().filter(|x| x.is_none()).count() as i64;
    let at_least = |k: i64| {
        if k < 0 {
            return V::B(false);
        }
        if k == 0 {
            // `0 of …` means "none of" in YARA 4.
            return if t > 0 {
                V::B(false)
            } else if u > 0 {
                V::U
            } else {
                V::B(true)
            };
        }
        if t >= k {
            V::B(true)
        } else if t + u >= k {
            V::U
        } else {
            V::B(false)
        }
    };
    match q {
        Quant::Any => at_least(1),
        Quant::All => {
            if t == n {
                V::B(true)
            } else if t + u == n {
                V::U
            } else {
                V::B(false)
            }
        }
        Quant::None => at_least(0),
        Quant::Count(_) => k.map_or(V::U, at_least),
        Quant::Percent(_) => k.map_or(V::U, |p| {
            if !(0..=100).contains(&p) {
                V::B(false)
            } else if p == 0 {
                at_least(0)
            } else {
                let req = ((i128::from(p) * i128::from(n) + 99) / 100) as i64;
                at_least(req)
            }
        }),
    }
}

impl Ev<'_> {
    fn rule(&mut self, r: &Rule) -> bool {
        self.base = r.base;
        self.vars = vec![0; r.vars];
        self.anon.clear();
        self.steps = 0;
        self.eval(&r.cond).truth() == Some(true)
    }

    fn string(&self, s: SRef) -> Option<&Hits> {
        let local = match s {
            SRef::Id(i) => i,
            SRef::Anon => *self.anon.last()?,
        };
        Some(self.hits.get(&(self.base + local)).unwrap_or(NO_HITS))
    }

    fn pe(&mut self) -> Option<&PeInfo> {
        if self.pe.is_none() {
            self.pe = Some(PeInfo::parse(self.src));
        }
        self.pe.as_ref().and_then(Option::as_ref)
    }

    fn int(&mut self, e: &Expr) -> Option<i64> {
        self.eval(e).int()
    }

    fn matches(&mut self, s: SRef, anchor: &Anchor) -> Option<bool> {
        let (lo, hi) = match anchor {
            Anchor::None => {
                let h = self.string(s)?;
                return if !h.offs.is_empty() || h.overflow {
                    Some(true)
                } else if h.incomplete {
                    None
                } else {
                    Some(false)
                };
            }
            Anchor::At(e) => {
                let n = self.int(e)?;
                (n, n)
            }
            Anchor::In(a, b) => (self.int(a)?, self.int(b)?),
        };
        let h = self.string(s)?;
        let found = h
            .offs
            .iter()
            .any(|&(o, _)| (o as i64) >= lo && (o as i64) <= hi);
        if found {
            Some(true)
        } else if h.overflow || h.incomplete {
            None
        } else {
            Some(false)
        }
    }

    fn ext(&self, x: Ext) -> V {
        let Some(p) = self.path else {
            return V::U;
        };
        let raw = p.to_string_lossy();
        let s = match x {
            Ext::Filename => {
                let name = crate::path_util::file_name_any_sep(&raw);
                (!name.is_empty()).then(|| name.to_string())
            }
            Ext::Filepath => crate::path_util::parent_dir_any_sep(&raw).map(str::to_string),
            Ext::Extension => {
                let fname = crate::path_util::file_name_any_sep(&raw);
                let ext = match fname.rfind('.') {
                    Some(idx) if idx > 0 => format!(".{}", &fname[idx + 1..]),
                    _ => String::new(),
                };
                Some(ext)
            }
        };
        s.map_or(V::U, |s| V::S(s.into_bytes()))
    }

    fn read(&self, width: u8, signed: bool, be: bool, off: i64) -> V {
        let Ok(off) = u64::try_from(off) else {
            return V::U;
        };
        let mut buf = [0u8; 4];
        let w = usize::from(width);
        if self.src.read_at(off, &mut buf[..w]) != w {
            return V::U;
        }
        let bytes = &buf[..w];
        let mut n: u64 = 0;
        if be {
            bytes.iter().for_each(|&b| n = (n << 8) | u64::from(b));
        } else {
            bytes
                .iter()
                .rev()
                .for_each(|&b| n = (n << 8) | u64::from(b));
        }
        let v = if signed {
            let shift = 64 - 8 * w as u32;
            ((n << shift) as i64) >> shift
        } else {
            n as i64
        };
        V::I(v)
    }

    fn eval(&mut self, e: &Expr) -> V {
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.max_steps {
            return V::U;
        }
        match e {
            Expr::Bool(b) => V::B(*b),
            Expr::Int(n) => V::I(*n),
            Expr::Float(f) => V::F(*f),
            Expr::Str(s) => V::S(s.clone()),
            Expr::Unknown => V::U,
            Expr::Filesize => V::I(self.src.size() as i64),
            Expr::Entrypoint => self
                .pe()
                .and_then(PeInfo::entry_point_offset)
                .map_or(V::U, |o| V::I(o as i64)),
            Expr::Read {
                width,
                signed,
                be,
                off,
            } => match self.int(off) {
                Some(o) => self.read(*width, *signed, *be, o),
                None => V::U,
            },
            Expr::Match { s, anchor } => V::from_truth(self.matches(*s, anchor)),
            Expr::Count { s, range } => {
                let bounds = match range {
                    Some((a, b)) => match (self.int(a), self.int(b)) {
                        (Some(a), Some(b)) => Some((a, b)),
                        _ => return V::U,
                    },
                    None => None,
                };
                let Some(h) = self.string(*s) else {
                    return V::U;
                };
                if h.overflow || h.incomplete {
                    return V::U;
                }
                let n = match bounds {
                    Some((a, b)) => h
                        .offs
                        .iter()
                        .filter(|&&(o, _)| (o as i64) >= a && (o as i64) <= b)
                        .count(),
                    None => h.offs.len(),
                };
                V::I(n as i64)
            }
            Expr::Offset { s, idx } | Expr::Length { s, idx } => {
                let is_offset = matches!(e, Expr::Offset { .. });
                let Some(i) = self.int(idx) else {
                    return V::U;
                };
                let Some(h) = self.string(*s) else {
                    return V::U;
                };
                if h.incomplete {
                    return V::U;
                }
                i.checked_sub(1)
                    .and_then(|z| usize::try_from(z).ok())
                    .and_then(|idx| h.offs.get(idx))
                    .map_or(V::U, |&(o, l)| {
                        V::I(if is_offset { o as i64 } else { i64::from(l) })
                    })
            }
            Expr::Of { q, set, anchor } => {
                let truths: Vec<Option<bool>> = set
                    .iter()
                    .map(|&i| self.matches(SRef::Id(i), anchor))
                    .collect();
                let k = self.quant_k(q);
                quantify(q, &truths, k)
            }
            Expr::ForOf { q, set, body } => {
                let mut truths = Vec::with_capacity(set.len());
                for &i in set {
                    self.anon.push(i);
                    truths.push(self.eval(body).truth());
                    self.anon.pop();
                }
                let k = self.quant_k(q);
                quantify(q, &truths, k)
            }
            Expr::ForIn { q, var, iter, body } => {
                let items: Vec<i64> = match iter {
                    Iter::Range(a, b) => {
                        let (Some(a), Some(b)) = (self.int(a), self.int(b)) else {
                            return V::U;
                        };
                        if b.saturating_sub(a) >= MAX_LOOP {
                            return V::U;
                        }
                        (a..=b).collect()
                    }
                    Iter::List(xs) => {
                        let mut out = Vec::with_capacity(xs.len());
                        for x in xs {
                            match self.int(x) {
                                Some(v) => out.push(v),
                                None => return V::U,
                            }
                        }
                        out
                    }
                };
                let mut truths = Vec::with_capacity(items.len());
                for v in items {
                    if self.steps > self.max_steps {
                        return V::U;
                    }
                    self.vars[*var] = v;
                    truths.push(self.eval(body).truth());
                }
                let k = self.quant_k(q);
                quantify(q, &truths, k)
            }
            Expr::Var(v) => V::I(self.vars[*v]),
            Expr::Neg(a) => match self.eval(a) {
                V::I(n) => n.checked_neg().map_or(V::U, V::I),
                V::F(f) => V::F(-f),
                _ => V::U,
            },
            Expr::BitNot(a) => self.int(a).map_or(V::U, |n| V::I(!n)),
            Expr::Not(a) => V::from_truth(self.eval(a).truth().map(|b| !b)),
            Expr::Defined(a) => V::B(!matches!(self.eval(a), V::U)),
            Expr::And(a, b) => {
                let l = self.eval(a).truth();
                if l == Some(false) {
                    return V::B(false);
                }
                match (l, self.eval(b).truth()) {
                    (_, Some(false)) => V::B(false),
                    (Some(true), Some(true)) => V::B(true),
                    _ => V::U,
                }
            }
            Expr::Or(a, b) => {
                let l = self.eval(a).truth();
                if l == Some(true) {
                    return V::B(true);
                }
                match (l, self.eval(b).truth()) {
                    (_, Some(true)) => V::B(true),
                    (Some(false), Some(false)) => V::B(false),
                    _ => V::U,
                }
            }
            Expr::Bin(op, a, b) => {
                let (l, r) = (self.eval(a), self.eval(b));
                binop(*op, l, r)
            }
            Expr::RuleRef(i) => V::B(self.results.get(*i).copied().unwrap_or(false)),
            Expr::Ext(x) => self.ext(*x),
            Expr::Pe(p) => self.pe_expr(p),
            Expr::Math(f, args) => self.math(*f, args),
        }
    }

    /// Byte histogram of `[off, off + len)` clipped to the file, like YARA's math module:
    /// undefined when the range starts outside the file or is empty.
    fn file_hist(&mut self, off: i64, len: i64) -> Option<[u64; 256]> {
        if let Some((_, h)) = self.hists.iter().find(|(k, _)| *k == (off, len)) {
            return h.as_deref().copied();
        }
        let h = self.read_hist(off, len);
        if self.hists.len() >= MATH_CACHE {
            self.hists.remove(0);
        }
        self.hists.push(((off, len), h.map(Box::new)));
        h
    }

    fn read_hist(&self, off: i64, len: i64) -> Option<[u64; 256]> {
        let (off, len) = (u64::try_from(off).ok()?, u64::try_from(len).ok()?);
        let size = self.src.size();
        if off >= size {
            return None;
        }
        let len = len.min(size - off);
        if len == 0 || len > MATH_MAX_BYTES {
            return None;
        }
        let mut hist = [0u64; 256];
        let mut buf = vec![0u8; (1 << 20).min(len as usize)];
        let mut pos = off;
        while pos < off + len {
            let want = buf.len().min((off + len - pos) as usize);
            let n = self.src.read_at(pos, &mut buf[..want]);
            if n == 0 {
                return None;
            }
            buf[..n].iter().for_each(|&b| hist[usize::from(b)] += 1);
            pos += n as u64;
        }
        Some(hist)
    }

    fn math(&mut self, f: MathFn, args: &[Expr]) -> V {
        let vals: Vec<V> = args.iter().map(|a| self.eval(a)).collect();
        if vals.iter().any(|v| matches!(v, V::U)) {
            return V::U;
        }
        let float = |v: &V| match v {
            V::F(x) => Some(*x),
            V::I(n) => Some(*n as f64),
            _ => None,
        };
        match f {
            MathFn::InRange => {
                return match (float(&vals[0]), float(&vals[1]), float(&vals[2])) {
                    (Some(t), Some(lo), Some(hi)) => V::B(lo <= t && t <= hi),
                    _ => V::U,
                }
            }
            MathFn::Min | MathFn::Max => {
                return match (vals[0].int(), vals[1].int()) {
                    // YARA compares these as unsigned integers.
                    (Some(a), Some(b)) => {
                        let (ua, ub) = (a as u64, b as u64);
                        let pick_a = if f == MathFn::Min { ua <= ub } else { ua >= ub };
                        V::I(if pick_a { a } else { b })
                    }
                    _ => V::U,
                };
            }
            MathFn::Abs => return vals[0].int().and_then(i64::checked_abs).map_or(V::U, V::I),
            MathFn::ToNumber => {
                return match vals[0] {
                    V::B(b) => V::I(i64::from(b)),
                    _ => V::U,
                }
            }
            _ => {}
        }
        // Distribution functions: (data args..., extra args...) where data is either a
        // string or an (offset, length) pair, or the whole file when omitted.
        let whole = (0, self.src.size() as i64);
        let (hist, extra): (Option<[u64; 256]>, Vec<V>) = match (f, vals.as_slice()) {
            (MathFn::Count | MathFn::Percentage, [byte]) => {
                (self.file_hist(whole.0, whole.1), vec![byte.clone()])
            }
            (MathFn::Count | MathFn::Percentage, [byte, o, l]) => match (o.int(), l.int()) {
                (Some(o), Some(l)) => (self.file_hist(o, l), vec![byte.clone()]),
                _ => return V::U,
            },
            (MathFn::Mode, []) => (self.file_hist(whole.0, whole.1), Vec::new()),
            (_, [V::S(s), rest @ ..]) => {
                let mut h = [0u64; 256];
                s.iter().for_each(|&b| h[usize::from(b)] += 1);
                ((!s.is_empty()).then_some(h), rest.to_vec())
            }
            (_, [o, l, rest @ ..]) => match (o.int(), l.int()) {
                (Some(o), Some(l)) => (self.file_hist(o, l), rest.to_vec()),
                _ => return V::U,
            },
            _ => return V::U,
        };
        let Some(hist) = hist else {
            return V::U;
        };
        let total: u64 = hist.iter().sum();
        if total == 0 {
            return V::U;
        }
        let n = total as f64;
        match f {
            MathFn::Entropy => V::F(
                hist.iter()
                    .filter(|&&c| c > 0)
                    .map(|&c| {
                        let p = c as f64 / n;
                        -p * p.log2()
                    })
                    .sum(),
            ),
            MathFn::Mean => V::F(
                hist.iter()
                    .enumerate()
                    .map(|(b, &c)| b as f64 * c as f64)
                    .sum::<f64>()
                    / n,
            ),
            MathFn::Deviation => {
                let Some(mean) = extra.first().and_then(float) else {
                    return V::U;
                };
                V::F(
                    hist.iter()
                        .enumerate()
                        .map(|(b, &c)| (b as f64 - mean).abs() * c as f64)
                        .sum::<f64>()
                        / n,
                )
            }
            MathFn::Count | MathFn::Percentage => {
                let Some(byte) = extra
                    .first()
                    .and_then(V::int)
                    .and_then(|b| u8::try_from(b).ok())
                else {
                    return V::U;
                };
                let c = hist[usize::from(byte)];
                if f == MathFn::Count {
                    V::I(c as i64)
                } else {
                    V::F(c as f64 / n)
                }
            }
            MathFn::Mode => {
                let mut best = 0usize;
                for (b, &c) in hist.iter().enumerate() {
                    if c > hist[best] {
                        best = b;
                    }
                }
                V::I(best as i64)
            }
            MathFn::InRange | MathFn::Min | MathFn::Max | MathFn::Abs | MathFn::ToNumber => V::U,
        }
    }

    fn quant_k(&mut self, q: &Quant) -> Option<i64> {
        match q {
            Quant::Count(e) | Quant::Percent(e) => self.int(e),
            _ => None,
        }
    }

    fn pe_expr(&mut self, p: &PeExpr) -> V {
        // Evaluate argument expressions before borrowing the parsed PE.
        let arg = |ev: &mut Self, e: &Expr| ev.eval(e);
        let (a1, a2) = match p {
            PeExpr::Section(e, _)
            | PeExpr::SectionIndex(e)
            | PeExpr::Exports(e)
            | PeExpr::ImportsDll(e) => (Some(arg(self, e)), None),
            PeExpr::ImportsFn(d, f) => (Some(arg(self, d)), Some(arg(self, f))),
            _ => (None, None),
        };
        if matches!(p, PeExpr::IsPe) {
            return V::B(self.pe().is_some());
        }
        if matches!(p, PeExpr::Imphash) {
            if self.imphash.is_none() {
                let h = self.pe().and_then(PeInfo::imphash);
                self.imphash = Some(h);
            }
            return self
                .imphash
                .clone()
                .flatten()
                .map_or(V::U, |h| V::S(h.into_bytes()));
        }
        let Some(pe) = self.pe() else {
            return V::U;
        };
        let int = |n: u64| V::I(n as i64);
        match p {
            PeExpr::IsPe | PeExpr::Imphash => V::U,
            PeExpr::IsDll => V::B(pe.is_dll()),
            PeExpr::Is32 => V::B(!pe.is_64),
            PeExpr::Is64 => V::B(pe.is_64),
            PeExpr::Field(f) => match f {
                PeField::Machine => int(u64::from(pe.machine)),
                PeField::Characteristics => int(u64::from(pe.characteristics)),
                PeField::DllCharacteristics => int(u64::from(pe.dll_characteristics)),
                PeField::Timestamp => int(u64::from(pe.timestamp)),
                PeField::Subsystem => int(u64::from(pe.subsystem)),
                PeField::NumberOfSections => int(pe.sections.len() as u64),
                PeField::NumberOfResources => V::U,
                PeField::NumberOfExports => int(u64::from(pe.number_of_exports)),
                PeField::NumberOfImports => int(pe.imports.len() as u64),
                PeField::NumberOfImportedFunctions => int(pe.number_of_imported_functions() as u64),
                PeField::NumberOfSignatures => {
                    if pe.security_size == 0 {
                        V::I(0)
                    } else {
                        V::U
                    }
                }
                PeField::EntryPoint => pe.entry_point_offset().map_or(V::U, int),
                PeField::EntryPointRaw => int(u64::from(pe.entry_point_rva)),
                PeField::ImageBase => int(pe.image_base),
                PeField::SizeOfImage => int(u64::from(pe.size_of_image)),
            },
            PeExpr::Section(_, f) => {
                let Some(s) = a1
                    .and_then(|v| v.int())
                    .and_then(|i| usize::try_from(i).ok())
                    .and_then(|i| pe.sections.get(i))
                else {
                    return V::U;
                };
                match f {
                    SectionField::Name => V::S(s.name.clone()),
                    SectionField::RawDataOffset => int(u64::from(s.raw_offset)),
                    SectionField::RawDataSize => int(u64::from(s.raw_size)),
                    SectionField::VirtualAddress => int(u64::from(s.virtual_address)),
                    SectionField::VirtualSize => int(u64::from(s.virtual_size)),
                    SectionField::Characteristics => int(u64::from(s.characteristics)),
                }
            }
            PeExpr::SectionIndex(_) => match a1 {
                Some(V::S(name)) => pe.section_index(&name).map_or(V::U, |i| int(i as u64)),
                _ => V::U,
            },
            PeExpr::Exports(_) => match a1 {
                Some(V::S(name)) => V::B(pe.exports(&name)),
                Some(V::I(o)) => V::B(pe.exports_ordinal(o)),
                _ => V::U,
            },
            PeExpr::ImportsDll(_) => match a1 {
                Some(V::S(dll)) => V::B(pe.imports_dll(&dll)),
                _ => V::U,
            },
            PeExpr::ImportsFn(..) => match (a1, a2) {
                (Some(V::S(dll)), Some(V::S(f))) => V::B(pe.imports_fn(&dll, &f)),
                (Some(V::S(dll)), Some(V::I(o))) => V::B(pe.imports_ordinal(&dll, o)),
                _ => V::U,
            },
        }
    }
}

fn binop(op: BinOp, l: V, r: V) -> V {
    use BinOp::*;
    match (l, r) {
        (V::U, _) | (_, V::U) => V::U,
        (V::S(a), V::S(b)) => {
            let lower = |s: &[u8]| s.to_ascii_lowercase();
            let b_ = match op {
                Eq => a == b,
                Ne => a != b,
                Lt => a < b,
                Le => a <= b,
                Gt => a > b,
                Ge => a >= b,
                Contains => contains(&a, &b),
                IContains => contains(&lower(&a), &lower(&b)),
                StartsWith => a.starts_with(&b),
                IStartsWith => lower(&a).starts_with(&lower(&b)),
                EndsWith => a.ends_with(&b),
                IEndsWith => lower(&a).ends_with(&lower(&b)),
                IEquals => a.eq_ignore_ascii_case(&b),
                _ => return V::U,
            };
            V::B(b_)
        }
        (V::S(_), _) | (_, V::S(_)) => V::U,
        (l, r) => {
            let as_f = |v: &V| match v {
                V::F(f) => Some(*f),
                V::I(n) => Some(*n as f64),
                V::B(b) => Some(f64::from(u8::from(*b))),
                _ => None,
            };
            if matches!(l, V::F(_)) || matches!(r, V::F(_)) {
                let (Some(a), Some(b)) = (as_f(&l), as_f(&r)) else {
                    return V::U;
                };
                return match op {
                    Add => V::F(a + b),
                    Sub => V::F(a - b),
                    Mul => V::F(a * b),
                    Div if b != 0.0 => V::F(a / b),
                    Eq => V::B(a == b),
                    Ne => V::B(a != b),
                    Lt => V::B(a < b),
                    Le => V::B(a <= b),
                    Gt => V::B(a > b),
                    Ge => V::B(a >= b),
                    _ => V::U,
                };
            }
            let (Some(a), Some(b)) = (l.int(), r.int()) else {
                return V::U;
            };
            let opt = |o: Option<i64>| o.map_or(V::U, V::I);
            match op {
                Add => opt(a.checked_add(b)),
                Sub => opt(a.checked_sub(b)),
                Mul => opt(a.checked_mul(b)),
                Div => opt(a.checked_div(b)),
                Mod => opt(a.checked_rem(b)),
                Shl => match u32::try_from(b) {
                    Ok(s) if s < 64 => V::I(a << s),
                    Ok(_) => V::I(0),
                    Err(_) => V::U,
                },
                Shr => match u32::try_from(b) {
                    Ok(s) if s < 64 => V::I(a >> s),
                    Ok(_) => V::I(0),
                    Err(_) => V::U,
                },
                BitAnd => V::I(a & b),
                BitOr => V::I(a | b),
                BitXor => V::I(a ^ b),
                Eq => V::B(a == b),
                Ne => V::B(a != b),
                Lt => V::B(a < b),
                Le => V::B(a <= b),
                Gt => V::B(a > b),
                Ge => V::B(a >= b),
                _ => V::U,
            }
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests;

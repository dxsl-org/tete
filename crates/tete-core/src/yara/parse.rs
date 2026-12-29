//! YARA-lite parser: rule source text → [`ParsedRule`] (string patterns + condition AST).
//!
//! Anything the engine cannot evaluate *exactly* is either rejected (string features such as
//! regexes or `xor`, which would change what matches) or, for module fields / functions it
//! does not implement, compiled to [`Expr::Unknown`]. Unknown values follow YARA's
//! "undefined" semantics with Kleene logic, so they can only ever make a rule *not* match —
//! never produce a false hit.

use std::collections::HashMap;
use std::ops::Range;

/// Minimum run of fixed bytes every string variant needs (its Aho-Corasick atom).
pub(super) const MIN_ATOM: usize = 3;
/// Longest possible match of one string, jumps included.
pub(super) const MAX_STRING_LEN: usize = 8192;
/// Unbounded jumps `[n-]` / `[-]` are capped to this span (can only cause a miss).
const UNBOUNDED_JUMP_SPAN: u32 = 1024;
/// Hex alternatives are expanded into separate patterns; more variants than this are refused.
const MAX_VARIANTS: usize = 64;
/// Expression nesting limit (protects the recursive parser and evaluator).
const MAX_DEPTH: usize = 96;

/// Modules whose fields are accepted as "undefined" (except the `pe` subset we implement).
const KNOWN_MODULES: &[&str] = &[
    "pe", "math", "hash", "dotnet", "elf", "magic", "cuckoo", "console", "time", "string", "macho",
    "dex", "lnk",
];
/// LOKI / THOR external variables we cannot provide (always undefined).
const UNKNOWN_EXTERNALS: &[&str] = &["filetype", "owner", "md5", "sha1", "sha256"];

// ---------------------------------------------------------------------------------------
// AST
// ---------------------------------------------------------------------------------------

/// One pattern byte: `(data & mask) == (val & mask)`, inverted when `negate` (`~XX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ByteTok {
    pub val: u8,
    pub mask: u8,
    pub negate: bool,
}

impl ByteTok {
    pub(super) const fn exact(val: u8) -> Self {
        Self {
            val,
            mask: 0xFF,
            negate: false,
        }
    }

    pub(super) fn is_exact(&self) -> bool {
        self.mask == 0xFF && !self.negate
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tok {
    Byte(ByteTok),
    /// Skip between `min` and `max` bytes (inclusive; bounded by `MAX_STRING_LEN`).
    Jump(u16, u16),
}

/// One concrete byte pattern of a string (a string may expand to several).
#[derive(Debug, Clone)]
pub(super) struct PatternDef {
    pub toks: Vec<Tok>,
    pub nocase: bool,
    pub fullword: bool,
    pub wide: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Shl,
    Shr,
    BitAnd,
    BitOr,
    BitXor,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
    IContains,
    StartsWith,
    IStartsWith,
    EndsWith,
    IEndsWith,
    IEquals,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SRef {
    /// Index of the string within its rule.
    Id(usize),
    /// `$` / `#` / `@` / `!` inside `for … of … : ( … )`.
    Anon,
}

#[derive(Debug, Clone)]
pub(super) enum Anchor {
    None,
    At(Box<Expr>),
    In(Box<Expr>, Box<Expr>),
}

#[derive(Debug, Clone)]
pub(super) enum Quant {
    Any,
    All,
    None,
    Count(Box<Expr>),
    Percent(Box<Expr>),
}

#[derive(Debug, Clone)]
pub(super) enum Iter {
    Range(Box<Expr>, Box<Expr>),
    List(Vec<Expr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ext {
    Filename,
    Filepath,
    Extension,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PeField {
    Machine,
    Characteristics,
    DllCharacteristics,
    Timestamp,
    Subsystem,
    NumberOfSections,
    NumberOfResources,
    NumberOfExports,
    NumberOfImports,
    NumberOfImportedFunctions,
    NumberOfSignatures,
    EntryPoint,
    EntryPointRaw,
    ImageBase,
    SizeOfImage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SectionField {
    Name,
    RawDataOffset,
    RawDataSize,
    VirtualAddress,
    VirtualSize,
    Characteristics,
}

#[derive(Debug, Clone)]
pub(super) enum PeExpr {
    IsPe,
    IsDll,
    Is32,
    Is64,
    Field(PeField),
    Section(Box<Expr>, SectionField),
    SectionIndex(Box<Expr>),
    Exports(Box<Expr>),
    ImportsDll(Box<Expr>),
    ImportsFn(Box<Expr>, Box<Expr>),
    Imphash,
}

#[derive(Debug, Clone)]
pub(super) enum Expr {
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(Vec<u8>),
    /// A module field / function / external we do not implement: always undefined.
    Unknown,
    Filesize,
    Entrypoint,
    Read {
        width: u8,
        signed: bool,
        be: bool,
        off: Box<Expr>,
    },
    Match {
        s: SRef,
        anchor: Anchor,
    },
    Count {
        s: SRef,
        range: Option<(Box<Expr>, Box<Expr>)>,
    },
    Offset {
        s: SRef,
        idx: Box<Expr>,
    },
    Length {
        s: SRef,
        idx: Box<Expr>,
    },
    Of {
        q: Quant,
        set: Vec<usize>,
        anchor: Anchor,
    },
    ForOf {
        q: Quant,
        set: Vec<usize>,
        body: Box<Expr>,
    },
    ForIn {
        q: Quant,
        var: usize,
        iter: Iter,
        body: Box<Expr>,
    },
    Var(usize),
    Neg(Box<Expr>),
    BitNot(Box<Expr>),
    Not(Box<Expr>),
    Defined(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    RuleRef(usize),
    Ext(Ext),
    Pe(PeExpr),
    Math(MathFn, Vec<Expr>),
}

/// Implemented `math` module functions (argument shapes are checked by the parser).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MathFn {
    Entropy,
    Mean,
    Deviation,
    Count,
    Percentage,
    Mode,
    InRange,
    Min,
    Max,
    Abs,
    ToNumber,
}

#[derive(Debug, Clone)]
pub(super) struct ParsedRule {
    pub name: String,
    pub private: bool,
    pub global: bool,
    pub author: Option<String>,
    pub score: Option<i64>,
    pub string_count: usize,
    /// Pattern variants per string (`wide ascii` → 2, hex alternatives → several).
    pub strings: Vec<Vec<PatternDef>>,
    pub cond: Expr,
    pub vars: usize,
    pub uses_unknown: bool,
    pub uses_pe: bool,
    /// Global indexes of rules referenced by the condition.
    pub deps: Vec<usize>,
    /// Byte range of the rule in its source.
    pub span: Range<usize>,
}

// ---------------------------------------------------------------------------------------
// Lexing cursor
// ---------------------------------------------------------------------------------------

enum Num {
    Int(i64),
    Float(f64),
}

struct Cur<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> Cur<'a> {
    fn line(&self) -> usize {
        self.s[..self.i.min(self.s.len())]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            + 1
    }

    fn err(&self, msg: impl std::fmt::Display) -> String {
        format!("line {}: {msg}", self.line())
    }

    fn ws(&mut self) {
        loop {
            while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
                self.i += 1;
            }
            if self.s[self.i..].starts_with(b"//") {
                while self.i < self.s.len() && self.s[self.i] != b'\n' {
                    self.i += 1;
                }
            } else if self.s[self.i..].starts_with(b"/*") {
                self.i += 2;
                while self.i < self.s.len() && !self.s[self.i..].starts_with(b"*/") {
                    self.i += 1;
                }
                self.i = (self.i + 2).min(self.s.len());
            } else {
                return;
            }
        }
    }

    fn eof(&mut self) -> bool {
        self.ws();
        self.i >= self.s.len()
    }

    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.s.get(self.i).copied()
    }

    /// Raw byte `k` positions after the cursor (no whitespace skipping).
    fn raw(&self, k: usize) -> Option<u8> {
        self.s.get(self.i + k).copied()
    }

    fn starts(&mut self, lit: &[u8]) -> bool {
        self.ws();
        self.s[self.i..].starts_with(lit)
    }

    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, c: u8) -> Result<(), String> {
        if self.eat(c) {
            Ok(())
        } else {
            Err(self.err(format!("expected '{}'", c as char)))
        }
    }

    fn peek_ident(&mut self) -> Option<&'a str> {
        self.ws();
        let start = self.i;
        let s = self.s;
        if start >= s.len() || !(s[start].is_ascii_alphabetic() || s[start] == b'_') {
            return None;
        }
        let mut j = start + 1;
        while j < s.len() && (s[j].is_ascii_alphanumeric() || s[j] == b'_') {
            j += 1;
        }
        std::str::from_utf8(&s[start..j]).ok()
    }

    fn ident(&mut self) -> Option<String> {
        let id = self.peek_ident()?;
        self.i += id.len();
        Some(id.to_string())
    }

    fn kw(&mut self, k: &str) -> bool {
        if self.peek_ident() == Some(k) {
            self.i += k.len();
            true
        } else {
            false
        }
    }

    fn number(&mut self) -> Option<Num> {
        self.ws();
        let s = self.s;
        let mut j = self.i;
        let digits = |j: &mut usize, pred: fn(&u8) -> bool| {
            let st = *j;
            while *j < s.len() && pred(&s[*j]) {
                *j += 1;
            }
            st
        };
        let value: i64 = if s[j..].starts_with(b"0x") || s[j..].starts_with(b"0X") {
            j += 2;
            let st = digits(&mut j, u8::is_ascii_hexdigit);
            u64::from_str_radix(std::str::from_utf8(&s[st..j]).ok()?, 16).ok()? as i64
        } else if s[j..].starts_with(b"0o") {
            j += 2;
            let st = digits(&mut j, |b| (b'0'..=b'7').contains(b));
            i64::from_str_radix(std::str::from_utf8(&s[st..j]).ok()?, 8).ok()?
        } else {
            let st = digits(&mut j, u8::is_ascii_digit);
            if st == j {
                return None;
            }
            if s.get(j) == Some(&b'.') && s.get(j + 1).is_some_and(u8::is_ascii_digit) {
                j += 1;
                digits(&mut j, u8::is_ascii_digit);
                let f = std::str::from_utf8(&s[st..j]).ok()?.parse::<f64>().ok()?;
                self.i = j;
                return Some(Num::Float(f));
            }
            std::str::from_utf8(&s[st..j]).ok()?.parse::<i64>().ok()?
        };
        let mult = if s[j..].starts_with(b"KB") {
            j += 2;
            1024
        } else if s[j..].starts_with(b"MB") {
            j += 2;
            1024 * 1024
        } else {
            1
        };
        if j < s.len() && (s[j].is_ascii_alphanumeric() || s[j] == b'_') {
            return None;
        }
        self.i = j;
        value.checked_mul(mult).map(Num::Int)
    }

    fn int(&mut self) -> Option<i64> {
        match self.number()? {
            Num::Int(n) => Some(n),
            Num::Float(_) => None,
        }
    }

    fn text(&mut self) -> Result<Vec<u8>, String> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            let Some(&c) = self.s.get(self.i) else {
                return Err(self.err("unterminated string"));
            };
            self.i += 1;
            match c {
                b'"' => return Ok(out),
                b'\n' => return Err(self.err("newline in string")),
                b'\\' => {
                    let Some(&e) = self.s.get(self.i) else {
                        return Err(self.err("unterminated escape"));
                    };
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'\\' => out.push(b'\\'),
                        b'"' => out.push(b'"'),
                        b'x' => {
                            let hex = self
                                .s
                                .get(self.i..self.i + 2)
                                .and_then(|h| std::str::from_utf8(h).ok())
                                .and_then(|h| u8::from_str_radix(h, 16).ok())
                                .ok_or_else(|| self.err("bad \\x escape"))?;
                            self.i += 2;
                            out.push(hex);
                        }
                        other => {
                            return Err(self.err(format!("unsupported escape \\{}", other as char)))
                        }
                    }
                }
                _ => out.push(c),
            }
        }
    }

    /// Skip a `/regex/flags` literal (used where an undefined value is acceptable).
    fn skip_regex(&mut self) -> Result<(), String> {
        self.expect(b'/')?;
        let mut in_class = false;
        loop {
            let Some(&c) = self.s.get(self.i) else {
                return Err(self.err("unterminated regex"));
            };
            self.i += 1;
            match c {
                b'\\' => match self.s.get(self.i) {
                    Some(b'\n') => return Err(self.err("newline in regex")),
                    Some(_) => self.i += 1,
                    None => return Err(self.err("unterminated regex escape")),
                },
                b'[' if !in_class => in_class = true,
                b']' if in_class => in_class = false,
                b'/' if !in_class => break,
                b'\n' => return Err(self.err("newline in regex")),
                _ => {}
            }
        }
        while matches!(self.s.get(self.i), Some(b'i' | b's')) {
            self.i += 1;
        }
        Ok(())
    }

    /// `<sigil>name`, `<sigil>prefix*` or a bare `<sigil>` (returned with the sigil).
    fn sigil_ref(&mut self, sigil: u8) -> Result<String, String> {
        self.expect(sigil)?;
        let mut id = String::from(sigil as char);
        while let Some(&c) = self.s.get(self.i) {
            if c.is_ascii_alphanumeric() || c == b'_' {
                id.push(c as char);
                self.i += 1;
            } else {
                break;
            }
        }
        if self.s.get(self.i) == Some(&b'*') {
            self.i += 1;
            id.push('*');
        }
        Ok(id)
    }

    fn hex_seq(&mut self, in_alt: bool, depth: usize) -> Result<Vec<HexNode>, String> {
        if depth > 8 {
            return Err(self.err("hex alternatives nested too deeply"));
        }
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None => return Err(self.err("unterminated hex string")),
                Some(b'}') if !in_alt => return Ok(out),
                Some(b')' | b'|') if in_alt => return Ok(out),
                Some(b'[') => {
                    self.i += 1;
                    let lo = if self.peek() == Some(b'-') {
                        0
                    } else {
                        self.int().ok_or_else(|| self.err("expected jump length"))?
                    };
                    let hi = if self.eat(b'-') {
                        if self.peek() == Some(b']') {
                            lo.saturating_add(i64::from(UNBOUNDED_JUMP_SPAN))
                        } else {
                            self.int().ok_or_else(|| self.err("expected jump bound"))?
                        }
                    } else {
                        lo
                    };
                    self.expect(b']')?;
                    let max = MAX_STRING_LEN as i64;
                    if lo < 0 || hi < lo || lo > max {
                        return Err(self.err("invalid jump"));
                    }
                    out.push(HexNode::Tok(Tok::Jump(lo as u16, hi.min(max) as u16)));
                }
                Some(b'(') => {
                    self.i += 1;
                    let mut alts = vec![self.hex_seq(true, depth + 1)?];
                    while self.eat(b'|') {
                        alts.push(self.hex_seq(true, depth + 1)?);
                    }
                    self.expect(b')')?;
                    out.push(HexNode::Alt(alts));
                }
                Some(c) => {
                    let negate = c == b'~';
                    if negate {
                        self.i += 1;
                    }
                    let pair = self
                        .s
                        .get(self.i..self.i + 2)
                        .ok_or_else(|| self.err("truncated hex byte"))?;
                    let nib = |ch: u8| -> Option<(u8, u8)> {
                        match ch {
                            b'?' => Some((0, 0)),
                            _ => (ch as char).to_digit(16).map(|d| (d as u8, 0xF)),
                        }
                    };
                    let (Some((hv, hm)), Some((lv, lm))) = (nib(pair[0]), nib(pair[1])) else {
                        return Err(self.err("invalid hex byte"));
                    };
                    self.i += 2;
                    let mask = (hm << 4) | lm;
                    if negate && mask == 0 {
                        return Err(self.err("'~??' is not valid"));
                    }
                    out.push(HexNode::Tok(Tok::Byte(ByteTok {
                        val: (hv << 4) | lv,
                        mask,
                        negate,
                    })));
                }
            }
        }
    }
}

enum HexNode {
    Tok(Tok),
    Alt(Vec<Vec<HexNode>>),
}

/// Expand hex alternatives into concrete token sequences.
fn expand(nodes: &[HexNode]) -> Option<Vec<Vec<Tok>>> {
    let mut out: Vec<Vec<Tok>> = vec![Vec::new()];
    for n in nodes {
        match n {
            HexNode::Tok(t) => out.iter_mut().for_each(|v| v.push(*t)),
            HexNode::Alt(branches) => {
                let mut tails = Vec::new();
                for b in branches {
                    tails.extend(expand(b)?);
                }
                if out.len().saturating_mul(tails.len()) > MAX_VARIANTS {
                    return None;
                }
                out = out
                    .iter()
                    .flat_map(|head| {
                        tails.iter().map(move |t| {
                            let mut v = head.clone();
                            v.extend_from_slice(t);
                            v
                        })
                    })
                    .collect();
            }
        }
    }
    Some(out)
}

/// Merge adjacent jumps and drop leading / trailing ones.
fn normalize(toks: Vec<Tok>) -> Vec<Tok> {
    let mut out: Vec<Tok> = Vec::with_capacity(toks.len());
    for t in toks {
        match (out.last_mut(), t) {
            (Some(Tok::Jump(a, b)), Tok::Jump(c, d)) => {
                *a = a.saturating_add(c);
                *b = b.saturating_add(d);
            }
            _ => out.push(t),
        }
    }
    while matches!(out.first(), Some(Tok::Jump(..))) {
        out.remove(0);
    }
    while matches!(out.last(), Some(Tok::Jump(..))) {
        out.pop();
    }
    out
}

/// `(min, max)` match length of a token sequence.
pub(super) fn len_range(toks: &[Tok]) -> (usize, usize) {
    toks.iter().fold((0, 0), |(lo, hi), t| match t {
        Tok::Byte(_) => (lo + 1, hi + 1),
        Tok::Jump(a, b) => (lo + *a as usize, hi + *b as usize),
    })
}

/// Bytes so frequent in executables (padding, alignment, small integers, common opcodes)
/// that atoms made of them would fire constantly.
fn is_common(b: u8) -> bool {
    matches!(
        b,
        0x00..=0x08 | 0x0F | 0x10 | 0x20 | 0x40 | 0x80 | 0x8B | 0x89 | 0x90 | 0xCC | 0xE8 | 0xFF
    )
}

/// `true` when an atom is selective enough to drive the Aho-Corasick prefilter: at least two
/// uncommon bytes, or one uncommon byte inside a 5+ byte atom with 3+ distinct values.
pub(super) fn atom_ok(atom: &[u8]) -> bool {
    let rare = atom.iter().filter(|&&b| !is_common(b)).count();
    let mut distinct = atom.to_vec();
    distinct.sort_unstable();
    distinct.dedup();
    distinct.len() >= 2 && (rare >= 2 || (atom.len() >= 5 && rare >= 1 && distinct.len() >= 3))
}

/// Atoms longer than this add almost no selectivity but grow the automaton.
const MAX_ATOM: usize = 8;

/// Best run of exact bytes as `(min offset, max offset, bytes)` relative to the pattern
/// start. Runs at a fixed offset are preferred (one candidate start per hit), then longer
/// runs (capped at [`MAX_ATOM`]), then a smaller offset spread.
pub(super) fn best_atom(toks: &[Tok]) -> Option<(usize, usize, Vec<u8>)> {
    let mut best: Option<(usize, usize, Vec<u8>)> = None;
    let (mut lo, mut hi) = (0usize, 0usize);
    let mut run: Vec<u8> = Vec::new();
    let (mut run_lo, mut run_hi) = (0, 0);
    let key = |lo: usize, hi: usize, len: usize| {
        (
            lo == hi && len >= 4,
            len.min(MAX_ATOM),
            std::cmp::Reverse(hi - lo),
        )
    };
    let mut flush = |run: &mut Vec<u8>, run_lo: usize, run_hi: usize| {
        if run.len() >= MIN_ATOM && atom_ok(&run[..run.len().min(MAX_ATOM)]) {
            let better = match &best {
                None => true,
                Some((blo, bhi, b)) => key(run_lo, run_hi, run.len()) > key(*blo, *bhi, b.len()),
            };
            if better {
                let mut atom = std::mem::take(run);
                atom.truncate(MAX_ATOM);
                best = Some((run_lo, run_hi, atom));
            }
        }
        run.clear();
    };
    for t in toks {
        match t {
            Tok::Byte(b) if b.is_exact() => {
                if run.is_empty() {
                    (run_lo, run_hi) = (lo, hi);
                }
                run.push(b.val);
                lo += 1;
                hi += 1;
            }
            Tok::Byte(_) => {
                flush(&mut run, run_lo, run_hi);
                lo += 1;
                hi += 1;
            }
            Tok::Jump(a, b) => {
                flush(&mut run, run_lo, run_hi);
                lo += *a as usize;
                hi += *b as usize;
            }
        }
    }
    flush(&mut run, run_lo, run_hi);
    best
}

// ---------------------------------------------------------------------------------------
// Rule parser
// ---------------------------------------------------------------------------------------

enum Seg {
    F(String),
    I(Expr),
    C(Vec<Option<Expr>>),
}

struct P<'a, 'n> {
    c: Cur<'a>,
    names: &'n HashMap<String, usize>,
    ids: Vec<String>,
    /// Loop variables, innermost last; `None` slot = opaque (module object) variable.
    scopes: Vec<(String, Option<usize>)>,
    vars: usize,
    anon: usize,
    depth: usize,
    uses_unknown: bool,
    uses_pe: bool,
    deps: Vec<usize>,
}

impl P<'_, '_> {
    fn err(&self, msg: impl std::fmt::Display) -> String {
        self.c.err(msg)
    }

    fn resolve_set(&self, refs: &[String]) -> Result<Vec<usize>, String> {
        let mut out = Vec::new();
        for r in refs {
            let r = r.trim_start_matches('$');
            if let Some(prefix) = r.strip_suffix('*') {
                let found: Vec<usize> = self
                    .ids
                    .iter()
                    .enumerate()
                    .filter(|(_, id)| id.starts_with(prefix))
                    .map(|(i, _)| i)
                    .collect();
                if found.is_empty() {
                    return Err(self.err(format!("no string matches ${r}")));
                }
                out.extend(found);
            } else {
                out.push(self.string_index(r)?);
            }
        }
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }

    fn string_index(&self, name: &str) -> Result<usize, String> {
        self.ids
            .iter()
            .position(|id| id == name)
            .ok_or_else(|| self.err(format!("undefined string ${name}")))
    }

    /// Resolve `$x` / `#x` / `@x` / `!x` (sigil already part of `r`).
    fn sref(&self, r: &str) -> Result<SRef, String> {
        let name = &r[1..];
        if name.ends_with('*') {
            return Err(self.err("wildcard string reference outside 'of'"));
        }
        if name.is_empty() {
            if self.anon == 0 {
                return Err(self.err("anonymous string reference outside 'for … of'"));
            }
            return Ok(SRef::Anon);
        }
        self.string_index(name).map(SRef::Id)
    }

    fn set(&mut self) -> Result<Vec<usize>, String> {
        if self.c.kw("them") {
            if self.ids.is_empty() {
                return Err(self.err("'them' used in a rule without strings"));
            }
            return Ok((0..self.ids.len()).collect());
        }
        self.c.expect(b'(')?;
        let mut refs = Vec::new();
        loop {
            if self.c.peek() != Some(b'$') {
                return Err(self.err("rule sets in 'of' are not supported"));
            }
            refs.push(self.c.sigil_ref(b'$')?);
            if !self.c.eat(b',') {
                break;
            }
        }
        self.c.expect(b')')?;
        self.resolve_set(&refs)
    }

    fn range(&mut self) -> Result<(Box<Expr>, Box<Expr>), String> {
        self.c.expect(b'(')?;
        let lo = self.expr(0)?;
        if !self.c.starts(b"..") {
            return Err(self.err("expected '..'"));
        }
        self.c.i += 2;
        let hi = self.expr(0)?;
        self.c.expect(b')')?;
        Ok((Box::new(lo), Box::new(hi)))
    }

    fn anchor(&mut self) -> Result<Anchor, String> {
        if self.c.kw("at") {
            return Ok(Anchor::At(Box::new(self.expr(6)?)));
        }
        if self.c.kw("in") {
            let (lo, hi) = self.range()?;
            return Ok(Anchor::In(lo, hi));
        }
        Ok(Anchor::None)
    }

    fn quantifier(&mut self) -> Result<Quant, String> {
        if self.c.kw("any") {
            return Ok(Quant::Any);
        }
        if self.c.kw("all") {
            return Ok(Quant::All);
        }
        if self.c.kw("none") {
            return Ok(Quant::None);
        }
        let e = self.unary_operand()?;
        Ok(self.percent_or_count(e))
    }

    fn percent_or_count(&mut self, e: Expr) -> Quant {
        let save = self.c.i;
        if self.c.eat(b'%') {
            if self.c.peek_ident() == Some("of") {
                return Quant::Percent(Box::new(e));
            }
            self.c.i = save;
        }
        Quant::Count(Box::new(e))
    }

    fn of_rest(&mut self, q: Quant) -> Result<Expr, String> {
        if !self.c.kw("of") {
            return Err(self.err("expected 'of'"));
        }
        let set = self.set()?;
        let anchor = self.anchor()?;
        Ok(Expr::Of { q, set, anchor })
    }

    fn parse_for(&mut self) -> Result<Expr, String> {
        let q = self.quantifier()?;
        if self.c.kw("of") {
            let set = self.set()?;
            self.c.expect(b':')?;
            self.c.expect(b'(')?;
            self.anon += 1;
            let body = self.expr(0);
            self.anon -= 1;
            let body = body?;
            self.c.expect(b')')?;
            return Ok(Expr::ForOf {
                q,
                set,
                body: Box::new(body),
            });
        }
        let mut names = vec![self
            .c
            .ident()
            .ok_or_else(|| self.err("expected variable"))?];
        while self.c.eat(b',') {
            names.push(
                self.c
                    .ident()
                    .ok_or_else(|| self.err("expected variable"))?,
            );
        }
        if !self.c.kw("in") {
            return Err(self.err("expected 'in'"));
        }
        let iter = if self.c.peek() == Some(b'(') {
            self.c.i += 1;
            let first = self.expr(0)?;
            let it = if self.c.starts(b"..") {
                self.c.i += 2;
                let hi = self.expr(0)?;
                Iter::Range(Box::new(first), Box::new(hi))
            } else {
                let mut items = vec![first];
                while self.c.eat(b',') {
                    items.push(self.expr(0)?);
                }
                Iter::List(items)
            };
            self.c.expect(b')')?;
            Some(it)
        } else {
            // Iterating a module array / dictionary: the loop is undefined as a whole.
            let id = self
                .c
                .ident()
                .ok_or_else(|| self.err("expected iterable"))?;
            if !KNOWN_MODULES.contains(&id.as_str()) {
                return Err(self.err(format!("unsupported iterable '{id}'")));
            }
            self.chain()?;
            None
        };
        let opaque = iter.is_none() || names.len() != 1;
        let slot = if opaque {
            None
        } else {
            self.vars += 1;
            Some(self.vars - 1)
        };
        for n in &names {
            self.scopes.push((n.clone(), slot));
        }
        self.c.expect(b':')?;
        self.c.expect(b'(')?;
        let body = self.expr(0);
        self.scopes.truncate(self.scopes.len() - names.len());
        let body = body?;
        self.c.expect(b')')?;
        match (iter, slot) {
            (Some(iter), Some(var)) => Ok(Expr::ForIn {
                q,
                var,
                iter,
                body: Box::new(body),
            }),
            _ => {
                self.uses_unknown = true;
                Ok(Expr::Unknown)
            }
        }
    }

    /// `.field`, `[index]` and `(args)` after a module or object name.
    fn chain(&mut self) -> Result<Vec<Seg>, String> {
        let mut segs = Vec::new();
        loop {
            self.c.ws();
            match self.c.raw(0) {
                Some(b'.') if self.c.raw(1) != Some(b'.') => {
                    self.c.i += 1;
                    let f = self.c.ident().ok_or_else(|| self.err("expected field"))?;
                    segs.push(Seg::F(f));
                }
                Some(b'[') => {
                    self.c.i += 1;
                    let e = self.expr(0)?;
                    self.c.expect(b']')?;
                    segs.push(Seg::I(e));
                }
                Some(b'(') => {
                    self.c.i += 1;
                    let mut args = Vec::new();
                    if !self.c.eat(b')') {
                        loop {
                            if self.c.peek() == Some(b'/') {
                                self.c.skip_regex()?;
                                args.push(None);
                            } else {
                                args.push(Some(self.expr(0)?));
                            }
                            if !self.c.eat(b',') {
                                break;
                            }
                        }
                        self.c.expect(b')')?;
                    }
                    segs.push(Seg::C(args));
                }
                _ => return Ok(segs),
            }
        }
    }

    fn identifier(&mut self, id: &str) -> Result<Expr, String> {
        match id {
            "filesize" => return Ok(Expr::Filesize),
            "entrypoint" => {
                self.uses_pe = true;
                return Ok(Expr::Entrypoint);
            }
            _ => {}
        }
        let read = match id {
            "uint8" => Some((1, false, false)),
            "uint16" => Some((2, false, false)),
            "uint32" => Some((4, false, false)),
            "uint16be" => Some((2, false, true)),
            "uint32be" => Some((4, false, true)),
            "int8" => Some((1, true, false)),
            "int16" => Some((2, true, false)),
            "int32" => Some((4, true, false)),
            "int16be" => Some((2, true, true)),
            "int32be" => Some((4, true, true)),
            _ => None,
        };
        if let Some((width, signed, be)) = read {
            self.c.expect(b'(')?;
            let off = self.expr(0)?;
            self.c.expect(b')')?;
            return Ok(Expr::Read {
                width,
                signed,
                be,
                off: Box::new(off),
            });
        }
        if let Some((_, slot)) = self.scopes.iter().rev().find(|(n, _)| n == id) {
            return match *slot {
                Some(v) => Ok(Expr::Var(v)),
                None => {
                    self.chain()?;
                    self.uses_unknown = true;
                    Ok(Expr::Unknown)
                }
            };
        }
        if let Some(&idx) = self.names.get(id) {
            self.deps.push(idx);
            return Ok(Expr::RuleRef(idx));
        }
        match id {
            "filename" => return Ok(Expr::Ext(Ext::Filename)),
            "filepath" => return Ok(Expr::Ext(Ext::Filepath)),
            "extension" => return Ok(Expr::Ext(Ext::Extension)),
            _ => {}
        }
        if UNKNOWN_EXTERNALS.contains(&id) {
            self.uses_unknown = true;
            return Ok(Expr::Unknown);
        }
        if KNOWN_MODULES.contains(&id) {
            let segs = self.chain()?;
            if id == "math" {
                if let Some(e) = resolve_math(segs) {
                    return Ok(e);
                }
                self.uses_unknown = true;
                return Ok(Expr::Unknown);
            }
            if id == "pe" {
                self.uses_pe = true;
                if let Some(e) = resolve_pe(segs) {
                    return Ok(e);
                }
            }
            self.uses_unknown = true;
            return Ok(Expr::Unknown);
        }
        Err(self.err(format!("unsupported identifier '{id}'")))
    }

    /// Operand of a unary operator / quantifier: a primary without infix operators.
    fn unary_operand(&mut self) -> Result<Expr, String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(self.err("expression nested too deeply"));
        }
        let r = self.primary();
        self.depth -= 1;
        r
    }

    fn primary(&mut self) -> Result<Expr, String> {
        let e = match self.c.peek() {
            None => return Err(self.err("unexpected end of condition")),
            Some(b'(') => {
                self.c.i += 1;
                let e = self.expr(0)?;
                self.c.expect(b')')?;
                e
            }
            Some(b'-') => {
                self.c.i += 1;
                return Ok(Expr::Neg(Box::new(self.expr(12)?)));
            }
            Some(b'~') => {
                self.c.i += 1;
                return Ok(Expr::BitNot(Box::new(self.expr(12)?)));
            }
            Some(b'"') => Expr::Str(self.c.text()?),
            Some(b'$') => {
                let r = self.c.sigil_ref(b'$')?;
                let s = self.sref(&r)?;
                let anchor = self.anchor()?;
                return Ok(Expr::Match { s, anchor });
            }
            Some(b'#') => {
                let r = self.c.sigil_ref(b'#')?;
                let s = self.sref(&r)?;
                let range = if self.c.kw("in") {
                    Some(self.range()?)
                } else {
                    None
                };
                Expr::Count { s, range }
            }
            Some(sig @ (b'@' | b'!')) => {
                let r = self.c.sigil_ref(sig)?;
                let s = self.sref(&r)?;
                let idx = if self.c.raw(0) == Some(b'[') {
                    self.c.i += 1;
                    let e = self.expr(0)?;
                    self.c.expect(b']')?;
                    e
                } else {
                    Expr::Int(1)
                };
                let idx = Box::new(idx);
                if sig == b'@' {
                    Expr::Offset { s, idx }
                } else {
                    Expr::Length { s, idx }
                }
            }
            Some(c) if c.is_ascii_digit() => match self.c.number() {
                Some(Num::Int(n)) => Expr::Int(n),
                Some(Num::Float(f)) => Expr::Float(f),
                None => return Err(self.err("bad number")),
            },
            Some(_) => {
                let id = self
                    .c
                    .ident()
                    .ok_or_else(|| self.err("unexpected character in condition"))?;
                match id.as_str() {
                    "true" => return Ok(Expr::Bool(true)),
                    "false" => return Ok(Expr::Bool(false)),
                    "not" => return Ok(Expr::Not(Box::new(self.expr(3)?))),
                    "defined" => return Ok(Expr::Defined(Box::new(self.expr(3)?))),
                    "any" => return self.of_rest(Quant::Any),
                    "all" => return self.of_rest(Quant::All),
                    "none" => return self.of_rest(Quant::None),
                    "for" => return self.parse_for(),
                    "them" => return Err(self.err("unexpected 'them'")),
                    other => self.identifier(other)?,
                }
            }
        };
        // `<n> of …` / `<n>% of …`
        if self.c.peek_ident() == Some("of") {
            return self.of_rest(Quant::Count(Box::new(e)));
        }
        if self.c.peek() == Some(b'%') {
            let save = self.c.i;
            self.c.i += 1;
            if self.c.peek_ident() == Some("of") {
                return self.of_rest(Quant::Percent(Box::new(e)));
            }
            self.c.i = save;
        }
        Ok(e)
    }

    fn peek_infix(&mut self) -> Option<(Option<BinOp>, u8, usize, bool)> {
        // (op, binding power, length, is_logical_or_and: None op → or/and/matches)
        let id = self.c.peek_ident();
        if let Some(id) = id {
            let op = match id {
                "or" => return Some((None, 1, 2, true)),
                "and" => return Some((None, 2, 3, true)),
                "matches" => return Some((None, 4, 7, false)),
                "contains" => BinOp::Contains,
                "icontains" => BinOp::IContains,
                "startswith" => BinOp::StartsWith,
                "istartswith" => BinOp::IStartsWith,
                "endswith" => BinOp::EndsWith,
                "iendswith" => BinOp::IEndsWith,
                "iequals" => BinOp::IEquals,
                _ => return None,
            };
            return Some((Some(op), 4, id.len(), false));
        }
        let rest = &self.c.s[self.c.i..];
        let two: &[(&[u8], BinOp, u8)] = &[
            (b"==", BinOp::Eq, 4),
            (b"!=", BinOp::Ne, 4),
            (b"<=", BinOp::Le, 5),
            (b">=", BinOp::Ge, 5),
            (b"<<", BinOp::Shl, 9),
            (b">>", BinOp::Shr, 9),
        ];
        for (lit, op, bp) in two {
            if rest.starts_with(lit) {
                return Some((Some(*op), *bp, 2, false));
            }
        }
        let (op, bp) = match rest.first()? {
            b'<' => (BinOp::Lt, 5),
            b'>' => (BinOp::Gt, 5),
            b'|' => (BinOp::BitOr, 6),
            b'^' => (BinOp::BitXor, 7),
            b'&' => (BinOp::BitAnd, 8),
            b'+' => (BinOp::Add, 10),
            b'-' => (BinOp::Sub, 10),
            b'*' => (BinOp::Mul, 11),
            b'\\' => (BinOp::Div, 11),
            b'%' => (BinOp::Mod, 11),
            _ => return None,
        };
        Some((Some(op), bp, 1, false))
    }

    fn expr(&mut self, min_bp: u8) -> Result<Expr, String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(self.err("expression nested too deeply"));
        }
        let r = self.expr_inner(min_bp);
        self.depth -= 1;
        r
    }

    fn expr_inner(&mut self, min_bp: u8) -> Result<Expr, String> {
        let mut lhs = self.primary()?;
        while let Some((op, bp, len, logical)) = self.peek_infix() {
            if bp < min_bp {
                break;
            }
            let is_or = logical && bp == 1;
            self.c.i += len;
            match op {
                None if logical => {
                    let rhs = self.expr(bp + 1)?;
                    lhs = if is_or {
                        Expr::Or(Box::new(lhs), Box::new(rhs))
                    } else {
                        Expr::And(Box::new(lhs), Box::new(rhs))
                    };
                }
                None => {
                    // `matches /re/`: regexes are not evaluated → undefined.
                    self.c.ws();
                    self.c.skip_regex()?;
                    self.uses_unknown = true;
                    lhs = Expr::Unknown;
                }
                Some(op) => {
                    let rhs = self.expr(bp + 1)?;
                    lhs = Expr::Bin(op, Box::new(lhs), Box::new(rhs));
                }
            }
        }
        Ok(lhs)
    }
}

fn pe_const(name: &str) -> Option<i64> {
    Some(match name {
        "MACHINE_UNKNOWN" => 0,
        "MACHINE_I386" => 0x14c,
        "MACHINE_AMD64" => 0x8664,
        "MACHINE_ARM" => 0x1c0,
        "MACHINE_ARMNT" => 0x1c4,
        "MACHINE_ARM64" => 0xaa64,
        "MACHINE_IA64" => 0x200,
        "SUBSYSTEM_UNKNOWN" => 0,
        "SUBSYSTEM_NATIVE" => 1,
        "SUBSYSTEM_WINDOWS_GUI" => 2,
        "SUBSYSTEM_WINDOWS_CUI" => 3,
        "SUBSYSTEM_EFI_APPLICATION" => 10,
        "RELOCS_STRIPPED" => 0x1,
        "EXECUTABLE_IMAGE" => 0x2,
        "LINE_NUMS_STRIPPED" => 0x4,
        "LOCAL_SYMS_STRIPPED" => 0x8,
        "AGGRESIVE_WS_TRIM" => 0x10,
        "LARGE_ADDRESS_AWARE" => 0x20,
        "BYTES_REVERSED_LO" => 0x80,
        "MACHINE_32BIT" => 0x100,
        "DEBUG_STRIPPED" => 0x200,
        "REMOVABLE_RUN_FROM_SWAP" => 0x400,
        "NET_RUN_FROM_SWAP" => 0x800,
        "SYSTEM" => 0x1000,
        "DLL" => 0x2000,
        "UP_SYSTEM_ONLY" => 0x4000,
        "BYTES_REVERSED_HI" => 0x8000,
        "HIGH_ENTROPY_VA" => 0x20,
        "DYNAMIC_BASE" => 0x40,
        "FORCE_INTEGRITY" => 0x80,
        "NX_COMPAT" => 0x100,
        "NO_ISOLATION" => 0x200,
        "NO_SEH" => 0x400,
        "NO_BIND" => 0x800,
        "APPCONTAINER" => 0x1000,
        "WDM_DRIVER" => 0x2000,
        "GUARD_CF" => 0x4000,
        "TERMINAL_SERVER_AWARE" => 0x8000,
        "SECTION_CNT_CODE" => 0x20,
        "SECTION_CNT_INITIALIZED_DATA" => 0x40,
        "SECTION_CNT_UNINITIALIZED_DATA" => 0x80,
        "SECTION_MEM_DISCARDABLE" => 0x0200_0000,
        "SECTION_MEM_SHARED" => 0x1000_0000,
        "SECTION_MEM_EXECUTE" => 0x2000_0000,
        "SECTION_MEM_READ" => 0x4000_0000,
        "SECTION_MEM_WRITE" => 0x8000_0000,
        "RESOURCE_TYPE_CURSOR" => 1,
        "RESOURCE_TYPE_BITMAP" => 2,
        "RESOURCE_TYPE_ICON" => 3,
        "RESOURCE_TYPE_MENU" => 4,
        "RESOURCE_TYPE_DIALOG" => 5,
        "RESOURCE_TYPE_STRING" => 6,
        "RESOURCE_TYPE_RCDATA" => 10,
        "RESOURCE_TYPE_GROUP_ICON" => 14,
        "RESOURCE_TYPE_VERSION" => 16,
        "RESOURCE_TYPE_MANIFEST" => 24,
        _ => return None,
    })
}

/// `math.<fn>(args)` → [`Expr::Math`] when the function and arity are supported
/// (`serial_correlation`, `monte_carlo_pi`, … stay undefined).
fn resolve_math(segs: Vec<Seg>) -> Option<Expr> {
    let mut it = segs.into_iter();
    let (Some(Seg::F(name)), Some(Seg::C(args)), None) = (it.next(), it.next(), it.next()) else {
        return None;
    };
    let args: Vec<Expr> = args.into_iter().collect::<Option<_>>()?;
    let f = match (name.as_str(), args.len()) {
        ("entropy", 1 | 2) => MathFn::Entropy,
        ("mean", 1 | 2) => MathFn::Mean,
        ("deviation", 2 | 3) => MathFn::Deviation,
        ("count", 1 | 3) => MathFn::Count,
        ("percentage", 1 | 3) => MathFn::Percentage,
        ("mode", 0 | 2) => MathFn::Mode,
        ("in_range", 3) => MathFn::InRange,
        ("min", 2) => MathFn::Min,
        ("max", 2) => MathFn::Max,
        ("abs", 1) => MathFn::Abs,
        ("to_number", 1) => MathFn::ToNumber,
        _ => return None,
    };
    Some(Expr::Math(f, args))
}

fn resolve_pe(segs: Vec<Seg>) -> Option<Expr> {
    let mut it = segs.into_iter();
    let Some(Seg::F(name)) = it.next() else {
        return None;
    };
    let rest: Vec<Seg> = it.collect();
    let call0 = matches!(rest.as_slice(), [Seg::C(a)] if a.is_empty());
    let pe = |p| Some(Expr::Pe(p));
    let field = |f| Some(Expr::Pe(PeExpr::Field(f)));
    if rest.is_empty() {
        if let Some(v) = pe_const(&name) {
            return Some(Expr::Int(v));
        }
        return match name.as_str() {
            "is_pe" => pe(PeExpr::IsPe),
            "machine" => field(PeField::Machine),
            "characteristics" => field(PeField::Characteristics),
            "dll_characteristics" => field(PeField::DllCharacteristics),
            "timestamp" => field(PeField::Timestamp),
            "subsystem" => field(PeField::Subsystem),
            "number_of_sections" => field(PeField::NumberOfSections),
            "number_of_resources" => field(PeField::NumberOfResources),
            "number_of_exports" => field(PeField::NumberOfExports),
            "number_of_imports" => field(PeField::NumberOfImports),
            "number_of_imported_functions" => field(PeField::NumberOfImportedFunctions),
            "number_of_signatures" => field(PeField::NumberOfSignatures),
            "entry_point" => field(PeField::EntryPoint),
            "entry_point_raw" => field(PeField::EntryPointRaw),
            "image_base" => field(PeField::ImageBase),
            "size_of_image" => field(PeField::SizeOfImage),
            _ => None,
        };
    }
    if call0 {
        return match name.as_str() {
            "is_dll" => pe(PeExpr::IsDll),
            "is_32bit" => pe(PeExpr::Is32),
            "is_64bit" => pe(PeExpr::Is64),
            "imphash" => pe(PeExpr::Imphash),
            _ => None,
        };
    }
    let mut rest = rest;
    match name.as_str() {
        "sections" if rest.len() == 2 => {
            let f = match &rest[1] {
                Seg::F(f) => match f.as_str() {
                    "name" => SectionField::Name,
                    "raw_data_offset" => SectionField::RawDataOffset,
                    "raw_data_size" => SectionField::RawDataSize,
                    "virtual_address" => SectionField::VirtualAddress,
                    "virtual_size" => SectionField::VirtualSize,
                    "characteristics" => SectionField::Characteristics,
                    _ => return None,
                },
                _ => return None,
            };
            match rest.swap_remove(0) {
                Seg::I(idx) => pe(PeExpr::Section(Box::new(idx), f)),
                _ => None,
            }
        }
        "section_index" | "exports" | "imports" if rest.len() == 1 => {
            let Seg::C(args) = rest.pop()? else {
                return None;
            };
            let mut args: Vec<Expr> = args.into_iter().collect::<Option<Vec<_>>>()?;
            match (name.as_str(), args.len()) {
                ("section_index", 1) => pe(PeExpr::SectionIndex(Box::new(args.pop()?))),
                ("exports", 1) => pe(PeExpr::Exports(Box::new(args.pop()?))),
                ("imports", 1) => pe(PeExpr::ImportsDll(Box::new(args.pop()?))),
                ("imports", 2) => {
                    let f = args.pop()?;
                    let d = args.pop()?;
                    pe(PeExpr::ImportsFn(Box::new(d), Box::new(f)))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn parse_string_def(c: &mut Cur<'_>) -> Result<Vec<PatternDef>, String> {
    match c.peek() {
        Some(b'"') => {
            let text = c.text()?;
            let (mut ascii, mut wide, mut nocase, mut fullword) = (false, false, false, false);
            while let Some(m) = c.peek_ident() {
                match m {
                    "ascii" => ascii = true,
                    "wide" => wide = true,
                    "nocase" => nocase = true,
                    "fullword" => fullword = true,
                    "private" => {}
                    "xor" | "base64" | "base64wide" => {
                        return Err(c.err(format!("string modifier '{m}' is not supported")))
                    }
                    _ => break,
                }
                c.i += m.len();
            }
            if !wide {
                ascii = true;
            }
            let mut pats = Vec::new();
            let exact = |b: u8| Tok::Byte(ByteTok::exact(b));
            if ascii {
                pats.push(PatternDef {
                    toks: text.iter().map(|&b| exact(b)).collect(),
                    nocase,
                    fullword,
                    wide: false,
                });
            }
            if wide {
                pats.push(PatternDef {
                    toks: text.iter().flat_map(|&b| [exact(b), exact(0)]).collect(),
                    nocase,
                    fullword,
                    wide: true,
                });
            }
            Ok(pats)
        }
        Some(b'{') => {
            c.i += 1;
            let nodes = c.hex_seq(false, 0)?;
            c.expect(b'}')?;
            if c.peek_ident() == Some("private") {
                c.i += "private".len();
            }
            let variants =
                expand(&nodes).ok_or_else(|| c.err("too many hex alternatives (max 64)"))?;
            Ok(variants
                .into_iter()
                .map(|toks| PatternDef {
                    toks: normalize(toks),
                    nocase: false,
                    fullword: false,
                    wide: false,
                })
                .collect())
        }
        Some(b'/') => Err(c.err("regular expressions are not supported")),
        _ => Err(c.err("expected string value")),
    }
}

fn parse_meta(
    c: &mut Cur<'_>,
    author: &mut Option<String>,
    score: &mut Option<i64>,
) -> Result<(), String> {
    c.expect(b':')?;
    while let Some(id) = c.peek_ident() {
        if id == "strings" || id == "condition" {
            break;
        }
        c.i += id.len();
        c.expect(b'=')?;
        match c.peek() {
            Some(b'"') => {
                let v = c.text()?;
                if id == "author" && author.is_none() {
                    *author = Some(String::from_utf8_lossy(&v).trim().to_string());
                }
            }
            Some(b'-') => {
                c.i += 1;
                c.number().ok_or_else(|| c.err("bad meta number"))?;
            }
            _ => {
                if c.kw("true") || c.kw("false") {
                } else if let Some(n) = c.int() {
                    if id == "score" {
                        *score = Some(n);
                    }
                } else {
                    return Err(c.err("bad meta value"));
                }
            }
        }
    }
    Ok(())
}

fn parse_rule(c: &mut Cur<'_>, names: &HashMap<String, usize>) -> Result<ParsedRule, String> {
    let (mut private, mut global) = (false, false);
    loop {
        if c.kw("private") {
            private = true;
        } else if c.kw("global") {
            global = true;
        } else {
            break;
        }
    }
    if !c.kw("rule") {
        return Err(c.err("expected 'rule'"));
    }
    let name = c.ident().ok_or_else(|| c.err("expected rule name"))?;
    parse_rule_body(c, names, name.clone(), private, global)
        .map_err(|e| format!("{e} [rule {name}]"))
}

fn parse_rule_body(
    c: &mut Cur<'_>,
    names: &HashMap<String, usize>,
    name: String,
    private: bool,
    global: bool,
) -> Result<ParsedRule, String> {
    if names.contains_key(&name) {
        return Err(c.err("duplicate rule name"));
    }
    if c.eat(b':') {
        while c.peek() != Some(b'{') && c.ident().is_some() {}
    }
    c.expect(b'{')?;

    let (mut author, mut score) = (None, None);
    let mut ids: Vec<String> = Vec::new();
    let mut strings: Vec<Vec<PatternDef>> = Vec::new();
    loop {
        if c.kw("meta") {
            parse_meta(c, &mut author, &mut score)?;
        } else if c.kw("strings") {
            c.expect(b':')?;
            while c.peek() == Some(b'$') {
                let id = c.sigil_ref(b'$')?;
                if id.ends_with('*') {
                    return Err(c.err("string identifiers cannot end with '*'"));
                }
                let id = if id == "$" {
                    format!("__anon{}", strings.len())
                } else {
                    id[1..].to_string()
                };
                if ids.contains(&id) {
                    return Err(c.err(format!("duplicate string ${id}")));
                }
                c.expect(b'=')?;
                let pats = parse_string_def(c)?;
                for p in &pats {
                    let (min, max) = len_range(&p.toks);
                    if min == 0 || max > MAX_STRING_LEN {
                        return Err(c.err(format!("string ${id} is empty or too long")));
                    }
                    if best_atom(&p.toks).is_none() {
                        return Err(c.err(format!(
                            "string ${id} needs at least {MIN_ATOM} consecutive, selective fixed bytes"
                        )));
                    }
                }
                ids.push(id);
                strings.push(pats);
            }
        } else if c.kw("condition") {
            c.expect(b':')?;
            let mut p = P {
                c: Cur { s: c.s, i: c.i },
                names,
                ids,
                scopes: Vec::new(),
                vars: 0,
                anon: 0,
                depth: 0,
                uses_unknown: false,
                uses_pe: false,
                deps: Vec::new(),
            };
            let cond = p.expr(0);
            c.i = p.c.i;
            let cond = cond?;
            c.expect(b'}')?;
            let mut deps = p.deps;
            deps.sort_unstable();
            deps.dedup();
            return Ok(ParsedRule {
                name,
                private,
                global,
                author,
                score,
                string_count: p.ids.len(),
                strings,
                cond,
                vars: p.vars,
                uses_unknown: p.uses_unknown,
                uses_pe: p.uses_pe,
                deps,
                span: 0..0,
            });
        } else {
            return Err(c.err("expected 'meta:', 'strings:' or 'condition:'"));
        }
    }
}

/// Byte offset of the first line after `from` that starts a new rule declaration.
fn next_rule_start(src: &str, from: usize) -> usize {
    let mut pos = src[from.min(src.len())..]
        .find('\n')
        .map(|n| from + n + 1)
        .unwrap_or(src.len());
    while pos < src.len() {
        let line_end = src[pos..]
            .find('\n')
            .map(|n| pos + n + 1)
            .unwrap_or(src.len());
        let t = src[pos..line_end].trim_start();
        if t.starts_with("rule ")
            || t.starts_with("private ")
            || t.starts_with("global ")
            || t.starts_with("import ")
        {
            return pos;
        }
        pos = line_end;
    }
    src.len()
}

/// Parse every rule of `src`. Accepted rules are registered in `names` (global index =
/// `first_index` + position) so later rules — also in later sources — can reference them.
pub(super) fn parse_rules(
    src: &str,
    names: &mut HashMap<String, usize>,
    first_index: usize,
) -> (Vec<ParsedRule>, Vec<String>) {
    let mut c = Cur {
        s: src.as_bytes(),
        i: 0,
    };
    let mut rules = Vec::new();
    let mut errors = Vec::new();
    while !c.eof() {
        let start = c.i;
        if c.kw("import") {
            if c.text().is_err() {
                errors.push(c.err("bad import"));
                c.i = next_rule_start(src, start);
            }
            continue;
        }
        if c.kw("include") {
            errors.push(c.err("'include' is not supported"));
            c.i = next_rule_start(src, start);
            continue;
        }
        match parse_rule(&mut c, names) {
            Ok(mut r) => {
                r.span = start..c.i;
                names.insert(r.name.clone(), first_index + rules.len());
                rules.push(r);
            }
            Err(e) => {
                errors.push(e);
                c.i = next_rule_start(src, start).max(start + 1).min(src.len());
            }
        }
    }
    (rules, errors)
}

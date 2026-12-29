use super::*;

fn rules(src: &str) -> RuleSet {
    let (set, errors) = RuleSet::compile(&[src]);
    assert!(errors.is_empty(), "{errors:?}");
    set
}

/// Scan `data` in chunks of `chunk` bytes (exercises cross-chunk matching).
fn run_at(set: &RuleSet, data: &[u8], chunk: usize, path: Option<&Path>) -> Vec<String> {
    let src = Bytes(data);
    let mut s = set.begin();
    for c in data.chunks(chunk.max(1)) {
        s.feed(c, &src);
    }
    s.finish(&src, path).into_iter().map(|h| h.name).collect()
}

fn run(set: &RuleSet, data: &[u8], chunk: usize) -> Vec<String> {
    run_at(set, data, chunk, None)
}

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[test]
fn strings_modifiers_hex_wildcards_and_conditions() {
    let set = rules(
        r#"
        import "pe"
        // comment
        rule Text : tag1 tag2 {
          meta:
            author = "x" score = 10 ok = true neg = -1
          strings:
            $a = "Evil\x21" nocase
            $b = "wideword" wide ascii
            $h = { 4D 5A ?? 00 [2] 50 45 00 }
          condition:
            ($a or $b) and not $h and filesize < 1MB
        }
        private rule Hidden { strings: $x = "secret" condition: $x }
        rule Header { strings: $s1 = "abc" $s2 = "def" $t = "zqz"
          condition: uint16(0) == 0x5A4D and uint32be(0) != 0 and 2 of ($s*) }
        rule Count { strings: $p = "one" $q = "two" $r = "six" condition: 2 of them }
        "#,
    );
    assert_eq!(set.rule_count(), 4);
    assert_eq!(run(&set, b"xx eViL! yy", 3), names(&["Text"]));
    let w: Vec<u8> = "wideword".bytes().flat_map(|b| [b, 0]).collect();
    assert_eq!(run(&set, &w, 5), names(&["Text"]));
    assert!(run(&set, b"evil! MZ\x01\x00..PE\x00", 64).is_empty());
    assert!(run(&set, b"secret", 2).is_empty());
    assert_eq!(run(&set, b"MZ-abc-def", 4), names(&["Header"]));
    assert!(run(&set, b"MZ-abc-zqz", 4).is_empty());
    assert_eq!(run(&set, b"one six", 1), names(&["Count"]));
    assert!(run(&set, b"one one", 1).is_empty());
}

#[test]
fn fullword_jumps_nibbles_negation_and_alternatives() {
    let set = rules(
        r#"
        rule Full { strings: $f = "mimi" fullword wide ascii condition: $f }
        rule Jump { strings: $j = { 41 42 43 [2-6] 58 59 5A } condition: $j }
        rule Open { strings: $o = { 51 52 53 [4-] 54 55 56 } condition: $o }
        rule Nib { strings: $n = { 4? 6B 6C 6D ~00 } condition: $n }
        rule Alt { strings: $a = { 70 71 72 ( 01 02 | 03 ?? 04 ) 73 } condition: $a }
        "#,
    );
    assert_eq!(run(&set, b"run mimi.exe", 3), names(&["Full"]));
    assert!(run(&set, b"mimikatz", 3).is_empty());
    let wide: Vec<u8> = " mimi ".bytes().flat_map(|b| [b, 0]).collect();
    assert_eq!(run(&set, &wide, 3), names(&["Full"]));

    assert_eq!(run(&set, b"ABC1234XYZ", 2), names(&["Jump"]));
    assert!(run(&set, b"ABC1XYZ", 2).is_empty(), "jump shorter than 2");
    assert!(
        run(&set, b"ABC1234567XYZ", 2).is_empty(),
        "jump longer than 6"
    );
    let mut open = b"QRS".to_vec();
    open.extend(std::iter::repeat_n(b'.', 900));
    open.extend(b"TUV");
    assert_eq!(run(&set, &open, 64), names(&["Open"]));

    assert_eq!(run(&set, b"Lklm\x01", 1), names(&["Nib"]));
    assert!(run(&set, b"Lklm\x00", 1).is_empty(), "~00 excludes zero");
    assert!(
        run(&set, b"zklm\x01", 1).is_empty(),
        "high nibble must be 4"
    );

    assert_eq!(run(&set, b"pqr\x01\x02s", 2), names(&["Alt"]));
    assert_eq!(run(&set, b"pqr\x03\xAA\x04s", 2), names(&["Alt"]));
    assert!(run(&set, b"pqr\x01\x03s", 2).is_empty());
}

#[test]
fn counts_offsets_anchors_loops_and_arithmetic() {
    let set = rules(
        r#"
        rule Cnt { strings: $a = "abc" condition: #a == 3 and #a in (0..10) == 2 }
        rule At { strings: $m = "MZx" condition: $m at 0 and @m[1] + !m[1] == 3 }
        rule In { strings: $p = "PE\x00\x00" condition: $p in (0x3c..0x200) }
        rule Nested { condition: uint16(uint32(4)) == 0x4241 }
        rule Pct { strings: $x = "x1y" $y = "x2y" $z = "x3y" condition: 60% of them }
        rule NoneOf { strings: $bad = "zyz" $good = "qrq" condition: none of ($bad) and $good }
        rule ForOf { strings: $s1 = "s1s" $s2 = "s2s"
          condition: for all of ($s*) : ( @ > 2 and # == 1 ) }
        rule ForIn { strings: $k = "kjk" condition: for any i in (1..#k) : ( @k[i] == 20 ) }
        rule Math { condition: (filesize * 2 - 4) \ 2 % 1000 == filesize - 2 and 1 << 4 == 0x10
          and (0xF0 | 0x0F) & ~0x01 == 0xFE and -2 < 0 }
        "#,
    );
    assert_eq!(run(&set, b"abcabc......abc", 4), names(&["Cnt", "Math"]));

    let mut pe = b"MZx\x00\x08\x00\x00\x00AB".to_vec();
    pe.resize(0x80, b'.');
    pe.extend(b"PE\x00\x00");
    let got = run(&set, &pe, 7);
    assert!(got.contains(&"At".to_string()), "{got:?}");
    assert!(got.contains(&"In".to_string()), "{got:?}");
    assert!(got.contains(&"Nested".to_string()), "{got:?}");

    assert_eq!(run(&set, b"x1y x2y", 3), names(&["Pct", "Math"]));
    assert_eq!(run(&set, b"x1y", 3), names(&["Math"]));
    assert_eq!(run(&set, b"qrq", 3), names(&["NoneOf", "Math"]));
    assert_eq!(run(&set, b"...s1s s2s", 3), names(&["ForOf", "Math"]));
    let mut k = b"kjk".to_vec();
    k.resize(20, b'.');
    k.extend(b"kjk");
    assert_eq!(run(&set, &k, 5), names(&["ForIn", "Math"]));
}

#[test]
fn externals_rule_refs_globals_and_undefined_modules() {
    let set = rules(
        r#"
        import "math"
        private rule IsMz { condition: uint16(0) == 0x5A4D }
        rule Named { condition: IsMz and filename iequals "EVIL.exe" and extension == ".exe"
          and filepath icontains "\\temp" }
        rule Corr { strings: $a = "MZ\x00\x00" condition: $a and math.serial_correlation(0, filesize) > 0.5 }
        rule NotCorr { strings: $a = "MZ\x00\x00" condition: $a and not (math.serial_correlation(0, filesize) > 0.5) }
        rule OrUndef { strings: $a = "MZ\x00\x00" condition: $a or math.monte_carlo_pi(0, 1) > 1 }
        rule Regex { condition: filename matches /evil/i }
        "#,
    );
    let data = b"MZ\x00\x00";
    let path = Path::new(r"C:\Users\x\AppData\Local\Temp\evil.exe");
    // Undefined (unsupported `math.*`, `matches`) never matches, not even through `not`; `or` still can.
    assert_eq!(
        run_at(&set, data, 2, Some(path)),
        names(&["Named", "OrUndef"])
    );
    assert_eq!(
        run(&set, data, 2),
        names(&["OrUndef"]),
        "no path → filename undefined"
    );

    let global = rules(
        r#"
        global rule SmallOnly { condition: filesize < 100 }
        rule Any { strings: $a = "hit" condition: $a }
        "#,
    );
    assert_eq!(run(&global, b"hit", 1), names(&["Any"]));
    let mut big = b"hit".to_vec();
    big.resize(200, b'.');
    assert!(
        run(&global, &big, 16).is_empty(),
        "failed global rule vetoes its namespace"
    );
}

/// Hand-built 32-bit PE: one `.text` section, imports kernel32!ExitProcess and ws2_32 by
/// ordinal 1, exports `EvilExport`.
fn tiny_pe(signed: bool) -> Vec<u8> {
    let mut f = vec![0u8; 0x400];
    f[0..2].copy_from_slice(b"MZ");
    f[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let nt = 0x80;
    f[nt..nt + 4].copy_from_slice(b"PE\0\0");
    let put16 = |f: &mut Vec<u8>, o: usize, v: u16| f[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let put32 = |f: &mut Vec<u8>, o: usize, v: u32| f[o..o + 4].copy_from_slice(&v.to_le_bytes());
    put16(&mut f, nt + 4, 0x14c); // machine
    put16(&mut f, nt + 6, 1); // sections
    put32(&mut f, nt + 8, 0x5000_0000); // timestamp
    put16(&mut f, nt + 20, 224); // optional header size
    put16(&mut f, nt + 22, 0x2102); // EXECUTABLE | 32BIT | DLL
    let opt = nt + 24;
    put16(&mut f, opt, 0x10B);
    put32(&mut f, opt + 16, 0x1010); // entry point RVA
    put32(&mut f, opt + 28, 0x40_0000);
    put16(&mut f, opt + 68, 2); // GUI
    put32(&mut f, opt + 92, 16); // data directories
    let dir = opt + 96;
    put32(&mut f, dir, 0x1100); // export
    put32(&mut f, dir + 4, 0x40);
    put32(&mut f, dir + 8, 0x1200); // import
    put32(&mut f, dir + 12, 0x3C);
    if signed {
        put32(&mut f, dir + 4 * 8 + 4, 0x100);
    }
    let sec = opt + 224;
    f[sec..sec + 5].copy_from_slice(b".text");
    put32(&mut f, sec + 8, 0x300); // virtual size
    put32(&mut f, sec + 12, 0x1000); // VA
    put32(&mut f, sec + 16, 0x300); // raw size
    put32(&mut f, sec + 20, 0x100); // raw offset
    put32(&mut f, sec + 36, 0x6000_0020);
    let off = |rva: usize| rva - 0x1000 + 0x100;
    // Export directory at 0x1100: 1 function, 1 name.
    let e = off(0x1100);
    put32(&mut f, e + 20, 1);
    put32(&mut f, e + 24, 1);
    put32(&mut f, e + 32, 0x1140);
    put32(&mut f, off(0x1140), 0x1150);
    f[off(0x1150)..off(0x1150) + 11].copy_from_slice(b"EvilExport\0");
    // Import descriptors at 0x1200 (two + terminator).
    let i = off(0x1200);
    put32(&mut f, i, 0x1280); // OFT kernel32
    put32(&mut f, i + 12, 0x12C0);
    put32(&mut f, i + 16, 0x1280);
    put32(&mut f, i + 20, 0x1290); // OFT ws2_32
    put32(&mut f, i + 32, 0x12D0);
    put32(&mut f, i + 36, 0x1290);
    put32(&mut f, off(0x1280), 0x12A0); // ExitProcess by name
    put32(&mut f, off(0x1290), 0x8000_0001); // ordinal 1
    f[off(0x12A2)..off(0x12A2) + 12].copy_from_slice(b"ExitProcess\0");
    f[off(0x12C0)..off(0x12C0) + 13].copy_from_slice(b"KERNEL32.dll\0");
    f[off(0x12D0)..off(0x12D0) + 11].copy_from_slice(b"WS2_32.dll\0");
    f[off(0x1010)..off(0x1010) + 4].copy_from_slice(b"\x55\x8B\xEC\x90");
    f
}

#[test]
fn pe_module_subset_and_imphash() {
    use md5::{Digest, Md5};
    let expected: String = Md5::digest(b"kernel32.exitprocess,ws2_32.accept")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let src = format!(
        r#"
        import "pe"
        rule Pe {{ condition: pe.is_pe and pe.is_dll() and pe.is_32bit() and
          pe.machine == pe.MACHINE_I386 and pe.number_of_sections == 1 and
          pe.sections[0].name == ".text" and pe.section_index(".text") == 0 and
          pe.characteristics & pe.DLL and pe.subsystem == pe.SUBSYSTEM_WINDOWS_GUI and
          pe.timestamp == 0x50000000 and pe.imports("kernel32.dll", "exitprocess") and
          pe.imports("ws2_32.dll", 1) and pe.imports("WS2_32.DLL") and
          pe.exports("EvilExport") and pe.number_of_imported_functions == 2 and
          pe.number_of_signatures == 0 and pe.imphash() == "{expected}" }}
        rule Ep {{ strings: $ep = {{ 55 8B EC 90 }} condition: $ep at pe.entry_point and
          $ep at entrypoint }}
        rule Unsigned {{ condition: pe.number_of_signatures == 0 }}
        rule NotPe {{ condition: not pe.is_pe }}
        rule Resources {{ condition: pe.number_of_resources > 0 }}
        "#
    );
    let set = rules(&src);
    let pe = tiny_pe(false);
    assert_eq!(run(&set, &pe, 64), names(&["Pe", "Ep", "Unsigned"]));
    // A signed file has an unknown signature count (we do not parse Authenticode).
    assert_eq!(run(&set, &tiny_pe(true), 64), names(&["Ep"]));
    assert_eq!(run(&set, b"not a pe at all", 4), names(&["NotPe"]));
}

#[test]
fn unsupported_and_unselective_rules_are_rejected_and_parsing_recovers() {
    let src = r#"
rule Regex { strings: $r = /ab+c/ condition: $r }
rule Short { strings: $s = { 4D ?? 5A } condition: $s }
rule Zeros { strings: $z = { 00 00 00 00 00 00 } condition: $z }
rule Xor { strings: $x = "abcd" xor condition: $x }
rule Unknown { condition: foo.bar }
rule Good { strings: $g = "good-string" condition: $g }
rule Dep { condition: Good and filesize > 1 }
"#;
    let (set, errors) = RuleSet::compile(&[src]);
    assert_eq!(set.rule_count(), 2, "{errors:?}");
    assert_eq!(errors.len(), 5, "{errors:?}");
    assert!(errors.iter().all(|e| e.contains("[rule ")), "{errors:?}");
    assert_eq!(run(&set, b"a good-string", 4), names(&["Good", "Dep"]));

    let (infos, _) = analyze(src);
    let dep = infos.iter().find(|i| i.name == "Dep").expect("Dep parsed");
    assert_eq!(dep.deps, vec!["Good".to_string()]);
}

#[test]
fn verification_budget_bounds_pathological_input() {
    let set = rules(r#"rule Slow { strings: $s = { 61 62 61 [0-1000] 62 63 62 } condition: $s }"#);
    let data: Vec<u8> = b"aba".iter().copied().cycle().take(200_000).collect();
    let src = Bytes(&data);
    let mut s = set.begin();
    for c in data.chunks(1 << 16) {
        s.feed(c, &src);
    }
    assert_eq!(s.degraded_rules(), vec!["Slow".to_string()]);
    assert!(
        s.finish(&src, None).is_empty(),
        "unknown must never become a match"
    );
}

#[test]
fn math_module_byte_distribution() {
    let set = rules(
        r#"
        import "math"
        rule Low { condition: math.entropy(0, filesize) < 0.01 }
        rule High { condition: math.entropy(0, filesize) > 7.9 }
        rule Mean { condition: math.mean(0, 4) == 1.5 and math.mean("\x00\x03") == 1.5 }
        rule Dev { condition: math.deviation(0, 4, 1.5) == 1.5 }
        rule Count { condition: math.count(0x03) == 2 and math.count(0x00, 0, 2) == 2
          and math.percentage(0x03, 0, 4) == 0.5 }
        rule Mode { condition: math.mode() == 0 }
        rule Misc { condition: math.in_range(2.0, 1.0, 3.0) and math.min(3, 5) == 3
          and math.max(3, 5) == 5 and math.abs(-4) == 4 and math.to_number(true) == 1 }
        rule OutOfFile { condition: math.entropy(filesize + 10, 4) >= 0 }
        rule NotOutOfFile { condition: not (math.entropy(filesize + 10, 4) >= 0) }
        "#,
    );
    // 00 00 03 03: entropy 1, mean 1.5, deviation from 1.5 = 1.5, mode 0 (first max).
    assert_eq!(
        run(&set, b"\x00\x00\x03\x03", 2),
        names(&["Mean", "Dev", "Count", "Mode", "Misc"])
    );
    let zeros = vec![0u8; 4096];
    assert_eq!(
        run(&set, &zeros, 512),
        names(&["Low", "Dev", "Mode", "Misc"]),
        "|0 - 1.5| = 1.5 too"
    );
    let random: Vec<u8> = (0..65_536u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let got = run(&set, &random, 4096);
    assert!(got.contains(&"High".to_string()), "{got:?}");
    // A range outside the file is undefined: neither the test nor its negation matches.
    assert!(!got.iter().any(|n| n.contains("OutOfFile")), "{got:?}");
}

#[test]
fn nested_for_loop_step_budget_prevents_cpu_freeze() {
    let set = rules(
        r#"
        rule NestedLoopBomb {
            condition:
                for any i in (0..500) : (
                    for any j in (0..500) : (
                        for any k in (0..500) : (i + j + k == -1)
                    )
                )
        }
        "#,
    );
    let t0 = std::time::Instant::now();
    let hits = set.scan_bytes(b"hello", None);
    assert!(hits.is_empty());
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(2),
        "nested loop evaluation exceeded step budget time bound: {:?}",
        t0.elapsed()
    );
}

#[test]
fn regression_quantifier_overflow_global_deps_and_per_pattern_budget() {
    // 1. Negative / overflowing quantifiers and i64::MIN string offset must never panic or false-match.
    let set = rules(
        r#"
        rule NegCount { strings: $a = "never-here" condition: (-1) of ($a) }
        rule HugePct { strings: $a = "never-here" condition: (9223372036854775807)% of ($a) }
        rule NegPct { strings: $a = "never-here" condition: (-10)% of ($a) }
        rule MinIdx { strings: $a = "hello-world" condition: @a[-9223372036854775807 - 1] >= 0 }
        "#,
    );
    assert!(run(&set, b"hello-world", 16).is_empty());

    // 2. Global rule depending on an earlier non-global private rule must evaluate properly.
    let gset = rules(
        r#"
        private rule Helper { strings: $m = "magic-hdr" condition: $m }
        global rule Gate { condition: Helper }
        rule Target { strings: $p = "payload-xyz" condition: $p }
        "#,
    );
    assert_eq!(
        run(&gset, b"magic-hdr ... payload-xyz", 32),
        names(&["Target"])
    );
    assert!(run(&gset, b"no-hdr ... payload-xyz", 32).is_empty());

    // 3. One pathological jump pattern must hit PATTERN_BUDGET without aborting sibling rules.
    let pset = rules(
        r#"
        rule BadJump { strings: $s = { 61 62 61 [0-2] 61 [0-2] 61 [0-2] 61 [0-2] 61 [0-2] 61 [0-2] 61 [0-2] 61 [0-2] 61 [0-2] 61 [0-2] 61 [0-2] 61 [0-2] 61 [0-2] 61 [0-2] 62 63 62 } condition: $s }
        rule Sibling { strings: $k = "clean-sibling-hit" condition: $k }
        "#,
    );
    let mut data: Vec<u8> = b"aba".iter().copied().cycle().take(30_000).collect();
    data.extend_from_slice(b"clean-sibling-hit");
    let src = Bytes(&data);
    let mut scan = pset.begin();
    for c in data.chunks(1 << 16) {
        scan.feed(c, &src);
    }
    assert!(
        !scan.aborted(),
        "single bad pattern must not abort whole file"
    );
    let hits: Vec<String> = scan
        .finish(&src, None)
        .into_iter()
        .map(|h| h.name)
        .collect();
    assert_eq!(hits, names(&["Sibling"]));
}

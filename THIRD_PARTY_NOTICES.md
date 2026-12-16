# Third-party notices

Tete itself is licensed under MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`).

## Rust dependencies

All Rust crates are open source; most are MIT and/or Apache-2.0. Others, compiled into the
executables:

- **lipos-raster, lipos-text** (Lipos UI toolkit), MPL-2.0. Source:
  <https://github.com/dxsl-org/lipos> at the revision pinned in `Cargo.toml`.
- **lipos-fonts**: Inter 4.1 and JetBrains Mono 2.304, SIL Open Font License 1.1
  (<https://github.com/dxsl-org/lipos/tree/main/libs/lipos-fonts/fonts>).
- clipboard-win, error-code: BSL-1.0. slotmap: Zlib. yoke, zerofrom: Unicode-3.0.

`cargo tree -e normal --format "{p} {l}"` lists every crate with its license.

## signature-base (YARA rules)

`crates/firewall-service/data/yara_pack.bin` (shipped as `tete-rules.pack`) contains detection
rules from **signature-base** by Florian Roth and contributors:
<https://github.com/Neo23x0/signature-base>

Licensed under the **Detection Rule License (DRL) 1.1**:
<https://github.com/Neo23x0/signature-base/blob/master/LICENSE>

Attribution as required by the DRL: each rule keeps its `author` meta, and Tete names the rule
and its author in every match ("YARA rule match: <rule> (by <author>)"). Rules carrying a
different `license` meta are excluded when the pack is built. The pack is a filtered subset
(false-positive and performance filtering); the selection is recorded in
`crates/firewall-service/data/yara_pack.txt`.

## Seed hash list

`crates/firewall-service/data/seed_hashes.txt` lists SHA-256 hashes of public release assets of
mimikatz, kekeo, LaZagne, XMRig and SharpHound, computed by `tools/build_seed_hashes.py`. Only
hashes are included, no binaries.

## MalwareBazaar

The optional MalwareBazaar feed is downloaded at run time with the user's own abuse.ch Auth-Key
and is not redistributed with Tete.

"""Build a Tete release folder: ``dist/Tete/`` with both executables.

Usage (from the repository root)::

    python -I tools/package_release.py [--skip-build] [--out dist/Tete]

The YARA rule pack is deliberately *not* included: its rules are under the Detection Rule
License (not an OSI license), so they are published in https://github.com/dxsl-org/tete-rules
and downloaded by Tete at run time (*Download / Update YARA Rules*).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXECUTABLES = ("tete-service.exe", "tete.exe")
NOTICE = """Tete Security — third-party notices

Tete Security is licensed under MIT OR Apache-2.0. Source: https://github.com/dxsl-org/tete

The executables include the Lipos UI toolkit (https://github.com/dxsl-org/lipos):
lipos-raster and lipos-text are MPL-2.0 (source at that repository), and the bundled
Inter 4.1 and JetBrains Mono 2.304 fonts are SIL Open Font License 1.1. Other Rust
crates are MIT, Apache-2.0, BSL-1.0, Zlib or Unicode-3.0; see THIRD_PARTY_NOTICES.md
in the source repository.

YARA rules are not included. When you choose "Download / Update YARA Rules", Tete Security
downloads tete-rules.pack from https://github.com/dxsl-org/tete-rules: detection rules
from Florian Roth's signature-base, licensed under the Detection Rule License (DRL) 1.1
(see that repository). Rule authors are named in Tete Security's match messages ("by <author>").
"""


def sha256(path: Path) -> str:
    """Hex SHA-256 of ``path``, streamed."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main() -> int:
    """Build (unless skipped), copy artifacts, write checksums; non-zero on any missing file."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--skip-build", action="store_true", help="reuse target/release")
    parser.add_argument("--out", type=Path, default=ROOT / "dist" / "Tete")
    args = parser.parse_args()

    if not args.skip_build:
        cmd = ["cargo", "build", "--release", "--locked", "--workspace", "--bins"]
        print("+", " ".join(cmd), flush=True)
        if subprocess.run(cmd, cwd=ROOT, check=False).returncode != 0:
            print("error: cargo build failed", file=sys.stderr)
            return 1

    target_dir = (
        Path(os.environ["CARGO_TARGET_DIR"]).resolve()
        if os.environ.get("CARGO_TARGET_DIR")
        else ROOT / "target"
    )
    release = target_dir / "release"
    sources = [release / name for name in EXECUTABLES]
    missing = [str(p) for p in sources if not p.is_file()]
    if missing:
        print("error: missing " + ", ".join(missing), file=sys.stderr)
        return 1

    out: Path = args.out.resolve()
    root_resolved = ROOT.resolve()
    if out == root_resolved or out == out.parent or out in root_resolved.parents:
        print(f"error: refusing to wipe unsafe output directory: {out}", file=sys.stderr)
        return 1
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    for name in EXECUTABLES:
        shutil.copy2(release / name, out / name)
    (out / "THIRD_PARTY_NOTICES.txt").write_text(NOTICE, encoding="utf-8", newline="\n")

    files = sorted(p for p in out.iterdir() if p.is_file() and p.name != "SHA256SUMS.txt")
    sums = "".join(f"{sha256(p)}  {p.name}\n" for p in files)
    (out / "SHA256SUMS.txt").write_text(sums, encoding="utf-8", newline="\n")
    for p in files:
        print(f"{p.stat().st_size:>12,}  {p.name}")
    print(f"release folder: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

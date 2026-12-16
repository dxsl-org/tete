"""Build a Tete release folder: ``dist/Tete/`` with both executables and the YARA rule pack.

Usage (from the repository root)::

    python -I tools/package_release.py [--skip-build] [--out dist/Tete]

``tete-service.exe`` loads ``tete-rules.pack`` from its own directory and the managed
installer (``tete-service --install-managed``) copies it into ``C:\\Program Files\\Tete``,
so the pack must ship beside the executables. It is a separate data file on purpose:
embedding the rules in the exe gets Tete flagged by antivirus engines.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXECUTABLES = ("tete-service.exe", "tete.exe")
PACK_SOURCE = ROOT / "crates" / "firewall-service" / "data" / "yara_pack.bin"
PACK_NAME = "tete-rules.pack"
NOTICE = """Tete — third-party notices

Tete is licensed under MIT OR Apache-2.0. Source: https://github.com/dxsl-org/tete

The executables include the Lipos UI toolkit (https://github.com/dxsl-org/lipos):
lipos-raster and lipos-text are MPL-2.0 (source at that repository), and the bundled
Inter 4.1 and JetBrains Mono 2.304 fonts are SIL Open Font License 1.1. Other Rust
crates are MIT, Apache-2.0, BSL-1.0, Zlib or Unicode-3.0; see THIRD_PARTY_NOTICES.md
in the source repository.

tete-rules.pack contains detection rules from Florian Roth's signature-base
(https://github.com/Neo23x0/signature-base), licensed under the Detection Rule License
(DRL) 1.1: https://github.com/Neo23x0/signature-base/blob/master/LICENSE
Rule authors are named in each rule and in Tete's match messages ("by <author>").
The pack was filtered for false positives on a clean Windows corpus; see
crates/firewall-service/data/yara_pack.txt in the source tree.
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
        cmd = ["cargo", "build", "--release", "--workspace", "--bins"]
        print("+", " ".join(cmd), flush=True)
        if subprocess.run(cmd, cwd=ROOT, check=False).returncode != 0:
            print("error: cargo build failed", file=sys.stderr)
            return 1

    release = ROOT / "target" / "release"
    sources = [release / name for name in EXECUTABLES] + [PACK_SOURCE]
    missing = [str(p) for p in sources if not p.is_file()]
    if missing:
        print("error: missing " + ", ".join(missing), file=sys.stderr)
        return 1

    out: Path = args.out.resolve()
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    for name in EXECUTABLES:
        shutil.copy2(release / name, out / name)
    shutil.copy2(PACK_SOURCE, out / PACK_NAME)
    (out / "THIRD_PARTY_NOTICES.txt").write_text(NOTICE, encoding="utf-8")

    files = sorted(p for p in out.iterdir() if p.is_file() and p.name != "SHA256SUMS.txt")
    sums = "".join(f"{sha256(p)}  {p.name}\n" for p in files)
    (out / "SHA256SUMS.txt").write_text(sums, encoding="utf-8")
    for p in files:
        print(f"{p.stat().st_size:>12,}  {p.name}")
    print(f"release folder: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

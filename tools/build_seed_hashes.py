#!/usr/bin/env python3
"""Build Tete's built-in "seed" hash pack of well-known offensive tools and miners.

The pack lists SHA-256 digests of the Windows binaries shipped in the *official* GitHub
releases of a few unambiguous hack tools / coin miners. Those binaries are redistributed
unchanged for years, so their hashes stay useful, unlike daily malware feeds.

Everything happens in memory: archives are downloaded into RAM, members are hashed straight
from the buffer and nothing executable is ever written to disk (so AV does not quarantine
the build machine's files and no tool binary is left around).

Outputs (crates/firewall-service/data/):
- seed_hashes.txt: readable list for review, one line per binary: `sha256;Tag`.
- seed_hashes.bin: the same bytes XOR-masked with 0xA5; this is what the service embeds
  (`include_bytes!`), so tool names such as "Mimikatz" never appear as plain strings in
  Tete's executable (Defender otherwise flags Tete itself as a hack tool).

Usage:  python -I tools/build_seed_hashes.py [--releases N] [--out PATH]
        Set GITHUB_TOKEN to raise the GitHub API limit (optional; ~1 request per repo page).
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import sys
import urllib.parse
import urllib.request
import zipfile

# (owner/repo, tag prefix, asset filter, member filter)
# Asset filter: substrings, all lower-case; an asset matches if it contains ANY of them.
SOURCES = [
    ("gentilkiwi/mimikatz", "HackTool Mimikatz", ("mimikatz_trunk.zip",), (".exe", ".dll", ".sys")),
    ("gentilkiwi/kekeo", "HackTool Kekeo", ("kekeo.zip",), (".exe", ".dll")),
    ("AlessandroZ/LaZagne", "HackTool LaZagne credential stealer", ("lazagne.exe",), (".exe",)),
    ("xmrig/xmrig", "CoinMiner XMRig", ("msvc-win64.zip", "gcc-win64.zip", "msvc-cuda"), (".exe",)),
    ("SpecterOps/SharpHound", "HackTool SharpHound (BloodHound collector)", (".zip",), (".exe", ".dll")),
]

MAX_ASSET_BYTES = 80 * 1024 * 1024
USER_AGENT = "Tete-seed-builder/1.0"
SEED_MASK = 0xA5  # must match `SEED_MASK` in crates/firewall-service/src/filescan.rs


def http_get(url: str, accept: str = "*/*") -> bytes:
    headers = {"User-Agent": USER_AGENT, "Accept": accept}
    req = urllib.request.Request(url, headers=headers)
    token = os.environ.get("GITHUB_TOKEN")
    if token and urllib.parse.urlparse(url).hostname == "api.github.com":
        # Unredirected header prevents leaking GITHUB_TOKEN on cross-host redirects.
        req.add_unredirected_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = resp.read(MAX_ASSET_BYTES + 1)
    if len(data) > MAX_ASSET_BYTES:
        raise ValueError(f"asset too large: {url}")
    return data


def releases(repo: str, limit: int) -> tuple[list[dict], bool]:
    url = f"https://api.github.com/repos/{repo}/releases?per_page={min(limit, 100)}"
    try:
        data = json.loads(http_get(url, "application/vnd.github+json"))
    except Exception as e:  # noqa: BLE001 - report and mark repo failed
        print(f"  ! {repo}: {e}", file=sys.stderr)
        return [], False
    return [r for r in data if not r.get("draft")][:limit], True


def is_pe(blob: bytes) -> bool:
    if len(blob) < 0x40 or blob[:2] != b"MZ":
        return False
    off = int.from_bytes(blob[0x3C:0x40], "little")
    return off + 4 <= len(blob) and blob[off : off + 4] == b"PE\0\0"


def members(name: str, blob: bytes, wanted: tuple[str, ...]):
    """Yield (member name, bytes) of PE files inside an asset (zip, gz or raw exe)."""
    lname = name.lower()
    if lname.endswith(".zip"):
        try:
            zf = zipfile.ZipFile(io.BytesIO(blob))
        except zipfile.BadZipFile:
            return
        for info in zf.infolist():
            if info.is_dir() or info.file_size > MAX_ASSET_BYTES:
                continue
            if not info.filename.lower().endswith(wanted):
                continue
            try:
                with zf.open(info) as stream:
                    data = stream.read(MAX_ASSET_BYTES + 1)
            except RuntimeError:  # encrypted member
                continue
            if len(data) > MAX_ASSET_BYTES:
                continue
            if is_pe(data):
                yield info.filename, data
    elif lname.endswith(".gz"):
        with gzip.GzipFile(fileobj=io.BytesIO(blob)) as gz:
            data = gz.read(MAX_ASSET_BYTES + 1)
        if len(data) <= MAX_ASSET_BYTES and is_pe(data):
            yield name[:-3], data
    elif is_pe(blob):
        yield name, blob


def build(limit: int) -> tuple[list[str], dict[str, int], list[str]]:
    lines: dict[str, str] = {}
    stats: dict[str, int] = {}
    failed_repos: list[str] = []
    for repo, tag, asset_filter, wanted in SOURCES:
        print(f"* {repo}", file=sys.stderr)
        rels, ok = releases(repo, limit)
        if not ok:
            failed_repos.append(repo)
            continue
        for rel in rels:
            version = rel.get("tag_name") or rel.get("name") or "?"
            for asset in rel.get("assets", []):
                aname = asset.get("name", "")
                if not any(f in aname.lower() for f in asset_filter):
                    continue
                if asset.get("size", 0) > MAX_ASSET_BYTES:
                    continue
                try:
                    blob = http_get(asset["browser_download_url"])
                except Exception as e:  # noqa: BLE001
                    print(f"  ! {aname}: {e}", file=sys.stderr)
                    continue
                for mname, data in members(aname, blob, wanted):
                    digest = hashlib.sha256(data).hexdigest()
                    short = mname.replace("\\", "/").split("/")
                    short = "/".join(short[-2:])
                    if digest not in lines:
                        lines[digest] = f"{digest};{tag} {version} ({short})"
                        stats[repo] = stats.get(repo, 0) + 1
                del blob
        count = stats.get(repo, 0)
        print(f"  {count} binaries", file=sys.stderr)
        if count == 0:
            failed_repos.append(repo)
    return sorted(lines.values(), key=lambda l: l.split(";", 1)[1].lower()), stats, failed_repos


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--releases", type=int, default=25, help="latest N releases per repo")
    ap.add_argument(
        "--out",
        default=os.path.join("crates", "firewall-service", "data", "seed_hashes.txt"),
    )
    args = ap.parse_args()

    body, stats, failed_repos = build(args.releases)
    if failed_repos:
        print(
            f"error: failed or empty source repo(s): {', '.join(failed_repos)}; output left unchanged",
            file=sys.stderr,
        )
        return 1
    if not body:
        print("no hashes collected; output left unchanged", file=sys.stderr)
        return 1
    today = dt.date.today().isoformat()
    header = [
        "# Tete built-in seed hash pack: SHA-256 of binaries from the OFFICIAL GitHub releases",
        "# of well-known offensive tools and coin miners (dual-use: pentesters may run them).",
        f"# Generated {today} by tools/build_seed_hashes.py (latest {args.releases} releases/repo).",
        "# Sources: " + ", ".join(f"github.com/{r} ({n})" for r, n in sorted(stats.items())),
        "# Format: sha256;tag",
    ]
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    text = ("\n".join(header + body) + "\n").encode("utf-8")
    with open(args.out, "wb") as f:
        f.write(text)
    with open(os.path.splitext(args.out)[0] + ".bin", "wb") as f:
        f.write(bytes(b ^ SEED_MASK for b in text))
    print(f"wrote {len(body)} hashes to {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

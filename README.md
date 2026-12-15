# Tete

Visual firewall and behaviour monitor for Windows, written in Rust. It runs fully in user mode
(no kernel driver) and fully offline.

- **Firewall**: per-app, domain, IP/CIDR rules on the Windows Filtering Platform (WFP), Alert
  Mode for new apps, lockdown kill-switch, strict whitelist, DoH/DoT bypass shield. The WFP
  session is dynamic, so a crash never leaves orphan filters behind.
- **Live monitor**: per-app traffic graph, sockets, reverse DNS, hourly traffic history (SQLite WAL).
- **Threat detection**: DNS DGA/tunnelling, C2 beaconing, exfiltration (EWMA + CUSUM), LAN
  sweeps, ARP spoofing, inbound port scans/brute force, bind shells, homograph phishing domains,
  suspicious command lines, DLL side-loading, unbacked RWX memory.
- **Processes & resources**: CPU/RAM/I/O per process, resource-hog and leak detection, process
  risk scoring, terminate / block network.
- **Startup & persistence**: Run keys, services, drivers, scheduled tasks, Winlogon, IFEO… with
  Authenticode checks.
- **File IOCs**: SHA-256 hash lists (optional MalwareBazaar feed) and a built-in, dependency-light
  YARA-lite engine scanning only running images and autostart files.

Tete is a firewall with behaviour detection, not an antivirus: it does not scan drives,
on-access file writes or process memory.

Architecture details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Layout

| Path | Contents |
|---|---|
| `crates/firewall-service` | `tete-service.exe`: privileged service (WFP, ETW, detection, scanners, SQLite) |
| `crates/firewall-ui` | `tete.exe`: native UI ([Lipos](https://github.com/dxsl-org/lipos)) + tray; falls back to an unprivileged monitor when the service is not running |
| `crates/firewall-ipc` | Named-pipe protocol shared by both (`\\.\pipe\TeteV1`, NDJSON) |
| `crates/firewall-service/data` | `yara_pack.bin` (rule pack), `seed_hashes.bin` (embedded hash seed) and their sources/reports |
| `tools/` | `package_release.py`, `build_seed_hashes.py` |

## Build

Requirements: Windows 10/11 x64, Rust stable (MSVC toolchain), Python 3.10+ for the tools.

```sh
cargo build --release
cargo test --workspace
python -I tools/package_release.py   # -> dist/Tete/
```

`build.rs` copies the rule pack to `target/<profile>/tete-rules.pack` so `cargo run`, tests and
examples find it. `dist/Tete/` contains both executables, `tete-rules.pack`,
`THIRD_PARTY_NOTICES.txt` and `SHA256SUMS.txt`.

## Release

Bump `[workspace.package] version` in `Cargo.toml`, push to `main`, then run **Actions › Release ›
Run workflow** on `main`. It tags `v<version>`, runs clippy and tests, signs the executables (when
configured), packages `dist/Tete/` and publishes `Tete-v<version>-windows-x64.zip` plus its
`.sha256` as a GitHub release. It refuses other branches and existing tags.

### Code signing (Azure Artifact Signing)

Signing uses [Azure Artifact Signing](https://learn.microsoft.com/azure/artifact-signing/)
(formerly Trusted Signing) with GitHub OpenID Connect: GitHub never holds a key or client secret.
Until it is configured, releases are published unsigned and say so in their notes; a partial
configuration fails the release instead of silently skipping the signature.

One-time setup in Azure:

1. Create an **Artifact Signing account** (Basic SKU) and complete **identity validation**
   (Public Trust; organization or individual, depending on eligibility).
2. Create a **certificate profile** of type *Public Trust*.
3. Create a **Microsoft Entra app registration** (no secret needed). Under *Certificates &
   secrets › Federated credentials* add *GitHub Actions deploying Azure resources*:
   organization `dxsl-org`, repository `tete`, entity *Branch*, branch `main`
   (subject `repo:dxsl-org/tete:ref:refs/heads/main`).
4. On the signing account, *Access control (IAM) › Add role assignment*:
   **Artifact Signing Certificate Profile Signer** → the app from step 3.

Then in GitHub, *Settings › Secrets and variables › Actions*:

| Kind | Name | Value |
|---|---|---|
| Variable | `AZURE_SIGNING_ENDPOINT` | the account's region endpoint, e.g. `https://eus.codesigning.azure.net/` |
| Variable | `AZURE_SIGNING_ACCOUNT` | signing account name |
| Variable | `AZURE_SIGNING_PROFILE` | certificate profile name |
| Secret | `AZURE_CLIENT_ID` | app registration *Application (client) ID* |
| Secret | `AZURE_TENANT_ID` | *Directory (tenant) ID* |
| Secret | `AZURE_SUBSCRIPTION_ID` | subscription holding the signing account |

The next release signs `tete.exe` and `tete-service.exe` (SHA-256, RFC 3161 timestamp from
`timestamp.acs.microsoft.com`) and checks that both signatures are valid before packaging, so
`SHA256SUMS.txt` covers the signed files.

## Run

```sh
tete.exe                                  # UI; offers 1-click elevation to start the service
tete-service.exe --daemon                 # service in the foreground (Administrator)
tete-service.exe --install-service        # Windows service (auto start)
tete-service.exe --install-managed        # managed install to C:\Program Files\Tete (standard users cannot weaken rules)
tete-service.exe --uninstall-managed
tete-service.exe --teardown               # remove every Tete WFP filter
```

Portable mode: data is stored in `<exe dir>\data\`, or `%LOCALAPPDATA%\Tete\` when that folder
is not writable.

## YARA rule pack

`tete-rules.pack` is rebuilt from [signature-base](https://github.com/Neo23x0/signature-base) with
`examples/yara_pack.rs`, which keeps PE-relevant rules under the DRL, then drops every rule that
fires on, or is too slow for, a clean Windows corpus. The last run is recorded in
[`crates/firewall-service/data/yara_pack.txt`](crates/firewall-service/data/yara_pack.txt).
Engine coverage of a rule set can be checked with:

```sh
cargo run --release -p firewall-service --example yara_compat -- <rules dir>
```

## Third-party data

The YARA rules come from Florian Roth's signature-base under the Detection Rule License 1.1;
see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Rule authors are named in every Tete
match message.

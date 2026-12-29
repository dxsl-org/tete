# Tete Security

```text
   ▄▄███████▄▄
 ▄█▀▀       ▀▀█▄   Tete Security
 ██  ███████  ██   User-Mode WFP Firewall & Behavior Monitor
 ██    ███    ██   100% Offline · Zero Kernel Driver · Rust
  ▀█▄  ███  ▄█▀
    ▀█▄ ▀ ▄█▀
      ▀███▀
        ▀
```

Visual firewall, behavior monitor, and OS execution hardener for Windows and Linux, written in Rust (5-crate workspace). It runs fully in user mode (no custom kernel driver) and fully offline.

- **Security Profiles**: 4 streamlined presets — **Dev** (minimal blocking for coding/builds), **Home** (balanced personal PC & Windows Home protection), **Enterprise** (maximum lockdown, Zero-Leak whitelist, Managed Mode, AppLocker/WDAC/Linux `fanotify` Exec Guard), and **Custom** (per-switch control).
- **Firewall**: per-app, domain, IP/CIDR, and composite/timed rules (optional remote port, TCP/UDP protocol, expiry) on Windows Filtering Platform (WFP) and Linux `nftables` (`table inet tete` + `cgroupv2`), Alert Mode (`Allow Once` / `Allow` / `Block`), **24h Learning Mode**, **Public Wi-Fi Strict** profile (blocks unsolicited inbound), lockdown kill-switch, strict Zero-Leak whitelist, DoH/DoT bypass shield, rule search, JSON export/import, and a live blocked-traffic log with 1-click un-quarantine / IP unblock. The dynamic WFP session never leaves orphan filters behind after a crash.
- **Live monitor**: per-app traffic graph, sockets, reverse DNS, hourly traffic history (SQLite WAL), rolling diagnostic logs (`<data dir>\logs\`).
- **Threat detection**: DNS DGA/tunnelling, C2 beaconing, exfiltration (EWMA + CUSUM), LAN sweeps, ARP spoofing, inbound port scans/brute force, bind shells, homograph phishing domains, suspicious command lines, DLL side-loading, unbacked RWX/RX memory, and **Credential Vault Guard** (local Kernel-File ETW detection for unauthorized access to browser vaults, crypto wallets, and SSH/cloud keys). Includes false-positive **Exclusions** and a finding detail inspector.
- **Processes & resources**: CPU/RAM/I/O per process, resource-hog and leak detection, process risk scoring, terminate / block network.
- **Startup & persistence**: Run keys, services, demand-start drivers (with offline LOLDrivers hash check), scheduled tasks, Winlogon, IFEO, COM hijacks, WMI subscriptions, PowerShell profiles, and browser extensions — with Authenticode checks (including cached offline CRL/Disallowed CTL checks).
- **File IOCs & opt-in updates**: SHA-256 hash lists (optional MalwareBazaar feed) and a built-in, dependency-light YARA-lite engine scanning only running images and autostart files. The signature-base rule pack is optional and downloaded on request from [dxsl-org/tete-rules](https://github.com/dxsl-org/tete-rules) (SHA-256 sidecar verified when published, with an optional pinned ECDSA P-256 slot). A manual **Check for Updates** button checks GitHub Releases only when clicked.

Tete Security is a firewall with behaviour detection, not an antivirus: it does not scan drives,
on-access file writes or process memory.

Download: [GitHub Releases](https://github.com/dxsl-org/tete/releases) ·
[Code signing policy](CODE_SIGNING_POLICY.md) · [Privacy policy](PRIVACY.md) ·
[Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

Architecture details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Layout

| Path | Contents |
|---|---|
| `crates/tete-core` | Zero-Win32 core engine (`engine`, `behavior`, `intrusion`, `threat_intel`, `filescan`, `yara`, `db`, `logging`, `banner`), 5 Platform Traits, and `MockPlatform` integration tests |
| `crates/tete-platform-linux` | Linux backend (`tete-service-linux`): `/proc` telemetry & resource monitor, `fanotify` Vault Guard, atomic `nftables` (`table inet tete` + `cgroupv2` per-app rules), package-ownership trust (`dpkg`/`rpm`/`pacman`), `systemd`/XDG/cron/`ld.so.preload` persistence, and Unix Domain Socket IPC (`SO_PEERCRED`) |
| `crates/firewall-service` | `tete-service.exe`: Windows backend adapter (WFP, ETW, Authenticode, SCM, autoruns, Named Pipe) built on `tete-core` |
| `crates/firewall-ui` | `tete.exe`: native UI ([Lipos](https://github.com/dxsl-org/lipos)) with isolated `src/platform/` desktop/tray/IPC layer; falls back to an unprivileged monitor when the service is not running |
| `crates/firewall-ipc` | Named-pipe protocol shared by both (`\\.\pipe\TeteV1`, NDJSON) |
| `crates/firewall-service/data` | `seed_hashes.bin` (embedded hash seed) and its source list; a local `yara_pack.bin` for development (git-ignored) |
| `tools/` | `package_release.py`, `build_seed_hashes.py`, `installer/tete-security.iss` (Inno Setup template), `winget/dxsl-org.TeteSecurity.yaml` (winget manifest template) |

## Build

### Windows

Requirements: Windows 10/11 x64, Rust stable (MSVC toolchain), Python 3.10+ for the tools.

```sh
cargo build --release
cargo test --workspace
python -I tools/package_release.py   # -> dist/Tete/
```

`dist/Tete/` contains both executables, `THIRD_PARTY_NOTICES.txt` and `SHA256SUMS.txt`. The
YARA rule pack is not part of the source or the release; to run its tests locally, download it
once:

```sh
gh release download -R dxsl-org/tete-rules -p tete-rules.pack -O crates/firewall-service/data/yara_pack.bin
```

### Linux (Daemon + Native Desktop UI)

Requirements: Linux x86_64/arm64 (kernel ≥ 5.10 with `nftables` & `fanotify`), Rust stable, and `libwayland-dev libx11-dev libxkbcommon-dev pkg-config` for the native Lipos desktop UI.

```sh
cargo build --release -p tete-platform-linux -p firewall-ui
cargo test -p firewall-ipc -p tete-core -p tete-platform-linux -p firewall-ui

# Run the privileged daemon (stores DB in /var/lib/tete/firewall.db, IPC on /run/tete/tete.sock):
sudo ./target/release/tete-service-linux --daemon

# Or install the systemd unit template:
#   tools/systemd/tete-service-linux.service

# Launch the native desktop UI as your normal user:
./target/release/tete
```

## Release

Bump `[workspace.package] version` in `Cargo.toml`, push to `main`, then run **Actions › Release ›
Run workflow** on `main`. It tags `v<version>`, runs clippy and tests, signs the executables (when
configured), packages `dist/Tete/` and publishes `Tete-v<version>-windows-x64.zip` plus its
`.sha256` as a GitHub release. It refuses other branches and existing tags.

Releases: <https://github.com/dxsl-org/tete/releases>. Each zip has a `.sha256` file and its
`SHA256SUMS.txt` covers every file inside.

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

Only `tete.exe` and `tete-service.exe` built by the Release workflow from `main` on
GitHub-hosted runners are signed, each after manual approval. Team roles, the release process
and removal instructions: **[CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md)**.

### Privacy policy

This program will not transfer any information to other networked systems unless specifically
requested by the user or the person installing or operating it. Details (reverse DNS, the
opt-in MalwareBazaar feed and YARA rule download): **[PRIVACY.md](PRIVACY.md)**.

### Release signing setup

The Release workflow signs through SignPath when these are set in *Settings › Secrets and
variables › Actions*; otherwise it publishes an unsigned build and says so in the release notes.
A partial configuration fails the release instead of silently skipping the signature.

| Kind | Name | Value |
|---|---|---|
| Variable | `SIGNPATH_ORGANIZATION_ID` | SignPath organization ID |
| Variable | `SIGNPATH_PROJECT_SLUG` | project slug (e.g. `tete`) |
| Variable | `SIGNPATH_SIGNING_POLICY_SLUG` | signing policy slug (e.g. `release-signing`) |
| Secret | `SIGNPATH_API_TOKEN` | API token of a SignPath CI user with *submitter* permission |

In SignPath: link the project to the predefined *GitHub.com* trusted build system, restrict the
signing policy to branch `main`, and paste
[`.signpath/artifact-configuration.xml`](.signpath/artifact-configuration.xml) as the default
artifact configuration. The workflow uploads both exes as a GitHub artifact, waits up to 3 hours
for approval, checks the signatures, then packages the signed files.

## Install

1. Download `Tete-v<version>-windows-x64.zip` from
   [Releases](https://github.com/dxsl-org/tete/releases) and extract it anywhere.
2. Run `tete.exe`. On first start it asks:
   - **Install (recommended)**: one UAC prompt, then Tete Security is copied to `C:\Program Files\Tete`
     (standard users can only read it), keeps its data in `C:\ProgramData\Tete` and runs as
     the auto-start `TeteService`. Protection survives closing the window, signing out and
     restarting. Existing portable/`%LOCALAPPDATA%` rules, history, and threat feeds are migrated
     automatically, and upgrades swap binaries atomically.
     - Use **`--install-personal`** for your own PC (24/7 service without locking you into Managed
       Block-Only mode; also used by `tools/installer/tete-security.iss`).
     - Use **`--install-managed`** to lock Standard Users into Managed Block-Only mode.
   - **Run temporarily**: Tete Security runs from the extracted folder until you close it, sign out or
     restart; a banner says so and offers *Install* later.
3. To update, extract the new zip and run `tete-service.exe --install-personal` (or
   `--install-managed` for locked deployments); rules and history in `C:\ProgramData\Tete` are kept.
4. To remove: *Settings › Apps › Tete Security › Uninstall* (asks for an administrator). It
   stops the service, removes every Tete Security WFP filter and deletes `C:\Program Files\Tete`;
   delete `C:\ProgramData\Tete` too if you do not want to keep the rules.

Packaging templates: [`tools/installer/tete-security.iss`](tools/installer/tete-security.iss) (Inno Setup 6) and [`tools/winget/dxsl-org.TeteSecurity.yaml`](tools/winget/dxsl-org.TeteSecurity.yaml) (winget manifest template).

## Command line

```sh
tete.exe                                  # UI; first run offers Install / Run temporarily
tete-service.exe --install-personal       # install 24/7 personal service (no Managed User lock)
tete-service.exe --install-managed        # install to C:\Program Files\Tete + Managed User lock
tete-service.exe --uninstall-managed      # full removal (also in Settings › Apps)
tete-service.exe --daemon                 # service in the foreground (Administrator), portable
tete-service.exe --install-service        # register the service in place (Program Files only)
tete-service.exe --uninstall-service
tete-service.exe --teardown               # remove every Tete Security WFP filter
```

`TeteService` runs as LocalSystem, so `--install-service` refuses binaries outside
`Program Files`: from a user-writable folder (Downloads, Desktop, `C:\Windows\Temp`), any
program could replace the exe and gain SYSTEM rights. Use `--install-managed`, which copies the
files into `C:\Program Files\Tete` first.

Portable mode: data is stored in `<exe dir>\data\`, or `%LOCALAPPDATA%\Tete\` when that folder
is not writable.

## YARA rule pack

The rules come from [signature-base](https://github.com/Neo23x0/signature-base) under the
Detection Rule License 1.1, which is not an OSI license, so they live in a separate repository,
[dxsl-org/tete-rules](https://github.com/dxsl-org/tete-rules), and are never part of Tete Security's
source or release zip. In Tete Security, *Security › Download / Update YARA Rules* fetches the latest
`tete-rules.pack` from that repository's releases, checks that it compiles and stores it in the
data directory (`threat_feeds\tete-rules.pack`). Without it Tete Security still uses its few built-in
rules and hash lists.

The pack is rebuilt with `examples/yara_pack.rs`, which keeps PE-relevant rules under the DRL,
then drops every rule that fires on, or is too slow for, a clean Windows corpus; the report of
each build is `REPORT.txt` in tete-rules. Engine coverage of a rule set can be checked with:

```sh
cargo run --release -p firewall-service --example yara_compat -- <rules dir>
```

## License

Tete Security is licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your
option. Unless you state otherwise, contributions are dual-licensed the same way.

Third-party components and data (Lipos UI toolkit, fonts, YARA rules from Florian Roth's
signature-base under the Detection Rule License 1.1) are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Rule authors are named in every Tete Security match
message.

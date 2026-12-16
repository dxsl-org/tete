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

Releases: <https://github.com/dxsl-org/tete/releases>. Each zip has a `.sha256` file and its
`SHA256SUMS.txt` covers every file inside.

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

- Only `tete.exe` and `tete-service.exe` built by the [Release workflow](.github/workflows/release.yml)
  from this repository's `main` branch, on GitHub-hosted runners, are signed. Nothing built
  elsewhere or from third-party code is signed with this certificate.
- Every signing request is approved by hand in SignPath before it is signed.
- Signed binaries carry the product name `Tete` and the release version in their version resource.

Team roles:

| Role | Members |
|---|---|
| Committers and reviewers | [dxsl-org members](https://github.com/orgs/dxsl-org/people) |
| Approvers | [dxsl-org owners](https://github.com/orgs/dxsl-org/people?query=role%3Aowner) |

Changes from people outside the team come in as pull requests and are reviewed by a committer
before they are merged. All team members use multi-factor authentication on GitHub and SignPath.

### Privacy policy

This program will not transfer any information to other networked systems unless specifically
requested by the user or the person installing or operating it.

In detail:

- **No telemetry.** Tete has no analytics, crash reporting or update checks; all data
  (rules, traffic history, alerts) stays in its local SQLite database.
- **Reverse DNS.** To show host names in the live monitor, Tete asks the DNS resolver
  configured in Windows for the names of addresses your apps already connect to (as Windows
  itself would).
- **MalwareBazaar feed (opt-in).** Only when you enter an abuse.ch Auth-Key and press *Update*,
  Tete downloads the recent-malware hash list from `mb-api.abuse.ch`; the key is sent to abuse.ch
  in that request and is stored locally, encrypted with Windows DPAPI. abuse.ch privacy policy:
  <https://abuse.ch/privacy-policy/>.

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
   - **Install (recommended)**: one UAC prompt, then Tete is copied to `C:\Program Files\Tete`
     (standard users can only read it), keeps its data in `C:\ProgramData\Tete` and runs as
     the auto-start `TeteService`. Protection survives closing the window, signing out and
     restarting. The extracted folder can be deleted afterwards.
   - **Run temporarily**: Tete runs from the extracted folder until you close it, sign out or
     restart; a banner says so and offers *Install* later.
3. To update, extract the new zip and run `tete-service.exe --install-managed` (or *Install*
   in the UI); rules and history in `C:\ProgramData\Tete` are kept.
4. To remove: *Settings › Apps › Tete (Managed) › Uninstall* (asks for an administrator). It
   stops the service, removes every Tete WFP filter and deletes `C:\Program Files\Tete`;
   delete `C:\ProgramData\Tete` too if you do not want to keep the rules.

## Command line

```sh
tete.exe                                  # UI; first run offers Install / Run temporarily
tete-service.exe --install-managed        # install to C:\Program Files\Tete + auto-start service
tete-service.exe --uninstall-managed      # full removal (also in Settings › Apps)
tete-service.exe --daemon                 # service in the foreground (Administrator), portable
tete-service.exe --install-service        # register the service in place (Program Files only)
tete-service.exe --uninstall-service
tete-service.exe --teardown               # remove every Tete WFP filter
```

`TeteService` runs as LocalSystem, so `--install-service` refuses binaries outside
`Program Files`: from a user-writable folder (Downloads, Desktop, `C:\Windows\Temp`), any
program could replace the exe and gain SYSTEM rights. Use `--install-managed`, which copies the
files into `C:\Program Files\Tete` first.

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

## License

Tete is licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your
option. Unless you state otherwise, contributions are dual-licensed the same way.

Third-party components and data (Lipos UI toolkit, fonts, YARA rules from Florian Roth's
signature-base under the Detection Rule License 1.1) are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Rule authors are named in every Tete match
message.

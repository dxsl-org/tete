# Changelog

All notable changes to **Tete Security** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.3] - 2026-12-29

### Added
- **4E ASCII Brand Mark & Multi-Size Shield Icon** across CLI (`tete-service --help` / `--daemon` with auto-color), top-bar shield, System Tray `HICON`, `.ico` resource, `README.md`, and `docs/ARCHITECTURE.md`.
- **Signed-App Sensitive Activity Monitoring** (`monitor_signed_apps`, default `true`, audit-only for signed binaries):
  - Hardened **Credential Vault Guard** checking binary path, Authenticode signature, and publisher, plus Discord `leveldb`, Telegram `tdata`, and developer credentials (`.git-credentials`, `.npmrc`, `.pypirc`, `.azure`, `gcloud`).
  - **`SignedRmmTunnelDetector`** (`SecurityFindingKind::RemoteAccessTool`) for externally active or Temp/AppData-resident RMM/tunnel tools (`AnyDesk`, `ScreenConnect`, `RustDesk`, `TeamViewer`, `MeshAgent`, `cloudflared`, `ngrok`, `frpc`).
  - Expanded DLL side-loading detection, signed-in-Temp risk scoring, selective YARA-lite scanning on non-trusted-root signed binaries, and corroborated Direct-IP C2 / Stratum-port miner audits.
- **Cross-Platform Core Modularization (4-Crate Workspace):**
  - Extracted zero-Win32 **`crates/tete-core`** containing `behavior`, `db`, `engine/`, `filescan`, `intrusion`, `logging`, `threat_intel`, `trust_types`, `types`, `banner`, and `yara/`.
  - Introduced 5 Platform Traits (`FirewallBackend`, `TelemetrySource`, `TrustVerifier`, `PersistenceScanner`, `HostPlatform`) plus Windows adapters and 12 admin-free `MockPlatform` integration tests.
  - Isolated Win32 desktop integration (`Shell_NotifyIconW`, `ShellExecuteW`, Named Pipe client, single-instance mutex, OS locale, Explorer reveal) inside `crates/firewall-ui/src/platform/` with non-Windows stubs.
- **4 Security Profiles & 3-Phase OS Execution Hardening (Phases A–C):**
  - **Profiles (`Dev` / `Home` / `Enterprise` / `Custom`)** with OS edition/capability detection (`EditionID`/`ProductName` on Windows, `/etc/os-release` on Linux) and a clean Profile-first Security UI that hides granular switches unless `Custom` is selected.
  - **Windows OS Hardening (`hardening.rs`):** NTFS W^X Data Lock using pure inherit-only **`(D;OIIO;0x20;;;BU)`** (`FILE_EXECUTE` only, preserving directory traversal & normal file I/O), `CWDIllegalInDllSearch`/`SafeDllSearchMode`, optional WSH disabling, pre-flight `%LOCALAPPDATA%` scan, 15-minute Admin Install Window with automatic re-lock, and full SDDL/Registry backup & rollback (also triggered on `--teardown` and `--uninstall-managed`).
  - **Enterprise AppLocker & WDAC Orchestrator (`enterprise_policy.rs`):** generates `AuditOnly`/`Enabled`/`NotConfigured` AppLocker XML (`Exe`/`Dll`/`Script`/`Msi`, refused cleanly on Windows Home) and recovery-safe WDAC `SiPolicy` XML → `.cip` (`ConvertFrom-CIPolicy` + `CiTool.exe`).
  - **Linux Kernel Execution Guard (`fanotify.rs`):** `FanotifyExecGuard` using `FAN_OPEN_EXEC_PERM` (`Audit` / `Enforce`, fail-open on exit) blocking untrusted/tampered binaries outside system roots and packages.
- **Linux Backend Crate (`crates/tete-platform-linux`, Milestones 1 & 2):**
  - Pure cross-platform `/proc/net/*` & `/proc/<pid>/stat` parsers, atomic `nftables` (`table inet tete`) ruleset builder with **`socket cgroupv2` per-app quarantine / Block / Allow / Allow Once** rules, Linux package-ownership trust verifier (`dpkg`/`rpm`/`pacman`), persistence scanners (`systemd`, XDG autostart, `cron`, `/etc/ld.so.preload`), **real-time `fanotify` Credential Vault Guard**, **live `/proc` Process & Resource Monitor** (`sysres.rs`), new-PID priority scan tracking, OS-aware CLI banner (`Linux nftables Firewall & Behavior Monitor`), Unix Domain Socket IPC server (`SO_PEERCRED`), `tools/systemd/tete-service-linux.service` template, and live Linux E2E engine test over Unix socket.

### Fixed
- Resolved `clippy::needless_bool` warning in `crates/firewall-service/src/managed.rs`.
- Fixed cross-platform path separator handling in `tete-core` (`yara`, `vault_guard`, `db`) so all `firewall-ipc` and `tete-core` tests pass natively on Linux.

## [0.1.2] - 2026-12-27

### Added
- Daily-driver hardening, personal 24/7 vs managed deployment (`--install-personal` / `--install-managed`), rolling diagnostic logs, composite/timed firewall rules, `PublicStrict` network profile, exclusions table, persisted findings, 24h Learning Mode, and opt-in manual update check.
- Credential Vault Guard (Kernel-File ETW), expanded persistence checks (COM hijacks, PowerShell profiles, browser extensions, WMI subscriptions, demand-start drivers with offline LOLDrivers hashes), and offline cached CRL/Disallowed CTL revocation checks.
- Inno Setup (`tools/installer/tete-security.iss`) and winget (`tools/winget/dxsl-org.TeteSecurity.yaml`) packaging templates.
- Switched Lipos dependencies to crates.io `v0.5.1`.

## [0.1.1] - 2026-12-26

### Changed
- Renamed display name to **Tete Security** and hardened Windows service DACLs, WFP dynamic/persistent sessions, and release exploit mitigations (`CFG`, `/CETCOMPAT`, `/HIGHENTROPYVA`).

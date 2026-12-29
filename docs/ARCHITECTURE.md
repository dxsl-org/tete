# Tete Security — Visual Firewall & Real-Time Network Monitor — Architecture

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

## 1. Design Philosophy & Stack
- **100% User-Mode Windows Implementation (Zero Kernel Drivers):** Avoids WHQL / EV code-signing overhead and BSOD risks by relying exclusively on Microsoft's official User-Mode APIs:
  - **Windows Filtering Platform (WFP)** (`fwpuclnt` via `windows::Win32::NetworkManagement::WindowsFilteringPlatform`) for deterministic App, Domain, IP/CIDR, and Lockdown blocking.
  - **Kernel Network ETW** (`Microsoft-Windows-Kernel-Network`, GUID `{7dd42a49-5329-4832-8dfd-43d979153a88}`) + **IP Helper API** (`GetExtendedTcpTable`, `GetExtendedUdpTable`, `GetPerTcpConnectionEStats`, `GetIfTable2`) for real-time TCP/UDP traffic telemetry.
- **100% Native Pure-Rust UI with Lipos (No Tauri / WebView2 / Node.js):**
  - Uses [`dxsl-org/lipos`](https://github.com/dxsl-org/lipos) (`lipos`, `lipos-winit`, `lipos-designs`, `lipos-fonts`) for retained, signal-driven partial-repaint CPU rendering over `softbuffer` + `winit`.
  - No `package.json`, no Chromium/WebView2 runtime, ~5–15 MB RAM footprint, 0% idle CPU when minimized to the System Tray.
- **100% Offline:** All DNS resolution, process inspection, WFP rule enforcement, and SQLite WAL usage analytics stay strictly local on the host.

---

## 2. Workspace Layout, Privilege Separation & IPC Architecture

The Cargo workspace is modularized into 5 crates so pure detection logic and UI code remain decoupled from OS-specific APIs:
- `crates/firewall-ipc`: shared wire types, canonical CIDR/IP parsers, and NDJSON framing.
- `crates/tete-core`: zero-Win32 core engine (`behavior`, `db`, `engine/`, `filescan`, `intrusion`, `logging`, `path_util`, `threat_intel`, `trust_types`, `types`, `yara/`), 5 cross-platform traits (`FirewallBackend`, `TelemetrySource`, `TrustVerifier`, `PersistenceScanner`, `HostPlatform`), and admin-free `MockPlatform` integration tests.
- `crates/tete-platform-linux`: Linux backend (`tete-service-linux`) implementing the 5 traits via `/proc` telemetry & resource monitor (`sysres`), `fanotify` Vault Guard & `FAN_OPEN_EXEC_PERM` Exec Guard, atomic `nftables` (`table inet tete` + `socket cgroupv2` per-app rules), non-blocking package-ownership trust (`dpkg`/`rpm`/`pacman`), `systemd`/XDG/cron/`ld.so.preload` persistence scanners, Unix Domain Socket IPC (`SO_PEERCRED`), and a hardened `tools/systemd/tete-service-linux.service` unit template.
- `crates/firewall-service`: Windows adapter (`tete-service.exe`) implementing WFP, ETW, SCM, Authenticode, Named Pipe server, OS Hardening (`hardening.rs`: NTFS `(D;OIIO;0x20;;;BU)` W^X Data Lock, DLL/WSH lock, backup/rollback), Enterprise AppLocker/WDAC orchestration (`enterprise_policy.rs`), and platform hooks.
- `crates/firewall-ui`: Cross-platform Lipos desktop client (`tete` / `tete.exe`, builds natively on Windows and Linux) with OS-specific desktop integration (`Shell_NotifyIconW`, `ShellExecuteW`, Named Pipe / Unix Domain Socket client, single-instance lock, OS locale) isolated under `src/platform/`.

```text
+-----------------------------------------------------------------------+
|  Unprivileged Desktop Session (Standard User)                         |
|                                                                       |
|  tete.exe (crates/firewall-ui)                              |
|  +-----------------------------------------------------------------+  |
|  | Lipos Retained UI (lipos + lipos-winit Embedded + 60 FPS Canvas)|  |
|  | - Live Monitor (60 FPS Graph, Sortable Apps, Socket Inspector)  |  |
|  | - Firewall Rules (App / Domain / IP / CIDR + WFP Reset)         |  |
|  | - Traffic History Ledger (Today / 7 Days / 30 Days + Bar Chart) |  |
|  | - Alert Mode Banner & Win32 Tray Balloon Notifications          |  |
|  +-----------------------------+-----------------------------------+  |
|                                | Win32 Shell_NotifyIconW System Tray  |
|                                | (Minimize-to-tray, Menu, Balloons)   |
+--------------------------------+--------------------------------------+
                                 |
          Local Named Pipe: \\.\pipe\TeteV1
          Transport: Bounded Async Tokio NDJSON (1 MiB client / 16 MiB server cap)
          DACL: D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;IU) + S:(ML;;NW;;;ME)
          Flags: PIPE_REJECT_REMOTE_CLIENTS + FILE_FLAG_FIRST_PIPE_INSTANCE (strips FILE_CREATE_PIPE_INSTANCE from IU)
          Mutual Auth: Client opens least-privilege (0x0012019B + SECURITY_IDENTIFICATION) & verifies server PID
                       is elevated Admin/SYSTEM; server authenticates client via
                       ImpersonateNamedPipeClient + OpenThreadToken on first frame
                                 |
+--------------------------------+--------------------------------------+
|  Privileged Background Service (LocalSystem SCM or Elevated --daemon) |
|                                                                       |
|  tete-service.exe (crates/firewall-service)                 |
|  +--------------------+  +--------------------+  +-----------------+  |
|  | WFP Engine         |  | Telemetry Pipeline |  | SQLite WAL DB   |  |
|  | - Dynamic Session  |  | - Kernel Net ETW   |  | - firewall_rules|  |
|  | - App/Domain/IP    |  | - IP Helper Tables |  | - known_apps    |  |
|  | - Alert Quarantine |  | - PID -> .exe      |  | - traffic_hourly|  |
|  | - Clean Teardown   |  | - Async rDNS Cache |  | - settings      |  |
|  +--------------------+  +--------------------+  +-----------------+  |
+-----------------------------------------------------------------------+
```

### Unprivileged Fallback & 1-Click Elevation
If `tete.exe` starts while `tete-service.exe` is not yet running:
1. It automatically activates a read-only in-process **IP Helper Monitor** (`GetExtendedTcpTable`, `GetExtendedUdpTable`, `GetIfTable2`, local SQLite in `%LOCALAPPDATA%\Tete\firewall.db`) so the 60 FPS graph, active apps, connections, and traffic history work immediately.
2. It displays a **1-click "Start WFP Service"** button (`ShellExecuteW` with `"runas"` launching `tete-service.exe --daemon`) and automatically transitions to full WFP protection as soon as the Named Pipe comes online.

---

## 3. WFP Filter Management & Clean Teardown Strategy

Orphaned persistent WFP filters are the #1 failure mode of third-party Windows firewalls (locking users out of the network after a crash or uninstall). Tete eliminates this via a **two-tier clean teardown strategy**:

1. **Deterministic Ownership GUIDs:**
   - `PROVIDER_KEY`: `{8f4e2a10-5b7c-4d9e-9a11-2c3d4e5f6071}` (`Tete Provider`)
   - `SUBLAYER_KEY`: `{8f4e2a10-5b7c-4d9e-9a11-2c3d4e5f6072}` (`Tete Sublayer`, weight `0x8000`)
2. **Crash-Proof Dynamic WFP Session (`FWPM_SESSION_FLAG_DYNAMIC`):**
   - `FwpmEngineOpen0` is opened with `FWPM_SESSION_FLAG_DYNAMIC`.
   - The SQLite `firewall_rules` table is the single source of truth; on startup, the service hydrates all enabled rules into the dynamic session inside an atomic WFP transaction (`FwpmTransactionBegin0` -> `FwpmTransactionCommit0`).
   - If the service crashes, panics, loses power, or is terminated via `taskkill /F`, the Windows Base Filtering Engine (`BFE`) **automatically and atomically deletes every provider, sublayer, and filter** tied to the dynamic session in kernel space.
   - When installed as an auto-start Windows Service (`--install-service`, depending on `BFE`), rules are re-applied automatically at boot.
3. **Defense-in-Depth Sweep (`WfpEngine::purge_all_tagged_artifacts()`):**
   - Opens a standard management session, enumerates all WFP filters (`FwpmFilterCreateEnumHandle0` + `FwpmFilterEnum0`), deletes any filter matching `PROVIDER_KEY` or `SUBLAYER_KEY`, then deletes `SUBLAYER_KEY` and `PROVIDER_KEY` atomically.
   - Invoked automatically on:
     - Service startup (before opening the fresh dynamic session),
     - Graceful shutdown (`Ctrl+C`, `SERVICE_CONTROL_STOP`, `SERVICE_CONTROL_SHUTDOWN`, `Drop`),
     - `tete-service.exe --teardown` and `--uninstall-service`,
     - The UI's **Clean Teardown & Reset All WFP Filters** button.

### Filter Layer & Weight Layout
All filters live in `SUBLAYER_KEY` with a strict fail-closed priority hierarchy (`15 > 14 > 13 > 12 > 10 > 9 > 4 > 3`) so emergency Lockdown, Quarantine, and Explicit Block rules always override Explicit Allow rules:

| Rule Type | WFP Layers | Condition | Weight (`FWP_UINT8`) |
|---|---|---|---|
| Loopback Permit | `ALE_AUTH_CONNECT_V4/V6`, `ALE_AUTH_RECV_ACCEPT_V4/V6` | `FWPM_CONDITION_FLAGS` (`FWP_CONDITION_FLAG_IS_LOOPBACK`) | `15` |
| Lockdown (Kill-Switch) | `ALE_AUTH_CONNECT_V4/V6`, `ALE_AUTH_RECV_ACCEPT_V4/V6` | All non-loopback traffic | `14` |
| Quarantine / Auto-Block | `ALE_AUTH_CONNECT_V4/V6`, `ALE_AUTH_RECV_ACCEPT_V4/V6` | `ALE_APP_ID` / `IP_REMOTE_ADDRESS` (incremental `sync_dynamic_blocks`) | `13` |
| Explicit Block | `ALE_AUTH_CONNECT_V4/V6`, `ALE_AUTH_RECV_ACCEPT_V4/V6` | `FWPM_CONDITION_ALE_APP_ID` / `IP_REMOTE_ADDRESS` | `12` |
| Explicit Allow | `ALE_AUTH_CONNECT_V4/V6`, `ALE_AUTH_RECV_ACCEPT_V4/V6` | `FWPM_CONDITION_ALE_APP_ID` / `IP_REMOTE_ADDRESS` | `10` |
| DoH Bypass Shield | `ALE_AUTH_CONNECT_V4/V6` | Public DoH/DoT resolver IPs on ports `443`/`853` | `9` |
| Zero-Leak Bootstrap | `ALE_AUTH_CONNECT_V4/V6` | `svchost.exe` UDP DNS/DHCP (`53`/`67`/`68`/`546`/`547`) & ICMPv6 (`58`) | `4` |
| Zero-Leak Default Block | `ALE_AUTH_CONNECT_V4/V6`, `ALE_AUTH_RECV_ACCEPT_V4/V6` | Catch-all default block (`FwpmNetEventSubscribe4` drop alerts) | `3` |

In Managed Mode (`persistent == true`), `WfpEngine::open(true)` preserves pre-existing persistent filters across service restarts via `enumerate_tagged_filter_ids` until the first `sync_rules` atomically replaces them inside a single WFP transaction (eliminating boot/restart open windows), and retries transient BFE boot RPC errors (`1722`/`1753`/`FWP_E_BFE_NOT_RUNNING`). Ephemeral runtime filters (`auto_blocked_ips`, temporary `quarantine_apps`, and `session_allow_apps`) never set `FWPM_FILTER_FLAG_PERSISTENT` so transient blocks/permits do not survive reboots, and updates use incremental `sync_dynamic_blocks` deltas without rebuilding static rules.

---

## 4. SQLite WAL Usage Ledger Schema
- Configured with `PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;`.
- `firewall_rules`: Persistent App, Domain, and IP/CIDR rules.
- `known_apps`: Tracks first-seen `.exe` paths (`allow`, `block`, `pending`) to prevent duplicate Alert Mode popups.
- `traffic_hourly`: Indexed by `(bucket_hour_utc, app_path)` with batched in-memory accumulation flushed every 5 seconds and on shutdown, enabling sub-millisecond `Today`, `7 Days`, and `30 Days` queries.
- `settings`: Persists `alert_mode`, `quarantine_unknown`, and `lockdown`.

---

## 5. 100% Offline Trust & Risk Verification Pipeline (`trust.rs`)
- **Authenticode + Windows System Catalog Verification:** Runs on a non-blocking background worker thread (`AppTrustCache`, invalidated on `(size, mtime)` file changes) opening a shared handle (`FILE_SHARE_READ | WRITE | DELETE`) into `WinVerifyTrust` (`WTD_CHOICE_FILE` + multi-catalog `WTD_CHOICE_CATALOG` via `CryptCATAdmin*`) with `WTD_CACHE_ONLY_URL_RETRIEVAL` and `WTD_REVOKE_NONE` so zero network requests are made. Microsoft system trust is verified cryptographically via `CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT)` (never string-matching on subject names), and both leaf and root certificate SHA-256 thumbprints are recorded (`<leaf>|root:<root>`) so clean vendor certificate renewals are recognized safely.
- **Heuristic Risk Scoring (`0..=100`):** Classifies every detected process into `SYSTEM`, `SIGNED`, `UNSIGNED`, `SUSPICIOUS`, or `HIGH RISK` by checking invalid/tampered signatures, system binary masquerading (`svchost.exe`, `lsass.exe`, etc. outside `C:\Windows\`), unsigned binaries in `Temp`/`Downloads`/`Public`, LOLBin external network calls (`powershell.exe`, `cmd.exe`, `mshta.exe`, `certutil.exe`, `rundll32.exe`), and high-risk C2/RAT/miner/WAN-SMB ports (`4444`, `1337`, `3333`, `445`, etc.).
- **UI Controls:** Dedicated 1-click **`Active (>0 B/s)`** and **`Risky / Unsigned`** filter switches plus a **`Risk`** sort column in the Lipos `Live Monitor` tab.

---

## 6. Package 1 — Endpoint Forensics, Binary Mutation Guard & Offline Threat Intel (`forensics.rs`, `threat_intel.rs`)
- **SHA-256 Binary Mutation Guard:** Every executable is stream-hashed (`sha2::Sha256`) and paired with its certificate SHA-256 thumbprint in SQLite `known_apps`. If a previously Allowed binary changes its hash without a matching valid vendor certificate thumbprint, its `Allow` rule is revoked and WFP immediately blocks it (`BinaryTampered`).
- **Process Lineage (`CreateToolhelp32Snapshot`):** Tracks `ParentPID -> ChildPID` to flag Office/PDF macro spawns (`winword.exe`/`excel.exe` → `powershell.exe`/`cmd.exe`) and service spawns into user-writable folders.
- **DLL Side-Loading (`K32EnumProcessModulesEx`) & Unbacked `RWX` Scan (`VirtualQueryEx`):** Background forensics worker flags signed `.exe`s loading unsigned `.dll`s from writable directories and private unbacked `PAGE_EXECUTE_READWRITE` regions in non-JIT processes.
- **Offline Threat Intelligence (`IpPrefixTrie` + `DomainSuffixTrie`):** Bitwise Radix Trie ($O(32)$/$O(128)$) for IPv4/IPv6 CIDRs + Reversed-Label Domain Suffix Trie with built-in baseline and persistent custom `hosts`/CIDR importer.

---

## 7. Package 2 — Real-Time DNS-Client ETW & Behavioral Threat Analytics (`etw.rs`, `behavior.rs`)
- **DGA, DNS Tunneling & Domain Rule Harvesting (`Microsoft-Windows-DNS-Client` ETW `{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}`):** Consumes authoritative Event `3008` (query completed with `QueryStatus == 0` in the requesting process's PID, avoiding `svchost.exe` Dnscache misattribution); scores labels via Shannon Entropy $H(X)$ + 2nd-order Bigram Markov plausibility and 60s sliding-window subdomain/`TXT`/`NULL` tunneling detection, while harvesting resolved IPs into a 30-minute TTL `DomainIpCache` (refreshed asynchronously with bounded concurrency so transient DNS failures never clear active WFP domain blocks).
- **RITA C2 Beaconing (`BeaconAnalyzer`):** Evaluates Bowley Skewness + Median Absolute Deviation (`MADM`) over inter-arrival time deltas $\Delta t$ and payload sizes to catch encrypted periodic C2 heartbeats.
- **Data Exfiltration & LAN Lateral Movement (`TrafficAnomalyAnalyzer`):** Uses Producer-Consumer Ratio ($\text{PCR} = \frac{TX-RX}{TX+RX}$) vs. per-app EWMA upload baseline and a 10s rolling RFC1918 multi-host/SMB/RDP sweep detector.

---

## 8. Package 3 — Zero-Leak WFP Whitelist, DoH Shield & Service Self-Defense (`wfp.rs`, `service_scm.rs`)
- **Zero-Leak Strict Whitelist (`FwpmNetEventSubscribe4`):** Installs a low-weight (`3`) outbound default-block filter and subscribes to kernel `FWPM_NET_EVENT_TYPE_CLASSIFY_DROP` events (`FWPM_NET_EVENT5`), blocking the very first packet of any unapproved `.exe` with 0 bytes leaked and translating NT device paths via `QueryDosDeviceW`.
- **DoH Bypass Shield:** Blocks ports `443` & `853` to public DoH/DoT resolver IPs at weight `9` (explicitly Allowed browsers at weight `10` still pass, while Lockdown `14`, Quarantine `13`, and Explicit Block `12` override Allow) to prevent background malware from bypassing local DNS inspection.
- **Self-Defense & Anti-Tampering:** Hardens WFP Provider/Sublayer DACLs with `PROTECTED_DACL_SECURITY_INFORMATION` (`FwpmProviderSetSecurityInfoByKey0`, `FwpmSubLayerSetSecurityInfoByKey0`), hardens the elevated service process DACL (`SetSecurityInfo`), and configures SCM 1000ms auto-restart recovery (`SERVICE_CONFIG_FAILURE_ACTIONS`).

---

## 9. Multi-Language i18n Architecture (`crates/firewall-ui/src/i18n.rs`)
- **Compile-Time Complete Static Tables:** `pub struct Strings` with `const EN` and `const VI` ensures zero missing keys at compile time and effortless addition of future languages.
- **1-Click Live Reactive Switching (`Signal<Lang>`):** Top-bar language `Dropdown` (`Tiếng Việt (VI)` / `English (EN)`) and Win32 System Tray menu switch all 4 tabs, `TableView` headers, `Dropdown` options, 60 FPS `Drawing` canvas legends, Alert Mode banners, and window title in 1 frame without restarting.
- **OS Locale Auto-Detection & Offline Persistence:** Detects Windows UI locale via `GetUserDefaultUILanguage()` on first run and persists selection locally in `%LOCALAPPDATA%\Tete\ui_prefs.json` (also supports `--lang vi|en`).

---

## 10. Package 4 — Next-Gen Attack-Risk & Evasive Behavior Algorithms (`intrusion.rs`, `forensics.rs`, `behavior.rs`)
- **L2 ARP Spoofing / MITM & Gateway Impersonation (`ArpSpoofDetector`):** Reads the Windows routing table (`GetIpForwardTable`) and ARP cache (`GetIpNetTable`), filtering out multicast, broadcast, and VRRP/HSRP virtual router MACs, to flag Gateway MAC flips and MAC-IP collisions (`ArpSpoofMitm`).
- **Inbound Port-Sweep, Half-Open `SYN_RCVD` Flood & Brute-Force Detector (`InboundAttackDetector`):** Correlates active `(pid, local_port)` listeners with incoming TCP states in a 15s sliding window to detect vertical port scans, `SYN_RCVD` floods, and rapid brute-force bursts on sensitive ports (`RDP 3389`, `SMB 445`, `SSH 22`, `WinRM`, DBs). Auto-blocks only the attacking remote IP in WFP (never the local victim process).
- **Wildcard Bind-Shell & Backdoor Listener Exposure (`ListenerExposureAnalyzer`):** Flags non-loopback `LISTEN` sockets opened by shells/LOLBins (`powershell.exe`, `cmd.exe`, `ncat.exe`), canonical backdoor ports (`4444`, `1337`, etc.), or unsigned binaries in `Temp`/`Downloads`/`Public` (`SuspiciousListener`).
- **IDN Punycode Homograph & Damerau-Levenshtein Brand Typosquatting (`HomographAnalyzer`):** Offline RFC 3492 Punycode (`xn--`) decoder + Unicode confusable skeleton + visual digraph normalization (`rn`→`m`, `vv`→`w`, `0`→`o`, `1`→`l`) + 2-level ccTLD parser (`.com.vn`, `.co.uk`) + Damerau-Levenshtein distance ($d \le 1$) protecting global and Vietnamese brands (`PhishingHomograph`).
- **PEB Command-Line & Fileless Evasion Forensics (`NtQueryInformationProcess(ProcessCommandLineInformation = 60)`):** Inspects process command lines using `PROCESS_QUERY_LIMITED_INFORMATION` for Base64/hidden PowerShell, caret/backtick obfuscation density, fileless download cradles (`certutil`, `regsvr32 scrobj.dll`, `mshta`, `bitsadmin`), ransomware shadow-copy deletion (`vssadmin`, `bcdedit`), firewall tampering, and LSASS credential dumping (`SuspiciousCommandLine`).
- **Direct-to-IP (No-DNS) C2 & Botnet Fan-Out (`C2EvasionAndMinerAnalyzer`):** Extracts resolved IPs from DNS-Client ETW (`3008`/`3020`) and correlates with `ReverseDnsCache::lookup_status` (`RdnsStatus::NoPtr`) to flag untrusted processes connecting directly to raw public IPs (`DirectIpC2`), plus 20s `/24` subnet fan-out and concurrent `SYN_SENT` storm detection (`BotnetFanout`).
- **Page's Tabular CUSUM Low-and-Slow Drip Exfiltration & Cross-Domain Cryptojacking:** Extends `TrafficAnomalyAnalyzer` with Tabular CUSUM ($S_t = \max(0, S_{t-1} + x_t - k)$) to catch throttled drip leaks below spike thresholds, and correlates `GetProcessTimes` sustained CPU saturation ($\ge 65\%$) with Stratum ports/domains and persistent micro-flows (`Cryptomining`).
- **Real-Time Bilingual Warning System:** Live Coral Threat Warning Banner (with `View Details`, smart Attacker-IP / App / Lockdown 1-click response, and `Dismiss`), in-app Toasts, rate-limited Win32 System Tray balloons, dynamic `Security & Threats (N)` tab badge, inline app-row threat tags, and active detection in both Elevated WFP Service and Unprivileged Monitor Mode.

---

## 11. Managed Admin Deployment & Tamper-Proof Standard-User Mode — Option B (`managed.rs`, `service_scm.rs`, `ipc_server.rs`, `wfp.rs`)
- **Admin Managed Installer & Anti-Uninstall (`tete-service.exe --install-managed` / `--uninstall-managed`):**
  - Installs immutable binaries into `C:\Program Files\Tete\` (Protected NTFS DACL: `SY:GA`, `BA:GA`, `BU:GXGR` — Standard Users have Read & Execute only) and locks `C:\ProgramData\Tete\firewall.db` to `SY:GA` + `BA:GA` only.
  - Registers machine-wide `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Tete` pointing to `--uninstall-managed`, which triggers Windows UAC Administrator elevation when invoked unprivileged — preventing Standard Users from uninstalling via Windows Settings.
- **SCM Hardening & Persistent WFP Mode:**
  - Hardens the `TeteService` SCM object DACL (`SetServiceObjectSecurity`) so Interactive Users have query-only rights (no Stop/Delete/Reconfigure), enables `SERVICE_FAILURE_ACTIONS_FLAG` (`fFailureActionsOnNonCrashFailures = TRUE`) for 1000ms auto-restart, and switches `WfpEngine::open(true)` to `FWPM_*_FLAG_PERSISTENT` filters so blocking rules stay enforced across reboots and restarts until explicit Admin uninstall/teardown.
- **Kernel-Verified Named Pipe RBAC (Option B — One-Way Self-Defense):**
  - `ipc_server.rs` creates the initial pipe instance with `FILE_FLAG_FIRST_PIPE_INSTANCE` (preventing pipe-squatting) and authenticates every client on its first received frame via `ImpersonateNamedPipeClient` + `OpenThreadToken` (`RevertToSelf` RAII guard, eliminating PID-reuse races) checking `TokenElevation` + `CheckTokenMembership` (`Administrators`/`SYSTEM`), defaulting fail-closed to `ClientRole::StandardUser`. Meanwhile `tete.exe` opens the pipe with `SECURITY_IDENTIFICATION` QoS and verifies via `GetNamedPipeServerProcessId` that the server is an elevated Admin/SYSTEM process.
  - Under `managed_mode == true`, `StandardUser` clients can monitor traffic, view history, import offline network threat indicators, and add **one-way `Block` rules** on new non-critical threats, while modifying any Admin-locked rule (Allow or Block), broad/loopback CIDRs, YARA rule imports, `auth_key` overwrites, `DeleteRule`, `ToggleRule`, `RemoveAppRule`, shield weakening, `PurgeAllWfpFilters`, and `ShutdownDaemon` are authoritatively denied by `engine.rs` and guarded at the SQLite layer (`locked_by_admin`).
- **Session-0 Anti-Kill UI Watchdog & 1-Click Admin Console (`--admin-console`):**
  - In Managed Service Mode, a 3-second watchdog spawns `tete.exe --minimized` into the active desktop session via `WTSGetActiveConsoleSessionId` + `WTSQueryUserToken` + `CreateProcessAsUserW`, sets process object **Owner = `SYSTEM`** and a Protected DACL stripping `PROCESS_TERMINATE`/`WRITE_DAC` (`Task Manager` -> `Access Denied`), and hides `"Quit"` from the System Tray.
  - Administrators can click **Unlock Admin (UAC)** to launch an elevated `tete.exe --admin-console` window that exits cleanly on close so no elevated console lingers in the Standard User's tray.

---

## 12. Portable-First Storage & Automatic `%LOCALAPPDATA%` Read-Only Fallback (`db.rs`, `i18n.rs`, `ipc_client.rs`)
- **Zero-Install Portable Mode (`<exe_dir>\data\`):** Extracting the 2 binaries (`tete.exe`, `tete-service.exe`) into any writable folder or USB drive automatically stores `firewall.db` (+ WAL/SHM), `threat_feeds\custom_blocklist.txt`, and `ui_prefs.json` inside `./data/` next to the executable.
- **Automatic Read-Only Fallback (`%LOCALAPPDATA%\Tete\`):** Before writing, `resolve_portable_data_dir()` probes real directory/file writability (creating, flushing, and deleting a unique probe file, and checking read-only attributes on existing target files) and excludes protected system roots (`Program Files`, `Program Files (x86)`, `Windows`). Whenever `<exe_dir>` is read-only or restricted, storage seamlessly switches to `%LOCALAPPDATA%\Tete\` (seeding any bundled read-only `./data/` file on first run with its read-only bit cleared).
- **Split-Account UAC Consistency:** 1-click elevation (`launch_elevated_service`) passes `--daemon --db "<resolved_db_path>"` so the elevated WFP daemon and Standard User UI always share the exact same database path.

## 13. Package 5 — Resource Monitor, Process Risk & Persistence Scanner (`sysres.rs`, `autoruns.rs`)
Ideas adapted from the open-source Argus task manager (no code copied).
- **Process sampler** (`spawn_process_sampler`, 2 s on its own thread): Toolhelp snapshot + per-process CPU / private bytes / working set / I/O / handle and thread counts, plus machine gauges (CPU, RAM, commit, aggregate I/O) → `ServerEvent::ProcessTick`. A process is identified by `(PID, creation FILETIME)` so actions survive PID reuse.
- **Resource-hog analyzer** (`ResourceHogAnalyzer`): CPU hog (≥0.9 core or ≥40 % of the machine sustained 60 s, hysteresis), RAM hog (private ≥ max(2 GiB, 25 % RAM)), disk I/O hog (≥64 MiB/s for 120 s). Leak detection uses *floors* (per-30 s segment minimums over ≥10 min) so GC spikes never trigger; memory and handle leaks require a monotonically rising floor.
- **Process risk** (`evaluate_process_risk`): look-alike system names (Damerau-Levenshtein 1), wrong parent for core processes (lsass/services/svchost/…), deleted image, double extension / `.scr`, unsigned binary in AppData/ProgramData, suspicious command lines (encoded PowerShell, LOLBins), Office/browser → shell lineage, unsigned sustained-CPU process (miner). High-risk processes and hogs become `SuspiciousProcess` / `ResourceAbuse` findings (deduplicated).
- **Terminate** (`ClientRequest::TerminateProcess`): rechecks creation time, refuses PID ≤ 4, critical system processes and Tete itself; admin-only in Managed Mode.
- **Autoruns scanner** (`scan_autoruns`, on demand + 60 s after start + every 30 min): Run/RunOnce/Policies (HKLM 64/32-bit, every HKU hive, StartupApproved state), Startup folders (`.lnk` targets parsed), auto-start services/drivers and `ServiceDll`, Task Scheduler XML, Winlogon Shell/Userinit, IFEO Debugger, SilentProcessExit, AppInit_DLLs. Each image is resolved (env vars, script-host payloads) and Authenticode-verified; enabled High-Risk entries raise `SuspiciousPersistence` findings → `ServerEvent::AutorunsReport`.
- **UI**: tabs *Processes & Resources* (gauges, search, risky/hog filters, sort, Block Net / End) and *Startup & Persistence* (scan, hide Microsoft). The unprivileged fallback runs the same sampler and scanner in-process.
- **Offline file IOCs** (`filescan.rs`): SHA-256 malware-hash list (plain, `hash ; tag`, MalwareBazaar CSV) plus a dependency-light **YARA-lite** engine (text strings `ascii/wide/nocase`, hex with `??` and `[n]`, `any/all/N of`, `filesize`, `uint8/16/32[be]`, boolean logic; anything else is rejected, never mis-evaluated). Only running images and autostart files are scanned: Microsoft-signed skipped, vendor-signed hash-only, unsigned ≤32 MiB fully scanned. One 1 MiB-chunk read pass feeds SHA-256 and a single Aho-Corasick automaton of rule atoms; verdicts are cached by path + size + mtime; the worker thread runs in Windows background mode. Feeds live in `<data>/threat_feeds/hash_iocs.txt`, `hashes/*.txt|csv`, `yara/*.yar|yara`, and the Security tab import box accepts hashes and rules. Hits raise `KnownMalware` findings and force High Risk.
- **MalwareBazaar feed (manual)**: Threat-Intel card → "Update MalwareBazaar Feed" (`ClientRequest::UpdateMalwareFeed`, `feeds.rs`). Downloads `https://mb-api.abuse.ch/v2/files/exports/{AUTH-KEY}/recent.csv` (last 48 h) via WinHTTP (system proxy, TLS validation), ≥5 min between fetches, 64 MB cap, zip exports rejected. The free abuse.ch Auth-Key is stored DPAPI-encrypted (machine scope) in `threat_feeds/abusech.key`; the CSV is saved as `threat_feeds/hashes/malwarebazaar_recent.csv` and merged into the live `FileScanner`.
- **Launch-time scan**: the ETW session also enables `Microsoft-Windows-Kernel-Process` (ProcessStart, keyword 0x10). New PIDs are resolved to image paths and pushed to the *front* of the scanner queue (`scan_new_image`, signature verified by the worker); hits raise `KnownMalware` immediately (auto-quarantined when "auto block threats" is on). Without ETW, processes first seen after the initial sample still jump the queue via `lookup_priority`.
- **Seed hash pack**: `crates/firewall-service/data/seed_hashes.bin` (XOR 0xA5 of `seed_hashes.txt`, embedded with `include_bytes!` so tool names are not plain strings in Tete's exe — Defender blocked the test binary otherwise). Built by `python -I tools/build_seed_hashes.py` from the official GitHub releases of mimikatz, kekeo, LaZagne, XMRig and SharpHound (latest 25 releases each; hashed in memory, nothing written to disk). These binaries keep their hashes for years, unlike daily malware feeds. Hash tags are interned (`Arc<str>`) so large feeds cost ~1 pointer per hash for the tag.
- **YARA-lite engine** (`crates/firewall-service/src/yara/`): own parser + evaluator on top of `aho-corasick` (no libyara / wasmtime). Supports text strings (`ascii`, `wide`, `nocase`, `fullword`), hex strings (`??`, nibbles, `~XX`, `[n]`, `[n-m]`, `[n-]`, alternatives), full condition language (arithmetic, bitwise, `#`/`@`/`!`, `at`/`in`, `of`/`for`, `none`, `%`, rule references, `global`/`private`, `defined`), LOKI externals `filename`/`filepath`/`extension`, and a `pe` subset (headers, sections, imports, exports, `imphash()`, unsigned check). Regex / `xor` / `base64` strings are rejected; other module fields evaluate to *undefined* (Kleene logic), so unsupported parts can only cause a miss, never a false hit. Atoms must be selective (uncommon bytes); verification has a per-pattern budget (a string that exceeds it becomes undefined) and a per-file cap. Accepts ~95 % of signature-base (`cargo run --release -p firewall-service --example yara_compat -- <dir>`).
- **Rule pack**: `tete-rules.pack`, published in the separate repository `dxsl-org/tete-rules` (DRL 1.1 is not an OSI license, so the rules are kept out of Tete's source and release zip). `ClientRequest::UpdateRulePack` → `feeds::update_rule_pack` downloads `releases/latest/download/tete-rules.pack` over WinHTTP, rejects packs compiling to < 100 rules or failing a **clean-PE canary check** (synthetic clean PE + `ntdll.dll`), writes `<data dir>/threat_feeds/tete-rules.pack` atomically and recompiles lock-free (`FileScanner::reload_rules`). Lookup order: ACL-protected data dir, then `crates/firewall-service/data/yara_pack.bin` (git-ignored, development; `beside_exe` is intentionally never loaded to prevent untrusted side-loading). The managed installer removes any pack left beside the exe by older versions. It is a separate data file, encrypted with the xorshift keystream `filescan::pack_cipher`, because embedding 6 MB of malware signatures in the exe got it flagged by Defender's ML (`!AMTB`). Built by `examples/yara_pack.rs` from signature-base (DRL 1.1): PE-relevant files only, rules with a foreign `license` meta dropped, then every rule firing on — or too slow for — a clean corpus (System32 + Program Files) dropped; report in tete-rules' `REPORT.txt`. Match reasons keep the rule author (`YARA rule match: X (by Author)`), as DRL 1.1 requires.
- **Binary Hardening & Packaging**: Release builds enable thin LTO, single codegen unit, symbol stripping, `panic = "abort"` (`Cargo.toml`), and Windows MSVC exploit mitigations (`-C control-flow-guard=checks`, `/CETCOMPAT`, `/HIGHENTROPYVA` via `.cargo/config.toml`), plus a deterministically generated multi-size shield `.ico` embedded by `crates/firewall-ui/build.rs`. `python -I tools/package_release.py` builds with `--locked` and assembles `dist/Tete/` (`tete-service.exe`, `tete.exe`, `THIRD_PARTY_NOTICES.txt`, `SHA256SUMS.txt`); no rule pack. CI downloads the pack from tete-rules before `cargo test --locked` so the pack test still runs.
- **`math` module**: `entropy`, `mean`, `deviation`, `count`, `percentage`, `mode` (file ranges ≤ 64 MiB or strings; histograms cached per scan), `in_range`, `min`, `max`, `abs`, `to_number`. Ranges outside the file are undefined, as in YARA.

## 14. Daily-Driver Hardening, Credential Vault Guard & Power Features (Phases 1–4)
- **Safe Personal & Managed Deployment (`managed.rs`, `service_scm.rs`, `logging.rs`):** Decouples `--install-personal` (24/7 `TeteService` without Managed Block-Only lock) from `--install-managed`. Upgrades stop the service, validate no reparse points, atomically swap `.exe.new` via `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` with rollback, migrate portable/`%LOCALAPPDATA%` DB + feeds into `C:\ProgramData\Tete`, use in-place `ChangeServiceConfigW`, and only report `SERVICE_RUNNING` after DB/WFP/IPC initialization succeeds. Both service and UI write 5 MiB × 3 rolling logs under `<data dir>\logs\`.
- **Resilient WFP & IPC Hardening (`wfp.rs`, `ipc_server.rs`, `trust.rs`, `feeds.rs`):**
  - Tracks all Tete block filters (`block_filters`) for exact rule hit counts and live blocked-traffic logs, supports real session-scoped **Allow Once** permits, fixes Zero-Leak bootstrap (ICMPv4 PMTUD, DHCPv4/v6 `RECV_ACCEPT`, TCP DNS 53, NTP 123, `tete-service.exe`), and clears persisted lockdown on boot.
  - Hardens the Named Pipe with Mandatory Integrity Label `S:(ML;;NW;;;ME)` (DACL fallback), startup backoff, 15s unauthenticated handshake timeout, and 5s write timeouts. Watchdog re-checks image path on opened handle before hardening (PID-reuse TOCTOU fix).
  - Performs offline cached CRL/Disallowed CTL revocation checks (`WTD_CACHE_ONLY_URL_RETRIEVAL`), SHA-256 sidecar verification for `tete-rules.pack` (plus CNG ECDSA P-256 helper and optional pinned pubkey), and user-scoped DPAPI for non-`ProgramData` `abusech.key`.
- **2025–2026 Threat & Persistence Coverage (`etw.rs`, `forensics.rs`, `autoruns.rs`, `engine.rs`):**
  - **Credential Vault Guard** via `Microsoft-Windows-Kernel-File` ETW (`Event 12`, create keyword `0x80`) alerting on unauthorized reads of browser credential/cookie stores, crypto wallets, and `.ssh`/`.aws`/`.kube` secrets.
  - Expanded ClickFix/LNK process lineage, PowerShell/Defender/schtasks/msiexec command-line heuristics, unbacked private `PAGE_EXECUTE_READ` (`>= 64 KiB`) checks, and 5-min TTL deep-scan rescans.
  - Expanded persistence scanning: COM hijacks (`InprocServer32`), PowerShell profiles, browser extensions, bounded WMI event subscriptions, and demand-start drivers with offline `LOLDRIVERS_SHA256` matching.
  - Splits `auto_block_threats` (confirmed IOCs) from `auto_block_heuristics` (default `false`) to avoid daily-driver false-positive lockouts, and runs an ETW watchdog auto-restart in housekeeping.
- **Power Features, Onboarding & UX (`db.rs`, `tray.rs`, `state.rs`, `views.rs`):**
  - Composite & timed firewall rules (`remote_port`, `protocol`, `expires_at`), `NetworkProfile::PublicStrict` (inbound default block), false-positive `exclusions` table, persisted `security_findings` (30d / 2,000-row cap), rule search, JSON export/import (`rules_export.json`), inline confirmation banner (`PurgeWfp`, `DeleteRule`, `EndProcess`, `EnableLockdown`), and finding detail inspector (`Inspect` / `Ignore App` / `Open Folder`).
  - State-colored tray shield icon (Coral/Amber/Cyan+Emerald), non-focus-stealing throttled Alert Mode tray balloons, occlusion- and tab-gated UI rebuilds, and per-tick PID deduplication in `monitor.rs`.
  - **24h Learning Mode** (`learning_mode_until`) to suppress onboarding popups while keeping hard IOC blocks active, and an **opt-in manual Update Check** (`ClientRequest::CheckForUpdates` → GitHub Releases API, never automatic). Packaging templates live in `tools/installer/tete-security.iss` and `tools/winget/dxsl-org.TeteSecurity.yaml`.
- **Signed-App Sensitive Activity Monitoring (`monitor_signed_apps`, default `true`, audit-only):**
  - **Hardened Credential Vault Guard (`engine.rs`, `etw.rs`):** Authorizing vault reads now requires matching filename, standard install/system directory, and valid Authenticode signature/publisher (blocking masquerading binaries and unrelated signed apps). Extends targets with **Messaging Session/Tokens** (Discord `leveldb`, Telegram `tdata`) and developer credentials (`.git-credentials`, `.npmrc`, `.pypirc`, `.azure\accessTokens.json`, `gcloud\credentials.db`).
  - **Signed RMM & Reverse-Tunnel Watch (`intrusion.rs`):** `SignedRmmTunnelDetector` audits externally active or Temp/AppData-resident RMM/tunnel tools (`AnyDesk`, `ScreenConnect`, `RustDesk`, `TeamViewer`, `MeshAgent`, `cloudflared`, `ngrok`, `frpc`, etc.) as `SecurityFindingKind::RemoteAccessTool` (`RMM / TUNNEL`) with `auto_blocked: false`.
  - **Expanded DLL Side-Loading & Selective Deep Inspection (`forensics.rs`, `trust.rs`, `filescan.rs`):** Flags unsigned/invalid DLLs co-located beside signed executables outside `C:\Windows\` / `C:\Program Files*`, removes signed-JIT exemption from `unbacked_rwx` scans in risky dropper folders, raises signed-in-Temp risk score (`Suspicious`), runs full YARA-lite on vendor-signed binaries outside trusted roots, and enables corroborated `DirectIpC2` & Stratum-port `Cryptomining` checks for signed apps without ever auto-blocking them.

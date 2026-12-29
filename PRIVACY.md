# Privacy policy

This program will not transfer any information to other networked systems unless specifically
requested by the user or the person installing or operating it.

## In detail

- **No telemetry.** Tete Security has no analytics, crash reporting, advertising or automatic update
  checks. Rules, traffic history, alerts, security findings, exclusions, exported rule files
  (`rules_export.json`), rolling diagnostic logs (`logs\`, 5 MiB × 3), and settings stay strictly
  inside its local data directory (`<exe dir>\data\`, `%LOCALAPPDATA%\Tete\` or, when installed,
  `C:\ProgramData\Tete\`).
- **Reverse DNS.** To show host names in the live monitor, Tete Security asks the DNS resolver
  configured in Windows for the names of addresses your applications already connect to, as
  Windows itself would. No other service is contacted.
- **Signature checks.** Authenticode checks of running programs use only the certificate data and
  revocation lists (CRL / Disallowed CTL) already cached by Windows (`WTD_CACHE_ONLY_URL_RETRIEVAL`;
  no online revocation lookups).
- **Credential Vault Guard (local only).** File-open events from `Microsoft-Windows-Kernel-File`
  ETW are inspected purely in memory to detect unauthorized processes touching browser vaults,
  crypto wallets, or SSH/cloud keys. Tete Security never reads or uploads file contents.
- **Update check (opt-in).** Only when you press *Check for Updates*, Tete Security sends a single
  HTTPS GET request to `https://api.github.com/repos/dxsl-org/tete/releases/latest` to compare the
  latest release tag against the running version. Nothing about your computer is sent, and nothing
  is downloaded or installed automatically.
- **MalwareBazaar feed (opt-in).** Only when you enter an abuse.ch Auth-Key and press
  *Update MalwareBazaar Feed*, Tete Security downloads the list of recent malware hashes from
  `mb-api.abuse.ch`. That request sends your Auth-Key to abuse.ch; nothing about your computer
  or files is sent. The key is stored locally, encrypted with Windows DPAPI (user scope for
  portable installs, machine scope for `ProgramData`). abuse.ch privacy policy:
  <https://abuse.ch/privacy-policy/>.
- **YARA rule pack (opt-in).** Only when you press *Download / Update YARA Rules*, Tete Security
  downloads `tete-rules.pack` from the GitHub releases of
  [dxsl-org/tete-rules](https://github.com/dxsl-org/tete-rules) (`github.com`, redirected to
  GitHub's download servers) and checks its `.sha256` sidecar when published (with optional pinned
  ECDSA P-256 verification). It is a plain file download: nothing about your computer or files is
  sent beyond what any HTTPS request reveals (IP address, the `Tete` user agent).
- **Local only.** The service and the user interface talk over a local named pipe
  (`\\.\pipe\TeteV1`) that is not reachable from the network.

## Third parties

Releases are hosted on GitHub ([GitHub privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement))
and signed by SignPath Foundation; downloading a release is subject to GitHub's policy, not
to anything in Tete Security.

## Contact

Questions: open an issue at <https://github.com/dxsl-org/tete/issues>.

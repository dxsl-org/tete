# Privacy policy

This program will not transfer any information to other networked systems unless specifically
requested by the user or the person installing or operating it.

## In detail

- **No telemetry.** Tete Security has no analytics, crash reporting, advertising or automatic update
  checks. Rules, traffic history, alerts and settings stay in its local SQLite database
  (`<exe dir>\data\`, `%LOCALAPPDATA%\Tete\` or, when installed, `C:\ProgramData\Tete\`).
- **Reverse DNS.** To show host names in the live monitor, Tete Security asks the DNS resolver
  configured in Windows for the names of addresses your applications already connect to, as
  Windows itself would. No other service is contacted.
- **Signature checks.** Authenticode checks of running programs use only the certificate data
  already cached by Windows (no revocation lookups).
- **MalwareBazaar feed (opt-in).** Only when you enter an abuse.ch Auth-Key and press
  *Update MalwareBazaar Feed*, Tete Security downloads the list of recent malware hashes from
  `mb-api.abuse.ch`. That request sends your Auth-Key to abuse.ch; nothing about your computer
  or files is sent. The key is stored locally, encrypted with Windows DPAPI. abuse.ch privacy
  policy: <https://abuse.ch/privacy-policy/>.
- **YARA rule pack (opt-in).** Only when you press *Download / Update YARA Rules*, Tete Security
  downloads `tete-rules.pack` from the GitHub releases of
  [dxsl-org/tete-rules](https://github.com/dxsl-org/tete-rules) (`github.com`, redirected to
  GitHub's download servers). It is a plain file download: nothing about your computer or files
  is sent beyond what any HTTPS request reveals (IP address, the `Tete` user agent).
- **Local only.** The service and the user interface talk over a local named pipe
  (`\\.\pipe\TeteV1`) that is not reachable from the network.

## Third parties

Releases are hosted on GitHub ([GitHub privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement))
and signed by SignPath Foundation; downloading a release is subject to GitHub's policy, not
to anything in Tete Security.

## Contact

Questions: open an issue at <https://github.com/dxsl-org/tete/issues>.

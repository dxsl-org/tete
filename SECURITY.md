# Security policy

## Supported versions

Only the latest release on [GitHub Releases](https://github.com/dxsl-org/tete/releases)
receives fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through
[GitHub private vulnerability reporting](https://github.com/dxsl-org/tete/security/advisories/new),
not in public issues. Include the Tete Security version, Windows version and steps to reproduce.

We acknowledge reports within 7 days and aim to release a fix within 30 days for confirmed
issues, crediting the reporter unless asked not to.

In scope: privilege escalation through the service or its named pipe, bypassing Managed Mode
restrictions, WFP rules not being enforced, and tampering with signed release files.

## Verifying a download

Each release zip has a `.sha256` file, and `SHA256SUMS.txt` inside the zip covers every file.
Signed releases carry an Authenticode signature issued to SignPath Foundation; see
[CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md).

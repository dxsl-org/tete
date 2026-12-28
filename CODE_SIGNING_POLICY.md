# Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

## What is signed

- Only `tete.exe` and `tete-service.exe`, built from this repository's own source code.
- Only builds produced by the [Release workflow](.github/workflows/release.yml), started by hand
  from the `main` branch and run entirely on GitHub-hosted runners. SignPath checks this origin
  before it signs; local builds, forks, pull requests and other branches are never signed.
- Both files carry the product name `Tete Security` and the release version (from `Cargo.toml`) in their
  Windows version resource.
- The release zip holds only these two executables plus text files (notices, checksums); no
  third-party binaries or detection rules are shipped. The optional YARA rule pack
  (signature-base, Detection Rule License 1.1) is published unsigned in the separate repository
  [dxsl-org/tete-rules](https://github.com/dxsl-org/tete-rules) and downloaded at the user's
  request.

The signing configuration is versioned in
[`.signpath/artifact-configuration.xml`](.signpath/artifact-configuration.xml).

## Team roles

| Role | Members |
|---|---|
| Committers and reviewers | [@lungmat8](https://github.com/lungmat8) |
| Approvers | [@lungmat8](https://github.com/lungmat8) |

- **Committers** may change the source code on `main` without an additional review.
- **Reviewers**: every change from someone who is not a committer arrives as a pull request
  and is reviewed by a committer before it is merged ([CONTRIBUTING.md](CONTRIBUTING.md)).
  Branch protection on `main` enforces this: a pull request needs a passing CI `check`, an
  approving review after its last push and resolved conversations; force pushes and branch
  deletion are blocked.
- **Approvers**: every signing request is approved by hand in SignPath by an approver, who
  checks that it comes from the expected release commit on `main`.

All team members use multi-factor authentication for GitHub and SignPath.

## Release process

1. A committer bumps `[workspace.package] version` in `Cargo.toml` on `main`.
2. CI (format, clippy, tests, packaging) must pass.
3. A committer runs *Actions › Release › Run workflow* on `main`. The workflow builds, runs the
   tests, uploads the two unsigned executables as a GitHub artifact and submits them to SignPath.
4. An approver approves the request in SignPath. The workflow downloads the signed files,
   verifies the signatures and timestamps, packages `dist/Tete/` and publishes the zip with its
   SHA-256 checksum on [GitHub Releases](https://github.com/dxsl-org/tete/releases), tagged
   `v<version>`.

## System changes and removal

Tete Security is a firewall: it adds Windows Filtering Platform filters and, when installed, a Windows
service. Nothing is changed without the user asking for it: the first-run screen explains
*Install* (Program Files + auto-start service, one UAC prompt) and *Run temporarily*. Removal:
*Settings › Apps › Tete Security (Managed) › Uninstall*, or `tete-service.exe --uninstall-managed`,
which stops the service, removes every Tete Security WFP filter and deletes the program folder
([README › Install](README.md#install)).

## Privacy

See [PRIVACY.md](PRIVACY.md).

## Reporting a problem with a signed file

If you find a signed Tete Security file that was not built by this process, or one that behaves
maliciously, report it as described in [SECURITY.md](SECURITY.md) and to
[SignPath Foundation](https://signpath.org).

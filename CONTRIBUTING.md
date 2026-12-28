# Contributing

Thanks for helping improve Tete Security.

## Pull requests

- Changes from people outside the team ([CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md#team-roles))
  are submitted as pull requests and reviewed by a committer before they are merged.
- CI must pass: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D
  warnings`, `cargo test --workspace` and `python -I tools/package_release.py`.
- Keep pull requests focused; describe what changes for users and how you tested it on Windows.
- Do not add network calls, telemetry or bundled binaries without discussing it first:
  they affect the [privacy policy](PRIVACY.md) and code signing.

## License

Unless you state otherwise, contributions are dual-licensed under MIT OR Apache-2.0, like the
rest of Tete Security.

## Security issues

Report them privately as described in [SECURITY.md](SECURITY.md).

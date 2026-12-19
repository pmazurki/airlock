# Contributing

Thanks for your interest. Issues and pull requests are welcome.

## Before you start

- For anything larger than a small fix, open an issue first so we can agree on the approach.
- Security issues go through private reporting — see `SECURITY.md`.
- Read `THREAT_MODEL.md`: changes must not weaken the guarantees described there, and
  changes that alter them must update it in the same pull request.

## Development

```bash
cargo fmt --all
cargo clippy --workspace --all-targets   # must stay warning-free
cargo test --workspace                   # keychain/WebAuthn tests need macOS
```

The web UI lives in `airlock_frontend` (Rust → WASM, built with `wasm-pack`).

## Pull requests

- Keep each pull request to one purpose.
- Add or update tests for behaviour changes.
- Never log, print or include secret values in errors, tests or fixtures.
- New dependencies need a short justification in the pull request description.

By contributing you agree that your work is licensed under the MIT License.

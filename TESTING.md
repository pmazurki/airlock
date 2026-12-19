# AIRLOCK Testing Guide

Security is only credible when it is verifiable. This workspace ships with an explicit test suite that exercises cryptography, access controls, and the full operator workflow. All tests are implemented as integration tests under `tests/` so they are visible on GitHub and can be run from any clone.

## Running the Suite

```bash
cargo test
```

The command above launches every test in the workspace. The suite requires a Unix-like environment because it relies on Unix Domain Sockets and POSIX UIDs/GIDs during daemon simulations.

## Test Matrix

| File | Focus | What It Proves |
| --- | --- | --- |
| `tests/security_crypto.rs` | Cryptography hygiene | Verifies `DecryptedSecret` zeroizes RAM and that `XChaCha20-Poly1305` rejects tampered ciphertexts/nonces. |
| `tests/security_access.rs` | Intrusion resistance | Simulates a rogue UID connecting to the daemon (expecting a 403) and ensures secret aliases are sanitized to block path traversal attempts. |
| `tests/integration_flow.rs` | Human-in-the-loop flow | Runs the full seal → run → pending → approve → output lifecycle over Unix sockets, confirms approval gating, and proves that command arguments are passed literally (no shell injection). |

## Test Environment Notes

- The tests create throwaway SQLite databases under the system temp directory; no existing data is touched.
- The integration flow spawns `/bin/echo`. If your system stores `echo` elsewhere, adjust `tests/integration_flow.rs` accordingly.
- The daemon simulations rely on Tokio’s async runtime. CI environments should enable the `rt-multi-thread` feature (already configured via dev-dependencies).

Running these tests before publishing or deploying AIRLOCK provides a tangible, auditable signal that the isolation promises still hold.

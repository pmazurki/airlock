# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- First public release under the MIT License.
- `THREAT_MODEL.md`, `SECURITY.md`, `CONTRIBUTING.md`, `examples/codex.md`.
- CI on Linux and macOS: format, clippy and the full test suite on both.
- Maximum approval session length: the daemon rejects `admin approve --for` longer
  than 8 hours by default. Configure with `AIRLOCK_MAX_SESSION_SECS` (`0` disables
  sessions).

### Changed
- **Security:** an approval session (`admin approve --for`) is now bound to the exact
  command (argv) as well as the alias and user. A different command with the same alias
  needs a new approval. Approvals for export, import and `generate` no longer open a
  session at all. `admin status` shows the command each session covers.
- Code, UI and documentation translated to English; private deployment details removed.
- Web push now requires `AIRLOCK_PUSH_SUBJECT` instead of a built-in contact address.
- Default LAN host is `airlock.lan` (override with `AIRLOCK_LAN_HOST`).

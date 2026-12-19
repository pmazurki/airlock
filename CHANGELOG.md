# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- First public release under the MIT License.
- `THREAT_MODEL.md`, `SECURITY.md`, `CONTRIBUTING.md`, `examples/codex.md`.
- CI on Linux and macOS: format, clippy and the full test suite on both.

### Changed
- Code, UI and documentation translated to English; private deployment details removed.
- Web push now requires `AIRLOCK_PUSH_SUBJECT` instead of a built-in contact address.
- Default LAN host is `airlock.lan` (override with `AIRLOCK_LAN_HOST`).

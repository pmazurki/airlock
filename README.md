# AIRLOCK

**Secure secret injection for AI-safe workflows**

AIRLOCK is a local, human-authorized credential broker for AI coding agents. It keeps secrets out of the agent's default environment and releases them to an approved process only after passkey (Touch ID / Face ID / YubiKey) approval. Secrets are encrypted at rest and injected at runtime.

> airlock is not a sandbox: an approved process can read the secrets it receives. See [`THREAT_MODEL.md`](THREAT_MODEL.md) for exactly what is and is not protected.

## Why AIRLOCK?

Traditional `.env` files are readable by any process - including AI coding assistants. AIRLOCK solves this by:

- **Encrypting secrets** with XChaCha20-Poly1305 + Argon2id
- **Requiring human approval** via passkey (Touch ID/Face ID/YubiKey)
- **Injecting secrets only at runtime** - they're never on disk in plaintext
- **Tracking all access** with request IDs for audit trails

## Features

- 🔐 **Zero-plaintext storage** - Master key in system keychain, secrets encrypted in SQLite
- 🔑 **Hardware-backed approval** - WebAuthn/FIDO2 passkeys (Touch ID, Face ID, YubiKey)
- ⏱️ **Session caching** - Approve once, use for a time window (e.g., `--for 30m`)
- 🔄 **Scoped release** - Secrets injected only into approved child processes, never into the agent's own environment
- 🖥️ **Native TTY support** - Full terminal passthrough via Unix socket FD passing
- 📋 **Admin tooling** - List, inspect, seal, remove secrets with CLI

## Quick Start

### 1. Install

```bash
# Build from source
cargo build --release

# Install binaries
sudo cp target/release/airlockd /usr/local/bin/
sudo cp target/release/airlock_cli /usr/local/bin/airlock
```

### 2. Initialize

```bash
airlock admin init
```

This creates the encrypted vault and registers your passkey.

### 3. Store a Secret

```bash
# Environment variable (interactive prompt)
airlock admin seal my-api EnvVar API_KEY

# Multiple env vars under one alias
airlock admin seal cloudflare EnvVar CF_API_EMAIL
airlock admin seal cloudflare EnvVar CF_API_KEY

# File-based secret
airlock admin seal ssh-key File ~/.ssh/id_ed25519
```

### 4. Use a Secret

```bash
# Start the daemon (if not running)
airlockd &

# Run a command with injected secrets
# Single quotes matter: $API_KEY must be expanded inside the approved process,
# not by your current shell (where it is not set).
airlock run my-api -- sh -c 'curl -H "Authorization: Bearer $API_KEY" https://api.example.com'

# Or with Cloudflare CLI
airlock run cloudflare -- cli5 zones
```

When you run this, AIRLOCK will:
1. Queue a request and display the ID
2. Wait for passkey approval
3. Decrypt and inject secrets into the process
4. Clear secrets from memory when process exits

### 5. Approve Requests

```bash
# One-time approval
airlock admin approve 42

# Approval with 30-minute session cache
# (covers every command for this alias during the window — see THREAT_MODEL.md)
airlock admin approve 42 --for 30m
```

## Commands

| Command | Description |
|---------|-------------|
| `airlock run <alias> -- <cmd>` | Run command with injected secrets |
| `airlock admin init` | Initialize vault and register passkey |
| `airlock admin seal <alias> <type> <key>` | Store a new secret |
| `airlock admin ls` | List all stored secrets |
| `airlock admin inspect <alias>` | Show secret metadata |
| `airlock admin rm <alias>` | Remove a secret |
| `airlock admin approve <id> [--for <dur>]` | Approve a pending request |
| `airlock admin status` | Show active approval sessions |
| `airlock admin revoke [alias]` | Revoke approval sessions |
| `airlock admin register-passkey <alias>` | Register additional passkey (must be confirmed with an existing passkey; every registration triggers a push notification) |
| `airlock paths` | Show configuration paths |

## Architecture

```
┌─────────────────┐      ┌─────────────────┐
│  airlock CLI    │      │   Your App      │
│                 │      │                 │
│ airlock run ... ├─────►│ curl, gh, etc.  │
└────────┬────────┘      └────────▲────────┘
         │                        │
         │ Unix Socket            │ Env Vars
         │ (FD passing)           │ (injected)
         ▼                        │
┌─────────────────┐      ┌────────┴────────┐
│   airlockd      │      │  Child Process  │
│   (daemon)      │      │  (your command) │
│                 ├─────►│                 │
│ ┌─────────────┐ │      └─────────────────┘
│ │ vault.db    │ │
│ │ (encrypted) │ │
│ └─────────────┘ │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ System Keychain │
│ (master key)    │
└─────────────────┘
```

## Security Model

### Encryption
- **Algorithm**: XChaCha20-Poly1305 (AEAD)
- **Key Derivation**: Argon2id with per-entry salt
- **Nonce**: 24 bytes, randomly generated per encryption

### Access Control
- **Authentication**: WebAuthn/FIDO2 with user verification
- **Authorization**: Per-request approval, or a cached session bound to the alias, user and exact command (any other command asks again)
- **Sessions**: Time-limited (8 h maximum by default, `AIRLOCK_MAX_SESSION_SECS`), RAM only, revocable with `airlock admin revoke`

### Isolation
- **Unix socket**: Local-only IPC (no network exposure)
- **UID verification**: Daemon checks peer credentials
- **Memory safety**: Secrets zeroed after use (zeroize crate)

### Threat model

What airlock protects against, what it does not (approved processes, open session windows, root), and the trust boundaries are documented in [`THREAT_MODEL.md`](THREAT_MODEL.md). Please read it before relying on airlock.

## Configuration

AIRLOCK uses automatic path discovery:

- **macOS**: `~/Library/Application Support/airlock/`
- **Linux**: `~/.airlock/`

Contents:
- `store/vault.db` - Encrypted secret storage
- `run/airlock.sock` - Daemon socket
- `run/airlockd.lock` - Single-instance lock

## Troubleshooting

### Reset Everything

```bash
# Remove vault and socket
rm -rf ~/Library/Application\ Support/airlock

# Remove keychain entry
security delete-generic-password -s airlock
```

### Daemon Not Running

```bash
# Check if running
ps aux | grep airlockd

# Start daemon
airlockd

# Check socket
ls -la ~/Library/Application\ Support/airlock/run/
```

### Passkey Not Working

Safari requires the WebAuthn bridge on port 8080. If another service is using this port, AIRLOCK will fail to authenticate.

```bash
# Check if port 8080 is in use
lsof -i :8080
```

## Development

```bash
# Run tests
cargo test

# Run with debug logging
RUST_LOG=debug airlockd

# Build WASM frontend (optional)
wasm-pack build airlock_frontend --target web --out-dir static
```

See `TESTING.md` for comprehensive test guidance.

## Using with AI coding agents

See [`examples/codex.md`](examples/codex.md) and [`docs/AGENT_USAGE.md`](docs/AGENT_USAGE.md).

## Security

Report vulnerabilities privately — see [`SECURITY.md`](SECURITY.md).

## License

MIT — see [`LICENSE`](LICENSE).

---

**Made with 🔐 by [pmazurki](https://github.com/pmazurki)**

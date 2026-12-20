# AIRLOCK — Full Flow (LAN approval, Tier C)

How the system works, from architecture to every step. Goal: **an agent on your
host Mac performs actions that need secrets without ever seeing them in plaintext** —
you approve with Touch ID from another device.

## Components

```
┌─ Your other device (approver) ──┐        ┌─ Host Mac (vault) ────────────────┐
│  Browser: WASM page             │        │  airlockd (daemon)                │
│   • passkey (e.g. iCloud        │        │   • SQLCipher vault (encrypted)   │
│     Keychain)                   │        │   • master key in Keychain        │
│   • all crypto done locally     │        │   • listens ONLY on a Unix socket │
│   • Touch ID                    │        │                                   │
└──────────────┬──────────────────┘        │  airlock_cli bridge serve         │
               │ HTTPS airlock.lan:8444    │   • persistent LAN server         │
               │ TLS + passkey session     │   • bridge: socket ⇄ browser      │
               └───────────────────────────┤   • SSE, /login, /approve, /seal  │
                                           │                                   │
                       agent on host ──────┤  airlock run <alias> -- cmd       │
                                           └───────────────────────────────────┘
```

The LAN hostname defaults to `airlock.lan` and is set with `AIRLOCK_LAN_HOST`.

**Key point:** the daemon has no network exposure (Unix socket only). `bridge serve`
is the only network-facing piece and never knows the secrets — it relays opaque data
(challenges, ciphertext, sealed boxes). The crypto happens in the browser and in the
daemon, not in the bridge.

## Crypto model (envelope, Tier C)

Every secret in the vault:
```
value ──AES-256-GCM(DEK)──► value_ct             DEK = random 32-byte key
DEK ──AES-GCM(KWK_prf)──► wrapped_dek            KWK_prf = HKDF-SHA256(PRF_output)
DEK ──AES-GCM(KWK_rec)──► wrapped_dek_recovery   KWK_rec = HKDF(recovery_code)
```

- **PRF_output** comes from the passkey (secure enclave), is available **only after
  Touch ID**, and **never leaves the device**.
- The vault plus the Keychain master key yield only `value_ct` + `wrapped_dek` →
  **mathematically undecryptable without your Touch ID**.
- Plaintext transport at use time: **SalsaBox** (X25519 + XSalsa20-Poly1305),
  ephemeral per request, browser → daemon — plaintext never appears in plain HTTP.

## Flow 1 — Login (once per 12 h)

1. You open `https://airlock.lan:8444/` → WASM calls `GET /login/challenge`.
2. The daemon generates a WebAuthn challenge → browser → **Touch ID** → assertion.
3. `POST /login/verify` → the daemon verifies the passkey → the bridge **mints a session (12 h)**.
4. The session is stored on **disk** (`run/bridge_sessions.json`, mode 0600 — survives a
   bridge restart) and in browser **localStorage** (survives a page refresh).
5. Subsequent refreshes call `GET /session/check` → you get in without Touch ID
   while the session is valid.

## Flow 2 — Adding a secret (seal, Tier C)

1. "＋" in the listener → alias + ENV name → "Next" → `GET /seal/challenge` (the daemon
   prepares the seal and returns a `daemon_token`).
2. **Touch ID** → PRF output in the browser.
3. You type the value → the **browser** generates the DEK and computes `value_ct` +
   `wrapped_dek` (PRF) + `wrapped_dek_recovery`.
4. `POST /seal/submit` → **only ciphertexts** reach the daemon → stored in the vault.
5. The **recovery code is shown once** — write it down. The agent/daemon never saw the value.

This happens in an overlay above the listener — no restart, no re-login.

## Flow 2b — Generating a secret (nobody sees the value)

For keys that **nobody** needs to know (release signing, service-to-service token):

1. Agent: `airlock admin generate <alias> --env VAR --kind ssh-ed25519|token32`
   → the daemon rejects an existing alias (409) and a missing PRF passkey (412), queues
   request #N (`generate <kind> → alias.VAR`) → push notification / card in the listener.
2. Tapping the card → `GET /approve/N` → the daemon returns a **seal** challenge with
   `data.generate` (instead of unseal/Tier A).
3. A "Generate secret?" screen (alias, kind, #N) → **Touch ID** → PRF.
4. The **browser (WASM)** generates the value (`getrandom`), encrypts it right away as in
   flow 2 and sends `POST /seal/submit`: ciphertexts + the **public part**.
   The value never reaches the DOM, the daemon or the agent.
5. The daemon checks the shape of the public part (`public_matches_kind`), stores the
   secret + `public_info`, wakes the waiting `generate` → the agent receives **only** the
   public part on stdout. The recovery code is shown once, as in seal.

Kinds: `ssh-ed25519` — value = base64 of an OpenSSH key (`base64 -d | ssh-add -`),
public = an `ssh-ed25519 AAAA… <alias>` line; `token32` — 32 bytes base64url,
public = `sha256:<base64url(SHA-256)>`. Later: `airlock admin pubkey <alias>`.
The same is available from the listener: "＋" → "Value: generate …". Timeout as for `run` (10 min).

## Flow 3 — Using a secret (the whole point)

1. Agent on the host: `airlock run my-server -- cmd` → the daemon queues **Pending #N**
   and broadcasts an event.
2. The bridge (`subscribe_events`) → **SSE** → your other device: **notification + card**
   in the history.
3. You tap the card → `GET /approve/N` → the daemon:
   - generates an **ephemeral X25519 key**,
   - packs `value_ct` + `wrapped_dek` + salts + a WebAuthn challenge → to the browser.
4. **Touch ID** → PRF → browser: `KWK = HKDF(PRF)` → unwrap DEK → decrypt
   `value_ct` → **plaintext exists for ~ms in the browser**.
5. The browser wraps the plaintext in a **SalsaBox** (X25519 to the daemon's ephemeral
   key) → `POST /verify`.
6. The daemon opens the box → injects the secret into the child process as `$ENV` → `cmd`
   starts → memory is zeroized.
7. The overlay closes, the card turns ✅, and you go back to listening.

### Using a password in a command (e.g. SSH to a BMC)

Airlock injects the secret as an environment variable. SSH reads passwords from a
prompt, so the env→prompt bridge is `expect`, built into macOS (not sshpass):
```
airlock run my-server-pass -- expect -c '
  spawn ssh -o StrictHostKeyChecking=accept-new -p22 admin@192.0.2.10
  expect "assword:"; send "$env(SERVER_PASS)\r"; interact'
```

## Interface (listener)

- **Tabs:** 🔔 Approvals | 🔑 Secrets.
- **Request history** — cards stay (approved ones show ✅), with a "clear" button.
- **Ceremonies in a modal overlay** — the listener (tabs/history) lives underneath.
- **Adding a secret** is tucked behind "＋".
- **Secrets tab** — a **separate Touch ID** on every entry, lists alias + Tier
  (**no values** — zero-knowledge), **cleared from memory** when you leave the tab.

## Endpoint security

| Endpoint | Gate | Expiry |
|---|---|---|
| `/` `/challenge` `/login/*` static files | public (login bootstrap) | — |
| `/events` `/approve/:id` `/secrets` `/seal/challenge` | **session** (only after passkey) | **12 h TTL** |
| `/verify` `/seal/submit` | **daemon_token** (single-use, issued behind the session gate) | after use |

- **The one-shot bridge** (`register-passkey`, `seal-prf`, `migrate`, `recover`…) has its own
  gate: a random 128-bit code in the link after `#t=` (a fragment — it never reaches logs or
  Referer), which the page sends back in the `X-Airlock-Bridge` header. `/challenge` and
  `/verify` without the code → **403**; `/verify` also requires `Origin` = the bridge address.
  Without it, in LAN mode (0.0.0.0) anyone on the network could read the challenge and send
  the first answer.
- All sensitive endpoints reject with **403** without a valid session.
- The bridge binds to the **LAN interface** (not 0.0.0.0), with TLS and a private key of mode `0600`.
- Sessions: 12 h, pruned on every check, persisted to disk (a restart does not log you out).
- **Logging of break-in attempts:** every 403 / failed passkey login / forged
  daemon_token → `🚨 SECURITY: … from <ip> — <reason>` (WARN, with the source address).

## Threat model limits

- **Root on the live host** can read process memory and the Keychain → out of scope.
  Tier C protects against theft of the disk/database, not against root on a running machine.
- **A passkey on an unlocked device** — whoever has your unlocked Mac with Touch ID
  acts as you (the standard WebAuthn assumption).
- **The recovery code** bypasses the passkey — keep it offline.

## Running

```
# Host Mac (GUI session — needed for Keychain): daemon + listener
AIRLOCK_LAN=1 AIRLOCK_LAN_HOST=airlock.lan airlockd &
AIRLOCK_LAN=1 AIRLOCK_LAN_HOST=airlock.lan AIRLOCK_PUSH_SUBJECT=mailto:you@your-domain \
  airlock_cli bridge serve

# Other device: https://airlock.lan:8444/  → Touch ID → pin the tab
```

`AIRLOCK_LAN_HOST` must resolve to the host Mac on your LAN (router DNS or `/etc/hosts`).
`AIRLOCK_PUSH_SUBJECT` (a `mailto:` or `https:` contact) is required for web push
notifications; without it web push is disabled.

See also `docs/AGENT_USAGE.md` (how an agent uses secrets).

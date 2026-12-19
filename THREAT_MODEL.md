# Threat model

This document states what airlock defends against, what it does not, and where the
trust boundaries are. If a claim here does not match the code, the code is wrong or
this document is wrong — please report it (see `SECURITY.md`).

## The problem

AI coding agents increasingly run real commands against real infrastructure. The usual
way to give them credentials — a `.env` file or exported variables — means every
process the agent starts can read every secret, all the time, with no human in the loop.

airlock replaces "the agent holds the secret" with "the agent asks, a human approves
a specific command, and only that command's process receives the secret".

## What airlock is (and is not)

airlock is a **local, human-authorized credential broker**. It keeps secrets out of the
agent's default environment and releases them to an approved process after passkey
approval.

It is **not** a sandbox. Once a process has been approved and started, it holds the
secret in its environment and can do anything with it — including print it.

## Actors and trust boundaries

| Actor | Trusted? | Notes |
|-------|----------|-------|
| Human approver with the passkey | Yes | The security decision is theirs. |
| `airlockd` daemon | Yes | Holds the master key while running; decrypts Tier A secrets. |
| Approved child process | **Yes, for the secrets it was given** | It receives them as environment variables. |
| AI agent / unapproved processes (same user) | No | Can request, cannot obtain without approval. |
| Other local users | No | The socket checks the peer UID. |
| Root / the OS / the hardware | Yes (out of scope) | Root can read process memory and the keychain. |

## Approval flow and what the human sees

1. The agent runs `airlock run <alias> -- <command>`.
2. The daemon checks the caller's UID (`SO_PEERCRED` / `getpeereid`) and queues a request.
3. The approver sees the **request ID, alias and full command line**, and approves with a
   WebAuthn passkey (user verification required).
4. The daemon starts the command as a child process with the secrets injected as
   environment variables, then zeroizes its own copies.

Requests that are not approved time out after 10 minutes.

## Secret tiers

- **Tier A** — encrypted at rest (XChaCha20-Poly1305, key from Argon2id) under a master key
  stored in the system keychain. The daemon decrypts them after approval.
- **Tier C** — encrypted per secret with a key wrapped by the passkey's PRF extension.
  The daemon stores only ciphertext and **cannot decrypt Tier C on its own**: each use
  requires a passkey ceremony on the approver's device, and Tier C is **never covered by
  a session cache**.

## Session cache — read this

`airlock admin approve <id> --for 30m` caches approval for **the alias, the calling UID
and the exact command** you approved: the same argv, argument by argument. While the
window is open, that user can repeat that exact command without a new prompt. Any other
command, even with the same alias, goes back to the approval queue. Approvals for
export, import and `generate` never open a session.

Consequences:

- Keep windows short. The daemon rejects `--for` longer than 8 hours by default
  (before any passkey prompt); set `AIRLOCK_MAX_SESSION_SECS` on the daemon to lower
  or raise it, or `0` to disable sessions entirely.
- The binding is to the command line, not to what it runs. Approving
  `airlock run <alias> -- ./deploy.sh` caches that line; if the agent can edit
  `deploy.sh`, it can change what runs inside the window. The same applies to
  `sh -c` with a script that reads files or variables the agent controls.
- Never approve a window for a command that can print its environment
  (`env`, `printenv`, a shell), because every repeat of it is pre-approved.
- `airlock admin revoke [alias]` ends cached sessions immediately; `airlock admin status`
  lists them. Sessions live in daemon memory only and disappear on restart.
- Use Tier C for secrets where every use must be confirmed.

## What airlock protects against

| Threat | How |
|--------|-----|
| Secrets in plaintext files (`.env`, shell rc) | Encrypted vault; no plaintext on disk. |
| An agent silently reading credentials it was never meant to use | Needs a human passkey approval per request (or an open session window, see above). |
| Secrets in `ps` / argv | Values travel over the Unix socket and via the environment, never in argv. |
| Other local users | Socket access is checked against the peer UID. |
| Stolen disk / backup of the vault | Ciphertext only; the master key is in the keychain; Tier C needs the passkey. |
| Approving the wrong thing by accident | The full command line is shown at approval time. |

## What airlock does NOT protect against

| Threat | Why |
|--------|-----|
| An approved process leaking the secret | It has the value in its environment. It can print it, log it, send it anywhere, or pass it to children (environment is inherited). airlock does **not** redact output. |
| Approving a malicious command | The human decides. Read the command line before approving. |
| Anything during an open session window | See "Session cache". |
| Root, kernel or hardware compromise | Root can read process memory and the keychain. |
| Memory forensics while a command runs | The secret is in the child's memory for its lifetime. Zeroization covers airlock's own copies only. |
| A compromised approver device that is unlocked | Passkeys will work for whoever holds the unlocked device. |
| Environment-based code injection into the child (e.g. `LD_PRELOAD`, `DYLD_*`) by a same-user attacker | Set `AIRLOCK_ENV_CLEAR=1` to start children with a clean environment. It is off by default. |

## Operational guidance

- Prefer one alias per purpose, with the fewest secrets that purpose needs.
- Approve single requests by default; use `--for` only for short, supervised work.
- Use Tier C for high-value credentials (production, signing keys, payment APIs).
- Run `airlock admin revoke` when you step away.
- Set `AIRLOCK_ENV_CLEAR=1` for the daemon if the agent's environment is untrusted.

## Known gaps (planned work)

- A persistent, tamper-evident audit log (today the daemon logs requests via `tracing`).
- Optional output redaction for known secret values.

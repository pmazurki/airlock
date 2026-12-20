# AIRLOCK — How an Agent Uses Secrets (LAN approval)

A guide for an **agent running on the host Mac** (e.g. Claude Code, a script, cron) that
must perform an action requiring a secret without holding it in its own environment.
A human approves — Touch ID on another device via the persistent listener.

## Model (who does what)

```
agent on host          daemon on host            Your other device (you)
─────────────          ───────────────          ─────────────────
airlock run <alias> ─► queues request ──────► 🔔 notification + button
   (waits)             broadcasts event          ↓ tap → Touch ID
                       ◄── SalsaBox unseal ──  decryption in the browser
   process gets        injects the secret
   $ENV and starts     into the child process
```

- **The secret never enters the agent's own environment** — only the approved child process receives it. That process *can* read (and print) it, so read the command line before approving. See `THREAT_MODEL.md`.
- **Tier C (PRF)**: every use requires Touch ID (no cache — by design).
- **Tier A (master)**: the session can be cached (`--for 30m`), Touch ID once per window — the window covers only repeats of the exact command you approved.

## Prerequisites (must be running, otherwise `run` will hang)

1. **Daemon** on the host in LAN mode, started in a GUI session (Keychain access):
   `AIRLOCK_LAN=1 airlockd`
2. **Listener** (persistent bridge) on the host:
   `AIRLOCK_LAN=1 airlock_cli bridge serve`
   (set `AIRLOCK_PUSH_SUBJECT=mailto:you@your-domain` to enable web push notifications)
3. **Other device**: the page `https://airlock.lan:8444/` open and **logged in with a
   passkey** (Touch ID), notifications allowed. Pin the tab — it survives a browser restart.
   The hostname is configurable with `AIRLOCK_LAN_HOST` (default `airlock.lan`).

> Restarting the listener clears sessions → log in again (refresh the page).

## How the agent runs an action with a secret

```bash
AIRLOCK_LAN=1 airlock_cli run <alias> -- <command using $ENV>
```

The agent **waits** until the human taps the notification and does Touch ID. Then the
command runs with the injected variables and the agent receives its output.

### Examples

```bash
# BMC / server (Tier C) — interactive SSH without typing the password.
# Uses macOS's built-in `expect` (NOT sshpass) — the password never reaches argv.
AIRLOCK_LAN=1 airlock_cli run my-server -- expect -c '
  spawn ssh -o StrictHostKeyChecking=accept-new -p22 admin@192.0.2.10
  expect "assword:"; send "$env(SERVER_PASS)\r"; interact'

# Cloudflare (Tier A) — with a session cache:
AIRLOCK_LAN=1 airlock_cli run cloudflare -- sh -c 'curl -s -H "Authorization: Bearer $CF_API_TOKEN" \
  https://api.cloudflare.com/client/v4/zones'

# Check that the secret was injected (don't log the value for real!):
AIRLOCK_LAN=1 airlock_cli run my-server -- sh -c 'echo "len=${#SERVER_PASS}"'
```

## Hard rules for the agent

✅ **Do:**
- Use `airlock run <alias> -- …` for every secret (API key, password, token, key).
- Expect approval to take a moment (a human must tap + Touch ID).
- For interactive commands (an SSH shell), `run` passes the TTY through and works.

❌ **Don't:**
- Don't read `.env`, `airlock.db`, key files or the Keychain directly.
- Don't ask the human for a plaintext password / don't print secret values to logs.
- Don't try to bypass approval (e.g. dumping the database) — Tier C can't be decrypted without Touch ID anyway.
- Don't commit secrets or recovery codes.

## Adding a new secret (done by the human, not the agent)

Seal opens its own bridge on 8444 → stop the listener first:

```bash
pkill -f 'bridge serve'
AIRLOCK_LAN=1 airlock_cli admin seal-prf <alias> <ENV_KEY> --secret-type EnvVar
# Other device: open EXACTLY the link printed by seal-prf (https://…:8444/index.html#t=<code>)
#               → enter the value → Touch ID → SAVE the recovery code (a bookmark without #t= gets 403)
AIRLOCK_LAN=1 airlock_cli bridge serve &   # resume the listener
```

## Generating a key without ever knowing it (an agent may request this)

```bash
airlock admin generate release-signing --env SIGN_KEY_B64 --kind ssh-ed25519
# ⏳ #N → the user approves with Touch ID (push / listener) → stdout: ssh-ed25519 AAAA… release-signing
airlock admin pubkey release-signing     # the public part again
```

The value is created in the browser and sealed immediately (Tier C). The agent sees
only the public part; an existing alias is never overwritten.

## Troubleshooting

| Symptom | Cause / fix |
|------|------|
| `run` → `Error 408 approval timed out` | nobody tapped within 10 min — the listener isn't running, or the page on the other device is logged out/closed |
| the page doesn't open | `bridge serve` isn't running (nothing on :8444), or `AIRLOCK_LAN_HOST` doesn't resolve |
| passkey login 502 | the daemon is an old binary — restart `airlockd` (the new one, in a GUI session) |
| `User interaction is not allowed` | the daemon was started outside a GUI session — start it from the Mac's screen / Screen Sharing |
| login doesn't work after a listener restart | sessions were cleared — refresh the page, Touch ID again |

## Security (summary)

- The daemon listens only on a Unix socket; the network reaches it solely through the bridge (LAN IP, TLS, key mode `600`).
- `/events` reveals only `request_id` + alias, **never values**; access is gated by passkey (12 h session).
- The unseal returns to the daemon in a SalsaBox (X25519+XSalsa20), not to the browser — exfiltration is impossible without Touch ID.
- Root on the host is out of scope (it can read memory/Keychain). Tier C protects against disk theft, not against live root.
- **The secret is passed as `$ENV` of the daemon's child, not of the agent's process** — the
  agent doesn't have it in its own environment. ⚠️ But the daemon and the agent run under
  the **same uid**: during the child process's lifetime `ps -E` / `ps eww <pid>` reveals its
  env to that same user. For short commands the window is milliseconds; for long-lived ones
  (e.g. an interactive `expect` SSH session) it stays open. Conclusion: this does **not**
  protect against a same-user attacker on a live machine (like root above). Argv is clean —
  so read the password from `$env(...)` (expect) and **never pass it in argv** (argv is
  always visible in `ps`).
- **Approval timeout: 600 s.** Without a tap on the listener `run` returns `Error 408`
  ("approval timed out") instead of hanging forever — safe for cron/autonomous agents.

# Security policy

airlock handles credentials, so security reports are the most valuable contribution
you can make.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on this repository.

Include what you found, how to reproduce it, and the impact you expect. You will get an
acknowledgement within 7 days. Fixes for confirmed issues are released as soon as
practical, and reporters are credited unless they prefer otherwise.

## Scope

In scope: anything that lets a secret reach a process or person without the approval
described in `THREAT_MODEL.md`, weaknesses in the cryptography or key handling,
authentication bypasses in the WebAuthn flow, and local privilege issues around the
daemon socket.

Out of scope: the limitations listed under "What airlock does NOT protect against" in
`THREAT_MODEL.md` (they are documented design boundaries, though ideas to narrow them
are welcome as regular issues).

## Supported versions

Only the latest release receives security fixes while the project is pre-1.0.

# Using airlock with Codex (or any coding agent)

The goal: the agent can run commands that need credentials, but it never has them in its
own environment, and every use is approved by you.

## 1. Store the credential once

```bash
airlock admin seal cloudflare EnvVar CF_API_TOKEN
```

## 2. Tell the agent how to use it

Add this to the `AGENTS.md` in your repository:

```markdown
## Credentials

- Never read `.env` files or ask for credentials in plaintext.
- Commands that need credentials must be run through airlock:
  `airlock run <alias> -- <command>`
- Available aliases: `cloudflare` (CF_API_TOKEN).
- The command waits until a human approves it. Do not retry in a loop.
- Never print, echo or log environment variables inside an airlock command.
```

## 3. What happens

```text
agent:     airlock run cloudflare -- cli5 dns -z example.com list
airlock:   ⏳ request #42 waiting for approval
you:       see "#42 cloudflare: cli5 dns -z example.com list" → approve with Touch ID
airlock:   starts cli5 with CF_API_TOKEN in its environment only
```

## Keep in mind

- Approve single requests by default. `--for 30m` pre-approves repeats of **exactly the
  command you saw** for 30 minutes; any other command asks again. If that command runs a
  script the agent can edit, the agent controls what runs — see `THREAT_MODEL.md`.
- An approved command can print its own environment. Read the command line before you approve.
- Run `airlock admin revoke` when you are done.

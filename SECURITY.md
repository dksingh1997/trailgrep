# Security policy

Trailgrep holds security logs and the credentials that read them, so a flaw here matters.
Thank you for telling us about one privately.

## Reporting a vulnerability

- Do not open a public issue or pull request for a suspected vulnerability.
- Use the repository's private vulnerability report ("Report a vulnerability" under the
  Security tab), or write to the security contact listed on the project website.
- Include what you did, what happened, what you expected, the version or commit, and a
  proof of concept if you have one. Remove real log data and secrets from what you send.

We aim to acknowledge a report within three working days, to give a first assessment
within ten, and to agree a disclosure date with you. We credit reporters who want credit.

## Scope

In scope: the server and API, authentication and access control (roles, data scopes,
masked fields, API keys, sessions), the query language and its compilation, ingest and
parsers, detection rules and alert delivery, the web app, the CLI, the SDK, the MCP
server, and the deployment files in `deploy/`.

Out of scope: findings that need an administrator's credentials to begin with, missing
hardening on a deployment that ignores the
[production checklist](docs/site/operations/production-checklist.md), and vulnerabilities
in Quickwit itself (report those to its project; tell us too if Trailgrep makes them
reachable).

## What to know before you deploy

- The built-in search engine keeps the index as files in a folder or a bucket. Whoever
  can read them reads every event: give that folder or bucket to the Trailgrep server
  alone.
- If you run Quickwit as the engine: it has no authentication. Keep it on the loopback
  address or a private network; only the Trailgrep server should reach it.
- Set `TRAILGREP_SECRET_KEY`. It encrypts stored secrets (alert destinations, collector
  credentials, MFA secrets). If it is lost, those secrets cannot be read.
- Turn on TLS or put a TLS proxy in front before exposing the server beyond one machine.
- The [security model](docs/site/overview/security-model.md) describes what each role can
  see and the limits of masking.

## Supported versions

Until the first tagged release, only the `main` branch receives fixes.

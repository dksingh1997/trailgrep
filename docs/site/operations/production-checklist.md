---
title: Production checklist
description: Go through what to set up and verify before a Trailgrep server holds a company's logs, from TLS and secrets to limits, metrics, alerts about the server itself and backups.
order: 3
---

# Production checklist

A first install runs on one machine with defaults and no TLS. That is right for a
trial and wrong for a company. This page lists what to set up before people rely on
the server, in the order to do it, with a way to verify each item. The
[security hardening checklist](security-hardening.md) goes deeper on access and data;
this page is about running the server.

## The shortest example

Ask the server to check its settings without starting:

```bash
python3 -m trailgrep.server check
```

Real output of the server code for a server behind a TLS proxy, with a metrics token
and a lower limit for callers without a credential. The lines of settings left at
their default are omitted here:

```text
The settings are valid.
  data_dir = /var/lib/trailgrep (TRAILGREP_DATA_DIR)
  metrics_token = (set) (TRAILGREP_METRICS_TOKEN)
  public_url = https://trailgrep.example.com (TRAILGREP_PUBLIC_URL)
  rate_limit = api=1200,anonymous=60,ingest=6000 (TRAILGREP_RATE_LIMIT)
  trust_proxy = True (TRAILGREP_TRUST_PROXY)
```

Each line names where the value came from. A wrong value stops the check, and the
start, with every problem listed:

```text
Trailgrep cannot start. 2 settings need fixing:
  - public_url (TRAILGREP_PUBLIC_URL) must be an http:// or https:// URL, not 'trailgrep.example.com'
  - metrics_token (TRAILGREP_METRICS_TOKEN) is too short; use at least 16 characters, for example the output of: python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

## 1. Settings and secrets

| Do | Verify | Detail |
|---|---|---|
| Set `TRAILGREP_DATA_DIR` to an absolute folder on a disk with room, readable by the service account only | The check above prints it with its source | [Server configuration](configuration.md) |
| Set `TRAILGREP_SECRET_KEY` from a secret store, 32 random characters or more | `store.secret_key_set` is `true` in `GET /v1/status` | [Secrets](../admin/secrets.md) |
| Keep a copy of the secret key apart from the backups | Someone other than you can find it | [Backup and restore](backup-and-restore.md) |
| Create named administrators, then revoke the bootstrap key and remove `TRAILGREP_ADMIN_API_KEY` | The key is gone from the list of API keys after a restart | [API keys](../admin/api-keys.md) |
| Keep the search engine reachable from the server only | From another machine, the engine's port does not answer | [Security model](../overview/security-model.md) |

## 2. HTTPS

| Do | Verify | Detail |
|---|---|---|
| Serve HTTPS: the server's own TLS (`TRAILGREP_TLS_CERT`, `TRAILGREP_TLS_KEY`) or a reverse proxy | `GET /healthz` over `https://` answers 200 from another machine | [TLS and reverse proxies](tls.md) |
| Set `TRAILGREP_PUBLIC_URL` to the `https://` address people use | The session cookie is marked `Secure`, and answers carry `Strict-Transport-Security` | [TLS and reverse proxies](tls.md) |
| Behind a proxy, set `TRAILGREP_TRUST_PROXY=true`; without one, leave it off | An audit event of your own sign-in shows your address, not the proxy's | [Server configuration](configuration.md) |
| Note the certificate's expiry in a calendar or a monitor | The server does not renew it and needs a restart to read a new one | [TLS and reverse proxies](tls.md) |

## 3. Limits

| Do | Verify | Detail |
|---|---|---|
| Review `TRAILGREP_RATE_LIMIT`. Lower `anonymous` on a server that faces the internet; raise `ingest` for a busy push sender | Answers carry `X-RateLimit-Limit` with your number | [Request limits](request-limits.md) |
| Let the proxy pass bodies of 200 MB if you upload large lookup tables | A large upload is not refused by the proxy | [Request limits](request-limits.md) |
| Have automation send an `Idempotency-Key` with every create | A repeated create answers with `Idempotent-Replayed: true` | [Request limits](request-limits.md) |
| Give each integration its own API key with the smallest role | The audit log names each caller, and each has its own rate limit | [API keys](../admin/api-keys.md) |
| Run one server process on the data directory. Rate limits and idempotency keys are kept in the memory of each process | `processes.count` is 1 in `GET /v1/health`, and `processes.note` is `null` | [Running more than one process](running-more-than-one.md) |

## 4. Watching the server

| Do | Verify | Detail |
|---|---|---|
| Set `TRAILGREP_METRICS_TOKEN` and scrape `GET /metrics` | The scrape succeeds with the token and is refused without it | [Metrics](metrics.md) |
| Alert in your monitoring system on a failed scrape and on `trailgrep_engine_up == 0` | Stop the engine on a test server and see the alert | [Metrics](metrics.md) |
| Poll `GET /healthz` from outside the machine | The monitor notices a stopped server | [Health and self-monitoring](health.md) |
| Configure at least one alert destination that a person reads | The destination's test delivery arrives | [Alert destinations](../detections/sinks.md) |
| Know the four `system.platform` alerts | They are listed in the health answer under `platform` | [Health and self-monitoring](health.md) |
| Set `TRAILGREP_LOG_FORMAT=json` if a log pipeline reads the server's output, and leave `TRAILGREP_LOG_QUERIES` off | A log line is one JSON object, and no line has a `query` key | [Logs](logs.md) |
| Keep the audit index for as long as your policy requires | The retention of `_audit` is what you expect | [Retention and deletion](retention-and-deletion.md) |

## 5. Backups

| Do | Verify | Detail |
|---|---|---|
| Run `trailgrep backup <file>` every night, on the machine that holds the data directory | The file's time is last night's | [Backup and restore](backup-and-restore.md) |
| Copy the file to another machine or a bucket, and keep several days | The copy exists where the server's disk cannot take it down | [Backup and restore](backup-and-restore.md) |
| Check the copy with `trailgrep restore <file> --check` | It prints that the backup is complete | [Backup and restore](backup-and-restore.md) |
| Restore once into an empty folder and start a test server on it | The test server knows your users and rules | [Backup and restore](backup-and-restore.md) |
| Protect what the backup does not hold: the secret key, lookup table files, collected objects and the index | Each has an owner and a copy | [Backup and restore](backup-and-restore.md) |

## 6. Before each change

| Do | Verify | Detail |
|---|---|---|
| Back up before an upgrade | The file is from today | [Upgrading](upgrading.md) |
| Write down `version` and `store.schema_version` | They are in `GET /v1/status` | [Upgrading](upgrading.md) |
| Plan for the outage of a restart | Senders that push events retry or buffer | [Upgrading](upgrading.md) |
| Size the disk and the engine for the volume you expect | Free space stays above the warning levels | [Capacity planning](capacity-planning.md) |

## What the deployment files give you

The files under `deploy/` in the repository set up part of this list. They were
checked by tests and not run on a real host.

| Files | Cover |
|---|---|
| `deploy/docker` | A Compose stack with the optional settings in its env example, and an override file for the server's own TLS |
| `deploy/systemd` | Hardened units, an env example named `trailgrep.env.example` with every setting above, and a timer that runs `trailgrep backup` every night |
| `deploy/helm/trailgrep` | A chart whose README shows how to pass the public URL, the proxy setting and the metrics token |

## Limits

- This list is about one server process. Trailgrep does not run as several processes
  behind a load balancer. Rate limits, idempotency keys, the health history and the
  metrics are kept in the memory of each process, so with two processes a caller is
  allowed each limit twice and a repeated create is recognised only by the process
  that answered the first one. A second process started on the same data directory
  does not repeat the background work: it waits as a standby, and `GET /v1/health`
  says in `processes.note` what is no longer shared. See
  [Running more than one process](running-more-than-one.md).
- Nothing on this list is checked for you by the server, apart from the settings
  check. There is no built-in audit of a deployment.
- The procedures were exercised in the project's tests, without a network and without
  a real proxy, certificate authority, monitoring system or scheduler. Try each item
  on a test server before you depend on it.
- No independent security review has been done; see
  [Security model](../overview/security-model.md).

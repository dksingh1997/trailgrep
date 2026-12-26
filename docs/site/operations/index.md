---
title: Operations
description: Find the page for each task of running Trailgrep, from TLS, limits and metrics to health, cost, retention, capacity, backup, upgrades and hardening.
order: 1
---

# Operations

This section is for the person who runs Trailgrep after it is installed. It covers what
to watch, what to plan for and what to do when something breaks. Installing is covered
in [Getting started](../getting-started/index.md), and users, roles and keys in
[Administration](../admin/index.md).

## The shortest example

One call says whether the deployment is healthy and, if not, what to do:

```bash
curl http://127.0.0.1:8280/v1/health -H "Authorization: Bearer $API_KEY"
```

```json
{
  "status": "degraded",
  "level": "warn",
  "summary": "Data from 1 source is arriving 2 hours 11 minutes late",
  "fix": "Data from \"Okta system log\" is indexed about 2 hours 11 minutes after it becomes available. Up to 15 minutes is normal for this source. Open the connection to see why it is behind."
}
```

This is part of a real answer from the server code, for a connection that was two
hours behind its vendor. A backfill of old events does not cause it: old events that
arrive on time are not late. See [Health and self-monitoring](health.md).

## Pages

| Page | Read it to |
|---|---|
| [Production checklist](production-checklist.md) | Go through what to set up before the server holds a company's logs |
| [Server configuration](configuration.md) | Set the server's settings and secrets, and read what it says when one is wrong |
| [Search engines](search-engines.md) | Choose the search engine: Trailgrep's built-in engine (`chunk`) by default, or Quickwit. Know the contract a provider follows, and see what is still tuned to Quickwit |
| [The chunk engine](chunk-engine.md) | Use the built-in engine, the default, that keeps the index near a tenth of the raw logs: what it writes, how to tune and move to it, and what it cannot do yet |
| [Run on several machines](several-machines.md) | Add search nodes that read for the server and ingest nodes that write one index together, and know what happens when a node stops |
| [Plugins](plugins.md) | Add your own source type, alert destination, API pull, object store, transform step or search engine without changing Trailgrep's code |
| [TLS and reverse proxies](tls.md) | Serve HTTPS, with the server's own TLS or a proxy in front |
| [Running more than one process](running-more-than-one.md) | Know what a second server process on one data directory does, where that is safe, and how several deployments share one engine |
| [Health and self-monitoring](health.md) | Know what the six health checks measure, which faults raise an alert by themselves, and wire both into your own monitoring |
| [Metrics](metrics.md) | Scrape counters and timings in the Prometheus text format |
| [Logs](logs.md) | Choose text or JSON log lines, and know what is never written to the log |
| [Request limits](request-limits.md) | Set rate limits, know the size limits, repeat a create safely and trace a request |
| [OpenAPI document](openapi.md) | Fetch the machine-readable description of the API |
| [Usage and cost](usage-and-cost.md) | See what is metered, what it costs, and which numbers are measured and which are assumed |
| [Retention and deletion](retention-and-deletion.md) | Set how long each index keeps events, and know what can and cannot be deleted |
| [Capacity planning](capacity-planning.md) | Turn gigabytes per day into CPU and storage, from measured figures |
| [Backup and restore](backup-and-restore.md) | Know which files hold state, and what a restore brings back |
| [Upgrading](upgrading.md) | Move to a new version and check the result |
| [Move to another search engine](move-engines.md) | Copy every index to another engine with one command, check the copy, switch over, and go back |
| [Security hardening checklist](security-hardening.md) | Go through the settings to check before production |
| [Threat model](threat-model.md) | See what is worth attacking, the threats considered at each boundary, the control in the code for each, and what is not covered |

## A weekly routine

1. Open the health page or call `GET /v1/health`. Anything other than `ok` comes with
   a `fix`.
2. Look at [source health](../ingestion/source-health.md) for sources that went quiet.
3. Look at [rule health](../detections/rule-health.md) for rules that fail or never
   fired.
4. Check this month's usage against your plan with `GET /v1/usage/estimate`.
5. Check that the last backup of the data directory exists and is recent:
   `trailgrep restore <file> --check` verifies it without writing anything.

## Limits

- Trailgrep raises an alert for four faults of its own: an unreachable engine, a stalled
  scheduler, a nearly full disk and a failing audit writer. Other health changes send
  nothing, and a server that is down cannot send anything. Poll the health API from
  your monitoring system as well; see [Health and self-monitoring](health.md).
- The procedures in this section were exercised against the server code in tests and
  with scratch files, not against a long-running production deployment. Each page says
  what was run.

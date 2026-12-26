---
title: SIEM augmentation and cost offload
description: Keep your SIEM, index the high-volume logs with Trailgrep where they already sit, run detections on them there, and send only the alerts back so analysts keep one queue.
order: 40
summary: Keep the SIEM, index the high-volume logs here, and send it alerts instead of logs.
persona: SIEM owner
---

# SIEM augmentation and cost offload

## Who it is for

SIEM owners and security engineering leads whose SIEM is priced by the volume it
ingests, and who have stopped sending it some logs because of that price.

## The problem

A SIEM licensed by ingest volume forces a choice that has nothing to do with security.
The largest logs, such as flow logs, DNS queries, cloud data events, WAF logs and
Kubernetes audit logs, are the first to be sampled, filtered or left out. They are also
the logs an investigation needs when something has gone wrong. The SIEM still does
things you do not want to rebuild: correlation content, case handling, reports that
auditors already accept, and analysts who know it. Augmentation leaves the SIEM where it
is. The large logs are indexed and matched by rules somewhere else, and the alerts flow
back into the queue the analysts already watch.

## Before you start

The queries run on the demo data, so you can repeat them. Load it on an install that has
no data yet:

```bash
trailgrep demo
```

In the demo, the index `demo-network` plays the part of the logs that are too large for
the SIEM: VPC Flow Logs and Zeek DNS logs, 104,026 of the 200,079 events.

> **Note** The results on this page come from the demo at its default size (about 200,000
> events over 14 days), loaded on 24 December 2026 into the stand-in search engine the
> tests use, with the clock set to 14:00 UTC on 20 December 2026. They were not produced
> by a real Quickwit node. Counts of ordinary activity can differ from load to load.

### Run it yourself

With the demo loaded, these three show the large logs this page is about.

| Open | Where in the web app | Shows |
|---|---|---|
| Saved query `Demo: rejected inbound connections by port` | **Library**, **Saved queries** | The 5,917 rejected flows of step 3 by destination port: eight ports, with 702 to 756 flows each |
| Dashboard `Network flows`, panels **Rejected flows** and **Rejected, by destination port** | **Dashboards**. Set **IP address** to follow one address | The same 5,917 flows as one number, and the eight ports with the number of source addresses for each |
| Dashboard `Ingest and usage`, panel **Ingested by index** | **Dashboards** | What each index ingested, which is the check of step 7 |

Through the API the same things are `GET /v1/dashboards` and
`GET /v1/saved-queries?q=Demo`. The names are the ones the demo stores. The web app was
not opened for this page. The two `Network flows` panels were run in the test process.
`Ingest and usage` reads the built-in `_usage` index, which the test process does not
have.

## Steps

### 1. Decide what moves and what stays

Ask three questions for each log source.

| Question | Moves to Trailgrep | Stays in the SIEM |
|---|---|---|
| Is it high in volume and already written to object storage? | Yes | No |
| Do the SIEM's built-in correlations or reports depend on it? | No | Yes |
| Is it searched mostly during investigations, by value? | Yes | No |

Typical results: flow logs, DNS logs, cloud data events, WAF logs and Kubernetes audit
logs move. Endpoint alerts, email security events and anything that feeds a signed
report stay. Cloud management events can go either way.

### 2. Index the logs where they already are

The logs do not move. Add the bucket as a storage account and add an index rule for each
prefix; [Ingestion](../ingestion/index.md) has the steps. Then check that each source
arrives. All queries on this page use the last 14 days, the period the demo covers.

```query
_index=demo-network | stats count() as events by _type
```

```text
_type        events
aws:vpcflow  59863
zeek:dns     44163
```

Each index has a profile, which decides how much of an event is indexed for search and
how large the index is. [Index profiles](../ingestion/index-profiles.md) explains the
four profiles. The list price in "What it costs" is the same for all four.

### 3. Ask what you could not afford to ask

What was allowed and what was refused:

```query
_type=aws:vpcflow | stats count() as records, sum(bytes) as bytes by action
```

```text
action  records  bytes
ACCEPT  53322    1084207077
REJECT  5917     519420
```

Which outside addresses are probing, by the number of ports they tried:

```query
_type=aws:vpcflow action=REJECT | stats count() as records, dc(dstport) as ports by srcaddr | sort -records | head 5
```

```text
srcaddr        records  ports
203.0.113.146  39       8
203.0.113.80   37       8
203.0.113.53   35       8
203.0.113.229  34       8
203.0.113.36   34       8
```

Which clients resolve the most distinct names:

```query
_type=zeek:dns | stats count() as lookups, dc(query) as names by id.orig_h | sort -names | head 5
```

```text
id.orig_h   lookups  names
10.20.3.27  1107     318
10.20.0.15  2946     72
10.20.0.12  2940     70
10.20.0.11  2892     66
10.20.1.25  840      60
```

The first row is the start of a hunt: one client asks for four times as many distinct
names as any other. [Threat hunting](threat-hunting.md) follows it.

One group-by query like these was timed on a running server on a laptop, over far
fewer events than this page is about: see the row `group-by-http` under "Measured
figures" on the [use cases](index.md) page.

### 4. Run detections on these logs here

Rules that need the large logs run where the logs are. The `network` pack has 66 rules
for flow and DNS logs. Install it in staging, so that it records detections and sends
nothing:

```bash
trailgrep packs install network --status staging
```

Five rules that read flow and DNS logs raised an alert in the demo. Four are in the
`network` pack; `aws.vpc.mining-pool-port-connection` is in the `aws` pack.

| Rule | Alert in the demo |
|---|---|
| `network.flow.outbound-uncommon-port` | 10.0.1.11 connected to 203.0.113.141 on uncommon port 4444 |
| `aws.vpc.mining-pool-port-connection` | 10.0.1.11 keeps a connection to 203.0.113.141:4444 |
| `network.dns.long-label-queries` | 10.20.3.27 sent 33 long-label queries under cdn-telemetry.example |
| `network.dns.unique-subdomain-volume` | 10.20.3.27 queried 76 unique names under cdn-telemetry.example |
| `network.dns.txt-or-null-query-volume` | 10.20.3.27 sent 33 TXT or NULL queries for cdn-telemetry.example |

Promote a rule to `active` when its count in staging is one you can live with.
[Detection engineering](detection-engineering.md) describes that loop.

> **Note** The install command was run for the `okta` pack on an empty data directory and
> answered `Installed the pack okta: 66 rules created as staging, 0 updated, 0 unchanged.`
> It was not run for the `network` pack.

### 5. Send the SIEM alerts, not logs

A sink delivers alerts to another system. For Splunk, the `splunk_hec` sink posts each
alert as one event to the HTTP Event Collector:

```yaml
name: siem-alerts
type: splunk_hec
config:
  url: https://splunk.example.com:8088
  token: 00000000-0000-0000-0000-000000000000
  index: security_alerts
min_severity: high
```

A rule that names no sink is offered to every sink, and each sink keeps what passes its
own filters. This sink takes alerts of severity `high` and `critical` from every rule.
For other SIEMs, the `syslog` sink sends RFC 5424 messages in CEF or JSON, and the
`webhook` sink posts JSON, signed if you set a secret, to any HTTPS endpoint.
[Sinks](../detections/sinks.md) lists all 14 types and their options. Send one test
alert before you rely on it. The command takes the id that the list shows:

```bash
trailgrep sinks list
trailgrep sinks test SINK_ID
```

Each week, count what you delivered. This is the load you added to the analysts' queue:

```query
_index=_detections severity=(high critical) not suppressed=true | stats count() as detections by rule_id | sort -detections
```

> **Note** The sink configuration follows the sink's page. The two commands and the
> query on `_detections` were not run for this page: the test process has no sink
> destination and no built-in indexes. The query was parsed.

### 6. Give analysts the pivot

An alert in the SIEM says that `10.0.1.11` keeps a connection to `203.0.113.141` on port
4444. The analyst needs the logs that are not in the SIEM. First the flow records:

```query
_type=aws:vpcflow dstaddr=203.0.113.141 dstport=4444 | stats sum(bytes) as bytes, count() as records by srcaddr
```

```text
srcaddr    bytes    records
10.0.1.11  1726596  12
```

Then the outside address as a bare word, which finds it in any field of any source:

```query
203.0.113.141 | stats count() as events, earliest() as first_seen, latest() as last_seen by _type
```

```text
_type            events  first_seen            last_seen
aws:vpcflow      64      2026-12-06T22:07:00Z  2026-12-20T01:18:00Z
github:audit     28      2026-12-14T09:00:00Z  2026-12-14T09:12:01Z
k8s:audit        3       2026-12-14T18:30:00Z  2026-12-14T18:32:50Z
osquery:results  1       2026-12-14T18:33:52Z  2026-12-14T18:33:52Z
```

The address from a flow-log alert also appears in the GitHub audit log, the Kubernetes
audit log and the endpoint logs, all within ten hours. The flow-log row spans the two
weeks because the demo's ordinary traffic also uses addresses in this range. That is
the reason to keep the large logs next to the audit logs and not in a separate archive.
Put the second query into the runbook of every alert that carries an address.
[Incident response](incident-response.md) has the steps that follow.

### 7. Check what you index

`GET /v1/usage/summary?by=index` adds up what each index ingested, and
`GET /v1/usage/quote` prices a volume before you send it.
[The usage index](../system-indexes/usage.md) describes both. Compare the volume per
index with what you removed from the SIEM. If it is far higher, an index rule's prefix
is wider than you meant.

## What you get

- The large logs, searchable by value and by aggregate, for as long as you keep them in
  your bucket.
- Detections on those logs, with shipped rules, running where the logs are.
- One alert queue: the SIEM receives alerts with their sample events, not raw logs.
- A pivot from a SIEM alert into flow, DNS and audit logs with one query.

## What it costs

Take 500 GB a day of flow, DNS and cloud data-event logs that you no longer send to the
SIEM, kept for 90 days.

- **Self-hosted**, the only way to run Trailgrep today: the software is free. You pay for
  one node (8 vCPU and 32 GB at this volume, by the table in
  [Sizing](../getting-started/sizing.md)) and for object storage. The index was 35.6%
  of the raw size on `lean` and 27.8% on `compact`, on the one public CloudTrail data
  set that was measured. That makes about 16,000 GB or 12,500 GB of index for 90 days.
  Flow and DNS logs were not measured.
- **Hosted list price**, for a service that does not exist yet: 500 GB a day, with the
  index in your own bucket, is $1,540.83 a month and $18,489.96 a year on the Startup
  plan. That is the base fee of $20 a month plus $0.10 per GB ingested, whatever the
  profile of the index.

The figures come from `GET /v1/usage/quote?gb_per_day=500`, which answers for your own
numbers. The list price is a proposal; see
[Usage and cost](../operations/usage-and-cost.md). What you save is what your SIEM
charges for 500 GB a day, less this. This page cannot know the first number.

## Limits

- **Not measured at this volume.** No benchmark has run Trailgrep at 500 GB a day. The
  sizing table is computed from an ingest measurement on one public data set, and
  search latency on a real engine has not been measured. See
  [Limits and status](../overview/limits.md).
- **Two consoles.** Analysts triage in the SIEM and investigate in Trailgrep. There is no
  app that runs Trailgrep searches from inside a SIEM.
- **Correlation across the two.** A SIEM correlation that needs the raw events cannot
  see them. It can only use the alerts Trailgrep sends. Write the Trailgrep rule so that its
  alert carries the fields the correlation needs.
- **Sinks were tested against documented request formats**, not against a live Splunk,
  syslog receiver or other service.
- **Reports in the SIEM** no longer include the logs you moved. If an auditor's report
  depends on them, see
  [Cloud audit and compliance evidence](compliance-and-audit.md).
- **Identity and asset context.** What your SIEM knows about hosts and people is not
  available to Trailgrep rules unless you export it as a lookup table.
- **Moving a whole source out of Splunk** is a migration, not augmentation.
  [Splunk offload](splunk-offload.md) walks through one.

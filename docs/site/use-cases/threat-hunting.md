---
title: Threat hunting
description: Test a hypothesis against DNS, endpoint and flow logs by stacking, looking for rare and first-seen values, and pivoting from an address to a host, then check that a rule would have caught it.
order: 30
summary: Start from a hypothesis, find the rare and the first-seen, and end with a rule that would have caught it.
persona: Threat hunter
---

# Threat hunting

## Who it is for

Threat hunters and senior analysts. In a small team it is whoever has two free hours and
a suspicion.

## The problem

A hunt starts without an alert. You have a hypothesis about how an attacker would behave
in your environment, and you look for evidence that it happened. The useful questions
are about what is unusual: a client that asks for far more names than its neighbors, a
program that has never run before, a domain only one machine talks to. Answering them
means grouping and counting over every event of a kind, many times, changing the
question each time. A hunt dies when each iteration is slow, or when the logs it needs
were too large to keep.

## Before you start

The steps run on the demo data, so you can repeat every one of them. Load it on an
install that has no data yet:

```bash
trailgrep demo
```

Then run each query on the search page, or with `trailgrep query "<query>" --start -14d`.
[Demo data](../getting-started/demo-data.md) describes what the demo holds.

> **Note** The results on this page come from the demo at its default size (about 200,000
> events over 14 days), loaded on 24 December 2026 into the stand-in search engine the
> tests use, with the clock set to 14:00 UTC on 20 December 2026. They were not produced
> by a real Quickwit node. The findings have the same shape in every load. Their dates
> depend on when you load the demo, and counts of ordinary activity can differ.

### Run it yourself

With the demo loaded, these two show the DNS data this hunt works on.

| Open | Where in the web app | Shows |
|---|---|---|
| Dashboard `DNS activity`, panels **Longest names** and **Query types** | **Dashboards**. Set **Client address** to `10.20.3.27` to see one client | The long names of step 2 and the record types of step 3 |
| Saved query `Demo: DNS lookups that did not resolve` | **Library**, **Saved queries** | Failed lookups for each of 43 clients. The client this hunt finds has 31 of them and does not stand out, which is why step 1 stacks by distinct names instead |

Through the API the same things are `GET /v1/dashboards` and
`GET /v1/saved-queries?q=Demo`. The names are the ones the demo stores. The web app was
not opened for this page.

## Steps

The hypothesis: a compromised workstation that cannot reach the internet directly talks
to its controller through DNS, because DNS is allowed out when nothing else is. That
traffic has a shape: many distinct names, long first labels and unusual record types,
all under one domain that nobody else uses. The queries use the last 14 days unless a
step says otherwise.

### 1. Stack the clients by distinct names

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

The busiest clients make about 2,900 lookups for about 70 names: the same names again
and again. One client makes a third as many lookups for more than four times as many
names. That is a lead, not a finding. A browser with many tabs can look like this.

### 2. Look for long names

Names that people type are short. Encoded data is long.

```query
_type=zeek:dns | eval name_length=len(query) | where name_length >= 50 | stats count() as lookups, dc(query) as names, max(name_length) as longest by id.orig_h
```

```text
id.orig_h   lookups  names  longest
10.20.3.27  260      260    76
```

One client in the whole network, the same one. Every one of its 260 long names was
asked for exactly once, which is what data looks like and what a cache-friendly
hostname does not.

### 3. Check the record types

```query
_type=zeek:dns id.orig_h=10.20.3.27 | stats count() as lookups, dc(query) as names by qtype_name
```

```text
qtype_name  lookups  names
A           742      161
AAAA        170      34
HTTPS       35       17
TXT         160      157
```

Compare with everyone:

```query
_type=zeek:dns | stats count() as lookups, dc(id.orig_h) as hosts by qtype_name | sort lookups
```

```text
qtype_name  lookups  hosts
TXT         412      42
HTTPS       2175     43
AAAA        9671     43
A           31905    43
```

TXT lookups are rare: 412 in two weeks across 42 hosts. This one client made 160 of
them. TXT records carry free text, which makes them the usual return channel of a DNS
tunnel.

### 4. Find the domain

Take the first label and the last two labels of each long name, the way the shipped
rule does:

```query
_type=zeek:dns id.orig_h=10.20.3.27 | eval label = mvindex(split(query, "."), 0) | where len(label) >= 40 | eval domain = lower(extract(query, /([^.]+\.[^.]+)$/)) | stats count() as lookups, dc(query) as names, earliest() as first_seen, latest() as last_seen by domain
```

```text
domain                 lookups  names  first_seen            last_seen
cdn-telemetry.example  260      260    2026-12-18T06:00:45Z  2026-12-18T06:25:41.26Z
```

One domain, 260 unique names, 25 minutes.

### 5. Check that nobody else uses the domain

The normalized DNS fields work for every DNS source type, not only Zeek.

```query
ecs.event.action=dns.query ecs.dns.question.name=*.cdn-telemetry.example | stats count() as lookups, dc(ecs.dns.question.name) as names by ecs.source.ip
```

```text
ecs.source.ip  lookups  names
10.20.3.27     260      260
```

The same test from the other side: list the domains that only one client resolves.

```query
_type=zeek:dns | eval domain = lower(extract(query, /([^.]+\.[^.]+)$/)) | stats count() as lookups, dc(id.orig_h) as clients by domain | where clients == 1 | sort -lookups | head 5
```

```text
domain                 lookups  clients
cdn-telemetry.example  260      1
```

Every other domain in the two weeks was resolved by at least two clients. The hypothesis
holds for one machine.

### 6. Go from the address to the host

DNS logs know an address. Find it in the other sources:

```query
10.20.3.27 | stats count() as events by _type
```

```text
_type            events
osquery:results  37
zeek:dns         1107
```

```query
_type=osquery:results 10.20.3.27 | stats count() as events by hostIdentifier, name
```

```text
hostIdentifier               name                                    events
ws-lmurphy.corp.example.com  pack_incident-response_listening_ports  4
ws-lmurphy.corp.example.com  pack_incident-response_socket_events    33
```

The endpoint logs name the host: a workstation.

### 7. See what ran on the host

```query
_type=osquery:results hostIdentifier=ws-lmurphy.corp.example.com columns.path=/tmp/* | table _time, name, columns.path, columns.cmdline, columns.uid
```

```text
_time                 name                                   columns.path            columns.cmdline                                  columns.uid
2026-12-18T06:00:00Z  pack_incident-response_process_events  /tmp/.cache-x11/dnsupd  /tmp/.cache-x11/dnsupd -d cdn-telemetry.example  1000
```

A program started from a hidden directory under `/tmp`, with the domain on its command
line, 45 seconds before the first long lookup. The hunt has found what it was looking
for.

### 8. Sweep for what has never run before

One finding suggests a second question: what else is new? "New" needs a baseline. Bind
the process paths seen in the seven days before the range, then keep the paths in the
range that are not in that set. Run this one with a range of the last 7 days.

```query
let seen = {{ earliest=@start-7d latest=@start _type=osquery:results name=pack_incident-response_process_events | stats count() by columns.path | fields columns.path }}; _type=osquery:results name=pack_incident-response_process_events not columns.path in $seen | stats count() as starts by hostIdentifier, columns.path, columns.cmdline
```

```text
hostIdentifier               columns.path            columns.cmdline                                  starts
ip-10-0-1-11.ec2.internal    /tmp/.kube-cache/agent  /tmp/.kube-cache/agent --quiet                   1
ws-lmurphy.corp.example.com  /tmp/.cache-x11/dnsupd  /tmp/.cache-x11/dnsupd -d cdn-telemetry.example  1
```

Two programs in the fleet ran for the first time in the last 7 days. One is the tunnel.
The other is on a server. The subquery's range is written relative to the main range:
`earliest=` and `latest=` set a range only at the start of a subquery, and `@start` is
the start of the main range.

### 9. Follow the second finding far enough to hand it over

```query
_type=osquery:results name=pack_incident-response_socket_events columns.remote_address=203.0.113.141 | table _time, hostIdentifier, columns.path, columns.remote_address, columns.remote_port
```

```text
_time                 hostIdentifier             columns.path   columns.remote_address  columns.remote_port
2026-12-14T18:33:52Z  ip-10-0-1-11.ec2.internal  /usr/bin/bash  203.0.113.141           4444
```

A shell on a cluster node connects to an outside address 17 seconds after the unknown
program started. The flow logs agree:

```query
_type=aws:vpcflow dstaddr=203.0.113.141 dstport=4444 | stats sum(bytes) as bytes, count() as records by srcaddr
```

```text
srcaddr    bytes    records
10.0.1.11  1726596  12
```

This is a different intrusion. Stop hunting and switch to
[Incident response](incident-response.md).

### 10. Leave something behind

A hunt that finds something should end with a rule. Check first whether a shipped rule
already covers it. `network.dns.long-label-queries` counts queries whose first label has
40 characters or more, per client and domain. Backtest it over the two weeks:

```bash
trailgrep rules backtest network.dns.long-label-queries --start -14d --end now
```

On the demo data the backtest reads 44,163 events in 20,089 evaluations. It raises one
alert, on 18 December, for the group `10.20.3.27` and `cdn-telemetry.example`, and holds
back 31 repeats inside the rule's one-hour dedup. The first window that fires is 05:53
to 06:03, with 23 long-label queries. No other day raises anything.

> **Note** The figures come from the backtest function that the command calls, run in
> the test process on the stand-in engine. The command itself was not run.

Five shipped rules raised an alert for this tunnel when the demo was loaded:

| Rule | What it saw |
|---|---|
| `endpoint.osquery.process-running-from-temporary-directory` | The program under `/tmp` |
| `network.dns.long-label-queries` | 33 long-label queries in ten minutes |
| `network.dns.unique-subdomain-volume` | 76 unique names under one domain |
| `network.dns.txt-or-null-query-volume` | 33 TXT queries for one domain |
| `correlation.network.dns-command-and-control-indicators` | Two of the DNS rules for the same client |

If no rule covers what you found, write one from the query of the step that found it;
[Detection engineering](detection-engineering.md) has the steps. A hunt that finds
nothing should end with a saved query and a note of the range you covered, so that the
next hunt starts where this one stopped.

## What you get

- A yes or no on the hypothesis, with the numbers behind it.
- The path from a statistical oddity in DNS to a host, a program and a command line.
- A first-seen sweep you can run every day.
- Proof, by backtest, that a rule fires on what you found and stays quiet on the rest of
  the period.

## What it costs

Take 100 GB a day of DNS, flow and endpoint logs, kept for 90 days so that a first-seen
sweep has a baseline.

- **Self-hosted**, the only way to run Trailgrep today: the software is free. You pay for
  one node (2 vCPU and 8 GB at this volume, by the table in
  [Sizing](../getting-started/sizing.md)) and for object storage. On the default `lean`
  index profile the index was 35.6% of the raw size on the one public CloudTrail data
  set that was measured, which makes about 3,200 GB for 90 days at this volume. DNS and
  endpoint logs were not measured.
- **Hosted list price**, for a service that does not exist yet: 100 GB a day, with the
  index in your own bucket, is $324.17 a month and $3,890.04 a year on the Startup
  plan. That is the base fee of $20 a month plus $0.10 per GB ingested. A hunt costs
  nothing extra, however many queries it runs.

The figures come from `GET /v1/usage/quote?gb_per_day=100`, which answers for your own
numbers. The list price is a proposal; see
[Usage and cost](../operations/usage-and-cost.md).

## Limits

- **Not run on a real engine.** The results above came from the stand-in engine.
  One group-by query over public HTTP events was timed on a running server on a laptop
  with a single node: see the row `group-by-http` under "Measured figures" on the
  [use cases](index.md) page. See also
  [Limits and status](../overview/limits.md).
- **Computed stages read events one by one.** The queries of steps 2, 4 and 5 compute a
  value with `eval` before they count, so Trailgrep reads every matching event itself, at
  most 200,000 by default. Past that the answer is marked `partial` and covers only the
  newest events. Shorten the range, or filter first.
- **Subquery sets.** A set built by a subquery holds at most 10,000 values. A larger
  one is an error, not a silent cut. A first-seen sweep over a field with more distinct
  values than that needs a narrower filter.
- **No model.** Stacking, `rare`, distinct counts and a first-seen subquery are the
  tools. There is no clustering, no scoring and no automatic baseline.
- **Synthetic background.** The demo's ordinary traffic is generated. A backtest that
  is quiet on it says little about noise on your network. Run the backtest on your own
  data before you trust a rule.
- **Endpoint data is what you export.** Trailgrep has no agent. The host steps work
  because the demo has osquery results. Without an endpoint source, a hunt stops at
  the address.
- **Long tokens.** A token longer than 255 bytes cannot be found inside a named field.
  That affects encoded command lines more than DNS names, which are shorter.

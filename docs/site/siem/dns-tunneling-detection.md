---
title: "DNS tunneling detection with Zeek logs"
description: "Find clients making unusually long DNS lookups, compare unique names with repeat queries and trace one burst to a workstation."
order: 830
---

# DNS tunneling detection with Zeek logs

A workstation makes 260 DNS lookups under one domain in about 25 minutes. A browser could easily generate that much traffic. What makes this burst worth investigating is that all 260 names are different, each starts with a 52-character label and no other workstation asks for the domain.

DNS tunneling uses queries or responses to carry information. Look for patterns in the names a client requests and the replies it gets. Counting TXT records alone misses part of this example.

## Find the client without knowing the domain

Select the last 14 days in [Trailgrep's demo](../getting-started/demo-data.md). This search uses [Zeek DNS logs](../ingestion/sources/zeek-dns.md) to find unusually long first labels, the part before the first dot. Forty characters is a starting point for exploring this dataset.

```query
_type=zeek:dns
| eval label = mvindex(split(query, "."), 0)
| where len(label) >= 40
| stats count() as lookups, dc(query) as names, max(len(label)) as longest by ecs.source.ip
| sort -names
```

Find `10.20.3.27`. Remove the last two lines and filter on that source address to inspect a few names. They share the suffix `cdn-telemetry.example`. In a live investigation, keep full names in restricted evidence since the labels themselves could contain sensitive material.

Before looking up the device, check where the sensor sits. On the client side of a recursive resolver, Zeek can see the workstation's address. On the upstream side you may see the resolver making requests for an entire office. Use the resolver's client logs to separate them. Caching can change the counts between those two views.

## Compare record types and peers

Search the suffix across all clients, including short names this time.

```query
_type=zeek:dns query=*.cdn-telemetry.example
| stats count() as lookups, dc(query) as names, earliest() as first, latest() as last by ecs.source.ip, qtype_name, rcode_name
```

The demo returns 156 TXT lookups and 104 A lookups from one address. Both groups have `NOERROR` responses. A rule looking for nonexistent domains would miss every request. A TXT-only rule would miss 40 percent of them.

Read the answer section separately. `NOERROR` tells you how the DNS server classified the request. You still need the answer records to describe what came back.

A fleet update can also produce long unique names. Compare devices running the same software version and check the domain's owner and rollout schedule. A recurring pattern across the managed fleet gives you a specific explanation to test. An unfamiliar program on one machine warrants a closer look.

## Which process belongs in the case?

In the demo, the address belongs to `ws-lmurphy.corp.example.com`. Search the [osquery results](../ingestion/sources/osquery-results.md) around the first lookup.

```query
_type=osquery:results hostIdentifier=ws-lmurphy.corp.example.com columns.path=/tmp/*
| table _time, columns.pid, columns.parent, columns.path
```

Process `30412` started from `/tmp/.cache-x11/dnsupd` about 45 seconds before the burst. Add `columns.cmdline` to the table to see the same domain in its arguments. The timing and the domain make this process a candidate. Check process-level DNS records for a direct match if available, and trace parent PID `2211` on the same host at that time. Follow your incident procedure if the client is unauthorized.

Look for continuing requests from other devices after containment. Report the number of observed lookups separately from any [estimate of data transferred](data-exfiltration-detection.md). The length of a domain name can't tell you what the receiving system retained.

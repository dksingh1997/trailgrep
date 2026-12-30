---
title: "How to integrate threat intelligence into a SIEM"
description: "Connect a test indicator to sign-in logs, verify what happens when the feed changes and decide which matches merit investigation."
order: 700
---

# How to integrate threat intelligence into a SIEM

A threat feed lists an IP address at noon. Your SIEM finds a successful sign-in from that address at 08:00. Did the security team miss a warning four hours earlier?

You need two timelines to answer. The identity log records when the session started. The feed history tells you when the publisher reported the address and when your SIEM could use it. A search against today's list can find yesterday's session even if no rule could have flagged it at the time.

## Decide what the indicator means

Ask the provider what qualifies an address for inclusion. A list of sources that attempted unwanted sign-ins is relevant to a login's client address. A list of servers contacted by infected devices suggests a different search, usually against outbound destinations.

Before connecting a feed, record its owner, allowed uses, update schedule and removal policy. If it arrives as STIX objects over TAXII, STIX describes the intelligence and TAXII provides access to a collection. Check which patterns your importer can read. A successful connection can still produce very few usable indicators.

## Follow a known match through the system

In a test workspace, create an [exact lookup table](../transform/lookup-tables.md) called `review_ips`. Use `indicator` as the key and these two columns. The address belongs to a fictional incident in [Trailgrep's demo](../getting-started/demo-data.md).

```text
indicator,report
203.0.113.201,exercise-17
```

Select the last 14 days and check successful Okta sessions.

```query
_type=okta:system eventType=user.session.start outcome.result=SUCCESS client.ipAddress in lookuptable("review_ips")
| lookup review_ips indicator as client.ipAddress output report
| table _time, actor.alternateId, client.ipAddress, report
```

The result includes `olivia.brown@example.com` and the report ID. Replace the address in the table with an unused test address and repeat the search over exactly the same interval. Olivia's row should disappear. Remove `client.ipAddress in lookuptable("review_ips")` and the `lookup` line to verify the original sign-in still exists.

This distinction matters when preserving evidence. Save the report version and match time with the event ID. A [query-time lookup](../query/lookups.md) changes as the table changes. An [ingest enrichment](../transform/threat-intelligence.md) can store what matched when the event arrived.

## Test withdrawal and a failed refresh

Use a small test feed under your control. Publish two indicators, remove one on the next refresh and inspect the table. Trailgrep can keep a delisted entry until its `last_seen` is older than `expire_after_seconds`. If you require immediate withdrawal, measure how long the value remains available to each rule. Avoid using an unverified feed for automatic blocking.

Try two failures. First, interrupt a fetch and check who gets a warning, how many rows remain and when the last successful refresh occurred. Then serve the same stale file on schedule. A healthy fetch counter will miss that second failure. Compare the publisher's update time with the refresh time your collector reports.

## Give the analyst a next step

An address may belong to a shared gateway or change hands. For Olivia's session, compare the device and earlier sign-ins, then look for [forwarding changes and downloads](email-investigation.md). The account activity tells you more about urgency than the number of feeds listing the same address.

If the report describes activity before noon, run a [retroactive hunt](retroactive-threat-hunting.md) over the relevant dates. Record the result as a historical match and keep the 08:00 session time separate from the time the warning became available.

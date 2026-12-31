---
title: "SIEM vs security data lake for long-term investigations"
description: "Decide which logs need live detection, which can stay in object storage and how to test a historical search before you shorten retention."
order: 540
---

# SIEM vs security data lake for long-term investigations

A security data lake holds security records for reuse across investigations, analytics and other tools. A SIEM evaluates events, raises alerts and gives responders a way to investigate them. You can run a SIEM on top of a lake. The difficult choice is how much history to keep immediately searchable.

Before shortening retention, time a case that starts outside your proposed search window. Include the wait for access to the archive.

## The incident was reported on day 91

A software supplier tells you that a support credential may have been exposed three months ago. You kept 30 days of indexed activity and a year of raw access logs. The incident lead needs to know within an hour which customer environments the supplier entered.

Give the analyst the date of the suspected exposure and the supplier name. Leave them to locate the historical account, just as they would have to during a real incident.

1. Find the supplier's account ID at the time of the incident. Has the support team renamed it or reused the display name?
2. Locate the relevant logs. Check the account, region, event date and delivery date. A late file may live in tomorrow's folder.
3. Read one known event under the incident responder's permissions. If that requires a restore, start the clock before requesting approval.
4. Verify that the current parser still recognizes the old identity field. Compare the first result with the original record.
5. Search the entire interval and report any gaps alongside the affected environments.

In a worked example, approval takes 12 minutes, file retrieval takes 31, building an index takes 24 and verification takes eight. The first two steps alone consume 43 of the available 60 minutes. The full investigation takes 75. Even cutting index build time in half would leave the team three minutes late.

## Keep the evidence that narrows the search

Before extending retention for everything, try retaining a small record of every support session with its customer ID, start time, principal and session ID. Keep the detailed activity in the lake. In the next exercise, use the retained session records to select the files you need.

Try a session that starts just before midnight and ends the next day. Can the analyst find both partitions from the session record? Then withhold one detail file in the test copy. The analyst should be able to name the missing interval instead of reporting that the supplier did nothing during it.

## Where Trailgrep fits

Trailgrep's [storage model](../overview/security-data-lake.md) keeps a searchable copy of indexed events. A bucket's original files and the index have separate lifecycles. Shortening index retention doesn't remove the originals. Pull and push collections also have [landed objects](../ingestion/landed-objects.md) to account for.

To reprocess old files, use a separate index and a new rule with its own processing history. Follow the [replay procedure](../ingestion/replay.md) and reconcile event IDs before trusting the count.

For a team that needs SQL joins across a shared catalog, keep a warehouse or lake query engine in the design. Trailgrep doesn't publish a catalog of SQL tables. Choose the [retention split](siem-storage-retention.md) by timing the investigation with the people who will actually run it.

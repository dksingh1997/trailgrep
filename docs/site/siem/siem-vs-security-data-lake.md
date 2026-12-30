---
title: "SIEM vs security data lake for long-term investigations"
description: "Decide which logs need live detection, which can stay in object storage and how to test a historical search before you shorten retention."
order: 540
---

# SIEM vs security data lake for long-term investigations

A security data lake holds security records for reuse across investigations, analytics and other tools. A SIEM evaluates events, raises alerts and gives responders a way to investigate them. You can run a SIEM on top of a lake. The difficult choice is how much history to keep immediately searchable.

Here's a test worth running before you move logs into cheaper storage.

## The incident was reported on day 91

A software supplier tells you that a support credential may have been exposed three months ago. You kept 30 days of indexed activity and a year of raw access logs. The incident lead needs to know within an hour which customer environments the supplier entered.

The calendar says you kept enough history. The real test starts when an analyst tries to read it.

1. Find the supplier's account ID at the time of the incident. Has the support team renamed it or reused the display name?
2. Locate the relevant logs. Check the account, region, event date and delivery date. A late file may live in tomorrow's folder.
3. Read one known event under the incident responder's permissions. If that requires a restore, start the clock before requesting approval.
4. Verify that the current parser still recognizes the old identity field. Compare the first result with the original record.
5. Search the entire interval and report any gaps alongside the affected environments.

Suppose approval takes 12 minutes, retrieving the files takes 31, building an index takes 24 and checking the results takes eight. That's 75 minutes for a one-hour requirement. Shaving five minutes off the search won't be enough.

## Keep the evidence that narrows the search

Before extending retention for everything, try retaining a small record of every support session with its customer ID, start time, principal and session ID. Keep the detailed activity in the lake. In the next exercise, use the retained session records to select the files you need.

This helps only if the detail files can be located by the same identifiers or a narrow time and storage partition. Test a session that spans midnight and one with no matching detail file.

## Where Trailgrep fits

Trailgrep's [storage model](../overview/security-data-lake.md) keeps a searchable copy of indexed events. A bucket's original files and the index have separate lifecycles. Shortening index retention doesn't remove the originals. Pull and push collections also have [landed objects](../ingestion/landed-objects.md) to account for.

To reprocess old files, use a separate index and a new rule with its own processing history. Follow the [replay procedure](../ingestion/replay.md) and reconcile event IDs before trusting the count.

For a team that needs SQL joins across a shared catalog, keep a warehouse or lake query engine in the design. Trailgrep doesn't publish a catalog of SQL tables. Choose the [retention split](siem-storage-retention.md) by timing the investigation with the people who will actually run it.

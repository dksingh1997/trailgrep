---
title: "Which SIEM log sources should you onboard first?"
description: "Rank log sources by the decisions they support, choose between competing feeds and test coverage before paying to ingest more data."
order: 890
---

# Which SIEM log sources should you onboard first?

A payroll team can fund two new log feeds this month. They already collect corporate sign-ins. Their last investigation stalled when they tried to identify who exported the salary register and where the file went. Should they add endpoint logs, DNS, the payroll application's audit feed or cloud storage records?

Ask the payroll vendor for a sample of a completed export. If it identifies the requester, the report and the job outcome, start with that audit feed. Before spending the rest of the budget, find out how the file reaches its recipient.

## Follow the file before buying the second feed

In one deployment, the application writes each report to a private bucket. A separate download service reads it. In another, the application emails a copy directly to the requester. Each path leaves different evidence.

| Delivery path | Add this feed next | What to match |
| --- | --- | --- |
| A separate object store | Object reads for the report location | Object key or version from the export job, reader identity and result |
| An email attachment | Outbound message trace | Message ID from the job, recipients and delivery result |
| A direct browser download | Application download or gateway access log | Download request ID, authenticated session, response and bytes sent |

For a link sent by email, separate delivery of the link from retrieval of the file. If the storage log names only the download service, you still need its record of the caller. Ask the service owner whether a request ID connects the two. You may get more from adding that field than from buying another feed.

## Compare candidates against the logs you already have

Ask each provider for a sample of the exact operation you need and lay it next to an event you already collect. Start with the field that would let you follow the activity from one system to the next.

- For a changed administrator role, pair directory changes with the approval record. A sign-in log tells you who authenticated.
- For a program launched from an attachment, pair endpoint process events with mail delivery. Check whether you can connect the attachment to the file the process opened.
- For a connection through a shared gateway, pair a network flow with the address assignment or translation record for that instant. DNS alone may identify only the resolver.

For each candidate, record which unanswered question it settles, which systems it covers, how soon a responder needs it and who will fix a gap. When two sources answer the same question, compare missing fields, [delivery delay](log-ingestion-latency.md) and measured daily volume. Defer the costlier duplicate unless it provides useful independent evidence.

## Make the owner demonstrate one export

Use a test report with fictional salaries. Start two exports, cancel one and download the completed report twice. Record both job IDs and the download times outside the SIEM. The cancelled job is your check against a feed that records every request as a completed export.

In the bucket design, look for one completed job and two downloads. A single download can generate several storage requests, so compare download IDs before counting people or files. For Amazon S3, check that [CloudTrail data events](aws-siem-cloudtrail.md) cover reads under the report prefix. A working trail of bucket administration events can contain no object reads at all.

Ask an analyst who has only the proposed [production permissions](siem-access-control.md) to reconstruct the test. If they can see the job but the destination identifier is hidden, the connector works and the investigation still fails. Make this reconstruction part of the [go-live checklist](siem-implementation-plan.md). Keep the test IDs and expected results for the next application release or [logging failure](siem-logging.md).

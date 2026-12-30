---
title: "Data exfiltration detection for uploads to cloud storage"
description: "Trace a sensitive export to its destination account and use upload receipts to distinguish a partial transfer from a completed file."
order: 840
---

# Data exfiltration detection for uploads to cloud storage

A payroll export is 30 MiB. The web gateway reports 40 MiB of outbound request bodies to an approved storage service. The data loss prevention alert says the last request was blocked. How much payroll data left the company?

Start with the destination account and the upload history. The company may approve one tenant on a service that also hosts personal accounts. A block on the last request may have come after the service accepted earlier parts.

## Link the export to a particular upload

Find the export ID, file version, sensitivity label and creating account. Check which device or workload opened the result. On that device, look for the transfer client's job ID, destination drive and signed-in account. If the service records a file digest, compare it with the digest of the exact version that left the client. Compression or conversion can change that value.

[Network flow records](network-siem-investigation.md) can help identify a device and time range. They rarely give you the destination workspace or a file identifier. Ask the storage owner whether the receiving drive belongs to the approved tenant and whether the recipient was authorized for payroll data.

## Reconcile the extra 10 MiB

Suppose a client uses a Microsoft Graph upload session. Its log records the following attempts. Each request body is 10 MiB. The gateway measures bytes received from the client, including requests it later blocks.

| Attempt | File range | Result |
| --- | --- | --- |
| 1 | First 10 MiB | The service replies `202 Accepted` and requests the next range. |
| 2 | Middle 10 MiB | The caller times out. A subsequent session check still requests the middle range. |
| 3 | Middle 10 MiB again | The service replies `202 Accepted` and requests the final range. |
| 4 | Final 10 MiB | The gateway blocks the request before forwarding it. |

The gateway counted four request bodies, or 40 MiB. Only two distinct 10 MiB ranges have acknowledgments. The service accepted the first 20 MiB of the file, and the timeout leaves the network traffic from attempt 2 uncertain. The final block prevented that request from reaching the service. It did nothing to recall the earlier ranges.

Look for a later retry or a separate upload session. For a completed Graph upload, check the final `200 OK` or `201 Created` response with the returned drive item, then confirm its parent drive, item ID, version and size. A `200` on a session status check means something different.

## Make the next alert answerable

Have the client log a stable transfer ID, a distinct attempt ID, the range, the intended drive and the result of each request. Record session checks separately. Keep upload URLs and file contents out of logs. With these [custom JSON events](../ingestion/custom-sources.md), a Trailgrep search for the example transfer could look like this.

```query
_index=file-transfers transfer_id=payroll-42
| sort _time
| table _time, attempt_id, operation, drive_id, range_start, range_end, result, item_id
```

Alert on restricted exports going to unapproved drives even when the volume is small. Test the rule against a normal payroll delivery and a blocked transfer with accepted earlier parts. Check for [missing or delayed records](../ingestion/source-health.md) if the client reports completion but no receipt arrives.

For an unauthorized transfer, involve the data owner promptly. Stop further uploads, restrict access to any received copy and preserve the service's access history. In the incident record, distinguish what the destination accepted from what someone could retrieve.

> The destination acknowledged the first 20 MiB of a 30 MiB payroll export. The gateway blocked the final range. We have yet to establish whether another session completed the upload or anyone accessed the data.

---
title: "How to redact sensitive logs without losing the request trail"
description: "Test log redaction with a harmless marker, find copies in errors and raw storage, and keep enough detail to investigate a failed request."
order: 950
---

# How to redact sensitive logs without losing the request trail

A support engineer needs to know why a payment request failed. The request ID, route and response code will get them started. The bearer token in the request header gives them a credential they should never have received.

Change the application logger first. Have it write a short list of approved fields, including a route template like `/charges/{id}` in place of the complete URL. Check the exception handler separately. It may print the original request even when the normal access log is clean. If [security and observability share a collector](security-and-observability.md), fix the logger before either team receives a copy.

## A secret can appear twice in one event

Use a deliberately invented marker in an isolated test. This record contains two copies of `TESTONLY7Q`.

```json
{
  "request_id": "pay-813",
  "route": "/charges/{id}",
  "status": 401,
  "request": {"headers": {"authorization": "Bearer TESTONLY7Q"}},
  "message": "Authorization failed for Bearer TESTONLY7Q"
}
```

Remove the header and `TESTONLY7Q` still turns up in `message`. For this request, support can look up `pay-813`, identify the route and see the 401 without either field. Drop both copies.

For this input, the following [Trailgrep transform](../transform/redaction.md) removes the two fields before indexing.

```yaml
steps:
  - type: redact
    fields: [request.headers.authorization, message]
    mode: remove
```

If your team needs a reason, have the application emit a controlled value such as `expired_credential` after it verifies the cause. An HTTP 401 alone cannot tell you whether a token was missing, expired or refused for another reason.

## Test the copies people forget

Follow three requests through the pipeline. Send one that succeeds, one that fails validation and one that triggers a retry. Give each a unique request ID and place the marker only where the application normally receives a sensitive value. If a retry gets a fresh ID, capture that one too.

| Where to inspect | What the test can uncover |
| --- | --- |
| Application output and exception logs | A debug statement dumps headers only on errors |
| Forwarder queue and storage before parsing | A later transform protects the index while earlier copies still contain the marker |
| Parsed fields and original message | An extractor creates a second copy or changes the field's capitalization |
| Rejected records, alert text and exports | A different processing path bypasses the normal field rules |

In Trailgrep, push, pull and stream connections write [landed objects](../ingestion/landed-objects.md) before index transforms run. Removing a field in the index leaves those objects unchanged. For a malformed record, [rejected record handling](../ingestion/rejected-records.md) also differs from the normal transform path.

Search by request ID and inspect the resulting event with an authorized test account. Confirm that each expected request survived and the marker is absent everywhere it should be. A role that hides the field can make this test pass even when the value is still stored. Check the underlying copy as well as the [reader's view](siem-access-control.md).

## What if a real token was already logged?

Limit access to the affected copies and have the credential owner revoke or rotate the exposed token. Trace the affected period by request ID and deployment version. Pasting a live secret into a search can create another copy in query history.

Identify earlier indexes, archives and exports that still contain the value. Coordinate cleanup with the people responsible for incident evidence and retention. A new transform only changes future processing. Repeat the failed-request test after the fix and confirm support can still follow the request across services.

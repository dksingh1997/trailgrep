---
title: "Did an AI agent's request get past Cloudflare?"
description: "Compare edge and origin responses with the application's own audit log to find out whether an AI agent actually triggered an export."
order: 500
---

# Did an AI agent's request get past Cloudflare?

An AI assistant says an export failed because the website blocked it. A minute later the customer receives a download link. To decide whether to let the assistant retry, check the export job first. A browser error and a completed background job can belong to the same request.

## Check what the edge saw

Ask for the application host, path, method and approximate UTC time. If the client recorded a Cloudflare Ray ID, keep it with those details. A browser automation service can share an IP address with other workers. The user agent string can also be the same as a human visitor's.

In [Cloudflare HTTP logs](../ingestion/sources/cloudflare-http.md), check which fields your Logpush job exports. Include `ClientRequestPath`, `OriginResponseStatus`, `SecurityAction` and `RayID` for this exercise. Avoid collecting full URL parameters when a path will do. A download URL may carry a signed token.

In Trailgrep, replace the illustrative host and route below with the application's export endpoint. Select the entire retry interval.

```query
_type=cloudflare:http ClientRequestHost=app.example.com ClientRequestMethod=POST ClientRequestPath="/api/exports"
| sort _time
| table _time, RayID, EdgeResponseStatus, OriginResponseStatus, SecurityAction
```

## Read two attempts side by side

Suppose the search gives you these two requests. The Ray IDs are shortened for readability.

| Time, UTC | Ray ID | Edge status | Origin status | Security action |
|---|---|---|---|---|
| 16:15:04 | 7ab1 | 202 | 202 | Empty |
| 16:15:09 | 7ab2 | 403 | 0 | block |

The `202` on `7ab1` tells you the origin accepted work. It could still be running, have finished or have failed later. The block on `7ab2` applies only to the retry. Check the application's job log for a request associated with `7ab1` before letting the agent try again.

An origin status of zero by itself is ambiguous. A cached response or a Worker can complicate the picture. Check the security action, cache status and any Worker subrequests. If the origin logged a different response from the one the browser received, keep both in the case.

## Decide whether another export is safe

Look for the first Ray ID in the origin's `Cf-Ray` request header if the application logged it. Ray IDs can repeat. Match the host, method, path and time too. For a Worker subrequest, use `ParentRayID` in the edge logs to connect the two requests. Follow the application's request ID to the authenticated principal, export job and delivery record. Confirm the destination was authorized and look for any second job with the same [operation ID](ai-agent-audit-logs.md).

If the origin invokes a function, [match the Lambda report to the attempt](lambda-agent-tools.md). For a running job, check its status again later. For a completed job, verify who received the link. If the job has no recorded outcome, have the application owner reconcile it before allowing a fresh submission.

To test the workflow, request an empty export in a test account and close the browser after the origin accepts it. When the assistant reconnects, it should find the existing job. Check for one job and one delivery.

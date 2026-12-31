---
title: "How to investigate LLM data leakage from an application"
description: "Determine which parts of a support ticket reached a model provider by checking retrieval, redaction, outbound calls and retries."
order: 230
---

# How to investigate LLM data leakage from an application

To find out whether confidential data reached a model provider, trace each outbound attempt from the application to the receiving service. Check the content after the last redaction step and match it to a receipt for that attempt. A document appearing in retrieval logs proves only that the application found it. A clean answer tells you little about what the provider received.

## One support ticket, two attempts

A support assistant summarizes refund requests. Company policy allows an external model to process ticket text once the app removes payment references. Attachments and any text extracted from them must stay inside the company.

In a test environment, put the invented reference `LIME-FERN-824` in the ticket body and `BLUE-PINE-613` in a scanned receipt. A different reference for each input lets you identify which one slipped through. Send requests to a test receiver that checks for each marker separately. Keep both out of the question.

In this test trace, follow request `refund-71` through the retry.

| Stage | Evidence | What it establishes |
| --- | --- | --- |
| Retrieval | The app reads ticket 71 and its receipt | Both items were available during prompt assembly. |
| Redaction | The text filter reports one replacement | The filter found a match in the ticket body. Its log says nothing about the scan. |
| First attempt | The gateway times out before a response arrives | Receipt remains unknown. The timeout could have happened after delivery. |
| Retry | The final request check finds `BLUE-PINE-613` in text extracted from the scan | The retry included restricted content after the filter ran. |
| Receipt | The receiver reports only `BLUE-PINE-613` under the retry's request ID | The restricted value crossed the test boundary. |
| Answer | The customer sees only the refund status | This answer contains no marker. The receiver still got a copy. |

Check when the retry path added the attachment text. In this example, the app appended it after cleaning the ticket body. Removing the attachment from the visible answer would leave the defect in place.

## Reconstruct a real request without copying the data

Start with the application's request ID. Collect the attempt IDs, destination, model deployment, redaction policy version and provider request IDs. Include automatic retries and any fallback provider. Check which destinations were authorized for that data class at the time.

A matching entry in the provider's logs can establish that a request arrived. To say which content arrived, you also need evidence tying that ID to the final outbound body, such as a content check at the gateway that sent it. If all you have is a scan of an earlier prompt draft, record the contents of the delivered request as unknown. A synthetic replay can demonstrate a defect without proving what happened in a past request.

If your app and gateway emit these decisions as [custom JSON events](../ingestion/custom-sources.md), use Trailgrep to put them in order. These field names belong to the example app.

```query
_index=ai-audit request_id=refund-71
| sort _time
| table _time, attempt_id, stage, destination, policy_version, sensitive_match, provider_request_id
```

Read `sensitive_match` in the context of the stage. A match before redaction means the filter had work to do. A match at the outbound gateway means the value survived or reappeared. If the column is blank, confirm that the check ran and emitted a result.

Keep raw prompts, attachments and responses out of general audit logs. [Redacting a log during ingestion](../transform/redaction.md) cannot change a request the app already sent.

## Decide what was exposed

If an unauthorized destination received restricted content, start [incident response](ai-incident-response.md) even if the user saw a harmless summary. Identify the affected requests and check separately who could read stored traces, cached answers or exports. Provider receipt alone leaves retention and training use unresolved.

To fix the example defect, exclude attachments before assembling the request and apply the policy to the final payload on every route.

Have the test receiver record its findings and delay its reply long enough to force a retry. Both attempts should arrive without either marker, and the assistant should still return the permitted refund status. If a fallback route stores a copy in a different workspace, [verify that destination](data-exfiltration-detection.md) too.

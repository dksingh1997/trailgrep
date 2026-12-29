# A Microsoft Sentinel evaluation starts with one Entra sign-in

A dashboard shows that the Azure connection is healthy. An analyst searches for yesterday’s failed sign-in and finds nothing. Both observations can be true. A connection moving resource activity may never have been asked to carry identity events.

If you are evaluating Microsoft Sentinel or comparing an Azure SIEM architecture with another search system, pick one known record and follow it through the entire path. That exercise can settle a disagreement faster than a connector inventory.

## Pick an event with an answer key

Use a test identity and an approved test sign-in. Record the UTC timestamp, outcome, application, stable account identifier and the identifier supplied by the source. Keep a narrow time window around it. Remove secrets and personal details from any evidence you intend to share.

Find the event in the source export first. Compare the raw outcome and address with the normalized fields used in each search. Check that both systems apply the same time zone and that the analyst has access to the relevant scope.

## Explain a zero before escalating

If the raw export has no matching record, check the event category and delivery interval. If it exists in storage but never reached the query system, look for lag or rejection. If the record is searchable by ID but absent from a failure count, inspect the outcome mapping.

A useful sign-off includes the evidence at all three points and the owner of each gap. Keep the sign-in export and the resource activity feed as separate lines on that sheet.

## Check the exported data in Trailgrep

For a workspace with the [Entra sign-in storage export](../../site/ingestion/sources/azure-signin.md) configured, start with the following query.

```query
_type=azure:signin ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

Inspect the raw event for the test identity. If you also need resource changes, configure and verify the [Azure activity source](../../site/ingestion/sources/azure-activity.md) independently. This example requires that export and does not run against the standard demo identity data.

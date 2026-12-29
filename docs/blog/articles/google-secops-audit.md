# Checking Google SecOps coverage with one service-account key event

An analyst asks who created a service-account key. The first search returns a service-account name. That name might be the identity that received the key, the actor that created it or a value the parser attached to the wrong field. Those possibilities demand different responses.

When assessing a Google SecOps or Chronicle workflow, start from the audit record and work outward. Set aside the dashboard until you know what each field represents.

## Build a three-column evidence sheet

| Question | Evidence to inspect | Common mistake |
| --- | --- | --- |
| Who made the call? | Authentication details in the original entry | Substituting the target identity |
| What changed? | Method, target resource and outcome | Counting an attempted action as successful |
| From where? | Request metadata and network context | Treating a shared address as a unique person |

Use an existing authorized test record or a redacted fixture. There is no need to create a live credential to test the parser. Keep only the identifiers needed to reconcile the event.

## Compare raw and normalized views

Run a search on the original method name. Then try the normalized action and actor fields. Compare event IDs and look at one mismatch before deciding a parser is faulty. A broader time filter, a missing project export or a difference in permissions can change the result just as easily.

Your handoff should make it possible to reconstruct the caller, target and outcome. If one is missing, identify which source could resolve it.

## Inspect a Google Cloud export with Trailgrep

After connecting [Google Cloud audit logs](../../site/ingestion/sources/gcp-audit.md), choose the interval containing your test record.

```query
_type=gcp:audit protoPayload.methodName=google.iam.admin.v1.CreateServiceAccountKey | stats count() by protoPayload.requestMetadata.callerIp
```

Remove the aggregation to examine individual outcomes and identities. A count grouped by address is a starting point. This search expects Cloud Audit Logs, which are distinct from the Google Workspace events in Trailgrep’s demo.

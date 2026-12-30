---
title: "Missing Vertex AI audit logs for a Gemini agent"
description: "Check Google Cloud Data Access logging for Vertex AI and trace a missing Gemini request from a known invocation to a searchable audit event."
order: 480
---

# Missing Vertex AI audit logs for a Gemini agent

A platform engineer can see the day a service account was created. She can't find yesterday's Gemini requests from the same account. Both observations can be correct. Creating an identity and using it to call a model produce different kinds of audit evidence.

For an agent using the Vertex AI API, check **Data Read** logging for `aiplatform.googleapis.com` in the relevant Google Cloud project. A working Admin Activity export alone doesn't establish coverage for model requests.

## Make one call you can recognize

Use an approved test project and a dedicated test identity. Have the agent perform one small task with synthetic input, such as classifying a sample ticket. Record the UTC interval, project, location, endpoint and identity the application used. Check whether it called the model at all. An answer cache can satisfy the entire task.

In Cloud Logging, look for a Data Access entry for that service and time. An operator who can read ordinary project logs may lack permission to view private audit entries. Ask an authorized reviewer to verify the event and record its `insertId`. Keep the prompt out of the incident ticket.

## Find the point where the record disappeared

| Last place you found the event | Next check |
|---|---|
| Application request log only | Verify the API endpoint and project. Check the effective audit settings and exemptions for the calling identity. |
| Cloud Logging | Check that the routing sink includes Data Access logs and covers this project. Check exclusions and delivery errors. |
| Exported object | Check the bucket prefix, object name, format and parser errors. Compare event time with delivery time. |
| Search results under an administrator account | Repeat with the responder's role and check index permissions and field restrictions. |

Once your [Google Cloud audit feed](../ingestion/sources/gcp-audit.md) reaches Trailgrep, look at the method names in your own events before filtering to a particular operation.

```query
_type=gcp:audit protoPayload.serviceName=aiplatform.googleapis.com
| sort _time
| table _time, insertId, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail, protoPayload.status.code
```

Find the same `insertId` within the project and log you checked earlier. Include the timestamp in the comparison so a reused identifier doesn't join unrelated requests. Compare the method with the client operation. A token-count request and a text-generation request answer different questions about the application.

## Can you identify the person behind the request?

If five assistants share a gateway, the audit log may identify only the gateway's service account. Match its outbound request record to the [agent run and initiating identity](ai-agent-identity.md). If the gateway kept no mapping, report the service account and leave the human attribution open.

Repeat the trial after any change to the export or the agent's identity. Save the observed delivery delay with the result. Enabling logging today won't fill a gap from yesterday.

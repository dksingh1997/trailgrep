---
title: "How to verify an AI app's OAuth grants and revocations in Okta"
description: "Check which Okta API scope an administrator granted to an AI app, look for evidence of use and test that revocation took effect."
order: 410
---

# How to verify an AI app's OAuth grants and revocations in Okta

To check whether an AI assistant can still manage Okta users, open the service app by client ID and inspect its current Okta API grants and admin roles. Then use the System Log to reconstruct when its access changed. A successful revocation for an app with the right name can still leave the production client untouched.

Consider a help desk assistant that looks up account status. An engineer temporarily grants `okta.users.manage` while testing a proposed account recovery tool. At 10:35 UTC the engineer reports that the extra access is gone. The help desk wants to know whether the assistant could have changed anyone's account during the test.

## Which client lost the grant?

Set the time range to include the original setup and the cleanup. Search the [Okta System Log](../ingestion/sources/okta-system.md) for both administrative consent events. Leave failed attempts visible.

```query
_type=okta:system eventType=(app.oauth2.admin.consent.grant app.oauth2.admin.consent.revoke)
| sort _time
| table _time, uuid, actor.alternateId, eventType, outcome.result, target.id, target.displayName
```

Use each event's `uuid` to open the original record. An application and a scope can appear as separate objects in the `target` array. Read the type, ID and name from each object together. Pairing the first displayed name with the first displayed ID can give you the wrong client when a target lacks a name.

Record the client identifier where available, the scope, the Okta organization and the administrator. If a revoke event names only the app, check its grants directly before marking a particular scope removed.

Here the sandbox and production clients share the display name `Help Desk Assistant`. The 10:12 grant matches the production client ID. The successful revoke at 10:34 matches the sandbox client. Production still lists the management scope.

Check the role assignments and the users those roles cover to establish which accounts the app could manage. If neither client belongs to the approved deployment, [check for an unapproved assistant](shadow-ai-detection.md) before attributing the grant to the help desk.

## Did the assistant change a user?

For the production client, look for `app.oauth2.token.grant.access_token` events from the org authorization server. Use the issuance time and recorded scopes to narrow the interval in which the assistant could have acted. You still need a directory event to establish that a user account changed.

Pick a reported account change. Check the affected user's ID, the actor and the outcome on the directory event. Match the API request identifier, if available, to the [tool request recorded for the agent run](ai-agent-audit-logs.md). A separate administrator could have made the change during the same test.

## Verify the cleanup

Have the app owner revoke the extra grant on the production client and review any unnecessary role assignments. Check outstanding tokens separately. A fresh token test says nothing about a token a worker already holds. Trace any jobs queued before 10:35 and verify when their cached credentials expire or are revoked.

With the owner, request just `okta.users.manage` through the integration's normal authentication path. Verify that Okta refuses that scope. Repeat with the approved read scope and confirm a lookup of a test user succeeds. If both requests fail because the client cannot authenticate, the scope test is inconclusive.

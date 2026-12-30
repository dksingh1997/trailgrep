---
title: "MFA fatigue detection in Okta and Duo logs"
description: "Separate push notifications from denials and retries, then check for a successful session or a user report of fraud."
order: 780
---

# MFA fatigue detection in Okta and Duo logs

Ten pushes, four denials and four failed authentications appear in one account's history. How many times did the phone buzz?

You can establish ten sends. Each of the four denials also generated an authentication failure, so counting all 18 rows as prompts would inflate the alert. How many notifications the phone displayed remains unknown.

MFA fatigue is an attempt to wear someone down with repeated authentication requests until they approve one. If someone reports unexpected prompts, ask them to deny the requests and contact support through a known channel. Start investigating even if the count is low.

## Reconstruct the push sequence in Okta

In [Trailgrep's demo](../getting-started/demo-data.md), select the last 14 days. The address below isolates one sequence for Maya Patel. For a new alert, start with the account across all addresses so that a network change doesn't split the sequence.

```query
_type=okta:system actor.alternateId=maya.patel@example.com client.ipAddress=203.0.113.66
eventType=(system.push.send_factor_verify_push user.mfa.okta_verify.deny_push user.authentication.auth_via_mfa user.session.start)
| sort _time
| table _time, eventType, outcome.result, debugContext.debugData.factor, uuid
```

Count distinct event UUIDs within each event type to remove duplicate log deliveries. Keep repeated sends with separate UUIDs, even when they're a second apart.

The ten `system.push.send_factor_verify_push` events show sends. The four `user.mfa.okta_verify.deny_push` events show explicit rejections. Here a failed verification follows each rejection by one second. Leave sends without a recorded decision unresolved.

The final send is followed by a successful `user.authentication.auth_via_mfa` and then a successful `user.session.start` one second later. Check the factor on the successful event. On a real account it could be a different method the user chose after abandoning push. Compare request and session identifiers where available, then look for application access from that session.

## Give an explicit fraud report its own alert

In [Duo authentication logs](../ingestion/sources/duo-auth.md), a user can mark a request as fraudulent. Look for that signal independently of any rate rule.

```query
_type=duo:auth reason=user_marked_fraud
| table _time, user.name, application.name, access_device.ip, auth_device.ip, result, txid
```

In the sample, Bob reported fraud for a VPN request. The access device has address `203.0.113.80`. The authentication device has no address recorded. Don't attribute the first address to Bob's phone. Use the transaction ID to find the original event and check the VPN's own session history.

## Decide who gets paged

Route a fraud report or a disputed successful session to an analyst immediately. For repeated sends without a decision, check for a client retry loop or a service outage affecting other users.

If a new session follows the denials, ask about the specific app and time through a separate trusted channel. Someone who approved a prompt to stop the buzzing may remember tapping Approve even though they never tried to sign in. Trace the applications that session reached.

For unauthorized access, have the identity team revoke sessions, protect the affected credential and review newly enrolled factors. Check connected applications for surviving sessions and credentials. In the demo the next important event is an AWS sign-in, followed by a new access key and a [change to CloudTrail logging](cloudtrail-log-tampering.md). Ending the Okta session alone would leave that key unaddressed.

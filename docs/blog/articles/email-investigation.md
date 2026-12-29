# Did anyone use the account after the suspicious email?

A suspicious email reached ten people. The mail team removed the messages an hour later. The security team needs to know what happened during that hour.

An email verdict, a message delivery and a successful sign-in each answer a different question. Build the investigation around the strongest evidence you have for each step.

## Establish who was exposed

Start from the authorized mail or INKY report. Record the message identifier, recipients, delivery status, warning time and removal time where available. Separate blocked copies from delivered copies. Include forwarded messages only when the evidence supports the connection.

A delivered message establishes possible exposure. A link visit may come from an automated scanner. A subsequent successful sign-in could be an existing session refreshing. Before escalating, inspect the client, device and session history and look for a new action that matters, such as an unexpected permission change.

## Make the handoff specific

A useful handoff might say, “Two recipients received the message before removal. One account started a new session from an unfamiliar network. We still need the device record.” That gives the identity team a concrete question and avoids attributing an action to the email prematurely.

Restrict access to the mail evidence. In many investigations, sanitized identifiers and timestamps are sufficient for a shared timeline. Raw message bodies and live links add risk without answering the initial question.

## Practice the identity check in Trailgrep

The [demo workspace](../../site/getting-started/demo-data.md) lets you practice the sign-in side independently of any email product. Select the last 14 days.

```query
_type=okta:system eventType=user.session.start actor.alternateId=olivia.brown@example.com | stats count() by client.ipAddress, client.geographicalContext.country
```

Review the sessions individually, then [record the evidence in a case](../../site/triage/cases.md). For a real incident, compare those timestamps with your authorized mail export. This exercise assumes no direct INKY connection.

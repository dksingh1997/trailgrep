---
title: "What can an AI app read in a private Slack channel?"
description: "Check a Slack bot's channel membership and OAuth scopes, then trace which messages it fetched and where the summary went."
order: 360
---

# What can an AI app read in a private Slack channel?

An incident commander invites a summarizer into a private Slack channel for the evening handoff. The morning shift discussed a customer's credentials there. Can the bot read that conversation too?

For a Slack bot token, check whether the bot belongs to the channel and has the `groups:history` scope. With both, it can request available private channel history through `conversations.history`. Treat messages from before the invitation as potentially in reach. A request made at 18:00 could return a message posted at 09:00.

## Which bot joined the channel?

Ask the channel owner for the channel ID and the app owner for the workspace ID, app ID and bot user ID. Two installations with the same display name can have different grants. Check which token the summarizer uses. A user token can draw on the authorizing user's private channel memberships, so removing the bot alone may leave a second route open.

In Trailgrep, search [Slack audit logs](../ingestion/sources/slack-audit.md) around the handoff. Replace the example channel ID.

```query
_type=slack:audit entity.channel.id=C0EXAMPLE77 action=(user_channel_join user_channel_leave)
| sort _time
| table _time, action, actor.user.id, entity.channel.id, id
```

On a join, the actor is the member who joined. Look in the original event's `details` for an inviter. Compare the joining ID with the bot user ID. If the feed lacks a matching join, check channel membership and the app's installation records before ruling out access.

The date the bot joined and the date it acquired permission to read history may differ. Widen the search to include the original installation and later changes to its scopes.

```query
_type=slack:audit action=(app_installed app_scopes_expanded app_uninstalled)
| sort _time
| table _time, action, context.location.id, ecs.resource.name, actor.user.id, id
```

Inspect candidate events for the app ID. Compare the scopes before and after each [authorization change](oauth-consent-investigation.md). If the app gained only the ability to post messages, the expansion doesn't explain a new ability to read history.

## Check the oldest message the app received

Ask the app owner for the channel ID and message timestamps returned by each history request, plus the IDs of messages received through event subscriptions. Match those identifiers to the [summarizer run](ai-agent-audit-logs.md). A request for the last day could have returned only one page of results. Check the messages actually returned before reporting that the bot fetched the morning conversation.

If the app received sensitive messages, check the [outbound model request](llm-data-leakage.md) and the audience of the handoff separately. Removing the bot won't retract a summary posted elsewhere.

For the next handoff, put approved updates in a separate channel. In a test workspace, post a different harmless incident code in each channel. Have the app read both using the same token it uses for summaries. Verify that it can summarize the handoff and that Slack refuses the private history request. A summary that omits the private code could simply mean the model left it out.

---
title: "How to supervise an AI agent's SSH session in Teleport"
description: "Choose who can stop an agent's SSH session, check who joined it and use Teleport audit events to investigate a command on the server."
order: 440
---

# How to supervise an AI agent's SSH session in Teleport

If an engineer must be able to stop an AI agent on a server, have the engineer join its interactive SSH session as a Teleport moderator. An observer can watch but can't intervene. First check how the agent connects. A tool that sends individual SSH commands may never open an interactive shell for anyone to join.

## Agree on when to intervene

A database team wants an assistant to inspect disk usage on a replica during an incident. The approved job can read filesystem statistics. Deleting files, restarting the database and connecting to the primary all require a separate decision.

Give the agent a dedicated Teleport identity, limit it to the replica and map it to an operating system account with only the required permissions. Give the on-call engineer permission to join as a moderator. In Teleport Enterprise, the agent's role can require a moderator before the interactive session proceeds.

Rehearse on a test node with the moderator requirement enabled. Start the job before the moderator arrives and check that it waits. Once the moderator joins, let the agent print a harmless status line and have the moderator terminate the session. Look for the job on the node and for a queued retry in the scheduler. Otherwise a fresh session could open after the engineer walks away.

## Who joined the agent's session?

In [Teleport audit events](../ingestion/sources/teleport-audit.md), `user` identifies the Teleport principal and `login` names the server account. Start with the approved node's ID and a window that includes the beginning of the job.

```query
_type=teleport:audit server_id="f84f7386-5e22-45ff-8f7d-b8079742e63f" event=session.start
| table time, user, login, sid, uid
```

Copy the session ID into the next search. Keep the cluster fixed and remove the user filter if you added one. Otherwise you could filter out the moderator's own events.

```query
_type=teleport:audit sid="8d3895b6-e9dd-11e6-94de-40167e68e931"
| sort time
| table time, event, user, login, uid
```

Compare `session.join` and `session.leave` with the time of the suspected action and `session.end`. The `uid` identifies one event. The `sid` ties the session together. Joining establishes presence. Keep the [approval for the work](privileged-access-audit.md) separately.

## A command appears under a different session ID

```query
_type=teleport:audit event=exec server_hostname="db-01"
| table time, user, login, sid, exitCode, uid
```

The sample remote command ran under `deploy` and returned exit code 1. The user and node ID match the interactive session, but the dates and session IDs differ. Investigate the command separately. Exit code 1 alone can't tell you whether the command made a change before it failed.

For commands typed inside the shell, check for `session.command` events if enhanced recording was enabled. Trailgrep doesn't ingest Teleport's binary session recordings. Review any available playback in Teleport. If a command required elevated privileges, compare the login and time with the server's [sudo audit records](linux-sudo-audit.md). Check for changes and processes that survived disconnection.

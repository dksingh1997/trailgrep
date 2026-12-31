---
title: "How a Notion page move can change an AI connector's access"
description: "Trace a Notion page move, review inherited access with the page owner and test which descendants an AI knowledge connector can still read."
order: 370
---

# How a Notion page move can change an AI connector's access

Moving a page into a team's handbook can put the whole branch within reach of a search assistant. A Notion API connection with permission to read the handbook can also read its children. Review the move as a change in what the assistant can index, even if nobody edited the connection.

Consider a recruiting team moving **Interview guide** under **Manager handbook**. The guide contains a useful list of questions. It also has a child called **Calibration** with notes about candidates. The handbook owner approved indexing the questions. Who reviewed the notes?

## Start with the parent that moved

Look up the ID of **Interview guide**. Searching only for **Calibration** risks missing the change because the team moved its parent. In Trailgrep, set the time range around the reorganization and substitute the guide's page ID in this [Notion audit log](../ingestion/sources/notion-audit.md) search.

```query
_type=notion:audit event.details.target.page_id="9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"
| sort _time
| table _time, event.workspace_id, event.type, event.actor.id, event.details.page_name, event.id
```

The sample ID returns a web sharing event for a different page. For the recruiting review, trace the move in three steps.

1. Match the guide ID and workspace ID. Look for `page.moved` and any permission changes around it. If the target field differs in your feed, inspect a recent move and adjust the filter.
2. Repeat the search for the old and new parents. An earlier `page.permissions.integration_role_added` on the handbook could explain how the connector gained access without a grant on the guide itself.
3. Identify the connection in the grant record. The person named on the move may simply be the editor who tidied the handbook.

Notion starts pushing audit events when the receiver is connected. If the original grant predates collection, inspect the connection's current content access and ask the owner for the last approved page list. Mark any uncertainty about past access.

## Which pages belong in the handbook?

Compare the old and new page trees by ID. Include nested pages when you show the owner what the connector could pick up on its next sync. For the recruiting team, leave the interview questions in the handbook and move **Calibration** to a restricted branch. Check for direct grants on **Calibration** and its children too.

Save the approved page IDs with the connection ID and the owner's decision. At the next sync, compare the list against the descendants the connector discovers. Send new page IDs to the owner for review, especially when the handbook has a wider readership than the old parent.

## Check Notion and the search index

Have the connector owner use its normal sync path to retrieve the blocks of both pages by ID. Check that the guide's text comes back and the notes stay inaccessible. Seeing a page title tells you little about block access. An empty search result could also mean the indexer hasn't caught up.

If a sync ran during the move, look for the child ID in its import log. Remove unauthorized indexed copies and [test retrieval and cached answers](rag-security.md) as a manager who cannot open the notes. Keep the branch out of subsequent syncs until the source permissions and the assistant agree.

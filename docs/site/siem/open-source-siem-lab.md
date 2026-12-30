---
title: "Build an open-source SIEM lab and test recovery"
description: "Build a local SIEM lab with sample logs, test a restricted user and time a recovery that includes the searchable events."
order: 40
---

# Build an open-source SIEM lab and test recovery

Can you rebuild your SIEM from the files you actually back up? Try it with a small log export and two user accounts. A successful restore should bring back the records an analyst needs and keep the rest out of view.

Use a disposable installation and keep a copy of the synthetic logs outside the lab. If you [already run a log management system](siem-vs-log-management.md), include it in the exercise. Give each tool the same files, time interval and access rules. Record the version and license of each component you need to repeat the test.

## Get a result you can check

For Trailgrep, follow the [local quick start](../getting-started/local-quick-start.md) through the environment setup. With a fresh data directory, load a small demo and start the server.

```bash
trailgrep demo --size 3MB
trailgrep serve
```

Open Search and select the full demo period. Save the UTC start and end times alongside the result. Reuse those exact bounds after the restore. A rolling window can lose its oldest events while you're rebuilding the lab.

```query
_index=demo-* | stats count() as events, dc(_id) as ids by _type
```

Expect ten event types. Use the counts from your own load as the baseline. The generator adds complete incident scenarios to the background activity, so the requested size is approximate. The [demo](../getting-started/demo-data.md) also includes deliberately malformed osquery records. Find a skipped record and note the reason. That gives you a known failure to look for after recovery.

## Give the second user a different answer

Save the search. Create a test role with [access to one index](../admin/data-scope.md), such as `demo-identity`. Give a separate lab user only that role with the permissions needed to sign in and run a search.

In a new search as that user, replace `_index=demo-*` with `_index=demo-identity`. You should see Okta, Google Workspace, Slack and 1Password events. Repeat with the index filter removed and confirm the same four types appear.

Try an explicit search of `demo-cloud` as well. If the restricted user can read cloud events, review [every role assigned to the account](siem-access-control.md), including grants through groups. A restore that reproduces an overly broad grant is still a failed test.

## Interrupt collection, then rebuild

The demo files are static. To test a backlog, connect a separate [test folder](../ingestion/connections.md) to an index called `lab-replay`. Prepare two small files with different names and known event IDs. Add the first file, wait for it to appear in search and pause collection. Add the second file while collection is paused.

Resume collection and check that each expected ID appears once. A repeated ID under another file name may have a different Trailgrep `_id`, so check the producer's ID too.

Now take a [metadata backup](../operations/backup-and-restore.md). Start the recovery timer and have a second operator rebuild an isolated copy of the lab using the files you actually retained. They should be able to locate the original logs, encryption key and any external lookup files separately. The metadata backup alone won't bring back the searchable events.

If you restored the metadata into an empty search engine, the old index rule can still remember every file as complete. A backfill that reports zero files can leave the index empty. Follow the [index rebuild procedure](../operations/backup-and-restore.md) with a fresh rule for each missing index. On a surviving index, check for records newer than the backup before replaying anything.

Repeat each user's search over the original demo interval. Expect ten demo types as the administrator and four as the restricted user. Compare the event and distinct ID counts for every type with the saved baseline. A missing file could reduce the counts while leaving all ten types present. Compare records in `lab-replay` by producer ID as the administrator.

Stop the recovery timer when both users see exactly what they should. Include the time spent finding the key, reconnecting storage and [checking for replay duplicates](../ingestion/replay.md). Those minutes belong in the estimate you give the on-call team.

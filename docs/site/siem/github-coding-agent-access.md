---
title: "Which GitHub repositories can a coding agent read?"
description: "Check a coding agent's GitHub App installation, token scope and local workspace, then use clone events to investigate an unexpected repository."
order: 310
---

# Which GitHub repositories can a coding agent read?

For a coding agent that uses a GitHub App, start with the repositories selected for the installation and the permissions on the token issued to the worker. Then look inside the worker's workspace. An agent can read a checkout left by a previous job even after you remove the repository from the app.

Suppose you ask an agent to fix a test in `payments-api`. Its patch mentions a private deployment script in `infrastructure`. You approved only the first repository. How could the second name have come up?

## Reconstruct the grant for that run

Find the [identity the worker used](ai-agent-identity.md) and the organization where the app was installed. Check the installation's repository selection at the time of the run. For Git access over HTTPS, the app needs permission to read repository contents.

If the installation includes both repositories, check how the worker obtained its token. For an organization installation, the issuer can narrow the token to particular repositories with `repository_ids` and request fewer `permissions`. If the issuer omitted the repository list, the token inherits the installation's selection. A repository name in the task description puts no such limit on the token.

Keep a record of the installation ID, repository IDs, permissions and expiry alongside the run ID. Leave the token itself out of the log. If the worker can also use a developer's Git credentials, review that grant separately.

## What did GitHub see?

Set the time range to include workspace preparation. In Trailgrep's [GitHub audit log](../ingestion/sources/github-audit.md) connection, check that the feed includes Git events. For a pull connection, `include=web` leaves them out. GitHub Enterprise Cloud retains Git events in the audit log for seven days. For older runs, check whether your organization streamed or exported them while they were available.

Look across actors first so you can spot a checkout performed by the build service.

```query
_type=github:audit action=("git.clone" "git.fetch") ecs.resource.type=repository
| table `@timestamp`, actor, actor_id, action, ecs.resource.name, user_agent
```

In the sample, `carol-example` cloned `example-org/infrastructure`. Trailgrep filled `ecs.resource.name` from `repository` in this event and also accepts `repo`. The clone identifies an account worth checking. The event contains neither an agent run ID nor a list of files the model saw.

If the event has a repository ID, match that to the grant before comparing names. A rename or transfer can change the path you see today. Match the checkout to the worker's job record.

If there's no match, check file reads through the GitHub API, mounted directories and any search index available to the agent. Even a comment in `payments-api` could have named the script. Follow [what reached the model](llm-data-leakage.md) before reporting a disclosure.

## Test the workspace twice

Put a different harmless test file in each of two private repositories. Give the test installation access to the first repository only.

| Worker | What to check |
| --- | --- |
| Fresh workspace | The first file is readable. GitHub refuses the request for the second. |
| Worker previously used for the second repository | GitHub still refuses the second request. The old file is also absent from the new job's working directory and caches. |

If GitHub refuses both attempts to read the second repository but the reused worker can still read the file locally, fix the workspace cleanup. Changing the installation permissions again won't remove a file already on disk.

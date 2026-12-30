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

The sample events return one clone of `example-org/infrastructure` by `carol-example`. The repository name here came from `repository`. Trailgrep also reads `repo` when filling `ecs.resource.name`. The row gives you an account to investigate. It contains no agent run ID or list of files the model saw.

If the event has a repository ID, match that to the grant before comparing names. A rename or transfer can change the path you see today. Match the checkout to the worker's job record. If there's no match, check file reads through the GitHub API, mounted directories and any search index available to the agent. Even a comment in `payments-api` could have named the script. Follow [what reached the model](llm-data-leakage.md) before reporting a disclosure.

## Test the workspace twice

Use two private test repositories with different harmless files. Allow the agent to read only the first. Confirm it can retrieve that file and that the service refuses a request for the second. Repeat on a worker that previously handled the second repository. If a local read now succeeds, isolate the checkout and cache for each job before relying on the narrower grant.

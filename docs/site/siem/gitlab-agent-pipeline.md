---
title: "How to review a GitLab pipeline changed by a coding agent"
description: "Trace an agent's CI change through the job that ran, the user who triggered it and the target project's job token permissions."
order: 320
---

# How to review a GitLab pipeline changed by a coding agent

A coding agent opens a merge request to speed up the billing tests. One new job downloads a prebuilt test database from a private project called `fixtures`. The agent's account has no access to that project. Can a maintainer safely run the pipeline?

A failed download in the agent's pipeline doesn't settle the question. GitLab supplies each running job with a `CI_JOB_TOKEN`. Its access depends in part on who triggered the job. Before a maintainer starts the same script, check the maintainer's permissions and the target project's job token policy.

## Read the job that will run

Open the proposed commit and follow the `include` entries in `.gitlab-ci.yml`. Inspect the merged configuration and any scripts it calls. A short edit that changes a template reference can replace the entire download step. Check which jobs the rules select for a merge request, a push and a scheduled pipeline.

For the billing change, trace the database in both directions. Where does the job save the file it downloads from `fixtures`? Does that directory also appear in the job's artifact paths? A job that publishes its working directory for debugging can make the database available to everyone allowed to download the resulting artifact.

## Check access from the receiving end

In `fixtures`, inspect **Settings > CI/CD > Job token permissions**. Check whether the allowlist admits `billing` directly or through a group. Verify that the triggering user may read the artifact and that the job token permits the requested operation. An allowlist entry alone grants the user no new role.

If the pipeline already ran, save the job ID, commit SHA, triggering user and job trace. Check the job token authentication log in `fixtures`. A new authentication can take up to five minutes to appear, and the page shows at most 100 events. Download the CSV if the run falls outside that list.

An entry for `billing` confirms that a job token from that project authenticated. To distinguish concurrent pipelines, match the producing job's ID to the download in the consuming job's trace. Compare the checksum of the downloaded file with the expected artifact. If the trace records only the project name, keep the specific download unconfirmed.

## A failed token request can mislead a reviewer

Use [GitLab audit events](../ingestion/sources/gitlab-audit.md) to check administrative activity around the run. Substitute your group and project paths.

```query
_type=gitlab:audit details.entity_path=("example-org" "example-org/billing")
| sort created_at
| table created_at, id, details.entity_path, details.author_name, ecs.event.action, ecs.event.outcome
```

The samples show a project archive and a failed attempt to create a **group access token**. Neither event answers whether a job downloaded the database. GitLab issues the job token separately. Trailgrep's group collector also skips the separate project audit endpoint, so check the scope of your feed before drawing conclusions from an empty search.

For the first run, use an isolated project with synthetic test data and no deployment credentials. Restrict published artifacts to the test report. If a launcher loads secrets before the job starts, [check which vault items it gives the runner](1password-agent-vault.md). Have a maintainer review the exact CI revision before running it with broader access, and [record who approved it](ai-agent-audit-logs.md) alongside the pipeline ID.

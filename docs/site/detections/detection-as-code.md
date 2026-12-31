---
title: Detection as code
description: Keep detection rules in a git repository, test them in CI and deploy them to Trailgrep with one all-or-nothing sync.
order: 55
---

# Detection as code

Detection as code means your rules live in a git repository, changes go through review,
tests run before anything is merged, and the server is updated from the repository
instead of by hand. Use it as soon as more than one person writes rules, or as soon as
you want to know who changed a rule and why.

Trailgrep supports this with three parts: rule files that carry their own tests, a checker
that runs without a server, and a sync call that applies a whole repository at once.

## The shortest example

Upload an archive of the repository:

```bash
git archive --format=zip HEAD -o rules.zip
curl -X POST "http://127.0.0.1:8280/v1/rules/sync?commit=$(git rev-parse --short HEAD)" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/zip" \
  --data-binary @rules.zip
```

The call was run in the server code with an archive of two rule files, one new and one
changed. The `git` command was not part of that run. The answer:

```json
{
  "created": 1,
  "updated": 1,
  "deleted": 0,
  "unchanged": 0,
  "errors": [],
  "applied": true,
  "dry_run": false,
  "rules": 2,
  "files": 2,
  "tests": {"passed": 3, "failed": 0},
  "changes": {
    "created": ["docs.aws.root-console-login"],
    "updated": ["docs.okta.failed-sign-ins-by-address"],
    "deleted": []
  },
  "commit": "4f2a9c1",
  "synced_at": "2026-12-20T12:01:15.000Z"
}
```

## Lay out the repository

```text
rules/
  aws/
    root-console-login.yaml
    access-key-created-for-another-user.yaml
  okta/
    failed-sign-ins-by-address.yaml
  _drafts/
    idea.yaml
.github/
  workflows/
    rules.yaml
```

- One rule in each file, ending in `.yaml` or `.yml`. See [Writing a rule](writing-rules.md).
- When the repository has a `rules/` folder, only files inside it are read. Otherwise
  every YAML file is a candidate.
- Files whose name starts with `_` or `pack.`, and folders whose name starts with `.` or
  `_`, are skipped. A CI workflow under `.github/` is therefore not taken for a rule.
- The single top-level folder that hosting sites add to a downloaded archive is
  handled.

## Check in CI

Run the checker on every pull request. It validates each file and runs every inline
test, and it needs no server:

```bash
/usr/bin/python3 -m trailgrep.detect.check rules/ --strict --quiet
```

It exits with status 1 when a rule is invalid or a test fails. `--strict` also requires
each rule to have one test that expects an alert and one that expects none. See
[Testing rules](testing-rules.md).

With the command line tool installed, `trailgrep rules validate rules/` and
`trailgrep rules test rules/` do the same two steps and exit with status 3 on a failure.
See [Detection rules on the command line](../cli/rules.md).

Then ask the server what a sync would do, without doing it:

```bash
curl -X POST "http://127.0.0.1:8280/v1/rules/sync?dry_run=true" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/zip" \
  --data-binary @rules.zip
```

A dry run returns the same report with `"applied": false`. Post `changes` as a comment
on the pull request so that the reviewer sees which rules will be created, updated and
deleted.

## Deploy on merge

On the main branch, run the sync without `dry_run`. Use an [API key](../admin/api-keys.md)
whose role has `rules:promote`; a sync needs it because it can create active rules and
delete rules. Each sync is written to the audit log with the action `rule.sync`.

### All or nothing

A sync changes nothing unless everything is right:

1. The archive is read in memory. Nothing is written to disk.
2. Every file must parse and validate. Ids must be unique. A correlation rule must name
   rules that are in the archive or already on the server.
3. Every inline test must pass.
4. Then, in one transaction: new rules are created, changed rules are updated, and
   rules that an earlier sync created and this archive no longer holds are deleted.

One problem refuses the whole sync. This is the answer for an archive with one broken
file, from the server code:

```json
{
  "error": {
    "code": "invalid_rules",
    "message": "1 problem(s) in the archive; nothing was changed.",
    "errors": [
      {
        "file": "rules/aws/broken.yaml",
        "field": "query",
        "message": "does not parse: expected a stage name after `|`, found the end of the query (at character 22)"
      }
    ],
    "error_count": 1
  }
}
```

| `error.code` | Meaning |
|---|---|
| `invalid_rules` | A file does not validate, an id is used twice, or a correlation rule names an unknown rule |
| `tests_failed` | An inline test fails |
| `no_rules` | The archive holds no rule files |
| `unsafe_archive` | A member has an absolute path, a `..` part, a backslash or a control character in its name, or is a link or a device |
| `bad_archive` | The body is not a zip or tar archive |
| `too_large` | A size limit was passed |
| `rule_changed` | A rule of the archive, or one the sync would delete, was changed through the API while the sync checked the archive. Answered with 409 |

The stored rules are read before the tests run, and the tests take a while. A rule that
someone changes, deletes or creates through the API in that time is not the rule the
sync decided on. The sync is then refused with `rule_changed` and changes nothing: it
does not call a rule `unchanged` that no longer is what the archive says, and it does
not write over or delete a change it has not seen. `errors` names each such rule. Send
the same archive again.

### Options

| Query parameter | Default | Effect |
|---|---|---|
| `dry_run` | `false` | Validate and report, change nothing |
| `prune` | `true` | Delete rules that an earlier sync created and the archive no longer holds. Set `false` to only add and update |
| `skip_tests` | `false` | Do not run inline tests. For emergencies; the tests exist to stop a bad deploy |
| `commit` | none | Any text, usually the commit id. It is returned in the report, so that your CI log shows what was deployed |

The archive is the request body: a zip, or a tar file with or without gzip. Two other
forms are accepted for tools that cannot send a binary body: a `multipart/form-data`
upload with the archive as a file field, and JSON with the archive as base64 text in
`archive`.

## Rules made by hand and rules from the repository

A rule that a sync created carries `"managed_by": "sync"`. Only those rules are deleted
when they disappear from the repository. Rules created in the web app or through
`POST /v1/rules`, and rules installed from a [rule pack](rule-packs.md), are never
removed by a sync.

A sync applies the `status` in each file as written, because the caller has
`rules:promote`. That makes the repository the place where promotion is reviewed: a pull
request that changes `status: staging` to `status: active` is the promotion. See
[Staging and promotion](staging-and-promotion.md).

> **Warning** A synced rule can still be edited through the API or the web app. The next
> sync overwrites such an edit with the file from the repository. Agree that synced
> rules are changed only in the repository. Exceptions are separate records and are not
> touched by a sync; see [Tuning and exceptions](tuning-and-exceptions.md).

## Limits

| Limit | Value |
|---|---|
| Archive size | 50 MB |
| One rule file | 1 MB |
| All rule files together | 32 MB |
| Members in the archive | 20,000 |

- **The server does not pull from git.** There is no setting for a repository URL, no
  webhook receiver and no deploy key. Your CI system pushes the archive. This keeps
  repository credentials out of Trailgrep, and it means a merge is not deployed until the
  CI job runs. The command line tool can fetch a repository on the machine where it
  runs and push the result: `trailgrep rules sync` takes a folder, an archive or a git URL.
  That command was not run for this page.
- Sinks, lookup tables, dashboards and exceptions are not part of a sync. Only rule
  files are.
- A sync does not report drift. To see whether someone edited a synced rule by hand,
  run a dry run: such rules appear under `changes.updated`.
- The checker and the server must be the same version, or a rule that passes in CI can
  be refused by the server. Run the checker from the same release as the server.

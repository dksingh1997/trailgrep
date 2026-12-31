---
title: Staging and promotion
description: Run a new or changed rule on live data without alerting anyone, and promote it once its tests pass and its noise is known.
order: 30
---

# Staging and promotion

A rule has one of three statuses. `staging` is the one that makes safe changes possible:
a staging rule runs like an active one and records its detections, but it opens no
alert and nothing is delivered. You look at what it would have done, then promote it.

| Status | Evaluated | Detections recorded | Alerts and delivery |
|---|---|---|---|
| `active` | yes | yes | yes |
| `staging` | yes | yes, marked `status: staging` | no |
| `paused` | no | no | no |

Promotion is a separate permission, `rules:promote`. People with `rules:write` can write
and change rules; only people with `rules:promote` can make a rule alert. That gives
you review before production without a second tool.

## The shortest example

A user whose role has `rules:write` and not `rules:promote` creates a rule. The file
says nothing about status, which would mean `active`. The server code answered 201 with
the rule in staging and a note:

```json
{
  "id": "docs.aws.cloudtrail-logging-stopped",
  "status": "staging",
  "notes": [
    "Saved in staging. Making a rule active needs the permission rules:promote."
  ]
}
```

After a few days, someone with `rules:promote` promotes it:

```bash
curl -X POST http://127.0.0.1:8280/v1/rules/docs.aws.cloudtrail-logging-stopped/promote \
  -H "Authorization: Bearer $API_KEY"
```

The answer is the rule with `"status": "active"`.

## What staging shows you

Detections of a staging rule are in the `_detections` index with `status=staging`:

```query
_index=_detections rule_id=docs.aws.cloudtrail-logging-stopped status=staging | stats count() as detections by suppressed
```

Look at three things before you promote:

- **Volume.** How many detections a day that are not suppressed? That is the number of
  alerts the rule will open.
- **Groups.** Do a few values produce most of them? Add
  [exceptions](tuning-and-exceptions.md) for the expected ones.
- **Samples.** Open a few detections. Are they what the rule was written to find?

A [backtest](testing-rules.md) gives the same view for the past, without waiting.

## The rules of promotion

These hold whoever makes the change: the web app, the API or a sync.

| Action | With `rules:write` only | With `rules:promote` |
|---|---|---|
| Create a rule | Saved as `staging`, with a note | Saved with the status in the file |
| Change the name, description or tests of an active rule | Stays `active` | Stays `active` |
| Change what an active rule detects or where it alerts | Goes back to `staging`, with a note | Keeps the status in the file |
| Change only the `tags` or the `pack` of an active rule | Refused with 403 | Allowed, stays `active` |
| Promote a rule | Refused with 403 | Allowed when the rule's inline tests pass |
| Pause an active rule | Refused with 403 | Allowed |
| Send an active or paused rule to `staging` without changing what it detects | Refused with 403 | Allowed |
| Add an exception to an active rule | Refused with 403 | Allowed |
| Add an exception to a rule in staging or paused | Allowed | Allowed |
| Remove an exception | Allowed | Allowed |
| Delete a rule in staging | Allowed | Allowed |
| Delete a rule that is active or paused | Refused with 403 | Allowed |

"What a rule detects or where it alerts" means these fields: `query`, `window`, `every`,
`dedup`, `group_by`, `severity`, `sinks`, `alert`, for a correlation rule `type`,
`entity`, `within`, `sequence`, `all_of` and `any_of`, and for a first-seen rule
`fields`, `scope`, `baseline` and `learning`. It is every field of a rule except `tags`
and `pack`, and except the ones that only describe it: `name`, `description`,
`references`, `author`, `license`, `tests`, `origin`, `false_positives`, `data_sources`,
`investigation`, `response` and `version`. Nothing in Trailgrep decides by a describing
field what happens to an alert.

`tags` and `pack` do not say what a rule detects, and they are not a description
either. A [sink](sinks.md) takes or refuses alerts by their tags (`include_tags`,
`exclude_tags`), and a playbook can match on them. A
[maintenance window](tuning-and-exceptions.md) on a pack mutes every rule whose `pack`
names it. So a caller with `rules:write` only cannot change either on an active rule:
the request is refused with 403 and the rule stays as it is. The same tags in another
order are no change. A request that also changes what the rule detects is saved as a
whole and sends the rule back to `staging`, as the table says. On a rule in staging or
paused, `rules:write` is enough. An install of a rule pack follows the same rule: it
does not write the pack's name into an active rule for such a caller, and names the
rule under `errors`.

A caller with `rules:write` only cannot send an active or a paused rule to `staging` by
asking for that status: the request is refused with 403, as pausing is. Otherwise the
rule would become one that the same caller may delete. An active rule goes to `staging`
for such a caller only when the request changes what it detects, and the answer then
carries the note.

### A change sends an active rule back

The same user raised the threshold of an active rule from 4 to 6. The server code
answered 200:

```json
{
  "id": "docs.okta.failed-sign-ins-by-address",
  "status": "staging",
  "notes": [
    "The rule was active and what it detects changed, so it went back to staging. It keeps recording detections but raises no alerts until it is promoted."
  ]
}
```

> **Warning** From that moment the rule alerts nobody until it is promoted again. Agree
> on how changes get promoted, so that a well-meant tweak does not silence a rule for a
> week. A sync from a reviewed repository avoids the gap; see
> [Detection as code](detection-as-code.md).

Changing only the name of an active rule left it active.

### Promotion runs the tests

Promotion runs the rule's inline tests first. In the example above the author changed
the threshold and not the test, so the promotion was refused with 409:

```json
{
  "error": {
    "code": "tests_failed",
    "message": "1 inline test(s) of this rule fail, so it was not promoted.",
    "tests": [
      {
        "name": "one alert for the address that guesses",
        "message": "expected 1 alert(s), got 0; expected groups ['203.0.113.80'], got []"
      }
    ]
  }
}
```

A rule without tests is promoted without this check. Use the checker's `--strict` option
in CI to require tests; see [Testing rules](testing-rules.md).

### What is refused

A caller without the permission gets 403 and a message that names it:

```json
{
  "error": {
    "code": "forbidden",
    "message": "Pausing an active rule needs the permission rules:promote.",
    "needs": ["rules:promote"]
  }
}
```

### Two requests at the same moment

The table holds for two requests that arrive together as well, on one server or on
several servers that share a data directory. A change, a deletion and a new exception
are decided on the rule as it is stored at the moment they are written, not on what the
request read a moment earlier:

- A reviewer promotes a rule while its author deletes it. If the promotion is first, the
  deletion is refused with 403, because the rule is active by then. If the deletion is
  first, the promotion answers 404.
- A reviewer promotes or pauses a rule while its author renames it. The rename keeps the
  status that the reviewer set. An author who sends `status: active` for a rule that a
  reviewer has just paused gets `staging`, as for any rule that is not active.
- A revert keeps the status the rule has when the revert is written.

A promotion runs the tests first, which takes a moment. If the rule is changed in that
moment, what would become active is not what was tested. The promotion is then refused
with 409 and the rule is left as it is:

```json
{
  "error": {
    "code": "rule_changed",
    "message": "The rule docs.okta.failed-sign-ins-by-address was changed by another request at the same moment. It was not promoted by this one. Read the rule again and repeat the request if it is still wanted.",
    "rule": "docs.okta.failed-sign-ins-by-address"
  }
}
```

Read the rule again and promote it again if the change is what you want to alert on.
Two promotions of the same rule at the same moment are both answered with the active
rule.

## Version history and revert

Every change to a rule is kept as a version: who made it, when, and what changed. The
last 50 versions of each rule are kept, in `<data_dir>/detect.db`.

```bash
curl http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created-for-another-user/versions \
  -H "Authorization: Bearer $API_KEY"
```

The answer from the server code, after the severity of a rule was raised:

```json
{
  "items": [
    {"version": 2, "at": "2026-12-24T07:40:33.501290Z", "by": "detection_engineer-user",
     "change": "update", "current": true,
     "name": "IAM access key created for another user", "status": "active",
     "severity": "critical", "changed": ["severity"]},
    {"version": 1, "at": "2026-12-24T07:40:33.476848Z", "by": "system",
     "change": "create", "current": false,
     "name": "IAM access key created for another user", "status": "active",
     "severity": "high", "changed": []}
  ],
  "total": 2,
  "next": null,
  "kept": 50
}
```

| Request | Does | Permission |
|---|---|---|
| `GET /v1/rules/{id}/versions` | The versions, newest first. `limit` and `cursor` page through them | `rules:read` |
| `GET /v1/rules/{id}/versions/{n}` | One version with the whole rule as it was then | `rules:read` |
| `POST /v1/rules/{id}/revert` with `{"version": 1}` | Make the rule what it was in that version | `rules:write` |

`change` says how the version came about: `create`, `update`, `promote`,
`revert to version 1`, or the pack install or sync that wrote the rule. A revert is a
change like any other: it adds a new
version, is written to the audit log as `rule.revert`, and keeps the rule's status. As
with an edit, a caller without `rules:promote` who reverts what an active rule detects
sends the rule back to staging.

## Who has which permission

The built-in role `detection_engineer` has both `rules:write` and `rules:promote`. To
separate writing from promoting, create two roles: one with `rules:read` and
`rules:write` for authors, one that adds `rules:promote` for reviewers. See
[Roles and permissions](../admin/roles-and-permissions.md).

Every create, update, promote and delete of a rule is written to the audit log with the
actor; see [The audit index](../system-indexes/audit.md).

## Pack rules and synced rules

- Rules installed from a [rule pack](rule-packs.md) arrive in staging unless you ask
  for another status, and follow the same rules from then on.
- A [sync](detection-as-code.md) needs `rules:promote`, because it can create active
  rules. The status in each file is applied as written.

## Limits

- Staging is a status of one rule, not an environment. There is no separate copy of the
  data; a staging rule reads the same events as an active one.
- A staging rule that is a member of a correlation rule still feeds it. The correlation
  rule's own status decides whether that alerts.
- There is no approval workflow with named reviewers inside Trailgrep. Review happens in
  your repository, or by convention between the two roles.
- Promotion does not check noise. A rule with passing tests that fires 1,000 times a day
  can be promoted.

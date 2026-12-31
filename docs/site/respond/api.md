---
title: Playbooks API
description: Define playbooks, dry run them, request, approve, reject and cancel runs, and use the off switch over the REST API, with the permission each call needs.
order: 20
---

# Playbooks API

Use these routes to manage [playbooks](index.md) from a script, to start a run from
another system, or to build your own approval screen.

## The shortest example

A playbook needs a name and one step. Send this to `POST /v1/playbooks`:

```json
{
  "name": "Note the alert",
  "steps": [
    {
      "id": "note",
      "action": "add_alert_note",
      "params": {"note": "Containment requested for {{ alert.group.user }}"}
    }
  ]
}
```

The answer is 201 with the playbook and what the server filled in. Shortened to the
keys that were added:

```json
{
  "id": "pb_01makp69dm1sm2b661efd07db5",
  "trigger": "manual",
  "enabled": true,
  "max_runs_per_hour": 20,
  "approvals_required": 1,
  "requires_approval": false,
  "version": 1
}
```

Then see what a run for one alert would do, without doing it:
`POST /v1/playbooks/{id}/dry-run` with `{"alert_id": "alr_01makp69dmt0zh2q65065q6pcq"}`.
The one step of the answer, shortened:

```json
{
  "step": "note",
  "action": "add_alert_note",
  "risk": "low",
  "requires_approval": false,
  "status": "ready",
  "summary": "Add a note to the alert",
  "detail": {"note": "Containment requested for alice@example.com"},
  "error": null
}
```

The same body sent to `POST /v1/playbooks/{id}/run` answered 201 with a run whose
`status` was `succeeded`, because the step is low risk and nothing had to be approved.

## Routes

| Method and path | What it does | Permission |
|---|---|---|
| `GET /v1/playbooks` | List playbooks. Filters: `q`, `trigger`, `enabled`. Paging: `limit`, and `offset` or `cursor` | `settings:read` or `alerts:write` |
| `POST /v1/playbooks` | Create a playbook | `settings:write` |
| `GET /v1/playbooks/actions` | The [actions](actions.md) a step can name, with risk and settings | `settings:read` or `alerts:write` |
| `GET /v1/playbooks/templates` | The playbooks that ship as starting points | `settings:read` or `alerts:write` |
| `GET /v1/playbooks/settings` | The off switch, the approval expiry and how many runs wait for approval | `settings:read` or `alerts:write` |
| `PUT /v1/playbooks/settings` | Switch all response actions off or on, or change the approval expiry | `settings:write` |
| `GET /v1/playbooks/{id}` | One playbook. Secrets are shown as markers | `settings:read` or `alerts:write` |
| `PUT /v1/playbooks/{id}` | Replace a playbook | `settings:write` |
| `PATCH /v1/playbooks/{id}` | Change only the keys you send | `settings:write` |
| `DELETE /v1/playbooks/{id}` | Delete a playbook and cancel its unfinished runs | `settings:write` |
| `POST /v1/playbooks/{id}/dry-run` | Show what a run would send. Sends nothing | `alerts:write` |
| `POST /v1/playbooks/{id}/run` | Request a run | `alerts:write` |
| `GET /v1/playbooks/{id}/runs` | The runs of one playbook, newest first. Filters: `status`, `alert_id`. Paging: `limit`, `cursor` | `alerts:read` |
| `GET /v1/playbook-runs` | All runs, newest first. Filters: `playbook_id`, `status`, `alert_id`. Paging: `limit`, `cursor` | `alerts:read` |
| `GET /v1/playbook-runs/{id}` | One run with every step and the requests it sent | `alerts:read` |
| `POST /v1/playbook-runs/{id}/approve` | Approve a waiting run. Not for the requester, and once per person | `settings:write` |
| `POST /v1/playbook-runs/{id}/reject` | Reject a waiting run | `settings:write` |
| `POST /v1/playbook-runs/{id}/cancel` | Stop a run that has not finished | `alerts:write` |

Someone who may start a playbook may also read it, so that they can see what it does
before they run it.

Every route refuses what it does not read. A query parameter or a body field that is
not listed for the route answers 400 `invalid_request`, names it in `field` and lists
what the route takes in `accepted`:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "state is not a query parameter of this route; it accepts: playbook_id, status, alert_id, limit, cursor.",
    "field": "state",
    "accepted": ["playbook_id", "status", "alert_id", "limit", "cursor"]
  }
}
```

So a misspelled filter never returns the unfiltered list.

> **Note** The calls on this page were made against the route handlers in tests, including one test with the real server application and its database. They were not sent over HTTP to a running server, and every outgoing request went to a stand-in for the network.

## The action catalog

`GET /v1/playbooks/actions` answers `{"items": [...], "total": 28, "next": null}`. Each
item describes one action, so a form can be built from it. This is the item for
`crowdstrike.host.contain`, with three of its five settings left out here:

```json
{
  "name": "crowdstrike.host.contain",
  "label": "CrowdStrike: contain a host",
  "risk": "high",
  "requires_approval": true,
  "idempotent": false,
  "about": "Network-contains a host through the Falcon device actions API. The host keeps its connection to CrowdStrike and loses every other one until the containment is lifted.",
  "needs_alert": false,
  "undo": "crowdstrike.host.lift_containment",
  "outputs": ["device_id"],
  "params": [
    {
      "name": "cloud",
      "kind": "choice",
      "required": false,
      "secret": false,
      "help": "the Falcon cloud your tenant is in",
      "choices": ["us-1", "us-2", "eu-1", "us-gov-1"],
      "default": "us-1"
    },
    {
      "name": "client_secret",
      "kind": "secret",
      "required": true,
      "secret": true,
      "help": "the secret of that API client"
    }
  ]
}
```

| Key | Meaning |
|---|---|
| `risk`, `requires_approval` | `high` actions always wait for approval |
| `idempotent` | Whether a failed request is tried again |
| `needs_alert` | The action works only in a run for an alert |
| `undo` | The action that takes this one's change back, or `null` |
| `outputs` | The names a later step can read as `steps.<step id>.<name>` |
| `params` | The settings. `kind` is one of `text`, `host`, `template`, `secret`, `bool`, `int`, `choice`, `map`, `json`, `strings`. `choices` and `default` appear only when the setting has them |

## Templates

`GET /v1/playbooks/templates` answers `{"items": [...], "total": 2, "next": null}`. This
is the first item, with its `playbook` left out here:

```json
{
  "id": "contain-compromised-host",
  "name": "Contain a compromised host",
  "description": "Cuts a host off the network with CrowdStrike Falcon, after someone approves, and leaves a note on the alert before and after. Made for alerts whose rule groups by host name.",
  "for_alerts": "Rules that group by a host name, so that alert.group_value is the host. For other rules, start the run with input.hostname and change the hostname setting to {{ input.hostname }}.",
  "fill_in": [
    {"step": "contain", "setting": "cloud", "why": "the Falcon cloud your tenant is in"},
    {"step": "contain", "setting": "client_id", "why": "the id of a Falcon API client with the Hosts write scope"},
    {"step": "contain", "setting": "client_secret", "why": "the secret of that client, or keep the reference env:TRAILGREP_SECRET_CROWDSTRIKE and set that variable on the server"}
  ],
  "undo": "Run crowdstrike.host.lift_containment for the same host, or lift the containment in the Falcon console.",
  "requires_approval": true
}
```

`playbook` is a playbook body: `name`, `description`, `trigger` (`manual`), `enabled`
(`false`) and `steps`. Each step carries `label`, `risk`, `requires_approval` and
`idempotent`, as a stored playbook does when you read it. Change the settings named in
`fill_in` and send it to `POST /v1/playbooks`. The route takes no query parameters. The
other template has the id `block-attacking-address`.

## The playbook object

| Field | Type | Meaning |
|---|---|---|
| `name` | text, required | Unique among playbooks |
| `description` | text | What the playbook is for |
| `trigger` | text | `manual` (the default) or `alert` |
| `match` | object | For the `alert` trigger: any of `severity`, `rule_id`, `tags`, `source_type`, each a list |
| `steps` | list, required | One to 20 [steps](actions.md) |
| `enabled` | boolean | A disabled playbook cannot be run. Dry runs still work |
| `max_runs_per_hour` | number | 1 to 1000. The default is 20 |
| `approvals_required` | number | How many different people must approve a run: 1 to 5. The default is 1 |

The server adds these read-only fields: `id`, `version`, `requires_approval` (true when
any step waits for approval), `runs_30d`, `updated_by`, `saved_at`, `created_at` and
`updated_at`. Each step also gets `label`, `risk`, `idempotent` and `requires_approval`.
You can send all of them back as you read them.

A value that says something else than the server would is refused with 400, not
ignored:

- `id` in the body must be the id in the address, and a new playbook takes no `id`.
- `requires_approval` on the playbook is worked out from the steps. Set it on a step.
- `risk`, `label` and `idempotent` on a step are decided by the action.

The times, `updated_by` and `runs_30d` are written again on every save, so an older
value of those is let through. Any other unknown key is a 400 that names it.

`PUT` and `PATCH` accept `version`, the version you read. When someone else changed the
playbook in between, the call answers 409 and changes nothing. Changing a playbook
cancels its runs that have not finished.

## Dry run

`POST /v1/playbooks/{id}/dry-run` takes `alert_id` and `input`, both optional, and
nothing else:

```json
{
  "alert_id": "alr_01mak8bkyb9m5htajt1msqzfjs",
  "input": {"ticket": "INC-1"}
}
```

The answer:

```json
{
  "dry_run": true,
  "playbook_id": "pb_01mak8bkybcrj6jafr05z5scxg",
  "playbook_name": "Contain a taken-over Okta account",
  "playbook_version": 1,
  "alert_id": "alr_01mak8bkyb9m5htajt1msqzfjs",
  "input": {},
  "ok": true,
  "requires_approval": true,
  "respond_enabled": true,
  "playbook_enabled": true,
  "steps": []
}
```

`steps` holds one entry per step, in the shape described under "The run object"
below, with the status `ready` or `error`. `ok` is false
when any step has an `error`. `respond_enabled` and `playbook_enabled` tell you whether
a real run would be accepted right now.

A step is in `error` when it cannot be built for this run. The most common cause is a
placeholder with no value. The step's `error` names it and lists what is there:

```json
{
  "step": "note",
  "action": "add_alert_note",
  "status": "error",
  "error": "note cannot be filled in: alert.group_valu is not a field of the alert; available: group, group_field, group_value, id, rule_id, rule_name, severity, status, tags, time, title, url."
}
```

A placeholder is never filled with empty text. See "Values from the alert" in
[Response playbooks](index.md) for the names and for `default`.

`POST /v1/playbooks/{id}/run` with `"dry_run": true` does the same.

## Request a run

`POST /v1/playbooks/{id}/run`. All keys are optional:

| Key | Meaning |
|---|---|
| `alert_id` | The alert the run is for. Steps that work on an alert need it |
| `input` | An object of up to 20 values, each a short text or a number, for the `input` placeholders |
| `dry_run` | `true` turns the call into a dry run |

The call waits for the steps that can run now and answers 201 with the run and a
`Location` header. Read `status` to see where it stands:

| Status | Meaning |
|---|---|
| `succeeded` | Every step ran |
| `pending_approval` | A step waits for approval. Nothing more happens until someone decides, or until the run expires |
| `failed` | A step failed, and the steps after it were skipped. `error` says why |
| `cancelled` | The run was stopped before it finished |

A manual run whose steps cannot all be built, for example because of a placeholder with
no value, is refused with 400 `step_not_ready`. No run is recorded and nothing is sent:

```json
{
  "error": {
    "code": "step_not_ready",
    "message": "Step 1 (add_alert_note) cannot be built for this run: note cannot be filled in: alert.group_valu is not a field of the alert; available: group, group_field, group_value, id, rule_id, rule_name, severity, status, tags, time, title, url.",
    "step": "note"
  }
}
```

## The run object

```json
{
  "id": "run_01mak8bkydkp4w3k3y5jtg3aaa",
  "run_id": "run_01mak8bkydkp4w3k3y5jtg3aaa",
  "playbook_id": "pb_01mak8bkybcrj6jafr05z5scxg",
  "playbook_name": "Contain a taken-over Okta account",
  "playbook_version": 1,
  "status": "succeeded",
  "trigger": "manual",
  "requested_by": "tomas",
  "requester": {
    "kind": "user",
    "id": "usr_01mak8bkya39p6c4f6edrqk9s3",
    "user_id": "usr_01mak8bkya39p6c4f6edrqk9s3",
    "key_id": null,
    "name": "tomas"
  },
  "requested_at": "2026-12-21T12:00:00.000000Z",
  "time": "2026-12-21T12:00:00.000000Z",
  "touched_at": "2026-12-21T12:00:00.000000Z",
  "alert_id": "alr_01mak8bkyb9m5htajt1msqzfjs",
  "input": {},
  "requires_approval": true,
  "approvals_required": 1,
  "approvals": [
    {"by": "dana", "at": "2026-12-21T12:00:00.000000Z", "comment": "Confirmed with the user by phone"}
  ],
  "approvals_remaining": 0,
  "expires_at": null,
  "started_at": "2026-12-21T12:00:00.000000Z",
  "approved_by": "dana",
  "approver": {
    "kind": "user",
    "id": "usr_01mak8bkya2wz2xe9dqkcykgc4",
    "user_id": "usr_01mak8bkya2wz2xe9dqkcykgc4",
    "key_id": null,
    "name": "dana"
  },
  "approved_at": "2026-12-21T12:00:00.000000Z",
  "approval_comment": "Confirmed with the user by phone",
  "finished_at": "2026-12-21T12:00:00.000000Z",
  "version": 11,
  "updated_at": "2026-12-24T05:28:37.122744Z",
  "finished": true,
  "steps": []
}
```

`time` is when the run was requested and `touched_at` is when it last moved. For a run
requested with an API key, `requester.kind` is `api_key`, `key_id` names the key and
`user_id` names the user it belongs to.

The full status list is `running`, `pending_approval`, `approved`, `succeeded`,
`failed`, `rejected`, `cancelled` and `expired`. `finished` is true for the last five.
The `status` filter of the run lists takes each of them. A run that was rejected or
cancelled has `rejected_by` or `cancelled_by`, the time, and a `reason` when one was
given. `GET /v1/playbook-runs/{id}` also returns `alert`, the part of the alert the run
kept.

| Field | Meaning |
|---|---|
| `approvals_required` | How many different people must approve, copied from the playbook when the run was requested. For a waiting run it is never fewer than its version of the playbook asks for |
| `approvals` | The approvals given so far: who (`by`), when (`at`) and the `comment` |
| `approvals_remaining` | How many more are needed while the run waits. 0 in every other status |
| `approved_by` | Everyone who approved, joined with a comma, once the last approval is in. `approver` is the last one |
| `expires_at` | When a waiting run expires. `null` when the run is not waiting |
| `expired_at` | Only on an expired run: when it expired. `error` says how long it waited |

One entry of `steps`:

```json
{
  "step": "sessions",
  "name": null,
  "action": "okta.user.clear_sessions",
  "risk": "high",
  "requires_approval": true,
  "idempotent": true,
  "idempotency_key": "5a46972fb2d6a5e5cb35fd0f20d09332",
  "status": "succeeded",
  "attempts": 1,
  "started_at": "2026-12-21T12:00:00.000000Z",
  "finished_at": "2026-12-21T12:00:00.000000Z",
  "summary": "End the Okta sessions of alice@example.com in example.okta.com",
  "requests": [
    {
      "method": "DELETE",
      "url": "https://example.okta.com/api/v1/users/alice%40example.com/sessions?oauthTokens=true",
      "headers": {
        "Authorization": "[redacted]",
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": "trailgrep-respond/1"
      },
      "body": "",
      "body_bytes": 0,
      "sent": true,
      "status": 204
    }
  ],
  "detail": {"user": "alice@example.com", "domain": "example.okta.com"},
  "error": null
}
```

| Field | Meaning |
|---|---|
| `status` | `pending`, `awaiting_approval`, `running`, `succeeded`, `failed` or `skipped` |
| `attempts` | How many times the step was tried |
| `started_at` | When the step was started the last time |
| `first_started_at` | When the step was started the first time. It differs from `started_at` only when the step was repeated after the server was restarted or the run was taken over by another server process. It is missing until the step starts |
| `summary` | What the step does, in a sentence, with the values of this run |
| `requests` | Every request of the step with secrets masked. `sent` says whether it left the server, and `status` is the answer's status code |
| `error` | Why the step failed. Text from the other side is masked and cut short |

Before a step runs, `requests` already shows what it will send. This is what an
approver reads. In the lists of runs, each step has only its `status`, `summary`,
`risk` and `error`, and the run has no `alert`. Read one run to get the rest.

## Approve, reject, cancel

| Call | Body | Answers |
|---|---|---|
| `POST /v1/playbook-runs/{id}/approve` | `{"comment": "..."}`, optional | The run after its remaining steps ran. When more approvals are needed, the run still `pending_approval` with `approvals_remaining` |
| `POST /v1/playbook-runs/{id}/reject` | `{"reason": "..."}`, optional | The run, `rejected` |
| `POST /v1/playbook-runs/{id}/cancel` | `{"reason": "..."}`, optional | The run, `cancelled` |

Approval is refused with 403 when you asked for the run yourself. The answer says so:

```json
{
  "error": {
    "code": "forbidden",
    "message": "You asked for this run, so someone else must approve it.",
    "reason": "requester"
  }
}
```

An API key counts as its owner and as the person who created it. Someone who may manage
keys can create one in another user's name, so approving through such a key, or
approving a run that such a key asked for, is refused the same way with
`"reason": "requester_key"`. A key a person created for themselves counts as that person
only.

When the playbook asks for more than one approval, each must come from a different
person. A second approval by someone who already approved, or through a key that leads
back to them, is refused with 403 and `"reason": "already_approved"`. This also holds
when the two arrive at the same moment: the same click sent twice, a session and a key
of one person, or two server processes that share the data directory. Who has approved
is looked at again in the write that counts the approval, so one of the two is counted
and the other is refused, and the run keeps waiting for someone else.

A run that waited longer than the approval expiry cannot be approved. The call answers
409 `run_expired`, and the run is `expired` from then on, even when the timer had not
reached it yet.

A run counts the approvals its version of the playbook asks for, also when its own
record names fewer, which a run requested during a save could under an earlier release.
The first approval of such a run writes the right number into the run. If the run is of
a version of the playbook that is disabled, the call answers 409 `playbook_disabled`
and the run is cancelled.

## Settings

`GET /v1/playbooks/settings` answers:

```json
{
  "enabled": true,
  "reason": null,
  "changed_by": null,
  "changed_at": null,
  "version": 0,
  "approval_expiry_hours": 168,
  "waiting_for_approval": 0
}
```

`PUT /v1/playbooks/settings` takes any of these. A key you leave out keeps its value:

| Key | Meaning |
|---|---|
| `enabled` | `false` switches all response actions off, `true` switches them on |
| `reason` | Optional text shown with the off switch. It goes with `enabled` |
| `approval_expiry_hours` | How long a run may wait for approval: a whole number from 1 to 720 (30 days). The default is 168 (7 days) |

```json
{
  "enabled": false,
  "reason": "Okta maintenance window"
}
```

While it is off, `run` and `approve` answer 409 with `respond_disabled`, alert triggers
start nothing, and a run in progress is cancelled before its next step. Runs that wait
for approval stay waiting and can be approved after you switch it on again, unless they
expire first: the expiry keeps counting while the switch is off.

A new `approval_expiry_hours` applies to runs that already wait. Lowering it can expire
them at the next check, which comes within 30 seconds.

A key you leave out keeps the value that is stored at the moment your change is
written, not the value it had when your request arrived. Two changes of different keys
at the same moment therefore both hold: a change of `approval_expiry_hours` that was
on its way when someone switched all response actions off leaves them off.

`version` in the answer counts the changes: 0 while nothing was ever changed. Send it
back as `"version": N` to have a change refused when anyone changed the settings since
you read them. The answer is then 409 `version_conflict` with `expected` and `actual`,
and nothing is stored. Without `version` the keys you send are set whatever happened
in between.

## Errors

| Status | Code | When |
|---|---|---|
| 400 | `invalid_resource` | The playbook is wrong. `field` names the place, for example `steps.0.params.url` |
| 400 | `invalid_request` | A query parameter or a body field the route does not read (`field` names it, `accepted` lists what it takes), or a value of the wrong type |
| 400 | `step_not_ready` | A step cannot be built for this run, for example because a placeholder has no value. `step` names it. Nothing was sent |
| 403 | `forbidden` | You lack the permission, or you may not approve this run. `reason` is `requester`, `requester_key` or `already_approved` |
| 404 | `not_found` | No such playbook, run or alert |
| 409 | `version_conflict` | The `version` you sent is stale |
| 409 | `duplicate` | Another playbook has that name |
| 409 | `respond_disabled` | Response actions are switched off |
| 409 | `playbook_disabled` | The playbook is disabled. On an approval: the run is of a disabled version of the playbook, and it is cancelled |
| 409 | `not_pending_approval` | The run is not waiting for approval |
| 409 | `run_expired` | The run waited for approval longer than the expiry. It is now `expired` |
| 409 | `playbook_changed` | The playbook was changed or deleted after the run was requested. The run is cancelled |
| 409 | `run_finished` | You tried to cancel a run that has finished |
| 409 | `run_in_progress` | You tried to delete a playbook while one of its runs is sending a step |
| 409 | `secret_unreadable` | A secret of the playbook cannot be read, for example because its environment variable is gone |
| 429 | `rate_limited` | The playbook reached `max_runs_per_hour`. The answer carries `limit` and `window_seconds` |
| 503 | `service_unavailable` | The respond service is not running |

A failed step is not an error of the call. `run` and `approve` answer with the run, and
the run's `status` is `failed`.

## Differences from the first web app draft

The web app was drafted against sample answers before this API existed. Where they
differ, this page is right:

- A run that waits has the status `pending_approval`. The draft used
  `awaiting_approval`, which is now the status of the waiting *step*.
- A run is for an `alert_id` and optional `input`. The draft had a `target` with a kind
  and a value.
- A playbook has `trigger` and a separate `match`. The draft folded both into one
  object.
- The AWS action is `aws.iam.deactivate_access_key`. The draft called it
  `aws.iam.update_access_key`.
- A run has both `id` and `run_id`, with the same value, so either name works.

## Limits

- `run` and `approve` wait while steps run. With 20 steps, each allowed 60 seconds and
  three tries, a call can take many minutes. Keep playbooks short and timeouts low.
- Lists of runs return at most 200 per page.
- There is no route to approve part of a run, to edit a run, or to run one step alone.
- An expired run is stored with the status `expired` and an `expired_at` time when the
  metadata store accepts that status. A store that does not know `expired` gets the run
  as `cancelled` with `expired_at`, and runs that expired on such a store stay that way.
  These routes show and filter both as `expired`. Only someone who reads the store
  directly, in an export or a backup, sees the difference.
- Runs are kept. There is no cleanup of old runs and no route to delete one.

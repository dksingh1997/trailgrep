---
title: Response playbooks
description: Define a playbook of response steps, try it with a dry run, run it for an alert, and approve the high-risk steps, with the safeguards that apply to every run.
order: 1
---

# Response playbooks

A playbook is a short list of steps to take when something needs a response: note the
alert, open a case, tell a channel, suspend the account. Use one when you take the same
steps for the same kind of alert again and again, and you want them taken the same way
each time, with a record of who asked and who approved.

Steps that change something outside Trailgrep, such as suspending a user, are high risk.
They never run on one person's say-so: a second person must approve the run first.

## The shortest example

This playbook notes the alert, suspends the Okta user the alert is about, and ends that
user's sessions. Send it to `POST /v1/playbooks`:

```json
{
  "name": "Contain a taken-over Okta account",
  "description": "Notes the alert, suspends the user and ends their sessions.",
  "trigger": "manual",
  "steps": [
    {
      "id": "note",
      "action": "add_alert_note",
      "params": {"note": "Containment requested by {{ run.requested_by }} for {{ alert.group.user }}."}
    },
    {
      "id": "suspend",
      "action": "okta.user.suspend",
      "params": {
        "domain": "example.okta.com",
        "api_token": "env:TRAILGREP_SECRET_OKTA_TOKEN",
        "user": "{{ alert.group.user }}"
      }
    },
    {
      "id": "sessions",
      "action": "okta.user.clear_sessions",
      "params": {
        "domain": "example.okta.com",
        "api_token": "env:TRAILGREP_SECRET_OKTA_TOKEN",
        "user": "{{ alert.group.user }}",
        "revoke_tokens": true
      }
    }
  ]
}
```

**1. Try it.** `POST /v1/playbooks/{id}/dry-run` with `{"alert_id": "..."}` builds every
step for that alert and sends nothing. The `suspend` step comes back like this:

```json
{
  "step": "suspend",
  "action": "okta.user.suspend",
  "risk": "high",
  "requires_approval": true,
  "idempotent": false,
  "status": "ready",
  "summary": "Suspend the Okta user alice@example.com in example.okta.com",
  "requests": [
    {
      "method": "POST",
      "url": "https://example.okta.com/api/v1/users/alice%40example.com/lifecycle/suspend",
      "headers": {
        "Authorization": "[redacted]",
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": "trailgrep-respond/1"
      },
      "body": "",
      "body_bytes": 0,
      "sent": false
    }
  ],
  "error": null
}
```

**2. Run it.** `POST /v1/playbooks/{id}/run` with the same body answers 201. The note is
added at once, because it is low risk. The run then stops and waits:

```json
{
  "id": "run_01mak8bkydkp4w3k3y5jtg3aaa",
  "status": "pending_approval",
  "requested_by": "tomas",
  "steps": [
    {"step": "note", "status": "succeeded"},
    {"step": "suspend", "status": "awaiting_approval"},
    {"step": "sessions", "status": "pending"}
  ]
}
```

**3. Approve it.** Someone else, who holds `settings:write`, looks at the run and sends
`POST /v1/playbook-runs/{run_id}/approve` with an optional comment. The remaining steps
run in order and the call answers with the finished run:

```json
{
  "id": "run_01mak8bkydkp4w3k3y5jtg3aaa",
  "status": "succeeded",
  "requested_by": "tomas",
  "approved_by": "dana",
  "approval_comment": "Confirmed with the user by phone",
  "finished": true
}
```

The three answers above are shortened; [the API page](api.md) lists every field.

> **Note** This example was run in tests through the route handlers with a stand-in for the network, which recorded the two requests to `example.okta.com` and answered them. Nothing was sent to Okta. No action on this page has been tried against the real service.

## Start from a template

Two playbooks ship as starting points. `GET /v1/playbooks/templates` returns them:

| Template | What it does |
|---|---|
| Contain a compromised host | Adds a note to the alert, network-contains the host in CrowdStrike Falcon, then adds a note with the device id |
| Block an attacking address | Adds a note to the alert, adds the address to an AWS WAF IP set, then adds a note with the address and the set |

Each template has a `playbook` that you send to `POST /v1/playbooks`, and a `fill_in`
list that names the settings you must change to your own first: the account, the IP
set, the credentials. A secret is a reference to an environment variable of the server,
such as `env:TRAILGREP_SECRET_CROWDSTRIKE`, and holds nothing until you set it. Both
templates start by hand and are created disabled. In both, the step that changes
something outside Trailgrep waits for approval, as every high-risk step does.

A template is not a playbook. Nothing runs until you create a playbook from it, enable
it and someone runs it. In a test, the host template was created as it ships, filled in,
run for an alert grouped by host name, and approved by a second person. The alert then
held these two notes:

```text
Containment of the host web-07.example.com was requested by tomas.
The host web-07.example.com is network-contained in CrowdStrike Falcon (device 0123456789abcdef0123456789abcdef). Lift the containment when the host is clean.
```

## Steps and risk

Each step names an action. Every action declares its risk:

| Risk | Actions | What happens |
|---|---|---|
| `low` | `add_alert_note`, `close_alert`, `create_case`, `add_to_lookup`, `notify`, `jira.create_issue`, `github.create_issue`, `pagerduty.create_incident` | Runs as soon as the run reaches it |
| `high` | `webhook` and every identity, cloud, host and network action | Waits for approval. You cannot switch this off |

You can make a low-risk step wait as well with `"requires_approval": true` on the step.
[Actions](actions.md) describes each action and its settings.

Steps run in order, one at a time. When a step fails, the run stops there: the steps
after it are marked `skipped` and the run is `failed`. Nothing is undone.

The actions that contain a host or block an address have a companion that takes the
change back, such as `crowdstrike.host.lift_containment` for
`crowdstrike.host.contain`. Put the companion in a playbook of its own and run it when
the investigation is over. [Actions](actions.md) has a table of what each action
changes and how to undo it.

## Approval

- A run waits at the first step that needs approval. Steps before it have already run.
- One approval covers the rest of the run, so the approver sees every remaining step,
  with the requests it will send, before deciding.
- The approver must hold `settings:write` and must not be the person who asked for the
  run. An API key counts as the user it belongs to and as the person who created it, so
  a key made in a colleague's name does not turn one person into two.
- A playbook can ask for more than one approver: set `approvals_required` from 1 to 5
  (1 unless you set it). The run keeps waiting until that many different people have
  approved. Each person counts once, and the requester never counts.
- A waiting run expires. If nobody approves it within 7 days, Trailgrep marks it `expired`,
  writes an audit record, and it can no longer be approved: request a new run. Change
  the limit with `PUT /v1/playbooks/settings` and `{"approval_expiry_hours": 72}`, from
  1 hour to 30 days (720 hours). The time counts from the moment the run started
  waiting; an approval that is not the last one needed does not restart it.
- The approval is for the playbook as it was when the run was requested. If the playbook
  is changed or deleted while a run waits, the run is cancelled and you request a new
  one.
- A run is made from one version of the playbook: its steps, how many people must
  approve it, whether it is enabled and how often it may run all come from the same
  saved version. A run that is requested at the moment the playbook is saved is either
  a run of the earlier version, which the save cancels, or a run of the saved version
  with everything the saved version asks for. It is never a mix of the two.
- Releases before this one could record such a mix, and a run of that kind may still
  be waiting when you upgrade. A waiting run that names fewer approvers than its
  version of the playbook asks for is held to the number the playbook asks for: it is
  shown with that number and waits until that many different people have approved. If
  one person had already approved it and the server stopped before it carried on, it
  waits again and that approval still counts. A run of a version of the playbook that
  is disabled is cancelled when someone tries to approve it or when the server carries
  it on. A run that was already carried out stays as it is.
- `POST /v1/playbook-runs/{run_id}/reject` ends a waiting run without running anything
  more. Anyone with `alerts:write`, such as the person who asked, can `cancel` a run
  that has not finished.

## Triggers

| Trigger | When the playbook runs |
|---|---|
| `manual` | When someone with `alerts:write` runs it, for an alert or with `input` values |
| `alert` | By itself, for each new open alert that fits its `match` |

A playbook with the `alert` trigger needs a `match` with at least one of these keys. An
alert must fit all the keys you give:

```json
{
  "trigger": "alert",
  "match": {
    "severity": ["high", "critical"],
    "rule_id": ["okta.*"],
    "tags": ["account-*"],
    "source_type": ["okta:system"]
  }
}
```

| Key | The alert fits when |
|---|---|
| `severity` | Its severity is one of the listed ones |
| `rule_id` | The id of the rule that raised it fits one of the patterns |
| `tags` | At least one of its tags fits one of the patterns |
| `source_type` | At least one of its sample events has a source type that fits one of the patterns, such as `aws:cloudtrail` or `aws:*` |

`rule_id`, `tags` and `source_type` accept `*` as a wildcard. An alert that keeps no
sample events fits no `source_type`. Trailgrep looks for new alerts every 30 seconds. It
runs the playbook once per alert, only for alerts raised after the playbook was last
saved and within the last hour, so saving a playbook never acts on old alerts. That
holds for a save made while Trailgrep is working through the alerts as well: it starts
nothing more for the playbook as it was, and looks again 30 seconds later with the
saved match and steps. Once per alert also holds when two worker processes look at the
same moment, as can happen when one takes over from the other: the run is created by
one of them, and each step of a run is carried out by the process that took it.

Such a run is requested by `system`. Its low-risk steps run at once; its high-risk steps
still wait for a person to approve them.

An alert that [a check of past data](../detections/retro-hunt.md) opened with
`open_alerts` is an alert like any other here, whether the check was asked for through
the API or by an AI agent with the `backtest_rules` tool. A playbook that fits it starts
when the alert is dated within the last hour and after the playbook was last saved. Its
low-risk steps then run, a `notify` step included, also when the check was not asked to
send the alerts it opens to a sink. Keep that in mind when you give a role
`alerts:write`.

> **Note** This path is tested from end to end on the server application with a stand-in for the search engine and for the network: one event goes into detection, the rule raises an alert, the playbook starts, its note and its `notify` message are delivered, and its `webhook` waits until a person approves.

## Values from the alert

Text settings are templates. They use the same `{{ name }}` placeholders as
[alert formatting](../detections/alert-formatting.md), with these names:

| Name | Holds |
|---|---|
| `alert` | The alert the run is for. The fields are listed below |
| `input` | The `input` object sent with a manual run: up to 20 short texts or numbers |
| `run` | `id`, `requested_by`, `requested_at`, `trigger` |
| `playbook` | `id`, `name` |
| `steps` | What earlier steps of this run gave back, as `steps.<step id>.<name>`. See "What a step gives back" in [Actions](actions.md) |

The fields of `alert`:

| Field | Holds | Has no value when |
|---|---|---|
| `alert.id` | The id of the alert | |
| `alert.rule_id`, `alert.rule_name` | The rule that raised it | |
| `alert.severity` | `info`, `low`, `medium`, `high` or `critical` | |
| `alert.status` | `open`, `acknowledged` or `closed` | |
| `alert.title` | The alert's title | |
| `alert.time`, `alert.created_at` | When it was raised | |
| `alert.window_start`, `alert.window_end` | The period the rule looked at | |
| `alert.count` | How many events matched | |
| `alert.detection_id` | The id of the detection behind it | |
| `alert.group` | The rule's `group_by` values by field name, for example `alert.group.user` | The rule has no `group_by` |
| `alert.group_field` | The name of the `group_by` field. Several are joined with a comma | The rule has no `group_by` |
| `alert.group_value` | This alert's value of that field. Several are joined with a comma | The rule has no `group_by` |
| `alert.tags` | The rule's tags, a list | The rule has no tags |
| `alert.fields` | The fields the rule's alert block defines | The rule defines none |
| `alert.source_type` | The source type of its sample events, such as `aws:cloudtrail`. Several are joined with a comma; `alert.source_types` is the list | The alert keeps no sample events |
| `alert.case_id` | The case the alert is in | The alert is in no case |
| `alert.assignee` | Who the alert is assigned to | Nobody is assigned |
| `alert.url` | The address of the alert's page | The server's `public_url` is not set |

Sample events themselves are not included.

### A placeholder with no value is an error

A placeholder must name something that has a value for this run. When it does not, the
step is not built with empty text in its place. It is an error that names the setting
and the placeholder. For a name that is not a field of the alert, such as a misspelled
one, it lists the fields this alert has:

```text
note cannot be filled in: alert.group_valu is not a field of the alert; available: group, group_field, group_value, id, rule_id, rule_name, severity, status, tags, time, title, url.
```

For a field from the table above that this alert happens to lack, it says why and what
to write:

```text
note cannot be filled in: alert.assignee has no value for this alert (the alert is not assigned to anyone); write {{ alert.assignee | default("...") }} to allow that.
```

- A dry run shows that step with `"status": "error"` and the message, and answers with
  `"ok": false`.
- A manual run is refused with 400 `step_not_ready` before anything is sent.
- A run started by an alert has nobody to refuse, so it is recorded as `failed` before
  anything is sent: that step is `failed`, every other step is `skipped`, and the run's
  `error` holds the message.

To allow a value to be missing, say what to use instead with `default`:

```text
Assigned to {{ alert.assignee | default("nobody") }}
```

`default` is the only way. A condition such as `{% if alert.case_id %}` may name
something that has no value; only the text that is printed is checked.

One name is empty on purpose: `run.id` in a dry run, because a dry run records no run.
It is filled in for a real run.

A value from an alert can never choose where a request goes. In a `webhook` address the
scheme and the host must be plain text, and in the identity and cloud actions the host
is fixed or is a setting that takes no placeholders.

## Secrets

Tokens and keys in a step are encrypted when the playbook is saved, and are never
returned: reading a playbook shows a marker in their place. To avoid sending a secret at
all, refer to one the server already has, such as `env:TRAILGREP_SECRET_OKTA_TOKEN`. See
[secrets](../admin/secrets.md).

Run records and dry runs show every request with secrets replaced by `[redacted]`. That
covers the `Authorization` header, signed headers, tokens in a body, and any token an
identity provider returned during the run.

## Safeguards on every run

| Safeguard | What it does |
|---|---|
| Dry run | Builds every step for a given alert and shows the requests, without sending anything or changing anything |
| Off switch | `PUT /v1/playbooks/settings` with `{"enabled": false}` stops all response actions. No run starts and no further step of a running run starts. Dry runs still work |
| Approval expiry | A run that waits for approval longer than `approval_expiry_hours` (168 unless you set it, from 1 to 720) becomes `expired` and cannot be approved |
| Strict placeholders | A placeholder with no value is an error for that step. No step is ever built with empty text where a value was meant to be |
| Rate limit | A playbook runs at most `max_runs_per_hour` times in an hour (20 unless you set it, at most 1000). A request over the limit answers 429 |
| Timeout | Each request a step sends is given `timeout_seconds` (15 unless you set it, from 1 to 60) |
| Retries | A request that failed in a way that may be temporary is tried up to 3 times, and only when the action is safe to repeat. An action that is not, such as `okta.user.suspend`, is tried once |
| Idempotency key | Every step of every run has its own key, recorded on the run. `webhook` sends it as the `Idempotency-Key` header |
| Address checks | Requests go to `https` addresses only, and never to private, loopback or link-local addresses, unless a `webhook` step says otherwise |
| Interrupted steps | If the server stops while a step is running, the step is tried again only when the action is safe to repeat and the run may still go on. Otherwise the run fails and says that the outcome is unknown |
| One process per step | A step is carried out by the server process that started it, and that process alone records how it ended. See "A step that takes long, and a server that stops" below |

### A step that takes long, and a server that stops

A step can take minutes: three attempts of up to 60 seconds each, or one slow answer.
While a step is on its way, the process that started it says so every 30 seconds. A run
is taken for interrupted only when nothing has been heard of it for 180 seconds: no step
started or ended, and no process said that it is still working on one. Then another
server process, the one that runs the timer, takes the run over. It tries the step
again when the action is safe to repeat. Otherwise it ends the run as failed and says
that the outcome is unknown.

It also ends the run as failed when the step may not be sent any more: response actions
were switched off in the meantime, or the playbook was changed. A step that was on its
way is then `failed` with its outcome unknown and the reason it was not repeated. It is
never `skipped`, because its request may have arrived. Steps that had not started are
`skipped`.

So a step that is slow in a server that is alive is neither sent a second time nor
written off. The timer also looks again at the moment it takes a run over: a run that
was touched since the timer first read it is left alone.

A process that was held up for longer than that (a machine that was suspended, a store
that could not be written) can come back to a step that was taken over in the meantime.
It ends the attempt it is in and starts nothing more: it does not try the step again,
even after a failure that may pass, and it starts no step after it. What it then finds
out changes nothing in the run: the run shows what the process that took the step over
recorded. The audit log keeps the late result as a `playbook_run.step` event with
`step_status: late`, and `late_outcome` says whether that request `succeeded` or
`failed`. Look for it when a run failed with "outcome unknown": it tells you what
happened at the target after all.

Two environment variables set the two times. They are read when the server starts.

| Variable | Default | Meaning |
|---|---|---|
| `TRAILGREP_RESPOND_STALE_SECONDS` | `180` | How long a run in progress may go without a sign of life before it is taken over. From 30 to 86400 (a day) |
| `TRAILGREP_RESPOND_HEARTBEAT_SECONDS` | `30` | How often the process that carries a step out says that it is alive. From 1 to a third of the stale time: a larger value is cut to that |

Set them to the same values on every server process that shares the data directory.
All of this holds when every server process on the data directory runs this release: a
process of an earlier release neither says that it is alive nor leaves a step it lost
alone.

Each sign of life is a write of the run, and the audit log has it like every other
write of a run: a `playbook_run.update` event that changed `touched_at` only and whose
`detail.reason` is `heartbeat`. A step that ends within 30 seconds writes none.

## The audit trail

Every change of state writes an event to the [audit log](../system-indexes/audit.md):

| Event | When |
|---|---|
| `playbook.create`, `playbook.update`, `playbook.delete` | A playbook is defined, changed or removed |
| `playbook.dry_run` | Someone tries a playbook |
| `playbook_run.request` | A run is asked for. Refused requests are recorded as `denied` with the reason |
| `playbook_run.step` | A step starts, and again when it succeeds or fails. With `step_status: late`: a process ended a step that had been taken over from it, and the run was not changed |
| `playbook_run.pending_approval` | A run starts waiting |
| `playbook_run.approve`, `playbook_run.reject`, `playbook_run.cancel` | Someone decides. A refused approval, for example by the requester, is recorded as `denied` |
| `playbook_run.expire` | A run waited for approval longer than the limit. The record holds the limit in hours |
| `playbook_run.finish` | A run ends |
| `playbook_run.recover` | A run that nothing was heard of for 180 seconds is taken over |
| `respond.switch` | The off switch is used, or the approval expiry is changed |

## Permissions

| To do this | You need |
|---|---|
| Read playbooks and the list of actions | `settings:read` or `alerts:write` |
| Create, change or delete a playbook, use the off switch | `settings:write` |
| Dry run, run, cancel a run | `alerts:write` |
| Read runs | `alerts:read` |
| Approve or reject a run | `settings:write`, and you are not the requester |

With the built-in roles, an analyst can run playbooks and an admin can define and
approve them. See [roles and permissions](../admin/roles-and-permissions.md).

A run keeps the title and the group values of its alert. A caller with a limited data
scope therefore starts a run only for an alert they see with nothing withheld, and sees
a run only when they see its alert that way. A run with no alert is shown to the person
who asked for it. Any other run answers 404. See [Data scope](../admin/data-scope.md).

## Limits

- No action has been tested against the real Okta, Entra ID, Google Workspace, AWS,
  GitHub, CrowdStrike, SentinelOne, Cloudflare, Jira or PagerDuty service. The requests
  are built from each vendor's public API documentation and tested against a stand-in.
  Try each playbook against a test account before you rely on it.
- A run is never undone by itself. The containment actions have a companion action that
  takes the change back, and you run it in another playbook. The identity actions have
  none: a playbook that suspends a user does not know how to restore them.
- A step can read what an earlier step gave back only from the actions that give
  something back: the ticket actions and the containment actions. The other actions
  share only the alert and the input.
- The two templates are starting points for CrowdStrike Falcon and AWS WAF. There is no
  template for the other actions.
- A playbook starts by hand or for a new alert. It cannot start when a case is created
  or when a case changes status.
- There are no branches, loops or waits. A playbook is a straight list of at most 20
  steps.
- An approval covers all remaining steps of a run. You cannot approve step by step.
- `approvals_required` counts people, not roles: you cannot ask for one approver from
  each of two teams.
- The expiry is one setting for all playbooks. It is checked every 30 seconds, and again
  when someone tries to approve.
- The store keeps an expired run with the status `expired` and an `expired_at` time. A
  store that does not accept that status keeps the run as `cancelled` with `expired_at`
  in its place, and runs that expired on such a store stay that way. The API shows and
  filters both as `expired`, but a tool that reads the store directly can see
  `cancelled` on an expired run.
- In a dry run, `run.id` is empty and the `Idempotency-Key` header of a `webhook` holds
  a stand-in value, because no run exists yet. Everything else is what a run would send.
- The off switch and a changed playbook stop the *next* step. A request that is already
  on its way is not recalled.
- `notify` is sent once. If the sink does not accept the message, the step fails.
- AWS actions work in the standard AWS partition only, not in GovCloud or China.
- Whoever may define playbooks can refer to any `env:TRAILGREP_SECRET_*` value the server
  allows. Give `settings:write` only to people you would trust with those secrets.

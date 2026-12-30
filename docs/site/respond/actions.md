---
title: Playbook actions
description: Look up every action a playbook step can use, its risk, its settings, the request it sends and whether it is safe to repeat.
order: 10
---

# Playbook actions

A step of a [playbook](index.md) names one action and gives its settings in `params`.
This page lists the actions. `GET /v1/playbooks/actions` returns the same list, so a
form or a script can read it from the server.

## The shortest example

The smallest step has an `id`, an `action` and the settings of that action. This one
adds a note to the alert the run is for:

```json
{
  "id": "note",
  "action": "add_alert_note",
  "params": {"note": "Containment requested for {{ alert.group.user }}"}
}
```

Read the playbook back and the step holds what the server and the action added:

```json
{
  "id": "note",
  "action": "add_alert_note",
  "params": {"note": "Containment requested for {{ alert.group.user }}"},
  "timeout_seconds": 15,
  "requires_approval": false,
  "label": "Add a note to the alert",
  "risk": "low",
  "idempotent": false
}
```

For an alert grouped by the user `alice@example.com`, a dry run showed the note as
`Containment requested for alice@example.com`.

## A step

```json
{
  "id": "suspend",
  "name": "Suspend the user in Okta",
  "action": "okta.user.suspend",
  "timeout_seconds": 15,
  "params": {
    "domain": "example.okta.com",
    "api_token": "env:TRAILGREP_SECRET_OKTA_TOKEN",
    "user": "{{ alert.group.user }}"
  }
}
```

| Key | Meaning |
|---|---|
| `id` | A short name, unique in the playbook: lower-case letters, digits, `_` and `-` |
| `name` | Optional text shown in place of the id |
| `action` | One of the actions below |
| `params` | The settings of the action |
| `timeout_seconds` | How long each request of the step may take: 1 to 60, 15 when left out |
| `requires_approval` | `true` makes a low-risk step wait for approval. `false` on a high-risk action is refused |

The server adds `label`, `risk` and `idempotent` to each step when you read a playbook.
The action decides them. You can send them back as you read them. A different value,
such as `"risk": "low"` on a high-risk action, is refused with a 400 that says what the
action's value is. To make a step wait for approval, set `requires_approval`.

Settings marked "A template" below take placeholders such as `{{ alert.group_value }}`.
A placeholder that has no value for the run is an error for the step, not empty text.
See "Values from the alert" in [Response playbooks](index.md) for the names you can
use and how to give a default.

## All actions

| Action | Risk | Safe to repeat | What it does |
|---|---|---|---|
| `add_alert_note` | low | no | Adds a note to the alert the run is for |
| `close_alert` | low | yes | Closes the alert the run is for |
| `create_case` | low | no | Opens a case and links the alert to it, or adds a note to the case the alert is already in |
| `add_to_lookup` | low | no | Appends a row to a lookup table |
| `notify` | low | no | Sends a message through a sink |
| `webhook` | high | you decide | Sends one HTTP request to an address you choose |
| `okta.user.suspend` | high | no | Suspends an Okta user |
| `okta.user.clear_sessions` | high | yes | Ends an Okta user's sessions |
| `entra.user.disable` | high | yes | Disables an Entra ID user |
| `entra.user.revoke_sessions` | high | yes | Revokes an Entra ID user's sessions |
| `google.user.suspend` | high | yes | Suspends a Google Workspace user |
| `aws.iam.deactivate_access_key` | high | yes | Sets an IAM access key to inactive |
| `aws.iam.attach_deny_all` | high | yes | Attaches the AWS managed deny-all policy to an IAM user or role |
| `github.org.remove_member` | high | no | Removes a member from a GitHub organization |
| `crowdstrike.host.contain` | high | no | Cuts a host off the network, except from CrowdStrike |
| `crowdstrike.host.lift_containment` | high | no | Gives a contained host its network back |
| `sentinelone.agent.disconnect` | high | no | Puts an endpoint in network quarantine |
| `sentinelone.agent.reconnect` | high | no | Ends the network quarantine of an endpoint |
| `cloudflare.block_ip` | high | yes | Adds a block rule for an address, for an account or a zone |
| `cloudflare.unblock_ip` | high | yes | Deletes the block rules for an address |
| `aws.waf.block_ip` | high | yes | Adds an address to a WAF v2 IP set |
| `aws.waf.unblock_ip` | high | yes | Takes an address out of a WAF v2 IP set |
| `aws.ec2.isolate_instance` | high | no | Replaces an instance's security groups with a quarantine group |
| `aws.ec2.restore_instance` | high | yes | Puts an instance's security groups back |
| `aws.iam.revoke_role_sessions` | high | yes | Denies everything to a role's sessions issued before now |
| `jira.create_issue` | low | no | Creates a Jira issue and gives its key and address to the run |
| `github.create_issue` | low | no | Creates a GitHub issue and gives its number and address to the run |
| `pagerduty.create_incident` | low | no | Opens a PagerDuty incident and gives its number and address to the run |

"Safe to repeat" decides two things. A failed request is tried again, up to 3 times in
all, only for an action that is safe to repeat and only when the failure may be
temporary: a timeout, a dropped connection, or an answer of 408, 429 or 500 and above.
And a step that was interrupted by a server restart is picked up again only when the
action is safe to repeat and the run may still go on. A step that is merely slow is not
interrupted: see "A step that takes long, and a server that stops" in
[Response playbooks](index.md).

> **Note** Every action that calls a vendor was written from that vendor's public API documentation and tested against a stand-in for the network that checks the method, the address, the headers and the body. None of them has been sent to the real service. Try each one against a test account first. "What each action changes and how to undo it" below lists them.

## Actions inside Trailgrep

These change only Trailgrep's own records. They are low risk and need no credentials.

### add_alert_note

Adds a note to the thread of the alert. The run must be for an alert.

| Setting | Required | Meaning |
|---|---|---|
| `note` | yes | The text of the note. A template |

### close_alert

Closes the alert. An alert that is already closed is left alone, so the step can be
repeated.

| Setting | Required | Meaning |
|---|---|---|
| `resolution` | no | `true_positive`, `false_positive`, `benign` or `duplicate` |
| `note` | no | A note added when the alert is closed. A template |

The step's `detail` holds `"closed": true` when it closed the alert and
`"already_closed": true` when it found it closed. It looks and closes in one write, so
this also holds when an analyst or another run closes the alert at the same moment: of
the two, one closes it, and the step never puts its verdict and its note on an alert
that somebody else has just closed.

### create_case

Opens a case. When the run is for an alert, the alert is linked to the case.

| Setting | Required | Meaning |
|---|---|---|
| `title` | yes | The title of the case. A template |
| `description` | no | A template |
| `severity` | no | `info`, `low`, `medium`, `high` or `critical`. The alert's severity when left out |
| `tags` | no | A list of texts |
| `link_alert` | no | `false` leaves the alert unlinked |

An alert belongs to one case at a time. When the alert is already in a case and
`link_alert` is not `false`, the step opens no second case. It adds a note to the
existing case that names the playbook, the run and the title the new case would have
had, with the description under it. The step succeeds, and its summary says so:

```text
Alert alr_01makgjs23qe21zfbgknc2ezyn is already in case case_01makgjs35zh275e4w6aanrqp4 (Takeover: alice@example.com): add a note there and open no new case
```

The step's `detail` holds the `case_id`, the case's `title` and `"existing_case": true`,
so a script can tell the two outcomes apart. A dry run shows the note without adding
it. With `"link_alert": false` the step always opens a new case.

The step looks for the alert's case and opens its own in one write. When somebody links
the alert to a case at the same moment, either they are first and the step adds its
note to their case, or the step is first and their request is answered with 409, which
names the case the step opened. The step does not fail over it.

### add_to_lookup

Appends one row to a [lookup table](../transform/lookup-tables.md), for example to put
an address on a block list that your detection rules read.

| Setting | Required | Meaning |
|---|---|---|
| `lookup` | yes | The name of the lookup table. It must exist and be a CSV or JSON lines table |
| `row` | yes | An object of column name to value. Each value is a template |

```json
{
  "id": "block",
  "action": "add_to_lookup",
  "params": {
    "lookup": "blocked_addresses",
    "row": {"ip": "{{ alert.group.source_ip }}", "added_by": "{{ run.requested_by }}", "run": "{{ run.id }}"}
  }
}
```

The step fails when every value of the row comes out empty.

### notify

Sends a title and a message through one of your [sinks](../detections/sinks.md), such as
a chat channel or email.

| Setting | Required | Meaning |
|---|---|---|
| `sink` | yes | The id or the name of a sink |
| `message` | yes | The text to send. A template |
| `title` | no | The headline. The playbook name when left out |
| `severity` | no | The alert's severity when left out |

The message is sent once, without the retries a sink normally makes for alerts, so a
message that may already have arrived is never sent twice. The sink's own address checks
apply.

The message carries one link back to Trailgrep. For a run that is for an alert, it is the
alert's page, and a chat sink labels it "View alert". For a run without an alert, it is
the run's page, labeled "View run". There is no link when the server's `public_url` is
not set and the alert has no address of its own.

A webhook sink sends a payload of its own for a playbook message, not the one it sends
for an alert: `kind` is `playbook`, `name` is the playbook's name, `title` and `message`
are the ones of the step, and `trailgrep.event` and the `X-Trailgrep-Event` header are
`playbook.message`. The link is in `url`, and in `trailgrep.alert_url` or `trailgrep.run_url`
according to the page it opens.

## Webhook

### webhook

Sends one HTTP request. Use it to call a system that has no action of its own, such as a
ticket system or an internal service. It is always high risk, because Trailgrep cannot know
what the receiver does with the request.

| Setting | Required | Meaning |
|---|---|---|
| `url` | yes | An `https` address. The scheme and the host are plain text. Placeholders may appear after the host |
| `method` | no | `POST` (the default), `PUT`, `PATCH`, `DELETE` or `GET` |
| `headers` | no | Extra headers. A header whose name looks like a secret, such as `Authorization` or `X-Api-Key`, is stored encrypted and sent as written |
| `json` | no | The body as JSON. Every text in it is a template |
| `body` | no | The body as text, when it is not JSON. A template |
| `content_type` | no | For `body`. `text/plain` when left out |
| `bearer_token` | no | Sent as `Authorization: Bearer` |
| `hmac_secret` | no | Signs the body. The signature is sent in `X-Trailgrep-Signature` with the time in `X-Trailgrep-Timestamp`, the same way the webhook sink does |
| `idempotent` | no | `true` when the receiver honors the `Idempotency-Key` header. Only then is a failed request tried again |
| `allow_private` | no | `true` permits a private or loopback address |
| `allow_http` | no | `true` permits plain `http` |

```json
{
  "id": "ticket",
  "action": "webhook",
  "timeout_seconds": 10,
  "params": {
    "url": "https://tickets.example.com/api/incidents?source={{ playbook.name }}",
    "json": {
      "title": "{{ alert.title }}",
      "severity": "{{ alert.severity }}",
      "user": "{{ alert.group.user }}",
      "run": "{{ run.id }}"
    },
    "bearer_token": "env:TRAILGREP_SECRET_TICKETS_TOKEN",
    "idempotent": true
  }
}
```

A dry run of that step for an alert shows the request it would send:

```json
{
  "method": "POST",
  "url": "https://tickets.example.com/api/incidents?source=Tell%20the%20ticket%20system%20about%20critical%20alerts",
  "headers": {
    "User-Agent": "trailgrep-respond/1",
    "Idempotency-Key": "a33d0d12d1b3e56676701109f72a31cf",
    "Content-Type": "application/json",
    "Authorization": "[redacted]"
  },
  "body": "{\"run\":\"\",\"severity\":\"critical\",\"title\":\"Session of alice@example.com used from two countries\",\"user\":\"alice@example.com\"}",
  "body_bytes": 122,
  "sent": false
}
```

`run` is empty there because a dry run records no run, so `run.id` has nothing to
name. A real run fills it in.

Values placed in the address are percent-encoded. The address is checked when the
playbook is saved and again before the request is sent. The cloud metadata address stays
refused even with `allow_private`. Redirects are not followed.

## Identity and cloud actions

Each of these sends plain HTTPS requests to the vendor's API, signed with the credential
you give the step. The credential must be allowed to make the call shown.

In every one of them, the setting that names the account to act on (`user`, `username`,
`access_key`, `user_name`, `role_name`) is a template. The other settings are fixed
text.

### okta.user.suspend

| Setting | Required | Meaning |
|---|---|---|
| `domain` | yes | Your Okta domain, such as `example.okta.com` |
| `api_token` | yes | An Okta API token. Sent as `Authorization: SSWS` |
| `user` | yes | The Okta user id or login |

Sends `POST https://{domain}/api/v1/users/{user}/lifecycle/suspend`. Okta refuses the
request for a user who is not active, so the action is not safe to repeat and is tried
once.

### okta.user.clear_sessions

The settings of `okta.user.suspend`, and:

| Setting | Required | Meaning |
|---|---|---|
| `revoke_tokens` | no | `true` also revokes the user's OpenID Connect and OAuth tokens |

Sends `DELETE https://{domain}/api/v1/users/{user}/sessions`, with `?oauthTokens=true`
when `revoke_tokens` is set.

### entra.user.disable

| Setting | Required | Meaning |
|---|---|---|
| `tenant_id` | yes | The directory (tenant) id |
| `client_id` | yes | The application (client) id of an app registration |
| `client_secret` | yes | A client secret of that application |
| `user` | yes | The object id or the user principal name |

First asks `https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token` for a token
with the client credentials. Then sends a `PATCH` to `users/{user}` in version 1.0 of
Microsoft Graph (`https://graph.microsoft.com`, then `v1.0/users/{user}`) with
`{"accountEnabled":false}`. Both requests appear on the run. The token never does.

### entra.user.revoke_sessions

The settings of `entra.user.disable`. Sends a `POST` to
`users/{user}/revokeSignInSessions` in version 1.0 of Microsoft Graph
(`https://graph.microsoft.com`, then `v1.0/users/{user}/revokeSignInSessions`) after the
same token request.

### google.user.suspend

| Setting | Required | Meaning |
|---|---|---|
| `client_id` | yes | The OAuth client id |
| `client_secret` | yes | The OAuth client secret |
| `refresh_token` | yes | A refresh token of an administrator, granted the `admin.directory.user` scope |
| `user` | yes | The primary email or the user id |

First exchanges the refresh token at `https://oauth2.googleapis.com/token`. Then sends
`PUT https://admin.googleapis.com/admin/directory/v1/users/{user}` with
`{"suspended":true}`. A service account key is not supported.

### aws.iam.deactivate_access_key

| Setting | Required | Meaning |
|---|---|---|
| `access_key_id` | yes | The access key id Trailgrep signs the request with |
| `secret_access_key` | yes | Its secret access key |
| `session_token` | no | For temporary credentials |
| `access_key` | yes | The access key id to deactivate |
| `user_name` | no | The IAM user that owns the key. Needed unless the key belongs to the signing user |

Sends the IAM call `UpdateAccessKey` with `Status=Inactive` to
`https://iam.amazonaws.com/`, signed with Signature Version 4. The key is kept, so you
can switch it on again in IAM.

### aws.iam.attach_deny_all

The three credential settings of `aws.iam.deactivate_access_key`, and exactly one of:

| Setting | Meaning |
|---|---|
| `user_name` | The IAM user to block |
| `role_name` | The IAM role to block |

Sends `AttachUserPolicy` or `AttachRolePolicy` with the AWS managed policy
`arn:aws:iam::aws:policy/AWSDenyAll`. An explicit deny wins over every allow, so the
identity can do nothing until you detach the policy.

### github.org.remove_member

| Setting | Required | Meaning |
|---|---|---|
| `org` | yes | The organization's login |
| `token` | yes | A token of an organization owner. Sent as `Authorization: Bearer` |
| `username` | yes | The member's login |
| `api_url` | no | For GitHub Enterprise Server, such as `https://github.example.com/api/v3` |

Sends `DELETE {api_url}/orgs/{org}/members/{username}` and expects the answer 204.
GitHub answers 404 for someone who is not a member, so the action is tried once.

## Containment on hosts and at the edge

These are high risk, so each waits for approval. Each one names the action that takes
its change back; `GET /v1/playbooks/actions` returns it as `undo`. No vendor library is
used: every request is plain HTTPS, and its address passes the same check as a
[webhook](index.md) address before anything is sent. None of these accepts a private
address.

A setting that takes an address (`address`) accepts one IPv4 or IPv6 address or a range
such as `203.0.113.0/24`. A step refuses a range wider than /16 (IPv4) or /32 (IPv6),
and loopback, link-local, multicast and unspecified addresses, so that a wrong value in
an alert cannot block a large part of the internet or the host itself.

### crowdstrike.host.contain

| Setting | Required | Meaning |
|---|---|---|
| `cloud` | no | The Falcon cloud of your tenant: `us-1` (when left out), `us-2`, `eu-1` or `us-gov-1` |
| `client_id` | yes | The id of an API client with the Hosts write scope |
| `client_secret` | yes | The secret of that client |
| `device_id` | one of the two | A template. The device (agent) id, 32 hex characters |
| `hostname` | one of the two | A template. The host name; the device id is looked up |

Gets a token with `POST /oauth2/token`, then sends
`POST /devices/entities/devices-actions/v2?action_name=contain` with the body
`{"ids": ["<device id>"]}`. With `hostname`, it first sends
`GET /devices/queries/devices/v1?filter=hostname:'<name>'&limit=2` and stops unless
exactly one device has that name. An answer that lists `errors` fails the step even when
its status is 2xx. The step gives back `device_id`.

We are not certain of two things: the filter syntax of the host name lookup, and whether
CrowdStrike answers with an error for a host that is already contained. For that reason
the action is tried once and never repeated.

### crowdstrike.host.lift_containment

The settings of `crowdstrike.host.contain`. Sends the same request with
`action_name=lift_containment`.

### sentinelone.agent.disconnect

| Setting | Required | Meaning |
|---|---|---|
| `console` | yes | Your management console, such as `example.sentinelone.net` |
| `api_token` | yes | An API token of a user who may run agent actions. Sent as `Authorization: ApiToken` |
| `agent_id` | one of the two | A template. The agent id |
| `uuid` | one of the two | A template. The agent's UUID |

Sends `POST https://{console}/web/api/v2.1/agents/actions/disconnect` with the body
`{"filter": {"ids": ["<agent id>"]}}` (or `uuids`). SentinelOne answers with the number
of agents it changed; when that is 0 the step fails and says that either no agent
matched or the agent was already disconnected. We are not certain which of the two
SentinelOne reports as 0, so the action is tried once.

### sentinelone.agent.reconnect

The settings of `sentinelone.agent.disconnect`. Sends the same body to
`/web/api/v2.1/agents/actions/connect`.

### cloudflare.block_ip

| Setting | Required | Meaning |
|---|---|---|
| `api_token` | yes | An API token that may edit firewall access rules. Sent as `Authorization: Bearer` |
| `account_id` | one of the two | Block for every zone of this account |
| `zone_id` | one of the two | Block for this zone only |
| `address` | yes | A template. The address or range |
| `note` | no | A template. Kept on the rule; the playbook and the run when left out |

Looks for a block rule for the address with
`GET https://api.cloudflare.com/client/v4/accounts/{account_id}/firewall/access_rules/rules`
(or `zones/{zone_id}`). When there is none it sends `POST` to the same address with
`{"mode": "block", "configuration": {"target": "ip", "value": "<address>"}, "notes": "..."}`.
The target is `ip` for one IPv4 address, `ip6` for one IPv6 address and `ip_range` for a
range. An address that already has a block rule is left as it is, so the action is safe
to repeat. The step gives back `address` and `rule_id`.

We are not certain of the names of the query parameters that find an existing rule
(`configuration.target`, `configuration.value`, `mode`), or of the range sizes an
`ip_range` rule accepts; the action allows /16 and /24 for IPv4 and /32, /48 and /64 for
IPv6 and refuses others before sending.

### cloudflare.unblock_ip

The settings of `cloudflare.block_ip` without `note`. Finds the block rules for the
address and sends `DELETE .../firewall/access_rules/rules/{rule id}` for each. An
address with no block rule is left as it is.

### aws.waf.block_ip

| Setting | Required | Meaning |
|---|---|---|
| `access_key_id` | yes | The access key id Trailgrep signs with |
| `secret_access_key` | yes | Its secret access key |
| `session_token` | no | For temporary credentials |
| `region` | yes | The AWS region, such as `eu-west-1` |
| `scope` | no | `REGIONAL` (when left out), or `CLOUDFRONT` for a set used by a CloudFront distribution; its region must be `us-east-1` |
| `ip_set_name` | yes | The name of the IP set |
| `ip_set_id` | yes | The id of the IP set |
| `address` | yes | A template. The address or range |

Reads the set with `GetIPSet`, adds the address and writes the whole list back with
`UpdateIPSet` and the lock token of the read. Both are signed requests
(Signature Version 4) to `https://wafv2.{region}.amazonaws.com/`. When someone else
changed the set between the two requests, AWS refuses the write; the step then reads
the set once more and writes again. An address the set already holds is left as it is,
and an IPv6 address is refused for an IPv4 set. The step gives back `address` and
`ip_set_name`.

Adding an address to a set blocks nothing by itself. The set must be used by a rule of
your web ACL whose action is block.

### aws.waf.unblock_ip

The settings of `aws.waf.block_ip`. Takes the address out of the set in the same way.

### aws.ec2.isolate_instance

| Setting | Required | Meaning |
|---|---|---|
| `access_key_id`, `secret_access_key`, `session_token` | as above | The credentials Trailgrep signs with |
| `region` | yes | The AWS region of the instance |
| `instance_id` | yes | A template. The instance, such as `i-0123456789abcdef0` |
| `quarantine_group` | yes | The id of a security group with no rules that let traffic in or out |

Reads the instance's security groups with `DescribeInstances`, then sends
`ModifyInstanceAttribute` with the quarantine group as the only group. The groups the
instance had are kept on the run, which is where `aws.ec2.restore_instance` finds them.
The step of a run that isolated an instance held this:

```json
{
  "instance_id": "i-0123456789abcdef0",
  "region": "eu-west-1",
  "quarantine_group": "sg-0aaaaaaaaaaaaaaa0",
  "previous_security_groups": "sg-0bbbbbbbbbbbbbbb1,sg-0bbbbbbbbbbbbbbb2"
}
```

An instance that already has only the quarantine group is left as it is, and nothing is
remembered for it. When the second request fails, the error names the groups the
instance had. The action is tried once: a second try could read the quarantine group as
the groups to remember.

### aws.ec2.restore_instance

The credentials, `region` and `instance_id` of `aws.ec2.isolate_instance`, and exactly
one of:

| Setting | Meaning |
|---|---|
| `security_groups` | A template. The group ids to set, separated by commas |
| `isolation_run` | A template. The id of the run that isolated the instance; its remembered groups are used |

Sends `ModifyInstanceAttribute` with those groups. With `isolation_run`, the run must
hold a finished `aws.ec2.isolate_instance` step for the same instance.

### aws.iam.revoke_role_sessions

| Setting | Required | Meaning |
|---|---|---|
| `access_key_id`, `secret_access_key`, `session_token` | as above | The credentials Trailgrep signs with |
| `role_name` | yes | A template. The IAM role |

Sends `PutRolePolicy` with an inline policy named `AWSRevokeOlderSessions` that denies
every action when `aws:TokenIssueTime` is before the moment the step runs. This is the
policy AWS documents for revoking a role's active sessions. Sessions started afterwards
work. There is no action that takes it back: delete that inline policy from the role.
The step gives back `role` and `issued_before`.

The moment is the one at which the step was first started in its run
(`first_started_at` of the step). The action is idempotent, so the step is tried again
after a timeout or a 5xx and repeated when the server was restarted in the middle of
it. Every one of those requests carries the same moment as the first, however much
later it is sent: a session that someone started after the first request is not
revoked by the repeat. The request an approver reads before the step has started shows
the time the run was asked for; the step uses the time it starts, after the approval.

## Tickets

These open a ticket in another system and give its key and address back to the run, so
that a later step, the run and the alert can link it. They are low risk, because a
ticket changes nothing in the system it is about; set `requires_approval` on the step to
make it wait all the same. None is repeated after a failure: a request that did arrive
would open a second ticket. A title is put on one line and cut to the length the service
takes.

### jira.create_issue

| Setting | Required | Meaning |
|---|---|---|
| `base_url` | yes | Your Jira address, such as `https://example.atlassian.net` |
| `project` | yes | The project key, such as `SEC` |
| `issue_type` | no | The issue type name; `Task` when left out |
| `email` | no | The account the token belongs to (Jira Cloud). Without it the token is sent as a bearer token, which is what a Jira Data Center personal access token needs |
| `api_token` | yes | An API token, or a personal access token |
| `summary` | yes | A template. The title of the issue |
| `description` | no | A template. The text of the issue |
| `labels` | no | A list of labels; a label has no spaces |
| `priority` | no | A priority name of your Jira, such as `High` |
| `allow_private` | no | `true` permits a private address, for a Jira inside your network |

Sends `POST {base_url}/rest/api/2/issue` and expects the answer 201. Version 2 of the
API is used because it takes a plain-text description on Jira Cloud and on Jira Data
Center alike. The step gives back `key`, `url` and `id`:

```json
{
  "key": "SEC-24",
  "url": "https://example.atlassian.net/browse/SEC-24",
  "id": "10024",
  "project": "SEC"
}
```

### github.create_issue

| Setting | Required | Meaning |
|---|---|---|
| `owner` | yes | The user or organization that owns the repository |
| `repo` | yes | The repository |
| `token` | yes | A token that may write issues in the repository. Sent as `Authorization: Bearer` |
| `title` | yes | A template. The title of the issue |
| `body` | no | A template. The text of the issue, in Markdown |
| `labels`, `assignees` | no | Lists of labels and of logins to assign |
| `api_url` | no | For GitHub Enterprise Server, such as `https://github.example.com/api/v3` |
| `allow_private` | no | `true` permits a private address; it goes with `api_url` |

Sends `POST {api_url}/repos/{owner}/{repo}/issues` and expects the answer 201. The step
gives back `key` (such as `example/security-ops#7`), `url`, `id` and `number`. `url` is
kept only when GitHub returned an `http` or `https` address.

### pagerduty.create_incident

| Setting | Required | Meaning |
|---|---|---|
| `api_key` | yes | A REST API key that may write incidents. Sent as `Authorization: Token token=` |
| `from_email` | yes | The email address of a PagerDuty user; the incident is opened in their name |
| `service_id` | yes | The id of the service, such as `PWIXJZS` |
| `title` | yes | A template. The title of the incident |
| `details` | no | A template. The text of the incident |
| `urgency` | no | `high` or `low`; the service's own rule when left out |
| `escalation_policy_id` | no | Page this policy and not the service's own |
| `region` | no | `us` (when left out) or `eu` |

Sends `POST https://api.pagerduty.com/incidents` (`api.eu.pagerduty.com` for `eu`) and
expects the answer 201. This pages whoever is on call for the service. The request
carries an `incident_key` made from the step's idempotency key. As we remember it,
PagerDuty refuses a second open incident with the same key on the same service; we did
not see that refusal. The step gives back `key` (such as `#1234`), `url` and `id`.

## What a step gives back

A later step of the same run can read what an earlier step gave back, with
`{{ steps.<step id>.<name> }}`. The names an action gives are in `outputs` of
`GET /v1/playbooks/actions`:

| Action | Gives back |
|---|---|
| `jira.create_issue`, `github.create_issue`, `pagerduty.create_incident` | `key`, `url`, `id` |
| `crowdstrike.host.contain`, `crowdstrike.host.lift_containment` | `device_id` |
| `sentinelone.agent.disconnect`, `sentinelone.agent.reconnect` | `agent` |
| `cloudflare.block_ip`, `cloudflare.unblock_ip` | `address`, `rule_id` |
| `aws.waf.block_ip`, `aws.waf.unblock_ip` | `address`, `ip_set_name` |
| `aws.ec2.isolate_instance` | `instance_id`, `previous_security_groups`, `quarantine_group` |
| `aws.ec2.restore_instance` | `instance_id`, `security_groups` |
| `aws.iam.revoke_role_sessions` | `role`, `issued_before` |

The other actions give nothing back. This playbook opens a ticket and then says so on
the alert:

```json
[
  {"id": "ticket", "action": "jira.create_issue", "params": {
    "base_url": "https://example.atlassian.net", "project": "SEC",
    "email": "soc@example.com", "api_token": "env:TRAILGREP_SECRET_JIRA",
    "summary": "Contain {{ alert.group.user }}"}},
  {"id": "link", "action": "add_alert_note", "params": {
    "note": "Ticket {{ steps.ticket.key }}: {{ steps.ticket.url }}"}}
]
```

After the run, the alert held the note
`Ticket SEC-24: https://example.atlassian.net/browse/SEC-24`. In a dry run the ticket
does not exist yet, so the second step shows a stand-in:

```text
Ticket (key of step ticket, known once it has run): (url of step ticket, known once it has run)
```

A playbook is refused when it is saved if a step reads a step that does not come before
it, or a name that step's action does not give. During a run, a name the earlier step
had no value for (a service that returned no address, say) stops the step like any other
placeholder with no value; give it a default to go on.

## What each action changes and how to undo it

| Action | What it changes | How to undo | Tested against |
|---|---|---|---|
| `crowdstrike.host.contain` | The host loses every network connection except the one to CrowdStrike | `crowdstrike.host.lift_containment` | A fake transport only |
| `crowdstrike.host.lift_containment` | The host gets its network back | `crowdstrike.host.contain` | A fake transport only |
| `sentinelone.agent.disconnect` | The endpoint talks only to the SentinelOne console | `sentinelone.agent.reconnect` | A fake transport only |
| `sentinelone.agent.reconnect` | The endpoint gets its network back | `sentinelone.agent.disconnect` | A fake transport only |
| `cloudflare.block_ip` | A new IP access rule blocks the address for the account or the zone | `cloudflare.unblock_ip` | A fake transport only |
| `cloudflare.unblock_ip` | The block rules for the address are deleted | `cloudflare.block_ip` | A fake transport only |
| `aws.waf.block_ip` | The address is added to one WAF v2 IP set | `aws.waf.unblock_ip` | A fake transport only |
| `aws.waf.unblock_ip` | The address is taken out of the IP set | `aws.waf.block_ip` | A fake transport only |
| `aws.ec2.isolate_instance` | The instance's security groups become the quarantine group | `aws.ec2.restore_instance` with the run id | A fake transport only |
| `aws.ec2.restore_instance` | The instance's security groups become the ones given | `aws.ec2.isolate_instance` | A fake transport only |
| `aws.iam.revoke_role_sessions` | An inline deny policy is put on the role | Delete the inline policy `AWSRevokeOlderSessions` | A fake transport only |
| `aws.iam.deactivate_access_key` | The access key becomes inactive | Activate the key in the AWS console | A fake transport only |
| `aws.iam.attach_deny_all` | The managed deny-all policy is attached to the user or role | Detach the policy in the AWS console | A fake transport only |
| `okta.user.suspend` | The Okta user is suspended | Unsuspend the user in the Okta console | A fake transport only |
| `okta.user.clear_sessions` | The user's Okta sessions end | Nothing to undo: the user signs in again | A fake transport only |
| `entra.user.disable` | The Entra ID account is disabled | Enable the account in the Entra admin center | A fake transport only |
| `entra.user.revoke_sessions` | The user's refresh tokens stop working | Nothing to undo: the user signs in again | A fake transport only |
| `google.user.suspend` | The Google Workspace user is suspended | Reactivate the user in the Admin console | A fake transport only |
| `github.org.remove_member` | The member leaves the organization and loses access to its repositories | Invite the member again | A fake transport only |
| `jira.create_issue` | A new issue in the project | Close or delete the issue in Jira | A fake transport only |
| `github.create_issue` | A new issue in the repository | Close the issue on GitHub | A fake transport only |
| `pagerduty.create_incident` | A new incident, and a page to whoever is on call | Resolve the incident in PagerDuty | A fake transport only |
| `webhook` | Whatever the receiver of your request does | Depends on the receiver | A fake transport only |
| `notify` | A message in the sink's channel | Nothing to undo | A fake transport only |

"A fake transport only" means this: the tests replace the network with code that records
each request and answers from a script. They check the method, the address, the headers,
the body and how each answer is read. No request was sent to CrowdStrike, SentinelOne,
Cloudflare, AWS, Okta, Microsoft, Google, GitHub, Jira or PagerDuty.

## Secrets in settings

Settings marked as tokens, keys or secrets above are encrypted when you save the
playbook. Reading the playbook returns a marker in their place:

```json
{
  "redacted": "********",
  "has_secret": true,
  "source": "env",
  "ref": "env:TRAILGREP_SECRET_OKTA_TOKEN"
}
```

To change a playbook without sending its secrets again, send the marker back as you
read it. The stored secret is kept only when the step is still the same action at the
same position and the settings that decide where the secret goes are unchanged: the
`domain` for Okta, `tenant_id` and `client_id` for Entra ID, `client_id` for Google,
`access_key_id` for AWS, `api_url` for GitHub, and the `url`, `method`, `allow_private`
and `allow_http` of a webhook. For the newer actions they are `cloud` and `client_id`
for CrowdStrike, `console` for SentinelOne, `account_id` and `zone_id` for Cloudflare,
`access_key_id` and `region` for the AWS network actions (and the `scope`, name and id
of the IP set for AWS WAF), `base_url`, `email` and `allow_private` for Jira, `api_url`,
`owner`, `repo` and `allow_private` for a GitHub issue, and `region`, `service_id` and
`from_email` for PagerDuty. Otherwise the change is refused and you send the secret
again. This stops someone from pointing a stored token at another address.

## Limits

- No action here was run against the real service. Every test uses a fake transport;
  see "What each action changes and how to undo it".
- The requests were written from memory of each vendor's public API documentation. The
  parts we are least sure of are named under each action: the CrowdStrike host name
  filter, what SentinelOne reports for an agent that is already disconnected, the query
  parameters and range sizes of Cloudflare access rules, and the PagerDuty incident key.
- An action does one thing. The containment actions have a companion that takes the
  change back. The identity actions do not: there is no action to unsuspend a user,
  reactivate a key, detach the deny-all policy or delete the inline policy of
  `aws.iam.revoke_role_sessions`. Do that in the vendor's console.
- `aws.ec2.isolate_instance` changes the security groups of the instance, which as far
  as we know means its primary network interface; other attached interfaces keep their
  groups. AWS documents that connections it is already tracking may stay open after a
  security group change, so isolation may not cut an established connection at once.
- `aws.ec2.restore_instance` finds remembered groups only on a run that still exists
  and that the server can read. Keep the group ids somewhere else too if runs are
  deleted in your installation.
- `aws.waf.block_ip` adds to an IP set and does not create the set, the rule or the web
  ACL. A step changes one address or range.
- A ticket action does not look for an existing ticket. Two runs for the same alert
  open two tickets.
- `entra.user.disable` blocks new sign-ins. Existing sessions end only with
  `entra.user.revoke_sessions`, so use both.
- AWS actions call the global IAM endpoint of the standard partition. GovCloud and
  China are not supported.
- `google.user.suspend` needs an OAuth client and a refresh token. Service account keys
  with domain-wide delegation are not supported.
- A request body shown on a run is cut at 8192 bytes.
- You cannot add your own action without changing the server.

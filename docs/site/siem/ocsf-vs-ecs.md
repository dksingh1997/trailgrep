---
title: "OCSF vs ECS for security logs and detection rules"
description: "Compare OCSF and ECS on a failed sign-in, identify what a conversion can lose and choose a schema that fits the rules you run."
order: 940
---

# OCSF vs ECS for security logs and detection rules

Elastic Common Schema (ECS) gives you reusable field sets. The Open Cybersecurity Schema Framework (OCSF) defines event classes with their own activities and attributes. For a team with existing ECS detections and a security lake that requires OCSF, the practical question is where to convert the records and how to verify that the rules still work.

Take a rule that counts failed sign-ins. Give each pipeline the same input and compare which attempts the rule counts. That exercise exposes differences a list of supported integrations won't show.

## Map one failed logon

A VPN gateway reports that `lee` tried to start a session from `192.0.2.44`. The gateway rejected the credentials and recorded the reason `BAD_PASSWORD`. The table shows the fields relevant to this rule. A full event needs additional metadata.

| Meaning | OCSF | ECS |
| --- | --- | --- |
| Kind of event | Authentication, `class_uid=3002` | `event.category` includes `authentication` |
| Requested operation | Logon, `activity_id=1` in this class | A source action such as `event.action=vpn-login` |
| Result | `status_id=2` for failure | `event.outcome=failure` |
| Account being authenticated | `user.name=lee` | `user.name=lee` |
| Origin | `src_endpoint.ip=192.0.2.44` | `source.ip=192.0.2.44` |
| Product's failure code | `status_code=BAD_PASSWORD` | Preserve the vendor code and put an explanation in `event.reason` |

Read `activity_id=1` together with `class_uid=3002`. The activity number gets its meaning from the class. In ECS, `event.category` can contain several values, and `vpn-login` is a local choice for `event.action`. Check how a second VPN product names the same operation before using that action as a filter.

You can lose detail in either direction. An ECS record labeled only `authentication` and `failure` might describe a failed factor challenge in an existing session. Mapping every such row to OCSF Logon would manufacture extra sign-in attempts. Going the other way, keeping only the failure outcome would discard the reason an analyst needs to separate locked accounts from bad passwords.

## Which attempts should the rule count?

Use one account and four source event IDs. Define the rule as counting failed **session starts**. Decide the expected result before running either query.

| Input | Count it? |
| --- | --- |
| A rejected password ends a sign-in attempt | Yes |
| A second factor fails during a step-up check in an open session | No |
| A logon request has no recorded result yet | No, keep the outcome unknown |
| A retry succeeds and opens a session | No |

Both searches should return the first ID alone. Send that event through a second delivery path and repeat the count. Within the same tenant, you should still have one distinct source ID. If the row count rises to two, check whether the detection counts rows or distinct attempts.

## Where should conversion live?

Keep the format that your most expensive rules, dashboards and exports already understand if it can represent the events accurately. Where another consumer requires a different schema, give one team responsibility for that conversion. Pin the source and destination versions, validate the output and repeat the four cases on upgrades.

In Trailgrep, [Okta records](../ingestion/sources/okta-system.md) keep vendor fields alongside normalized values under `ecs`. Inspect a few rows in the [demo](../getting-started/demo-data.md).

```query
_type=okta:system eventType=user.session.start
| table _time, uuid, eventType, outcome.result, ecs.event.action, ecs.event.outcome, ecs.user.name
```

The prefix is part of the Trailgrep field path. A rule written for a root-level `event.outcome` needs adapting, and a normalized field alone says nothing about whether a complete OCSF export would validate. Keep the [mapping tests](log-normalization.md) alongside the rules that depend on them.

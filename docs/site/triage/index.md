---
title: Triage
description: Find your way from an alert to an answer using alerts, cases and entity pages.
order: 1
---

# Triage

Triage is the work between "a rule fired" and "we know what happened". Trailgrep gives you
three records for it. Each answers a different question.

| Record | Question | Read |
|---|---|---|
| Alert | What did a rule find, and has someone looked at it? | [Alerts](alerts.md) |
| Case | What are we investigating, what did we learn and who did what? | [Cases](cases.md) |
| Entity | What do we know about this user, address, host, key, domain or file? | [Entities and timelines](entities.md) |

## How they fit together

```text
detection rule ──> detection ──> alert ──────────────┐
                                  │                   │ link
                                  │ group value       v
                                  └──> entity <──── case ── notes, tasks, pinned evidence
                                        │                    └─ timeline, export
                                        └─ timeline of events across every source
```

- A detection that is not suppressed, from an active rule, opens one **alert**. The
  alert carries the rule, the group, sample events and the entities found in them.
- An **entity** page collects everything about one value across all sources: events,
  alerts, related entities, notes.
- A **case** collects the alerts that belong to one investigation and records the work:
  notes, tasks, pinned events and queries, and a timeline you can export.
  `GET /v1/cases/metrics` gives the figures of the cases: opened, resolved, open now
  and the time to resolve. With more than 20,000 cases it counts the newest ones and
  says so; see "Case figures" in [Cases](cases.md).

## The shortest example

This sequence was run in the server code with the three rules from
[Rule types](../detections/rule-types.md). Four failed sign-ins and one MFA change from
one address had opened three alerts.

1. `GET /v1/alerts` listed the three alerts. The correlation alert was critical.
2. `GET /v1/entities/ip/203.0.113.80` showed 5 events from one source, 3 alerts and
   three related users.
3. `POST /v1/cases` opened a case with the correlation alert.
4. `GET /v1/cases/{id}/suggestions` proposed the other two alerts, because they share
   the address. `POST /v1/cases/{id}/alerts` linked them.
5. A note, a task and two pins recorded the work. `PATCH /v1/cases/{id}` resolved the
   case with a sentence about what was found.
6. `GET /v1/cases/{id}/export` returned the case as Markdown, with its timeline.

Each step is described on the page for its record.

## Permissions

| Permission | Allows |
|---|---|
| `alerts:read`, `alerts:write` | Read alerts; acknowledge, assign, close and annotate them |
| `cases:read`, `cases:write` | Read cases; open and change them. Also notes, tags and the watchlist on entities |
| `entities:read` | Read entity pages and timelines |

Entity pages and pinned events are read with the caller's own data scope: a person who
may not search an index does not see its events on an entity page. The same scope decides
which alerts and cases a person sees, and what is withheld from an alert. The rules are
written once, in [Data scope](../admin/data-scope.md); the permissions are in
[Roles and permissions](../admin/roles-and-permissions.md).

## Related

- [Sinks](../detections/sinks.md) deliver alerts to chat, paging and ticket systems.
- [Response playbooks](../respond/index.md) take the same steps for the same kind of
  alert each time, with an approval before a high-risk step.
- [The AI analyst](../ai/ai-analyst.md) does a first pass on an alert and writes its
  result as a note on the alert.
- [Incident response](../use-cases/incident-response.md) is a worked example.

## Limits

Each page lists the limits of its record. The ones that shape how you work:

- An alert is a snapshot. Later detections for the same group inside the dedup period
  do not update it, and alerts are not deleted through the API.
- A case has three statuses and no custom fields. A caller whose role limits the data
  sees a case only when every alert and pinned event in it is visible to them in full.
- An entity page is computed from events each time it is opened. There is no stored
  profile, no risk score and no joining of one person's accounts across systems.

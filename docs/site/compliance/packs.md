---
title: Writing a compliance pack
description: Write your own compliance pack as a YAML file, with controls, evidence queries and evidence taken from Trailgrep itself, and know the checks a pack must pass.
order: 10
---

# Writing a compliance pack

A compliance pack is one YAML file. Write your own when you follow a framework that does
not ship with Trailgrep, or when your auditor asks for evidence the shipped packs do not
collect. A pack you add shows up in the list, builds evidence and installs as a
scheduled report exactly like the shipped ones.

## The shortest example

The smallest pack has one control with one evidence item. Every key in it is required
except `why`. Save it as `pack.mfa-review.yaml` in the packs folder:

```yaml
id: mfa-review
title: Second factor changes
framework: Internal access policy
version: "2026-01"
summary: Evidence that changes to second factors are recorded.
controls:
  - id: AP-1
    title: Changes to second factors are recorded
    description: Every reset of a second factor leaves a record that names the user.
    evidence:
      - id: mfa-changes
        title: Second factor changes by user
        type: query
        why: Who changed a second factor, and how often.
        query: |
          ecs.event.action=mfa-reset
          | stats count() as changes by ecs.user.name
```

The list of packs then holds it:

```json
{
  "id": "mfa-review",
  "status": "ok",
  "reason": null,
  "file": "pack.mfa-review.yaml",
  "title": "Second factor changes",
  "framework": "Internal access policy",
  "version": "2026-01",
  "summary": "Evidence that changes to second factors are recorded.",
  "controls": 1,
  "evidence_items": 1,
  "query_items": 1,
  "platform_items": 0
}
```

Leave out `summary` and the pack is listed as invalid with the reason
`pack.mfa-review.yaml: summary must be text.` until you put it back.

> **Note** This file was put in an empty folder and read through the list route in a test setup with the in-memory test engine. It was not installed on a running server.

## Where packs live

Packs are read from the `compliance` folder inside your rules folder
(`rules/compliance/` in a checkout). Set `TRAILGREP_COMPLIANCE_DIR` to read them from
another folder.

| File | Holds |
|---|---|
| `pack.<id>.yaml` | One pack. The `id` inside must be the one in the file name |
| `_evidence.yaml` | Evidence items that several packs share, by name |

The files are read again when one of them changes, so you do not restart anything. The
file names keep packs out of the detection rule loaders.

## A small pack

A pack usually has more than one item per control, shares items with other packs and
takes some evidence from Trailgrep itself. Save this as `pack.internal-access.yaml`:

```yaml
id: internal-access
title: Internal access policy, section 4
framework: Internal access policy
version: "2026-01"
summary: >
  Evidence for the parts of our access policy that logs can speak to. Sections about
  hiring and training are not covered.
controls:
  - id: AP-4.2
    title: Changes to organization owners are reviewed
    description: >
      Every change to who owns a GitHub organization or who can enter an admin console
      is looked at by a second person within a week.
    rule_tags: [account-takeover, "attack.t1078*"]
    rule_ids: ["aws.signin.*"]
    evidence:
      - use: admin-console-signins
      - use: rule-coverage
      - id: github-owner-changes
        title: GitHub organization members added, changed or removed
        type: query
        sources: [github:audit]
        why: Who changed the membership of an organization, and how often.
        query: |
          _type=github:audit ecs.event.action=(org.add_member org.update_member org.remove_member)
          | stats count() as changes, latest() as last_seen by ecs.user.name, ecs.event.action
          | sort -changes
      - id: who-reads-audit
        title: What each role allows
        type: platform
        source: role_definitions
        why: Shows which roles can read the audit log.
```

`GET /v1/compliance/packs/internal-access` then shows the pack with one control and four
evidence items.

> **Note** This file was loaded with the pack loader and passed its checks. It was not installed on a running server.

## Pack keys

| Key | Required | Meaning |
|---|---|---|
| `id` | yes | Lower-case letters, digits and hyphens, at most 40 characters |
| `title` | yes | Shown in the list and at the top of the report |
| `framework` | yes | The name of the framework, used in the statement at the top of every report |
| `version` | yes | The edition of the framework. Write numbers in quotes |
| `summary` | yes | What the pack covers and what it leaves out |
| `controls` | yes | At least one control |

## Control keys

| Key | Required | Meaning |
|---|---|---|
| `id` | yes | The control number, such as `CC6.1` or `"10.2.1.4"`. Unique in the pack |
| `title` | yes | One line |
| `description` | yes | The control in your own words. Do not paste the text of a standard you have no right to copy |
| `rule_tags` | no | Detection rule tags that count as coverage of this control. `*` matches any run of characters |
| `rule_ids` | no | Detection rule ids that count as coverage. `*` matches any run of characters |
| `evidence` | yes | At least one evidence item |

## Evidence items

An entry of `evidence` is either a shared item, named with `use`, or an item written in
place. With `use` you can still set your own `title` and `why`.

| Key | Meaning |
|---|---|
| `id` | Lower-case letters, digits and hyphens. Unique in the control |
| `title` | The heading of the table in the report |
| `type` | `query` or `platform` |
| `why` | One or two sentences on what the item shows. Printed under the heading |
| `query` | For `query` items: the query to run over the period |
| `limit` | For `query` items: how many rows to keep, 1 to 1000. The default is 200 |
| `sources` | For `query` items: the source types whose logs the query reads, such as `[aws:cloudtrail, okta:system]` |
| `source` | For `platform` items: which of Trailgrep's own records to read |

### Query items

Write queries against the normalized `ecs.*` fields where you can, so that one item
covers every source that fills them. A query must end in a table: finish it with
`stats`, `fields` or another stage that names its columns. A bare filter is refused,
because a list of raw events is not something an auditor can read.

```query
ecs.event.action=(ConsoleLogin user.session.access_admin_app)
| stats count() as sign_ins, latest() as last_seen by ecs.user.name, ecs.event.outcome
| sort -sign_ins
```

The period of the report is applied for you. Do not put a time range in the query.

Name the source types the query reads in `sources`:

```yaml
- id: github-owner-changes
  title: GitHub organization members added, changed or removed
  type: query
  sources: [github:audit]
  query: |
    _type=github:audit ecs.event.action=(org.add_member org.update_member org.remove_member)
    | stats count() as changes, latest() as last_seen by ecs.user.name, ecs.event.action
    | sort -changes
```

The report uses the list to say, for an item that found nothing, whether such a source
is connected at all: see "No events or no logs" in [Compliance evidence](index.md). Each
entry must be the id of a source type Trailgrep knows, as shown in the
[source catalog](../ingestion/sources/index.md); an unknown id fails the pack's checks. List every
source whose events the query can match, not only the one you use today. Leave `sources`
out only for a query that reads whatever is connected. The report then cannot tell a
missing source from a quiet one for that item, and says only how many connections
exist.

`sources` belongs to query items. A shared item brings its own list; you cannot change
it with `use`.

### Platform items

| `source` | What it reads | Permission the reader needs |
|---|---|---|
| `retention` | The retention setting of every index | `indexes:read` |
| `roles` | Every user with their roles | `users:read` |
| `role_definitions` | Permissions, indexes and data restrictions of every role | `users:read` |
| `rule_changes` | The audit trail of rule and exception changes in the period | `audit:read` |
| `access_changes` | The audit trail of changes to users, roles and API keys in the period | `audit:read` |
| `rule_coverage` | The enabled detection rules that match the control's `rule_tags` or `rule_ids` | `rules:read` |
| `source_health` | Alerts raised when a source went quiet or lost its credentials | `alerts:read` |
| `alert_handling` | Alerts opened and closed in the period, per severity | `alerts:read` |
| `cases` | Cases opened and closed in the period | `cases:read` |

## The checks a pack must pass

Every pack is checked when it is loaded. A pack that fails is skipped: it cannot build
evidence or be installed until its file is fixed, and the other packs keep working. The
list of packs shows it with `"status": "invalid"` and a `reason` that names the file and
the place in it:

```json
{
  "id": "bad",
  "status": "invalid",
  "reason": "pack.bad.yaml: controls.0 (A1).evidence.0.query must end in a table: add `| stats ...` or `| fields ...`, so the evidence has named columns.",
  "file": "pack.bad.yaml",
  "title": "bad"
}
```

Fix the file and the pack is back at the next request; nothing is restarted. The
mistakes the checks find:

| Mistake | What the error says |
|---|---|
| A query that does not parse | `...query does not parse:` followed by the parser's message |
| A query that is only a filter | `...query must end in a table` |
| An unknown platform source | `...source must be one of:` followed by the nine sources |
| `use` of a name that `_evidence.yaml` does not hold | `...uses <name>, which is not in _evidence.yaml.` |
| `rule_coverage` on a control without `rule_tags` or `rule_ids` | `...asks for rule coverage, so the control needs rule_tags or rule_ids.` |
| A key the loader does not know | `...has an unknown key:` followed by the key |
| The same control id or item id twice | `...repeats the control` or `...repeats the evidence item` |
| A file name that does not match the id inside | `...holds the pack <id>; name the file pack.<id>.yaml.` |
| A `sources` entry that is not a source type | The entry and the place it is in |
| A file that is not valid YAML, or cannot be read | The YAML parser's message with the line |
| The same pack id in a `.yaml` and a `.yml` file | Both files are listed as invalid |

## Limits

- A pack is evidence collection only. It has no way to mark a control as met or not met,
  and the report never says so.
- A broken pack is listed, not hidden, but nothing tells you about it unless you look
  at the list: there is no alert for a pack that stopped loading. A scheduled report
  with that pack as a section fails that section and keeps its other sections.
- A mistake in `_evidence.yaml` itself breaks every pack that uses the item it is in,
  and a file that cannot be parsed at all breaks every pack that uses any shared item.
  Packs that use no shared item keep working.
- Queries in a pack run with the access of whoever builds the report. A pack cannot
  widen what a reader may see.
- There is no route to upload a pack. Packs are files on the server.
- Shared items in `_evidence.yaml` are looked up by name when the pack is loaded. If you
  rename one, every pack that uses it is listed as invalid until you change the name
  there too.

Back to [compliance evidence](index.md), or on to [the API](api.md).

---
title: ATT&CK coverage
description: Tag rules with MITRE ATT&CK tactics and techniques, read the coverage report and find the gaps worth closing.
order: 45
---

# ATT&CK coverage

MITRE ATT&CK is a public catalog of attacker behavior, organized into tactics (why) and
techniques (how). Tagging your rules with it gives you a map: which behaviors would you
notice, and which not? Use the coverage report to plan what to write next and to answer
the question an auditor or a manager will ask.

## The shortest example

Tag a rule:

```yaml
tags: [attack.credential-access, attack.t1110.003]
```

Read the report:

```bash
curl http://127.0.0.1:8280/v1/rules/coverage \
  -H "Authorization: Bearer $API_KEY"
```

This summary is from the server code with the three rules of the correlation example in
[Rule types](rule-types.md) loaded and active:

```json
{
  "summary": {
    "rules": 3,
    "active": 3,
    "staging": 0,
    "paused": 0,
    "tagged_rules": 3,
    "techniques_covered": 2,
    "techniques_listed": 2,
    "parent_techniques_covered": 2,
    "tactics_covered": 2,
    "tactics_total": 14
  }
}
```

## Tags

| Tag | Meaning | Example |
|---|---|---|
| `attack.<tactic>` | A tactic, by its name in lowercase with hyphens | `attack.credential-access` |
| `attack.t<number>` | A technique | `attack.t1110` |
| `attack.t<number>.<number>` | A sub-technique | `attack.t1110.003` |

A tag that starts with `attack.` and has another shape is refused when the rule is
checked. Other tags are free text.

The 14 tactics are `reconnaissance`, `resource-development`, `initial-access`,
`execution`, `persistence`, `privilege-escalation`, `defense-evasion`,
`credential-access`, `discovery`, `lateral-movement`, `collection`,
`command-and-control`, `exfiltration` and `impact`.

Give each rule the technique it detects and the tactic it serves. A rule that names a
technique and no tactic is listed under `unassigned`.

## The report

| Part | Holds |
|---|---|
| `summary` | The counts shown above |
| `tactics` | The 14 tactics in order. Each has its techniques, the rules behind them and the number of active, staging and paused rules |
| `techniques` | Every technique that any rule names, with its parent technique, its rules, the tactics it is listed under and whether it is covered |
| `source_types` | For each source type that rules read: how many rules are active, staging and paused |
| `gaps` | What is missing: see below |

One technique from the same run:

```json
{
  "id": "T1110.003",
  "name": "T1110.003",
  "parent": "T1110",
  "rules": [
    {"id": "docs.correlation.guessing-then-factor-change", "severity": "critical", "status": "active"},
    {"id": "docs.okta.failed-sign-ins-by-address", "severity": "medium", "status": "active"}
  ],
  "covered": true,
  "active": 2,
  "staging": 0,
  "paused": 0,
  "tactics": ["persistence", "credential-access"]
}
```

A technique is **covered** when at least one active rule names it. Staging and paused
rules are counted separately and do not cover.

A technique is placed under each tactic that one of its rules names. In the example,
the correlation rule carries two tactics and two techniques, so `T1110.003` also appears
under `persistence`. Tag a rule that spans two steps of an attack with care, or keep
such tags to the member rules.

## Gaps

| `gaps` field | Lists | What to do |
|---|---|---|
| `tactics` | Tactics without any active rule | Decide whether your sources can show that tactic at all. Reconnaissance and resource development mostly happen outside your logs |
| `techniques_without_active_rule` | Techniques that only staging or paused rules name | Promote or fix those rules |
| `untagged_rules` | Rules without an ATT&CK tag | Tag them, or accept that they are not attack detections |
| `unassigned_techniques` | Techniques named without a tactic | Add the tactic tag |
| `source_types` | Source types you connected that no active rule reads. Present when Trailgrep can read your connections | Install the [rule pack](rule-packs.md) for that source |

`connected_source_types` lists the source types of your connections. It is `null` when
there are no connections to read.

To list the rules behind one technique:

```bash
curl "http://127.0.0.1:8280/v1/rules?tag=attack.t1110.003" \
  -H "Authorization: Bearer $API_KEY"
```

In the same run this returned `docs.okta.failed-sign-ins-by-address` and
`docs.correlation.guessing-then-factor-change`.

## Read coverage honestly

Coverage counts tags. It does not measure whether a rule would fire.

- A technique with one narrow rule is "covered". A technique such as valid accounts
  has dozens of forms; one rule on one source sees one of them.
- A rule that reads a source you have not connected covers nothing. Compare
  `source_types` with `connected_source_types`.
- A rule that has never fired may be healthy or broken. See [Rule health](rule-health.md).
- Tags come from whoever wrote the rule. Review them as you review the query.

Use the map to choose where to work, and tests, backtests and exercises to find out
whether a rule works.

## Coverage of the shipped rules

Each rule pack states the techniques its rules name; see [Rule packs](rule-packs.md).
After installing packs, the coverage report shows your own total, because it reads the
rules in your rule store.

## Limits

- Trailgrep ships no ATT&CK data. A technique's `name` in the report is its id, and its
  tactics are whatever your rules say. The report cannot tell you which techniques exist
  that no rule names; compare with the ATT&CK matrix yourself.
- There is no ATT&CK Navigator export. The report is JSON; convert it if you need a
  layer file.
- Only the 14 enterprise tactics are listed in `tactics`.

---
title: Skills
description: Give an agent a tested procedure for a security task, such as triaging an alert or writing a detection rule, and write your own.
order: 5
---

# Skills

A skill is a Markdown file that tells an agent how to do one job with the
[MCP tools](tools.md): which tools to call, in what order, what to count before reading,
and what the answer must contain. Use a skill when you want the same task done the same
way each time, whichever agent runs it.

Trailgrep ships ten skills in the `skills/` folder, one folder per skill.

## The shortest example

Ask your agent to load a skill by name, then give it the thing to work on:

```text
Use the triage-alert skill on alert alr_01JFZ3M0Q8R6Y5T4W3V2U1S0PA.
```

There are three ways for an agent to get the file:

- **From disk.** Point your client's skill folder at `skills/`. Each skill is
  `skills/<name>/SKILL.md`.
- **As an MCP prompt.** The server lists each skill under `prompts/list`. `prompts/get`
  returns the procedure as a user message, with the optional argument `input` appended as
  the thing to work on.
- **As an MCP resource.** `resources/read` with the URI `trailgrep://skills/<name>` returns
  the whole file.

The prompt and the resource need no files on the agent's side.

## The ten skills

| Skill | Use it when | Writes |
|---|---|---|
| `triage-alert` | You have an alert id and want a verdict with evidence. | Nothing |
| `investigate-user` | You want to know what an account did across every log source. | Nothing |
| `investigate-ip` | You have an address from an alert or a threat report. | Nothing |
| `investigate-access-key` | A cloud access key shows up in an alert, a leak report or a code scan. | Nothing |
| `hunt-technique` | You want to look for one ATT&CK technique and see which rules cover it. | Nothing |
| `write-detection-rule` | You want a new rule from a described behavior. | A rule in `staging` |
| `tune-noisy-rule` | A rule raises too many alerts. | A rule in `staging`, under a new id |
| `incident-timeline` | You want the order of events for a case or a set of entities. | A case note, only when asked |
| `daily-security-brief` | You want a summary of the last 24 hours. | Nothing |
| `explain-query` | You want to know what a query does, or why it returns nothing. | Nothing |

Every skill starts with `get_context` and tells the agent to count before it reads raw
events. The investigation skills end with a report that lists each query and its time
range, so you can run them again yourself.

A step in a skill is a tool call with a query the agent adapts. For example,
`investigate-ip` counts who used an address:

```query
ecs.source.ip=203.0.113.9
| stats count() as n, dc(ecs.event.action) as actions by ecs.user.name
| sort -n | head 20
```

## The file format

```text
---
name: triage-alert
description: Triage one Trailgrep alert. Gathers the evidence behind it with the MCP tools and returns a verdict (likely_true_positive, likely_benign or needs_review) with the queries that support it. Use when given an alert id or asked whether an alert is real.
---

# Triage an alert

Goal: decide whether one alert deserves a person's time, and show the evidence so they
can check your work in a minute.
```

- `name` is lower-case letters, digits and hyphens, and equals the folder name.
- `description` says what the skill does and when to use it. An agent reads only this line
  when it decides whether to load the skill, so name the trigger.
- The body is the procedure. Name tools in backticks, and put each example query in a
  fenced block tagged `query`.

## Write your own

1. Create `skills/<name>/SKILL.md` with the front matter above.
2. Write the steps as tool calls. Say what to count first, when to stop, and what the
   report contains.
3. Run the skill test. It checks the front matter, that every tool the skill names
   exists, and that every `query` block parses:

```bash
/usr/bin/python3 -m pytest tests/mcp/test_mcp_skills.py -q
```

To serve skills from another folder, set `TRAILGREP_SKILLS_DIR` for the API server. A file
that does not parse, is larger than 64 KB, or sits in a folder with a different name is
skipped; the other skills still load.

## Limits

- A skill is text. It does not grant a permission and it does not restrict one. What an
  agent can do is decided by its API key; see [Safety](safety.md).
- The skills were checked by a test for form: front matter, tool names, queries that
  parse, and that the example rule in `write-detection-rule` passes its own tests and can
  be proposed. They were not run end to end by a live model.
- The skills assume the normalized `ecs.*` fields. If a source has no normalization, the
  agent takes field names from `get_context` instead.

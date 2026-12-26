---
title: Import Sigma rules
description: Convert Sigma rules into Trailgrep detection rules, see exactly what was approximated, and know which rules are refused and why.
order: 60
---

# Import Sigma rules

Sigma is an open YAML format for detection rules. Import Sigma rules when you already
keep rules in that format, or when you want to start from a public rule set instead of
writing each rule yourself. Trailgrep reads the Sigma file directly: there is nothing else
to install. Every converted rule lists what was approximated, and a rule that cannot be
converted with the same meaning is refused with the reason, never converted loosely.

To translate SPL searches, or queries and rule files written for Scanner, see
[Migrate from SPL and Scanner syntax](../query/migrating.md).

## Convert one rule

Save this Sigma rule as `sigma/console-login-without-mfa.yml`:

```yaml
title: Console login without MFA
id: 5a3e1f7c-1111-4222-8333-444455556666
status: test
description: A user signed in to the AWS console without a second factor.
author: Example Author
references:
  - https://example.com/advisories/console-mfa
tags:
  - attack.initial_access
  - attack.t1078.004
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventName: ConsoleLogin
    additionalEventData.MFAUsed: 'No'
  filter:
    userIdentity.type: AssumedRole
  condition: selection and not filter
falsepositives:
  - Break-glass accounts
level: high
```

Convert every rule in the folder and write the results to `converted/`:

```bash
python3 -m trailgrep.translate sigma sigma/ --out converted/
```

```text
wrote converted/sigma.console-login-without-mfa-5a3e1f7c.yml
converted 1, refused 0
```

The rule file that was written:

```yaml
# Converted from a Sigma rule by Trailgrep. Review it before promoting it from staging.
# Sigma id: 5a3e1f7c-1111-4222-8333-444455556666
# Notes:
# - Comparisons in the `where` stage read the first value when a field holds several values.
id: sigma.console-login-without-mfa-5a3e1f7c
name: Console login without MFA
description: |-
  A user signed in to the AWS console without a second factor.

  Converted from Sigma rule 5a3e1f7c-1111-4222-8333-444455556666.
severity: high
status: staging
query: |
  _type=aws:cloudtrail eventName:"ConsoleLogin" additionalEventData.MFAUsed:"No"
  | where lower(eventName) == "consolelogin" and lower(additionalEventData.MFAUsed) == "no" and not lower(userIdentity.type) == "assumedrole"
window: 5m
every: 1m
tags:
- attack.initial-access
- attack.t1078.004
references:
- https://example.com/advisories/console-mfa
author: Example Author
license: DRL-1.1
origin: sigma
false_positives:
- Break-glass accounts
```

The query has two parts because Sigma compares text without regard to case and a
Trailgrep `=` filter does not. The filter finds events that hold the words, and the `where`
stage compares the whole value in lower case. See [Case](#case) for the faster
alternative.

## Ways to import

### Command line

`python3 -m trailgrep.translate sigma <paths>` takes rule files, folders (searched for
`.yml` and `.yaml` files) and zip archives. All paths are converted as one import, so a
correlation rule in one file can refer to a rule in another.

| Option | Effect |
|---|---|
| `--out DIR` | Write one `<rule id>.yml` per converted rule. Without it, the rule files are printed |
| `--force` | With `--out`, replace rule files that already exist. Without it they are kept |
| `--source-type TYPE` | Use this `_type` for every rule (see [Log sources](#log-sources)) |
| `--index NAME` | Add `_index=NAME` to every query |
| `--case-sensitive` | Write plain `=` filters (see [Case](#case)) |
| `--json` | Print the result as JSON: rules, notes, refusals |

The exit status is 0 when every rule was converted, 1 when a rule was refused or a file
was kept, and 2 when the input could not be read.

### API

`POST /v1/rules/import-sigma` needs the `rules:write` permission. The body is one rule,
several YAML documents separated by `---`, or a zip archive of `.yml` files.

```bash
curl -s -X POST -H "Authorization: Bearer $TRAILGREP_API_KEY" \
  -H "Content-Type: application/yaml" \
  --data-binary @sigma/console-login-without-mfa.yml \
  "$TRAILGREP_API_URL/v1/rules/import-sigma?save=true"
```

```bash
curl -s -X POST -H "Authorization: Bearer $TRAILGREP_API_KEY" \
  -H "Content-Type: application/zip" \
  --data-binary @sigma-rules.zip \
  "$TRAILGREP_API_URL/v1/rules/import-sigma"
```

> **Note** The two `curl` commands were not run against a live server while this page
> was written. The answer below is what the route returned in a test that sent the rule
> above together with a rule that uses `expand`.

```json
{
  "rules": [
    {
      "rule": {
        "id": "sigma.console-login-without-mfa-5a3e1f7c",
        "name": "Console login without MFA",
        "severity": "high",
        "status": "staging",
        "window": "5m",
        "every": "1m",
        "license": "DRL-1.1",
        "origin": "sigma"
      },
      "notes": [
        "Comparisons in the `where` stage read the first value when a field holds several values."
      ],
      "title": "Console login without MFA",
      "sigma_id": "5a3e1f7c-1111-4222-8333-444455556666",
      "file": null,
      "saved": true,
      "status": "staging"
    }
  ],
  "refused": [
    {
      "title": "Sign-in by a listed administrator",
      "id": null,
      "reasons": [
        "the `expand` modifier on `userIdentity.userName` needs placeholder values (such as %Administrators%) that Trailgrep does not have. Replace the placeholder with the real values and import again."
      ],
      "file": null
    }
  ],
  "converted": 1,
  "refused_count": 1,
  "saved": 1
}
```

The `rule` object is shortened here; the real answer holds the whole rule, and a `yaml`
field with the rule file text.

| Request | Meaning |
|---|---|
| `?save=true` | Store each converted rule. Without it nothing is stored and you get the conversion only |
| `?source_type=`, `?index=`, `?case_sensitive=true` | The same options as the command line |
| `Content-Type: application/yaml` or `text/plain` | The body is YAML |
| `Content-Type: application/zip` | The body is a zip archive. `file` in the answer is the path inside the archive |
| `Content-Type: application/json` | `{"yaml": "..."}`, `{"rules": ["...", "..."]}`, `{"files": [{"name": "a.yml", "text": "..."}]}` or `{"archive": "<zip in base64>"}`, with the options and `save` as fields |

Saved rules are always stored as `staging`, whatever your role, so an imported rule never
raises alerts before you have looked at it. A rule whose Sigma status is `deprecated` or
`unsupported` is stored as `paused`. A rule whose id already exists is not overwritten:
it comes back with `"saved": false` and the reason in `error`.

To convert without storing anything, `POST /v1/query/translate` (permission `query:run`)
accepts a Sigma rule as `query` with `"source": "sigma"` and returns the rule and its
notes.

### Python

```python
from trailgrep.translate import convert_sigma

result = convert_sigma(open("sigma/console-login-without-mfa.yml").read())
for rule in result.rules:
    print(rule.rule["id"], rule.notes)
    print(rule.to_yaml())
for refusal in result.refusals:
    print(refusal.title, refusal.reasons)
```

`convert_sigma_files([(name, text), ...])` and `convert_sigma_archive(zip_bytes)` convert
several files as one import. All three accept `source_type`, `index` and
`case_sensitive`.

## After the import

1. Read the notes at the top of each rule file. They say what differs from the Sigma
   rule.
2. Add inline tests. Sigma rules carry none, and a rule file needs at least one test
   that expects an alert and one that expects none before it passes the rule checker.
3. Leave the rule in `staging` until its results look right, then promote it.

## How a rule is mapped

| Sigma | Trailgrep rule |
|---|---|
| `title` | `name` (one line, at most 128 characters) |
| `id` | Kept in `description`. The rule `id` is `sigma.<title as a slug>-<first 8 characters of the Sigma id>` |
| `description` | `description` |
| `level` | `severity`: `informational` becomes `info`, the others keep their name. No level becomes `medium`, with a note |
| `status` | `staging`; `deprecated` and `unsupported` become `paused` |
| `logsource` | A `_type` term at the start of the query, and field names (see below) |
| `detection` | `query` |
| `timeframe` | `window`. Without it the window is `5m` |
| `tags` | `tags`. `attack.initial_access` becomes `attack.initial-access`, techniques keep their id, and ATT&CK groups and software move to `mitre.` |
| `falsepositives` | `false_positives` |
| `references`, `author` | Kept. A list of authors is joined with commas |
| `license` | Kept. A rule without one gets `DRL-1.1`, the license of the public Sigma rule set |
| `fields` | `alert.fields`, one line per field |
| | `origin: sigma` is always added |

`every` is chosen from the window: the window itself when it is shorter than a minute,
`1m` up to a 15 minute window, `5m` up to an hour, `15m` up to six hours, `1h` above
that.

> **Warning** Check the license of the rules you import. `DRL-1.1` asks you to keep the
> author and a link to the rule; the converter keeps `author`, `references` and the
> Sigma id for that reason.

## Log sources

`logsource` decides the `_type` term and how field names are spelled. Sigma rules for
cloud sources often write field names in lower case (`eventname`); the converter writes
them the way the events have them (`eventName`).

| Sigma `product` | `service` or `category` | `_type` | Fields |
|---|---|---|---|
| `aws` | `cloudtrail` | `aws:cloudtrail` | As written, spelling fixed |
| `okta` | `okta` | `okta:system` | As written, spelling fixed |
| `github` | `audit` | `github:audit` | As written |
| `gcp`, `google_workspace` | `google_workspace.admin`, `.login`, `.drive`, `.token`, `.groups`, `.saml`, `.user_accounts` | `google:workspace` | `eventService`, `eventName`, `eventType`, `actor.email`, `actor.profileId`, `ipAddress` only |
| `azure` | `activitylogs`, `azureactivity` | `azure:activity` | A fixed list of Activity Log fields |
| `azure` | `signinlogs` | `entra:signin` | Log Analytics column names mapped to Microsoft Graph names (`ResultType` is `status.errorCode`) |
| `m365` | `audit`, `threat_management`, `threat_detection`, `exchange` | `m365:audit` | `eventSource`, `eventName` and `status` are read as `Workload`, `Operation` and `ResultStatus` |
| `kubernetes` | `audit`, or category `application` | `k8s:audit` or `aws:eksaudit` | As written, spelling fixed |
| `zeek` | `conn`, `dns`, `http`, `ssl`, `notice` | `zeek:conn` and so on | As written |
| any | category `process_creation` | none | Sigma's generic names (`Image`, `CommandLine`, `ParentImage`) |

For the three sources with a fixed field list, a rule that uses any other field is
refused, because a guessed field name gives a rule that never fires. Google Workspace
activity parameters are one example: the events hold them as a list of name and value
pairs that a filter cannot pair up.

Windows process creation rules get no `_type` term, because endpoint tools store process
events under different source types. Pass `--source-type` (or `source_type`) to add one.
The same option converts a rule whose log source is not in the table: the field names
are then used exactly as the rule writes them.

> **Note** The Microsoft 365 mapping follows the Office 365 Management Activity API
> schema. It was checked against synthetic events only, not against a live tenant.

## What is supported

| Sigma feature | Result |
|---|---|
| Selections as maps (`and`), lists of maps (`or`) and lists of values (`or`) | Converted |
| Keyword lists (values without a field) | Converted to a word search over every field. Punctuation between words is ignored |
| `condition` with `and`, `or`, `not`, parentheses | Converted |
| `1 of`, `all of`, with `them` or a name pattern such as `selection_*` | Converted |
| A list of conditions | Converted as `or` |
| Wildcards `*` and `?`, and `\` escapes | Converted |
| `null` and empty string values | Converted: the field is missing, or the field is empty |
| Numbers | Converted to exact `=` filters |
| Booleans | Converted. `true` also matches the text `True` |
| `contains`, `startswith`, `endswith`, `all` | Converted |
| `re`, with the `i`, `m` and `s` flags | Converted to `match()` in a `where` stage. The pattern must compile in Python |
| `cidr` | Converted to a network filter |
| `base64`, `base64offset`, with `utf16le`, `utf16be`, `utf16` or `wide` before them | Converted |
| `windash` | Converted: each dash form is one alternative |
| `exists` | Converted |
| `gt`, `gte`, `lt`, `lte` | Converted |
| `cased` | Converted to a case-sensitive filter with no `where` stage |
| `fieldref` | Converted to a comparison of two fields in a `where` stage |
| `timeframe` | Becomes `window`. A month counts as 30 days |
| Aggregation in the condition (`count() by src > 10`) | Converted to `stats` and `where`, with a note that the form is deprecated in Sigma |
| Correlation rules: `event_count`, `value_count`, `value_sum`, `value_avg` | One aggregating rule (see below) |
| Correlation rules: `temporal`, `temporal_ordered` | A Trailgrep correlation rule over the member rules |
| `expand` | Refused. Placeholders need values that only you have |
| Time modifiers (`minute`, `hour`, `day`, `week`, `month`, `year`) | Refused |
| A UTF-16 modifier without `base64` after it | Refused |
| `near` | Refused. Write a `temporal` correlation instead |
| `2 of ...` and other counts | Refused. Sigma defines only `1 of` and `all of` |
| Correlation type `value_percentile`, and field `aliases` | Refused |
| Rule collections (`action: global`) and Sigma filter documents | Refused |
| A `timeframe` or `timespan` longer than 30 days | Refused. 30 days is the longest window a rule can have |
| A log source with no row in the table above | Refused, unless you pass a source type |

When one rule in a file is refused, the others are still converted.

## Case

Sigma matches text without regard to case. A Trailgrep `:` filter also ignores case but
matches words, and `=` matches the whole value in exactly the case written. The
converter keeps the Sigma meaning by default:

```query
_type=aws:cloudtrail eventName:"ConsoleLogin"
| where lower(eventName) == "consolelogin"
```

With `--case-sensitive` the same selection becomes one exact filter:

```query
_type=aws:cloudtrail eventName="ConsoleLogin"
```

The second form is faster, because an exact filter is answered by the index and a
`where` stage reads every event the filter lets through. It is also what you want when
the source always writes the value the same way, which is true for most API event names.
It misses an event whose value is spelled with different case. Values without letters,
such as numbers and addresses, never need the `where` stage.

A `where` stage reads the first value when a field holds several values. Every rule that
was converted with a `where` stage carries a note that says so; check those rules when
the field can hold a list.

## Correlation rules

An `event_count`, `value_count`, `value_sum` or `value_avg` correlation becomes one rule:
the query of the rule it refers to, followed by `stats` and `where`. This Sigma pair:

```yaml
title: Failed console login
name: failed_login
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventName: ConsoleLogin
    errorMessage: Failed authentication
  condition: selection
level: low
---
title: Many failed logins
correlation:
  type: event_count
  rules:
    - failed_login
  group-by:
    - sourceIPAddress
  timespan: 10m
  condition:
    gte: 10
level: high
```

becomes a single rule with `window: 10m`, `group_by: [sourceIPAddress]` and this query:

```query
_type=aws:cloudtrail eventName:"ConsoleLogin" errorMessage:"Failed authentication"
| where lower(eventName) == "consolelogin" and lower(errorMessage) == "failed authentication"
| stats count() as event_count by sourceIPAddress
| where event_count >= 10
```

The rule that is counted is not imported on its own, because in Sigma it raises no alert
by itself. Add `generate: true` to the correlation to import both.

A `temporal` or `temporal_ordered` correlation becomes a Trailgrep correlation rule
(`type: correlation`) with `all_of` or `sequence`. Its member rules are imported too,
each with `group_by` set to the field the correlation matches on. The correlation must
group by exactly one field.

Differences to know about:

- An event with no value in a group-by field is left out of the count.
- A group with no matching event produces no row, so a condition such as `lt: 1` can
  never fire.
- A correlation must be imported together with the rules it refers to, in the same file,
  folder or archive.
- When a correlation is refused, the rules it refers to are still imported, with a note
  that they now stand alone.

## Limits

- The converter covers the Sigma rule format and the correlation format described
  above. Sigma processing pipelines written for other tools are not read; the table in
  [Log sources](#log-sources) takes their place.
- At most 20,000 rule files and 256 MB unpacked in one zip archive, and 2,000,000
  characters in one YAML body.
- The rule sets tested are rules written for the test suite. No public rule set is
  bundled with Trailgrep.

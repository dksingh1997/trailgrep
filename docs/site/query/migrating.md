---
title: Migrate from SPL and Scanner syntax
description: Translate SPL searches, Scanner queries and Scanner detection rules into the Trailgrep query language, and learn where the languages behave differently.
order: 90
---

# Migrate from SPL and Scanner syntax

When you move to Trailgrep you bring saved searches, dashboard queries and detection rules
written in another query language. You do not have to rewrite them by hand. Trailgrep
translates SPL (the Splunk search language) and Scanner query syntax into its own query
language, tells you what it approximated, and names anything it could not translate.
Use this page to translate queries, to convert rule files written for Scanner, and as a
reference for the differences between the languages. Sigma rules have their own page:
[Import Sigma rules](../detections/sigma.md).

## Translate one query

```bash
python3 -m trailgrep.translate query --from spl 'index=web status>=500 earliest=-4h | stats count by host | sort - count | head 5'
```

The translated query is printed on standard output:

```query
_index=web status>=500
| stats count() by host
| sort -count
| head 5
```

Everything else is printed on standard error, so you can pipe the query on its own:

```text
time range: start=-4h
note: `<` and `>` compare as numbers when the stored value is a number. A number stored as text is compared as text.
note: `earliest=` and `latest=` are not part of a Trailgrep query: pass them beside it as `start` and `end`.
```

Read the notes. A note says how the translated query differs from the original. A
warning names something you must check. A `not translated` line names a construct with
no equivalent and says what to do instead.

## Ways to translate

### Command line

`python3 -m trailgrep.translate query [TEXT]` translates one query. Without `TEXT`, or with
`-`, it reads standard input.

| Option | Effect |
|---|---|
| `--from spl`, `--from scanner`, `--from sigma` | The language of the text. Without it the language is detected and named in a `read as:` line |
| `--case-sensitive` | Write plain `=` filters (see [Case](#case)) |
| `--json` | Print the whole result as JSON |

The exit status is 0 when the whole text was translated, 1 when a part was left out, and
2 when the text could not be read.

Detection looks for the signs of each language: `index=`, `sourcetype=`, upper-case
`AND` and `OR`, and SPL command names on one side; `@index`, `%ingest.source_type`,
`column: value`, `@q.` columns and `let` on the other. A short query such as `error`
reads the same in both and is taken as SPL. Name the language when you know it.

### API

`POST /v1/query/translate` needs the `query:run` permission.

```bash
curl -s -X POST -H "Authorization: Bearer $TRAILGREP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"query": "index=web status>=500 earliest=-4h | transaction session_id | stats count", "source": "spl"}' \
  "$TRAILGREP_API_URL/v1/query/translate"
```

> **Note** The `curl` command was not run against a live server while this page was
> written. The answer below is what the route returned for the same body in a test.

```json
{
  "source": "spl",
  "detected": false,
  "query": "_index=web status>=500",
  "rule": null,
  "notes": [
    "`<` and `>` compare as numbers when the stored value is a number. A number stored as text is compared as text.",
    "`earliest=` and `latest=` are not part of a Trailgrep query: pass them beside it as `start` and `end`."
  ],
  "warnings": [
    "The query stops before `| transaction`: that command and the 1 after it were left out."
  ],
  "unsupported": [
    "the command `transaction`. Group with `stats earliest() as first, latest() as last, values(...) by <key>`, or write a correlation rule for an ordered sequence."
  ],
  "complete": false,
  "time_range": {
    "start": "-4h",
    "end": null
  }
}
```

| Request field | Meaning |
|---|---|
| `query` | The text to translate. Required, at most 2,000,000 characters |
| `source` | `spl`, `scanner`, `sigma` or `auto` (the default). `from` is accepted as another name for this field |
| `case_sensitive` | `true` writes plain `=` filters (see [Case](#case)) |
| `source_type`, `index` | Used for Sigma rules only |

The three options can also be given in the query string. Text that cannot be read at
all, such as a quote that is never closed, is answered with status 400 and the place of
the problem, counted in characters from 0:

```json
{
  "error": {
    "code": "untranslatable",
    "message": "The text could not be read: a double quote is never closed.",
    "position": 24
  }
}
```

### Python

```python
from trailgrep.translate import translate

result = translate("index=web status>=500 | stats count by host", source="spl")
print(result.query)
for note in result.notes:
    print("note:", note)
print(result.complete)
```

`translate(text, source="auto", case_sensitive=False)` raises `TranslateError` for text
it cannot read. A construct with no equivalent does not raise: it is listed in
`result.unsupported`.

## What the result holds

| Field | Meaning |
|---|---|
| `query` | The translated query. `null` when nothing could be translated |
| `notes` | What was approximated, and how. The query still means the same |
| `warnings` | What to check before you rely on the query: a value the translator had to choose, or a part that was left out |
| `unsupported` | Each construct with no equivalent, by name, with what to do instead |
| `complete` | `true` when there is a query and nothing is listed in `unsupported` |
| `time_range` | `start` and `end` taken from `earliest=` and `latest=`. Present only when the text had one of them |
| `source`, `detected` | The language the text was read as, and whether it was detected |
| `rule` | The converted rule, when the text was a Sigma rule or a Scanner rule file |

When a command has no equivalent, the query stops before it. The commands in front of
it are translated, the rest are left out, and a warning says how many. Nothing after
the stop is guessed.

## Case

This is the one difference you have to decide about. `field=value` ignores case in SPL,
and `column = value` ignores case in Scanner syntax unless the value is in double
quotes. In Trailgrep, `=` matches the whole value in exactly the case written, and `:`
matches words without regard to case.

By default the translator keeps the meaning of the original. The filter finds the words
of the value through the index, and a `where` stage compares the whole value in lower
case:

```query
_index=aws eventName:"ConsoleLogin"
| where lower(eventName) == "consolelogin"
```

With `--case-sensitive` (`"case_sensitive": true` in the API) the same search becomes
one exact filter:

```query
_index=aws eventName="ConsoleLogin"
```

The second form is faster: an exact filter is answered by the index, and a `where` stage
reads every event the filter lets through. Use it when the source always writes the
value the same way, which is true for most API event names. It misses an event whose
value is spelled with different case. Values without letters, such as numbers and
addresses, are always translated to plain `=`.

A `where` stage reads the first value when a field holds several values. Every
translation that adds a `where` stage carries a note that says so.

## From SPL

The tables show one term or one command on each row. The Trailgrep column was produced by
the translator with `--case-sensitive`, so that each row shows the direct equivalent.

### Search terms

| SPL | Trailgrep | Notes |
|---|---|---|
| `index=web` | `_index=web` | |
| `sourcetype=aws:cloudtrail` | `_type=aws:cloudtrail` | See [Source types](#source-types) |
| `error` | `error` | A bare word matches whole words in any field. SPL searches the raw text of the event, which Trailgrep does not keep |
| `"access denied"` | `"access denied"` | The words, in this order |
| `status=404` | `status=404` | |
| `user=alice` | `user="alice"` | Without `--case-sensitive`, a `where` stage is added (see [Case](#case)) |
| `user=adm*` | `user=adm*` | Without `--case-sensitive`: `where startswith(lower(user), "adm")` |
| `status!=200` | `status:* not status=200` | SPL `!=` is true only when the field exists |
| `NOT user=*` | `not user:*` | The field is missing |
| `bytes>1000` | `bytes>1000` | Compares as numbers when the stored value is a number |
| `src_ip=198.51.100.0/24` | `src_ip=198.51.100.0/24` | Every address in the network |
| `action IN (allow, deny)` | `action=("allow" "deny")` | |
| `error OR timeout` | `error or timeout` | `AND`, `OR` and `NOT` are written in lower case |
| `field::value` | `field="value"` | Read as `field=value` |

`earliest=` and `latest=` are taken out of the query and returned as the time range.
`tag=` and `eventtype=` name objects defined in Splunk; the term is kept as a field
comparison with a warning, and you replace it with the search it stands for. The
`date_hour` family of fields does not exist in Trailgrep; compute the value with
`eval hour = strftime(_time, "%H")`. A macro in backticks is reported as not translated:
paste the search text of the macro in its place.

### Commands

| SPL | Trailgrep | Notes |
|---|---|---|
| `stats count by host` | `stats count() by host` | Aggregates take parentheses |
| `stats dc(user) as users by src` | `stats dc(user) as users by src` | |
| `stats sum(bytes) by host` | `stats sum(bytes) by host` | The column is named `sum_bytes`. Later uses of `sum(bytes)` are renamed |
| `stats count(eval(status>=500)) as errors by host` | `stats count(status >= 500) as errors by host` | |
| `stats first(user) as newest by host` | `stats last(user) as newest by host` | SPL `first()` is the newest event. Trailgrep names the two by time |
| `stats count by _time span=1h` | `eval _time = time_bucket(_time, "1h")` then `stats count() by _time` | |
| `timechart span=5m count by host` | `timechart span=5m count() by host` | Without `span=`, `span=1h` is used and a warning says so |
| `chart count over host by status` | `stats count() by host, status` | One row for each pair, not one column for each value |
| `top limit=5 uri` | `top 5 uri` | |
| `rare user` | `rare 10 user` | |
| `sort - count` | `sort -count` | |
| `head 20` | `head 20` | |
| `tail 5` | `tail 5` | |
| `fields host, status` | `fields host, status` | |
| `fields - secret` | `fields - secret` | |
| `table _time, src` | `fields _time, src` | |
| `rename src as source_ip` | `rename src as source_ip` | |
| `where count > 10` | `where count > 10` | |
| `search count>10` | `where count > 10` | After another command. A leading `search` is part of the filter |
| `eval mb=round(bytes/1048576, 2)` | `eval mb = round(bytes / 1048576, 2)` | Several assignments become one `eval` each |
| `dedup src` | `dedup src` | `src:*` is added to the filter, because SPL drops events that lack the field |
| `lookup assets ip as src OUTPUT owner` | `lookup assets ip as src output owner` | Upload the [lookup table](../transform/lookup-tables.md) first |
| `rex field=uri "(?<version>v[0-9]+)"` | `rex uri "(?<version>v[0-9]+)"` | |
| `regex uri="^/admin"` | `where match(uri, /^\/admin/)` | |
| `fillnull value=0 bytes` | `eval bytes = coalesce(bytes, 0)` | |
| `bin _time span=1h` | `eval _time = time_bucket(_time, "1h")` | Only `_time` with a `span=` |
| `spath input=payload path=user.name output=who` | `eval who = json_extract(payload, "user.name")` | |

`iplocation` is left out with a note. Trailgrep has no GeoIP command: with enrichment on at
ingest the country is already in `ecs.source.geo.country_iso_code` (see
[GeoIP](../transform/geoip.md)).

### Eval and where expressions

| SPL | Trailgrep | Notes |
|---|---|---|
| `eval kind=if(status>=500, "error", "ok")` | `eval kind = if(status >= 500, "error", "ok")` | |
| `eval kind=case(status>=500, "error", true(), "ok")` | `eval kind = case(status >= 500, "error", true, "ok")` | |
| `eval who=coalesce(user, account)` | `eval who = coalesce(user, account)` | |
| `eval who=user."@".domain` | `eval who = concat(user, "@", domain)` | `.` joins text in SPL |
| `eval first=substr(uri, 1, 4)` | `eval first = substr(uri, 0, 4)` | SPL counts from 1, Trailgrep from 0 |
| `eval day=strftime(_time, "%Y-%m-%d")` | `eval day = strftime(_time, "%Y-%m-%d")` | |
| `eval age=now()-_time` | `eval age = now() - to_epoch(_time)` | `_time` is a timestamp in Trailgrep, not a number |
| `eval n=mvcount(tags)` | `eval n = mvcount(tags)` | |
| `where isnull(user)` | `where isnull(user)` | |
| `where isnotnull(user)` | `where not isnull(user)` | |
| `where like(uri, "/api/%")` | `where startswith(uri, "/api/")` | |
| `where match(uri, "^/api/v[0-9]+")` | `where match(uri, "^/api/v[0-9]+")` | |
| `where cidrmatch("198.51.100.0/24", src)` | `where cidrmatch("198.51.100.0/24", src)` | |
| `where user IN ("alice", "bob")` | `where in(user, "alice", "bob")` | |

A field name with a dot must be in single quotes in an SPL `eval`, as in
`'userIdentity.arn'`. Without the quotes SPL reads the dot as joining two fields, and so
does the translator, with a warning.

These functions are also translated: `lower`, `upper`, `len`, `trim`, `abs`, `floor`,
`ceil`, `round`, `split`, `replace`, `urldecode`, `md5`, `sha256`, `mvjoin`, `mvindex`,
`tonumber`, `tostring` and `json_extract`. A function with no equivalent, such as
`strptime` or `mvfilter`, stops the query at that command and is named with a
suggestion.

### Worked examples

Each example shows the SPL first and the translation after it, as the translator wrote
it without `--case-sensitive`.

Failed console sign-ins by address:

```text
index=aws sourcetype=aws:cloudtrail eventName=ConsoleLogin errorMessage="Failed authentication"
| stats count by sourceIPAddress
| where count > 10
```

```query
_index=aws _type=aws:cloudtrail eventName:"ConsoleLogin" errorMessage:"Failed authentication"
| where lower(eventName) == "consolelogin" and lower(errorMessage) == "failed authentication"
| stats count() by sourceIPAddress
| where count > 10
```

The same search with `--case-sensitive`:

```query
_index=aws _type=aws:cloudtrail eventName="ConsoleLogin" errorMessage="Failed authentication"
| stats count() by sourceIPAddress
| where count > 10
```

Addresses that failed to sign in as many users. The source type name used by the Splunk
add-on becomes the Trailgrep source type:

```text
index=okta sourcetype=OktaIM2:log eventType=user.session.start outcome.result=FAILURE
| stats dc(actor.alternateId) as users by client.ipAddress
| sort - users
| head 20
```

```query
_index=okta _type=okta:system eventType:"user.session.start" outcome.result:"FAILURE"
| where lower(eventType) == "user.session.start" and lower(outcome.result) == "failure"
| stats dc(actor.alternateId) as users by client.ipAddress
| sort -users
| head 20
```

Server errors over time:

```text
index=web status>=500 | timechart span=5m count by host
```

```query
_index=web status>=500
| timechart span=5m count() by host
```

A negated wildcard. It cannot be answered by the index without losing the match on
case, so the whole test moves into `where`:

```text
index=web NOT user=svc_* | top limit=5 uri
```

```query
_index=web
| where not startswith(lower(user), "svc_")
| top 5 uri
```

A field extracted with a regular expression:

```text
index=web | rex field=uri "^/api/(?<version>v[0-9]+)/" | stats count by version
```

```query
_index=web
| rex uri "^/api/(?<version>v[0-9]+)/"
| stats count() by version
```

A subsearch becomes a subquery. The field equals one of the values the subquery
returns, compared exactly, with at most 10,000 values:

```text
index=web [search index=threat | fields src] | stats count by src
```

```query
_index=web src in {{ _index=threat | fields src }}
| stats count() by src
```

A join on a subsearch:

```text
index=web | join type=left src [search index=assets | fields src, owner]
```

```query
_index=web
| join type=left {{ _index=assets | fields src, owner }} on src
```

Two assignments in one `eval`:

```text
index=web
| eval mb=round(bytes/1024/1024, 2), day=strftime(_time, "%Y-%m-%d")
| stats sum(mb) as total by day
```

```query
_index=web
| eval mb = round(bytes / 1024 / 1024, 2)
| eval day = strftime(_time, "%Y-%m-%d")
| stats sum(mb) as total by day
```

A command with no equivalent. The query stops before it:

```text
index=web | transaction session_id | stats avg(duration)
```

```query
_index=web
```

```text
warning: The query stops before `| transaction`: that command and the 1 after it were left out.
not translated: the command `transaction`. Group with `stats earliest() as first, latest() as last, values(...) by <key>`, or write a correlation rule for an ordered sequence.
```

### Time ranges

`earliest=` and `latest=` are not part of a Trailgrep query. The translator takes them out
and returns them as the time range; pass them as `start` and `end` with the search.

Converted: `now`, a plain offset such as `-24h`, `-90m` or `-7d`, epoch seconds, and an
RFC 3339 time. Not converted: a snapped time such as `-7d@d` or `@d`, an offset in
months, and the Splunk date format. For those a warning names the term, and you set the
time range yourself.

### Source types

`sourcetype=` becomes `_type=`. The names used by common Splunk add-ons are mapped to
the Trailgrep source type that reads the same data:

| Splunk source type | Trailgrep source type |
|---|---|
| `aws:cloudtrail` | `aws:cloudtrail` |
| `aws:cloudwatchlogs:vpcflow` | `aws:vpcflow` |
| `aws:s3:accesslogs` | `aws:s3access` |
| `aws:elb:accesslogs` | `aws:alb` |
| `aws:cloudfront:accesslogs` | `aws:cloudfront` |
| `aws:config` | `aws:config` |
| `OktaIM2:log` | `okta:system` |
| `github:cloud:audit`, `github:enterprise:audit` | `github:audit` |
| `o365:management:activity` | `m365:audit` |
| `azure:monitor:activity` | `azure:activity` |
| `azure:aad:signin` | `entra:signin` |
| `azure:aad:audit` | `entra:audit` |
| `kube:apiserver:audit` | `k8s:audit` |
| `bro:conn:json`, `zeek:conn:json` | `zeek:conn` (the same for `dns`, `http`, `ssl` and `notice`) |
| `suricata` | `suricata:eve` |
| `linux:audit` | `linux:auditd` |
| `access_combined` | `apache:access` |

Any other source type is kept as written, with a warning to check it against the
`_type` your data has.

Field names are not changed. Trailgrep keeps the field names of the source, so a search
written against the fields of the raw event, such as `eventName` for CloudTrail, carries
over as it is. A search written against field names that an add-on or a data model
created, such as `src`, `dest` or `action`, needs those names changed by hand to the
fields of the source or to the `ecs.*` fields.

### Commands that are not translated

A command with no equivalent is named with a suggestion, and the query stops before it.
The most common ones:

| Command | What to do instead |
|---|---|
| `transaction` | Group with `stats earliest() as first, latest() as last, values(...) by <key>`, or write a correlation rule for an ordered sequence |
| `eventstats` | Compute the aggregate in a subquery and add it with `join` |
| `streamstats`, `accum`, `delta` | There is no running aggregate and no row-to-row reference. `timechart` gives one row for each time bucket |
| `append`, `appendcols`, `union`, `multisearch` | Run the queries separately, or bring the second one in with `join` |
| `tstats`, `datamodel`, `pivot` | Query the events: a filter on `_type` and the fields, followed by `stats` |
| `inputlookup` | Read the table as `lookuptable("name")` in `field in ...` or in `join` |
| `outputlookup` | Upload lookup tables through the lookups API |
| `collect`, `sendalert`, `sendemail` | Write a detection rule. Its alerts are stored and sent to the rule's sinks |
| `map`, `format`, `return` | Use a subquery: `field in {{ ... }}` or `join {{ ... }} on field` |
| `mvexpand` | Group by the field: `stats ... by field` counts an event once in each of its values |
| `makeresults` | A query always starts from events |
| `convert`, `fieldformat` | `eval` with `tonumber()`, `tostring()` or `strftime()` |
| `xyseries`, `untable` | Keep the long form: `stats ... by a, b` |
| `predict`, `anomalydetection` | There is no forecasting. Compare against a baseline subquery in a detection rule |

The translator knows 59 such commands by name. A command it has never heard of is
reported the same way, with the list of stages Trailgrep has. These forms of supported
commands are also reported instead of translated: `top ... by`, `dedup` with a count, `bin` on a field
other than `_time`, `join` on more than one field, `lookup` on more than one key, and
wildcards in `fields`, `table` and `rename`.

## From Scanner syntax

Scanner syntax and the Trailgrep query language have the same shape: a filter, then stages
separated by `|`. Most queries carry over with small changes. The differences are in
what `=` means, in the names of result columns, and in which rows `head` and `tail`
return.

### Filters

| Scanner | Trailgrep | Notes |
|---|---|---|
| `@index=aws` | `_index=aws` | |
| `%ingest.source_type="aws:cloudtrail"` | `_type=aws:cloudtrail` | `@scnr.source_type` is read the same way |
| `eventName: ConsoleLogin` | `eventName:ConsoleLogin` | Whole words, ignoring case, in both languages |
| `eventName = "ConsoleLogin"` | `eventName="ConsoleLogin"` | Double quotes: the whole value, in the case written, in both languages |
| `eventName = ConsoleLogin` | `eventName="ConsoleLogin"` | With `--case-sensitive`. Without it a `where` stage is added (see [Case](#case)) |
| `eventName: Delete*` | `eventName:Delete*` | |
| `eventName: (StopLogging DeleteTrail)` | `eventName:(StopLogging DeleteTrail)` | |
| `status >= 500` | `status>=500` | |
| `not user: *` | `not user:*` | The column is missing |
| `*.arn: admin` | `*.arn:admin` | A column wildcard |
| `**: denied` | `**:denied` | Any column at any depth |
| `denied` | `denied` | |
| `"access denied"` | `"access denied"` | |
| `user: alice and not (status = 200 or status = 204)` | `user:alice not status=(200 204)` | `and` between terms is optional in Trailgrep |
| `user.emails[*]: "dana@example.com"` | `user.emails:"dana@example.com"` | List indexes are dropped: Trailgrep reads through lists. A `where` stage is added for the quoted text (see below) |

### Stages

| Scanner | Trailgrep | Notes |
|---|---|---|
| `count by host` | `stats count() by host` | |
| `countdistinct(user) by host` | `stats dc(user) by host` | `@q.uniq` is `dc_user` |
| `max(bytes) by host` | `stats max(bytes) by host` | `@q.max` is `max_bytes` |
| `avg(bytes) by host` | `stats avg(bytes) by host` | `@q.avg` is `avg_bytes` |
| `percentile(95, latency) by host` | `stats p95(latency) by host` | `@q.value` is `p95_latency` |
| `stats sum(bytes) as total, countdistinct(user) as users by host` | `stats sum(bytes) as total, dc(user) as users by host` | The count column that `stats` adds there is left out unless a later stage reads `@q.count` |
| `groupbycount(host)` | `stats count() by host` then `sort -count` | |
| `rename @q.count as n` | `rename count as n` | |
| `table host, status` | `fields host, status` | |
| `where @q.count > 10` | `where count > 10` | |
| `eval mb = bytes / 1048576` | `eval mb = bytes / 1048576` | Functions such as `math.round` and `str.concat` are written `round` and `concat` |
| `head 20` after a filter | `sort _time` then `head 20` | The oldest events there. Trailgrep lists the newest first |
| `tail 20` after a filter | `head 20` | The newest events. The rows come newest first, not oldest first |
| `head 5` after an aggregation | `head 5` | |

### Worked examples

Each example shows the Scanner query first and the translation after it, as the
translator wrote it without `--case-sensitive`.

Quoted values, a count and a test on the count:

```text
%ingest.source_type="aws:cloudtrail"
eventName = "ConsoleLogin" and errorMessage = "Failed authentication"
| count by sourceIPAddress
| where @q.count > 10
```

```query
_type=aws:cloudtrail eventName="ConsoleLogin" errorMessage="Failed authentication"
| stats count() by sourceIPAddress
| where count > 10
```

A value without quotes ignores case there, so the translation keeps that:

```text
userIdentity.userName = alice
```

```query
userIdentity.userName:"alice"
| where lower(userIdentity.userName) == "alice"
```

Double-quoted text after `:` is case-sensitive there. A word search in Trailgrep ignores
case, so a `where` stage checks the spelling:

```text
message: "Access Denied"
```

```query
message:"Access Denied"
| where contains(message, "Access Denied")
```

A network and a missing column:

```text
src_ip: cidr`198.51.100.0/24` and not user: *
```

```query
src_ip=198.51.100.0/24 not user:*
```

The busiest hosts:

```text
status >= 500 | groupbycount(host) | head 5
```

```query
status>=500
| stats count() by host
| sort -count
| head 5
```

The oldest matching events:

```text
eventName: DeleteTrail | head 20
```

```query
eventName:DeleteTrail
| sort _time
| head 20
```

Addresses that failed to sign in as many users:

```text
%ingest.source_type="okta:system" eventType: user.session.start outcome.result = "FAILURE"
| stats countdistinct(actor.alternateId) as users by client.ipAddress
| where users > 5
```

```query
_type=okta:system eventType:user.session.start outcome.result="FAILURE"
| stats dc(actor.alternateId) as users by client.ipAddress
| where users > 5
```

A share of a total, with an inline subquery:

```text
@index=web status >= 500
| stats count() as errors by host
| eval pct = 100 * errors / toscalar({{ @index=web | count }})
| where pct > 20
```

```query
_index=web status>=500
| stats count() as errors by host
| eval pct = 100 * errors / toscalar({{ _index=web | stats count() }})
| where pct > 20
```

A baseline. The accounts that acted in this time range and not in the 14 days before
it. The time window of the subquery becomes `earliest=` and `latest=` inside it, and
`lookup` followed by a test for a missing match becomes `join type=anti`:

```text
let start = timerange.start(@@timerange);
let known = {{
  from(timerange=[datetime.add(start, timedelta.seconds(-14 * 86400)), start])
  %ingest.source_type="github:audit" | count by actor
}};
%ingest.source_type="github:audit"
| count by actor
| lookup(known, actor, actor, "before" as right)
| where not before.actor: *
```

```query
let known = {{ earliest=@start-14d latest=@start _type=github:audit | stats count() by actor }};
_type=github:audit
| stats count() by actor
| join type=anti $known on actor prefix before
```

A lookup table, keeping only the rows with a match:

```text
@index=web
| count by src
| lookup(lookuptable.read("assets"), src, ip, "asset" as right)
| where asset.ip: *
```

```query
_index=web
| stats count() by src
| join type=inner lookuptable("assets") on src = ip prefix asset
```

A stage that does not exist there is reported, and the query stops before it:

```text
status >= 500 | count by host | sort -host
```

```query
status>=500
| stats count() by host
```

```text
warning: The query stops before `| sort -host`: that stage was left out.
not translated: the stage `sort`. The stages there are stats, count, countdistinct, min, max, avg, sum, stdev, var, percentile, groupbycount, head, tail, rename, table, where, eval and lookup.
```

### What behaves differently

- **`=` and case.** `column = value` ignores case there unless the value is in double
  quotes. Trailgrep `=` never ignores case. The translator writes `=` for quoted values and
  for values without letters, and a word filter plus a `where` stage for the rest. See
  [Case](#case).
- **Words.** `:` and bare words match whole words in both languages, but the words are
  cut differently: Trailgrep also splits at `_`, so `user` matches inside `user_name`. A
  `*` stands for part of one word.
- **Result columns.** Columns named `@q.*` have plain names in Trailgrep: `count`,
  `dc_user`, `max_bytes`, `p95_latency`. The translator renames later uses and says so
  in a note. A `@q.` name that the stage before it does not produce is kept as written,
  with a warning.
- **The count column of `stats`.** `stats` always adds a count there. The translator
  adds `count()` only when a later stage or an alert template reads `@q.count`.
- **`head` and `tail` after a filter.** They return the oldest and the newest events
  there. Trailgrep returns the newest first, so `head` gets a `sort _time` in front and
  `tail` becomes `head`.
- **`lookup`.** It becomes `join type=left`. Followed by a test of the table's key
  column it becomes `join type=inner` or `join type=anti`. Without a prefix for the
  table's columns, a column that exists on both sides keeps the row's value there and
  takes the table's value here; a warning says so.
- **Networks.** A `cidr` value matches a field whose whole value is an address in the
  network. There, `:` also finds an address inside longer text.
- **`let` values in a filter.** A comparison such as `where @q.count > limit`, with
  `limit` bound by `let`, is reported and not translated, because a filter compares with
  the word `limit` and not with the value. Compute a column with `eval` first and
  compare that column with a number.

## Convert Scanner detection rules

`python3 -m trailgrep.translate rules <paths>` converts detection rule files written for
Scanner into Trailgrep rule files, so that you can bring your own rules with you. It takes
files and folders (searched for `.yml` and `.yaml` files). Trailgrep ships none of
Scanner's rules: convert the files you wrote.

This rule file is `old-rules/trail-stopped.yml`:

```yaml
name: CloudTrail logging stopped
enabled: Active
description: Someone stopped or deleted a trail.
severity: High
query_text: |
  %ingest.source_type="aws:cloudtrail"
  eventName: (StopLogging DeleteTrail)
  | count by userIdentity.arn
time_range_s: 900
run_frequency_s: 300
alert_per_row: true
tags:
  - tactics.ta0005.defense_evasion
  - techniques.t1562.impair_defenses
alert_template:
  info:
    - label: Who
      value: "{{userIdentity.arn}}"
    - label: Calls
      value: "{{@q.count}}"
tests:
  - name: One call is enough
    now_timestamp: "2026-12-20T10:04:00Z"
    dataset_inline: |
      {"@scnr.datetime": "2026-12-20T10:00:00Z", "@scnr.source_type": "aws:cloudtrail", "eventName": "StopLogging", "userIdentity": {"arn": "arn:aws:iam::111122223333:user/dana"}}
    expected_detection_result: true
  - name: Other calls are ignored
    now_timestamp: "2026-12-20T10:04:00Z"
    dataset_inline: |
      {"@scnr.datetime": "2026-12-20T10:00:00Z", "@scnr.source_type": "aws:cloudtrail", "eventName": "DescribeTrails", "userIdentity": {"arn": "arn:aws:iam::111122223333:user/dana"}}
    expected_detection_result: false
```

A second file in the folder, `noisy-hosts.yml`, holds a rule whose query ends in
`| sort -host`.

```bash
python3 -m trailgrep.translate rules old-rules/ --out converted/ --status staging
```

```text
wrote converted/imported.cloudtrail-logging-stopped.yml
refused Hosts with many server errors (old-rules/noisy-hosts.yml): the stage `sort`. The stages there are stats, count, countdistinct, min, max, avg, sum, stdev, var, percentile, groupbycount, head, tail, rename, table, where, eval and lookup.
converted 1, refused 1
```

The converted file starts with the notes as comments, followed by the rule:

```yaml
id: imported.cloudtrail-logging-stopped
name: CloudTrail logging stopped
description: Someone stopped or deleted a trail.
severity: high
status: staging
query: |
  _type=aws:cloudtrail eventName:(StopLogging DeleteTrail)
  | stats count() by userIdentity.arn
window: 15m
every: 5m
group_by:
- userIdentity.arn
tags:
- attack.defense-evasion
- attack.t1562
alert:
  fields:
  - label: Who
    value: '{{ userIdentity.arn }}'
  - label: Calls
    value: '{{ count }}'
origin: scanner
tests:
- name: One call is enough
  now: '2026-12-20T10:05:00Z'
  events:
  - _time: '2026-12-20T10:00:00Z'
    _type: aws:cloudtrail
    eventName: StopLogging
    userIdentity:
      arn: arn:aws:iam::111122223333:user/dana
  expect:
    alerts: 1
- name: Other calls are ignored
  now: '2026-12-20T10:05:00Z'
  events:
  - _time: '2026-12-20T10:00:00Z'
    _type: aws:cloudtrail
    eventName: DescribeTrails
    userIdentity:
      arn: arn:aws:iam::111122223333:user/dana
  expect:
    alerts: 0
```

A rule is converted whole or refused with the reason. It is never converted with a part
of its query left out. The inline tests are carried over and run against the converted
rule during the conversion. A test whose outcome changed is kept as it is and reported
in a `check` line and in a comment in the file, so the difference stays visible.

| Option | Effect |
|---|---|
| `--out DIR` | Write one `<rule id>.yml` per converted rule. Without it, the rule files are printed |
| `--force` | With `--out`, replace rule files that already exist. Without it they are kept |
| `--status staging` | Give every converted rule this status: `staging`, `active` or `paused`. Without it the rule keeps its own |
| `--case-sensitive` | Write plain `=` filters (see [Case](#case)) |
| `--json` | Print the result as JSON: rules, notes, warnings, refusals |

The exit status is 0 when every rule was converted, 1 when a rule was refused, a file
was kept or a converted rule has a `check` line, and 2 when the input could not be read.

### How a rule is mapped

| Scanner rule | Trailgrep rule file |
|---|---|
| `name` | `name`, and `id` as `imported.` followed by the name in lower case with dashes |
| `description` | `description` |
| `severity` | `severity` in lower case. `Informational` becomes `info` and `Fatal` becomes `critical` |
| `enabled` | `status`: `Active`, `Staging` and `Paused` become `active`, `staging` and `paused` |
| `query_text` | `query`, translated |
| `time_range_s` | `window`, 30 days at most |
| `run_frequency_s` | `every` |
| `dedup_window_s` | `dedup` |
| `alert_per_row` | `group_by` on the columns the query groups by, or on `_id` for a query without an aggregation |
| `tags` | `tags`. MITRE tags take the `attack.` form used by Sigma |
| `event_sink_keys` | `sinks`. Create sinks with these names |
| `alert_template` | `alert`: labeled values become `fields`, and the first action that is a link becomes `runbook`. See [Alert formatting](../detections/alert-formatting.md) |
| `tests` | `tests`: `dataset_inline` becomes `events`, `now_timestamp` becomes `now` moved up to the next run time, `expected_detection_result` becomes `expect.alerts` |

In Python, `convert_scanner_rules(yaml_text, case_sensitive=False, status=None)` from
`trailgrep.translate` returns the same result: `rules`, each with `rule`, `notes`,
`warnings` and `to_yaml()`, and `refusals`, each with `title` and `reasons`.

## Limits

- The translators work on the text of a query. They do not know your data, so they
  cannot tell whether a field exists or which case a value is stored in.
- SPL macros, saved searches, tags, event types and data models are defined inside
  Splunk and are not read. Replace each with the search it stands for.
- Field names are kept as written. Names created by a Splunk add-on are not renamed.
- A `where` stage reads the first value when a field holds several values.
- A translated query is checked to parse. It is not run. Run it on your data and compare
  the result with the original before you rely on it.
- A text may be at most 2,000,000 characters.
- Scanner syntax was implemented from its public documentation and tested on synthetic
  events only, not against the product. The scalar functions and subqueries there are
  marked as beta in that documentation and may change.

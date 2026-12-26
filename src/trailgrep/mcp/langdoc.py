"""The query language as an agent reads it: one page, the ten mistakes, the doc sections.

    SUMMARY                     # the page `get_context` returns
    MISTAKES                    # ten entries: what goes wrong, why, what to write instead
    section("stages")           # the text `get_docs` returns
    EXAMPLES                    # every example query; a test parses each one

The text is original and is checked against the parser: every query in `EXAMPLES` and
every `fix` in `MISTAKES` must parse.
"""

from typing import Any, List, Optional

__all__ = ["SUMMARY", "MISTAKES", "EXAMPLES", "SECTIONS", "section", "section_names",
           "all_queries"]

SUMMARY = """\
TRAILGREP QUERY LANGUAGE, ONE PAGE

Shape: a filter, then optional stages after "|". The time range is NOT in the query text;
pass it as the tool's `start` and `end` (RFC 3339, or relative: -15m, -24h, -7d, now).

  _index=cloudtrail eventName:(CreateAccessKey CreateLoginProfile) not errorCode:*
  | stats count() as n, dc(sourceIPAddress) as ips by userIdentity.arn
  | where n > 5 | sort -n | head 20

FILTER
  word                 the word's tokens appear in some field of the event (any field)
  field:value          token match inside that field, case-insensitive ("contains the word")
  field="value"        the whole value equals this, case-sensitive
  field:*              the field exists          not field:*      the field is missing
  field:(a b c)        any of these              field!=v         not equal, or missing
  field>10  field>=10  field<10  field<=10       numeric when both sides are numbers
  field:198.51.100.0/24                          an IP address inside the network
  a b = a and b; "or" and "not" are words; "not" binds first, then "and", then "or".
  Use parentheses around every "or": (a or b) c.
  Wildcards * and ? work in unquoted values only: userAgent:aws-cl*  eventName=Describe*
  Quote a value that has spaces or : or = in it: userAgent:"aws-cli/2.0"
  _index=name picks indexes (top level only); _type=aws:cloudtrail picks a source type.
  Fields are dotted paths as they appear in the event: userIdentity.arn. Normalised
  fields start with ecs. and exist for every source: ecs.user.name, ecs.source.ip,
  ecs.event.action, ecs.event.outcome.

STAGES (each turns the rows so far into new rows)
  stats <agg> [as name], ... [by f, ...]     count  (same as stats count())
  timechart span=5m <agg> [by f]             top [n] f      rare [n] f
  sort [-]col, ...     head n     tail n     dedup f
  fields a, b          fields - a, b         rename a as b
  where <expr>         eval name = <expr>    rex field "(?P<name>regex)"
  lookup <table> <key> [output a, b]         join [type=left|inner|anti] <table> on a = b
Aggregates: count() count(f) dc(f) sum(f) avg(f) min(f) max(f) p50(f) p90(f) p95(f)
  p99(f) percentile(f, n) values(f) first(f) last(f) earliest() latest() stdev(f) mode(f)
  Default column names: count, dc_field, sum_field, ... Name them with "as".
Expressions (where, eval): + - * / %, == != < <= > >=, and or not, "strings", and
  if(c,a,b) coalesce(a,..) isnull(x) lower(s) upper(s) len(s) contains(s,sub)
  startswith(s,p) endswith(s,p) match(s,regex) extract(s,regex) replace(s,regex,repl)
  tonumber(x) tostring(x) round(x,n) cidrmatch(cidr,ip) is_private_ip(ip) now()
  case(c1,v1,...,default) in(x,a,b) time_bucket(t,"5m") strftime(t,fmt).

RESULTS
  No stage: the events, newest first. Any transforming stage: a table.
  meta.partial = the scan limit stopped early (narrow the time range or the filter).
  meta.approximate = distinct counts or percentiles are estimates.

SUBQUERIES
  let admins = {{ _type=okta eventType=user.account.privilege.grant
                  | stats count() by actor.alternateId | fields actor.alternateId }};
  _type=aws:cloudtrail userIdentity.userName in $admins | count
  A subquery uses the main time range unless it starts with earliest=@start-30d latest=@start.
"""

#: The ten mistakes agents make most often. Each `wrong` either fails to parse or returns
#: something other than what was meant; each `fix` parses.
MISTAKES = [
    {"mistake": "Putting the time range in the query text",
     "wrong": "eventName=ConsoleLogin earliest=-24h",
     "why": "Time is not part of the filter, so earliest=-24h is read as a field named "
            "earliest. Pass start and end as tool arguments.",
     "fix": "eventName=ConsoleLogin"},
    {"mistake": "Using = for a partial match",
     "wrong": "userAgent=aws-cli",
     "why": "= compares the whole value. A value like aws-cli/2.0.1 Python/3.11 is not "
            "equal to aws-cli. Use : for a word match or add a wildcard.",
     "fix": "userAgent:aws-cli"},
    {"mistake": "Using : with part of a word",
     "wrong": "userAgent:aws-cl",
     "why": ": matches whole tokens. cl is not a token of aws-cli. Add * for a prefix.",
     "fix": "userAgent:aws-cl*"},
    {"mistake": "Mixing or with other terms without parentheses",
     "wrong": "eventName=ConsoleLogin errorCode:* or errorMessage:*",
     "why": "and binds tighter than or, so this is (ConsoleLogin and errorCode) or "
            "errorMessage, over every event. Group the alternatives.",
     "fix": "eventName=ConsoleLogin (errorCode:* or errorMessage:*)"},
    {"mistake": "SQL or other query syntax",
     "wrong": "SELECT count(*) FROM cloudtrail WHERE eventName = 'ConsoleLogin'",
     "why": "This is not SQL. Write a filter and then stages. Use translate_query to "
            "convert a query from another language.",
     "fix": "_index=cloudtrail eventName=ConsoleLogin | count"},
    {"mistake": "Wildcards inside quotes",
     "wrong": 'eventName="Describe*"',
     "why": "Inside quotes * is a literal star. Leave the value unquoted to use it as a "
            "wildcard.",
     "fix": "eventName=Describe*"},
    {"mistake": "Unquoted value containing : or = or a space",
     "wrong": "requestParameters.policyArn=arn:aws:iam::aws:policy/Administrator Access",
     "why": "An unquoted value ends at the first space, so the rest becomes a separate "
            "bare term. Quote the whole value.",
     "fix": 'requestParameters.policyArn="arn:aws:iam::aws:policy/AdministratorAccess"'},
    {"mistake": "Guessing a field name",
     "wrong": "username=alice",
     "why": "A field that does not exist matches nothing and gives no error. Take field "
            "names from get_context or top_fields, or use the normalised ecs. fields.",
     "fix": "ecs.user.name=alice"},
    {"mistake": "Filtering on an aggregate before it exists, or with a filter term",
     "wrong": "eventName=ConsoleLogin count > 5",
     "why": "count is produced by stats. Aggregate first, then filter rows with where.",
     "fix": "eventName=ConsoleLogin | stats count() as n by ecs.source.ip | where n > 5"},
    {"mistake": "Reading thousands of raw events to count or rank them",
     "wrong": "ecs.event.outcome=failure | head 5000",
     "why": "Raw events fill the context window and the answer is still a guess. Let "
            "the server aggregate, then look at a few events of the interesting group.",
     "fix": "ecs.event.outcome=failure | stats count() as n by ecs.user.name | sort -n "
            "| head 20"},
]

_SYNTAX = """\
FILTER SYNTAX

A filter is terms joined by and (or just a space), or, not, and parentheses.
Precedence: not, then and, then or. An empty filter or * matches every event.

Terms
  login failed            two bare terms: both must appear, in any field
  "login failed"          one bare term: the two tokens in this order in one value
  f:v                     the tokens of v appear in order inside one value of f; any case
  f:"a b"                 a phrase inside f
  f:v*                    token wildcard; * and ? work only in unquoted values
  f:*                     f exists
  f=v                     the whole value equals v; case-sensitive
  f=v*                    glob over the whole value
  f!=v                    not f=v; also true when f is missing
  f>v f>=v f<v f<=v       numbers compare as numbers, everything else as text
  f:(a b c)  f=(a b c)    any of the values
  f:10.0.0.0/8            f holds an IP address inside the network (IPv4 or IPv6)
  f in $name              the value is in a set bound with let

Values
  An unquoted word ends at a space, a parenthesis, | or a quote. After the operator the
  rest of the word is the value, so _type=aws:cloudtrail needs no quotes.
  Quote with "..." or '...'. Inside quotes \\" \\' and \\\\ are escapes and * ? are literal.
  A bare word that contains : or = must be quoted, except words starting with arn:,
  urn:, http://, https:// or s3://.

Fields
  Dotted paths: userIdentity.sessionContext.sessionIssuer.arn. Arrays add no segment, so
  a field can hold several values and a term is true when any of them matches.
  Backticks quote odd names: `weird field`.x
  Field globs: request.*.status=500 (one segment), **.arn:alice (any depth).
  Reserved: _time (RFC 3339, comparable), _type (source type), _id (event id),
  _index (which index; top level of the filter only).
"""

_STAGES = """\
STAGES

Each stage reads the rows produced so far. Without a transforming stage the result is
events, newest first.

  stats count() as n, dc(user) as users by src, dst
      One row per combination of the by fields. An event with no value for a by field
      is left out; one with several values counts once in each.
  count                         stats count()
  timechart span=1h count() by eventName
      One row per time bucket; the first column is _time, the bucket start.
  top 10 eventName              most frequent values, with a count column
  rare 10 eventName             least frequent values
  sort -n, name                 descending with -, missing values last
  head 20   tail 20   limit 20  first or last rows
  dedup user                    first row for each distinct value
  fields a, b    table a, b     keep these columns in this order
  fields - a, b                 drop columns
  rename a as b
  where n > 5 and name != "root"
      Keep rows where the expression is true. A filter term works too: where user:*
  eval ratio = round(100 * failed / total, 1)
  rex userAgent "(?P<tool>[a-z-]+)/(?P<version>[0-9.]+)"
      Add one column per named capture group.
  lookup assets host output owner, tier
      Left join against a lookup table on a key.
  join type=inner $table on user = name
      Join against a let-bound subquery or lookup table. type is left, inner or anti.

Aggregates
  count()  count(f)  dc(f)  dc(f, g)  sum(f)  avg(f)  min(f)  max(f)
  p50(f) p90(f) p95(f) p99(f) percentile(f, n) median(f) stdev(f) var(f) mode(f)
  values(f) (up to 100)  first(f)  last(f)  earliest()  latest()
  An argument may be an expression: count(status >= 500), sum(bytes / 1024).
  Default names: count, dc_user, sum_bytes, p95_elapsed_ms. Use "as" to name them.
"""

EXAMPLES = [
    {"goal": "Failed console sign-ins per source address",
     "query": "eventName=ConsoleLogin ecs.event.outcome=failure "
              "| stats count() as failures, dc(ecs.user.name) as users by ecs.source.ip "
              "| sort -failures | head 20"},
    {"goal": "Everything one user did, oldest first",
     "query": "ecs.user.name=alice | sort _time | head 200"},
    {"goal": "New access keys and who made them",
     "query": "_type=aws:cloudtrail eventName=CreateAccessKey not errorCode:* "
              "| table _time, userIdentity.arn, requestParameters.userName, sourceIPAddress"},
    {"goal": "Activity from a network range",
     "query": "ecs.source.ip:203.0.113.0/24 | stats count() as n by ecs.event.action "
              "| sort -n"},
    {"goal": "Hourly volume of one event",
     "query": "eventName=AssumeRole | timechart span=1h count() as calls"},
    {"goal": "Rare actions for one access key",
     "query": 'userIdentity.accessKeyId="AKIAIOSFODNN7EXAMPLE" | rare 15 eventName'},
    {"goal": "First and last time a value was seen",
     "query": "ecs.source.ip=198.51.100.7 | stats count() as events, earliest() as "
              "first_seen, latest() as last_seen"},
    {"goal": "Users whose error rate is high",
     "query": "_type=aws:cloudtrail | stats count() as total, count(errorCode) as errors "
              "by ecs.user.name | eval pct = round(100 * errors / total, 1) "
              "| where total > 20 and pct > 50 | sort -pct"},
    {"goal": "Addresses used by more than one user",
     "query": "ecs.event.action:* | stats dc(ecs.user.name) as users, "
              "values(ecs.user.name) as who by ecs.source.ip | where users > 1 "
              "| sort -users"},
    {"goal": "Events for users that were granted admin earlier",
     "query": "let admins = {{ earliest=@start-30d latest=@start "
              "eventName=AttachUserPolicy requestParameters.policyArn:AdministratorAccess "
              "| stats count() by requestParameters.userName "
              "| fields requestParameters.userName }}; "
              "ecs.user.name in $admins | stats count() as n by ecs.user.name, "
              "ecs.event.action | sort -n | head 50"},
]


def _examples_text() -> str:
    lines = ["EXAMPLES", "", "Pass the time range as start and end, not in the query.", ""]
    for item in EXAMPLES:
        lines.append("# %s" % item["goal"])
        lines.append(item["query"])
        lines.append("")
    return "\n".join(lines)


def _mistakes_text() -> str:
    lines = ["THE TEN MOST COMMON MISTAKES", ""]
    for number, item in enumerate(MISTAKES, 1):
        lines.append("%d. %s" % (number, item["mistake"]))
        lines.append("   wrong: %s" % item["wrong"])
        lines.append("   why:   %s" % item["why"])
        lines.append("   write: %s" % item["fix"])
        lines.append("")
    return "\n".join(lines)


SECTIONS = {
    "syntax": _SYNTAX,
    "stages": _STAGES,
    "examples": _examples_text(),
    "mistakes": _mistakes_text(),
}  # type: Dict[str, str]


def section_names() -> List[str]:
    return ["syntax", "stages", "examples", "mistakes", "fields:<source type>"]


def section(name: Any) -> Optional[str]:
    """The text of a fixed section, or None. `fields:<source type>` is answered by the
    tool, which reads the caller's own data for it."""
    if not isinstance(name, str):
        return None
    return SECTIONS.get(name.strip().lower())


def all_queries() -> List[str]:
    """Every query in this module that must parse."""
    return [item["query"] for item in EXAMPLES] + [item["fix"] for item in MISTAKES]

# Spec: query language

Status: v0, 24 Dec 2026. Read `event-model.md` first; it defines flattening and tokens.

A query is a filter followed by optional pipeline stages:

```
_type=aws:cloudtrail eventName:(CreateAccessKey CreateLoginProfile) not errorCode:*
| stats count() as n, dc(sourceIPAddress) as ips by userIdentity.arn
| where n > 5
| sort -n
| head 20
```

The time range is not part of the query text. It is passed beside it (`start`, `end`).

## 1. Filter grammar

```
query      := filter? ( "|" stage )*
filter     := or_expr
or_expr    := and_expr ( "or" and_expr )*
and_expr   := not_expr ( "and"? not_expr )*      adjacency means "and"
not_expr   := "not" not_expr | "-" primary | "!" primary | primary
primary    := "(" or_expr ")" | field_term | bare_term
field_term := field op operand
op         := ":" | "=" | "!=" | ">" | ">=" | "<" | "<="
operand    := value | "(" value+ ")" | "*"
bare_term  := value
```

- Keywords `and`, `or`, `not` are case-insensitive. Precedence: `not`, then `and`, then `or`.
- An empty filter, or `*` alone, matches every event.
- `field` is a dotted path: `[A-Za-z_][A-Za-z0-9_\-]*` segments joined by `.`. Backticks
  quote a path with other characters: `` `weird field`.x ``.
- `value` is an unquoted word, a `"double quoted"` string or a `'single quoted'` string.
  Inside quotes, `\"`, `\'` and `\\` are escapes. Quoted values are literal: `*` and `?`
  have no special meaning in them.
- An unquoted word ends at whitespace, `(`, `)`, `|` or a quote. After the operator, the
  rest of the word is the value and may contain `:` and `=` (`_type=aws:cloudtrail`).
- `:` must touch the field name (`field:value` or `field: value`). The comparison
  operators may have spaces on both sides (`status >= 400`).
- A word with no operator is a bare term. Words starting with `arn:`, `urn:`, `http://`,
  `https://` or `s3://` are always bare terms. Other bare values containing `:` or `=`
  must be quoted.
- A group gives alternatives: `f:(a b c)` means `f:a or f:b or f:c`. Commas are allowed.
  Groups work with `:` and `=` only.
- `f != v` means `not f = v`, so it is true when the field is missing.
- `-x` and `!x` mean `not x`. The sign touches what it negates: `-alice`,
  `-eventName=GetObject`, `!(a or b)`. A `-` on its own is an error. A leading `-` inside
  a value is part of the value (`x=-5`), and a quoted `"-alice"` is the text.
- `$name` as a value (`f=$who`) refers to a `let` binding (section 7.3). A name that is
  not bound is an error that says so; write `"$who"` in quotes to search for that text.

## 2. Filter semantics

These rules define the truth. The row matcher implements them directly; the engine
compiler must return the same events or a superset that the matcher then trims.

"A leaf of `f`" means any value in `flatten(event)[f]`. A term is true when at least one
leaf satisfies it.

| Form | True when |
|---|---|
| `v` (bare) | The tokens of `v` appear consecutively, in order, inside one leaf of any field |
| `f:v` | The tokens of `v` appear consecutively, in order, inside one leaf of `f`. Case-insensitive |
| `f:v` with `*` or `?` in an unquoted `v` | `v` is split into token patterns at the usual boundaries, keeping `*` and `?`. Consecutive tokens of one leaf match the patterns, each by case-insensitive glob. A pattern that is only `*` matches any one token |
| `f:*`, `f=*` | `f` has at least one leaf, or `f` is an object and at least one leaf below it has a value. An empty object and `null` do not count |
| `f=v` | The string form of a leaf equals `v` exactly, case-sensitive. If `v` is a number and the leaf is a number, they compare numerically |
| `f=v` with `*` or `?` in an unquoted `v` | Case-sensitive glob over the whole leaf |
| `f>v`, `f>=v`, `f<v`, `f<=v` | Numeric comparison when both sides are numbers; otherwise string comparison |
| `f:a.b.c.d/n` or `f=a.b.c.d/n`, unquoted | A leaf parses as an IP address inside that network (IPv4 or IPv6) |
| `f="a.b.c.d/n"`, quoted | The literal string, as for any quoted value: the leaf is the text `a.b.c.d/n` |

Further rules:

- A value with no token (only punctuation) is an error for `:` and for bare terms; use `=`.
- Numbers as strings: the string form of an integer leaf is its decimal digits; of a
  float, the shortest representation that round-trips; of a boolean, `true` or `false`.
- `_index=name` selects indexes. It accepts groups and `*` globs, and may appear only as a
  top-level `and` term. Without it, all indexes the caller may read are searched.
- `_time` accepts the comparison operators with full RFC 3339 values only
  (`_time >= 2026-12-20T09:00:00Z`). A relative time such as `-1h` or `now` is an error
  that says where it goes: the time range of the request (`start` and `end`).
- `earliest=` and `latest=` set a time range only at the start of a subquery (section
  7.3). In the main query they have no special meaning: `earliest=-1d` there is a filter
  on a field named `earliest`. The main range is the `start` and `end` of the request.
- Every event a query returns carries `_index`, the name of the index it was read from.
  `_index` is virtual: it is not a field of the stored event, so bare terms and field
  globs do not see it, and only the `_index=name` term above selects by it.

Examples:

| Query | Matches `userAgent` leaf `aws-cli/2.0.1 Python/3.11` |
|---|---|
| `userAgent:aws-cli` | yes |
| `userAgent:"cli/2.0"` | yes |
| `userAgent:AWS` | yes |
| `userAgent:aws-cl` | no (`cl` is not a whole token) |
| `userAgent:aws-cl*` | yes |
| `userAgent=aws-cli/2.0.1` | no (not the whole value) |
| `userAgent="aws-cli/2.0.1 Python/3.11"` | yes |
| `userAgent=aws-cli*` | yes |

## 3. Pipeline stages

Stages turn the matching events into a table. Column names in later stages refer to the
table produced so far. Before any transforming stage, columns are field paths and a
multi-valued field yields its first leaf in expressions.

| Stage | Meaning |
|---|---|
| `stats <agg> [as name], ... [by f, ...]` | Aggregate. One row per distinct combination of `by` values |
| `count` | Short for `stats count()` |
| `timechart span=<n><s\|m\|h\|d\|w> <agg> [as name], ... [by f]` | Aggregate per time bucket. First column is `_time`, the bucket start |
| `top [n] f[, f]` | Most frequent values with a `count` column. Default 10 |
| `rare [n] f[, f]` | Least frequent values. Default 10 |
| `sort [-]col, ...` | Ascending; `-` for descending. Missing values last |
| `head n`, `limit n` | First n rows |
| `tail n` | Last n rows |
| `fields a, b` / `table a, b` | Keep only these columns, in this order |
| `fields - a, b` | Drop these columns |
| `rename a as b` | Rename a column |
| `where <expr>` | Keep rows where the expression is true |
| `eval name = <expr>` | Add or replace a column |
| `dedup f[, f]` | Keep the first row for each distinct key |
| `lookup <table> <key> [as <column>] [output a, b]` | Left join against a lookup table on `key` |

Aggregates: `count()`, `count(f)` (events where `f` exists), `dc(f)` (distinct values),
`sum(f)`, `avg(f)`, `min(f)`, `max(f)`, `p50(f)`, `p90(f)`, `p95(f)`, `p99(f)`,
`percentile(f, n)`, `values(f)` (up to 100 distinct values), `first(f)`, `last(f)` (by
`_time`), `earliest()`, `latest()` (minimum and maximum `_time`).

Default column names: `count()` is `count`; others are `<function>_<field>` with dots
kept, for example `sum_bytes`, `dc_sourceIPAddress`, `p95_elapsed_ms`.

Grouping rules: an event with several leaves for a `by` field counts once in each
distinct value. An event with no leaf for a `by` field is left out.

Expressions (`where`, `eval`): number and `"string"` literals, column names (backticks
for odd names), `+ - * / %`, `== = != < <= > >=`, `and or not`, parentheses, and the
functions `if(c, a, b)`, `coalesce(a, ...)`, `isnull(x)`, `lower(s)`, `upper(s)`,
`len(s)`, `concat(a, ...)`, `contains(s, sub)`, `startswith(s, p)`, `endswith(s, p)`,
`match(s, regex)`, `extract(s, regex)` (first capture group), `replace(s, regex, repl)`,
`tonumber(x)`, `tostring(x)`, `round(x[, n])`, `abs(x)`, `floor(x)`, `ceil(x)`,
`cidrmatch(cidr, ip)`, `now()`. A missing column is `null`; comparisons with `null` are
false; arithmetic with `null` is `null`.

Without a transforming stage the result is the events themselves, newest first.

## 4. Python contract

Package `trailgrep.query`. Standard library only. Must run on Python 3.9.

```python
from trailgrep.query import parse, compile_predicate, compile_engine_filter, execute, QueryError

q = parse(text)                          # Query(filter, stages, indexes); raises QueryError
pred = compile_predicate(q.filter)       # Callable[[dict event], bool]; the ground truth
ef = compile_engine_filter(q.filter)     # EngineFilter(es_query: dict, exact: bool, notes: list[str])
result = execute(q, engine, start, end, limit=100, max_scan=200_000)
table = run_stages(events, q.stages, lookups=None)   # in-memory; no engine involved
```

`run_stages` takes a list of events (newest first) and applies the stages in memory. It
returns a `Result` with `columns` and `rows` when a stage produced a table, or `events`
when every stage kept events as events. The scan path of `execute` and the detection
engine both use it, so it is the reference for what each stage means. `lookups` maps a
table name to a list of row dicts.

AST (`trailgrep.query.ast`, frozen dataclasses):

- `MatchAll()`, `And(children)`, `Or(children)`, `Not(child)`
- `Term(field: Optional[str], op: str, value: Value)` with `op` in `: = > >= < <=`;
  `field=None` is a bare term
- `Exists(field)`
- `Value(text: str, quoted: bool)`
- Stages: `Stats(aggs, by)`, `Timechart(span_seconds, aggs, by)`, `Top(n, fields, rare)`,
  `Sort(keys)`, `Head(n)`, `Tail(n)`, `Fields(names, drop)`, `Rename(pairs)`,
  `Where(expr)`, `Eval(name, expr)`, `Dedup(fields)`, `Lookup(table, key, column, output)`
- `Agg(func: str, field: Optional[str], arg: Optional[float], alias: str)`

`QueryError` carries `message` and `position` (character offset) so the UI can underline it.

`engine` is any object with the `trailgrep.engine.Engine` protocol:

```python
class Engine(Protocol):
    def search(self, indexes: list[str], body: dict, start: Optional[int], end: Optional[int]) -> dict: ...
    def list_indexes(self) -> list[str]: ...
```

`search` posts an Elasticsearch-style body and returns the raw response. `start` and `end`
are epoch seconds (start inclusive, end exclusive). Unit tests use a fake engine that
evaluates bodies in memory; only integration tests touch a real engine.

## 5. Execution rules

1. Take `_index` terms out of the filter to get the index list.
2. Compile the filter. The compiler returns `exact=True` only when the engine query
   returns exactly the events the matcher accepts (see the table in `event-model.md`).
   Otherwise it returns a superset and `exact=False`.
3. **Event queries** (no transforming stage): page newest-first with `search_after`. If the
   filter is not exact, pass each hit through the predicate. Stop at `limit` accepted
   events or after `max_scan` hits.
4. **Pushdown**: when the first stage is `stats`, `count`, `timechart`, `top` or `rare`, the
   filter is exact, every aggregate is one of `count`, `sum`, `avg`, `min`, `max`, `dc`,
   percentiles, and there are at most two `by` fields, compile it to engine aggregations.
5. **Scan**: otherwise page through matching events (up to `max_scan`), verify them when
   the filter is not exact, and run every stage in memory. The read stops where the
   stages stop looking (`_events_needed`): a `head n` that follows only stages which
   give one row for each row (`eval`, `fields`, `rename`, `rex`, `lookup`, a left
   `join`) needs the newest n accepted events, and such stages alone, when they leave
   events as events, need `limit + 1`. Any other stage before the `head`, and a table
   with no `head` (which is returned whole), needs every matching event.
6. Later stages always run in memory on the table from step 4 or 5.

Result:

```json
{
  "columns": ["userIdentity.arn", "n"],
  "rows": [["arn:aws:iam::111122223333:user/alice", 7]],
  "events": null,
  "meta": {
    "exact": true, "pushdown": true, "approximate": false, "partial": false,
    "more": false, "matched": 7, "scanned": 0, "engine_queries": 1, "engine_ms": 11,
    "total_ms": 14, "notes": [], "indexes": ["main"]
  }
}
```

- `approximate` is true when distinct counts or percentiles came from engine estimates,
  or a grouped result was truncated by the engine.
- `partial` is true when `max_scan` stopped a scan early.
- Event queries return `events` and leave `columns` and `rows` null.
- `meta` also carries `more` and `engine_queries`. `more` is true when matching events
  remain, or may remain, beyond those returned: the limit was reached with hits left
  unread, or `max_scan` stopped the read. `execute` leaves it false for a table.
  `engine_queries` counts the requests made to the engine, searches and metadata alike.
- `meta.indexes` lists the indexes that were searched, by name, after `_index` patterns
  were resolved and the caller's data scope was applied. It is empty when no index
  matched; a note then says that nothing was searched.
- **Times in a result.** The `_time` of an event, and a value taken from it
  (`min(_time)`, `earliest()`, `eval t = _time`), is written as the engine stores it:
  RFC 3339 in UTC with `Z`, a fraction without trailing zeros, and no fraction for a
  whole second (`2026-12-24T09:59:30Z`, `2026-12-20T06:25:41.26Z`). The bucket start of
  `timechart` is written the same way (`2026-12-24T09:00:00Z`). A result has one form
  for a time, whichever stage produced it.
- **What `POST /v1/query` adds** (`trailgrep.api.routes.query`). A table longer than the
  server's `query_max_limit` is cut to that many rows, with `meta.truncated` and
  `meta.more` set to true and a note. When events were left out, a note says how many
  are shown.

Time range of a request (`trailgrep.queryapi.timerange`). `start` and `end` of
`POST /v1/query` and of the other query routes each take RFC 3339, epoch seconds, `now`,
or a time relative to now: a sign, a whole number and a unit, where the units are `s`,
`m`, `h`, `d`, `w` (7 days) and `y` (365 days). `start` may also be `all`, which means no
lower bound, as does leaving `start` out; `end` may not be `all`. Inside the language the
units are `ms`, `s`, `m`, `h`, `d` and `w`: `span=1w` and `earliest=-2w` are accepted,
`span=1y` and `earliest=-1y` are errors.

Indexes of a request. The body of `POST /v1/query` may name the indexes in `index` (or
`indexes`, not both): one name, a pattern such as `aws-*`, a comma-separated string or a
list, at most 100 names. It means what `_index=(...)` at the front of the query means. A
request with `index` whose query also has an `_index` term is refused (400), and a name
that is not an index is 400 `unknown_index`.
- `matched`, for an event query whose filter the engine answers exactly, is every
  matching event in range, however many were returned. When rows are checked after the
  engine it is the number of matching events read.

## 6. Engine compilation table

| Filter form | Engine query | Exact |
|---|---|---|
| bare `v` | `match_phrase` on `_all` | yes |
| `f:v`, no wildcard | `match_phrase` on `f` | yes |
| `f:v`, one token pattern with wildcard | `wildcard` on `f`, `case_insensitive` | yes |
| `f:v`, several tokens with a wildcard | `match_phrase` of the longest wildcard-free run, or `exists` | no |
| `f:*` | `exists` | yes |
| `f=v` string | `bool.filter[match_phrase(f, v), range(f, gte=v, lte=v)]`; just the `range` when `v` has no token | yes |
| `f=v` number | `bool.should[range numeric gte=lte, the string form above]` | yes |
| `f=v` with trailing `*` only | `range(f, gte=prefix, lt=prefix+1)` | yes |
| `f=v` other globs | `exists` plus any wildcard-free token run as `match_phrase` | no |
| comparisons with a number | `range` | yes |
| comparisons with a string | `range` on the stored value | yes |
| CIDR | `/8`, `/16`, `/24` IPv4: string prefix `range`; others: `exists` | no |
| `not x` | `bool.must_not`; only exact when `x` is exact | as `x` |
| `and`, `or` | `bool.filter`, `bool.should` with `minimum_should_match: 1` | all children exact |

A `not` over an inexact child cannot be pushed down as a superset. In that case the
compiler drops the child from the engine query (matching everything for that branch) and
leaves the decision to the matcher.

The table describes an index with tokens per field (the `full` profile) and a field
whose value kinds are not known. Two things change it; both are in `event-model.md`,
section 7:

- **Index profile.** On `lean` and `compact` a named field has no tokens, so `f:v` is
  narrowed through `_all` and is not exact by itself. On `slim` that holds too, and a
  field outside `ecs` has no value column either: no term on it is exact, and a stage
  that groups by or aggregates it is not pushed down.
- **Value expansion.** A term that is not exact (a token, a prefix over several tokens,
  a glob over the whole value, CIDR membership, and a `not` over any of these) on a field
  that holds only text is answered by the engine after all when the field has at most
  1,000 distinct values among the events the query narrows to: the executor lists them
  with one `terms` aggregation, tests each with the matcher's own test and replaces the
  term by the values that pass. At most 8 such expansions are made per query. With more
  values, a field that also holds numbers, booleans or dates, or a string of 255 bytes
  or more in the field, the term stays as it was and the gateway checks rows.

## 7. Additions (v1)

`src/trailgrep/query/ast.py` is the source of truth for node shapes. Where it differs from the
list in section 4, `ast.py` wins. Everything in this section is part of the language.

### 7.1 Accepted alternative spellings (parser only; the AST is the same)

| Written | Means |
|---|---|
| `@index=name` | `_index=name` |
| `%ingest.source_type=x` | `_type=x` |
| field names starting with `@` or `%` | allowed |
| ``cidr`10.0.0.0/8` `` as a value | `10.0.0.0/8` |
| `r"..."`, `r#"..."#` (up to four `#`) | a quoted value with no escape processing |
| `stage(args)` for any stage | `stage args`, for example `eval(x = 1)`, `head(10)`, `table(a, b)` |
| `eval a = 1, b = 2` | two `eval` stages |
| `\| count`, `\| sum f`, `\| avg f`, `\| min f`, `\| max f`, `\| dc f`, `\| countdistinct f, g`, `\| percentile 95, f`, `\| stdev f`, `\| var f`, each with optional `by` | `\| stats <that aggregate> [by ...]` |
| `countdistinct(...)`, `distinct_count(...)` | `dc(...)` |
| `groupbycount f, g` | `stats count() by f, g \| sort -count` |
| `percentile(95, f)` | `percentile(f, 95)` (whichever argument is a number is the percentile) |
| `median(f)` | `percentile(f, 50)` |
| `lookup(<table>, left, right, "p" as right)` | `join type=left <table> on left = right prefix p` |
| `lookuptable.read("name")` | `lookuptable("name")` |

Further escapes inside quoted values: `\*`, `\/`, `` \` ``, `\n`, `\r`, `\t`, `\uXXXX`.

### 7.2 Field globs

A field path may contain `*` (any characters inside one segment) or `**` (any characters
across segments): `request.*.status=500`, `**.arn:alice`, `*name=root`. The term is true
when any flattened path matching the glob has a leaf that satisfies it. Such terms are
never exact in the engine.

A leading `**.` matches zero or more segments: `**.password` matches a top-level
`password` as well as `a.b.password`. A single `*` stands for exactly one segment, so
`*.password` matches `a.password` and neither of the other two. A glob never matches the
virtual `_index`.

### 7.3 Sets, let bindings and subqueries

```
let admins = {{ earliest=@start-30d latest=@start _type=okta eventType=user.account.privilege.grant
                | stats count() by actor.alternateId | fields actor.alternateId }};
let tor    = lookuptable("tor_exit_nodes", "ip");
let total  = toscalar({{ _type=aws:cloudtrail | count }});
let limit  = 5 * 2;

_type=aws:cloudtrail userIdentity.userName in $admins not sourceIPAddress in $tor
| stats count() as n by userIdentity.userName
| eval pct = 100 * n / $total
| where n > $limit
```

- `let name = <expression>;` binds a scalar. `let name = <table>;` binds a table. All `let`
  statements come before the main query and end with `;`. A name is letters, digits and
  underscores, not starting with a digit, and is bound once. A later `let` may use an
  earlier one. Bindings are referenced as `$name`.
- A table is one of: `{{ query }}` (a subquery), `$name`, `lookuptable("name")` or
  `lookuptable("name", "column")`.
- A subquery searches the main query's time range unless it starts with `earliest=<t>`
  and/or `latest=<t>`. `<t>` is `@start` or `@end` (the main range's bounds), either with a
  signed duration (`@start-30d`, `@end-1h`), a bare signed duration (relative to the main
  end: `-7d`), or an RFC 3339 time.
- `f in <table>`: true when the string form of a leaf of `f` equals a value in the table's
  first column (or the named column of a lookup table). Values in CIDR form match any IP
  address inside that network. `not f in <table>` negates it.
- `toscalar(<table>[, "column"])` in an expression: the first row's first (or named)
  column, or `null` for an empty table.
- `join [type=left|inner|anti] <table> on <left> [= <right>] [prefix <p>]`: `left` keeps
  every row and adds the first matching table row's columns; `inner` keeps only rows with a
  match; `anti` keeps only rows with no match and adds nothing. Keys compare as strings; a
  table key in CIDR form matches IP addresses inside it, longest prefix first. With
  `prefix p`, added columns are named `p.<column>`; without it they keep their names and
  replace same-named columns. The key column itself is not added.
- Limits: 16 subqueries per query, nesting depth 3, 100,000 rows per subquery table,
  10,000 values per set. Exceeding one is a `QueryError`, never a silent truncation.

The executor resolves all of this before anything else runs: it evaluates `let` bindings
in order, runs subqueries, then rewrites the AST so that `InSet` becomes `InValues`, `Var`
and `ToScalar` become `Lit`, and every table reference in a `Join` is a `TableVar` whose
rows are in the `lookups` mapping under the key `"$" + name` (inline subqueries get
generated names). The matcher, the engine compiler and `run_stages` only ever see the
resolved forms; an unresolved `InSet`, `Var` or `ToScalar` reaching them is a `QueryError`.

`InValues` in the engine: up to 256 non-CIDR values compile to a `bool.should` of exact
forms (exact). More values, or any CIDR value, compile to `exists` (not exact).

### 7.4 More stages

| Stage | Meaning |
|---|---|
| `rex <field> "<regex>"` | Add one column per named capture group (`(?P<name>...)` or `(?<name>...)`) from the first match in the field |
| `join ...` | See 7.3 |

`where` also accepts filter terms as conditions: `where emp.email:*`,
`where not b.eventName:*`, `where status>=500 and method:(POST PUT)`. A column name directly
followed by `:` starts a filter term, evaluated against the row as if it were an event.

### 7.5 More aggregates

`stdev(f)` and `var(f)` (sample standard deviation and variance; `null` for fewer than two
values), `mode(f)` (most frequent value), `dc(f, g, ...)` (distinct combinations),
`median(f)`. An aggregate argument may be an expression instead of a field:
`sum(bytes_out / 1024)`, `count(status >= 500)` (rows where the expression is true),
`avg(len(userAgent))`. Aggregates over expressions are never pushed down.

Default aliases: `stdev_<field>`, `var_<field>`, `mode_<field>`; for an expression
argument, the function name followed by `_expr` (`sum_expr`), numbered `_expr2`, ... when
repeated.

### 7.6 More expression syntax and functions

- Regex literals: `/pattern/flags` with flags from `i`, `m`, `s`, `x`; `\/` escapes a slash.
  Any function taking a regex accepts a regex literal or a string.
- `in(x, a, b, ...)`, `case(c1, v1, c2, v2, ..., [default])`.
- Strings: `split(s, sep)`, `substr(s, start[, length])` (0-based), `trim(s)`,
  `urlencode(s)`, `urldecode(s)`, `base64_decode(s)`, `sha256(s)`, `md5(s)`, `entropy(s)`
  (Shannon entropy in bits per character), `json_extract(s, "a.b")`.
- Multi-valued columns: `mvcount(f)`, `mvjoin(f, sep)`, `mvindex(f, i)`. These see every
  leaf of the column; all other functions see the first.
- Network: `is_private_ip(ip)`, `cidrmatch(cidr, ip)`.
- Time: `now()`, `strftime(t, format)`, `time_bucket(t, "5m")` (start of the bucket as RFC
  3339), `to_epoch(t)`.
- Dotted names are aliases: `math.abs`, `math.ceil`, `math.floor`, `math.round`,
  `num.parse` (`tonumber`), `num.to_str` (`tostring`), `regex.is_match(s, re)` (`match`),
  `regex.extract(s, re[, group])` (`extract`), `regex.replace(s, re, repl)` (first match
  only), `regex.replace_all(s, re, repl)` (`replace`), `str.concat` (`concat`),
  `str.uriencode` (`urlencode`), `arr.join(f, sep)` (`mvjoin`).
- `=` and `==` both mean equality in expressions. `true`, `false` and `null` are literals.

## 8. Module layout

| File | Contents |
|---|---|
| `query/ast.py`, `errors.py`, `result.py`, `__init__.py` | Shared contract. Do not change without agreement |
| `query/lexer.py`, `parser.py` | `parse(text) -> Query`, `parse_expr(text) -> Expr`, `format_query(query) -> str` (canonical text; `parse(format_query(q)) == q`) |
| `query/predicate.py` | `compile_predicate(node) -> Callable[[dict], bool]` |
| `query/expr.py` | `evaluate(expr, row, now=None)`; `FUNCTIONS` (name -> callable) |
| `query/stages.py` | `run_stages(events, stages, lookups=None, now=None) -> Result` |
| `query/enginefilter.py` | `EngineFilter(es_query, exact, notes)`; `compile_engine_filter(node) -> EngineFilter` |
| `query/pushdown.py` | `plan_pushdown(stage) -> Optional[Pushdown]`; `Pushdown.aggs` (the ES `aggs` body), `Pushdown.read(response) -> (columns, rows, approximate)` |
| `query/execute.py` | `execute(query, engine, start, end, limit=100, max_scan=200_000, lookups=None, now=None) -> Result`; `resolve_time_bound(text, start, end) -> int` |
| `engine/fake.py` | `FakeEngine`: the `Engine` protocol evaluated in memory, with `add(index, events)` |

`lookups` maps a lookup-table name to its rows (a list of dicts, all values strings).
`start`, `end` and `now` are epoch seconds.

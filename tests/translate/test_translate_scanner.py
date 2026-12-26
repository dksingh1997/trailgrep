"""Queries in the competitor's syntax translated to Trailgrep queries.

The translated text is compared with the expected query as parsed queries, the translated
query is run over test events, and whatever has no equivalent must be reported. The
examples are written for these tests; none is taken from the other product's pages.
"""

import pytest

from trailgrep.query import compile_predicate, format_query, parse, run_stages
from trailgrep.translate.result import TranslateError
from trailgrep.translate.scanner import translate_scanner_query


def translated(text, **options):
    result = translate_scanner_query(text, **options)
    assert result.source == "scanner"
    assert result.query is not None, result.unsupported
    query = parse(result.query)
    assert parse(format_query(query)) == query, "the query must survive a round trip"
    return result


def same_query(result, expected):
    assert parse(result.query) == parse(expected), result.query


# (their query, the Trailgrep query it becomes)
CASES = [
    # ---- words and columns --------------------------------------------------------
    ("error", "error"),
    ("error timeout", "error timeout"),
    ("'connection refused'", '"connection refused"'),
    ("user: alice", "user:alice"),
    ("user: ali*", "user:ali*"),
    ("user: 'Alice'", 'user:"Alice"'),
    ("status: 404", "status:404"),
    ("email: alice@example.com", "email:alice@example.com"),
    ("user: *", "user:*"),
    ("not user: *", "not user:*"),
    # ---- `=`: the quote decides the case there, the operator decides it here ----------
    ("user = alice", 'user:"alice" | where lower(user) == "alice"'),
    ("user = 'Alice Smith'", 'user:"Alice Smith" | where lower(user) == "alice smith"'),
    ('user = "Alice"', 'user="Alice"'),
    ('user = r"Alice\\d+"', 'user="Alice\\\\d+"'),
    ("user = ali*", 'user:* | where startswith(lower(user), "ali")'),
    ('user = "Ali*"', "user=Ali*"),
    ("message = *fail*", 'message:* | where contains(lower(message), "fail")'),
    ("path = /api/*", 'path:"api" | where startswith(lower(path), "/api/")'),
    ("status = 404", "status=404"),
    ("x = 1.5", "x=1.5"),
    ("x = -3", "x=-3"),
    ('user = ""', 'user=""'),
    ("user = *", "user:*"),
    ('user != "bob"', 'not user="bob"'),
    ("user != alice", '* | where not lower(user) == "alice"'),
    # A word in double quotes after `:` is case-sensitive there.
    ('user: "Alice"', 'user:"Alice" | where contains(user, "Alice")'),
    ('message: "a b c"', 'message:"a b c" | where contains(message, "a b c")'),
    ('code: "404 500"', 'code:"404 500"'),
    # ---- comparisons ---------------------------------------------------------------
    ("status > 400", "status>400"),
    ("status >= 400 and status < 500", "status>=400 status<500"),
    ("bytes <= 10", "bytes<=10"),
    ('@scnr.datetime >= "2026-12-01T00:00:00Z"', '_time>="2026-12-01T00:00:00Z"'),
    # ---- boolean operators and groups -------------------------------------------------
    ("not user: alice", "not user:alice"),
    ("NOT user: alice", "not user:alice"),
    ("user: alice AND host: web01", "user:alice host:web01"),
    ("user: alice OR host: web01", "user:alice or host:web01"),
    ("user: alice or user: bob", "user:(alice bob)"),
    ("user: (alice bob)", "user:(alice bob)"),
    ("user: (alice or bob)", "user:(alice bob)"),
    ("user: (alice and admin)", "user:alice user:admin"),
    ("user: (not alice)", "not user:alice"),
    ('user = ("Alice" bob)',
     'user="Alice" or user:"bob" | where user == "Alice" or lower(user) == "bob"'),
    ("action: login or action: logout and user: alice",
     "action:login or (action:logout user:alice)"),
    ("action: login and (user: alice or user: bob)", "action:login user:(alice bob)"),
    ("not (action: login or action: logout)", "not action:(login logout)"),
    ("(error or fail*) and not test", "(error or fail*) not test"),
    # ---- networks ------------------------------------------------------------------
    ("src_ip: cidr`198.51.100.0/24`", "src_ip=198.51.100.0/24"),
    ("src_ip = cidr`198.51.100.0/24`", "src_ip=198.51.100.0/24"),
    ("cidr`198.51.100.0/24`", "**=198.51.100.0/24"),
    # ---- index and source type ----------------------------------------------------------
    ("@index=aws eventName: ConsoleLogin", "_index=aws eventName:ConsoleLogin"),
    ("@index: aws eventName: ConsoleLogin", "_index=aws eventName:ConsoleLogin"),
    ("@index=aws or @index=okta", "_index=aws _index=okta"),
    ("@index=(aws okta) failure", "_index=aws _index=okta failure"),
    ("@index=*", "*"),
    ('@index={ 123e4567 | "aws-prod" } eventName: ConsoleLogin',
     "_index=aws-prod eventName:ConsoleLogin"),
    ('%ingest.source_type="aws:cloudtrail" eventName = "ConsoleLogin"',
     '_type=aws:cloudtrail eventName="ConsoleLogin"'),
    ('%ingest.source_type: "aws:cloudtrail"', "_type=aws:cloudtrail"),
    ("%ingest.source_type = aws:cloudtrail eventName: ConsoleLogin",
     "_type=aws:cloudtrail eventName:ConsoleLogin"),
    ('@scnr.source_type="okta:system"', "_type=okta:system"),
    # ---- column wildcards and lists -----------------------------------------------------
    ("*name: jackson", "*name:jackson"),
    ("*.user.name: alice", "*.user.name:alice"),
    ("**: alice", "**:alice"),
    ("user.*: alice", "user.*:alice"),
    ("requestParameters.**.arn: admin", "requestParameters.**.arn:admin"),
    ("items[*].id = 5", "items.id=5"),
    ('tags[0] = "prod"', 'tags="prod"'),
    # ---- aggregation --------------------------------------------------------------------
    ("* | count", "* | stats count()"),
    ("| count", "* | stats count()"),
    ("* | count by user", "* | stats count() by user"),
    ("* | stats count() by user", "* | stats count() by user"),
    ("* | stats count() as n by user", "* | stats count() as n by user"),
    ("* | stats count(), max(bytes), min(bytes), avg(bytes), sum(bytes) by host",
     "* | stats count(), max(bytes), min(bytes), avg(bytes), sum(bytes) by host"),
    ("* | stats countdistinct(user) by host", "* | stats dc(user) by host"),
    ("* | countdistinct(user) by host", "* | stats dc(user) by host"),
    ("* | countdistinct user by host", "* | stats dc(user) by host"),
    ("* | max bytes", "* | stats max(bytes)"),
    ("* | max(bytes) by host", "* | stats max(bytes) by host"),
    ("* | min(bytes)", "* | stats min(bytes)"),
    ("* | avg(bytes) by host", "* | stats avg(bytes) by host"),
    ("* | sum(bytes) by host, user", "* | stats sum(bytes) by host, user"),
    ("* | percentile(95, bytes) by host", "* | stats p95(bytes) by host"),
    ("* | stats percentile(95, bytes) as p by host", "* | stats p95(bytes) as p by host"),
    ("* | stdev(bytes)", "* | stats stdev(bytes)"),
    ("* | var(bytes)", "* | stats var(bytes)"),
    ("* | groupbycount(user)", "* | stats count() by user | sort -count"),
    ("* | groupbycount user, host", "* | stats count() by user, host | sort -count"),
    ("* | stats min(@scnr.datetime) as first, max(@scnr.datetime) as last by user",
     "* | stats min(_time) as first, max(_time) as last by user"),
    # ---- the columns an aggregation makes -------------------------------------------------
    ("* | stats count() by user | where @q.count > 5",
     "* | stats count() by user | where count > 5"),
    ("* | count by user | where(@q.count > 5)", "* | stats count() by user | where count > 5"),
    ("* | max(bytes) by host | where @q.max > 100",
     "* | stats max(bytes) by host | where max_bytes > 100"),
    ("* | min(bytes) by host | where @q.min < 10",
     "* | stats min(bytes) by host | where min_bytes < 10"),
    ("* | avg(bytes) | where @q.avg > 10", "* | stats avg(bytes) | where avg_bytes > 10"),
    ("* | sum(bytes) by host | where @q.sum > 10",
     "* | stats sum(bytes) by host | where sum_bytes > 10"),
    ("* | countdistinct(user) by host | where @q.uniq >= 3",
     "* | stats dc(user) by host | where dc_user >= 3"),
    ("* | stdev(bytes) by host | where @q.stdev > 1",
     "* | stats stdev(bytes) by host | where stdev_bytes > 1"),
    ("* | var(bytes) by host | where @q.var > 1",
     "* | stats var(bytes) by host | where var_bytes > 1"),
    ("* | percentile(99, latency) by host | where @q.value > 500",
     "* | stats p99(latency) by host | where p99_latency > 500"),
    ("* | stats count() by user | rename @q.count as n",
     "* | stats count() by user | rename count as n"),
    ("* | count by user | table user, @q.count", "* | stats count() by user | fields user, count"),
    ("* | count | eval(x = @q.count * 2)", "* | stats count() | eval x = count * 2"),
    # ---- other stages ---------------------------------------------------------------------
    ("* | head 5", "* | sort _time | head 5"),
    ("* | head(5)", "* | sort _time | head 5"),
    ("* | head", "* | sort _time"),
    ("* | tail 5", "* | head 5"),
    ("* | stats count() by user | head 3", "* | stats count() by user | head 3"),
    ("* | stats count() by user | tail 3", "* | stats count() by user | tail 3"),
    ("* | table user, host", "* | fields user, host"),
    ("* | table(user, host)", "* | fields user, host"),
    ("* | rename user as who, host as origin", "* | rename user as who, host as origin"),
    ("* | rename(user as who)", "* | rename user as who"),
    ("* | where user: alice", "* | where user:alice"),
    ("* | where user = alice", '* | where lower(user) == "alice"'),
    ('* | where user = "Alice"', '* | where user == "Alice"'),
    ("* | where bytes > 100 and status = 200", "* | where bytes > 100 and status == 200"),
    ("* | where not user: *", "* | where isnull(user)"),
    ('* | where message: "Refused"', '* | where contains(message, "Refused")'),
    ("* | where src: cidr`198.51.100.0/24`", '* | where cidrmatch("198.51.100.0/24", src)'),
    ("* | eval mb = bytes / 1024", "* | eval mb = bytes / 1024"),
    ('* | eval kind = if(status >= 500, "error", "ok")',
     '* | eval kind = if(status >= 500, "error", "ok")'),
    ("* | eval(a = 1, b = 2)", "* | eval a = 1 | eval b = 2"),
    # ---- lookup ---------------------------------------------------------------------------
    ('* | lookup(assets, src, ip, "a" as right)',
     '* | join type=left lookuptable("assets") on src = ip prefix a'),
    ('* | lookup(assets, src, ip, "a" as right) | where a.ip: *',
     '* | join type=inner lookuptable("assets") on src = ip prefix a'),
    ('* | lookup(assets, src, ip, "a" as right) | where not a.ip: *',
     '* | join type=anti lookuptable("assets") on src = ip prefix a'),
    ("* | lookup(assets, src, ip)", '* | join type=left lookuptable("assets") on src = ip'),
    # ---- whole queries ---------------------------------------------------------------------
    ('eventName = "ConsoleLogin" and responseElements.ConsoleLogin = "Failure" '
     "| count by sourceIPAddress | where @q.count >= 10",
     'eventName="ConsoleLogin" responseElements.ConsoleLogin="Failure" '
     "| stats count() by sourceIPAddress | where count >= 10"),
    ('%ingest.source_type="aws:cloudtrail" not errorCode: * | groupbycount(eventName) | head 10',
     "_type=aws:cloudtrail not errorCode:* | stats count() by eventName | sort -count | head 10"),
    ("eventName: ConsoleLogin | stats count() as n, countdistinct(sourceIPAddress) as ips "
     "by userIdentity.arn | where ips > 3",
     "eventName:ConsoleLogin | stats count() as n, dc(sourceIPAddress) as ips "
     "by userIdentity.arn | where ips > 3"),
]


@pytest.mark.parametrize("text,expected", CASES, ids=[case[0][:60] for case in CASES])
def test_translation(text, expected):
    result = translated(text)
    same_query(result, expected)
    assert result.unsupported == [] and result.complete


def test_there_are_at_least_forty_cases():
    assert len(CASES) >= 40
    assert len(set(case[0] for case in CASES)) == len(CASES)


# ---------------------------------------------------------------------------- let and subqueries


LETS = [
    ("let n = toscalar({{ @index=aws | count }}); "
     "@index=aws | count by user | eval(pct = 100 * @q.count / n) | where pct > 10",
     "let n = toscalar({{ _index=aws | stats count() }}); "
     "_index=aws | stats count() by user | eval pct = 100 * count / $n | where pct > 10"),
    ("@index=aws | count by user "
     "| eval(pct = 100 * @q.count / toscalar({{ @index=aws | count }})) | where pct > 10",
     "_index=aws | stats count() by user "
     "| eval pct = 100 * count / toscalar({{ _index=aws | stats count() }}) | where pct > 10"),
    ("let total = {{ @index=aws | stats sum(bytes) as total | table(total) }}; "
     "@index=aws | stats sum(bytes) as bytes by user | eval(share = bytes / toscalar(total))",
     "let total = {{ _index=aws | stats sum(bytes) as total | fields total }}; "
     "_index=aws | stats sum(bytes) as bytes by user | eval share = bytes / toscalar($total)"),
    ("let base = {{ @index=aws | count by eventName }}; @index=aws | count by eventName "
     '| lookup(base, eventName, eventName, "b" as right) | where not b.eventName: *',
     "let base = {{ _index=aws | stats count() by eventName }}; "
     "_index=aws | stats count() by eventName | join type=anti $base on eventName prefix b"),
    ("let start = timerange.start(@@timerange); "
     "let hist = {{ from(timerange=[datetime.add(start, timedelta.seconds(-30 * 86400)), start]) "
     "@index=aws | count by eventName }}; "
     '@index=aws | count by eventName | lookup(hist, eventName, eventName, "h" as right) '
     "| where not h.eventName: *",
     "let hist = {{ earliest=@start-30d latest=@start _index=aws | stats count() by eventName }}; "
     "_index=aws | stats count() by eventName | join type=anti $hist on eventName prefix h"),
    ("let days = 30; let start = timerange.start(@@timerange); "
     "let base = {{ from(timerange=[datetime.add(start, "
     "timedelta.seconds(-days * 60 * 60 * 24)), start]) @index=aws | count by userName }}; "
     '@index=aws | count as n by userName | lookup(base, userName, userName, "b" as right) '
     "| eval(ratio = n / (b.n / days)) | where ratio > 10",
     "let days = 30; "
     "let base = {{ earliest=@start-30d latest=@start _index=aws | stats count() by userName }}; "
     "_index=aws | stats count() as n by userName | join type=left $base on userName prefix b "
     "| eval ratio = n / (b.n / $days) | where ratio > 10"),
    ('let admins = lookuptable.read("admins"); '
     '@index=aws | lookup(admins, userName, name, "a" as right) | where a.name: *',
     'let admins = lookuptable("admins"); '
     "_index=aws | join type=inner $admins on userName = name prefix a"),
]


@pytest.mark.parametrize("text,expected", LETS, ids=[case[0][:50] for case in LETS])
def test_let_bindings_and_subqueries(text, expected):
    result = translated(text)
    same_query(result, expected)
    assert result.complete


# ---------------------------------------------------------------------------- meaning


EVENTS = [
    {"_id": "e0", "_time": "2026-12-20T10:00:05Z", "_type": "web:access", "user": "Alice",
     "status": 200, "bytes": 1200, "host": "web01", "uri": "/admin/users",
     "src": "198.51.100.7", "message": "Login accepted for Alice"},
    {"_id": "e1", "_time": "2026-12-20T10:01:10Z", "_type": "web:access", "user": "bob",
     "status": 500, "bytes": 300, "host": "web01", "uri": "/api/v2/items",
     "src": "203.0.113.9", "message": "upstream timeout"},
    {"_id": "e2", "_time": "2026-12-20T10:07:30Z", "_type": "web:access", "user": "alice",
     "status": 503, "bytes": 4000, "host": "web02", "uri": "/api/v1/items",
     "src": "198.51.100.200", "message": "Connection refused by peer"},
    {"_id": "e3", "_time": "2026-12-20T10:08:00Z", "_type": "app:audit", "user": "svc-backup",
     "status": 404, "bytes": 50, "host": "web02", "uri": "/index.php",
     "src": "203.0.113.77", "items": [{"id": 5}, {"id": 9}],
     "actor": {"user": {"name": "alice"}}},
    {"_id": "e4", "_time": "2026-12-20T10:09:00Z", "_type": "app:audit", "status": 200,
     "bytes": 700, "host": "web03", "uri": "/health", "src": "198.51.100.7",
     "message": "connection REFUSED", "owner_name": "Jackson"},
]


def run(text, **options):
    """The rows the translated query returns for the test events. Events reach the stages
    newest first, as they do from a search."""
    query = parse(translated(text, **options).query)
    predicate = compile_predicate(query.filter)
    kept = [event for event in reversed(EVENTS) if predicate(event)]
    return run_stages(kept, query.stages).records()


def ids(text, **options):
    return sorted(row["_id"] for row in run(text, **options))


# (their query, the ids of the test events it returns there)
KEPT = [
    ("refused", ["e2", "e4"]),
    ("'connection refused'", ["e2", "e4"]),
    ("user: alice", ["e0", "e2"]),
    ("user: ALICE", ["e0", "e2"]),
    ('user: "alice"', ["e2"]),                 # double quotes: this spelling only
    ('user: "Alice"', ["e0"]),
    ("user = alice", ["e0", "e2"]),            # bare and single-quoted: any case
    ("user = 'ALICE'", ["e0", "e2"]),
    ('user = "alice"', ["e2"]),                # double-quoted: this spelling only
    ("user = ali*", ["e0", "e2"]),
    ('user = "Ali*"', ["e0"]),
    ("user = svc-backup", ["e3"]),
    ("message = connection", []),              # `=` is the whole value
    ("message: connection", ["e2", "e4"]),     # `:` is a word of it
    ("message = *REFUSED*", ["e2", "e4"]),
    ('message: "Connection refused"', ["e2"]),
    ("user != alice", ["e1", "e3", "e4"]),
    ("not user: *", ["e4"]),
    ("status = 200", ["e0", "e4"]),
    ("status >= 500", ["e1", "e2"]),
    ("status > 200 and status < 500", ["e3"]),
    ("user: (alice bob)", ["e0", "e1", "e2"]),
    ("user: alice or status = 404", ["e0", "e2", "e3"]),
    ("user: alice status >= 500", ["e2"]),
    ("host: web01 or host: web02 and status: 404", ["e0", "e1", "e3"]),
    ("not (host: web01 or host: web02)", ["e4"]),
    ("src: cidr`198.51.100.0/24`", ["e0", "e2", "e4"]),
    ("cidr`203.0.113.0/24`", ["e1", "e3"]),
    ('%ingest.source_type="app:audit"', ["e3", "e4"]),
    ('%ingest.source_type="app:audit" status = 200', ["e4"]),
    ("*name: jackson", ["e4"]),
    ("actor.**: alice", ["e3"]),
    ("**: alice", ["e0", "e2", "e3"]),
    ("items[*].id = 9", ["e3"]),
    ('@scnr.datetime >= "2026-12-20T10:08:00Z"', ["e3", "e4"]),
    ("* | where user = alice", ["e0", "e2"]),
    ('* | where user = "alice"', ["e2"]),
    ("* | where bytes > 1000 and not user: bob", ["e0", "e2"]),
    ('* | where message: "REFUSED"', ["e4"]),
    ("* | where src: cidr`198.51.100.0/24`", ["e0", "e2", "e4"]),
]


@pytest.mark.parametrize("text,expected", KEPT, ids=[case[0] for case in KEPT])
def test_translated_query_keeps_the_same_events(text, expected):
    assert ids(text) == expected


def test_case_sensitive_option_writes_plain_equals():
    result = translated("user = alice", case_sensitive=True)
    assert result.query == 'user="alice"'
    assert any("case-sensitive" in note for note in result.notes)
    assert ids("user = alice", case_sensitive=True) == ["e2"]


def test_head_after_a_filter_is_the_oldest_events():
    assert [row["_id"] for row in run("* | head 2")] == ["e0", "e1"]
    assert [row["_id"] for row in run("user: alice | head 1")] == ["e0"]


def test_tail_after_a_filter_is_the_newest_events():
    assert [row["_id"] for row in run("* | tail 2")] == ["e4", "e3"]


def test_head_and_tail_after_an_aggregation_cut_the_rows_as_written():
    rows = run("status >= 400 | groupbycount(host)")
    assert run("status >= 400 | groupbycount(host) | head 1") == rows[:1]
    assert run("status >= 400 | groupbycount(host) | tail 1") == rows[-1:]


def test_count_columns():
    rows = run("* | count by host | where @q.count >= 2 | table host, @q.count")
    assert sorted((row["host"], row["count"]) for row in rows) == [("web01", 2), ("web02", 2)]


def test_single_aggregates_and_their_columns():
    rows = run("* | max(bytes) by host | where @q.max > 1000")
    assert sorted((row["host"], row["max_bytes"]) for row in rows) == [
        ("web01", 1200), ("web02", 4000)]
    assert run("* | sum(bytes)") == [{"sum_bytes": 6250}]
    assert run("* | countdistinct(host)") == [{"dc_host": 3}]
    rows = run("user: * | countdistinct(user) by host | where @q.uniq >= 2")
    assert sorted((row["host"], row["dc_user"]) for row in rows) == [("web01", 2), ("web02", 2)]


def test_groupbycount_sorts_by_count():
    rows = run("status >= 400 | groupbycount(host)")
    assert [(row["host"], row["count"]) for row in rows] == [("web02", 2), ("web01", 1)]


def test_stats_keeps_the_count_only_when_something_reads_it():
    quiet = translated("* | stats max(bytes) as biggest by host")
    assert "count()" not in quiet.query
    assert any("always adds a count column there" in note for note in quiet.notes)
    read = translated("* | stats max(bytes) as biggest by host | where @q.count > 1")
    # The count comes first, as it does there.
    same_query(read, "* | stats count(), max(bytes) as biggest by host | where count > 1")
    kept = translated("* | stats max(bytes) as biggest by host", keep_count=True)
    same_query(kept, "* | stats count(), max(bytes) as biggest by host")


def test_a_bare_column_in_stats_keeps_one_value():
    result = translated("* | stats user by host")
    same_query(result, "* | stats first(user) as user by host")
    assert any("keeps one value of the group there" in line for line in result.warnings)


def test_lookup_followed_by_a_key_test_is_an_inner_or_anti_join():
    inner = translated('* | lookup(assets, src, ip, "a" as right) | where a.ip: *')
    assert any("became `join type=inner`" in note for note in inner.notes)
    anti = translated('* | lookup(assets, src, ip, "a" as right) | where not a.ip: *')
    assert any("became `join type=anti`" in note for note in anti.notes)


# ---------------------------------------------------------------------------- notes


NOTED = [
    ("user: alice", "notes", "match whole words, ignoring case, in both languages"),
    ("user = alice", "notes", "ignores case there unless the value is in double quotes"),
    ('"Exact Phrase"', "notes", "Double-quoted text is case-sensitive there"),
    ("src: cidr`198.51.100.0/24`", "notes", "`:` also matches an address inside longer text"),
    ("items[*].id = 5", "notes", "List indexes such as `[*]` were dropped"),
    ("* | head 5", "notes", "`head` after a filter returns the oldest events there"),
    ("* | tail 5", "notes", "`tail` after a filter returns the newest events there"),
    ("* | count by user | where @q.count > 5", "notes", "`@q.count` is `count`"),
    ('@index={ 123e4567 | "aws-prod" } error', "notes", "the alias is taken as the name"),
    ("@index=123e4567-e89b-12d3-a456-426614174000", "warnings",
     "names an index by its id there"),
    ('%ingest.source_type="made:up"', "warnings", "`made:up` was kept as written"),
    ("@scnr.time_ns > 5", "warnings", "a bookkeeping column of the other product"),
    ("* | countdistinct(user) by host | where @q.total > 3", "warnings",
     "`@q.total` is not a column of the stage before it"),
    ("* | countdistinct(user) by host | where @q.uniq > 3", "notes", "`@q.uniq` is `dc_user`"),
    ("* | lookup(assets, src, ip)", "warnings", "Without a prefix, `lookup` there keeps"),
]


@pytest.mark.parametrize("text,where,wanted", NOTED, ids=[case[0] for case in NOTED])
def test_differences_are_written_down(text, where, wanted):
    result = translated(text)
    assert any(wanted in line for line in getattr(result, where)), getattr(result, where)


# ---------------------------------------------------------------------------- unsupported


@pytest.mark.parametrize("text,kept,reason", [
    ("* | sort -bytes", "*", "the stage `sort`. The stages there are stats, count"),
    ("user: bob | dedup user", "user:bob", "the stage `dedup`"),
    ("* | count by user | timechart span=5m count()", "*\n| stats count() by user",
     "the stage `timechart`"),
    ('* | lookup(assets, src, ip, "l" as left)', "*",
     "`lookup` with a prefix for the left side"),
    ("* | where *: x", "*", "a column wildcard, or `cidr` without a column, in `where`"),
    ("let n = toscalar({{ @index=aws | count }}); @index=aws | count by user "
     "| where @q.count > n", "_index=aws\n| stats count() by user",
     "a comparison with the `let` value `n` in a filter"),
])
def test_unsupported_stages_stop_the_query_there(text, kept, reason):
    result = translate_scanner_query(text)
    assert result.query == kept
    assert any(reason in line for line in result.unsupported), result.unsupported
    assert not result.complete and result.ok
    assert any("stops before" in line for line in result.warnings)


@pytest.mark.parametrize("text,reason", [
    ("*name = jackson", "the field wildcard `*name` cannot be used in a comparison"),
    ("@index != aws", "`@index!=...`"),
    ("not @index = aws", "`not @index=...`"),
    ("@index=aws or user: bob", "`@index=` inside `or` together with other terms"),
    ("from(timerange=[a, b]) @index=aws", "the time range"),
])
def test_a_filter_that_cannot_be_translated_gives_no_query(text, reason):
    result = translate_scanner_query(text)
    assert result.query is None and not result.ok
    assert any(reason in line for line in result.unsupported), result.unsupported


# ---------------------------------------------------------------------------- errors


@pytest.mark.parametrize("text,message,position", [
    ('user: "unclosed', "a quote is never closed", 6),
    ("user: (alice", "a `(` is never closed", 6),
    ("user = ", "expected a value after `user=`", 7),
    ("user: bob )", "unexpected `)`", 10),
    ("user:: bob", "expected a value after `user:`", 5),
    ("user: alice |", "expected a stage name after `|`", 13),
    ("* | head 0", "`head` takes a whole number from 1 to 1,000,000", 3),
    ("* | where", "`where` needs a filter", 3),
    ("* | where()", "`where` needs a filter", 3),
    ("let x = 5; let x = 6; *", "the name `x` is bound twice", 18),
    ("let x = 5 *", "a `let` must end with `;`", 0),
    ("   ", "there is no query to translate", None),
])
def test_malformed_queries_are_errors_with_a_position(text, message, position):
    with pytest.raises(TranslateError) as caught:
        translate_scanner_query(text)
    assert message in str(caught.value)
    assert caught.value.position == position


def test_result_as_a_dict():
    data = translated("@index=aws error | count by user").to_dict()
    assert data["source"] == "scanner" and data["complete"] is True
    assert data["query"] == "_index=aws error\n| stats count() by user"
    assert data["rule"] is None and data["unsupported"] == []

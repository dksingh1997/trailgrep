"""SPL searches translated to Trailgrep queries.

Three kinds of check: the translated text is the query expected (compared as parsed
queries, so layout does not matter), the translated query keeps the events the SPL search
would keep, and what cannot be translated is reported by name with a suggestion.
"""

import pytest

from trailgrep.query import compile_predicate, format_query, parse, run_stages
from trailgrep.sources import get_source
from trailgrep.translate.result import TranslateError
from trailgrep.translate.spl import SOURCETYPES, UNSUPPORTED_COMMANDS, translate_spl


def translated(spl, **options):
    result = translate_spl(spl, **options)
    assert result.source == "spl"
    assert result.query is not None, result.unsupported
    query = parse(result.query)
    assert parse(format_query(query)) == query, "the query must survive a round trip"
    return result


def same_query(result, expected):
    assert parse(result.query) == parse(expected), result.query


# (SPL, the Trailgrep query it becomes). Case-sensitive translation keeps these readable; the
# default, which keeps SPL's case-insensitive `=`, is covered further down.
PLAIN = [
    ("index=aws sourcetype=aws:cloudtrail eventName=ConsoleLogin",
     '_index=aws _type=aws:cloudtrail eventName="ConsoleLogin"'),
    ("search index=aws eventName=ConsoleLogin", '_index=aws eventName="ConsoleLogin"'),
    ("| search index=aws eventName=ConsoleLogin", '_index=aws eventName="ConsoleLogin"'),
    ("error", "error"),
    ("error timeout", "error timeout"),
    ('"connection refused"', '"connection refused"'),
    ("fail*", "fail*"),
    ('user="Alice Smith"', 'user="Alice Smith"'),
    ("status=404", "status=404"),
    ("status!=200", "status:* not status=200"),
    ("bytes>1000", "bytes>1000"),
    ("bytes>=1000 bytes<5000", "bytes>=1000 bytes<5000"),
    ("user=adm*", "user=adm*"),
    ("user=*admin*", "user=*admin*"),
    ("host=*", "host:*"),
    ("NOT user=root", 'not user="root"'),
    ("user=alice OR user=bob", 'user=("alice" "bob")'),
    ("action=login user=alice OR user=bob", 'action="login" user=("alice" "bob")'),
    ("a=1 b=2 OR c=3 d=4", "a=1 (b=2 or c=3) d=4"),
    ("NOT a=1 OR b=2", "(not a=1) or b=2"),
    ("(action=login OR action=logout) NOT user=svc*",
     'action=("login" "logout") not user=svc*'),
    ('action IN (login, logout, "password reset")',
     'action=("login" "logout" "password reset")'),
    ("status IN (401, 403)", "status=(401 403)"),
    ("src_ip=198.51.100.0/24", "src_ip=198.51.100.0/24"),
    ("host::web01", 'host="web01"'),
    ("index=aws OR index=okta failure", "_index=aws _index=okta failure"),
    ("index IN (aws, okta) failure", "_index=aws _index=okta failure"),
    ("index=aws* error", "_index=aws* error"),
    ("index=* error", "error"),
    ("sourcetype=okta* eventType=user.session.start",
     '_type=okta* eventType="user.session.start"'),
    ("sourcetype=oktaim2:log eventType=user.session.start",
     '_type=okta:system eventType="user.session.start"'),
    ("sourcetype!=aws:cloudtrail", "_type:* not _type=aws:cloudtrail"),
    ('"items{}.id"=5', "items.id=5"),
    ('user=""', 'user=""'),
    ("NOT user=*", "not user:*"),
    ("TERM(198.51.100.7)", '"198.51.100.7"'),
    # ---- stats -----------------------------------------------------------------
    ("index=aws | stats count", "_index=aws | stats count()"),
    ("index=aws | stats count by eventName", "_index=aws | stats count() by eventName"),
    ("index=aws | stats count as n, dc(sourceIPAddress) as ips by eventName, awsRegion",
     "_index=aws | stats count() as n, dc(sourceIPAddress) as ips by eventName, awsRegion"),
    ("index=aws | stats sum(bytes) avg(bytes) max(bytes) min(bytes) by host",
     "_index=aws | stats sum(bytes), avg(bytes), max(bytes), min(bytes) by host"),
    ("index=aws | stats values(user) as users, latest(_time) as last_seen by src",
     "_index=aws | stats values(user) as users, latest() as last_seen by src"),
    ("index=aws | stats p95(duration) perc99(duration) median(duration) by service",
     "_index=aws | stats p95(duration), p99(duration), p50(duration) by service"),
    ("index=aws | stats count(eval(status>=500)) as errors by host",
     "_index=aws | stats count(status >= 500) as errors by host"),
    ("index=aws | stats distinct_count(user) by host", "_index=aws | stats dc(user) by host"),
    ("index=aws | stats stdev(bytes) var(bytes) by host",
     "_index=aws | stats stdev(bytes), var(bytes) by host"),
    ("index=aws | stats earliest(_time) as first_seen by user",
     "_index=aws | stats earliest() as first_seen by user"),
    ("index=aws | stats first(user) last(user) by host",
     "_index=aws | stats last(user), first(user) by host"),
    ("index=aws | stats list(action) by user", "_index=aws | stats values(action) by user"),
    ("index=aws | stats count by host | where count > 10",
     "_index=aws | stats count() by host | where count > 10"),
    ("index=web | stats sum(bytes) by host | where 'sum(bytes)' > 1000 | sort - sum(bytes)",
     "_index=web | stats sum(bytes) by host | where sum_bytes > 1000 | sort -sum_bytes"),
    ("index=web | stats dc(user) by host | rename dc(user) as users",
     "_index=web | stats dc(user) by host | rename dc_user as users"),
    ("index=web | stats count by _time span=1h",
     '_index=web | eval _time = time_bucket(_time, "1h") | stats count() by _time'),
    ("index=web | bin _time span=5m | stats count by _time, host",
     '_index=web | eval _time = time_bucket(_time, "5m") | stats count() by _time, host'),
    ("index=web | chart count by host", "_index=web | stats count() by host"),
    ("index=web | chart count over host by status",
     "_index=web | stats count() by host, status"),
    ("index=web | stats count by user{}.name", "_index=web | stats count() by user.name"),
    # ---- timechart, top, rare ----------------------------------------------------
    ("index=web | timechart span=5m count", "_index=web | timechart span=5m count()"),
    ("index=web | timechart span=1h count by status",
     "_index=web | timechart span=1h count() by status"),
    ("index=web | timechart span=1d dc(user) as users",
     "_index=web | timechart span=1d dc(user) as users"),
    ("index=web | timechart span=1w count", "_index=web | timechart span=7d count()"),
    ("index=web | timechart span=15m count by host limit=5",
     "_index=web | timechart span=15m count() by host"),
    ("index=web status=5* | timechart span=1m count as errors",
     "_index=web status=5* | timechart span=1m count() as errors"),
    ("index=web | top user", "_index=web | top 10 user"),
    ("index=web | top limit=5 user", "_index=web | top 5 user"),
    ("index=web | top user, host", "_index=web | top 10 user, host"),
    ("index=web | top showperc=f user", "_index=web | top 10 user | fields - percent"),
    ("index=web | top countfield=n user", "_index=web | top 10 user | rename count as n"),
    ("index=web | top limit=0 user", "_index=web | stats count() by user | sort -count"),
    ("index=web | rare uri", "_index=web | rare 10 uri"),
    ("index=web | rare limit=3 uri", "_index=web | rare 3 uri"),
    # ---- sort, head, tail, fields, table, rename -----------------------------------
    ("index=web | sort - bytes", "_index=web | sort -bytes"),
    ("index=web | sort +user, -bytes", "_index=web | sort user, -bytes"),
    ("index=web | sort 20 -bytes", "_index=web | sort -bytes | head 20"),
    ("index=web | sort 0 user", "_index=web | sort user"),
    ("index=web | sort num(bytes) desc", "_index=web | sort -bytes"),
    ("index=web | head 5", "_index=web | head 5"),
    ("index=web | head", "_index=web | head 10"),
    ("index=web | head limit=20", "_index=web | head 20"),
    ("index=web | tail 5", "_index=web | tail 5"),
    ("index=web | fields user, host, action", "_index=web | fields user, host, action"),
    ("index=web | fields + user host", "_index=web | fields user, host"),
    ("index=web | fields - _raw, punct", "_index=web | fields - punct"),
    ("index=web | table _time user action", "_index=web | fields _time, user, action"),
    ("index=web | rename src as source_ip, dst AS dest_ip",
     "_index=web | rename src as source_ip, dst as dest_ip"),
    ('index=web | rename "user name" as user', "_index=web | rename `user name` as user"),
    # ---- where and eval ----------------------------------------------------------
    ("index=web | where bytes > 1000", "_index=web | where bytes > 1000"),
    ('index=web | where status >= 500 AND method == "POST"',
     '_index=web | where status >= 500 and method == "POST"'),
    ('index=web | where user="alice"', '_index=web | where user == "alice"'),
    ('index=web | where like(uri, "/admin%")', '_index=web | where startswith(uri, "/admin")'),
    ('index=web | where user LIKE "%admin%"', '_index=web | where contains(user, "admin")'),
    ("index=web | where isnull(user)", "_index=web | where isnull(user)"),
    ('index=web | where isnotnull(user) AND user != "root"',
     '_index=web | where not isnull(user) and user != "root"'),
    ('index=web | where cidrmatch("198.51.100.0/24", src)',
     '_index=web | where cidrmatch("198.51.100.0/24", src)'),
    ('index=web | where user IN ("alice", "bob")', '_index=web | where in(user, "alice", "bob")'),
    ("index=web | where bytes_in > bytes_out * 2", "_index=web | where bytes_in > bytes_out * 2"),
    ("index=web | eval mb = bytes / 1024 / 1024", "_index=web | eval mb = bytes / 1024 / 1024"),
    ('index=web | eval kind = if(status >= 500, "error", "ok")',
     '_index=web | eval kind = if(status >= 500, "error", "ok")'),
    ('index=web | eval kind = case(status >= 500, "error", status >= 400, "client", true(), "ok")',
     '_index=web | eval kind = case(status >= 500, "error", status >= 400, "client", true, "ok")'),
    ('index=web | eval who = coalesce(user, "unknown")',
     '_index=web | eval who = coalesce(user, "unknown")'),
    ("index=web | eval name = lower(user), dom = upper(domain)",
     "_index=web | eval name = lower(user) | eval dom = upper(domain)"),
    ('index=web | eval full = host . ":" . port',
     '_index=web | eval full = concat(host, ":", port)'),
    ("index=web | eval short = substr(uri, 1, 10)", "_index=web | eval short = substr(uri, 0, 10)"),
    ("index=web | eval r = round(bytes / 1024, 2)", "_index=web | eval r = round(bytes / 1024, 2)"),
    ('index=web | eval day = strftime(_time, "%Y-%m-%d")',
     '_index=web | eval day = strftime(_time, "%Y-%m-%d")'),
    ("index=web | eval age = now() - _time", "_index=web | eval age = now() - to_epoch(_time)"),
    ("index=web | eval m = max(a, b), n = min(a, b)",
     "_index=web | eval m = if(a >= b, a, b) | eval n = if(a <= b, a, b)"),
    ('index=web | eval x = nullif(a, "none")', '_index=web | eval x = if(a == "none", null, a)'),
    ('index=web | eval is_int = if(isnum(code), "y", "n")',
     '_index=web | eval is_int = if(not isnull(tonumber(code)), "y", "n")'),
    ('index=web | eval x = relative_time(now(), "-1d")', "_index=web | eval x = now() - 86400"),
    ('index=web | eval "my field" = 1', "_index=web | eval `my field` = 1"),
    ("index=web | fillnull value=0 bytes", "_index=web | eval bytes = coalesce(bytes, 0)"),
    ('index=web | regex uri="\\.php$"', "_index=web | where match(uri, /\\.php$/)"),
    ('index=web | regex uri!="\\.php$"', "_index=web | where not match(uri, /\\.php$/)"),
    ("index=web | spath input=payload path=user.name output=user",
     '_index=web | eval user = json_extract(payload, "user.name")'),
    ("index=web | spath", "_index=web"),
    # ---- dedup, lookup, rex, iplocation -----------------------------------------------
    ("index=web | dedup user", "_index=web user:* | dedup user"),
    ("index=web | dedup user, host", "_index=web user:* host:* | dedup user, host"),
    ("index=web | lookup assets ip as src OUTPUT owner",
     "_index=web | lookup assets ip as src output owner"),
    ("index=web | lookup assets ip", "_index=web | lookup assets ip"),
    ("index=web | lookup users.csv name AS user OUTPUTNEW dept",
     "_index=web | lookup users name as user output dept"),
    ("index=web | lookup assets ip as src OUTPUT owner as asset_owner, site",
     "_index=web | lookup assets ip as src output owner, site | rename owner as asset_owner"),
    ('index=web | rex field=uri "^/api/(?<version>v[0-9]+)/(?<resource>[a-z]+)"',
     '_index=web | rex uri "^/api/(?<version>v[0-9]+)/(?<resource>[a-z]+)"'),
    ("index=web | iplocation src | stats count by Country",
     "_index=web | stats count() by Country"),
    # ---- search later in the pipeline, subsearches, join ---------------------------------
    ("index=web | search status=500", "_index=web status=500"),
    ("index=web | stats count by host | search count>5",
     "_index=web | stats count() by host | where count > 5"),
    ("index=web [search index=threat | fields src]",
     "_index=web src in {{ _index=threat | fields src }}"),
    ("index=web NOT [search index=allow | fields user]",
     "_index=web not user in {{ _index=allow | fields user }}"),
    ("index=web [| inputlookup bad_ips.csv | fields src]",
     '_index=web src in lookuptable("bad_ips", "src")'),
    ("index=web | join user [search index=hr | fields user, dept]",
     "_index=web | join type=inner {{ _index=hr | fields user, dept }} on user"),
    ("index=web | join type=left user [search index=hr | fields user, dept]",
     "_index=web | join type=left {{ _index=hr | fields user, dept }} on user"),
    # ---- whole searches ---------------------------------------------------------------
    ("index=web | stats count by user | sort -count | head 10",
     "_index=web | stats count() by user | sort -count | head 10"),
    ("index=web | eval is_err=if(status>=500,1,0) "
     "| stats sum(is_err) as errs, count as total by host "
     "| eval rate=round(errs/total*100,1) | where rate > 5",
     "_index=web | eval is_err = if(status >= 500, 1, 0) "
     "| stats sum(is_err) as errs, count() as total by host "
     "| eval rate = round(errs / total * 100, 1) | where rate > 5"),
    ('index=web | eval x = if(match(user, "^svc_"), "service", "human") | stats count by x',
     '_index=web | eval x = if(match(user, "^svc_"), "service", "human") | stats count() by x'),
]


@pytest.mark.parametrize("spl,expected", PLAIN, ids=[case[0][:60] for case in PLAIN])
def test_translation(spl, expected):
    result = translated(spl, case_sensitive=True)
    same_query(result, expected)
    assert result.unsupported == [] and result.complete


def test_there_are_at_least_sixty_spl_cases():
    assert len(PLAIN) >= 60
    assert len(set(case[0] for case in PLAIN)) == len(PLAIN)


# ---------------------------------------------------------------------------- case


# (SPL, the default translation, which keeps SPL's meaning: `=` ignores case)
FAITHFUL = [
    ("user=alice", 'user:"alice" | where lower(user) == "alice"'),
    ("user=ALICE", 'user:"ALICE" | where lower(user) == "alice"'),
    ('user="Alice Smith"', 'user:"Alice Smith" | where lower(user) == "alice smith"'),
    ("user=adm*", 'user:* | where startswith(lower(user), "adm")'),
    ("user=*admin*", 'user:* | where contains(lower(user), "admin")'),
    ("NOT user=root", '* | where not lower(user) == "root"'),
    ("user=alice OR user=bob",
     'user:("alice" "bob") | where lower(user) == "alice" or lower(user) == "bob"'),
    ('user!="root"', 'user:* | where not lower(user) == "root"'),
    ("index=web NOT (user=root OR user=admin)",
     '_index=web | where not (lower(user) == "root" or lower(user) == "admin")'),
    ("index=web user=Alice | stats count by user",
     '_index=web user:"Alice" | where lower(user) == "alice" | stats count() by user'),
    ("index=web | stats count by user | search user=a* count>=3",
     '_index=web | stats count() by user | where startswith(lower(user), "a") and count >= 3'),
    # Values with no letters need no `where`: there is no case to ignore.
    ("status=404 code=0x1f-7", 'status=404 code:"0x1f-7" | where lower(code) == "0x1f-7"'),
    ("port=443 ip=198.51.100.7", 'port=443 ip="198.51.100.7"'),
]


@pytest.mark.parametrize("spl,expected", FAITHFUL, ids=[case[0] for case in FAITHFUL])
def test_default_translation_keeps_case_insensitive_equals(spl, expected):
    same_query(translated(spl), expected)


def test_case_note_says_how_to_get_plain_filters():
    result = translated("user=alice")
    assert any("ignores case in SPL" in note and "case_sensitive" in note
               for note in result.notes)
    cased = translated("user=alice", case_sensitive=True)
    assert cased.query == 'user="alice"'
    assert any("case-sensitive" in note for note in cased.notes)


# ---------------------------------------------------------------------------- meaning


EVENTS = [
    {"_id": "e0", "_time": "2026-12-20T10:00:05Z", "_type": "web:access", "user": "Alice",
     "status": 200, "bytes": 1200, "host": "web01", "uri": "/admin/users",
     "src": "198.51.100.7", "action": "login"},
    {"_id": "e1", "_time": "2026-12-20T10:01:10Z", "_type": "web:access", "user": "bob",
     "status": 500, "bytes": 300, "host": "web01", "uri": "/api/v2/items",
     "src": "203.0.113.9", "action": "logout"},
    {"_id": "e2", "_time": "2026-12-20T10:07:30Z", "_type": "web:access", "user": "alice",
     "status": 503, "bytes": 4000, "host": "web02", "uri": "/api/v1/items",
     "src": "198.51.100.200", "action": "login"},
    {"_id": "e3", "_time": "2026-12-20T10:08:00Z", "_type": "web:access", "user": "svc_backup",
     "status": 404, "bytes": 50, "host": "web02", "uri": "/index.php",
     "src": "203.0.113.77", "action": "password reset"},
    {"_id": "e4", "_time": "2026-12-20T10:09:00Z", "_type": "web:access", "status": 200,
     "bytes": 700, "host": "web03", "uri": "/health", "src": "198.51.100.7",
     "message": "Connection refused by peer"},
]


def run(spl, events=None, **options):
    """The rows the translated query returns for the test events."""
    query = parse(translated(spl, **options).query)
    predicate = compile_predicate(query.filter)
    kept = [event for event in (EVENTS if events is None else events) if predicate(event)]
    return run_stages(kept, query.stages).records()


def ids(spl, **options):
    return [row["_id"] for row in run(spl, **options)]


# (SPL, the ids of the test events SPL would return)
KEPT = [
    ("user=alice", ["e0", "e2"]),
    ("user=ALICE", ["e0", "e2"]),
    ("user=ali*", ["e0", "e2"]),
    ("user=*LIC*", ["e0", "e2"]),
    ("user!=alice", ["e1", "e3"]),            # the event with no user is not returned
    ("NOT user=alice", ["e1", "e3", "e4"]),   # but it is by NOT
    ("user=alice OR user=bob", ["e0", "e1", "e2"]),
    ("user=alice status>=500", ["e2"]),
    ("status=200", ["e0", "e4"]),
    ("status!=200", ["e1", "e2", "e3"]),
    ("status>=500", ["e1", "e2"]),
    ("status IN (404, 503)", ["e2", "e3"]),
    ('action IN (LOGIN, "Password Reset")', ["e0", "e2", "e3"]),
    ("action=login host=web01 OR host=web02", ["e0", "e2"]),
    ("NOT (user=alice OR user=bob)", ["e3", "e4"]),
    ("src=198.51.100.0/24", ["e0", "e2", "e4"]),
    ("user=*", ["e0", "e1", "e2", "e3"]),
    ("NOT user=*", ["e4"]),
    ("refused", ["e4"]),
    ('"connection refused"', ["e4"]),
    ("REFUS*", ["e4"]),
    ("uri=/api/*", ["e1", "e2"]),
    ('uri="/API/V1/items"', ["e2"]),
    ("user=svc_backup", ["e3"]),
    ("user=svc_*", ["e3"]),
    ("* | where bytes > 1000", ["e0", "e2"]),
    ('* | where like(uri, "/api/%")', ["e1", "e2"]),
    ("* | where isnull(user)", ["e4"]),
    ('* | where cidrmatch("203.0.113.0/24", src)', ["e1", "e3"]),
    ('* | where match(uri, "^/api/v[0-9]+")', ["e1", "e2"]),
    ('* | regex uri="\\.php$"', ["e3"]),
    ("* | search status=500 OR user=svc*", ["e1", "e3"]),
    ("* | where status >= 500 | search NOT user=bob", ["e2"]),
    ("* | sort -bytes | head 2", ["e2", "e0"]),
    ("* | sort 1 bytes", ["e3"]),
    ("* | dedup host", ["e0", "e2", "e4"]),
    ("* | dedup user", ["e0", "e1", "e2", "e3"]),   # SPL drops the event with no user
]


@pytest.mark.parametrize("spl,expected", KEPT, ids=[case[0] for case in KEPT])
def test_translated_search_keeps_the_same_events(spl, expected):
    assert ids(spl) == expected


def test_case_sensitive_translation_matches_only_the_spelling_written():
    assert ids("user=alice", case_sensitive=True) == ["e2"]
    assert ids("user=Ali*", case_sensitive=True) == ["e0"]


def test_stats_and_later_commands_use_the_trailgrep_column_names():
    rows = run("* | stats sum(bytes) count by host | where 'sum(bytes)' > 1000 "
               "| sort - sum(bytes)")
    assert rows == [{"host": "web02", "sum_bytes": 4050, "count": 2},
                    {"host": "web01", "sum_bytes": 1500, "count": 2}]


def test_first_and_last_are_swapped_to_keep_their_spl_meaning():
    result = translated("* | stats first(user) last(user) by host")
    assert any("swapped" in note for note in result.notes)
    rows = run("* | stats first(user) as newest, last(user) as oldest by host")
    # SPL reads events newest first, so its first() is the latest event.
    assert rows[0] == {"host": "web01", "newest": "bob", "oldest": "Alice"}


def test_count_of_an_eval_condition():
    rows = run("* | stats count(eval(status>=500)) as errors, count as total by host")
    assert rows[:2] == [{"host": "web01", "errors": 1, "total": 2},
                        {"host": "web02", "errors": 1, "total": 2}]


def test_eval_chain_computes_the_same_numbers():
    rows = run("* | eval is_err=if(status>=500,1,0) "
               "| stats sum(is_err) as errs, count as total by host "
               "| eval rate=round(errs/total*100,1) | where rate > 0 | fields host, rate")
    assert rows == [{"host": "web01", "rate": 50}, {"host": "web02", "rate": 50}]


def test_substr_starts_one_earlier():
    result = translated("* | eval short = substr(uri, 2, 3)")
    assert any("counts from 1 in SPL" in note for note in result.notes)
    assert run("user=bob | eval short = substr(uri, 2, 3) | fields short") == [{"short": "api"}]


def test_dot_joins_text():
    assert run('user=bob | eval where = host . ":" . status | fields where') == [
        {"where": "web01:500"}]


def test_time_arithmetic_goes_through_epoch_seconds():
    result = translated("* | eval age = now() - _time")
    assert any("to_epoch(_time)" in note for note in result.notes)
    rows = run("user=bob | eval late = if(_time > 1700000000, 1, 0) | fields late")
    assert rows == [{"late": 1}]


def test_timechart_buckets_by_time():
    rows = run("* | timechart span=5m count by host")
    assert rows == [
        {"_time": "2026-12-20T10:00:00Z", "host": "web01", "count": 2},
        {"_time": "2026-12-20T10:05:00Z", "host": "web02", "count": 2},
        {"_time": "2026-12-20T10:05:00Z", "host": "web03", "count": 1}]


def test_stats_by_time_span_groups_on_the_bucket_start():
    rows = run("* | stats count by _time span=5m")
    assert rows == [{"_time": "2026-12-20T10:00:00Z", "count": 2},
                    {"_time": "2026-12-20T10:05:00Z", "count": 3}]


def test_top_and_rare():
    assert [(row["host"], row["count"]) for row in run("* | top limit=2 host")] == [
        ("web01", 2), ("web02", 2)]
    assert [(row["host"], row["count"]) for row in run("* | rare limit=1 host")] == [
        ("web03", 1)]
    assert sorted(run("* | top showperc=f limit=1 host")[0]) == ["count", "host"]


def test_rex_extracts_named_groups():
    rows = run('user=bob | rex field=uri "^/api/(?<version>v[0-9]+)/(?<what>[a-z]+)" '
               "| fields version, what")
    assert rows == [{"version": "v2", "what": "items"}]


def test_fillnull_and_rename():
    rows = run('* | fillnull value="nobody" user | rename user as who | where bytes < 1000 '
               "| fields who")
    assert rows == [{"who": "bob"}, {"who": "svc_backup"}, {"who": "nobody"}]


# ---------------------------------------------------------------------------- notes


NOTED = [
    ("error", "notes", "A bare word is matched as whole words in any field"),
    ("status!=200", "notes", "`field!=value` is true only when the field exists"),
    ("bytes>1000", "notes", "compare as numbers when the stored value is a number"),
    ("src=198.51.100.0/24", "notes", "matches every address in the network"),
    ("sourcetype=oktaim2:log", "notes", "The source type `oktaim2:log` is `okta:system`"),
    ("sourcetype=my:custom:type", "warnings", "`my:custom:type` was kept as written"),
    ("error and failure", "warnings", "`and` in lower case is a search word in SPL"),
    ("CASE(Error)", "warnings", "asks for a case-sensitive word"),
    ("tag=authentication", "warnings", "names a tag or an event type defined in Splunk"),
    ("eventtype=failed_login", "warnings", "names a tag or an event type defined in Splunk"),
    ("* | stats count by date_hour", "warnings", "a field Splunk adds from the timestamp"),
    ("* | stats count by user{}.name", "notes", "`{}` was dropped from field names"),
    ("* | stats sum(bytes) by host", "notes", "Trailgrep names it `sum_bytes`"),
    ("* | stats list(action) by user", "notes", "`list()` became `values()`"),
    ("* | timechart count", "warnings", "`span=1h` was used"),
    ("* | timechart span=5m count limit=3 by host", "notes", "were dropped: limit"),
    ("* | tail 5", "notes", "SPL returns the rows of `tail` in reverse order"),
    ("* | dedup user", "notes", "SPL `dedup` drops events that lack the field"),
    ("* | lookup assets ip", "notes", "reads the lookup table of that name; upload it first"),
    ("* | lookup assets ip OUTPUTNEW owner", "notes", "`OUTPUTNEW` keeps a value"),
    ("* | iplocation src", "notes", "`iplocation` was left out: Trailgrep has no GeoIP command"),
    ("* | spath", "notes", "JSON events are already split into fields"),
    ("* | chart count over host by status", "notes", "one row for each pair"),
    ("* | top limit=0 user", "notes", "has no `percent` column"),
    ("* | rex field=uri max_match=0 \"(?<n>[0-9]+)\"", "notes", "`rex` reads the first match"),
    ("index=* error", "notes", "`index=*` was dropped"),
    ("* [search index=threat | fields src]", "notes", "The subsearch became a subquery"),
    ("* [| inputlookup bad_ips.csv | fields src]", "notes", "upload the table under that name"),
    ("_index_earliest=-1h error", "warnings", "filters on the time of indexing"),
]


@pytest.mark.parametrize("spl,where,text", NOTED, ids=[case[0] for case in NOTED])
def test_differences_are_written_down(spl, where, text):
    result = translated(spl)
    assert any(text in line for line in getattr(result, where)), getattr(result, where)


def test_iplocation_note_points_at_the_enriched_field():
    result = translated("index=web | iplocation src | stats count by Country")
    assert any("ecs.source.geo.country_iso_code" in note for note in result.notes)
    assert result.complete


# ---------------------------------------------------------------------------- time range


@pytest.mark.parametrize("spl,start,end", [
    ("index=aws earliest=-24h latest=now error", "-1d", "now"),
    ("index=aws earliest=-90s latest=-30s", "-90s", "-30s"),
    ("index=aws earliest=1766500000 latest=1766586400", "1766500000", "1766586400"),
    ("index=aws earliest=2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z", None),
    ("index=aws latest=+1h", None, "+1h"),
])
def test_time_range_is_returned_beside_the_query(spl, start, end):
    result = translated(spl)
    assert (result.earliest, result.latest) == (start, end)
    assert "earliest" not in result.query and "latest" not in result.query
    assert result.to_dict()["time_range"] == {"start": start, "end": end}
    assert any("pass them beside it as `start` and `end`" in note for note in result.notes)


@pytest.mark.parametrize("spl", [
    "index=aws earliest=-7d@d error", "index=aws earliest=-1mon", "index=aws latest=@d",
    'index=aws earliest="01/02/2026:00:00:00"',
])
def test_time_modifiers_without_an_equivalent_are_warned_about(spl):
    result = translated(spl)
    assert result.earliest is None and result.latest is None
    assert any("was not converted" in line for line in result.warnings)
    assert "time_range" not in result.to_dict()


# ---------------------------------------------------------------------------- unsupported


@pytest.mark.parametrize("command", sorted(UNSUPPORTED_COMMANDS))
def test_every_listed_command_is_reported_with_a_suggestion(command):
    result = translate_spl("index=web status=500 | %s x | stats count" % command)
    assert result.query == "_index=web status=500"
    assert not result.complete
    wanted = "the command `%s`. %s" % (command, UNSUPPORTED_COMMANDS[command])
    assert wanted in result.unsupported
    assert any("stops before `| %s`" % command in line and "1 after it" in line
               for line in result.warnings)


def test_the_list_of_unsupported_commands_covers_the_common_ones():
    for command in ("transaction", "eventstats", "streamstats", "append", "tstats",
                    "inputlookup", "mvexpand", "makemv", "foreach", "collect"):
        assert command in UNSUPPORTED_COMMANDS
        assert UNSUPPORTED_COMMANDS[command].endswith(".")


UNSUPPORTED = [
    ("index=web | frobnicate x", "the command `frobnicate`. The stages are stats, timechart"),
    ("index=web | top 5 user by host", "`top ... by`. Use `stats count() by <group>, <field>`"),
    ("index=web | dedup 3 user", "`dedup 3`. `dedup` keeps one row for each key."),
    ("index=web | dedup user sortby -_time", "`dedup ... sortby`. Put `sort` before `dedup`."),
    ('index=web | rex "user=(?<user>\\w+)"', "`rex` without `field=`"),
    ('index=web | rex field=msg mode=sed "s/[0-9]+/N/g"', "`rex mode=sed`. Use `eval field = "),
    ('index=web | rex field=uri "[0-9]+"', "`rex` with no named group"),
    ('index=web | rex field=uri "(unclosed"', "does not compile here"),
    ("index=web | fillnull", "`fillnull` without a field list"),
    ("index=web | fields user*", "a wildcard in `fields`"),
    ("index=web | rename src* as source*", "a wildcard in `rename`"),
    ("index=web | lookup assets ip as src, zone OUTPUT owner", "`lookup` on more than one key"),
    ("index=web | join user, host [search index=hr | fields user host dept]",
     "`join` on 2 fields"),
    ("index=web | timechart span=5q count", "`span=5q`"),
    ("index=web | stats count by host span=1h", "`stats ... by <field> span=`"),
    ('index=web | eval t = strptime(when, "%Y-%m-%d")', "the eval function `strptime()`"),
    ("index=web | eval x = random()", "the eval function `random()`"),
    ("index=web | eval x = sqrt(z)", "the eval function `sqrt()`"),
    ('index=web | eval x = mvfilter(match(r, "a"))', "the eval function `mvfilter()`"),
    ('index=web | eval x = tostring(n, "hex")', "`tostring()` with 2 arguments"),
    ("index=web | `my_macro`", "the macro `my_macro`. Paste the search text"),
    ("index=web | `my_macro(1, 2)` | stats count", "the macro `my_macro`. Paste"),
    ("index=web | bin span=1h", "`bin` without a field"),
    ("index=web | bin _time", "`bin _time` without `span=`"),
    ("index=web | bin bytes span=10", "`bin` on `bytes`"),
]


@pytest.mark.parametrize("spl,reason", UNSUPPORTED, ids=[case[0] for case in UNSUPPORTED])
def test_unsupported_parts_stop_the_query_there(spl, reason):
    result = translate_spl(spl)
    assert result.query == "_index=web"
    assert any(reason in line for line in result.unsupported), result.unsupported
    assert not result.complete and result.ok
    assert any("stops before" in line for line in result.warnings)


NOTHING = [
    ("| tstats count where index=web by host", "a search that starts with `| tstats`"),
    ("| inputlookup assets.csv | search owner=alice",
     "a search that starts with `| inputlookup`"),
    ("`my_macro` | stats count", "the macro `my_macro`. Paste the search text"),
    ("| `my_macro`", "the macro `my_macro`. Paste the search text"),
    ("index=web `fmt(a)` | stats count", "the macro `fmt`. Paste the search text"),
    ('index=web _raw="*foo*"', "the field `_raw`"),
    ("index=aws NOT index=okta", "`not index=...`"),
    ("index!=main error", "`index!=...`"),
    ("index=aws OR user=root", "`index=` inside `or` together with other terms"),
    ("index=web [search index=threat | fields src, dst]",
     "a subsearch that does not end in `| fields <one field>`"),
    ("index=web [search index=threat | return src]",
     "a subsearch that uses the command `return`"),
]


@pytest.mark.parametrize("spl,reason", NOTHING, ids=[case[0] for case in NOTHING])
def test_a_search_part_that_cannot_be_translated_gives_no_query(spl, reason):
    result = translate_spl(spl)
    assert result.query is None and not result.ok and not result.complete
    assert any(reason in line for line in result.unsupported), result.unsupported
    assert result.to_dict()["query"] is None


# ---------------------------------------------------------------------------- errors


@pytest.mark.parametrize("spl,message,position", [
    ('index=web user="unclosed', "a double quote is never closed", 24),
    ("index=web (a=1", "a `(` is never closed", 10),
    ("index=web a=1)", "unexpected `)`", 13),
    ("index=web |", "expected a command name after `|`", 11),
    ("index=web | stats", "expected an aggregate such as `count` or `sum(bytes)`", 17),
    ("index=web | where", "the expression ends too soon", 17),
    ("index=web | eval x = (1 + 2", "expected `)`, found the end", 27),
    ("index=web | eval = 1", "expected `name = expression` after `eval`", 16),
    ("index=web | rename a b", "expected `as` after `rename a`", 21),
    ("index=web | sort", "`sort` needs a field name", 16),
    ("index=web | top", "`top` needs a field name", 15),
    ("index=web | stats count by", "`by` needs a field name", 26),
    ("index=web | chart count by", "`by` needs a field name", 26),
    ("index=web | chart count over host by", "`by` needs a field name", 36),
    ("index=web | fields", "`fields` needs a field name", 18),
    ("index=web | fields -", "`fields` needs a field name", 20),
    ("index=web | lookup assets ip OUTPUT", "expected a column name after `OUTPUT`", 35),
    ("", "there is no SPL to translate", None),
])
def test_malformed_spl_is_an_error_with_a_position(spl, message, position):
    with pytest.raises(TranslateError) as caught:
        translate_spl(spl)
    assert message in str(caught.value)
    assert caught.value.position == position


# ---------------------------------------------------------------------------- source types


def test_mapped_source_types_are_registered_sources():
    for spl_name, trailgrep_name in SOURCETYPES.items():
        if "*" in trailgrep_name:
            continue
        assert get_source(trailgrep_name) is not None, "%s -> %s" % (spl_name, trailgrep_name)


@pytest.mark.parametrize("sourcetype,expected", [
    ("aws:cloudtrail", "_type=aws:cloudtrail"),
    ("o365:management:activity", "_type=m365:audit"),
    ("kube:apiserver:audit", "_type=k8s:audit"),
    ("access_combined", "_type=apache:access"),
    ("linux:audit", "_type=linux:auditd"),
    ("suricata", "_type=suricata:eve"),
])
def test_well_known_source_types_are_renamed(sourcetype, expected):
    result = translated("sourcetype=%s" % sourcetype)
    assert result.query == expected


def test_result_as_a_dict():
    data = translated("index=web error | stats count by host").to_dict()
    assert data["source"] == "spl" and data["complete"] is True and data["rule"] is None
    assert data["query"] == "_index=web error\n| stats count() by host"
    assert data["unsupported"] == [] and data["warnings"] == []
    assert isinstance(data["notes"], list)

"""End to end from query text: parse, match, run the stages. Skipped when the parser module
is not there. The executor is not involved, so nothing here uses `let` or subqueries."""

import math

import pytest

pytest.importorskip("trailgrep.query.parser")

from trailgrep.query import compile_predicate, parse  # noqa: E402
from trailgrep.query.stages import run_stages  # noqa: E402

ALICE = {"arn": "arn:aws:iam::111122223333:user/alice", "userName": "alice", "type": "IAMUser"}
BOB = {"arn": "arn:aws:iam::111122223333:user/bob", "userName": "bob", "type": "IAMUser"}
ROOT = {"arn": "arn:aws:iam::111122223333:root", "type": "Root"}

# Newest first.
EVENTS = [
    {"_time": "2026-12-20T10:09:00.000Z", "_type": "aws:cloudtrail", "eventName": "CreateAccessKey",
     "sourceIPAddress": "198.51.100.7", "userAgent": "aws-cli/2.0.1 Python/3.11", "userIdentity": ALICE, "bytes": 100},
    {"_time": "2026-12-20T10:08:00.000Z", "_type": "aws:cloudtrail", "eventName": "CreateAccessKey",
     "sourceIPAddress": "203.0.113.9", "userAgent": "Boto3/1.34.0 Python/3.12", "userIdentity": ALICE, "bytes": 300},
    {"_time": "2026-12-20T10:07:00.000Z", "_type": "aws:cloudtrail", "eventName": "CreateLoginProfile",
     "sourceIPAddress": "198.51.100.7", "userAgent": "console.amazonaws.com", "userIdentity": BOB,
     "errorCode": "AccessDenied", "bytes": 50},
    {"_time": "2026-12-20T10:06:00.000Z", "_type": "aws:cloudtrail", "eventName": "ConsoleLogin",
     "sourceIPAddress": "10.1.2.3", "userAgent": "Mozilla/5.0", "userIdentity": ROOT,
     "responseElements": {"ConsoleLogin": "Success"}, "bytes": 250},
    {"_time": "2026-12-20T10:03:00.000Z", "_type": "aws:cloudtrail", "eventName": "CreateLoginProfile",
     "sourceIPAddress": "198.51.100.200", "userAgent": "aws-cli/2.0.1 Python/3.11", "userIdentity": ALICE, "bytes": 10},
    {"_time": "2026-12-20T10:01:00.000Z", "_type": "okta:system", "eventType": "user.session.start",
     "actor": {"alternateId": "alice@example.com"}, "client": {"ipAddress": "2001:db8::1"},
     "outcome": {"result": "FAILURE"}, "status": 500},
    {"_time": "2026-12-20T09:59:00.000Z", "_type": "okta:system", "eventType": "user.session.start",
     "actor": {"alternateId": "bob@example.com"}, "client": {"ipAddress": "198.51.100.9"},
     "outcome": {"result": "SUCCESS"}, "status": 200},
]
LOOKUPS = {
    "assets": [{"ip": "198.51.100.0/24", "owner": "dc-east"}, {"ip": "10.0.0.0/8", "owner": "internal"}],
    "users": [{"name": "alice", "email": "alice@example.com", "dept": "eng"},
              {"name": "bob", "email": "bob@example.com", "dept": "ops"}],
}


def query(text, events=EVENTS):
    parsed = parse(text)
    matches = compile_predicate(parsed.filter)
    return run_stages([event for event in events if matches(event)], parsed.stages, lookups=LOOKUPS, now=1797761400)


def hits(text, events=EVENTS):
    result = query(text, events)
    assert not result.is_table
    return len(result.events)


def rows(text):
    result = query(text)
    assert result.is_table, text
    return result.rows


USER_AGENT = [{"userAgent": "aws-cli/2.0.1 Python/3.11"}]


@pytest.mark.parametrize("text,expected", [
    ("userAgent:aws-cli", True),
    ('userAgent:"cli/2.0"', True),
    ("userAgent:AWS", True),
    ("userAgent:aws-cl", False),
    ("userAgent:aws-cl*", True),
    ("userAgent=aws-cli/2.0.1", False),
    ('userAgent="aws-cli/2.0.1 Python/3.11"', True),
    ("userAgent=aws-cli*", True),
])
def test_user_agent_example_table_from_text(text, expected):
    assert hits(text, USER_AGENT) == (1 if expected else 0)


@pytest.mark.parametrize("text,expected", [
    ("", 7), ("*", 7),
    ("alice", 4), ('"user/alice"', 3), ("arn:aws:iam::111122223333:root", 1), ("Success", 2), ("2026", 0),
    ('"Python/3.11"', 2), ("alice bob", 0), ("alice or bob", 6), ("alice not example", 3),
    ("eventName:create*", 4), ("eventName=Create*", 4), ("eventName=create*", 0), ("eventName:Create", 0),
    ('userAgent:"cli/2.0"', 2), ("userAgent:aws-cl", 0), ("userAgent:aws-cl*", 2),
    ("eventName:(CreateAccessKey, ConsoleLogin)", 3), ("eventName=(CreateAccessKey CreateLoginProfile)", 4),
    ("sourceIPAddress:198.51.100.0/24", 3), ("sourceIPAddress=198.51.100.0/24 or client.ipAddress:2001:db8::/32", 4),
    ("**.ipAddress:198.51.100.9", 1), ("*IPAddress:198.51.100.0/24", 3), ("**.arn:alice", 3), ("user*.type=Root", 1),
    ("status>=500", 1), ("status < 500", 1), ("status != 200", 6), ("bytes>100 bytes<=300", 2),
    ("not _type=aws:cloudtrail", 2), ("errorCode:*", 1), ("not errorCode:*", 6),
    ("_type=okta:system outcome.result=FAILURE", 1), ("outcome.result:failure", 1), ("outcome.result=failure", 0),
    ("_time>=2026-12-20T10:06:00Z", 4), ("_time<2026-12-20T10:00:00Z", 1), ("_time > 2026-12-20T10:08:59.999Z", 1),
    ("userIdentity.type=Root or userIdentity.userName=bob", 2),
    ("(userIdentity.type=Root or userIdentity.userName=bob) not errorCode:*", 1),
    ("NOT (eventName:* OR status:*)", 0), ("eventName:* AND userAgent:python", 3),
])
def test_filters_from_text(text, expected):
    assert hits(text) == expected


def test_the_spec_example_query():
    result = query(
        "_type=aws:cloudtrail eventName:(CreateAccessKey CreateLoginProfile) not errorCode:*\n"
        "| stats count() as n, dc(sourceIPAddress) as ips by userIdentity.arn\n"
        "| where n > 1\n| sort -n\n| head 20"
    )
    assert result.columns == ["userIdentity.arn", "n", "ips"]
    assert result.rows == [["arn:aws:iam::111122223333:user/alice", 3, 3]]
    assert result.meta["matched"] == 3 and result.events is None


def test_aggregating_stages_from_text():
    assert rows("_type=aws:cloudtrail | count") == [[5]]
    assert query("_type=aws:cloudtrail | count").columns == ["count"]
    result = query("_type=aws:cloudtrail | stats sum(bytes), avg(bytes), min(bytes), max(bytes), p50(bytes)")
    assert result.columns == ["sum_bytes", "avg_bytes", "min_bytes", "max_bytes", "p50_bytes"]
    assert result.rows == [[710, 142.0, 10, 300, 100]]
    assert rows("_type=aws:cloudtrail | stats count() by eventName | sort -count, eventName") == [
        ["CreateAccessKey", 2], ["CreateLoginProfile", 2], ["ConsoleLogin", 1]]
    result = query("* | timechart span=5m count() by _type")
    assert result.columns == ["_time", "_type", "count"]
    assert result.rows == [
        ["2026-12-20T09:55:00Z", "okta:system", 1], ["2026-12-20T10:00:00Z", "aws:cloudtrail", 1],
        ["2026-12-20T10:00:00Z", "okta:system", 1], ["2026-12-20T10:05:00Z", "aws:cloudtrail", 4]]
    assert rows("* | top 2 eventName") == [["CreateAccessKey", 2, 40.0], ["CreateLoginProfile", 2, 40.0]]
    assert rows("* | rare 1 eventName") == [["ConsoleLogin", 1, 20.0]]
    assert rows("* | groupbycount _type") == [["aws:cloudtrail", 5], ["okta:system", 2]]
    result = query("* | stats count(status >= 500) as errors, dc(_type, eventName) as kinds, values(_type) as types, "
                   "earliest() as first, latest() as last")
    assert result.rows == [[1, 3, ["aws:cloudtrail", "okta:system"], "2026-12-20T09:59:00Z", "2026-12-20T10:09:00Z"]]
    result = query("_type=aws:cloudtrail | stats stdev(bytes), var(bytes), mode(eventName), median(bytes)")
    assert result.columns == ["stdev_bytes", "var_bytes", "mode_eventName", "median_bytes"]
    assert result.rows[0][0] == pytest.approx(math.sqrt(16070.0)) and result.rows[0][1] == pytest.approx(16070.0)
    assert result.rows[0][2:] == ["CreateAccessKey", 100]
    assert rows("_type=aws:cloudtrail | stats sum(bytes / 10) as tenths, avg(len(eventName)) as width") == [[71, 15.6]]
    assert rows("* | eval bucket = time_bucket(_time, \"5m\") | stats count() by bucket") == [
        ["2026-12-20T09:55:00Z", 1], ["2026-12-20T10:00:00Z", 2], ["2026-12-20T10:05:00Z", 4]]


def test_row_stages_from_text():
    assert rows("_type=aws:cloudtrail | sort bytes | head 2 | fields eventName, bytes") == [
        ["CreateLoginProfile", 10], ["CreateLoginProfile", 50]]
    assert rows("_type=aws:cloudtrail | tail 1 | table eventName") == [["CreateLoginProfile"]]
    assert rows("* | where status >= 500 or bytes > 250 | fields _time") == [
        ["2026-12-20T10:08:00.000Z"], ["2026-12-20T10:01:00.000Z"]]
    assert rows("* | where errorCode:* | fields eventName") == [["CreateLoginProfile"]]
    assert rows("_type=aws:cloudtrail | where not userIdentity.userName:* | fields eventName") == [["ConsoleLogin"]]
    assert rows("* | where bytes>=250 and userAgent:(python mozilla) | fields bytes") == [[300], [250]]
    assert rows("* | dedup _type | fields _type") == [["aws:cloudtrail"], ["okta:system"]]
    assert rows("_type=aws:cloudtrail | rename userIdentity.userName as user | stats count() by user") == [
        ["alice", 3], ["bob", 1]]
    assert rows('* | rex userAgent "^(?<tool>[^/]+)/(?<version>[0-9.]+)" | stats count() by tool') == [
        ["Boto3", 1], ["Mozilla", 1], ["aws-cli", 2]]
    assert hits("* | fields - userIdentity, userAgent | where bytes > 0") == 5
    assert query("* | limit 3").events == EVENTS[:3]
    result = query("_type=aws:cloudtrail | eval kb = round(bytes / 1024, 2), who = coalesce(userIdentity.userName, \"root\") "
                   "| stats sum(kb) as kb by who")
    assert [row[0] for row in result.rows] == ["alice", "bob", "root"]
    assert [row[1] for row in result.rows] == [pytest.approx(0.4), pytest.approx(0.05), pytest.approx(0.24)]
    assert rows('_type=okta:system | eval domain = extract(actor.alternateId, /@(.+)$/), '
                'ok = if(outcome.result == "SUCCESS", 1, 0), v6 = cidrmatch("2001:db8::/32", client.ipAddress) '
                "| fields domain, ok, v6") == [["example.com", 0, True], ["example.com", 1, False]]
    assert rows('* | where in(eventName, "ConsoleLogin", "Nope") or case(status >= 500, true, false) | count') == [[2]]
    assert rows("* | eval age = now() - to_epoch(_time) | sort age | head 1 | fields age") == [[60]]
    assert rows('_type=okta:system | eval who = lower(regex.replace(actor.alternateId, "@.*", "")), '
                "n = math.abs(0 - status) | fields who, n") == [["alice", 500], ["bob", 200]]


def test_lookup_and_join_from_text():
    assert rows("* | lookup assets ip as sourceIPAddress output owner | stats count() by owner") == [
        ["dc-east", 3], ["internal", 1]]
    assert rows('_type=aws:cloudtrail | join type=inner lookuptable("users") on userIdentity.userName = name prefix emp '
                "| where emp.dept:eng | stats count() by emp.email") == [["alice@example.com", 3]]
    assert rows('* | join type=anti lookuptable("users") on userIdentity.userName = name | stats count()') == [[3]]
    result = query('_type=aws:cloudtrail | stats count() as n by userIdentity.userName '
                   '| join lookuptable("users") on userIdentity.userName = name | sort -n')
    assert result.columns == ["userIdentity.userName", "n", "email", "dept"]
    assert result.rows == [["alice", 3, "alice@example.com", "eng"], ["bob", 1, "bob@example.com", "ops"]]


def test_timestamps_from_text_compare_as_instants():
    # EVENTS write `_time` as `...:SS.000Z`; an event from the engine shows the same instant as `...:SSZ`.
    as_stored = [dict(event, _time=event["_time"].replace(".000Z", "Z")) for event in EVENTS]
    for events in (EVENTS, as_stored):
        for spelling in ("2026-12-20T10:09:00Z", "2026-12-20T10:09:00.000Z", "2026-12-20T15:39:00+05:30"):
            assert hits('_time="%s"' % spelling, events) == 1, spelling
            assert hits("_time=%s" % spelling, events) == 1, spelling
            assert hits('_time!="%s"' % spelling, events) == 6, spelling
            assert hits('_time in ("%s", "2026-12-20T09:59:00.0Z", "never")' % spelling, events) == 2, spelling
            assert hits('* | where _time = "%s"' % spelling, events) == 1, spelling
            assert hits('* | where _time != "%s"' % spelling, events) == 6, spelling
            assert hits('* | where in(_time, "%s", "2026-12-20T09:59:00.0Z")' % spelling, events) == 2, spelling
            assert hits('* | where _time >= "%s"' % spelling, events) == 1, spelling
            assert hits('* | where _time < "%s"' % spelling, events) == 6, spelling
            assert hits('_time>="%s"' % spelling, events) == 1 and hits('_time<"%s"' % spelling, events) == 6
        assert hits('_time="2026-12-20T10:09:00"', events) == 0             # no zone: text, and no event has it
        result = query("* | stats min(_time), max(_time), earliest(), latest() by _type", events)
        assert result.rows == [
            ["aws:cloudtrail", "2026-12-20T10:03:00Z", "2026-12-20T10:09:00Z", "2026-12-20T10:03:00Z", "2026-12-20T10:09:00Z"],
            ["okta:system", "2026-12-20T09:59:00Z", "2026-12-20T10:01:00Z", "2026-12-20T09:59:00Z", "2026-12-20T10:01:00Z"]]
        result = query('* | stats latest() as last by _type | where last = "2026-12-20T15:31:00.000+05:30"', events)
        assert result.rows == [["okta:system", "2026-12-20T10:01:00Z"]]
    mixed = [{"_time": "2026-12-20T10:00:05.51Z", "n": 1}, {"_time": "2026-12-20T10:00:05Z", "n": 2}]
    assert query("* | sort _time | fields n", mixed).rows == [[2], [1]]
    assert query("* | stats min(_time) as lo, max(_time) as hi", mixed).rows == [
        ["2026-12-20T10:00:05Z", "2026-12-20T10:00:05.51Z"]]
    assert query('* | where _time > "2026-12-20T10:00:05Z" | fields n', mixed).rows == [[1]]

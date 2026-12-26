"""`lookup` and `join`: kinds, prefixes, CIDR keys with longest-prefix match, table objects."""

import copy

import pytest

from trailgrep.query import QueryError, ast
from trailgrep.query.stages import run_stages

B, L, C, F = ast.Binary, ast.Lit, ast.Col, ast.Call

EVENTS = [
    {"_time": "2026-12-20T10:09:00.000Z", "user": "alice", "action": "login", "status": 200, "ip": "198.51.100.7"},
    {"_time": "2026-12-20T10:07:30.000Z", "user": "bob", "action": "login", "status": 500, "ip": "203.0.113.9"},
    {"_time": "2026-12-20T10:06:00.000Z", "user": "alice", "action": "upload", "status": 200, "ip": "198.51.100.7"},
    {"_time": "2026-12-20T10:04:59.999Z", "user": "carol", "action": "login", "status": 404, "ip": "10.1.2.3"},
    {"_time": "2026-12-20T10:02:00.000Z", "user": "alice", "action": "delete", "status": 200, "ip": "198.51.100.8"},
    {"_time": "2026-12-20T10:00:00.000Z", "user": "bob", "action": "upload", "status": "n/a", "ip": "2001:db8::1"},
    {"_time": "2026-12-20T09:58:00.000Z", "action": "login", "status": 200, "src": {"ip": ["192.0.2.200", "10.9.9.9"]}},
]
PRISTINE = copy.deepcopy(EVENTS)

ASSETS = [
    {"ip": "198.51.0.0/16", "owner": "corp", "env": "mixed"},
    {"ip": "198.51.100.0/24", "owner": "dc-east", "env": "prod"},
    {"ip": "198.51.100.7", "owner": "web-team", "env": "prod"},
    {"ip": "10.0.0.0/8", "owner": "internal", "env": "dev"},
    {"ip": "2001:db8::/32", "owner": "v6-lab", "env": "lab"},
    {"ip": "198.51.100.7", "owner": "duplicate", "env": "x"},
    {"ip": "198.51.100.0/24", "owner": "duplicate-net", "env": "x"},
    {"owner": "no key"},
    {"ip": None, "owner": "null key"},
]
USERS = [
    {"name": "alice", "email": "alice@example.com", "dept": "eng"},
    {"name": "bob", "email": "bob@example.com", "dept": "ops"},
    {"name": "alice", "email": "second@example.com", "dept": "dup"},
]
ADMINS = [{"user": "alice", "level": "root"}, {"user": "carol", "level": "ops", "action": "overridden"}]
CODES = [{"status": "200", "text": "OK"}, {"status": "404", "text": "Not Found"}, {"status": "n/a", "text": "Unknown"}]
LOOKUPS = {"assets": ASSETS, "users": USERS, "codes": CODES, "$admins": ADMINS, "$emp": USERS, "$nets": ASSETS, "$none": []}


def run(stages, events=None, lookups=LOOKUPS, **kwargs):
    return run_stages(EVENTS if events is None else events, list(stages), lookups=lookups, **kwargs)


def table(stages, events=None, lookups=LOOKUPS):
    result = run(stages, events, lookups)
    assert result.is_table
    return result.columns, result.rows


def column(result, name):
    return [event.get(name) for event in result.events]


# --------------------------------------------------------------------------- lookup


def test_lookup_is_a_left_join_with_longest_prefix_match():
    result = run([ast.Lookup("assets", "ip")])
    assert not result.is_table and len(result.events) == 7 and result.meta["matched"] == 7
    assert column(result, "owner") == [
        "web-team",  # the exact key wins over both networks
        None,  # 203.0.113.9 is in no network
        "web-team",
        "internal",  # 10.1.2.3 in 10.0.0.0/8
        "dc-east",  # 198.51.100.8: the /24 is more specific than the /16
        "v6-lab",  # IPv6
        None,  # no ip at all
    ]
    assert column(result, "env") == ["prod", None, "prod", "dev", "prod", "lab", None]
    assert "ip" in result.events[0] and result.events[0]["ip"] == "198.51.100.7"  # the key column is not added
    assert result.events[1] is EVENTS[1] and result.events[6] is EVENTS[6]  # unmatched events are untouched
    assert result.events[0] is not EVENTS[0] and EVENTS == PRISTINE
    wide = run([ast.Lookup("assets", "ip")], events=[{"ip": "198.51.7.7"}, {"ip": "198.52.0.1"}, {"ip": "198.51.100.07"}])
    assert column(wide, "owner") == ["corp", None, None]  # /16 only; outside; not a valid address


def test_lookup_column_and_output():
    result = run([ast.Lookup("users", "name", "user", ("email",))])
    assert column(result, "email") == ["alice@example.com", "bob@example.com", "alice@example.com", None,
                                       "alice@example.com", "bob@example.com", None]  # first matching row wins
    assert all("dept" not in event and "name" not in event for event in result.events)
    both = run([ast.Lookup("users", "name", "user", ("dept", "email", "nope"))])
    assert both.events[0]["dept"] == "eng" and both.events[0]["nope"] is None and "nope" not in both.events[3]
    everything = run([ast.Lookup("users", "name", "user")])
    assert everything.events[1]["email"] == "bob@example.com" and everything.events[1]["dept"] == "ops"
    assert "name" not in everything.events[1]
    nested = run([ast.Lookup("assets", "ip", "src.ip", ("owner",))])
    assert column(nested, "owner") == [None] * 6 + [None]  # 192.0.2.200, the first leaf, is in no network
    first_leaf = run([ast.Lookup("assets", "ip", "src.ip", ("owner",))], events=[{"src": {"ip": ["10.9.9.9", "198.51.100.7"]}}])
    assert column(first_leaf, "owner") == ["internal"]  # a multi-valued column joins on its first leaf
    codes = run([ast.Lookup("codes", "status")])
    assert column(codes, "text") == ["OK", None, "OK", "Not Found", "OK", "Unknown", "OK"]  # keys compare as strings
    replaced = run([ast.Lookup("codes", "status", None, ("text",)), ast.Eval("text", F("upper", (C("text"),)))])
    assert column(replaced, "text")[:2] == ["OK", None]
    dotted = run([ast.Lookup("geo", "ip")], lookups={"geo": [{"ip": "198.51.100.7", "geo.country": "DE", "geo.city": "Berlin"}]})
    assert dotted.events[0]["geo"] == {"country": "DE", "city": "Berlin"}  # a dotted column sets a nested path


def test_lookup_on_a_table():
    columns, rows = table([ast.Fields(("user", "ip")), ast.Lookup("assets", "ip")])
    assert columns == ["user", "ip", "owner", "env"]
    assert rows[0] == ["alice", "198.51.100.7", "web-team", "prod"] and rows[1] == ["bob", "203.0.113.9", None, None]
    assert rows[4] == ["alice", "198.51.100.8", "dc-east", "prod"] and rows[6] == [None, None, None, None]
    columns, rows = table([ast.Stats((ast.Agg("count", None, None, "count"),), ("user",)), ast.Lookup("users", "name", "user", ("dept",))])
    assert columns == ["user", "count", "dept"] and rows == [["alice", 3, "eng"], ["bob", 2, "ops"], ["carol", 1, None]]
    # an existing column of the same name is replaced on a match and kept otherwise
    columns, rows = table([ast.Fields(("user", "action")), ast.Lookup("$admins", "user"), ast.Head(4)])
    assert columns == ["user", "action", "level"]
    assert rows == [["alice", "login", "root"], ["bob", "login", None], ["alice", "upload", "root"], ["carol", "overridden", "ops"]]
    assert table([ast.Fields(("user",)), ast.Lookup("$none", "user"), ast.Head(1)]) == (["user"], [["alice"]])
    assert table([ast.Fields(("user",)), ast.Lookup("$none", "user", None, ("x", "y")), ast.Head(1)]) == (
        ["user", "x", "y"], [["alice", None, None]])


# --------------------------------------------------------------------------- join


def test_join_left_inner_anti():
    left = run([ast.Join("left", ast.TableVar("admins"), "user", "user")])
    assert len(left.events) == 7 and column(left, "level") == ["root", None, "root", "ops", "root", None, None]
    assert column(left, "action") == ["login", "login", "upload", "overridden", "delete", "upload", "login"]  # replaced
    assert left.events[1] is EVENTS[1]
    inner = run([ast.Join("inner", ast.TableVar("admins"), "user", "user")])
    assert column(inner, "user") == ["alice", "alice", "carol", "alice"] and column(inner, "level") == ["root", "root", "ops", "root"]
    anti = run([ast.Join("anti", ast.TableVar("admins"), "user", "user")])
    assert column(anti, "user") == ["bob", "bob", None]  # a missing key never matches
    assert all("level" not in event for event in anti.events) and anti.events[0] is EVENTS[1]  # adds nothing
    assert EVENTS == PRISTINE
    for kind, expected in (("left", 7), ("inner", 0), ("anti", 7)):
        assert len(run([ast.Join(kind, ast.TableVar("none"), "user", "user")]).events) == expected
        assert len(run([ast.Join(kind, ast.TableVar("admins"), "nope", "user")]).events) == expected
    assert run([ast.Join("inner", ast.TableVar("admins"), "user", "user")]).meta["matched"] == 7


def test_join_prefix_and_key_columns():
    result = run([ast.Join("left", ast.TableVar("emp"), "user", "name", "emp")])
    assert result.events[0]["emp"] == {"email": "alice@example.com", "dept": "eng"}  # the key column is not added
    assert result.events[1]["emp"] == {"email": "bob@example.com", "dept": "ops"} and "emp" not in result.events[3]
    assert "email" not in result.events[0] and "name" not in result.events[0]
    # `where emp.email:*` and `where not emp.email:*` on the joined events
    has = run([ast.Join("left", ast.TableVar("emp"), "user", "name", "emp"), ast.Where(ast.Match(ast.Exists("emp.email")))])
    assert column(has, "user") == ["alice", "bob", "alice", "alice", "bob"]
    lacks = run([ast.Join("left", ast.TableVar("emp"), "user", "name", "emp"), ast.Where(ast.Match(ast.Not(ast.Exists("emp.email"))))])
    assert column(lacks, "user") == ["carol", None]
    ops = run([ast.Join("inner", ast.TableVar("emp"), "user", "name", "emp"), ast.Where(B("==", C("emp.dept"), L("ops")))])
    assert column(ops, "action") == ["login", "upload"]
    plain = run([ast.Join("inner", ast.LookupTable("users"), "user", "name")])
    assert plain.events[0]["email"] == "alice@example.com" and plain.events[0]["dept"] == "eng" and "name" not in plain.events[0]
    named = run([ast.Join("inner", ast.LookupTable("users", "email"), "user", "name", "u")])
    assert named.events[0]["u"] == {"email": "alice@example.com", "dept": "eng"}  # the set column plays no part in a join
    defaulted = run([ast.Join("inner", ast.TableVar("admins"), "user", None)])  # right defaults to left
    assert len(defaulted.events) == 4
    # keys compare as strings: the number 200 joins the text "200"
    codes = run([ast.Join("inner", ast.LookupTable("codes"), "status", "status", "http")])
    assert [(e["status"], e["http"]["text"]) for e in codes.events] == [
        (200, "OK"), (200, "OK"), (404, "Not Found"), (200, "OK"), ("n/a", "Unknown"), (200, "OK")]


def test_join_cidr_keys_longest_prefix_first():
    result = run([ast.Join("left", ast.TableVar("nets"), "ip", "ip", "net")])
    owners = [event.get("net", {}).get("owner") for event in result.events]
    assert owners == ["web-team", None, "web-team", "internal", "dc-east", "v6-lab", None]
    anti = run([ast.Join("anti", ast.TableVar("nets"), "ip", "ip")])
    assert column(anti, "ip") == ["203.0.113.9", None]
    inner = run([ast.Join("inner", ast.TableVar("nets"), "ip", "ip"), ast.Stats((ast.Agg("count", None, None, "count"),), ("owner",))])
    assert inner.rows == [["dc-east", 1], ["internal", 1], ["v6-lab", 1], ["web-team", 2]]
    nets = [{"cidr": "0.0.0.0/0", "zone": "any"}, {"cidr": "10.0.0.0/8", "zone": "ten"}, {"cidr": "10.1.0.0/16", "zone": "ten-one"},
            {"cidr": "10.1.2.0/24", "zone": "ten-one-two"}, {"cidr": "10.1.2.3/32", "zone": "host"}, {"cidr": "::/0", "zone": "any6"},
            {"cidr": "10.1.2.99/24", "zone": "same network, later row"}]
    probes = [{"a": "10.1.2.3"}, {"a": "10.1.2.4"}, {"a": "10.1.9.9"}, {"a": "10.200.0.1"}, {"a": "8.8.8.8"},
              {"a": "2001:db8::5"}, {"a": "10.1.2.0/24"}, {"a": "nonsense"}, {"a": 167838211}]
    zones = run([ast.Join("left", ast.TableVar("z"), "a", "cidr")], events=probes, lookups={"$z": nets})
    assert column(zones, "zone") == ["host", "ten-one-two", "ten-one", "ten", "any", "any6",
                                     "ten-one-two",  # equal as a string
                                     None, None]  # text that is no address; a number is not an address


def test_join_on_a_table():
    by_user = ast.Stats((ast.Agg("count", None, None, "count"),), ("user",))
    columns, rows = table([by_user, ast.Join("left", ast.TableVar("emp"), "user", "name", "emp")])
    assert columns == ["user", "count", "emp.email", "emp.dept"]
    assert rows == [["alice", 3, "alice@example.com", "eng"], ["bob", 2, "bob@example.com", "ops"], ["carol", 1, None, None]]
    columns, rows = table([by_user, ast.Join("inner", ast.TableVar("admins"), "user", "user")])
    assert columns == ["user", "count", "level", "action"]
    assert rows == [["alice", 3, "root", None], ["carol", 1, "ops", "overridden"]]
    columns, rows = table([by_user, ast.Join("anti", ast.TableVar("admins"), "user", "user")])
    assert columns == ["user", "count"] and rows == [["bob", 2]]
    # a row with dotted keys reads as nested, so filter terms work on joined rows
    columns, rows = table([by_user, ast.Join("left", ast.TableVar("emp"), "user", "name", "emp"),
                           ast.Where(ast.Match(ast.Not(ast.Exists("emp.email")))), ast.Fields(("user",))])
    assert rows == [["carol"]]
    columns, rows = table([by_user, ast.Join("left", ast.TableVar("emp"), "user", "name", "emp"),
                           ast.Where(ast.Match(ast.Term("emp.email", ":", ast.Value("example.com")))),
                           ast.Eval("domain", F("extract", (C("emp.email"), L("@(.*)$")))), ast.Fields(("user", "domain"))])
    assert rows == [["alice", "example.com"], ["bob", "example.com"]]
    columns, rows = table([ast.Fields(("ip",)), ast.Join("inner", ast.LookupTable("assets"), "ip", "ip"), ast.Dedup(("owner",))])
    assert columns == ["ip", "owner", "env"] and [row[1] for row in rows] == ["web-team", "internal", "dc-east", "v6-lab"]


def test_join_and_lookup_errors():
    bad = [
        ast.Lookup("missing", "k"),
        ast.Join("left", ast.TableVar("missing"), "user", "user"),
        ast.Join("left", ast.LookupTable("admins"), "user", "user"),  # a `let` table lives under "$admins"
        ast.Join("left", ast.TableVar("users"), "user", "name"),  # and an uploaded one does not
        ast.Join("outer", ast.TableVar("admins"), "user", "user"),
        ast.Join("left", ast.Subquery(ast.Query(ast.MatchAll())), "user", "user"),
        ast.Join("left", "admins", "user", "user"),
    ]
    for stage in bad:
        with pytest.raises(QueryError):
            run([stage])
        with pytest.raises(QueryError):
            run([stage], events=[])
    with pytest.raises(QueryError):
        run_stages(EVENTS, [ast.Lookup("t", "k")])  # no lookups at all
    for broken in ({"t": "not rows"}, {"t": {"k": "v"}}, {"t": [["k", "v"]]}, {"t": None}):
        with pytest.raises(QueryError):
            run([ast.Lookup("t", "k")], lookups=broken)
    assert len(run([ast.Lookup("t", "k")], lookups={"t": ({"k": "x"},)}).events) == 7  # any iterable of rows will do


# --------------------------------------------------------------------------- table objects


class GeoTable:
    """A stand-in for a table too big to hold as a list: it answers lookups itself."""

    def __init__(self, rows, key=None):
        self._rows = rows
        if key is not None:
            self.key = key
        self.lookups = []
        self.scans = 0

    def lookup(self, key):
        self.lookups.append(key)
        for row in self._rows:
            if row.get("ip") == key or (key.startswith("198.51.100.") and row.get("ip") == "198.51.100.0/24"):
                return row
        return None

    def rows(self):
        self.scans += 1
        return iter(self._rows)


GEO_ROWS = [{"ip": "198.51.100.0/24", "country": "DE", "asn": "64500"}, {"ip": "203.0.113.9", "country": "FR", "asn": "64501"}]


def test_table_object_lookup_is_used_on_its_key_column():
    geo = GeoTable(GEO_ROWS, key="ip")
    result = run([ast.Lookup("geo", "ip")], lookups={"geo": geo})
    assert column(result, "country") == ["DE", "FR", "DE", None, "DE", None, None]
    assert column(result, "asn") == ["64500", "64501", "64500", None, "64500", None, None]
    assert geo.scans == 0  # no index was built here
    assert geo.lookups == ["198.51.100.7", "203.0.113.9", "198.51.100.7", "10.1.2.3", "198.51.100.8", "2001:db8::1"]
    geo = GeoTable(GEO_ROWS, key="ip")
    joined = run([ast.Join("inner", ast.TableVar("geo"), "ip", "ip", "geo")], lookups={"$geo": geo})
    assert [event["geo"] for event in joined.events] == [{"country": "DE", "asn": "64500"}, {"country": "FR", "asn": "64501"},
                                                         {"country": "DE", "asn": "64500"}, {"country": "DE", "asn": "64500"}]
    assert geo.scans == 0 and len(geo.lookups) == 6
    geo = GeoTable(GEO_ROWS, key="ip")
    anti = run([ast.Join("anti", ast.LookupTable("geo"), "ip", "ip")], lookups={"geo": geo})
    assert column(anti, "ip") == ["10.1.2.3", "2001:db8::1", None] and geo.scans == 0
    # the key is passed as a string
    geo = GeoTable(GEO_ROWS, key="ip")
    run([ast.Lookup("geo", "ip", "status")], lookups={"geo": geo})
    assert geo.lookups == ["200", "500", "200", "404", "200", "n/a", "200"]


def test_table_object_on_another_column_is_indexed_from_rows():
    geo = GeoTable(GEO_ROWS, key="ip")
    result = run([ast.Lookup("geo", "country", "cc", ("asn",))], events=[{"cc": "FR"}, {"cc": "DE"}, {"cc": "ES"}], lookups={"geo": geo})
    assert column(result, "asn") == ["64501", "64500", None]
    assert geo.lookups == [] and geo.scans == 1  # one pass over rows(), not one per event
    geo = GeoTable(GEO_ROWS, key="ip")
    joined = run([ast.Join("left", ast.TableVar("geo"), "asn", "asn", "g")], events=[{"asn": 64500}, {"asn": "1"}], lookups={"$geo": geo})
    assert joined.events[0]["g"] == {"ip": "198.51.100.0/24", "country": "DE"} and "g" not in joined.events[1]
    assert geo.lookups == [] and geo.scans == 1


def test_table_object_without_a_declared_key_or_without_lookup():
    undeclared = GeoTable(GEO_ROWS)  # names no key column: its lookup is trusted for any column
    result = run([ast.Lookup("geo", "ip")], lookups={"geo": undeclared})
    assert column(result, "country")[:2] == ["DE", "FR"] and undeclared.scans == 0 and len(undeclared.lookups) == 6

    class RowsOnly:
        def __init__(self):
            self.scans = 0

        def rows(self):
            self.scans += 1
            return (row for row in GEO_ROWS)

    rows_only = RowsOnly()
    result = run([ast.Lookup("geo", "ip")], lookups={"geo": rows_only})
    assert column(result, "country") == ["DE", "FR", "DE", None, "DE", None, None] and rows_only.scans == 1  # CIDR index built here

    class KeyColumn(GeoTable):
        key_column = "ip"

    other = KeyColumn(GEO_ROWS)
    run([ast.Lookup("geo", "ip")], lookups={"geo": other})
    assert other.scans == 0 and len(other.lookups) == 6
    run([ast.Lookup("geo", "country", "ip")], lookups={"geo": other})
    assert other.scans == 1 and len(other.lookups) == 6


def test_table_object_on_a_table_discovers_columns_from_matches():
    geo = GeoTable(GEO_ROWS, key="ip")
    columns, rows = table([ast.Fields(("user", "ip")), ast.Lookup("geo", "ip"), ast.Head(2)], lookups={"geo": geo})
    assert columns == ["user", "ip", "country", "asn"]
    assert rows == [["alice", "198.51.100.7", "DE", "64500"], ["bob", "203.0.113.9", "FR", "64501"]]
    geo = GeoTable(GEO_ROWS, key="ip")
    columns, rows = table([ast.Fields(("ip",)), ast.Lookup("geo", "ip", None, ("country",)), ast.Tail(2)], lookups={"geo": geo})
    assert columns == ["ip", "country"] and rows == [["2001:db8::1", None], [None, None]]
    geo = GeoTable(GEO_ROWS, key="ip")
    columns, rows = table([ast.Fields(("ip",)), ast.Join("left", ast.TableVar("geo"), "ip", "ip", "geo"), ast.Head(1)], lookups={"$geo": geo})
    assert columns == ["ip", "geo.country", "geo.asn"] and rows == [["198.51.100.7", "DE", "64500"]]
    nothing = GeoTable([], key="ip")
    assert table([ast.Fields(("ip",)), ast.Lookup("geo", "ip"), ast.Head(1)], lookups={"geo": nothing}) == (["ip"], [["198.51.100.7"]])

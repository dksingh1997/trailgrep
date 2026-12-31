"""How fast each step type is, and what a GeoIP lookup costs per event.

The numbers in docs/site/transform/performance.md come from this file:

    TRAILGREP_BENCH_OUT=/tmp/bench.json /usr/bin/python3 -m pytest tests/enrich/test_enrich_bench.py -s

The assertions are loose floors, there to catch a step that became many times slower,
not to hold a machine to a number.
"""

import copy
import json
import os
import platform
import time

import pytest

from enrich_mmdb_writer import build
from trailgrep.enrich.tables import LookupTableStore
from trailgrep.ingest.transforms import compile_steps

pytest.importorskip("trailgrep.query.parser")
pytest.importorskip("trailgrep.query.expr")

METADATA = {"rule_id": "r1", "rule": "Bench", "index": "main", "key": "logs/a.json.gz"}
MIN_SECONDS = 0.12
BATCH = 500
FLOOR_EVENTS_PER_SECOND = 1000
HMAC_KEY = "0123456789abcdef0123456789abcdef"

ACCESS_LINE = ('198.51.100.7 - alice [20/Dec/2026:10:00:00 +0000] "GET /app/reports/q4.pdf?x=1 '
               'HTTP/1.1" 200 5124 "https://example.com/start" "Mozilla/5.0 (X11; Linux x86_64)"')
EVENT = {
    "_time": "2026-12-20T10:00:00.000Z",
    "eventTime": "2026-12-20T10:00:00Z",
    "eventName": "ConsoleLogin",
    "eventSource": "signin.example.com",
    "awsRegion": "us-east-1",
    "recipientAccountId": "111122223333",
    "sourceIPAddress": "198.51.100.7",
    "userAgent": "Mozilla/5.0 (X11; Linux x86_64)",
    "userIdentity": {"type": "IAMUser", "userName": "Alice", "arn":
                     "arn:aws:iam::111122223333:user/Alice", "accountId": "111122223333"},
    "responseElements": {"ConsoleLogin": "Success"},
    "additionalEventData": {"MFAUsed": "Yes", "MobileVersion": "No"},
    "status": "200",
    "bytes": "5124",
    "url": "https://app.example.com:8443/app/reports/q4.pdf?x=1&y=two#top",
    "email": "alice@example.com",
    "message": ACCESS_LINE,
    "kv": 'user=alice action=login src=198.51.100.7 status=200 note="two words" dur=0.25',
    "csv": '2026-12-20T10:00:00Z,alice,login,"said hi, left",200',
    "syslog": "<38>Dec 20 10:00:00 web-1 sshd[4242]: Accepted publickey for alice from "
              "198.51.100.7 port 51234 ssh2",
    "cef": "CEF:0|Example Vendor|Edge Firewall|2.1|100|Connection blocked|7|src=198.51.100.7 "
           "dst=203.0.113.9 spt=51234 dpt=443 act=blocked msg=Blocked by rule 12",
    "leef": "LEEF:1.0|Example Vendor|Proxy|4.2|blocked|src=198.51.100.7\tdst=203.0.113.9\t"
            "usrName=alice\tsev=5",
    "xml": "<Event><System><EventID>4624</EventID><Computer>host-1</Computer></System>"
           "<EventData><Data Name='TargetUserName'>alice</Data><Data Name='LogonType'>3</Data>"
           "<Data Name='IpAddress'>198.51.100.7</Data></EventData></Event>",
    "json": '{"a": {"b": [1, 2, 3]}, "c": "text", "d": {"e": {"f": true}}}',
    "Records": [{"n": 1}, {"n": 2}, {"n": 3}],
}


def measure(step, events_for_batch):
    """Events per second of one compiled step, measured for at least MIN_SECONDS."""
    for event in events_for_batch()[:20]:
        step(event, METADATA)                       # warm caches before the clock starts
    done = 0
    spent = 0.0
    while spent < MIN_SECONDS:
        events = events_for_batch()
        started = time.perf_counter()
        for event in events:
            step(event, METADATA)
        spent += time.perf_counter() - started
        done += len(events)
    return done / spent


def floor_rate(step, events_for_batch, tries=5):
    """The rate of a step that is held against the floor: measured again while it is
    below, the best of `tries`. One measurement lasts an eighth of a second, and a
    machine that does other work for that long says nothing about the step."""
    best = 0.0
    for _ in range(tries):
        best = max(best, measure(step, events_for_batch))
        if best > FLOOR_EVENTS_PER_SECOND:
            break
    return best


def fresh_events():
    return [copy.deepcopy(EVENT) for _ in range(BATCH)]


@pytest.fixture(scope="module")
def store(tmp_path_factory):
    store = LookupTableStore(tmp_path_factory.mktemp("bench") / "tables")
    users = ["user,team,manager"] + ["user%d,team%d,boss%d" % (n, n % 50, n % 7)
                                     for n in range(50000)] + ["alice,payments,dana"]
    store.put("users", "\n".join(users).encode())
    nets = ["network,owner"] + ["2001:db8:%x:%x::/64,owner%d" % (n >> 16, n & 0xFFFF, n)
                                for n in range(20000)] + ["198.51.100.0/24,office"]
    store.put("assets", "\n".join(nets).encode(), key_type="cidr")
    intel = ["indicator,type,source,first_seen,last_seen,confidence,tags"]
    intel += ["2001:db8:ffff:%x::%x,ip,Bench,,,80,c2" % (n >> 16, n & 0xFFFF) for n in range(50000)]
    intel += ["host%d.example.net,domain,Bench,,,60,phish" % (n,) for n in range(50000)]
    intel += ["198.51.100.7,ip,Bench,,,90,c2"]
    store.put("intel", "\n".join(intel).encode(), key_type="cidr")
    record = {"country": {"iso_code": "NL", "names": {"en": "Netherlands"}},
              "continent": {"code": "EU", "names": {"en": "Europe"}},
              "city": {"names": {"en": "Amsterdam"}},
              "location": {"latitude": 52.37, "longitude": 4.89, "time_zone": "Europe/Amsterdam"},
              "subdivisions": [{"iso_code": "NH", "names": {"en": "North Holland"}}]}
    networks = {}
    for n in range(256):
        networks["198.51.100.%d/32" % (n,)] = dict(record, postal={"code": "%04d" % (n,)})
        networks["203.0.113.%d/32" % (n,)] = dict(record, postal={"code": "%04d" % (n + 256,)})
    for n in range(8000):
        networks["2001:db8:%x:%x::/64" % (n >> 8, n & 0xFF)] = dict(
            record, postal={"code": "%04d" % (n % 10000,)})
    store.put("geo", build(networks, record_size=28))
    return store


STEPS = [
    ("add_field", {"type": "add_field", "field": "env", "value": "prod"}),
    ("add_metadata", {"type": "add_metadata"}),
    ("rename", {"type": "rename", "fields": {"sourceIPAddress": "source.ip",
                                             "userIdentity.userName": "user.name"}}),
    ("drop_fields", {"type": "drop_fields", "fields": ["userAgent", "additionalEventData"]}),
    ("extract_timestamp", {"type": "extract_timestamp", "fields": ["eventTime"]}),
    ("parse_json_fields", {"type": "parse_json_fields", "fields": ["json"]}),
    ("unroll_array", {"type": "unroll_array", "field": "Records"}),
    ("set", {"type": "set", "field": "user", "expression": "lower(userIdentity.userName)"}),
    ("filter", {"type": "filter", "expression": 'eventName == "ConsoleLogin" and status < 500'}),
    ("drop", {"type": "drop", "expression": 'awsRegion == "eu-west-9"'}),
    ("when (on add_field)", {"type": "add_field", "field": "env", "value": "prod",
                             "when": 'awsRegion == "us-east-1"'}),
    ("convert", {"type": "convert", "fields": {"status": "int", "bytes": "int"}}),
    ("lowercase", {"type": "lowercase", "fields": ["userIdentity.userName", "eventName"]}),
    ("coalesce", {"type": "coalesce", "fields": ["actor.email", "userIdentity.userName"],
                  "target": "who"}),
    ("flatten", {"type": "flatten"}),
    ("truncate", {"type": "truncate", "fields": ["message", "userAgent"], "max_chars": 64}),
    ("sample", {"type": "sample", "rate": 0.5, "key": "userIdentity.userName"}),
    ("dedupe", {"type": "dedupe", "fields": ["eventName", "sourceIPAddress"],
                "window_seconds": 60}),
    ("redact (field, mask)", {"type": "redact", "fields": ["email", "userIdentity.arn"]}),
    ("redact (field, hmac)", {"type": "redact", "fields": ["email", "sourceIPAddress"],
                              "mode": "hmac", "key": HMAC_KEY}),
    ("redact (2 built-in patterns, 1 field)", {"type": "redact", "fields": ["message"],
                                                "patterns": ["email", "ipv4"]}),
    ("redact (8 built-in patterns, whole event)", {"type": "redact", "patterns": [
        "email", "ipv4", "credit_card", "us_ssn", "aws_access_key", "jwt", "bearer_token",
        "password"]}),
    ("hash", {"type": "hash", "fields": ["email"]}),
    ("parse_kv", {"type": "parse_kv", "field": "kv", "target": "p"}),
    ("parse_regex", {"type": "parse_regex", "field": "syslog", "target": "p",
                     "pattern": r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)"}),
    ("parse_grok (combined access log)", {"type": "parse_grok", "field": "message",
                                          "target": "p", "pattern": "%{COMBINEDAPACHELOG}"}),
    ("parse_csv", {"type": "parse_csv", "field": "csv", "target": "p",
                   "columns": ["time", "user", "action", "detail", "status"]}),
    ("parse_syslog", {"type": "parse_syslog", "field": "syslog", "target": "p"}),
    ("parse_cef", {"type": "parse_cef", "field": "cef", "target": "p"}),
    ("parse_leef", {"type": "parse_leef", "field": "leef", "target": "p"}),
    ("parse_url", {"type": "parse_url", "field": "url", "target": "p"}),
    ("parse_xml", {"type": "parse_xml", "field": "xml", "target": "p"}),
    ("lookup (exact, 50,000 rows)", {"type": "lookup", "table": "users",
                                     "field": "userIdentity.userName", "match": "ci",
                                     "target": "dir"}),
    ("lookup (cidr, 20,000 networks)", {"type": "lookup", "table": "assets",
                                        "field": "sourceIPAddress", "target": "asset"}),
    ("geoip (same address, cached)", {"type": "geoip", "table": "geo",
                                      "field": "sourceIPAddress", "target": "source"}),
    ("geoip (cache off)", {"type": "geoip", "table": "geo", "field": "sourceIPAddress",
                           "target": "source", "cache_size": 0}),
    ("threat_intel (2 fields, 100,000 indicators)", {
        "type": "threat_intel", "table": "intel", "fields": ["sourceIPAddress", "eventSource"]}),
    ("script (5 statements)", {"type": "script", "source": '''
        user = lower(userIdentity.userName)
        if status >= 500 { severity = "high" } else { severity = "low" }
        rename sourceIPAddress to source.ip
        del userAgent
        drop if eventName == "Noise"
    '''}),
]

RESULTS = {}


@pytest.mark.parametrize("label,spec", STEPS, ids=[label for label, _ in STEPS])
def test_step_speed(label, spec, store):
    step = compile_steps([spec], tables=store)[0]
    rate = floor_rate(step, fresh_events)
    RESULTS[label] = rate
    assert rate > FLOOR_EVENTS_PER_SECOND, "%s: %.0f events/s" % (label, rate)


def test_baseline_cost_of_copying_an_event():
    """What it costs to hand a step a fresh event; nothing a step does is in this number."""
    started = time.perf_counter()
    count = 0
    while time.perf_counter() - started < MIN_SECONDS:
        fresh_events()
        count += BATCH
    RESULTS["(copy the test event)"] = count / (time.perf_counter() - started)


def test_geoip_cost_per_event(store):
    cached = compile_steps([{"type": "geoip", "table": "geo", "field": "ip", "target": "w"}],
                           tables=store)[0]
    uncached = compile_steps([{"type": "geoip", "table": "geo", "field": "ip", "target": "w",
                               "cache_size": 0}], tables=store)[0]
    v4 = ["198.51.100.%d" % (n % 256,) for n in range(BATCH)]
    v6 = ["2001:db8:%x:%x::%x" % ((n * 7) % 31, n % 256, n + 1) for n in range(BATCH)]
    private = ["10.%d.%d.1" % (n % 256, n % 200) for n in range(BATCH)]
    missing = ["192.0.2.%d" % (n % 256,) for n in range(BATCH)]

    def events(addresses):
        return lambda: [{"ip": address, "other": 1} for address in addresses]

    cases = [
        ("cache hit (one address repeated)", cached, events(["198.51.100.7"] * BATCH)),
        ("cache hit (256 addresses in turn)", cached, events(v4)),
        ("IPv4 lookup in the database, cache off", uncached, events(v4)),
        ("IPv6 lookup in the database, cache off", uncached, events(v6)),
        ("address not in the database, cache off", uncached, events(missing)),
        ("private address (skipped), cache off", uncached, events(private)),
        ("no address in the event", cached, lambda: [{"other": 1} for _ in range(BATCH)]),
    ]
    for label, step, make in cases:
        rate = floor_rate(step, make)
        RESULTS["geoip: " + label] = rate
        assert rate > FLOOR_EVENTS_PER_SECOND, "%s: %.0f events/s" % (label, rate)
    # The cache must be worth having: a hit costs less than a walk through the database.
    # Both are measured again one after the other and the best of three is compared: two
    # rates taken at different moments on a busy machine say more about the machine than
    # about the code.
    hit = max(measure(cached, events(v4)) for _ in range(3))
    walk = max(measure(uncached, events(v4)) for _ in range(3))
    assert hit > walk
    info = cached.geoip.cache_info()
    assert info["hits"] > info["misses"] and info["size"] <= 257
    # Every looked-up event really was enriched.
    out = uncached({"ip": "2001:db8:1e:ff::1"}, METADATA)
    assert out["w"]["geo"]["city_name"] == "Amsterdam"
    assert uncached({"ip": "198.51.100.200"}, METADATA)["w"]["geo"]["postal_code"] == "0200"


#: Text written to make a pattern slow: `(label, step, text)`. Each is one event.
HOSTILE = [
    ("parse_grok %{NOTSPACE:x} end, 8,192 dashes",
     {"type": "parse_grok", "field": "m", "pattern": "%{NOTSPACE:x} end"}, "-" * 8192),
    ("parse_grok %{URIPATHPARAM:x} end, 8,192 slashes",
     {"type": "parse_grok", "field": "m", "pattern": "%{URIPATHPARAM:x} end"}, "/" * 8192),
    ("parse_grok ^%{NOTSPACE:x} end, 8,192 dashes",
     {"type": "parse_grok", "field": "m", "pattern": "^%{NOTSPACE:x} end"}, "-" * 8192),
    ("parse_grok %{COMBINEDAPACHELOG}, 8,192 characters of a.a.a.",
     {"type": "parse_grok", "field": "m", "pattern": "%{COMBINEDAPACHELOG}"}, "a." * 4096),
    ("parse_regex (?P<w>\\w+) end, 8,192 letters",
     {"type": "parse_regex", "field": "m", "pattern": r"(?P<w>\w+) end"}, "a" * 8192),
    ("parse_grok %{NOTSPACE:x} end, 1,000,000 dashes (over max_chars)",
     {"type": "parse_grok", "field": "m", "pattern": "%{NOTSPACE:x} end"}, "-" * 1000000),
    ("redact 8 built-in patterns, 100,000 characters of a@a.",
     {"type": "redact", "patterns": ["email", "ipv4", "credit_card", "us_ssn", "aws_access_key",
                                     "jwt", "bearer_token", "password"]}, "a@a." * 25000),
    ("redact 8 built-in patterns, 100,000 digits and spaces",
     {"type": "redact", "patterns": ["email", "ipv4", "credit_card", "us_ssn", "aws_access_key",
                                     "jwt", "bearer_token", "password"]}, "1 " * 50000),
]


@pytest.mark.parametrize("label,spec,text", HOSTILE, ids=[label for label, _, _ in HOSTILE])
def test_cost_of_one_event_written_to_be_slow(label, spec, text):
    """The worst a single event can cost. Reported as events per second like the rest,
    so the time for one such event is the last column of the report."""
    step = compile_steps([spec])[0]
    step({"m": text[:64]}, METADATA)
    runs = 0
    started = time.perf_counter()
    while runs < 3 or (time.perf_counter() - started < MIN_SECONDS and runs < 200):
        step({"m": text}, METADATA)
        runs += 1
    seconds = (time.perf_counter() - started) / runs
    RESULTS["hostile: " + label] = 1.0 / seconds
    assert seconds < 5.0, "%s: %.2f s for one event" % (label, seconds)


def test_report(capsys):
    """Print the table (shown with -s) and write it to $TRAILGREP_BENCH_OUT when that is set."""
    if not RESULTS:
        pytest.skip("run the whole file to get a report")
    machine = {"python": platform.python_version(), "implementation":
               platform.python_implementation(), "system": platform.system(),
               "machine": platform.machine(), "processor": platform.processor()}
    with capsys.disabled():
        print("\n%-72s %12s %12s" % ("step", "events/s", "us/event"))
        for label, rate in RESULTS.items():
            shown = int(round(rate, -2)) if rate >= 1000 else round(rate, 1)
            print("%-72s %12s %12.1f" % (label, format(shown, ","), 1e6 / rate))
        print("machine: %s" % (json.dumps(machine, sort_keys=True),))
    path = os.environ.get("TRAILGREP_BENCH_OUT")
    if path:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"machine": machine, "events_per_second": RESULTS}, handle, indent=2)

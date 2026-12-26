"""The syslog, CEF and LEEF parse steps."""

import datetime

import pytest

from trailgrep.enrich.steps_logs import key_value_tail, parse_cef, parse_leef, parse_syslog
from timing_lib import best_time
from trailgrep.ingest.transforms import TransformError, apply_steps, compile_steps

METADATA = {"rule_id": "r1", "rule": "Test rule", "index": "main", "key": "logs/a.json.gz"}
THIS_YEAR = datetime.datetime.now(datetime.timezone.utc).year


def run(steps, event, **options):
    if isinstance(steps, dict):
        steps = [steps]
    return apply_steps(compile_steps(steps, **options), event, METADATA)


# -- syslog ----------------------------------------------------------------------------


def test_syslog_rfc5424_with_structured_data():
    line = ('<165>1 2026-12-20T10:00:00.003Z host-1.example.com evntslog 4242 ID47 '
            '[exampleSDID@32473 iut="3" eventSource="App \\"x\\"" eventID="1011"]'
            '[meta sequenceId="7"] \ufeffAn application event')
    assert parse_syslog(line) == {
        "priority": 165, "facility": 20, "severity": 5, "facility_name": "local4",
        "severity_name": "notice", "version": 1, "timestamp": "2026-12-20T10:00:00.003Z",
        "hostname": "host-1.example.com", "appname": "evntslog", "procid": "4242",
        "msgid": "ID47",
        "structured_data": {
            "exampleSDID@32473": {"iut": "3", "eventSource": 'App "x"', "eventID": "1011"},
            "meta": {"sequenceId": "7"}},
        "message": "An application event"}


def test_syslog_rfc5424_with_nil_values_and_a_time_zone():
    out = parse_syslog("<34>1 2026-12-20T12:00:00+02:00 - su - - - 'su root' failed")
    assert out == {"priority": 34, "facility": 4, "severity": 2, "facility_name": "auth",
                   "severity_name": "critical", "version": 1,
                   "timestamp": "2026-12-20T10:00:00.000Z", "appname": "su",
                   "message": "'su root' failed"}
    # No timestamp, no message.
    assert parse_syslog("<13>1 - host app - - -") == {
        "priority": 13, "facility": 1, "severity": 5, "facility_name": "user",
        "severity_name": "notice", "version": 1, "hostname": "host", "appname": "app"}


def test_syslog_rfc3164():
    out = parse_syslog("<38>Dec  5 10:00:00 web-1 sshd[4242]: Accepted publickey for alice")
    assert out == {"priority": 38, "facility": 4, "severity": 6, "facility_name": "auth",
                   "severity_name": "info", "timestamp": "%d-12-05T10:00:00.000Z" % (THIS_YEAR,),
                   "hostname": "web-1", "appname": "sshd", "procid": "4242",
                   "message": "Accepted publickey for alice"}
    # No priority, no process id.
    assert parse_syslog("Dec 20 10:00:00 web-1 cron: job started") == {
        "timestamp": "%d-12-20T10:00:00.000Z" % (THIS_YEAR,), "hostname": "web-1",
        "appname": "cron", "message": "job started"}
    # A priority and nothing else that looks like syslog: the rest is the message.
    assert parse_syslog("<14>free text follows") == {
        "priority": 14, "facility": 1, "severity": 6, "facility_name": "user",
        "severity_name": "info", "message": "free text follows"}
    # An ISO time where the old format has its own.
    assert parse_syslog("<14>2026-12-20T10:00:00Z web-1 app: hello")["timestamp"] == \
        "2026-12-20T10:00:00.000Z"


def test_syslog_local_time_uses_the_timezone_option():
    step = {"type": "parse_syslog", "field": "message", "target": "syslog", "timezone": "-08:00"}
    out = run(step, {"message": "<38>Dec 20 10:00:00 web-1 sshd: x"})["syslog"]
    assert out["timestamp"] == "%d-12-20T18:00:00.000Z" % (THIS_YEAR,)


@pytest.mark.parametrize("line", [
    "", "plain text with no header", "<999>too big a priority", "<abc>x",
    "<165>1 2026-12-20T10:00:00Z host app - - [broken", "<165>1 2026-12-20T10:00:00Z host app - - "
    '[id k="never closed', "<165>1 2026-12-20T10:00:00Z host app - - [id k=v] m", "<>", "<1",
    "<165>1 2026-12-20T10:00:00Z host app - - [] m",
])
def test_syslog_lines_that_are_not_syslog_give_nothing(line):
    assert parse_syslog(line) == {}
    assert run({"type": "parse_syslog", "field": "message"}, {"message": line}) == {
        "message": line}


def test_syslog_odd_but_usable_lines():
    # A priority followed by a version-like number that is not RFC 5424.
    out = parse_syslog("<13>1 not a timestamp at all")
    assert out["priority"] == 13 and "version" not in out
    # Structured data with an escaped bracket and backslash.
    out = parse_syslog('<13>1 - - - - - [a b="x\\]y\\\\z"] m')
    assert out["structured_data"] == {"a": {"b": "x]y\\z"}} and out["message"] == "m"
    # A date that does not exist is kept as written.
    assert parse_syslog("Feb 31 10:00:00 host app: x")["timestamp"] == "Feb 31 10:00:00"


def test_syslog_step_refuses_a_bad_time_zone():
    with pytest.raises(TransformError, match=r"step 1 \(parse_syslog\)"):
        compile_steps([{"type": "parse_syslog", "field": "message", "timezone": "nowhere"}])
    with pytest.raises(TransformError, match=r"step 1 \(parse_syslog\): unknown option 'zone'"):
        compile_steps([{"type": "parse_syslog", "field": "message", "zone": "+01:00"}])


# -- CEF -------------------------------------------------------------------------------


def test_cef_header_and_extensions():
    line = ("CEF:0|Example Vendor|Edge Firewall|2.1|100|Connection blocked|7|"
            "src=198.51.100.7 dst=203.0.113.9 spt=51234 dpt=443 act=blocked "
            "msg=Blocked by rule 12 for user alice cs1Label=Rule Name cs1=block-all")
    assert parse_cef(line) == {
        "version": 0, "device_vendor": "Example Vendor", "device_product": "Edge Firewall",
        "device_version": "2.1", "device_event_class_id": "100", "name": "Connection blocked",
        "severity": "7",
        "extensions": {"src": "198.51.100.7", "dst": "203.0.113.9", "spt": "51234", "dpt": "443",
                       "act": "blocked", "msg": "Blocked by rule 12 for user alice",
                       "cs1Label": "Rule Name", "cs1": "block-all", "Rule Name": "block-all"}}
    assert "Rule Name" not in parse_cef(line, labels=False)["extensions"]


def test_cef_escapes_and_a_syslog_header_in_front():
    line = ("<134>Dec 20 10:00:00 fw-1 CEF:1|Vendor \\| Co|Prod\\\\uct|1|42|Pipe \\| name|High|"
            "msg=a\\=b and c\\nsecond line path=C:\\\\temp\\\\x.txt empty= last=1")
    out = parse_cef(line)
    assert out["version"] == 1
    assert out["device_vendor"] == "Vendor | Co" and out["device_product"] == "Prod\\uct"
    assert out["name"] == "Pipe | name" and out["severity"] == "High"
    assert out["extensions"] == {"msg": "a=b and c\nsecond line", "path": "C:\\temp\\x.txt",
                                 "last": "1"}


def test_cef_without_extensions_and_with_missing_header_fields():
    assert parse_cef("CEF:0|V|P|1|7|Name|3|") == {
        "version": 0, "device_vendor": "V", "device_product": "P", "device_version": "1",
        "device_event_class_id": "7", "name": "Name", "severity": "3"}
    assert parse_cef("CEF:0|V|P|1|7|Name|3")["severity"] == "3"
    assert parse_cef("CEF:0|V||1||Name|3|a=1") == {
        "version": 0, "device_vendor": "V", "device_version": "1", "name": "Name",
        "severity": "3", "extensions": {"a": "1"}}
    # The first value of a repeated key wins.
    assert parse_cef("CEF:0|V|P|1|7|N|3|a=1 a=2")["extensions"] == {"a": "1"}


@pytest.mark.parametrize("line", [
    "", "CEF:", "CEF:0", "CEF:0|only|three|fields", "cef:0|V|P|1|7|N|3|a=1", "CEF:x|V|P|1|7|N|3|",
    "not CEF at all", "CEF:0|V|P|1|7",
])
def test_cef_lines_that_are_not_cef_give_nothing(line):
    assert parse_cef(line) == {}
    assert run({"type": "parse_cef", "field": "message"}, {"message": line}) == {"message": line}


def test_cef_step():
    step = {"type": "parse_cef", "field": "message", "target": "cef", "labels": False,
            "remove_source": True}
    assert run(step, {"message": "CEF:0|V|P|1|7|N|3|cs1Label=Rule cs1=x"}) == {
        "cef": {"version": 0, "device_vendor": "V", "device_product": "P", "device_version": "1",
                "device_event_class_id": "7", "name": "N", "severity": "3",
                "extensions": {"cs1Label": "Rule", "cs1": "x"}}}
    with pytest.raises(TransformError, match=r"step 1 \(parse_cef\): 'labels' must be true"):
        compile_steps([dict(step, labels="no")])


def test_key_value_tail():
    assert key_value_tail("a=1 b=two words c=3") == {"a": "1", "b": "two words", "c": "3"}
    assert key_value_tail("") == {} and key_value_tail("no pairs") == {}
    assert key_value_tail("a= b=x") == {"a": "", "b": "x"}
    assert key_value_tail("url=http://example.com/?q=1 next=2") == {
        "url": "http://example.com/?q=1", "next": "2"}


# -- LEEF ------------------------------------------------------------------------------


def test_leef_1_uses_tabs():
    line = ("LEEF:1.0|Example Vendor|Proxy|4.2|blocked|src=198.51.100.7\tdst=203.0.113.9\t"
            "usrName=alice smith\tsev=5\tempty=")
    assert parse_leef(line) == {
        "version": "1.0", "vendor": "Example Vendor", "product": "Proxy",
        "product_version": "4.2", "event_id": "blocked",
        "attributes": {"src": "198.51.100.7", "dst": "203.0.113.9", "usrName": "alice smith",
                       "sev": "5"}}


def test_leef_2_names_its_separator():
    caret = "LEEF:2.0|V|P|1.0|login|^|src=198.51.100.7^usrName=alice^note=a b c"
    assert parse_leef(caret)["attributes"] == {
        "src": "198.51.100.7", "usrName": "alice", "note": "a b c"}
    hexed = "LEEF:2.0|V|P|1.0|login|x7C|src=198.51.100.7|usrName=alice"
    assert parse_leef(hexed)["attributes"] == {"src": "198.51.100.7", "usrName": "alice"}
    long_hex = "LEEF:2.0|V|P|1.0|login|0x09|a=1\tb=2"
    assert parse_leef(long_hex)["attributes"] == {"a": "1", "b": "2"}
    # No separator field: tabs, as in 1.0.
    assert parse_leef("LEEF:2.0|V|P|1.0|login|a=1\tb=2")["attributes"] == {"a": "1", "b": "2"}
    assert parse_leef("LEEF:2.0|V|P|1.0|login||a=1\tb=2")["attributes"] == {"a": "1", "b": "2"}


def test_leef_edge_cases():
    # A sender that used spaces where the format wants tabs.
    assert parse_leef("LEEF:1.0|V|P|1|e|a=1 b=two words c=3")["attributes"] == {
        "a": "1", "b": "two words", "c": "3"}
    # Header only, with and without the closing bar; a syslog header in front.
    assert parse_leef("LEEF:1.0|V|P|1|e|") == {
        "version": "1.0", "vendor": "V", "product": "P", "product_version": "1", "event_id": "e"}
    assert parse_leef("LEEF:1.0|V|P|1|e")["event_id"] == "e"
    assert parse_leef("<13>Dec 20 10:00:00 host LEEF:1.0|V|P|1|e|a=1\tb=2")["attributes"] == {
        "a": "1", "b": "2"}
    assert parse_leef("LEEF:1.0|V|P|1|e|a=1\ta=2\t=x\tbare")["attributes"] == {"a": "1"}


@pytest.mark.parametrize("line", ["", "LEEF:", "LEEF:1.0", "LEEF:1.0|V|P", "leef:1.0|V|P|1|e|a=1",
                                  "LEEF:one|V|P|1|e|", "something else"])
def test_leef_lines_that_are_not_leef_give_nothing(line):
    assert parse_leef(line) == {}
    assert run({"type": "parse_leef", "field": "message"}, {"message": line}) == {"message": line}


def test_leef_step():
    step = {"type": "parse_leef", "field": "raw", "target": "leef"}
    out = run(step, {"raw": "LEEF:1.0|V|P|1|e|src=198.51.100.7\tsev=5"})
    assert out["leef"]["attributes"] == {"src": "198.51.100.7", "sev": "5"}
    with pytest.raises(TransformError, match=r"step 1 \(parse_leef\): unknown option 'delimiter'"):
        compile_steps([dict(step, delimiter="^")])


# -- time in proportion to the text ----------------------------------------------------

LINEAR_STEPS = [
    ({"type": "parse_kv", "field": "m"}, ""),
    ({"type": "parse_kv", "field": "m", "pair_separator": ";", "value_separator": ":"}, ""),
    ({"type": "parse_csv", "field": "m", "columns": ["a", "b"]}, ""),
    ({"type": "parse_syslog", "field": "m"}, "<34>1 2026-12-20T10:00:00Z h a p m "),
    ({"type": "parse_syslog", "field": "m"}, "<34>Dec 20 10:00:00 host app: "),
    ({"type": "parse_cef", "field": "m"}, "CEF:0|a|b|c|d|e|f|"),
    ({"type": "parse_leef", "field": "m"}, "LEEF:2.0|a|b|c|d|^|"),
    ({"type": "parse_url", "field": "m", "target": "u"}, "http://"),
    ({"type": "parse_xml", "field": "m"}, "<a>"),
    ({"type": "parse_json_fields", "fields": ["m"]}, ""),
]
PIECES = ["a", "1", " ", "=", "a=", "a= ", "a.", ":", '"', '\\"', "\\", "[", "]", "<", "<a>",
          "|", "\\|", "CEF:0|", "\t", "a=1\t", "%20", "/", "?a=1&", ","]


@pytest.mark.parametrize("spec,prefix", LINEAR_STEPS,
                         ids=["%s %r" % (spec["type"], prefix) for spec, prefix in LINEAR_STEPS])
def test_parse_steps_take_time_in_proportion_to_the_text(spec, prefix):
    # Whoever is being logged writes the text. Each piece, repeated, is the kind of text
    # that makes a careless parser start over from every position.
    step = compile_steps([spec])[0]
    # parse_url reads at most 65,536 characters, so it is measured below that.
    small, large = (8000, 64000) if spec["type"] == "parse_url" else (30000, 240000)
    for lead in ("", prefix):
        for piece in PIECES:
            timings = []
            for size in (small, large):
                text = lead + piece * (size // len(piece))
                timings.append(best_time(lambda: step({"m": text}, METADATA)))
            # Eight times the text: linear is 8 times the time, quadratic 64. Allow 24
            # and a floor for timer noise on short runs. Each timing is the shortest of
            # a few (`best_time`), so a pause of the machine is not taken for the step.
            assert timings[1] < max(24 * timings[0], 0.25), (lead, piece, timings)
            assert timings[1] < 3.0, (lead, piece, timings)

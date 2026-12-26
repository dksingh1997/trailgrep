"""The parse steps: key=value, regex, grok, CSV, URL and XML. Normal, edge and malformed
input; what cannot be parsed leaves the event as it was."""

import copy
import time

import pytest

from trailgrep.enrich.grok import PATTERNS, compile_grok
from trailgrep.enrich.steps_parse import parse_kv, parse_url, parse_xml, split_outside_quotes
from trailgrep.ingest.transforms import TransformError, apply_steps, compile_steps

METADATA = {"rule_id": "r1", "rule": "Test rule", "index": "main", "key": "logs/a.json.gz"}

ODD_VALUES = [None, "", " ", 5, 1.5, True, [], {}, ["a=1"], {"a": "b=2"}, "\x00", "\ud800=\udfff",
              "=" * 500, "<" * 500, "%{" * 200, '"' * 301, "a" * 70000, "\n\n\n", "=,=,=", "|||||"]


def run(steps, event, **options):
    if isinstance(steps, dict):
        steps = [steps]
    return apply_steps(compile_steps(steps, **options), event, METADATA)


def unchanged(step, value):
    """True when the step leaves an event holding `value` exactly as it was."""
    event = {"message": value, "other": 1}
    before = copy.deepcopy(event)
    return run(step, event) == before


# -- options every parse step shares ---------------------------------------------------


def test_parsed_fields_do_not_replace_existing_ones_unless_asked():
    step = {"type": "parse_kv", "field": "message"}
    event = {"message": "user=alice status=200", "status": "kept"}
    assert run(step, dict(event)) == {
        "message": "user=alice status=200", "status": "kept", "user": "alice"}
    assert run(dict(step, overwrite=True), dict(event))["status"] == "200"
    assert run(dict(step, target="kv"), dict(event)) == {
        "message": "user=alice status=200", "status": "kept",
        "kv": {"user": "alice", "status": "200"}}
    assert run(dict(step, remove_source=True), dict(event)) == {"status": "kept", "user": "alice"}
    # The source stays when nothing was parsed.
    assert run(dict(step, remove_source=True), {"message": "no pairs here"}) == {
        "message": "no pairs here"}


def test_parsed_names_cannot_shadow_reserved_fields():
    out = run({"type": "parse_kv", "field": "message"}, {"message": "_time=never _id=7 ok=1"})
    assert out == {"message": "_time=never _id=7 ok=1", "src_time": "never", "src_id": "7",
                   "ok": "1"}
    nested = run({"type": "parse_kv", "field": "message", "target": "kv"}, {"message": "_id=7"})
    assert nested["kv"] == {"_id": "7"}


@pytest.mark.parametrize("kind,extra", [
    ("parse_kv", {}), ("parse_regex", {"pattern": "(?P<a>x)"}),
    ("parse_grok", {"pattern": "%{WORD:a}"}), ("parse_csv", {"columns": ["a"]}),
    ("parse_url", {"target": "url"}), ("parse_xml", {}), ("parse_syslog", {}),
    ("parse_cef", {}), ("parse_leef", {}),
])
def test_shared_options_are_checked_for_every_parse_step(kind, extra):
    good = dict({"type": kind, "field": "message"}, **extra)
    compile_steps([good])
    for change, message in (
            ({"field": None}, "missing 'field'"),
            ({"field": "a..b"}, "'field': invalid field name"),
            ({"field": 5}, "'field'"),
            ({"target": "_raw"}, "reserved"),
            ({"target": ""}, "'target'"),
            ({"overwrite": "yes"}, "'overwrite' must be true or false"),
            ({"remove_source": 1}, "'remove_source' must be true or false"),
            ({"no_such_option": 1}, "unknown option 'no_such_option'")):
        spec = dict(good, **change)
        if change.get("field", "") is None:
            del spec["field"]
        with pytest.raises(TransformError, match=r"step 1 \(%s\): .*%s" % (kind, message)):
            compile_steps([spec])


@pytest.mark.parametrize("step", [
    {"type": "parse_kv", "field": "message"},
    {"type": "parse_kv", "field": "message", "pair_separator": ",", "value_separator": ":"},
    {"type": "parse_regex", "field": "message", "pattern": r"(?P<a>\w+)=(?P<b>\w+)"},
    {"type": "parse_grok", "field": "message", "pattern": "%{IP:ip} %{NUMBER:n:int}"},
    {"type": "parse_grok", "field": "message", "pattern": "%{COMBINEDAPACHELOG}"},
    {"type": "parse_csv", "field": "message", "columns": ["a", "b", "c"]},
    {"type": "parse_url", "field": "message", "target": "url"},
    {"type": "parse_xml", "field": "message"},
    {"type": "parse_syslog", "field": "message"},
    {"type": "parse_cef", "field": "message"},
    {"type": "parse_leef", "field": "message"},
])
def test_no_parse_step_raises_on_odd_values(step):
    compiled = compile_steps([step])
    for value in ODD_VALUES:
        event = {"message": copy.deepcopy(value), "other": 1}
        out = apply_steps(compiled, event, METADATA)
        assert type(out) is dict and out["other"] == 1
        if type(value) is not str:
            assert out == {"message": value, "other": 1}
    assert apply_steps(compiled, {}, METADATA) == {}
    assert apply_steps(compiled, {"message": {"message": "a=1"}}, METADATA) == {
        "message": {"message": "a=1"}}


# -- parse_kv --------------------------------------------------------------------------


def test_parse_kv():
    assert parse_kv('user=alice action="log in" src=198.51.100.7 note=\'a b\'') == {
        "user": "alice", "action": "log in", "src": "198.51.100.7", "note": "a b"}
    # A key seen again collects its values; bare words and empty keys are skipped.
    assert parse_kv("tag=a tag=b orphan tag=c =nokey empty=") == {
        "tag": ["a", "b", "c"], "empty": ""}
    assert parse_kv(r'msg="say \"hi\" \\ there" n=1') == {"msg": r'say "hi" \ there', "n": "1"}
    assert parse_kv("a=1=2 b==") == {"a": "1=2", "b": "="}
    assert parse_kv('open="never closed a=1') == {"open": '"never closed a=1'}
    assert parse_kv("") == {} and parse_kv("   ") == {} and parse_kv("word") == {}
    assert parse_kv("k1:v1;k2:v 2;k3:", ";", ":") == {"k1": "v1", "k2": "v 2", "k3": ""}
    assert parse_kv("a=1 b=2 c=3", max_pairs=2) == {"a": "1", "b": "2"}
    assert split_outside_quotes('a "b c" d', None) == ["a", '"b c"', "d"]
    assert split_outside_quotes("a, b,,c", ",") == ["a", " b", "c"]


def test_parse_kv_step_options():
    step = {"type": "parse_kv", "field": "message", "pair_separator": "&", "value_separator": "=",
            "prefix": "q_", "target": "query"}
    assert run(step, {"message": "a=1&b=two words&c"})["query"] == {
        "q_a": "1", "q_b": "two words"}
    # A whitespace pair separator means any run of whitespace.
    spaces = {"type": "parse_kv", "field": "message", "pair_separator": " "}
    assert run(spaces, {"message": "a=1 \t b=2"}) == {"message": "a=1 \t b=2", "a": "1", "b": "2"}
    # A key with a dot is kept as written; later steps still find it by its dotted name.
    assert run([{"type": "parse_kv", "field": "message"},
                {"type": "rename", "fields": {"user.name": "who"}}],
               {"message": "user.name=alice"}) == {"message": "user.name=alice", "who": "alice"}


@pytest.mark.parametrize("change,message", [
    ({"pair_separator": "=", "value_separator": "="}, "must differ"),
    ({"pair_separator": 5}, "'pair_separator' must be text"),
    ({"value_separator": ""}, "'value_separator' must be text"),
    ({"max_pairs": 0}, "'max_pairs' must be at least 1"),
    ({"max_pairs": "many"}, "'max_pairs' must be a whole number"),
    ({"prefix": 5}, "'prefix' must be text"),
])
def test_parse_kv_refuses_bad_options(change, message):
    with pytest.raises(TransformError, match=r"step 1 \(parse_kv\): .*" + message):
        compile_steps([dict({"type": "parse_kv", "field": "message"}, **change)])


# -- parse_regex -----------------------------------------------------------------------


def test_parse_regex_keeps_named_groups():
    step = {"type": "parse_regex", "field": "message",
            "pattern": r"(?P<user>\w+) logged in from (?P<ip>[\d.]+)(?: port (?P<port>\d+))?"}
    assert run(step, {"message": "alice logged in from 198.51.100.7"}) == {
        "message": "alice logged in from 198.51.100.7", "user": "alice", "ip": "198.51.100.7"}
    assert run(step, {"message": "bob logged in from 203.0.113.9 port 22"})["port"] == "22"
    assert unchanged(step, "nothing of the kind")
    # The (?<name>...) spelling other tools use is accepted; lookbehind still works.
    other = {"type": "parse_regex", "field": "message", "target": "m",
             "pattern": r"(?<=id=)(?<id>\d+)(?<!0)"}
    assert run(other, {"message": "id=1234"})["m"] == {"id": "1234"}


def test_parse_regex_tries_patterns_in_order():
    step = {"type": "parse_regex", "field": "message", "target": "m",
            "patterns": [r"^ERROR (?P<code>\d+)", r"^(?P<level>\w+) (?P<text>.*)"]}
    assert run(step, {"message": "ERROR 42 disk"})["m"] == {"code": "42"}
    assert run(step, {"message": "INFO all good"})["m"] == {"level": "INFO", "text": "all good"}
    both = {"type": "parse_regex", "field": "message", "target": "m",
            "pattern": r"^never(?P<x>.)", "patterns": [r"(?P<first>\w)"]}
    assert run(both, {"message": "abc"})["m"] == {"first": "a"}


@pytest.mark.parametrize("change,message", [
    ({}, "missing 'pattern'"),
    ({"pattern": "("}, "'pattern': invalid regular expression"),
    ({"pattern": r"\d+"}, "has no named group"),
    ({"pattern": ""}, "'pattern' must be a regular expression"),
    ({"pattern": 5}, "'pattern' must be a regular expression"),
    ({"patterns": []}, "'patterns' must be a list"),
    ({"patterns": "(?P<a>x)"}, "'patterns' must be a list"),
    ({"patterns": ["(?P<a>x)", None]}, "'pattern' must be a regular expression"),
    ({"pattern": "(?P<a>x)(?P<a>y)"}, "invalid regular expression"),
])
def test_parse_regex_refuses_bad_options(change, message):
    with pytest.raises(TransformError, match=r"step 1 \(parse_regex\): .*" + message):
        compile_steps([dict({"type": "parse_regex", "field": "message"}, **change)])


# -- parse_grok ------------------------------------------------------------------------


def test_parse_grok_with_types_and_nested_names():
    step = {"type": "parse_grok", "field": "message",
            "pattern": "%{IP:client.ip} %{WORD:method} %{URIPATHPARAM:path} "
                       "%{NUMBER:status:int} %{NUMBER:took:float}"}
    assert run(step, {"message": "198.51.100.7 GET /a/b?x=1 200 0.25"}) == {
        "message": "198.51.100.7 GET /a/b?x=1 200 0.25", "client": {"ip": "198.51.100.7"},
        "method": "GET", "path": "/a/b?x=1", "status": 200, "took": 0.25}
    assert unchanged(step, "not a request line")
    # A number too odd for its type stays text.
    odd = {"type": "parse_grok", "field": "message", "pattern": "%{NOTSPACE:n:int}"}
    assert run(odd, {"message": "12x"})["n"] == "12x"


def test_parse_grok_web_access_line():
    line = ('203.0.113.9 - alice [20/Dec/2026:10:00:00 +0000] "GET /index.html HTTP/1.1" '
            '200 5124 "https://example.com/" "Mozilla/5.0 (X11)"')
    out = run({"type": "parse_grok", "field": "message", "target": "http",
               "pattern": "%{COMBINEDAPACHELOG}"}, {"message": line})["http"]
    assert out == {"client": "203.0.113.9", "ident": "-", "user": "alice",
                   "timestamp": "20/Dec/2026:10:00:00 +0000", "method": "GET",
                   "request": "/index.html", "http_version": "1.1", "status": 200, "bytes": 5124,
                   "referrer": "https://example.com/", "user_agent": "Mozilla/5.0 (X11)"}
    dash = line.replace("200 5124", "304 -")
    again = run({"type": "parse_grok", "field": "message", "target": "http",
                 "pattern": "%{COMBINEDAPACHELOG}"}, {"message": dash})["http"]
    assert again["status"] == 304 and "bytes" not in again


def test_parse_grok_syslog_line_and_own_definitions():
    out = run({"type": "parse_grok", "field": "message", "target": "s",
               "pattern": "%{SYSLOGLINE}"},
              {"message": "Dec 20 10:00:00 web-1 sshd[4242]: Accepted publickey for alice"})["s"]
    assert out == {"timestamp": "Dec 20 10:00:00", "hostname": "web-1", "program": "sshd",
                   "pid": 4242, "message": "Accepted publickey for alice"}
    own = {"type": "parse_grok", "field": "message", "target": "t",
           "definitions": {"TICKET": r"[A-Z]{2,5}-\d+", "REF": r"ref %{TICKET:ticket}"},
           "patterns": ["%{REF} by %{USER:who}", "%{TICKET:ticket}"]}
    assert run(own, {"message": "closed ref OPS-17 by bob"})["t"] == {
        "ticket": "OPS-17", "who": "bob"}
    assert run(own, {"message": "see SEC-9"})["t"] == {"ticket": "SEC-9"}


def test_every_built_in_grok_pattern_compiles_and_matches_a_sample():
    samples = {
        "INT": "-42", "POSINT": "42", "NUMBER": "-1.5e3", "WORD": "word_1", "NOTSPACE": "a/b:c",
        "SPACE": "  ", "DATA": "", "GREEDYDATA": "any thing", "QUOTEDSTRING": '"a \\" b"',
        "QS": "'x'", "UUID": "123e4567-e89b-12d3-a456-426614174000", "LOGLEVEL": "WARNING",
        "IPV4": "198.51.100.7", "IPV6": "2001:db8::1", "IP": "2001:db8::1",
        "MAC": "00:00:5e:00:53:af", "HOSTNAME": "web-1.example.com", "IPORHOST": "example.com",
        "HOSTPORT": "example.com:8443", "USERNAME": "alice.smith", "USER": "alice",
        "PROG": "systemd-logind",
        "EMAILADDRESS": "alice@example.com", "URIPATH": "/a/b.html", "URIPARAM": "?a=1&b=2",
        "URIPATHPARAM": "/a?b=1", "URI": "https://example.com/a?b=1", "PATH": "/var/log/app.log",
        "YEAR": "2026", "MONTHNUM": "12", "MONTHDAY": "20", "MONTH": "December", "DAY": "Sunday",
        "HOUR": "23", "MINUTE": "59", "SECOND": "59.123", "TIME": "10:00:00",
        "ISO8601_TIMEZONE": "+05:30", "TIMESTAMP_ISO8601": "2026-12-20T10:00:00.123Z",
        "HTTPDATE": "20/Dec/2026:10:00:00 +0000", "SYSLOGTIMESTAMP": "Dec  5 10:00:00",
        "DATESTAMP_RFC2822": "Sun, 20 Dec 2026 10:00:00 +0000", "EPOCH": "1797760800",
        "COMMONAPACHELOG": '198.51.100.7 - - [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5',
        "COMBINEDAPACHELOG": '198.51.100.7 - - [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" '
                             '200 5 "-" "curl/8"',
        "COMMONLOG": '198.51.100.7 - - [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5',
        "COMBINEDLOG": '198.51.100.7 - - [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 '
                       '"-" "curl/8"',
        "NGINXACCESS": '198.51.100.7 - - [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 '
                       '"-" "curl/8" "203.0.113.4"',
        "SYSLOGLINE": "Dec 20 10:00:00 web-1 cron: started",
    }
    assert set(samples) == set(PATTERNS)
    for name, sample in samples.items():
        pattern, groups = compile_grok("^%%{%s:whole}$" % (name,))
        match = pattern.search(sample)
        assert match is not None, name
        assert match.group(0) == sample, name


def test_grok_time_stays_small_on_text_built_to_backtrack():
    compiled = compile_steps([{"type": "parse_grok", "field": "message",
                               "pattern": "%{COMBINEDAPACHELOG}"}])
    started = time.perf_counter()
    for text in ("198.51.100.7 - - [" + "1" * 5000, "a." * 3000 + " - - [", '"' * 5000,
                 "198.51.100.7 - - [20/Dec/2026:10:00:00 +0000] \"" + "GET " * 2000):
        apply_steps(compiled, {"message": text}, METADATA)
    assert time.perf_counter() - started < 5.0


def _seconds(compiled, text):
    started = time.perf_counter()
    apply_steps(compiled, {"message": text}, METADATA)
    return time.perf_counter() - started


@pytest.mark.parametrize("pattern", [
    "%{COMBINEDAPACHELOG}", "%{SYSLOGLINE}", "%{IPORHOST:h} end", "%{HOSTPORT:h}",
    "%{EMAILADDRESS:e} end", "%{URI:u} end", "%{WORD:w} end", "%{NUMBER:n} end",
    "%{INT:n} end", "%{POSINT:n}x",
    # Anything is linear once the pattern says where it starts.
    "^%{NOTSPACE:x} end", "^%{DATA:x} end", "^%{URIPATHPARAM:x} end",
])
@pytest.mark.parametrize("piece", ["a.", "1.", "a", "1", "_", "/", "a-", "Dec 20 10:00:00 ",
                                   "a@", "a@a."])
def test_built_in_grok_patterns_do_not_go_quadratic_on_long_runs(pattern, piece):
    # A pattern that starts with a host name, an address or a link used to try the whole
    # run again from every position in it: 60,000 characters took minutes, not
    # milliseconds. `max_chars` is raised here so that the pattern itself is measured.
    compiled = compile_steps([{"type": "parse_grok", "field": "message", "pattern": pattern,
                               "max_chars": 1 << 20}])
    assert _seconds(compiled, piece * (60000 // len(piece))) < 2.0


def test_tokens_that_start_mid_run_are_not_matched():
    # The price of the rule above: a host name, an address or a link is only found where
    # one can begin.
    host = {"type": "parse_grok", "field": "message", "pattern": "%{HOSTNAME:h}"}
    assert run(host, {"message": "!!web-1.example.com!!"})["h"] == "web-1.example.com"
    assert run(host, {"message": "user@web-1.example.com"})["h"] == "user"
    glued = {"type": "parse_grok", "field": "message", "pattern": "x%{HOSTNAME:h}"}
    assert unchanged(glued, "xweb-1.example.com")
    mail = {"type": "parse_grok", "field": "message", "pattern": "%{EMAILADDRESS:e}"}
    assert run(mail, {"message": "<alice@example.com>"})["e"] == "alice@example.com"
    link = {"type": "parse_grok", "field": "message", "pattern": "%{URI:u}"}
    assert run(link, {"message": "see (https://example.com/a)"})["u"] == "https://example.com/a)"
    # Words and numbers follow the same rule.
    pair = {"type": "parse_grok", "field": "message", "pattern": "%{WORD:k}=%{NUMBER:v:float}"}
    assert run(pair, {"message": "took=-1.5e3;"}) == {"message": "took=-1.5e3;", "k": "took",
                                                      "v": -1500.0}
    version = {"type": "parse_grok", "field": "message", "pattern": "v%{INT:major:int}"}
    assert run(version, {"message": "v12"})["major"] == 12
    assert unchanged({"type": "parse_grok", "field": "message", "pattern": "1%{INT:rest}"}, "123")
    assert unchanged({"type": "parse_grok", "field": "message", "pattern": "a%{WORD:rest}"}, "abc")


@pytest.mark.parametrize("kind,pattern", [
    ("parse_grok", "%{WORD:first} %{GREEDYDATA:rest}"),
    ("parse_regex", r"(?P<first>\w+) (?P<rest>.*)"),
])
def test_text_longer_than_max_chars_is_left_unparsed(kind, pattern):
    step = {"type": kind, "field": "message", "pattern": pattern}
    assert run(step, {"message": "a " + "b" * 8190})["first"] == "a"
    assert unchanged(step, "a " + "b" * 8191)
    small = dict(step, max_chars=10)
    assert run(small, {"message": "a 23456789"})["rest"] == "23456789"
    assert unchanged(small, "a 234567890")
    # The limit is what bounds a pattern that does backtrack: this one is quadratic.
    slow = compile_steps([{"type": kind, "field": "message",
                           "pattern": pattern.replace(" ", " never ", 1)}])
    assert _seconds(slow, "a" * 8192) < 5.0
    assert _seconds(slow, "a" * 500000) < 0.05


@pytest.mark.parametrize("kind", ["parse_grok", "parse_regex"])
@pytest.mark.parametrize("value", [0, -1, "many", 1.5, True, (1 << 20) + 1])
def test_max_chars_is_checked_when_the_step_is_compiled(kind, value):
    pattern = "%{WORD:w}" if kind == "parse_grok" else r"(?P<w>\w+)"
    with pytest.raises(TransformError, match=r"step 1 \(%s\): .*max_chars" % (kind,)):
        compile_steps([{"type": kind, "field": "message", "pattern": pattern,
                        "max_chars": value}])


@pytest.mark.parametrize("change,message", [
    ({}, "missing 'pattern'"),
    ({"pattern": "%{NOPE:x}"}, r"unknown grok pattern %\{NOPE\}"),
    ({"pattern": "%{IP:ip:bytes}"}, "unknown type 'bytes'"),
    ({"pattern": "%{IP}"}, "keeps nothing"),
    ({"pattern": "%{IP:ip"}, "malformed"),
    ({"pattern": "%{WORD:a}("}, "not a valid regular expression"),
    ({"pattern": 7}, "'pattern' must be a grok pattern"),
    ({"patterns": []}, "'patterns' must be a list"),
    ({"pattern": "%{A:x}", "definitions": {"A": "%{B}", "B": "%{A}"}}, "refer to each other"),
    ({"pattern": "%{A:x}", "definitions": {"A b": "x"}}, "'definitions' must map"),
    ({"pattern": "%{A:x}", "definitions": {"A": ""}}, "'definitions' must map"),
    ({"pattern": "%{A:x}", "definitions": ["A"]}, "'definitions' must map"),
    ({"pattern": "%{A:x}", "definitions": {
        "A": "%{B}%{B}%{B}%{B}", "B": "%{C}%{C}%{C}%{C}", "C": "%{D}%{D}%{D}%{D}",
        "D": "%{E}%{E}%{E}%{E}", "E": "%{COMBINEDAPACHELOG}" * 4}}, "expands to more than"),
])
def test_parse_grok_refuses_bad_options(change, message):
    with pytest.raises(TransformError, match=r"step 1 \(parse_grok\): .*" + message):
        compile_steps([dict({"type": "parse_grok", "field": "message"}, **change)])


# -- parse_csv -------------------------------------------------------------------------


def test_parse_csv():
    step = {"type": "parse_csv", "field": "message", "target": "row",
            "columns": ["time", "user", "action", "detail"]}
    assert run(step, {"message": '10:00, alice ,login,"said ""hi"", left"'})["row"] == {
        "time": "10:00", "user": "alice", "action": "login", "detail": 'said "hi", left'}
    # Fewer cells than columns, more cells than columns, and empty cells.
    assert run(step, {"message": "10:00,bob"})["row"] == {"time": "10:00", "user": "bob"}
    assert run(step, {"message": "a,b,c,d,e,f"})["row"] == {
        "time": "a", "user": "b", "action": "c", "detail": "d"}
    assert run(step, {"message": "a,,c,"})["row"] == {"time": "a", "action": "c"}
    assert unchanged(step, ",,,")
    piped = {"type": "parse_csv", "field": "message", "columns": ["a", "b"], "delimiter": "|",
             "quote": "'", "trim": False}
    assert run(piped, {"message": "'x|y'| z "}) == {"message": "'x|y'| z ", "a": "x|y", "b": " z "}
    tabbed = {"type": "parse_csv", "field": "message", "columns": ["a", "b"], "delimiter": "\t"}
    assert run(tabbed, {"message": "1\t2"}) == {"message": "1\t2", "a": "1", "b": "2"}


@pytest.mark.parametrize("change,message", [
    ({"columns": None}, "'columns'"),
    ({"columns": []}, "'columns'"),
    ({"columns": ["a", "a"]}, "names a column twice"),
    ({"columns": ["a", 5]}, "'columns'"),
    ({"delimiter": ",,"}, "single, different characters"),
    ({"delimiter": '"'}, "single, different characters"),
    ({"quote": ""}, "'quote' must be text"),
    ({"trim": "no"}, "'trim' must be true or false"),
])
def test_parse_csv_refuses_bad_options(change, message):
    spec = dict({"type": "parse_csv", "field": "message", "columns": ["a", "b"]}, **change)
    with pytest.raises(TransformError, match=r"step 1 \(parse_csv\): .*" + message):
        compile_steps([spec])


# -- parse_url -------------------------------------------------------------------------


def test_parse_url():
    assert parse_url("https://alice:s3cret@Example.COM:8443/a/b/report.PDF?x=1&y=two&x=3#top") == {
        "scheme": "https", "domain": "example.com", "port": 8443, "username": "alice",
        "path": "/a/b/report.PDF", "extension": "pdf", "query": "x=1&y=two&x=3",
        "params": {"x": ["1", "3"], "y": "two"}, "fragment": "top"}
    assert parse_url("http://[2001:db8::1]:8080/") == {
        "scheme": "http", "domain": "2001:db8::1", "port": 8080, "path": "/"}
    # No scheme: a host is still found, a bare word is not a URL.
    assert parse_url("example.com/login?next=%2Fhome") == {
        "domain": "example.com", "path": "/login", "query": "next=%2Fhome",
        "params": {"next": "/home"}}
    assert parse_url("localhost:8080/health") == {
        "domain": "localhost", "port": 8080, "path": "/health"}
    assert parse_url("/only/a/path.js?v=2") == {
        "path": "/only/a/path.js", "extension": "js", "query": "v=2", "params": {"v": "2"}}
    assert parse_url("mailto:alice@example.com") == {
        "scheme": "mailto", "path": "alice@example.com"}
    for text in ("", "   ", "word", "two words", "http://exa mple.com/", "http://[::1", "a" * 70000,
                 "http://example.com:99999999/", "http://example.com:port/"):
        assert parse_url(text) == {}, text


def test_parse_url_never_copies_the_password():
    out = run({"type": "parse_url", "field": "message", "target": "url"},
              {"message": "ftp://bob:hunter2@files.example.com/x"})
    assert "hunter2" not in repr(out["url"])
    assert out["url"]["username"] == "bob"


def test_parse_url_query_with_very_many_parameters_gives_no_params():
    text = "https://example.com/?" + "&".join("k%d=v" % (n,) for n in range(500))
    out = parse_url(text)
    assert out["domain"] == "example.com" and "params" not in out and "query" in out


def test_parse_url_needs_a_target():
    with pytest.raises(TransformError, match=r"step 1 \(parse_url\): missing 'target'"):
        compile_steps([{"type": "parse_url", "field": "message"}])


# -- parse_xml -------------------------------------------------------------------------

WINDOWS_EVENT = (
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
    '<Provider Name="Microsoft-Windows-Security-Auditing" Guid="{00000000-0000-0000-0000-'
    '000000000001}"/><EventID>4624</EventID><Computer>host-1.example.com</Computer>'
    '<TimeCreated SystemTime="2026-12-20T10:00:00.000Z"/></System><EventData>'
    '<Data Name="TargetUserName">alice</Data><Data Name="LogonType">3</Data>'
    '<Data Name="IpAddress">198.51.100.7</Data><Data Name="Empty"></Data></EventData></Event>')


def test_parse_xml_windows_event():
    assert parse_xml(WINDOWS_EVENT) == {"Event": {
        "System": {
            "Provider": {"Name": "Microsoft-Windows-Security-Auditing",
                         "Guid": "{00000000-0000-0000-0000-000000000001}"},
            "EventID": "4624", "Computer": "host-1.example.com",
            "TimeCreated": {"SystemTime": "2026-12-20T10:00:00.000Z"}},
        "EventData": {"TargetUserName": "alice", "LogonType": "3", "IpAddress": "198.51.100.7"}}}
    plain = parse_xml(WINDOWS_EVENT, named_data=False)["Event"]["EventData"]
    assert plain["Data"][0] == {"Name": "TargetUserName", "text": "alice"}


def test_parse_xml_shapes():
    assert parse_xml("<a><b>1</b><b>2</b><c x='1'>text</c><d/><e> </e></a>") == {
        "a": {"b": ["1", "2"], "c": {"x": "1", "text": "text"}}}
    assert parse_xml("<a>just text</a>") == {"a": "just text"}
    assert parse_xml("<?xml version='1.0'?><!-- note --><a k='v'><!-- inner --></a>") == {
        "a": {"k": "v"}}
    assert parse_xml("<a>&lt;b&gt; &amp; &#65;</a>") == {"a": "<b> & A"}
    assert parse_xml("<ns:a xmlns:ns='urn:example'><ns:b ns:k='v'>1</ns:b></ns:a>") == {
        "a": {"b": {"k": "v", "text": "1"}}}
    assert parse_xml("<a><![CDATA[<not> parsed]]></a>") == {"a": "<not> parsed"}
    for text in ("", "no markup", "<a>", "<a></b>", "<a/>", "<a></a>", "<<<>>>", "<a b=1/>",
                 "<a>&undefined;</a>", "<a/><b/>", "\x00<a>1</a>"):
        assert parse_xml(text) == {}, text


def test_parse_xml_step_writes_under_the_target():
    step = {"type": "parse_xml", "field": "message", "target": "xml", "remove_source": True}
    assert run(step, {"message": "<login user='alice'><ip>198.51.100.7</ip></login>"}) == {
        "xml": {"login": {"user": "alice", "ip": "198.51.100.7"}}}
    assert run(step, {"message": "<broken"}) == {"message": "<broken"}


BILLION_LAUGHS = (
    '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
    + "".join('<!ENTITY lol%d "%s">' % (n, ("&lol%s;" % (n - 1 if n > 1 else "",)) * 10)
              for n in range(1, 10))
    + "]><lolz>&lol9;</lolz>")


@pytest.mark.parametrize("text", [
    BILLION_LAUGHS,
    '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/hostname">]><a>&x;</a>',
    '<!DOCTYPE a [<!ENTITY % remote SYSTEM "http://example.com/evil.dtd"> %remote;]><a>1</a>',
    '<!DOCTYPE a SYSTEM "http://example.com/a.dtd"><a>1</a>',
    '<!doctype a [<!entity x "y">]><a>&x;</a>',
    '<! DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>',
    '<!DOCTYPE a [<!ENTITY x "' + "y" * 1000 + '">]><a>' + "&x;" * 1000 + "</a>",
    '<a><!ENTITY x "y">&x;</a>',
])
def test_parse_xml_refuses_documents_that_declare_entities(text):
    started = time.perf_counter()
    assert parse_xml(text) == {}
    assert unchanged({"type": "parse_xml", "field": "message"}, text)
    assert time.perf_counter() - started < 1.0


def test_parse_xml_does_not_read_files_or_expand_entities(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET-CONTENT", encoding="utf-8")
    text = ('<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file://%s">]><a>&x;</a>'
            % (secret,))
    out = run({"type": "parse_xml", "field": "message", "target": "xml"}, {"message": text})
    assert "TOP-SECRET-CONTENT" not in repr(out) and "xml" not in out
    # An entity with no declaration is a parse error, not something to look up.
    assert parse_xml("<a>&x;</a>") == {}
    # xi:include is just an element: nothing is fetched.
    include = ('<a xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file://%s" '
               'parse="text"/></a>' % (secret,))
    assert "TOP-SECRET-CONTENT" not in repr(parse_xml(include))


def test_parse_xml_limits_size_and_depth():
    deep = "<a>" * 100 + "x" + "</a>" * 100
    assert parse_xml(deep) == {}
    assert parse_xml(deep, max_depth=200) != {}
    very_deep = "<a>" * 50000 + "x" + "</a>" * 50000
    assert parse_xml(very_deep, max_bytes=10 ** 7) == {}
    big = "<a>" + "x" * 2000 + "</a>"
    assert parse_xml(big, max_bytes=1000) == {}
    step = {"type": "parse_xml", "field": "message", "target": "xml", "max_bytes": 100,
            "max_depth": 2}
    assert "xml" not in run(step, {"message": big})
    assert "xml" not in run(step, {"message": "<a><b><c>1</c></b></a>"})
    assert run(step, {"message": "<a><b>1</b></a>"})["xml"] == {"a": {"b": "1"}}


@pytest.mark.parametrize("change,message", [
    ({"named_data": "yes"}, "'named_data' must be true or false"),
    ({"max_bytes": 0}, "'max_bytes' must be at least 1"),
    ({"max_bytes": 10 ** 12}, "'max_bytes' must be at most"),
    ({"max_depth": 0}, "'max_depth' must be at least 1"),
    ({"max_depth": 100000}, "'max_depth' must be at most 200"),
    ({"resolve_entities": True}, "unknown option 'resolve_entities'"),
])
def test_parse_xml_refuses_bad_options(change, message):
    with pytest.raises(TransformError, match=r"step 1 \(parse_xml\): .*" + message):
        compile_steps([dict({"type": "parse_xml", "field": "message"}, **change)])

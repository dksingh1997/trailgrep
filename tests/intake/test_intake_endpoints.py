"""`GET /v1/intake/endpoints`: the doors, their placeholders, and the snippets.

No forwarder is run here. What these tests can and do check: every snippet is well
formed in its own language, names the right URL, never carries a real token, sends a
payload its door accepts where it has one, and is the text the documentation shows.
"""

import io
import json
import os
import re
import subprocess

import pytest
import yaml

from intake_testlib import bearer, indexed
from trailgrep.intake import endpoints

URL = "/v1/intake/endpoints"
DOORS = ["http", "splunk_hec", "otlp", "elastic", "syslog"]
LANGUAGES = {"sh", "ini", "toml", "yaml", "logstash", "rsyslog", "syslog-ng"}
FENCE = {"sh": "bash", "ini": "ini", "toml": "toml", "yaml": "yaml", "logstash": "text",
         "rsyslog": "text", "syslog-ng": "text"}
DOCS = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                                     "docs", "site", "ingestion", "forwarders"))
#: Which page shows which door's snippets.
PAGES = {"otlp": "opentelemetry.md", "elastic": "elastic.md", "syslog": "syslog.md",
         "splunk_hec": "index.md"}


def doors(catalog):
    return {door["id"]: door for door in catalog["items"]}


def snippets(catalog, language=None):
    return [(door["id"], snippet) for door in catalog["items"]
            for snippet in door["snippets"]
            if language is None or snippet["language"] == language]


def snippet(catalog, door, ident):
    (found,) = [item for item in doors(catalog)[door]["snippets"] if item["id"] == ident]
    return found


def every_variant():
    """The catalogue in each shape it comes in: with and without a known address, and
    with each kind of syslog listener."""
    yield "placeholders", endpoints.catalog(None)
    yield "https", endpoints.catalog("https://trailgrep.example.com", "cr_abc")
    yield "port", endpoints.catalog("http://10.0.0.5:8280/", "cr_abc")
    for protocol in ("udp", "tcp", "tls"):
        yield protocol, endpoints.catalog("https://trailgrep.example.com", "cr_abc", {
            "id": "lsn_1", "protocol": protocol, "port": 6514})


VARIANTS = list(every_variant())
IDS = [name for name, _ in VARIANTS]


# -- the shape ---------------------------------------------------------------------------


def test_the_catalogue_lists_every_door(api):
    answer = api("GET", URL)
    assert answer.status == 200
    catalog = answer.json_body()
    assert [door["id"] for door in catalog["items"]] == DOORS
    assert catalog["next"] is None
    assert catalog["base_url"] == "https://trailgrep.example.com"
    assert catalog["receiver_id"] is None
    assert catalog["placeholders"] == {"host": "<host>", "receiver_id": "<receiver_id>",
                                       "token": "<token>"}
    assert catalog["limits"] == {"max_body_bytes": 32 * 1024 * 1024, "max_events": 50000,
                                 "max_event_bytes": 1024 * 1024}
    for door in catalog["items"]:
        assert door["title"] and door["summary"] and door["auth"] and door["source_type"]
        assert door["snippets"], door["id"]
        seen = [item["id"] for item in door["snippets"]]
        assert len(seen) == len(set(seen)), door["id"]
        for item in door["snippets"]:
            assert set(item) - {"note"} == {"id", "title", "language", "text"}
            assert item["language"] in LANGUAGES
            assert item["text"].strip() == item["text"] and "\t" not in item["text"]


def test_each_door_has_the_forwarders_it_is_for():
    catalog = endpoints.catalog(None)
    assert {door: [item["id"] for item in found["snippets"]]
            for door, found in doors(catalog).items()} == {
        "http": ["curl", "fluent_bit", "vector"],
        "splunk_hec": ["curl", "fluent_bit", "vector"],
        "otlp": ["otel_collector", "fluent_bit", "vector", "curl"],
        "elastic": ["filebeat", "logstash", "fluent_bit", "vector", "curl"],
        "syslog": ["rsyslog", "syslog_ng", "fluent_bit", "vector", "test"]}


def test_the_urls_are_the_ones_the_server_answers_on():
    found = doors(endpoints.catalog("https://trailgrep.example.com", "cr_abc"))
    base = "https://trailgrep.example.com"
    assert found["http"]["url"] == base + "/v1/collect/http/cr_abc"
    assert found["splunk_hec"]["url"] == base + "/services/collector/event"
    assert found["splunk_hec"]["raw_url"] == base + "/services/collector/raw"
    assert found["otlp"]["url"] == base + "/v1/collect/otlp/cr_abc/v1/logs"
    assert found["otlp"]["url_template"] == base + "/v1/collect/otlp/<receiver_id>/v1/logs"
    assert found["elastic"]["url"] == base + "/v1/collect/elastic/cr_abc"
    assert found["elastic"]["bulk_url"] == base + "/v1/collect/elastic/cr_abc/_bulk"
    assert found["syslog"]["address"] == "trailgrep.example.com:5514"
    assert found["syslog"]["protocol"] == "tcp" and found["syslog"]["listener_id"] is None
    assert found["syslog"]["manage"] == "/v1/intake/listeners"


# -- placeholders ------------------------------------------------------------------------


def test_without_an_address_or_a_receiver_the_snippets_have_placeholders():
    catalog = endpoints.catalog(None)
    assert catalog["base_url"] == "http://<host>:8280"
    for door, item in snippets(catalog):
        assert "<host>" in item["text"], (door, item["id"])
        if door in ("http", "otlp", "elastic"):
            assert "<receiver_id>" in item["text"], (door, item["id"])
        else:
            assert "<receiver_id>" not in item["text"], (door, item["id"])
        if door == "syslog":
            assert "<token>" not in item["text"]     # syslog has no token on the wire
        else:
            assert "<token>" in item["text"], (door, item["id"])


def test_a_known_address_and_receiver_are_filled_in_and_the_token_never_is(app, api, push):
    made, token, receiver = push
    answer = api("GET", "%s?receiver_id=%s" % (URL, receiver))
    assert answer.status == 200
    catalog = answer.json_body()
    assert catalog["receiver_id"] == receiver
    assert token not in json.dumps(catalog)
    for door, item in snippets(catalog):
        assert "trailgrep.example.com" in item["text"], (door, item["id"])
        assert "<host>" not in item["text"], (door, item["id"])
        if door in ("http", "otlp", "elastic"):
            assert receiver in item["text"] and "<receiver_id>" not in item["text"]
        if door != "syslog":
            assert "<token>" in item["text"]
    # The template keeps the placeholder, for a page that fills it in itself.
    assert "<receiver_id>" in doors(catalog)["otlp"]["url_template"]


@pytest.mark.parametrize("public_url, host, port, tls", [
    ("https://logs.example.com", "logs.example.com", 443, "On"),
    ("http://logs.example.com", "logs.example.com", 80, "Off"),
    ("https://logs.example.com:8443/", "logs.example.com", 8443, "On"),
    ("http://10.0.0.5:8280", "10.0.0.5", 8280, "Off"),
])
def test_host_port_and_tls_follow_the_public_url(public_url, host, port, tls):
    catalog = endpoints.catalog(public_url, "cr_abc")
    for door in ("otlp", "elastic", "splunk_hec"):
        text = snippet(catalog, door, "fluent_bit")["text"]
        fields = dict(fluent_bit_fields(text))
        assert (fields["Host"], fields["Port"], fields["Tls"]) == (host, str(port), tls)
    assert doors(catalog)["syslog"]["address"] == "%s:5514" % (host,)
    assert catalog["base_url"] == public_url.rstrip("/")


def test_naming_a_receiver_that_is_not_there(api, push):
    answer = api("GET", URL + "?receiver_id=cr_missing")
    assert answer.status == 404
    assert "GET /v1/connections" in answer.json_body()["error"]["message"]
    for bad in ("has%20space", "a/b", "x" * 129, "%3Cscript%3E"):
        answer = api("GET", "%s?receiver_id=%s" % (URL, bad))
        assert answer.status == 400, bad
        error = answer.json_body()["error"]
        assert error["field"] == "receiver_id" and "cr_01J" in error["message"]


def test_a_listener_puts_its_port_and_protocol_into_the_syslog_snippets(api, push):
    _, _, receiver = push
    created = api("POST", "/v1/intake/listeners", {
        "name": "edge", "protocol": "udp", "port": 6601, "receiver_id": receiver})
    assert created.status == 201
    listener = created.json_body()["id"]
    catalog = api("GET", "%s?listener_id=%s" % (URL, listener)).json_body()
    syslog = doors(catalog)["syslog"]
    assert (syslog["protocol"], syslog["address"], syslog["listener_id"]) == (
        "udp", "trailgrep.example.com:6601", listener)
    assert 'protocol="udp"' in snippet(catalog, "syslog", "rsyslog")["text"]
    assert 'port="6601"' in snippet(catalog, "syslog", "rsyslog")["text"]
    assert "nc -u -w1 trailgrep.example.com 6601" in snippet(catalog, "syslog", "test")["text"]
    assert dict(fluent_bit_fields(snippet(catalog, "syslog", "fluent_bit")["text"]))[
        "Mode"] == "udp"
    assert 'mode = "udp"' in snippet(catalog, "syslog", "vector")["text"]
    assert "framing" not in snippet(catalog, "syslog", "vector")["text"]

    assert api("GET", URL + "?listener_id=lsn_missing").status == 404


def test_the_syslog_snippets_for_tcp_and_tls():
    tcp = endpoints.catalog("https://trailgrep.example.com")
    text = snippet(tcp, "syslog", "rsyslog")["text"]
    assert 'TCP_Framing="octet-counted"' in text and "StreamDriver" not in text
    assert 'transport("tcp") port(5514)' in snippet(tcp, "syslog", "syslog_ng")["text"]
    assert 'framing.method = "newline_delimited"' in snippet(tcp, "syslog", "vector")["text"]

    tls = endpoints.catalog("https://trailgrep.example.com", None,
                            {"id": "lsn_1", "protocol": "tls", "port": 6514})
    text = snippet(tls, "syslog", "rsyslog")["text"]
    assert 'StreamDriver="gtls"' in text and 'StreamDriverPermittedPeers="trailgrep.example.com"' \
        in text and "DefaultNetstreamDriverCAFile" in text
    assert 'transport("tls") port(6514) tls(' in snippet(tls, "syslog", "syslog_ng")["text"]
    assert dict(fluent_bit_fields(snippet(tls, "syslog", "fluent_bit")["text"]))["Tls"] == "On"
    assert "tls.enabled = true" in snippet(tls, "syslog", "vector")["text"]
    assert "openssl s_client -quiet -connect trailgrep.example.com:6514" in snippet(
        tls, "syslog", "test")["text"]


def test_the_catalogue_needs_the_intake_service(app, api):
    del app.services["intake"]
    assert api("GET", URL).status == 503


# -- well formed, each in its own language -----------------------------------------------


@pytest.mark.parametrize("name, catalog", VARIANTS, ids=IDS)
def test_yaml_snippets_are_yaml(name, catalog):
    found = snippets(catalog, "yaml")
    assert [(door, item["id"]) for door, item in found] == [("otlp", "otel_collector"),
                                                            ("elastic", "filebeat")]
    collector = yaml.safe_load(snippet(catalog, "otlp", "otel_collector")["text"])
    exporter = collector["exporters"]["otlphttp/trailgrep"]
    assert exporter["logs_endpoint"] == doors(catalog)["otlp"]["url"]
    assert exporter["headers"] == {"Authorization": "Bearer <token>"}
    assert exporter["compression"] == "gzip" and exporter["encoding"] == "proto"
    assert collector["service"]["pipelines"]["logs"] == {
        "receivers": ["otlp"], "exporters": ["otlphttp/trailgrep"]}
    assert set(collector["receivers"]["otlp"]["protocols"]) == {"grpc", "http"}

    beat = yaml.safe_load(snippet(catalog, "elastic", "filebeat")["text"])
    output = beat["output.elasticsearch"]
    assert output["api_key"] == "trailgrep:<token>"
    # The port is always written out: a Beat given none assumes 9200.
    (host,) = output["hosts"]
    assert re.match(r"^https?://[^/:]+:\d+$", host), host
    assert doors(catalog)["elastic"]["url"].endswith(output["path"])
    assert host.rsplit(":", 1)[0] == re.sub(r":\d+$", "", catalog["base_url"])
    assert beat["setup.template.enabled"] is False and beat["setup.ilm.enabled"] is False


_TOML_KEY = r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*"
_TOML_STRING = r'"(?:[^"\\]|\\.)*"'
_TOML_VALUE = r"(?:%s|true|false|\d+|\[(?:%s(?:, %s)*)?\])" % (
    _TOML_STRING, _TOML_STRING, _TOML_STRING)
_TOML_TABLE = re.compile(r"^\[(%s)\]$" % (_TOML_KEY,))
_TOML_PAIR = re.compile(r"^(%s) = (%s)$" % (_TOML_KEY, _TOML_VALUE))


def toml_tables(text):
    """The tables of a snippet as `{table: {key: raw value}}`. Python 3.9 has no TOML
    reader, so this takes the small part of TOML the snippets use and refuses the
    rest: tables, and `key = value` with a string, a number, a boolean or a list of
    strings."""
    tables = {}
    current = None
    for number, line in enumerate(text.split("\n"), 1):
        if not line:
            continue
        table = _TOML_TABLE.match(line)
        if table:
            assert table.group(1) not in tables, "line %d: table twice" % (number,)
            current = tables.setdefault(table.group(1), {})
            continue
        pair = _TOML_PAIR.match(line)
        assert pair, "line %d is not TOML this test knows: %r" % (number, line)
        assert current is not None, "line %d: a key before any table" % (number,)
        assert pair.group(1) not in current, "line %d: key twice" % (number,)
        current[pair.group(1)] = pair.group(2)
    return tables


@pytest.mark.parametrize("name, catalog", VARIANTS, ids=IDS)
def test_toml_snippets_are_toml(name, catalog):
    found = snippets(catalog, "toml")
    assert len(found) == 5
    for door, item in found:
        tables = toml_tables(item["text"])
        (sink,) = [table for table in tables if table.count(".") == 1]
        assert sink.startswith("sinks.trailgrep"), (door, sink)
        assert "type" in tables[sink] and "inputs" in tables[sink], door
        for table in tables:
            assert table == sink or table.startswith(sink + "."), (door, table)
    found = doors(catalog)
    vector = toml_tables(snippet(catalog, "otlp", "vector")["text"])
    assert vector["sinks.trailgrep_otlp.protocol"]["uri"] == '"%s"' % (found["otlp"]["url"],)
    assert vector["sinks.trailgrep_otlp.protocol"]["auth.token"] == '"<token>"'
    vector = toml_tables(snippet(catalog, "elastic", "vector")["text"])["sinks.trailgrep_es"]
    assert vector["endpoints"] == '["%s"]' % (found["elastic"]["url"],)
    assert vector["auth.password"] == '"<token>"'
    vector = toml_tables(snippet(catalog, "splunk_hec", "vector")["text"])["sinks.trailgrep_hec"]
    assert vector["endpoint"] == '"%s"' % (catalog["base_url"],)
    assert vector["default_token"] == '"<token>"'
    vector = toml_tables(snippet(catalog, "syslog", "vector")["text"])["sinks.trailgrep_syslog"]
    assert vector["address"] == '"%s"' % (found["syslog"]["address"],)


def test_the_toml_checker_refuses_what_is_not_toml():
    assert toml_tables('[a.b]\nkey = "v"\nlist = ["x", "y"]\non = true\nn = 5') == {
        "a.b": {"key": '"v"', "list": '["x", "y"]', "on": "true", "n": "5"}}
    for broken in ('key = "v"', '[a]\nkey = v', '[a]\nkey: "v"', '[a]\nk = "v"\nk = "w"',
                   '[a]\nk = "unclosed', "[a]\n[a]", '[a]\nk = ["x" "y"]', "[a b]"):
        with pytest.raises(AssertionError):
            toml_tables(broken)


_FLUENT_BIT = re.compile(r"^    ([A-Za-z_]+) +(\S.*)$")


def fluent_bit_fields(text):
    """The `(key, value)` pairs of a Fluent Bit classic-format section: a `[OUTPUT]`
    line, then one indented `Key  value` per line."""
    lines = text.split("\n")
    assert lines[0] == "[OUTPUT]", lines[0]
    pairs = []
    for line in lines[1:]:
        match = _FLUENT_BIT.match(line)
        assert match, "not a Fluent Bit setting: %r" % (line,)
        pairs.append((match.group(1), match.group(2)))
    return pairs


@pytest.mark.parametrize("name, catalog", VARIANTS, ids=IDS)
def test_fluent_bit_snippets_are_one_output_section(name, catalog):
    found = snippets(catalog, "ini")
    assert [door for door, _ in found] == DOORS
    plugins = {}
    for door, item in found:
        assert item["id"] == "fluent_bit"
        pairs = fluent_bit_fields(item["text"])
        keys = [key.lower() for key, _ in pairs]
        assert keys[:2] == ["name", "match"], door
        # `Header` may repeat in Fluent Bit; nothing else does here.
        assert len(keys) == len(set(keys)), door
        plugins[door] = pairs[0][1]
        fields = dict(pairs)
        assert fields["Host"] == doors(catalog)["syslog"]["address"].rsplit(":", 1)[0]
    assert plugins == {"http": "http", "splunk_hec": "splunk", "otlp": "opentelemetry",
                       "elastic": "es", "syslog": "syslog"}
    fields = dict(fluent_bit_fields(snippet(catalog, "otlp", "fluent_bit")["text"]))
    assert doors(catalog)["otlp"]["url"].endswith(fields["Logs_uri"])
    assert fields["Header"] == "Authorization Bearer <token>"
    fields = dict(fluent_bit_fields(snippet(catalog, "elastic", "fluent_bit")["text"]))
    assert doors(catalog)["elastic"]["url"].endswith(fields["Path"])
    assert fields["HTTP_Passwd"] == "<token>" and fields["Suppress_Type_Name"] == "On"
    fields = dict(fluent_bit_fields(snippet(catalog, "splunk_hec", "fluent_bit")["text"]))
    assert fields["Splunk_Token"] == "<token>"


def test_the_fluent_bit_checker_refuses_what_is_not_a_section():
    for broken in ("Name es", "[OUTPUT]\nName es", "[OUTPUT]\n    Name", "[INPUT]\n    Name es",
                   "[OUTPUT]\n    Name = es\n    bad-key x"):
        with pytest.raises(AssertionError):
            fluent_bit_fields(broken)


@pytest.mark.parametrize("name, catalog", VARIANTS, ids=IDS)
def test_brackets_and_quotes_balance_in_the_other_snippets(name, catalog):
    """Logstash, rsyslog and syslog-ng have no reader here. This catches a lost brace
    or quote and nothing more."""
    found = [item for language in ("logstash", "rsyslog", "syslog-ng")
             for item in snippets(catalog, language)]
    assert len(found) == 3
    for door, item in found:
        text = item["text"]
        assert text.count('"') % 2 == 0, (door, item["id"])
        for opening, closing in ("()", "{}", "[]"):
            depth = 0
            for letter in text:
                depth += (letter == opening) - (letter == closing)
                assert depth >= 0, (door, item["id"])
            assert depth == 0, (door, item["id"], opening)
    logstash = snippet(catalog, "elastic", "logstash")["text"]
    assert 'hosts => ["%s"]' % (doors(catalog)["elastic"]["url"],) in logstash
    assert 'password => "<token>"' in logstash and 'data_stream => "false"' in logstash


@pytest.mark.parametrize("name, catalog", VARIANTS, ids=IDS)
def test_shell_snippets_pass_the_shells_syntax_check(name, catalog):
    """`sh -n` reads the commands and runs none of them."""
    if not os.path.exists("/bin/sh"):
        pytest.skip("no /bin/sh here")
    found = snippets(catalog, "sh")
    assert len(found) == 5
    for door, item in found:
        checked = subprocess.run(["/bin/sh", "-n"], input=item["text"].encode("utf-8"),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
        assert checked.returncode == 0, (door, item["id"], checked.stderr)
        assert not item["text"].endswith("\\"), (door, item["id"])


# -- what the snippets send is what the doors take ---------------------------------------


def test_the_otlp_curl_payload_is_stored(app, api, svc, push, clock):
    _, token, receiver = push
    text = snippet(endpoints.catalog(None, receiver), "otlp", "curl")["text"]
    assert "/v1/collect/otlp/%s/v1/logs'" % (receiver,) in text
    assert "-H 'Authorization: Bearer <token>'" in text
    (payload,) = re.findall(r"-d '([^']+)'", text.replace("\n", ""))
    json.loads(payload)
    sent = api("POST", "/v1/collect/otlp/%s/v1/logs" % (receiver,),
               body=payload.encode("utf-8"),
               headers=dict(bearer(token), **{"Content-Type": "application/json"}))
    assert (sent.status, sent.json_body()) == (200, {})
    (event,) = indexed(app, svc, clock)
    assert event["body"] == "hello from curl" and event["severity_text"] == "INFO"
    assert event["resource"] == {"service.name": "checkout"}
    assert event["time"] == "2026-12-24T10:00:00Z"


def test_the_elastic_curl_payload_is_stored(app, api, svc, push, clock):
    _, token, receiver = push
    text = snippet(endpoints.catalog(None, receiver), "elastic", "curl")["text"]
    assert "/v1/collect/elastic/%s/_bulk'" % (receiver,) in text
    assert text.startswith("printf '%s\\n' ")
    lines = re.findall(r"'(\{[^']+\})'", text)
    assert len(lines) == 2
    body = "".join(line + "\n" for line in lines).encode("utf-8")   # what printf writes
    sent = api("POST", "/v1/collect/elastic/%s/_bulk" % (receiver,), body=body,
               headers=dict(bearer(token), **{"Content-Type": "application/x-ndjson"}))
    assert sent.status == 200 and sent.json_body()["errors"] is False
    (event,) = indexed(app, svc, clock)
    assert event["message"] == "hello from curl" and event["user"] == "alice"
    assert event["elastic"]["index"] == "logs"


def test_the_syslog_test_line_is_a_valid_rfc5424_line(app, api, svc, syslog_push, intake,
                                                     clock):
    _, _, receiver = syslog_push
    text = snippet(endpoints.catalog(None), "syslog", "test")["text"]
    (line,) = re.findall(r"echo '([^']+)'", text)
    created = api("POST", "/v1/intake/listeners", {
        "name": "edge", "protocol": "udp", "port": 5514, "receiver_id": receiver})
    assert created.status == 201
    intake.start()
    (listener,) = intake.listeners.running()
    listener.datagram(line.encode("utf-8") + b"\n", "192.0.2.7")
    intake.tick(clock.now)
    (event,) = indexed(app, svc, clock, syslog_push[0]["index"])
    assert event["message"] == "hello over syslog"
    assert event["_time"].startswith("2026-12-24T10:00:00")
    assert event["syslog"]["peer"] == "192.0.2.7"


@pytest.mark.parametrize("scheme", ["ApiKey", "Basic"])
def test_the_credentials_the_elastic_snippets_send_are_accepted(api, push, scheme):
    """Filebeat sends `api_key` base64-encoded as ApiKey; Logstash, Fluent Bit and
    Vector send the user and password as Basic. The name before the colon is the one
    the snippets use."""
    import base64
    _, token, receiver = push
    pair = base64.b64encode(("%s:%s" % (endpoints.USER, token)).encode("utf-8"))
    headers = {"Authorization": "%s %s" % (scheme, pair.decode("ascii"))}
    answer = api("GET", "/v1/collect/elastic/%s" % (receiver,), headers=headers)
    assert answer.status == 200 and answer.json_body()["version"]["number"]
    wrong = base64.b64encode(b"trailgrep:not-the-token").decode("ascii")
    refused = api("GET", "/v1/collect/elastic/%s" % (receiver,),
                  headers={"Authorization": "%s %s" % (scheme, wrong)})
    assert refused.status == 401 and token not in refused.data().decode("utf-8")


# -- the documentation shows the same text -----------------------------------------------


def page(name):
    with io.open(os.path.join(DOCS, name), encoding="utf-8") as handle:
        return handle.read()


def test_the_documentation_has_a_page_per_family_and_an_index():
    assert sorted(os.listdir(DOCS)) == ["elastic.md", "index.md", "opentelemetry.md",
                                        "syslog.md"]
    index = page("index.md")
    for name in ("syslog.md", "opentelemetry.md", "elastic.md"):
        assert "(%s)" % (name,) in index, name
        text = page(name)
        assert "## The shortest example" in text, name
        assert ("<token>" in text) == (name != "syslog.md"), name   # syslog has no token
    for name in os.listdir(DOCS):
        assert "not run against" in page(name) or "was run against" in page(name), name


@pytest.mark.parametrize("door", sorted(PAGES))
def test_the_documentation_shows_the_snippets_the_api_returns(door):
    """The pages are written for a server reached over HTTPS at `<host>`, with the
    default syslog listener."""
    catalog = endpoints.catalog("https://<host>")
    text = page(PAGES[door])
    for item in doors(catalog)[door]["snippets"]:
        block = "```%s\n%s\n```" % (FENCE[item["language"]], item["text"])
        assert block in text, "%s is missing the %s snippet as the API returns it" % (
            PAGES[door], item["id"])


def test_the_documentation_never_shows_something_that_looks_like_a_real_token():
    for name in os.listdir(DOCS):
        assert not re.search(r"\bprl_[A-Za-z0-9_-]{16,}", page(name)), name

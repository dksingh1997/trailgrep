"""Network sources read from files: nginx, Apache and Fastly access logs, Suricata EVE,
the Zeek logs and Google Cloud VPC Flow Logs."""

import copy

import pytest

from trailgrep.core import flatten
from trailgrep.sources import get_source, source_records
from trailgrep.sources import _accesslog, _zeek, fastly_http

CONN_HEADER = [
    "#separator \\x09",
    "#set_separator\t,",
    "#empty_field\t(empty)",
    "#unset_field\t-",
    "#path\tconn",
    "#open\t2025-12-05-16-38-23",
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration"
    "\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory"
    "\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\tip_proto",
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount"
    "\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]\tcount",
]
CONN_ROW = ("1747147647.668533\tCgnovV3tXhiyU385S\t192.168.1.8\t52917\t203.0.113.212\t80\ttcp"
            "\thttp\t0.098478\t71\t377\tSF\tT\tF\t0\tShADadFf\t6\t335\t4\t549\t-\t6")


def ecs_of(source_id, record):
    return {path: leaves[0] for path, leaves in
            flatten(get_source(source_id).normalize(record)).items()}


def parsed(source_id, index):
    source = get_source(source_id)
    records = list(source_records(source, [copy.deepcopy(source.samples[index])]))
    assert len(records) == 1
    return records[0]


def lines(*texts):
    return [{"message": text} for text in texts]


# -- access logs ----------------------------------------------------------------------


def test_combined_log_line_uses_the_nginx_variable_names():
    event = _accesslog.parse_combined(
        '198.51.100.24 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" '
        '200 2326 "http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)"')
    assert event == {
        "remote_addr": "198.51.100.24", "remote_user": "frank",
        "time_local": "10/Oct/2000:13:55:36 -0700", "timestamp": "2000-10-10T20:55:36Z",
        "request": "GET /apache_pb.gif HTTP/1.0", "request_method": "GET",
        "request_uri": "/apache_pb.gif", "server_protocol": "HTTP/1.0", "status": 200,
        "body_bytes_sent": 2326, "http_referer": "http://www.example.com/start.html",
        "http_user_agent": "Mozilla/4.08 [en] (Win98; I ;Nav)"}


def test_combined_log_variants():
    common = _accesslog.parse_combined(
        '198.51.100.24 - - [20/Dec/2026:11:12:30 +0000] "GET / HTTP/1.1" 200 12')
    assert common["status"] == 200 and "http_user_agent" not in common
    vhost = _accesslog.parse_combined(
        'www.example.com:443 198.51.100.24 - - [20/Dec/2026:11:12:30 +0000] "GET / HTTP/1.1" '
        '200 12 "-" "curl/8.5.0"')
    assert vhost["server_name"] == "www.example.com" and vhost["server_port"] == 443
    assert vhost["remote_addr"] == "198.51.100.24"
    extra = _accesslog.parse_combined(
        '198.51.100.24 - - [20/Dec/2026:11:12:30 +0000] "GET / HTTP/1.1" 200 12 "-" '
        '"curl/8.5.0" 0.004 "upstream"')
    assert extra["extra"] == ["0.004", "upstream"]
    # A request that is not HTTP (a TLS handshake on a plain port) keeps its bytes.
    handshake = _accesslog.parse_combined(
        '198.51.100.24 - - [20/Dec/2026:11:12:30 +0000] "\\x16\\x03\\x01" 400 157 "-" "-"')
    assert handshake["request"] == "\\x16\\x03\\x01" and "request_method" not in handshake
    assert handshake["status"] == 400


@pytest.mark.parametrize("line", [
    "garbage",
    '198.51.100.24 - - [nonsense] "GET / HTTP/1.1" 200 12 "-" "-"',
    '198.51.100.24 - - [20/Dec/2026:11:12:30 +0000] "GET / HTTP/1.1"',
    '198.51.100.24 - - [20/Dec/2026:11:12:30 +0000] "GET / HTTP/1.1" abc 12',
    "[20/Dec/2026:11:12:30 +0000]",
])
def test_lines_that_are_not_access_log_lines_are_kept_as_text(line):
    assert _accesslog.parse_combined(line) == {"message": line}
    for source_id in ("nginx:access", "apache:access", "fastly:http"):
        assert list(source_records(get_source(source_id), lines(line))) == [{"message": line}]
        assert get_source(source_id).normalize({"message": line}) == {}


def test_nginx_and_apache_normalise_requests():
    ok = ecs_of("nginx:access", parsed("nginx:access", 0))
    assert ok["user.name"] == "alice" and ok["source.ip"] == "198.51.100.24"
    assert ok["event.action"] == "GET" and ok["event.outcome"] == "success"
    assert ok["url.path"] == "/admin/users" and ok["http.response.status_code"] == 200
    missing = ecs_of("nginx:access", parsed("nginx:access", 1))
    assert missing == {
        "event.action": "POST", "event.outcome": "failure", "event.provider": "nginx",
        "source.ip": "203.0.113.80", "user_agent.original": "python-requests/2.31.0",
        "url.path": "/wp-login.php", "http.request.method": "POST",
        "http.response.status_code": 404, "error.code": "404"}
    handshake = ecs_of("nginx:access", parsed("nginx:access", 2))
    assert handshake["event.outcome"] == "failure" and "event.action" not in handshake
    vhost = ecs_of("apache:access", parsed("apache:access", 2))
    assert vhost["event.provider"] == "apache" and vhost["url.domain"] == "www.example.com"
    assert vhost["event.outcome"] == "success"  # a redirect is not a failure
    assert vhost["resource.name"] == "www.example.com" and vhost["resource.type"] == "host"
    assert get_source("nginx:access").key_regex is None


def test_fastly_reads_json_and_the_default_text_format():
    as_json = fastly_http.parse_line(get_source("fastly:http").samples[0]["message"])
    assert as_json["client_ip"] == "198.51.100.24" and as_json["response_status"] == 200
    assert as_json["fastly_is_edge"] is True
    as_text = fastly_http.parse_line(get_source("fastly:http").samples[2]["message"])
    assert as_text["remote_addr"] == "203.0.113.80" and as_text["status"] == 403
    assert fastly_http.parse_line("") is None
    hit = ecs_of("fastly:http", parsed("fastly:http", 0))
    assert hit["url.domain"] == "www.example.com" and hit["url.path"] == "/assets/app.js"
    assert hit["event.outcome"] == "success" and hit["event.provider"] == "fastly"
    error = ecs_of("fastly:http", parsed("fastly:http", 1))
    assert error["event.outcome"] == "failure" and error["http.response.status_code"] == 503
    text = ecs_of("fastly:http", parsed("fastly:http", 2))
    assert text["http.response.status_code"] == 403 and text["url.path"] == "/admin"


# -- Suricata -------------------------------------------------------------------------


def test_suricata_event_types():
    source = get_source("suricata:eve")
    assert source.default_format == "jsonl" and source.parse_line is None
    alert = ecs_of("suricata:eve", source.samples[0])
    assert alert["event.action"].startswith("ET HUNTING GENERIC SUSPICIOUS POST")
    assert alert["event.outcome"] == "success"  # the traffic was allowed through
    assert alert["source.ip"] == "192.168.2.14" and alert["destination.port"] == 80
    assert alert["network.transport"] == "tcp"
    http = ecs_of("suricata:eve", source.samples[1])
    assert http["http.request.method"] == "POST" and http["http.response.status_code"] == 200
    assert http["url.path"] == "/"
    flow = ecs_of("suricata:eve", source.samples[2])
    assert flow["event.action"] == "flow" and "event.outcome" not in flow
    dns = ecs_of("suricata:eve", source.samples[3])
    assert dns["event.action"] == "dns.query" and dns["dns.response_code"] == "NXDOMAIN"
    assert dns["dns.question.name"] == "x7f3k2q9.tunnel.example.com"
    assert dns["dns.question.type"] == "TXT" and dns["event.outcome"] == "failure"


def test_suricata_blocked_alerts_dns_v3_and_tls():
    blocked = copy.deepcopy(get_source("suricata:eve").samples[0])
    blocked["alert"]["action"] = "blocked"
    assert ecs_of("suricata:eve", blocked)["event.outcome"] == "failure"
    version3 = {"event_type": "dns", "proto": "UDP", "src_ip": "10.0.1.25", "dest_ip": "10.0.0.2",
                "dns": {"version": 3, "type": "request",
                        "queries": [{"rrname": "www.example.com.", "rrtype": "A"}]}}
    question = ecs_of("suricata:eve", version3)
    assert question["dns.question.name"] == "www.example.com"
    assert question["dns.question.type"] == "A" and "event.outcome" not in question
    tls = {"event_type": "tls", "proto": "TCP", "src_ip": "10.0.1.25", "dest_ip": "203.0.113.80",
           "dest_port": 443, "tls": {"sni": "c2.example.net", "version": "TLS 1.3"}}
    assert ecs_of("suricata:eve", tls)["url.domain"] == "c2.example.net"
    assert get_source("suricata:eve").normalize({"no": "event_type"}) == {}


# -- Zeek -----------------------------------------------------------------------------


def test_zeek_tsv_file_is_read_with_its_header():
    out = list(source_records(get_source("zeek:conn"),
                              lines(*(CONN_HEADER + [CONN_ROW, "#close\t2025-12-05-16-38-23"]))))
    assert len(out) == 1
    event = out[0]
    # The parser ingest uses names the log `src_path`, the name ingest gives `_path`.
    assert event["src_path"] == "conn" and event["ts"] == 1747147647.668533
    assert event["id.orig_h"] == "192.168.1.8" and event["id.resp_p"] == 80
    assert event["duration"] == 0.098478 and event["orig_bytes"] == 71
    assert event["local_orig"] is True and event["local_resp"] is False
    assert "tunnel_parents" not in event  # "-" means unset
    # The dotted column names become nested paths, as in Zeek's JSON output.
    assert flatten(event)["id.orig_h"] == ["192.168.1.8"]
    assert ecs_of("zeek:conn", event) == ecs_of("zeek:conn", {"message": CONN_ROW})


def test_zeek_tsv_types_sets_and_separators():
    parser = _zeek.TsvLines("notice")
    for header in ("#separator |", "#set_separator|;", "#empty_field|EMPTY", "#unset_field|NIL",
                   "#path|weird", "#fields|ts|note|actions|msg|n|dropped|tags",
                   "#types|time|enum|set[enum]|string|count|bool|vector[string]"):
        assert parser(header) is None
    event = parser("1427726759.5|SSH::Password_Guessing|A;B|a\\x7cb|NIL|T|EMPTY")
    assert event == {"ts": 1427726759.5, "note": "SSH::Password_Guessing", "actions": ["A", "B"],
                     "msg": "a|b", "dropped": True, "tags": [], "_path": "weird"}
    # A value that does not fit its declared type is kept as text.
    assert parser("soon|x|A|m|many|maybe|EMPTY") == {
        "ts": "soon", "note": "x", "actions": ["A"], "msg": "m", "n": "many",
        "dropped": "maybe", "tags": [], "_path": "weird"}
    # The wrong number of columns is not guessed at.
    assert parser("1|2|3") == {"message": "1|2|3"}


def test_zeek_lines_without_a_header():
    conn = get_source("zeek:conn")
    # The documented columns of conn.log are known, with and without `ip_proto`.
    assert conn.parse_line(CONN_ROW)["conn_state"] == "SF"
    older = CONN_ROW.rsplit("\t", 1)[0]
    assert conn.parse_line(older)["resp_ip_bytes"] == 549
    assert "ip_proto" not in conn.parse_line(older)
    assert conn.parse_line(CONN_HEADER[6]) is None and conn.parse_line("") is None
    # dns.log has no built-in column list: without its header a row stays text.
    row = "1797767430.552019\tCtPZjS20MLrsMUOJi2\t10.0.1.25\t53211\t10.0.0.2\t53\tudp"
    assert get_source("zeek:dns").parse_line(row) == {"message": row}
    assert get_source("zeek:dns").parse_line("{broken json") == {"message": "{broken json"}


def test_zeek_json_lines_and_each_log():
    dns = ecs_of("zeek:dns", parsed("zeek:dns", 2))
    assert dns["event.action"] == "dns.query" and dns["dns.response_code"] == "NXDOMAIN"
    assert dns["dns.question.type"] == "TXT" and dns["event.outcome"] == "failure"
    assert dns["source.ip"] == "10.0.1.25" and dns["destination.port"] == 53
    assert dns["network.transport"] == "udp"
    http = ecs_of("zeek:http", parsed("zeek:http", 1))
    assert http["http.request.method"] == "POST" and http["url.path"] == "/admin/login"
    assert http["url.domain"] == "intranet.example.com" and http["user.name"] == "admin"
    assert http["event.outcome"] == "failure" and http["error.message"] == "Forbidden"
    ssl = ecs_of("zeek:ssl", parsed("zeek:ssl", 1))
    assert ssl["event.action"] == "tls.handshake" and ssl["event.outcome"] == "failure"
    assert ssl["url.domain"] == "c2.example.net"
    refused = ecs_of("zeek:conn", parsed("zeek:conn", 2))
    assert refused["event.outcome"] == "failure" and refused["error.code"] == "REJ"
    assert refused["event.action"] == "connection"  # no service was recognised


def test_zeek_http_host_is_split_into_the_domain_and_the_port():
    # The Host header as the client sent it: an entity page for the domain has to find
    # the event whether or not the client named a port.
    event = dict(parsed("zeek:http", 1), host="Intranet.Example.com:8080")
    fields = ecs_of("zeek:http", event)
    assert fields["url.domain"] == "intranet.example.com" and fields["url.port"] == 8080
    assert fields["resource.name"] == "intranet.example.com"
    assert event["host"] == "Intranet.Example.com:8080"  # the raw field is left as written
    address = ecs_of("zeek:http", dict(event, host="198.51.100.25:8080"))
    assert address["url.domain"] == "198.51.100.25" and address["url.port"] == 8080
    six = ecs_of("zeek:http", dict(event, host="[2001:db8::1]:8443"))
    assert six["url.domain"] == "2001:db8::1" and six["url.port"] == 8443
    bare = ecs_of("zeek:http", dict(event, host="2001:db8::1"))
    assert bare["url.domain"] == "2001:db8::1" and "url.port" not in bare
    plain = ecs_of("zeek:http", dict(event, host="intranet.example.com"))
    assert plain["url.domain"] == "intranet.example.com" and "url.port" not in plain
    odd = ecs_of("zeek:http", dict(event, host="intranet.example.com:http"))
    assert odd["url.domain"] == "intranet.example.com:http" and "url.port" not in odd


def test_zeek_dns_names_are_lower_cased_and_the_query_is_kept_as_written():
    event = dict(parsed("zeek:dns", 0), query="WWW.Example.COM.")
    fields = ecs_of("zeek:dns", event)
    assert fields["dns.question.name"] == "www.example.com"
    assert fields["resource.name"] == "www.example.com"
    assert event["query"] == "WWW.Example.COM."


def test_zeek_notice_uses_src_and_dst_when_there_is_no_connection():
    guessing = parsed("zeek:notice", 0)
    assert guessing["note"] == "SSH::Password_Guessing" and guessing["src"] == "192.168.56.1"
    assert guessing["actions"] == ["Notice::ACTION_EMAIL", "Notice::ACTION_LOG"]
    assert guessing["email-dest"] == ["ssh_alerts@example.net"]
    assert guessing["suppress_for"] == 3600.0 and guessing["dropped"] is False
    assert ecs_of("zeek:notice", guessing) == {
        "event.provider": "zeek", "event.action": "SSH::Password_Guessing",
        "source.ip": "192.168.56.1"}
    dropped = dict(guessing, dropped=True)
    assert ecs_of("zeek:notice", dropped)["event.outcome"] == "failure"


def test_any_zeek_source_recognises_the_other_logs():
    # A folder that mixes logs under one source still gets the right fields.
    dns_event = parsed("zeek:dns", 0)
    assert ecs_of("zeek:conn", dns_event) == ecs_of("zeek:dns", dns_event)
    streaming = dict(parsed("zeek:http", 0), _path="http")
    assert ecs_of("zeek:ssl", streaming)["http.request.method"] == "GET"
    assert get_source("zeek:conn").normalize({"unrelated": 1}) == {}


# -- Google Cloud VPC Flow Logs ---------------------------------------------------------


def test_gcp_vpcflow_names_the_reporting_instance():
    source = get_source("gcp:vpcflow")
    egress = ecs_of("gcp:vpcflow", source.samples[0])
    assert egress == {
        "event.action": "flow", "event.provider": "compute.googleapis.com",
        "source.ip": "10.128.0.12", "source.port": 51022, "destination.ip": "203.0.113.80",
        "destination.port": 443, "network.transport": "tcp", "cloud.provider": "gcp",
        "cloud.account.id": "example-prod", "cloud.region": "us-central1-a",
        "resource.name": "web-01", "resource.type": "gce_instance"}
    ingress = ecs_of("gcp:vpcflow", source.samples[1])
    assert ingress["resource.name"] == "web-01" and ingress["destination.port"] == 22
    assert ecs_of("gcp:vpcflow", source.samples[2])["network.transport"] == "udp"
    # Without instance details the subnet is the resource.
    bare = copy.deepcopy(source.samples[0])
    del bare["jsonPayload"]["src_instance"]
    assert ecs_of("gcp:vpcflow", bare)["resource.type"] == "gce_subnetwork"
    assert source.normalize({"jsonPayload": {"no": "connection"}}) == {}

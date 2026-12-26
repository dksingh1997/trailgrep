"""`trailgrep intake`: the front doors and the syslog listeners.

The catalogue of doors is read from the real app on a data directory. A listener is a
port the server opens, so creating and changing one is tested against a scripted server:
the requests the command sends and what it prints for the answers. Nothing here binds a
port."""

from cli_testlib import API_URL, Cli, Scripted, one_error, session

LISTENER = {
    "id": "lsn_01", "name": "Firewalls", "protocol": "tcp", "host": "0.0.0.0", "port": 5514,
    "receiver_id": "cr_01", "allow": ["198.51.100.0/24"], "tls": None, "enabled": True,
    "created_at": "2026-12-24T09:00:00Z", "updated_at": "2026-12-24T09:00:00Z",
    "max_message_bytes": 262144, "status": "listening", "status_reason": None,
    "last_error": None,
    "counters": {"received": 12, "accepted": 12, "stored": 11, "dropped": {"too_long": 1},
                 "dropped_total": 1, "last_message_at": "2026-12-24T09:59:58.250Z",
                 "connections": 2, "buffered": 0},
}
CONNECTION = {"id": "con_01", "name": "Firewall logs", "method": "push",
              "receiver": {"id": "cr_01"}}


def scripted(tmp_path, *answers):
    transport = Scripted(*answers)
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    cli.transport = transport
    return cli


def remote(cli, *argv):
    return cli.run(*(argv + ("--api-url", API_URL)), data_dir=False)


def sent(cli):
    return [(call["method"], call["path"]) for call in cli.transport.calls]


def push_connection(cli):
    with session(cli) as client:
        return client.connections.create({"source_type": "custom:json", "method": "push",
                                          "name": "App logs"})


# -------------------------------------------------------------------------- endpoints


def test_endpoints_lists_the_doors_of_the_server(tmp_path):
    cli = Cli(tmp_path)
    result = cli.ok("intake", "endpoints")
    lines = result.out.splitlines()
    assert lines[0].split() == ["DOOR", "WHAT", "SEND", "TO", "TOOLS"]
    assert [line.split()[0] for line in lines[1:]] == ["http", "hec", "otlp", "elastic", "syslog"]
    assert "/v1/collect/otlp/<receiver_id>/v1/logs  otel, fluent-bit, vector, curl" in lines[3]
    assert lines[4].endswith("filebeat, logstash, fluent-bit, vector, curl")
    assert lines[5].endswith("rsyslog, syslog-ng, fluent-bit, vector")
    notes = result.err.splitlines()
    assert "--connection ID fills it in" in notes[0]
    assert "no listener was named" in notes[1] and "usual port 5514" in notes[1]

    made = push_connection(cli)
    filled = cli.ok("intake", "endpoints", "--connection", made["id"])
    assert "<receiver_id>" not in filled.out
    assert "/v1/collect/http/%s " % made["receiver"]["id"] in filled.out
    assert "--connection" not in filled.err
    shown = cli.ok("intake", "endpoints", "--connection", made["id"], "--json").json()
    assert shown["receiver_id"] == made["receiver"]["id"] and len(shown["items"]) == 5


def test_a_tool_prints_its_settings_and_nothing_else_on_standard_output(tmp_path):
    cli = Cli(tmp_path)
    made = push_connection(cli)
    with session(cli) as client:
        doors = client.intake.endpoints(receiver_id=made["receiver"]["id"])["items"]
    snippets = {(door["id"], item["id"]): item["text"] for door in doors
                for item in door["snippets"]}

    otel = cli.ok("intake", "endpoints", "--connection", made["id"], "--tool", "otel")
    assert otel.out == snippets[("otlp", "otel_collector")] + "\n"
    assert 'logs_endpoint: "http://127.0.0.1:8280/v1/collect/otlp/%s/v1/logs"' \
        % made["receiver"]["id"] in otel.out
    assert 'Authorization: "Bearer <token>"' in otel.out, "the token is never filled in"
    assert made["receiver"]["token"] not in otel.out + otel.err
    assert "Replace <token> with the token of the connection" in otel.err

    for tool, key in (("filebeat", ("elastic", "filebeat")), ("logstash", ("elastic", "logstash")),
                      ("rsyslog", ("syslog", "rsyslog")), ("syslog-ng", ("syslog", "syslog_ng"))):
        printed = cli.ok("intake", "endpoints", "--connection", made["id"], "--tool", tool)
        assert printed.out == snippets[key] + "\n", tool
    plain = cli.ok("intake", "endpoints", "--tool", "rsyslog")
    assert "<token>" not in plain.err, "syslog has no token on the wire"
    assert "no listener was named" in plain.err

    one = cli.ok("intake", "endpoints", "--connection", made["id"], "--tool", "fluent-bit",
                 "--door", "http")
    assert one.out == snippets[("http", "fluent_bit")] + "\n"
    shown = cli.ok("intake", "endpoints", "--connection", made["id"], "--tool", "fluent-bit",
                   "--door", "http", "--json").json()
    assert [(item["door"], item["language"], item["text"]) for item in shown["items"]] == [
        ("http", "ini", snippets[("http", "fluent_bit")])]


def test_a_tool_that_can_use_several_doors_prints_each_under_a_comment_line(tmp_path):
    cli = Cli(tmp_path)
    result = cli.ok("intake", "endpoints", "--tool", "vector")
    heads = [line for line in result.out.splitlines() if line.startswith("# ")]
    assert heads == ["# http: Vector (http sink)", "# hec: Vector (splunk_hec_logs sink)",
                     "# otlp: Vector (opentelemetry sink)",
                     "# elastic: Vector (elasticsearch sink)", "# syslog: Vector (socket sink)"]
    assert "vector can send through 5 doors: http, hec, otlp, elastic, syslog. --door NAME " \
        "prints one." in result.err
    assert "<receiver_id> stands for the receiver of a push connection" in result.err


def test_endpoints_refuses_what_it_cannot_answer(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("intake", "endpoints", "--door", "syslog"), 2, "Add --tool")
    one_error(cli.run("intake", "endpoints", "--tool", "filebeat", "--door", "syslog"), 2,
              "There are no filebeat settings for the door syslog. It can send to: elastic.")
    one_error(cli.run("intake", "endpoints", "--tool", "nagios"), 2, "--tool")
    missing = one_error(cli.run("intake", "endpoints", "--connection", "con_nope"), 1,
                        "There is no connection with the id con_nope",
                        "`trailgrep connections list` lists them.")
    assert "/v1/" not in missing
    pulled = scripted(tmp_path / "pull", (200, {"id": "con_02", "name": "Okta", "method": "pull"}))
    one_error(remote(pulled, "intake", "endpoints", "--connection", "con_02"), 2,
              "The connection Okta (con_02) has no receiver: it is not a push connection.")
    assert sent(pulled) == [("GET", "/v1/connections/con_02")]


def test_endpoints_asks_for_the_receiver_and_the_listener_it_was_given(tmp_path):
    cli = scripted(tmp_path, (200, CONNECTION), (200, {"items": [{
        "id": "syslog", "title": "Syslog (UDP, TCP, TLS)", "protocol": "udp",
        "address": "trailgrep.example.com:6514", "listener_id": "lsn_01",
        "snippets": [{"id": "rsyslog", "title": "rsyslog (omfwd)", "language": "rsyslog",
                      "text": 'action(type="omfwd" target="trailgrep.example.com" port="6514")'}],
    }], "receiver_id": "cr_01"}))
    result = remote(cli, "intake", "endpoints", "--connection", "con_01", "--listener",
                    "lsn_01", "--tool", "rsyslog")
    assert result.code == 0 and result.err == "", result
    assert result.out == 'action(type="omfwd" target="trailgrep.example.com" port="6514")\n'
    assert sent(cli) == [("GET", "/v1/connections/con_01"), ("GET", "/v1/intake/endpoints")]
    assert cli.transport.calls[1]["query"] == {"receiver_id": "cr_01", "listener_id": "lsn_01"}


# -------------------------------------------------------------------------- listeners


def test_listeners_list_on_a_data_directory_without_any(tmp_path):
    cli = Cli(tmp_path)
    assert cli.ok("intake", "listeners", "list").out == (
        "No syslog listener yet. Open one with: trailgrep intake listeners add <name> "
        "--connection <id> --port 5514\n")
    assert cli.ok("intake", "listeners", "list", "--json").json()["items"] == []
    missing = one_error(cli.run("intake", "listeners", "enable", "lsn_nope"), 1,
                        "There is no listener with the id lsn_nope",
                        "`trailgrep intake listeners list` lists them.")
    assert "/v1/" not in missing


def test_listeners_list_shows_the_status_and_the_counters(tmp_path):
    failed = dict(LISTENER, id="lsn_02", name="Switches", protocol="udp", port=514,
                  status="failed", status_reason="UDP port 514 cannot be opened: it needs "
                                                 "administrator rights.",
                  counters={"received": 0, "stored": 0, "dropped_total": 0,
                            "last_message_at": None})
    cli = scripted(tmp_path, (200, {"items": [LISTENER, failed], "next": None, "total": 2}))
    result = remote(cli, "intake", "listeners", "list")
    assert result.code == 0, result
    lines = [line.split() for line in result.out.splitlines()]
    assert lines[0] == ["ID", "NAME", "PROTOCOL", "ADDRESS", "RECEIVER", "STATUS", "RECEIVED",
                        "STORED", "DROPPED", "LAST", "LINE"]
    assert lines[1] == ["lsn_01", "Firewalls", "tcp", "0.0.0.0:5514", "cr_01", "listening",
                        "12", "11", "1", "2026-12-24T09:59:58Z"]
    assert lines[2] == ["lsn_02", "Switches", "udp", "0.0.0.0:514", "cr_01", "failed", "0",
                        "0", "0", "-"]
    assert result.err == ("note: Switches is failed: UDP port 514 cannot be opened: it "
                          "needs administrator rights.\n")
    assert sent(cli) == [("GET", "/v1/intake/listeners")]


def test_listeners_add_sends_the_listener_for_the_receiver_of_the_connection(tmp_path):
    cli = scripted(tmp_path, (200, CONNECTION), (201, LISTENER))
    result = remote(cli, "intake", "listeners", "add", "Firewalls", "--connection", "con_01",
                    "--port", "5514", "--allow", "198.51.100.0/24", "--allow", "203.0.113.0/24")
    assert result.code == 0 and result.err == "", result
    assert result.out == ("Added the listener Firewalls (lsn_01) on tcp 0.0.0.0:5514. "
                          "Status: listening.\n")
    assert sent(cli) == [("GET", "/v1/connections/con_01"), ("POST", "/v1/intake/listeners")]
    assert cli.transport.calls[1]["body"] == {
        "name": "Firewalls", "protocol": "tcp", "port": 5514, "receiver_id": "cr_01",
        "enabled": True, "allow": ["198.51.100.0/24", "203.0.113.0/24"]}

    secure = scripted(tmp_path / "tls", (200, CONNECTION), (201, dict(
        LISTENER, protocol="tls", host="203.0.113.7", port=6514, enabled=False,
        status="disabled")))
    result = remote(secure, "intake", "listeners", "add", "Firewalls", "--connection", "con_01",
                    "--port", "6514", "--protocol", "tls", "--host", "203.0.113.7",
                    "--tls-cert", "/etc/trailgrep/syslog.crt", "--tls-key", "/etc/trailgrep/syslog.pem",
                    "--disabled", "--json")
    assert result.code == 0 and result.json()["status"] == "disabled"
    assert secure.transport.calls[1]["body"] == {
        "name": "Firewalls", "protocol": "tls", "port": 6514, "receiver_id": "cr_01",
        "enabled": False, "host": "203.0.113.7",
        "tls": {"cert": "/etc/trailgrep/syslog.crt", "key": "/etc/trailgrep/syslog.pem"}}


def test_listeners_add_says_when_the_port_is_not_open(tmp_path):
    reason = "TCP port 5514 on 0.0.0.0 is in use by another program."
    stored = scripted(tmp_path, (200, CONNECTION), (201, dict(
        LISTENER, status="failed", status_reason=reason)))
    result = remote(stored, "intake", "listeners", "add", "Firewalls", "--connection",
                    "con_01", "--port", "5514")
    one_error(result, 1, "The listener Firewalls is stored but its port is not open", reason)
    assert result.out == ("Added the listener Firewalls (lsn_01) on tcp 0.0.0.0:5514. "
                          "Status: failed. %s\n" % reason)

    taken = scripted(tmp_path / "taken", (200, CONNECTION), (409, {"error": {
        "code": "port_in_use", "message": "TCP port 5514 is already used by the listener "
                                          "'Routers' (lsn_09). Choose another port, or "
                                          "disable that listener first."}}))
    one_error(remote(taken, "intake", "listeners", "add", "Firewalls", "--connection",
                     "con_01", "--port", "5514"), 1, "already used by the listener 'Routers'")

    unasked = scripted(tmp_path / "usage", (200, CONNECTION))
    for argv, words in (
            (("--port", "0"), "--port must be from 1 to 65535"),
            (("--port", "6514", "--protocol", "tls"), "needs --tls-cert and --tls-key"),
            (("--port", "5514", "--tls-cert", "/etc/trailgrep/syslog.crt"),
             "go with --protocol tls")):
        one_error(remote(unasked, "intake", "listeners", "add", "Firewalls", "--connection",
                         "con_01", *argv), 2, words)
    assert sent(unasked) == [], "a wrong option is refused before anything is asked"


def test_enable_and_disable_write_the_whole_listener_back_with_one_field_changed(tmp_path):
    off = dict(LISTENER, enabled=False, status="disabled")
    cli = scripted(tmp_path, (200, LISTENER), (200, off))
    result = remote(cli, "intake", "listeners", "disable", "lsn_01")
    assert result.code == 0 and result.err == "", result
    assert result.out == ("Disabled the listener Firewalls (lsn_01) on tcp 0.0.0.0:5514. "
                          "Status: disabled.\n")
    assert sent(cli) == [("GET", "/v1/intake/listeners/lsn_01"),
                         ("PUT", "/v1/intake/listeners/lsn_01")]
    assert cli.transport.calls[1]["body"] == {
        "name": "Firewalls", "protocol": "tcp", "host": "0.0.0.0", "port": 5514,
        "receiver_id": "cr_01", "allow": ["198.51.100.0/24"], "enabled": False}

    on = scripted(tmp_path / "on", (200, off), (200, dict(
        LISTENER, status="stopped", status_reason="It starts within a few seconds.")))
    result = remote(on, "intake", "listeners", "enable", "lsn_01")
    assert result.code == 0, result
    assert result.out.endswith("Status: stopped. It starts within a few seconds.\n")
    assert on.transport.calls[1]["body"]["enabled"] is True

    same = scripted(tmp_path / "same", (200, LISTENER))
    result = remote(same, "intake", "listeners", "enable", "lsn_01")
    assert result.out == ("The listener Firewalls (lsn_01) is already enabled. Status: "
                          "listening.\n")
    assert sent(same) == [("GET", "/v1/intake/listeners/lsn_01")], "nothing is written"


def test_remove_deletes_the_listener_and_says_what_was_closed(tmp_path):
    cli = scripted(tmp_path, (200, LISTENER), (204, b""))
    result = remote(cli, "intake", "listeners", "remove", "lsn_01")
    assert result.code == 0 and result.err == "", result
    assert result.out == ("Removed the listener Firewalls (lsn_01) and closed tcp "
                          "0.0.0.0:5514. Senders that still point at it can no longer "
                          "deliver.\n")
    assert sent(cli) == [("GET", "/v1/intake/listeners/lsn_01"),
                         ("DELETE", "/v1/intake/listeners/lsn_01")]

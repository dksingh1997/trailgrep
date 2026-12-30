"""Syslog listeners: the API, what is stored, and the lifecycle of the sockets, with a
scripted socket layer. Two tests at the end run the real threads over a socket pair,
which needs no port."""

import errno
import os
import shutil
import socket
import ssl
import subprocess
import time

import pytest

from intake_testlib import FakeLayer, FakeSocket, indexed, make_push, no_threads
from trailgrep.intake.buffer import LineBuffer
from trailgrep.intake.listener import Listener, SocketLayer
from trailgrep.intake.service import IntakeService

URL = "/v1/intake/listeners"
LINE = b"<165>1 2026-12-20T11:59:50.003Z web-1 app 4242 ID47 - An application event"
OLD = b"<34>Dec 20 11:59:51 fw-1 kernel: DROP IN=eth0 SRC=203.0.113.9"


def create(api, receiver, **fields):
    body = dict({"name": "edge", "protocol": "udp", "port": 5514, "receiver_id": receiver},
                **fields)
    return api("POST", URL, body)


def made(api, receiver, **fields):
    response = create(api, receiver, **fields)
    assert response.status == 201, response.json_body()
    return response.json_body()


def running(intake, listener_id):
    (found,) = [item for item in intake.listeners.running() if item.id == listener_id]
    return found


def read(api, listener_id):
    return api("GET", "%s/%s" % (URL, listener_id)).json_body()


# -- the API and the store ---------------------------------------------------------------


def test_create_read_list_change_delete(app, api, push):
    _, _, receiver = push
    response = create(api, receiver)
    assert response.status == 201
    listener = response.json_body()
    assert dict(response.headers)["Location"] == "%s/%s" % (URL, listener["id"])
    assert listener["id"].startswith("lsn_")
    assert {name: listener[name] for name in ("name", "protocol", "host", "port",
                                              "receiver_id", "allow", "tls", "enabled")} == {
        "name": "edge", "protocol": "udp", "host": "0.0.0.0", "port": 5514,
        "receiver_id": receiver, "allow": [], "tls": None, "enabled": True}
    assert listener["max_message_bytes"] == 65536
    assert listener["status"] == "stopped"      # this service was not started
    assert listener["counters"]["received"] == 0 and listener["counters"]["dropped"] == {
        "too_large": 0, "not_allowed": 0, "buffer_full": 0, "malformed": 0,
        "connection_limit": 0, "no_receiver": 0, "not_stored": 0}

    assert read(api, listener["id"]) == listener
    listed = api("GET", URL).json_body()
    assert listed == {"items": [listener], "next": None, "total": 1}

    # A read sent back as it came is a valid change: what the server added is ignored.
    changed = api("PUT", "%s/%s" % (URL, listener["id"]),
                  dict(listener, name="edge-2", port=5515, allow=["10.1.2.3/8"]))
    assert changed.status == 200
    assert changed.json_body()["name"] == "edge-2" and changed.json_body()["port"] == 5515
    assert changed.json_body()["allow"] == ["10.0.0.0/8"]
    assert changed.json_body()["created_at"] == listener["created_at"]

    assert api("DELETE", "%s/%s" % (URL, listener["id"])).status == 204
    assert api("GET", "%s/%s" % (URL, listener["id"])).status == 404
    assert api("PUT", "%s/%s" % (URL, listener["id"]), listener).status == 404
    assert api("DELETE", "%s/%s" % (URL, listener["id"])).status == 404
    assert api("GET", URL).json_body()["items"] == []


@pytest.mark.parametrize("change, field, hint", [
    ({"name": ""}, "name", "1 to 128"),
    ({"name": " padded "}, "name", "1 to 128"),
    ({"name": None}, "name", "1 to 128"),
    ({"protocol": "sctp"}, "protocol", "udp, tcp or tls"),
    ({"protocol": None}, "protocol", "udp, tcp or tls"),
    ({"host": "localhost"}, "host", "IP address"),
    ({"host": 5}, "host", "IP address"),
    ({"port": 0}, "port", "1 to 65535"),
    ({"port": 70000}, "port", "1 to 65535"),
    ({"port": "5514"}, "port", "1 to 65535"),
    ({"port": True}, "port", "1 to 65535"),
    ({"port": None}, "port", "1 to 65535"),
    ({"port": 514}, "port", "TRAILGREP_INTAKE_ALLOW_LOW_PORTS"),
    ({"receiver_id": None}, "receiver_id", "push connection"),
    ({"receiver_id": "cr_missing"}, "receiver_id", "no push receiver"),
    ({"allow": "10.0.0.0/8"}, "allow", "list"),
    ({"allow": ["10.0.0.0/8", "nonsense"]}, "allow", "'nonsense'"),
    ({"enabled": "yes"}, "enabled", "true or false"),
    ({"tls": {"cert": "/a", "key": "/b"}}, "tls", "only applies"),
    ({"protocol": "tls"}, "tls", "needs `tls`"),
    ({"protocol": "tls", "tls": {"cert": "/a"}}, "tls", "needs `tls`"),
    ({"protocol": "tls", "tls": {"cert": "/a", "key": "/b", "ca": "/c"}}, "tls", "needs `tls`"),
    ({"protocol": "tls", "tls": {"cert": "/nowhere/a.crt", "key": "/nowhere/b"}}, "tls",
     "does not exist"),
    ({"colour": "red"}, "colour", "Unknown field: colour"),
    ({"token": "x", "colour": "red"}, "colour", "Unknown fields: colour, token"),
])
def test_a_request_that_cannot_be_used_names_the_field(api, push, change, field, hint):
    _, _, receiver = push
    refused = create(api, receiver, **change)
    assert refused.status == 400, refused.json_body()
    error = refused.json_body()["error"]
    assert error["code"] == "invalid_request" and error["field"] == field
    assert hint in error["message"]
    assert api("GET", URL).json_body()["total"] == 0


def test_the_body_must_be_an_object(api, push):
    assert api("POST", URL, [1]).status == 400
    assert api("POST", URL, body=b"not json").status == 400


def test_low_ports_are_for_installs_that_say_they_may_bind_them(app, api, push):
    _, _, receiver = push
    app.config["intake_allow_low_ports"] = True
    assert made(api, receiver, port=514)["port"] == 514


def test_the_size_limits_come_from_the_settings(app, api, push):
    _, _, receiver = push
    app.config["intake_udp_max_bytes"] = 2048
    app.config["intake_tcp_max_bytes"] = 4096
    assert made(api, receiver)["max_message_bytes"] == 2048
    assert made(api, receiver, name="t", protocol="tcp")["max_message_bytes"] == 4096


def test_a_name_is_used_once(api, push):
    _, _, receiver = push
    made(api, receiver)
    again = create(api, receiver, port=5515)
    assert again.status == 409 and again.json_body()["error"]["code"] == "name_taken"


def test_a_port_another_listener_has_is_a_409_that_names_it(api, push):
    _, _, receiver = push
    first = made(api, receiver)
    taken = create(api, receiver, name="second")
    assert taken.status == 409
    error = taken.json_body()["error"]
    assert error["code"] == "port_in_use" and error["listener_id"] == first["id"]
    assert "'edge'" in error["message"] and "UDP port 5514" in error["message"]
    # UDP and TCP ports are different ports; TCP and TLS are the same one.
    made(api, receiver, name="tcp", protocol="tcp")
    assert create(api, receiver, name="tls", protocol="tls",
                  tls={"cert": __file__, "key": __file__}).status == 409
    # Two addresses of one machine do not collide; every address collides with both.
    made(api, receiver, name="a", host="127.0.0.1", port=6000)
    made(api, receiver, name="b", host="10.0.0.5", port=6000)
    assert create(api, receiver, name="c", host="0.0.0.0", port=6000).status == 409
    assert create(api, receiver, name="d", host="::", port=6000).status == 409
    # A disabled listener holds no port.
    made(api, receiver, name="e", port=5514, enabled=False)
    assert api("GET", URL).json_body()["total"] == 5


def test_a_port_another_program_holds_is_a_409_and_nothing_is_stored(api, push, layer):
    _, _, receiver = push
    layer.fail[("udp", 5514)] = OSError(errno.EADDRINUSE, "Address already in use")
    taken = create(api, receiver)
    assert taken.status == 409
    error = taken.json_body()["error"]
    assert error["code"] == "port_in_use" and error["field"] == "port"
    assert "already in use by another program" in error["message"]
    assert api("GET", URL).json_body()["total"] == 0


@pytest.mark.parametrize("code, field, hint", [
    (errno.EACCES, "port", "not allowed to listen"),
    (errno.EPERM, "port", "not allowed to listen"),
    (errno.EADDRNOTAVAIL, "host", "not an address of this machine"),
    (errno.ENOBUFS, "port", "could not listen"),
])
def test_a_bind_that_cannot_work_is_refused_with_what_to_change(api, push, layer, code,
                                                                field, hint):
    _, _, receiver = push
    layer.fail[("udp", 5514)] = OSError(code, os.strerror(code))
    refused = create(api, receiver)
    assert refused.status == 400
    error = refused.json_body()["error"]
    assert error["code"] == "cannot_listen" and error["field"] == field
    assert hint in error["message"]


def test_changes_are_audited(app, api, push):
    _, _, receiver = push
    listener = made(api, receiver)
    api("PUT", "%s/%s" % (URL, listener["id"]), dict(listener, enabled=False))
    api("DELETE", "%s/%s" % (URL, listener["id"]))
    create(api, receiver, port="bad")                   # refused: no event of its own here
    events = [(event["action"], event["target"]) for event in app.audit_log]
    assert events == [("intake_listener.create", listener["id"]),
                      ("intake_listener.update", listener["id"]),
                      ("intake_listener.delete", listener["id"])]
    assert app.audit_log[0]["detail"] == {"name": "edge", "protocol": "udp",
                                          "host": "0.0.0.0", "port": 5514,
                                          "receiver_id": receiver, "enabled": True}
    assert app.audit_log[1]["detail"]["enabled"] is False


def test_reading_needs_connections_read_and_changing_needs_connections_write(app, api, push):
    _, _, receiver = push
    listener = made(api, receiver)

    def principal(username, role):
        app.auth.create_user(username, "correct horse battery staple 42", roles=[role])
        return app.auth.login(username, "correct horse battery staple 42")[1]

    reader = principal("reader@example.com", "reader")
    for path in (URL, "%s/%s" % (URL, listener["id"]), "/v1/intake/endpoints"):
        assert api("GET", path, principal=reader).status == 200, path
    for method, path, body in (("POST", URL, {}), ("PUT", "%s/%s" % (URL, listener["id"]), {}),
                               ("DELETE", "%s/%s" % (URL, listener["id"]), None)):
        refused = api(method, path, body, principal=reader)
        assert refused.status == 403
        assert refused.json_body()["error"]["needs"] == ["connections:write"]
    sender = principal("sender@example.com", "ingest")
    assert api("GET", URL, principal=sender).status == 403
    assert api("GET", URL).json_body()["total"] == 1


def test_the_api_says_503_when_the_service_is_not_running(app, api):
    del app.services["intake"]
    assert api("GET", URL).status == 503


# -- starting, stopping, restoring -------------------------------------------------------


def test_a_started_service_listens_as_soon_as_a_listener_is_created(app, api, push, intake,
                                                                    layer):
    _, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    assert listener["status"] == "listening" and listener["status_reason"] is None
    assert ("udp", 5514) in layer.bound and not layer.bound[("udp", 5514)].closed
    assert layer.bound[("udp", 5514)].host == "0.0.0.0"
    assert any("is listening on udp 0.0.0.0:5514" in line for line in app.logs)


def test_listeners_survive_a_restart_and_start_with_the_server(app, api, push, intake):
    _, _, receiver = push
    kept = made(api, receiver, allow=["10.0.0.0/8"])
    off = made(api, receiver, name="off", port=5515, enabled=False)
    tcp = made(api, receiver, name="tcp", protocol="tcp", port=6514, host="127.0.0.1")

    # A new process: a new service and new sockets over the same store.
    layer = FakeLayer()
    restarted = IntakeService(app, layer=layer, spawn=no_threads, flusher=False)
    assert layer.bound == {}                             # nothing binds before start()
    restarted.start()
    try:
        assert sorted(layer.bound) == [("tcp", 6514), ("udp", 5514)]
        shown = {item["id"]: item for item in restarted.listeners.list()["items"]}
        assert shown[kept["id"]]["status"] == "listening"
        assert shown[kept["id"]]["allow"] == ["10.0.0.0/8"]
        assert shown[tcp["id"]]["status"] == "listening" and shown[tcp["id"]]["host"] == "127.0.0.1"
        assert shown[off["id"]]["status"] == "disabled"
        stored = {name: kept[name] for name in ("id", "name", "protocol", "host", "port",
                                                "receiver_id", "allow", "tls", "enabled",
                                                "created_at", "updated_at")}
        assert stored in restarted.listeners.records()
    finally:
        restarted.stop()
    assert all(sock.closed for sock in layer.bound.values())


def test_a_listener_that_cannot_bind_at_start_is_failed_and_tried_again(app, api, push, intake,
                                                                        clock):
    _, _, receiver = push
    listener = made(api, receiver)
    layer = FakeLayer()
    layer.fail[("udp", 5514)] = OSError(errno.EADDRINUSE, "Address already in use")
    restarted = IntakeService(app, layer=layer, spawn=no_threads, flusher=False)
    restarted.start()                                    # does not raise
    try:
        shown = restarted.listeners.get(listener["id"])
        assert shown["status"] == "failed"
        assert "UDP port 5514 on 0.0.0.0 is already in use" in shown["status_reason"]
        assert any("could not start" in line for line in app.logs)
        assert layer.attempts == [("udp", 5514)]
        restarted.tick(clock.advance(5))                 # too early to try again
        assert layer.attempts == [("udp", 5514)]
        restarted.tick(clock.advance(30))                # tried again, still taken
        assert len(layer.attempts) == 2
        assert restarted.listeners.get(listener["id"])["status"] == "failed"
        del layer.fail[("udp", 5514)]
        restarted.tick(clock.advance(31))
        shown = restarted.listeners.get(listener["id"])
        assert shown["status"] == "listening" and shown["status_reason"] is None
    finally:
        restarted.stop()


def test_one_failed_listener_does_not_keep_the_others_from_starting(app, api, push, intake):
    _, _, receiver = push
    made(api, receiver)
    made(api, receiver, name="second", port=5515)
    layer = FakeLayer()
    layer.fail[("udp", 5514)] = RuntimeError("something nobody planned for")
    restarted = IntakeService(app, layer=layer, spawn=no_threads, flusher=False)
    restarted.start()
    try:
        by_port = {item["port"]: item for item in restarted.listeners.list()["items"]}
        assert by_port[5514]["status"] == "failed"
        assert "something nobody planned for" in by_port[5514]["status_reason"]
        assert by_port[5515]["status"] == "listening"
    finally:
        restarted.stop()


def test_disabling_closes_the_socket_and_enabling_opens_it_again(api, push, intake, layer):
    _, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    first = layer.bound[("udp", 5514)]
    off = api("PUT", "%s/%s" % (URL, listener["id"]), dict(listener, enabled=False))
    assert off.json_body()["status"] == "disabled" and first.closed
    assert intake.listeners.running() == []
    on = api("PUT", "%s/%s" % (URL, listener["id"]), dict(listener, enabled=True))
    assert on.json_body()["status"] == "listening"
    assert layer.bound[("udp", 5514)] is not first and not layer.bound[("udp", 5514)].closed


def test_deleting_closes_the_socket(api, push, intake, layer):
    _, _, receiver = push
    intake.start()
    listener = made(api, receiver, protocol="tcp")
    assert api("DELETE", "%s/%s" % (URL, listener["id"])).status == 204
    assert layer.bound[("tcp", 5514)].closed and intake.listeners.running() == []


def test_a_new_port_rebinds_and_a_new_allow_list_or_name_does_not(api, push, intake, layer):
    _, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    first = layer.bound[("udp", 5514)]
    renamed = api("PUT", "%s/%s" % (URL, listener["id"]),
                  dict(listener, name="renamed", allow=["10.0.0.0/8"]))
    assert renamed.status == 200 and not first.closed
    assert [str(network) for network in running(intake, listener["id"]).networks] == [
        "10.0.0.0/8"]
    assert layer.probed == [("udp", 5514)]               # its own port is not probed again
    moved = api("PUT", "%s/%s" % (URL, listener["id"]), dict(listener, port=5515))
    assert moved.json_body()["status"] == "listening"
    assert first.closed and not layer.bound[("udp", 5515)].closed


def test_a_change_made_through_another_process_arrives_with_the_tick(app, api, push, intake,
                                                                     layer):
    _, _, receiver = push
    listener = made(api, receiver)                       # this service is not started
    worker = IntakeService(app, layer=layer, spawn=no_threads, flusher=False)
    worker.start()
    try:
        assert not layer.bound[("udp", 5514)].closed
        api("PUT", "%s/%s" % (URL, listener["id"]), dict(listener, enabled=False))
        assert not layer.bound[("udp", 5514)].closed     # the worker has not looked yet
        worker.tick()
        assert layer.bound[("udp", 5514)].closed
        api("DELETE", "%s/%s" % (URL, listener["id"]))
        made(api, receiver, name="new", protocol="tcp", port=6000)
        worker.tick()
        assert not layer.bound[("tcp", 6000)].closed
    finally:
        worker.stop()


def test_a_process_that_does_not_listen_shows_what_the_listening_one_published(
        app, api, push, intake, layer, clock):
    _, _, receiver = push
    listener = made(api, receiver)
    worker = IntakeService(app, layer=layer, spawn=no_threads, flusher=False)
    worker.start()
    try:
        layer.bound[("udp", 5514)].incoming.append((LINE, ("192.0.2.7", 40000)))
        running(worker, listener["id"]).udp_step()
        worker.tick()
        seen = read(api, listener["id"])                 # asked of the other service
        assert seen["status"] == "listening"
        assert seen["counters"]["received"] == 1 and seen["counters"]["stored"] == 1
        clock.advance(600)                               # the worker went away
        assert read(api, listener["id"])["status"] == "stopped"
    finally:
        worker.stop()
    assert os.path.exists(os.path.join(app.data_dir, "intake-listeners.json"))


# -- UDP ---------------------------------------------------------------------------------


def test_udp_lines_reach_the_receivers_parser_with_peer_and_receive_time(
        app, api, svc, syslog_push, intake, layer, clock):
    connection, _, receiver = syslog_push
    intake.start()
    listener = made(api, receiver)
    sock = layer.bound[("udp", 5514)]
    sock.incoming.extend([(LINE + b"\n", ("192.0.2.7", 40000)), (LINE, ("192.0.2.8", 40001))])
    live = running(intake, listener["id"])
    assert live.udp_step() and live.udp_step()
    assert live.udp_step() is False                      # nothing waiting: a timeout
    shown = read(api, listener["id"])
    assert shown["counters"]["received"] == 2 and shown["counters"]["accepted"] == 2
    assert shown["counters"]["stored"] == 0 and shown["counters"]["buffered"] == 2
    assert shown["counters"]["last_message_at"] == "2026-12-20T12:00:00.000Z"

    assert intake.tick() == {"listeners": 1, "stored": 2}
    events = indexed(app, svc, clock, connection["index"])
    assert len(events) == 2
    first = events[0]
    # The connection's source type parsed the line, as it does for HEC raw.
    assert first["hostname"] == "web-1" and first["appname"] == "app"
    assert first["message"] == "An application event" and first["_type"] == "syslog:rfc5424"
    assert sorted(event["syslog"]["peer"] for event in events) == ["192.0.2.7", "192.0.2.8"]
    assert first["syslog"]["received_at"].startswith("2026-12-20T12:00:00")
    assert first["syslog"]["transport"] == "udp"
    assert first["syslog"]["listener_id"] == listener["id"]
    shown = read(api, listener["id"])["counters"]
    assert shown["stored"] == 2 and shown["buffered"] == 0 and shown["dropped_total"] == 0
    usage = [row for row in app.usage_log if row["metric"] == "bytes_collected"]
    assert [row["amount"] for row in usage] == [2 * len(LINE)]


def test_udp_drops_are_counted_by_reason(app, api, push, intake, layer):
    _, _, receiver = push
    app.config["intake_udp_max_bytes"] = 100
    intake.start()
    listener = made(api, receiver, allow=["10.0.0.0/8"])
    sock = layer.bound[("udp", 5514)]
    sock.incoming.extend([
        (LINE, ("192.0.2.7", 1)),                        # not in the allow list
        (b"<13>" + b"x" * 200, ("10.0.0.1", 2)),         # larger than the limit
        (b"\n", ("10.0.0.1", 3)),                        # nothing in it
        (b"<13>fine", ("10.0.0.1", 4)),
        (b"<13>fine again", ("::ffff:10.0.0.2", 5, 0, 0)),
    ])
    live = running(intake, listener["id"])
    while live.udp_step():
        pass
    counters = read(api, listener["id"])["counters"]
    assert counters["received"] == 5 and counters["accepted"] == 2
    assert counters["dropped"] == {"too_large": 1, "not_allowed": 1, "buffer_full": 0,
                                   "malformed": 1, "connection_limit": 0, "no_receiver": 0,
                                   "not_stored": 0}
    assert counters["dropped_total"] == 3


def test_udp_drops_when_the_buffer_is_full_and_takes_lines_again_when_it_is_not(
        app, api, svc, push, intake, layer, clock):
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    live = running(intake, listener["id"])
    live.buffer = LineBuffer(max_lines=2)
    sock = layer.bound[("udp", 5514)]
    sock.incoming.extend([(b"line %d" % number, ("10.0.0.1", 1)) for number in range(5)])
    while live.udp_step():
        pass
    counters = read(api, listener["id"])["counters"]
    assert (counters["accepted"], counters["dropped"]["buffer_full"]) == (2, 3)
    assert intake.tick()["stored"] == 2
    sock.incoming.append((b"line 5", ("10.0.0.1", 1)))
    assert live.udp_step()
    intake.tick()
    counters = read(api, listener["id"])["counters"]
    assert (counters["accepted"], counters["stored"], counters["buffered"]) == (3, 3, 0)
    assert sorted(event["message"] for event in indexed(app, svc, clock)) == [
        "line 0", "line 1", "line 5"]


def test_a_read_error_does_not_end_the_listener(api, push, intake, layer):
    _, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    live = running(intake, listener["id"])
    sock = layer.bound[("udp", 5514)]
    sock.incoming.extend([OSError(errno.ECONNREFUSED, "Connection refused"),
                          (b"<13>after the error", ("10.0.0.1", 1))])
    with pytest.raises(OSError):
        live.udp_step()                                  # the loop notes it and goes on
    assert live.udp_step()
    assert read(api, listener["id"])["counters"]["accepted"] == 1


# -- TCP and TLS -------------------------------------------------------------------------


def accept(layer, live, conn, peer="10.0.0.1", port=5514):
    layer.bound[("tcp", port)].incoming.append((conn, (peer, 50000)))
    return live.accept_step()


def drain(session):
    """Step a session until it is finished."""
    for _ in range(1000):
        if not session.step():
            session.close()
            return
    raise AssertionError("the session did not finish")


def test_tcp_takes_both_framings_one_per_connection(app, api, svc, syslog_push, intake, layer,
                                                    clock):
    connection, _, receiver = syslog_push
    intake.start()
    listener = made(api, receiver, protocol="tcp")
    live = running(intake, listener["id"])
    assert live.accept_step() is None                    # nobody is connecting
    other = LINE.replace(b"web-1", b"web-2")
    by_line = FakeSocket(LINE + b"\n" + other[:20], other[20:] + b"\n", b"")
    counted = FakeSocket(b"%d %s%d " % (len(LINE), LINE, len(other)), other, b"")
    first = accept(layer, live, by_line, "10.0.0.1")
    second = accept(layer, live, counted, "10.0.0.2")
    assert by_line.prepared and counted.prepared
    assert read(api, listener["id"])["counters"]["connections"] == 2
    drain(first)
    drain(second)
    assert by_line.closed and counted.closed
    counters = read(api, listener["id"])["counters"]
    assert counters["received"] == 4 and counters["accepted"] == 4
    assert counters["connections"] == 0
    intake.tick()
    events = indexed(app, svc, clock, connection["index"])
    assert sorted((event["hostname"], event["syslog"]["peer"]) for event in events) == [
        ("web-1", "10.0.0.1"), ("web-1", "10.0.0.2"), ("web-2", "10.0.0.1"),
        ("web-2", "10.0.0.2")]
    assert {event["syslog"]["transport"] for event in events} == {"tcp"}


def test_tcp_stops_reading_while_the_buffer_is_full_and_loses_nothing(
        app, api, svc, push, intake, layer, clock, monkeypatch):
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver, protocol="tcp")
    live = running(intake, listener["id"])
    live.buffer = LineBuffer(max_lines=2)
    waits = []
    monkeypatch.setattr(live.buffer, "wait_room",
                        lambda timeout, size=1: waits.append(timeout))
    conn = FakeSocket(b"".join(b"line %d\n" % number for number in range(5)),
                      b"line 5\nline 6\n", b"")
    session = accept(layer, live, conn)
    assert session.step() is True                        # one read: five lines, room for two
    assert conn.reads == 1 and len(live.buffer) == 2 and len(session.pending) == 3
    for _ in range(3):
        assert session.step() is True                    # full: it waits and does not read
    assert conn.reads == 1 and len(waits) == 3
    assert intake.tick()["stored"] == 2                  # storage catches up
    assert session.step() is True                        # two more lines move in; no read yet
    assert conn.reads == 1 and len(session.pending) == 1
    intake.tick()
    for _ in range(20):                                  # now it reads on, to the end
        if not session.step():
            break
        intake.tick()
    intake.tick()
    counters = read(api, listener["id"])["counters"]
    assert counters["received"] == 7 and counters["accepted"] == 7 and counters["stored"] == 7
    assert counters["dropped_total"] == 0
    assert sorted(event["message"] for event in indexed(app, svc, clock)) == [
        "line %d" % number for number in range(7)]


def test_connections_that_are_turned_away_are_closed_and_counted(api, push, intake, layer):
    _, _, receiver = push
    intake.start()
    listener = made(api, receiver, protocol="tcp", allow=["10.0.0.0/8"])
    live = running(intake, listener["id"])
    live.max_connections = 1
    stranger = FakeSocket(LINE + b"\n")
    assert accept(layer, live, stranger, "192.0.2.7") is None and stranger.closed
    assert stranger.reads == 0                           # not one byte was read from it
    first = FakeSocket()
    assert accept(layer, live, first) is not None
    second = FakeSocket(LINE + b"\n")
    assert accept(layer, live, second) is None and second.closed
    shown = read(api, listener["id"])
    assert shown["counters"]["dropped"]["not_allowed"] == 1
    assert shown["counters"]["dropped"]["connection_limit"] == 1
    assert "already holds 1" in shown["last_error"]["message"]


def test_oversize_and_broken_tcp_messages(app, api, push, intake, layer):
    _, _, receiver = push
    app.config["intake_tcp_max_bytes"] = 64
    intake.start()
    listener = made(api, receiver, protocol="tcp")
    live = running(intake, listener["id"])
    long_line = FakeSocket(b"<13>ok\n" + b"<13>" + b"x" * 500 + b"\n<13>ok too\n", b"")
    drain(accept(layer, live, long_line))
    # A count that is wrong: what was whole is kept and the connection is closed.
    broken = FakeSocket(b"6 <13>ok" + b"oops <13>x", b"never read")
    drain(accept(layer, live, broken))
    assert broken.closed and broken.reads == 1
    tls_hello = FakeSocket(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03", b"")
    drain(accept(layer, live, tls_hello))
    shown = read(api, listener["id"])
    assert shown["counters"]["accepted"] == 3
    assert shown["counters"]["dropped"]["too_large"] == 1
    assert shown["counters"]["dropped"]["malformed"] == 2
    assert "TLS handshake" in shown["last_error"]["message"]
    assert "protocol tls" in shown["last_error"]["message"]


def test_a_tls_listener_wraps_each_connection_and_counts_failed_handshakes(
        api, push, intake, layer, tmp_path):
    _, _, receiver = push
    cert, key = tmp_path / "server.crt", tmp_path / "server.keyfile"
    cert.write_text("certificate")
    key.write_text("private")
    intake.start()
    listener = made(api, receiver, protocol="tls", port=6514,
                    tls={"cert": str(cert), "key": str(key)})
    assert listener["status"] == "listening" and listener["tls"] == {"cert": str(cert),
                                                                     "key": str(key)}
    assert layer.contexts == [(str(cert), str(key))]
    live = running(intake, listener["id"])
    good = FakeSocket(LINE + b"\n", b"")
    session = accept(layer, live, good, port=6514)
    assert good.reads == 0 and not good.tls
    assert session.step() is True and good.tls and good.reads == 0   # the handshake, no data
    drain(session)
    bad = FakeSocket(LINE + b"\n")
    bad.handshake_error = ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version number")
    drain(accept(layer, live, bad, port=6514))
    slow = FakeSocket()
    slow.handshake_error = socket.timeout("timed out")
    drain(accept(layer, live, slow, port=6514))
    shown = read(api, listener["id"])
    assert shown["counters"]["accepted"] == 1 and shown["counters"]["dropped"]["malformed"] == 2
    assert bad.closed and bad.reads == 0 and slow.closed
    assert "TLS handshake" in shown["last_error"]["message"]


def test_a_certificate_that_cannot_be_loaded_is_a_failed_listener(api, push, intake, layer,
                                                                  tmp_path):
    _, _, receiver = push
    cert, key = tmp_path / "server.crt", tmp_path / "server.keyfile"
    cert.write_text("certificate")
    key.write_text("private")
    listener = made(api, receiver, protocol="tls", port=6514,
                    tls={"cert": str(cert), "key": str(key)})
    layer.tls_error = ValueError("the key does not belong to the certificate")
    intake.start()
    shown = read(api, listener["id"])
    assert shown["status"] == "failed"
    assert "the key does not belong to the certificate" in shown["status_reason"]
    assert ("tcp", 6514) not in layer.bound


# -- storing -----------------------------------------------------------------------------


def one_line(intake, layer, listener_id, line=b"<13>held back"):
    layer.bound[("udp", 5514)].incoming.append((line, ("10.0.0.1", 1)))
    assert running(intake, listener_id).udp_step()


def test_lines_wait_while_the_connection_is_paused(app, api, svc, push, intake, layer, clock):
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    assert api("POST", "/v1/connections/%s/pause" % connection["id"]).status == 200
    one_line(intake, layer, listener["id"])
    assert intake.tick()["stored"] == 0
    shown = read(api, listener["id"])
    assert shown["status"] == "listening" and shown["counters"]["buffered"] == 1
    assert "paused" in shown["last_error"]["message"]
    assert api("POST", "/v1/connections/%s/resume" % connection["id"]).status == 200
    assert intake.tick()["stored"] == 1
    assert [event["message"] for event in indexed(app, svc, clock)] == ["<13>held back"]


def test_lines_wait_while_storage_is_down(app, api, svc, push, intake, layer, clock,
                                          monkeypatch):
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    one_line(intake, layer, listener["id"])

    def down():
        raise OSError("disk full")
    monkeypatch.setattr(svc.clients, "system_store", down)
    assert intake.tick()["stored"] == 0
    shown = read(api, listener["id"])
    assert shown["counters"]["buffered"] == 1 and shown["counters"]["dropped_total"] == 0
    assert "could not store" in shown["last_error"]["message"]
    monkeypatch.undo()
    assert intake.tick()["stored"] == 1
    assert len(indexed(app, svc, clock)) == 1


def test_a_listener_whose_connection_was_deleted_drops_counts_and_closes(
        app, api, push, intake, layer, clock):
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    one_line(intake, layer, listener["id"])
    assert api("DELETE", "/v1/connections/%s" % connection["id"],
               {"name": connection["name"]}).status in (200, 204)
    assert intake.tick()["stored"] == 0
    shown = read(api, listener["id"])
    assert shown["counters"]["dropped"]["no_receiver"] == 1
    assert shown["counters"]["buffered"] == 0
    assert shown["status"] == "failed" and layer.bound[("udp", 5514)].closed
    assert "no push receiver" in shown["status_reason"]
    assert "delete it" in shown["status_reason"]
    intake.tick(clock.advance(60))                       # still gone: still failed
    assert read(api, listener["id"])["status"] == "failed"
    # Pointed at a receiver that exists, it listens again.
    _, _, other = make_push(api, "Another")
    again = api("PUT", "%s/%s" % (URL, listener["id"]), dict(listener, receiver_id=other))
    assert again.status == 200
    intake.tick(clock.advance(60))
    assert read(api, listener["id"])["status"] == "listening"


def test_stopping_stores_what_was_taken_in(app, api, svc, push, intake, layer, clock):
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    one_line(intake, layer, listener["id"], b"<13>just before the stop")
    intake.stop()
    assert layer.bound[("udp", 5514)].closed
    assert [event["message"] for event in indexed(app, svc, clock)] == [
        "<13>just before the stop"]


def test_without_the_connections_service_lines_wait(app, api, push, intake, layer):
    _, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    one_line(intake, layer, listener["id"])
    held = app.services.pop("connections")
    assert intake.tick()["stored"] == 0
    assert read(api, listener["id"])["counters"]["buffered"] == 1
    app.services["connections"] = held
    assert intake.tick()["stored"] == 1


# -- the real threads, over a socket pair ------------------------------------------------


class PairLayer(SocketLayer):
    """Real sockets without a port: `tcp()` hands out a listening stand-in whose
    `accept` returns one end of a socket pair; `udp()` returns one end of a datagram
    pair."""

    def __init__(self):
        self.clients = []
        self.server = FakeSocket()
        self.remote = None
        original = self.server._next

        def patient():                                   # a blocking accept, in miniature
            try:
                return original()
            except socket.timeout:
                time.sleep(0.01)
                raise
        self.server._next = patient

    def tcp(self, host, port):
        return self.server

    def connect(self):
        ours, theirs = socket.socketpair()
        self.clients.append(ours)
        self.server.incoming.append((theirs, ("127.0.0.1", 40000)))
        return ours

    def udp(self, host, port):
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        theirs.settimeout(0.05)
        self.remote = ours
        return theirs


def wait_for(condition, seconds=5.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.01)
    return condition()


def test_the_tcp_threads_read_a_real_stream_and_stop_cleanly(monkeypatch):
    monkeypatch.setattr("trailgrep.intake.listener.POLL_SECONDS", 0.05)
    layer = PairLayer()
    listener = Listener("lsn_real", "tcp", "127.0.0.1", 5514, 1024, "cr_x", layer=layer)
    assert listener.start() and listener.status == "listening"
    try:
        by_line, counted = layer.connect(), layer.connect()
        by_line.sendall(b"<13>one\n<13>tw")
        counted.sendall(b"7 <13>six9 <13>seve")
        assert wait_for(lambda: listener.counters.view()["accepted"] == 2)
        by_line.sendall(b"o\n<13>" + b"x" * 5000 + b"\n<13>three\n")
        counted.sendall(b"n")
        assert wait_for(lambda: listener.counters.view()["accepted"] == 5)
        assert listener.counters.view()["dropped"]["too_large"] == 1
        assert listener.counters.view()["connections"] == 2
        by_line.close()
        assert wait_for(lambda: listener.counters.view()["connections"] == 1)
        stored = []
        assert listener.flush(lambda records, size: stored.extend(records)) == 5
        assert sorted(record["message"] for record in stored) == [
            "<13>one", "<13>seven", "<13>six", "<13>three", "<13>two"]
        assert {record["syslog"]["peer"] for record in stored} == {"127.0.0.1"}
    finally:
        listener.stop()
        for client in layer.clients:
            client.close()
    assert listener.status == "stopped" and listener.sessions == []


def test_the_udp_thread_reads_real_datagrams_and_stops_cleanly(monkeypatch):
    monkeypatch.setattr("trailgrep.intake.listener.POLL_SECONDS", 0.05)
    layer = PairLayer()
    listener = Listener("lsn_real", "udp", "127.0.0.1", 5514, 64, "cr_x", layer=layer)
    assert listener.start()
    try:
        layer.remote.send(b"<13>first\n")
        layer.remote.send(b"<13>" + b"x" * 200)
        layer.remote.send(b"<13>second")
        assert wait_for(lambda: listener.counters.view()["received"] == 3)
        view = listener.counters.view()
        assert view["accepted"] == 2 and view["dropped"]["too_large"] == 1
        stored = []
        listener.flush(lambda records, size: stored.extend(records))
        assert [record["message"] for record in stored] == ["<13>first", "<13>second"]
    finally:
        listener.stop()
        layer.remote.close()
    assert listener.status == "stopped"


OPENSSL = shutil.which("openssl")


def make_pair(folder):
    """A throwaway self-signed certificate and its key, made by the openssl program.
    The files are not named .pem or .key, so nothing mistakes them for real ones."""
    cert, key = str(folder / "listener.crt"), str(folder / "listener-key.txt")
    subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                    "-out", cert, "-days", "2", "-subj", "/CN=trailgrep.example.com"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=60)
    return cert, key


@pytest.mark.skipif(OPENSSL is None, reason="the openssl program is not installed")
def test_the_tls_threads_do_a_real_handshake_over_a_socket_pair(monkeypatch, tmp_path):
    """The real certificate loading and the real handshake, with a real TLS client on
    the other end of a socket pair."""
    monkeypatch.setattr("trailgrep.intake.listener.POLL_SECONDS", 0.05)
    monkeypatch.setattr("trailgrep.intake.listener.HANDSHAKE_SECONDS", 2.0)
    cert, key = make_pair(tmp_path)
    layer = PairLayer()
    listener = Listener("lsn_tls", "tls", "127.0.0.1", 6514, 1024, "cr_x", layer=layer,
                        tls={"cert": cert, "key": key})
    assert listener.start() and listener.status == "listening", listener.reason
    assert isinstance(listener.context, ssl.SSLContext)
    try:
        trusting = ssl.create_default_context(cafile=cert)
        trusting.check_hostname = False               # the pair has no host name to check
        raw = layer.connect()
        raw.settimeout(5.0)
        secure = trusting.wrap_socket(raw)
        layer.clients.append(secure)
        assert secure.version() in ("TLSv1.2", "TLSv1.3")
        secure.sendall(b"<13>secret one\n16 <13>not counted\n")
        assert wait_for(lambda: listener.counters.view()["accepted"] == 2)

        # A sender that speaks plain syslog to the TLS port is turned away and counted.
        plain = layer.connect()
        plain.sendall(b"<13>in the clear\n")
        assert wait_for(lambda: listener.counters.view()["dropped"]["malformed"] == 1)
        assert "TLS handshake" in listener.last_error["message"]

        # One that connects and says nothing is given up on after the handshake time.
        silent = layer.connect()
        assert wait_for(lambda: listener.counters.view()["dropped"]["malformed"] == 2, 8.0)
        assert silent.fileno() != -1

        secure.sendall(b"<13>secret two\n")
        assert wait_for(lambda: listener.counters.view()["accepted"] == 3)
        stored = []
        listener.flush(lambda records, size: stored.extend(records))
        assert [record["message"] for record in stored] == [
            "<13>secret one", "16 <13>not counted", "<13>secret two"]
        assert {record["syslog"]["transport"] for record in stored} == {"tls"}
    finally:
        listener.stop()
        for client in layer.clients:
            client.close()
    assert listener.status == "stopped" and listener.sessions == []


def test_a_real_certificate_that_is_not_one_is_a_failed_listener(tmp_path):
    """The real loader's words reach the listener's reason."""
    cert, key = tmp_path / "listener.crt", tmp_path / "listener-key.txt"
    cert.write_text("not a certificate")
    key.write_text("not a key")
    listener = Listener("lsn_tls", "tls", "127.0.0.1", 6514, 1024, "cr_x", layer=PairLayer(),
                        tls={"cert": str(cert), "key": str(key)})
    assert listener.start() is False and listener.status == "failed"
    assert "TLS certificate or key cannot be used" in listener.reason
    assert str(cert) in listener.reason or str(key) in listener.reason

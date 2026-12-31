"""Lines a syslog listener had taken in and could not store when it stopped.

A stop of the server is an ordinary thing: an upgrade, a restart. A listener that
stopped stored what it had buffered when its receiver took the lines, and threw away
what the receiver did not take at that moment: the connection was paused, storage was
down, the part that stores was not there. The lines were counted (`not_stored`),
logged, and gone.

What holds: a stop that is not a kill loses no line that was taken in. What cannot be
stored at the stop is kept in the data directory (`trailgrep.intake.spool`) and stored
after the next start: every line once, in its order, with the time it was received and
the peer it came from.

Scripted sockets and no threads, as in `test_intake_listeners.py`. A kill is a service
that is left as it is, without `stop`, and another one made on the same data directory.
The file itself is tested in `test_intake_kept_file.py`, and what the threads do in
`test_intake_kept_threads.py`.
"""

import errno
import json
import os
import sqlite3

import pytest

from intake_testlib import FakeLayer, FakeSocket, indexed, make_push, no_threads, offline
from trailgrep.api.testing import FakeApp, call
from trailgrep.connections import Clients, ConnectionsService
from trailgrep.core.timeutil import parse_time
from trailgrep.health.checks import check_sources
from trailgrep.intake import buffer as buffer_module
from trailgrep.intake import listener as listener_module
from trailgrep.intake import listeners as listeners_module
from trailgrep.intake import spool as spool_module
from trailgrep.intake.buffer import LineBuffer
from trailgrep.intake.listener import stamp
from trailgrep.intake.service import IntakeService
from trailgrep.intake.spool import Spool

URL = "/v1/intake/listeners"
PEERS = ("192.0.2.7", "192.0.2.8", "192.0.2.9")
REASONS = ["the connection is paused", "the connections service is not there",
           "storage is down", "the state database refuses"]


class Killed(BaseException):
    """The process ends here: nothing that would have run after this line runs."""


def made(api, receiver, **fields):
    body = dict({"name": "edge", "protocol": "udp", "port": 5514, "receiver_id": receiver},
                **fields)
    response = api("POST", URL, body)
    assert response.status == 201, response.json_body()
    return response.json_body()


def read(api, listener_id):
    return api("GET", "%s/%s" % (URL, listener_id)).json_body()


def change(api, listener, **fields):
    response = api("PUT", "%s/%s" % (URL, listener["id"]), dict(listener, **fields))
    assert response.status == 200, response.json_body()
    return response.json_body()


def running(service, listener_id):
    (found,) = [item for item in service.listeners.running() if item.id == listener_id]
    return found


def pause(api, connection):
    assert api("POST", "/v1/connections/%s/pause" % connection["id"]).status == 200


def resume(api, connection):
    assert api("POST", "/v1/connections/%s/resume" % connection["id"]).status == 200


def delete_connection(api, connection):
    assert api("DELETE", "/v1/connections/%s" % connection["id"],
               {"name": connection["name"]}).status in (200, 204)


def refuse(reason, app, api, svc, connection):
    """Have the receiver take no line, for one of `REASONS`. Returns what makes it
    take lines again."""
    if reason == "the connection is paused":
        pause(api, connection)
        return lambda: resume(api, connection)
    if reason == "the connections service is not there":
        held = app.services.pop("connections")
        return lambda: app.services.__setitem__("connections", held)
    if reason == "storage is down":
        owner, name = svc.clients, "system_store"

        def refusing(*args, **options):
            raise OSError(errno.ENOSPC, "No space left on device")
    else:
        owner, name = svc.state, "add_pending"

        def refusing(*args, **options):
            raise sqlite3.OperationalError("database is locked")
    real = getattr(owner, name)
    setattr(owner, name, refusing)
    return lambda: setattr(owner, name, real)


def take_in(service, listener, clock, count=3, first=0, word="taken in"):
    """`count` datagrams, a second apart, from three senders in turn. Returns what the
    receiver must be handed of each: `(message, peer, received_at, transport,
    listener id)`."""
    live = running(service, listener["id"])
    expected = []
    for number in range(first, first + count):
        clock.advance(1)
        peer = PEERS[number % len(PEERS)]
        line = "<13>%s %d" % (word, number)
        live.datagram(line.encode("ascii"), peer)
        expected.append((line, peer, stamp(clock.now), live.protocol, listener["id"]))
    return expected


@pytest.fixture
def taken(svc, monkeypatch):
    """What the receivers took, in the order they took it: for each record the id of
    its connection and then `(message, peer, received_at, transport, listener id)`."""
    found = []
    real = svc.receivers._keep

    def keep(connection, *args, **options):
        count = real(connection, *args, **options)
        records = args[1] if len(args) > 1 else options["records"]
        found.extend((connection.id, (
            record["message"], record["syslog"]["peer"], record["syslog"]["received_at"],
            record["syslog"]["transport"], record["syslog"]["listener_id"]))
            for record in records)
        return count
    monkeypatch.setattr(svc.receivers, "_keep", keep)
    return found


def of(connection, expected):
    return [(connection["id"], item) for item in expected]


def in_the_engine(app, svc, clock):
    """What reached the engine, in the order the lines were received: `(message, peer,
    the moment it was received)` of each."""
    found = [(event["message"], event["syslog"]["peer"],
              parse_time(event["syslog"]["received_at"]))
             for event in indexed(app, svc, clock)]
    return sorted(found, key=lambda item: (item[2], item[0]))


def as_events(expected):
    return [(line, peer, parse_time(at)) for line, peer, at, _, _ in expected]


def spool_of(app):
    return Spool.under(app.data_dir)


def files(app):
    folder = os.path.join(app.data_dir, spool_module.FOLDER)
    return sorted(os.listdir(folder)) if os.path.isdir(folder) else []


def another(app, layer=None):
    """The service of the server that starts next on the same data directory."""
    service = IntakeService(app, layer=layer or FakeLayer(), spawn=no_threads,
                            flusher=False)
    app.services["intake"] = service
    return service


def stopped_with(api, intake, clock, connection, receiver, count=3, **fields):
    """A listener that took `count` lines in while its connection was paused, and then
    stopped with the server. Returns `(listener, what the receiver must be handed)`."""
    intake.start()
    listener = made(api, receiver, **fields)
    pause(api, connection)
    expected = take_in(intake, listener, clock, count)
    intake.stop()
    return listener, expected


# -- the reported shape ------------------------------------------------------------------


@pytest.mark.parametrize("reason", REASONS)
def test_lines_the_receiver_did_not_take_at_the_stop_are_stored_after_the_next_start(
        app, api, svc, push, intake, clock, taken, reason):
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    again = refuse(reason, app, api, svc, connection)
    expected = take_in(intake, listener, clock)
    assert intake.tick()["stored"] == 0
    live = running(intake, listener["id"])
    intake.stop()                                        # an upgrade, a restart
    view = live.counters.view()
    assert view["dropped_total"] == 0 and view["stored"] == 0, view
    assert len(live.buffer) == 0                         # they are not in memory any more
    assert files(app) == [listener["id"] + ".spool"]
    assert any("stopped with 3 lines that could not be stored. They are kept in" in line
               and "stored after its next start" in line for line in app.logs)
    again()

    after = another(app)
    after.start()
    try:
        assert after.tick()["stored"] == 3
        assert taken == of(connection, expected)
        assert in_the_engine(app, svc, clock) == as_events(expected)
        counters = read(api, listener["id"])["counters"]
        assert counters["stored"] == 3 and counters["dropped_total"] == 0
        assert counters["kept"] == 0 and counters["buffered"] == 0
        assert after.tick()["stored"] == 0               # and not once more
    finally:
        after.stop()
    assert files(app) == [] and len(taken) == 3


def test_a_stop_stores_a_full_buffer_when_the_receiver_takes_it(app, api, svc, push, intake,
                                                                clock):
    """The control: what a stop can store it stores, and it keeps nothing on disk."""
    _, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    live = running(intake, listener["id"])
    for number in range(buffer_module.MAX_LINES + 50):
        live.datagram(b"<13>line %d" % number, "192.0.2.7")
    assert len(live.buffer) == buffer_module.MAX_LINES
    assert live.counters.view()["dropped"]["buffer_full"] == 50
    intake.stop()
    assert len(indexed(app, svc, clock)) == buffer_module.MAX_LINES
    view = live.counters.view()
    assert view["stored"] == buffer_module.MAX_LINES and view["dropped"]["not_stored"] == 0
    assert files(app) == []


def test_a_data_directory_that_never_kept_a_line_has_no_folder_for_them(app, api, push,
                                                                       intake, clock):
    _, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    take_in(intake, listener, clock)
    intake.stop()                                        # all three are stored
    intake.start()
    intake.tick()
    intake.stop()
    assert not os.path.exists(os.path.join(app.data_dir, spool_module.FOLDER))


def test_without_a_data_directory_nothing_can_be_kept_and_the_lines_are_counted(clock, engine,
                                                                               router):
    """As it always was for a server that has no data directory: counted under
    `not_stored` and logged."""
    app = FakeApp(None, engine=engine, now=clock,
                  config={"public_url": "https://trailgrep.example.com"})
    app.services["connections"] = ConnectionsService(app, clients=Clients(
        app.config, collector_transport=offline, clock=clock, sleep=lambda seconds: None))
    service = another(app)

    def api(method, url, json_body=None, **options):
        return call(app, router, method, url, json_body, **options)
    connection, _, receiver = make_push(api)
    service.start()
    listener = made(api, receiver)
    pause(api, connection)
    take_in(service, listener, clock)
    live = running(service, listener["id"])
    assert read(api, listener["id"])["counters"]["kept"] == 0
    service.stop()
    view = live.counters.view()
    assert view["dropped"]["not_stored"] == 3 and view["dropped_total"] == 3
    assert any(line.endswith("stopped with 3 lines that could not be stored")
               for line in app.logs)


def test_whole_lines_a_connection_had_read_are_stored_at_the_stop_and_half_a_line_is_not(
        app, api, svc, push, intake, layer, clock, taken):
    """A TCP connection that finds the buffer full is not read any further, and the
    whole lines of its last read wait for room. They were taken in: a stop stores them
    with the buffer. The start of a line that had not ended is no line."""
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver, protocol="tcp")
    live = running(intake, listener["id"])
    live.buffer = LineBuffer(max_lines=2)
    conn = FakeSocket(b"line 0\nline 1\nline 2\nline 3\nhalf a li")
    layer.bound[("tcp", 5514)].incoming.append((conn, ("192.0.2.7", 50000)))
    session = live.accept_step()
    assert session.step() is True and len(live.buffer) == 2 and len(session.pending) == 2
    intake.stop()
    assert [item[1][0] for item in taken] == ["line %d" % number for number in range(4)]
    assert {item[1][1:] for item in taken} == {
        ("192.0.2.7", stamp(clock.now), "tcp", listener["id"])}
    view = live.counters.view()
    assert (view["received"], view["accepted"], view["stored"]) == (4, 4, 4)
    assert view["dropped_total"] == 0 and files(app) == []
    # The connection's thread, should it come round once more, finds its socket closed
    # by the stop. That is not the sender ending its last line.
    assert session.step() is False and len(live.buffer) == 0
    assert live.counters.view() == view


# -- what is shown -----------------------------------------------------------------------


def test_kept_lines_are_shown_as_kept_and_not_as_dropped(app, api, svc, push, intake, clock):
    connection, _, receiver = push
    listener, _ = stopped_with(api, intake, clock, connection, receiver)
    # Asked of a process that does not run the listeners, while none does.
    shown = read(api, listener["id"])
    assert shown["status"] == "stopped"
    assert shown["counters"]["kept"] == 3 and shown["counters"]["dropped_total"] == 0

    after = another(app)
    after.start()
    try:
        shown = read(api, listener["id"])                # started, still paused
        assert shown["status"] == "listening"
        counters = shown["counters"]
        assert (counters["kept"], counters["buffered"], counters["stored"]) == (3, 3, 0)
        assert counters["dropped_total"] == 0 and counters["accepted"] == 0
        assert any("starts with 3 lines that were kept when it last stopped" in line
                   for line in app.logs)
        resume(api, connection)
        after.tick()
        counters = read(api, listener["id"])["counters"]
        assert (counters["kept"], counters["buffered"], counters["stored"]) == (0, 0, 3)
    finally:
        after.stop()


def test_a_process_that_does_not_run_the_listeners_leaves_the_kept_lines_alone(
        app, api, svc, push, intake, clock, taken):
    """A second server process on the data directory serves the API and ticks. Only the
    one that runs the listeners hands the kept lines over."""
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver)
    resume(api, connection)
    path = spool_of(app).path(listener["id"])
    with open(path, "rb") as handle:
        before = handle.read()

    standby = IntakeService(app, layer=FakeLayer(), spawn=no_threads, flusher=False)
    assert standby.tick(clock.advance(5)) == {"listeners": 0, "stored": 0}
    assert standby.listeners.get(listener["id"])["counters"]["kept"] == 3
    with open(path, "rb") as handle:
        assert handle.read() == before
    assert taken == []

    worker = another(app)
    worker.start()
    try:
        assert worker.tick(clock.advance(5))["stored"] == 3
        standby.tick(clock.advance(5))
        worker.tick(clock.advance(5))
        assert standby.listeners.get(listener["id"])["counters"]["kept"] == 0
    finally:
        worker.stop()
    standby.tick(clock.advance(5))
    assert taken == of(connection, expected) and files(app) == []


def test_what_an_older_build_published_is_shown_with_what_waits_on_disk(app, api, push,
                                                                       intake, clock):
    """During an upgrade a process of the build before this one may run the listeners.
    It says nothing of kept lines; a process of this build adds what the disk says."""
    _, _, receiver = push
    listener = made(api, receiver)
    old = {"received": 4, "accepted": 4, "stored": 4, "dropped": {}, "dropped_total": 0,
           "last_message_at": None, "connections": 0, "buffered": 0}
    with open(os.path.join(app.data_dir, "intake-listeners.json"), "w") as handle:
        json.dump({"at": clock.now, "listeners": {listener["id"]: {
            "status": "listening", "status_reason": None, "last_error": None,
            "counters": old}}}, handle)
    shown = read(api, listener["id"])
    assert shown["status"] == "listening"
    assert shown["counters"] == dict(old, kept=0)


# -- the next start ----------------------------------------------------------------------


def test_kept_lines_are_handed_over_before_the_ones_that_arrive(app, api, svc, push, intake,
                                                                clock, taken):
    connection, _, receiver = push
    listener, kept = stopped_with(api, intake, clock, connection, receiver)
    after = another(app)
    after.start()
    try:
        new = take_in(after, listener, clock, 2, first=3, word="after the start")
        assert after.tick()["stored"] == 0               # still paused: all five wait
        assert read(api, listener["id"])["counters"]["buffered"] == 5
        resume(api, connection)
        assert after.tick()["stored"] == 5
        assert taken == of(connection, kept + new)
    finally:
        after.stop()
    assert files(app) == []


def test_a_second_stop_adds_to_what_is_kept_and_keeps_the_order(app, api, svc, push, intake,
                                                               clock, taken):
    connection, _, receiver = push
    listener, first = stopped_with(api, intake, clock, connection, receiver)
    second_run = another(app)
    second_run.start()
    second = take_in(second_run, listener, clock, 2, first=3, word="second run")
    second_run.stop()                                    # still paused
    assert [line[0] for line in spool_of(app).read(listener["id"])] == [
        item[0] for item in first + second]

    third_run = another(app)
    third_run.start()
    third = take_in(third_run, listener, clock, 1, first=5, word="third run")
    third_run.stop()
    assert spool_of(app).count(listener["id"]) == 6

    resume(api, connection)
    last = another(app)
    last.start()
    try:
        assert last.tick()["stored"] == 6
    finally:
        last.stop()
    assert taken == of(connection, first + second + third) and files(app) == []


def test_kept_lines_count_against_the_bound_of_the_buffer(app, api, svc, push, intake, clock,
                                                          taken):
    """What is kept is bounded by what a listener's buffer holds: the kept lines fill
    the buffer of the listener that starts, and a datagram that arrives while they do
    is dropped and counted as any that finds the buffer full."""
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    pause(api, connection)
    live = running(intake, listener["id"])
    for number in range(buffer_module.MAX_LINES):
        live.datagram(b"<13>line %d" % number, "192.0.2.7")
    intake.stop()
    assert spool_of(app).count(listener["id"]) == buffer_module.MAX_LINES

    after = another(app)
    after.start()
    live = running(after, listener["id"])
    live.datagram(b"<13>one too many", "192.0.2.7")
    counters = read(api, listener["id"])["counters"]
    assert counters["dropped"]["buffer_full"] == 1 and counters["accepted"] == 0
    assert counters["kept"] == counters["buffered"] == buffer_module.MAX_LINES
    after.stop()                                         # again not stored: still the same
    assert spool_of(app).count(listener["id"]) == buffer_module.MAX_LINES

    resume(api, connection)
    last = another(app)
    last.start()
    try:
        assert last.tick()["stored"] == buffer_module.MAX_LINES
    finally:
        last.stop()
    assert [item[1][0] for item in taken] == [
        "<13>line %d" % number for number in range(buffer_module.MAX_LINES)]
    assert files(app) == []


def test_lines_past_the_bound_of_the_file_are_dropped_and_counted_with_the_reason(
        app, api, svc, push, intake, layer, clock, taken, monkeypatch):
    """A TCP listener whose buffer is full does not read on, but the lines of its last
    read are taken in. At a stop they go to disk with the buffer, up to the bound of
    the file; the ones past it are counted under `not_stored`, and the log says why."""
    monkeypatch.setattr(listeners_module, "fit", lambda lines: spool_module.fit(lines, 5))
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver, protocol="tcp")
    pause(api, connection)
    live = running(intake, listener["id"])
    live.buffer = LineBuffer(max_lines=5)
    conn = FakeSocket(b"".join(b"line %d\n" % number for number in range(8)), b"")
    layer.bound[("tcp", 5514)].incoming.append((conn, ("192.0.2.7", 50000)))
    session = live.accept_step()
    assert session.step() is True and len(live.buffer) == 5 and len(session.pending) == 3
    intake.stop()
    view = live.counters.view()
    assert view["received"] == 8 and view["accepted"] == 8
    assert view["dropped"]["not_stored"] == 3 and view["dropped_total"] == 3
    assert any("stopped with 5 lines that could not be stored. They are kept" in line
               for line in app.logs)
    assert any("stopped with 3 lines that could not be stored: " in line
               and "holds the most lines that are kept for one listener" in line
               for line in app.logs)

    resume(api, connection)
    after = another(app)
    after.start()
    try:
        assert after.tick()["stored"] == 5
    finally:
        after.stop()
    assert [item[1][0] for item in taken] == ["line %d" % number for number in range(5)]


def test_two_starts_hand_the_kept_lines_over_once(app, api, svc, push, intake, clock, taken):
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver)
    after = another(app)
    after.start()
    after.start()                                        # a second start changes nothing
    try:
        assert read(api, listener["id"])["counters"]["buffered"] == 3
        after.stop()                                     # stopped and started again, paused
        after.start()
        after.start()
        assert read(api, listener["id"])["counters"]["buffered"] == 3
        resume(api, connection)
        assert after.tick()["stored"] == 3
        after.stop()
        after.start()                                    # nothing is left to hand over
        assert after.tick()["stored"] == 0
    finally:
        after.stop()
    assert taken == of(connection, expected) and files(app) == []


def test_a_kept_line_that_can_never_be_written_does_not_stay_on_disk(app, api, svc, push,
                                                                    intake, clock):
    """Half of a surrogate pair in a JSON line: the receiver leaves it out for ever
    and takes the others. It is counted, and it is not kept to be met at every start."""
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    pause(api, connection)
    take_in(intake, listener, clock, 1)
    running(intake, listener["id"]).datagram(b'{"user": "\\ud800"}', "192.0.2.7")
    take_in(intake, listener, clock, 1, first=1)
    intake.stop()
    assert spool_of(app).count(listener["id"]) == 3
    resume(api, connection)
    after = another(app)
    after.start()
    try:
        assert after.tick()["stored"] == 2
        counters = read(api, listener["id"])["counters"]
        assert counters["stored"] == 2 and counters["dropped"]["not_writable"] == 1
        assert counters["kept"] == 0 and counters["buffered"] == 0
    finally:
        after.stop()
    assert files(app) == []


# -- a kill ------------------------------------------------------------------------------


def test_a_start_that_is_killed_while_it_hands_over_leaves_the_rest_for_the_next(
        app, api, svc, push, intake, clock, taken, monkeypatch):
    """Twelve kept lines, five to a batch. The receiver takes the first batch; the
    process is killed while the second is on its way. The first is not handed over
    again, and the other seven are not lost."""
    monkeypatch.setattr(listener_module, "FLUSH_LINES", 5)
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver, 12)
    resume(api, connection)

    watched = svc.receivers._keep
    calls = []

    def dies_in_the_second(*args, **options):
        calls.append(True)
        if len(calls) == 2:
            raise Killed()
        return watched(*args, **options)
    monkeypatch.setattr(svc.receivers, "_keep", dies_in_the_second)
    killed = another(app)
    killed.start()
    with pytest.raises(Killed):
        killed.tick()
    assert len(taken) == 5                               # no `stop`: the process is gone
    assert [line[0] for line in spool_of(app).read(listener["id"])] == [
        item[0] for item in expected[5:]]

    monkeypatch.setattr(svc.receivers, "_keep", watched)
    after = another(app)
    after.start()
    try:
        assert after.tick()["stored"] == 7
    finally:
        after.stop()
    assert taken == of(connection, expected) and files(app) == []


def test_a_server_killed_before_it_handed_anything_over_still_has_every_kept_line(
        app, api, svc, push, intake, clock, taken):
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver)
    killed = another(app)
    killed.start()                                       # the lines are in its memory
    take_in(killed, listener, clock, 2, first=3, word="only in memory")
    # Killed here. What it took in itself is gone with it; what was kept is on disk.
    resume(api, connection)
    after = another(app)
    after.start()
    try:
        assert after.tick()["stored"] == 3
    finally:
        after.stop()
    assert taken == of(connection, expected)


def test_a_kill_right_after_the_receiver_took_a_batch_stores_that_batch_once_more(
        app, api, svc, push, intake, clock, taken, monkeypatch):
    """The limit that stays. A line leaves the disk only after the receiver took it,
    so no kill loses a kept line; a kill in the moment between the two finds the batch
    that was just taken still on disk, and the next start hands that one batch over
    again. No other line is stored twice, and none is lost."""
    monkeypatch.setattr(listener_module, "FLUSH_LINES", 5)
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver, 12)
    resume(api, connection)

    def dies(self, ident, lines):
        raise Killed()
    with monkeypatch.context() as patch:
        patch.setattr(Spool, "write", dies)
        killed = another(app)
        killed.start()
        with pytest.raises(Killed):
            killed.tick()
    assert taken == of(connection, expected[:5])

    after = another(app)
    after.start()
    try:
        assert after.tick()["stored"] == 12
    finally:
        after.stop()
    assert taken == of(connection, expected[:5] + expected) and files(app) == []


# -- a listener that is not what it was --------------------------------------------------


def test_a_listener_whose_port_and_protocol_were_changed_meanwhile_keeps_its_lines(
        app, api, svc, push, intake, clock, taken):
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver)
    change(api, listener, protocol="tcp", port=6514)
    resume(api, connection)
    after = another(app)
    after.start()
    try:
        assert running(after, listener["id"]).protocol == "tcp"
        assert after.tick()["stored"] == 3
    finally:
        after.stop()
    # Each with the protocol it arrived over, which is not the listener's any more.
    assert taken == of(connection, expected)
    assert {item[1][3] for item in taken} == {"udp"}


def test_kept_lines_go_to_the_receiver_the_listener_has_now(app, api, svc, push, intake,
                                                            clock, taken):
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver)
    other, _, other_receiver = make_push(api, "Another")
    change(api, listener, receiver_id=other_receiver)
    after = another(app)
    after.start()
    try:
        assert after.tick()["stored"] == 3               # the first one is still paused
    finally:
        after.stop()
    assert taken == of(other, expected) and files(app) == []


@pytest.mark.parametrize("how", ["deleted", "disabled"])
def test_lines_of_a_listener_that_is_not_there_any_more_go_to_the_receiver_they_were_for(
        app, api, svc, push, intake, clock, taken, how):
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver)
    if how == "deleted":
        assert api("DELETE", "%s/%s" % (URL, listener["id"])).status == 204
    else:
        change(api, listener, enabled=False)
    after = another(app)
    after.start()
    try:
        assert after.listeners.running() == []
        assert taken == [] and spool_of(app).count(listener["id"]) == 3   # paused: they wait
        waits = [line for line in app.logs if "3 kept lines of listener" in line
                 and "wait in" in line and "paused" in line]
        after.tick(clock.advance(5))
        after.tick(clock.advance(5))
        assert len(waits) == 1 and waits == [
            line for line in app.logs if "kept lines of listener" in line
            and "wait in" in line]                       # said once, not at every tick
        if how == "disabled":
            shown = read(api, listener["id"])
            assert shown["status"] == "disabled" and shown["counters"]["kept"] == 3
        resume(api, connection)
        after.tick(clock.advance(5))
        assert taken == of(connection, expected)
        after.tick(clock.advance(5))
    finally:
        after.stop()
    assert taken == of(connection, expected) and files(app) == []
    assert any("3 kept lines of listener %s were stored for the receiver %s"
               % (listener["id"], receiver) in line for line in app.logs)
    if how == "disabled":
        assert read(api, listener["id"])["counters"]["kept"] == 0


@pytest.mark.parametrize("how", ["deleted", "disabled", "still there"])
def test_kept_lines_whose_receiver_is_gone_are_dropped_counted_and_logged(
        app, api, svc, push, intake, clock, taken, how):
    connection, _, receiver = push
    listener, _ = stopped_with(api, intake, clock, connection, receiver)
    if how == "deleted":
        assert api("DELETE", "%s/%s" % (URL, listener["id"])).status == 204
    elif how == "disabled":
        change(api, listener, enabled=False)
    delete_connection(api, connection)
    after = another(app)
    after.start()                                        # does not raise
    try:
        assert taken == [] and files(app) == []
        assert any("3 kept lines of listener %s were dropped" % listener["id"] in line
                   for line in app.logs)
        if how == "still there":
            shown = read(api, listener["id"])
            assert shown["status"] == "failed"
            assert shown["counters"]["dropped"]["no_receiver"] == 3
            assert shown["counters"]["kept"] == 0
        elif how == "disabled":
            # A disabled listener shows no counters of its own: the log is where the
            # dropped lines are said.
            assert read(api, listener["id"])["counters"]["kept"] == 0
        after.tick(clock.advance(60))
    finally:
        after.stop()
    assert taken == [] and files(app) == []


def test_lines_of_a_listener_whose_new_receiver_is_gone_go_to_the_one_they_were_for(
        app, api, svc, push, intake, clock, taken):
    """Pointed at another receiver while it was stopped, and that one was deleted: the
    listener cannot start, and its lines go where they were taken in for."""
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver)
    other, _, other_receiver = make_push(api, "Another")
    change(api, listener, receiver_id=other_receiver)
    delete_connection(api, other)
    resume(api, connection)
    after = another(app)
    after.start()
    try:
        shown = read(api, listener["id"])
        assert shown["status"] == "failed" and shown["counters"]["stored"] == 3
        assert shown["counters"]["dropped_total"] == 0
    finally:
        after.stop()
    assert taken == of(connection, expected) and files(app) == []


def test_a_listener_that_cannot_open_its_port_still_hands_its_kept_lines_over(
        app, api, svc, push, intake, clock, taken):
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver)
    layer = FakeLayer()
    layer.fail[("udp", 5514)] = OSError(errno.EADDRINUSE, "Address already in use")
    after = another(app, layer)
    after.start()
    try:
        assert read(api, listener["id"])["status"] == "failed"
        # Tried again while the lines still wait: they are neither lost nor doubled.
        after.tick(clock.advance(listeners_module.RETRY_SECONDS))
        after.tick(clock.advance(listeners_module.RETRY_SECONDS))
        assert read(api, listener["id"])["counters"]["kept"] == 3
        resume(api, connection)
        assert after.tick(clock.advance(1))["stored"] == 3
    finally:
        after.stop()
    assert taken == of(connection, expected) and files(app) == []


# -- stopped while the server runs -------------------------------------------------------


def test_a_listener_that_is_changed_while_its_lines_wait_keeps_them(app, api, svc, push,
                                                                    intake, layer, clock,
                                                                    taken):
    """A new port closes the socket and opens another: the listener is stopped and
    started at once, and what it held is handed to the one that starts."""
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    pause(api, connection)
    expected = take_in(intake, listener, clock)
    first = running(intake, listener["id"])
    moved = change(api, listener, port=5515, protocol="tcp")
    assert layer.bound[("udp", 5514)].closed and moved["status"] == "listening"
    assert running(intake, listener["id"]) is not first
    counters = moved["counters"]
    assert (counters["buffered"], counters["kept"], counters["dropped_total"]) == (3, 3, 0)
    resume(api, connection)
    assert intake.tick()["stored"] == 3
    assert taken == of(connection, expected) and files(app) == []
    assert {item[1][3] for item in taken} == {"udp"}     # as they arrived
    intake.stop()
    assert len(taken) == 3


@pytest.mark.parametrize("how", ["deleted", "disabled"])
def test_a_listener_that_is_removed_while_its_lines_wait_does_not_lose_them(
        app, api, svc, push, intake, layer, clock, taken, how):
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    pause(api, connection)
    expected = take_in(intake, listener, clock)
    live = running(intake, listener["id"])
    if how == "deleted":
        assert api("DELETE", "%s/%s" % (URL, listener["id"])).status == 204
    else:
        shown = change(api, listener, enabled=False)
        assert shown["status"] == "disabled" and shown["counters"]["kept"] == 3
        assert shown["counters"]["dropped_total"] == 0
    assert layer.bound[("udp", 5514)].closed and intake.listeners.running() == []
    assert live.counters.view()["dropped_total"] == 0
    assert spool_of(app).count(listener["id"]) == 3
    intake.tick(clock.advance(5))                        # still paused
    resume(api, connection)
    intake.tick(clock.advance(5))
    assert taken == of(connection, expected) and files(app) == []
    intake.tick(clock.advance(5))
    intake.stop()
    assert taken == of(connection, expected)


def test_a_listener_enabled_again_takes_the_lines_that_still_wait(app, api, svc, push, intake,
                                                                  clock, taken):
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    pause(api, connection)
    expected = take_in(intake, listener, clock)
    off = change(api, listener, enabled=False)
    intake.tick(clock.advance(5))
    on = change(api, off, enabled=True)
    assert on["status"] == "listening" and on["counters"]["kept"] == 3
    new = take_in(intake, listener, clock, 1, first=3, word="enabled again")
    resume(api, connection)
    assert intake.tick(clock.advance(5))["stored"] == 4
    assert taken == of(connection, expected + new) and files(app) == []


def test_a_connection_deleted_while_kept_lines_wait_in_a_listener_drops_them_as_before(
        app, api, svc, push, intake, clock, taken):
    """A running listener whose connection is deleted drops what it holds and counts
    it under `no_receiver`. The kept lines it holds are no exception, and they do not
    stay on disk to be met again."""
    connection, _, receiver = push
    listener, _ = stopped_with(api, intake, clock, connection, receiver)
    after = another(app)
    after.start()
    try:
        assert read(api, listener["id"])["counters"]["kept"] == 3
        delete_connection(api, connection)
        after.tick(clock.advance(5))
        counters = read(api, listener["id"])["counters"]
        assert counters["dropped"]["no_receiver"] == 3
        assert (counters["kept"], counters["buffered"]) == (0, 0)
    finally:
        after.stop()
    assert taken == [] and files(app) == []


# -- the disk ----------------------------------------------------------------------------


def test_lines_the_disk_does_not_take_at_the_stop_are_counted_and_the_log_says_why(
        app, api, svc, push, intake, clock, monkeypatch):
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    pause(api, connection)
    take_in(intake, listener, clock)
    live = running(intake, listener["id"])

    def full(self, ident, lines):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(Spool, "write", full)
    intake.stop()                                        # does not raise
    view = live.counters.view()
    assert view["dropped"]["not_stored"] == 3
    assert any("stopped with 3 lines that could not be stored: they could not be kept in"
               in line and "No space left on device" in line for line in app.logs)
    assert files(app) == []


def test_kept_lines_the_disk_would_not_let_go_of_are_not_handed_over_twice(
        app, api, svc, push, intake, clock, taken, monkeypatch):
    """The receiver took the lines and the file could not be written after that. This
    process does not hand them over again, says so once, and brings the file in line
    with its next flush."""
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver)
    resume(api, connection)
    after = another(app)
    after.start()

    def read_only(self, ident, lines):
        raise OSError(errno.EROFS, "Read-only file system")
    try:
        with monkeypatch.context() as patch:
            patch.setattr(Spool, "write", read_only)
            assert after.tick(clock.advance(5))["stored"] == 3
            assert after.tick(clock.advance(5))["stored"] == 0
            assert spool_of(app).count(listener["id"]) == 3      # still on disk
        said = [line for line in app.logs if "could not be taken out of" in line]
        assert len(said) == 1 and "Read-only file system" in said[0]
        after.tick(clock.advance(5))                     # the disk takes writes again
        assert files(app) == []
    finally:
        after.stop()
    assert taken == of(connection, expected)


def test_lines_of_a_listener_that_is_not_there_are_not_handed_over_twice_either(
        app, api, svc, push, intake, clock, taken, monkeypatch):
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver)
    change(api, listener, enabled=False)
    resume(api, connection)
    after = another(app)

    def read_only(self, ident, lines):
        raise OSError(errno.EROFS, "Read-only file system")
    try:
        with monkeypatch.context() as patch:
            patch.setattr(Spool, "write", read_only)
            after.start()
            after.tick(clock.advance(5))
            after.tick(clock.advance(5))
            assert taken == of(connection, expected)
            assert spool_of(app).count(listener["id"]) == 3
            # Enabled again before the file could be written: it does not take them
            # a second time.
            on = change(api, read(api, listener["id"]), enabled=True)
            assert on["status"] == "listening"
            assert after.tick(clock.advance(5))["stored"] == 0
        after.tick(clock.advance(5))                     # the disk takes writes again
        assert files(app) == []
    finally:
        after.stop()
    assert taken == of(connection, expected)


# -- a file that cannot be read ----------------------------------------------------------


def damage(how, path):
    with open(path, "rb") as handle:
        whole = handle.read()
    if how == "cut off in a line":
        whole = whole[:-9]
    elif how == "a line is missing":
        whole = whole[:whole.rstrip(b"\n").rindex(b"\n") + 1]
    elif how == "a byte was changed":
        at = whole.index(b"taken in 1")
        whole = whole[:at] + b"T" + whole[at + 1:]
    elif how == "it is empty":
        whole = b""
    elif how == "it is not text":
        whole = b"\x00\xff" * 40
    elif how == "it is of a newer format":
        whole = whole.replace(b'"trailgrep_intake_spool": 1', b'"trailgrep_intake_spool": 2', 1)
    else:
        raise AssertionError(how)
    with open(path, "wb") as handle:
        handle.write(whole)


@pytest.mark.parametrize("how", ["cut off in a line", "a line is missing", "a byte was changed",
                                 "it is empty", "it is not text", "it is of a newer format"])
def test_a_file_of_kept_lines_that_cannot_be_read_is_set_aside_and_said(
        app, api, svc, push, intake, clock, taken, how):
    connection, _, receiver = push
    listener, _ = stopped_with(api, intake, clock, connection, receiver)
    resume(api, connection)
    path = spool_of(app).path(listener["id"])
    with open(path, "rb") as handle:
        intact = handle.read()
    damage(how, path)
    with open(path, "rb") as handle:
        assert handle.read() != intact                   # the damage is one
    aside = listener["id"] + ".unreadable-1"

    after = another(app)
    after.start()                                        # does not raise
    try:
        shown = read(api, listener["id"])
        assert shown["status"] == "listening" and shown["counters"]["kept"] == 0
        assert "cannot be read" in shown["last_error"]["message"]
        assert "They were not stored" in shown["last_error"]["message"]
        assert aside in shown["last_error"]["message"]
        assert files(app) == [aside]
        assert any("listener %s: The lines that were kept" % listener["id"] in line
                   and aside in line for line in app.logs)
        assert after.tick(clock.advance(5))["stored"] == 0 and taken == []

        (entry,) = after.trouble()
        assert entry["headline"] == "kept syslog lines could not be read"
        assert aside in entry["summary"] and "intake-spool" in entry["fix"]
        found = check_sources(app, clock.now)
        assert found["level"] == "warn" and aside in found["summary"]
        # A process that does not run the listeners says the same.
        standby = IntakeService(app, layer=FakeLayer(), spawn=no_threads, flusher=False)
        assert standby.trouble() == [entry]

        # The listener works as ever, and keeps lines again when it has to.
        pause(api, connection)
        expected = take_in(after, listener, clock, 2, first=3, word="after it")
        after.stop()
        assert files(app) == [listener["id"] + ".spool", aside]
        resume(api, connection)
        after.start()
        assert after.tick(clock.advance(5))["stored"] == 2
        assert taken == of(connection, expected)

        os.remove(os.path.join(app.data_dir, spool_module.FOLDER, aside))
        assert after.trouble() == []
        assert aside not in check_sources(app, clock.now)["summary"]
    finally:
        after.stop()


def test_an_unreadable_file_of_a_listener_that_is_not_there_is_set_aside_too(
        app, api, svc, push, intake, clock, taken):
    connection, _, receiver = push
    listener, _ = stopped_with(api, intake, clock, connection, receiver)
    assert api("DELETE", "%s/%s" % (URL, listener["id"])).status == 204
    damage("cut off in a line", spool_of(app).path(listener["id"]))
    after = another(app)
    after.start()
    try:
        after.tick(clock.advance(5))
        assert files(app) == [listener["id"] + ".unreadable-1"] and taken == []
        assert len([line for line in app.logs if "cannot be read" in line]) == 1
    finally:
        after.stop()


def test_what_a_killed_write_left_behind_is_never_read_and_is_removed_at_the_start(
        app, api, svc, push, intake, clock, taken):
    """A file is written under another name and then given its own. A kill in the
    middle leaves the half under the other name, and the file as it was."""
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver)
    path = spool_of(app).path(listener["id"])
    with open(path, "rb") as handle:
        half = handle.read()[:70]
    with open(path + ".4242.tmp", "wb") as handle:
        handle.write(half)
    resume(api, connection)
    after = another(app)
    after.start()
    try:
        assert files(app) == [listener["id"] + ".spool"]
        assert after.tick()["stored"] == 3
    finally:
        after.stop()
    assert taken == of(connection, expected) and files(app) == []

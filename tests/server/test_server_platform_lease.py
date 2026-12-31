"""Two server processes on one data directory: only the holder of the worker lease runs
background work, the other takes over after the timeout, and a scheduled job does not
run twice across the hand-over. Two `App` objects on one directory stand in for the two
processes; the clock is a fake one and no test waits on the wall clock."""

import pytest
from server_testlib import (ADMIN, PASSWORD, Client, Clock, error_code, error_message,
                            make_app)

from trailgrep.api.services import ServiceEntry
from trailgrep.server.config import ConfigError, from_mapping
from trailgrep.server.role import (API, INACTIVE, MODES, OPEN_PATHS, PRIMARY, STANDBY,
                                WORKER, Coordinator, open_path)

ANYWHERE = {"password_iterations": 1000, "setup_from_anywhere": True}


class Service(object):
    """A service with a `start`, a `stop` and a tick, as the real ones have."""

    def __init__(self, calls, name):
        self.calls, self.name = calls, name

    def start(self):
        self.calls.append("start " + self.name)

    def stop(self):
        self.calls.append("stop " + self.name)


class Closer(object):
    """A service that only closes what requests opened (no `start`)."""

    def __init__(self, calls, name):
        self.calls, self.name = calls, name

    def stop(self):
        self.calls.append("close " + self.name)


def process(tmp_path, clock, name, calls=None, runs=None, role=None, **more):
    """One "process": an app on the shared directory with one service and one job."""
    config = {"scheduler": False}
    if role:
        config["role"] = role
    config.update(more.pop("config", {}))
    logs = more.pop("logs", None)
    app = make_app(tmp_path, logs, clock, config=config, auth_overrides=ANYWHERE, **more)
    app.coordinator.renew_seconds = 3600.0     # the thread never gets a turn in a test
    if calls is not None:
        app.service_entries = [
            ServiceEntry(name, Service(calls, name), None, "trailgrep.%s.service" % name),
            ServiceEntry(name + "-files", Closer(calls, name), None, "trailgrep.files.service")]
    if runs is not None:
        app.scheduler.add("minute", 60, lambda now: runs.append((name, now)))
    return app


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def two(tmp_path, clock):
    calls, runs = [], []
    first = process(tmp_path, clock, "a", calls, runs)
    second = process(tmp_path, clock, "b", calls, runs)
    first.calls, first.runs = calls, runs
    yield first, second
    first.close()
    second.close()


def ran(app, now=None):
    """The names of the jobs a process ran when asked to run what is due."""
    return app.scheduler.run_due(now)


# -- one process --------------------------------------------------------------------------

def test_a_single_process_takes_the_lease_and_runs_everything(tmp_path, clock):
    calls, runs = [], []
    app = process(tmp_path, clock, "a", calls, runs)
    try:
        app.start()
        assert app.coordinator.role == PRIMARY
        assert calls == ["start a"]
        assert "minute" in ran(app)
        state = app.coordinator.status()
        assert state["holds_lease"] and state["runs_background_work"] and state["api_open"]
        assert state["lease"]["holder"]["this_process"] is True
        assert state["lease"]["holder"]["live"] is True
        assert state["lease"]["timeout_seconds"] == 30
        assert [row["role"] for row in state["processes"]] == ["primary"]
        app.stop()
        assert calls == ["start a", "stop a", "close a"]
        assert app.coordinator.lease.read() is None            # given up, not left to expire
    finally:
        app.close()


def test_an_app_that_was_never_started_runs_what_it_is_asked_to(tmp_path, clock):
    """Tests and one-off tools drive the scheduler by hand; no lease is involved."""
    runs = []
    app = process(tmp_path, clock, "a", runs=runs)
    try:
        assert "minute" in ran(app)
        assert app.coordinator.lease.read() is None
        assert app.coordinator.lease.last_run("minute") is None
    finally:
        app.close()


# -- two processes ------------------------------------------------------------------------

def test_only_one_of_two_processes_does_the_background_work(two, clock):
    first, second = two
    first.start()
    second.start()
    assert first.coordinator.role == PRIMARY and second.coordinator.role == STANDBY
    assert first.calls == ["start a"]                          # b started no service
    for _ in range(5):
        clock.advance(60)
        first.coordinator.step()
        second.coordinator.step()
        assert "minute" in ran(first)
        assert ran(second) == []
    assert [name for name, _ in first.runs] == ["a"] * 5
    assert second.scheduler.job("minute").runs == 0


def test_a_standby_still_serves_requests(two):
    first, second = two
    first.start()
    second.start()
    admin = Client(second)
    assert admin.setup(password=PASSWORD).status == 201
    assert admin.get("/v1/me").status == 200
    # The audit event of that write is in the shared store: the worker indexes it.
    assert first.store.audit_backlog() >= 1


def test_the_standby_takes_over_when_the_holder_stops_renewing(two, clock):
    first, second = two
    first.start()
    second.start()
    assert "minute" in ran(first)
    clock.advance(29)                                         # the holder is quiet, not dead
    assert second.coordinator.step() is False
    assert first.calls == ["start a"]
    clock.advance(2)                                          # 31 s without a renewal
    assert second.coordinator.step() is True
    assert second.coordinator.role == PRIMARY
    assert first.calls == ["start a", "start b"]
    holder = second.coordinator.status()["lease"]["holder"]
    assert holder["id"] == second.coordinator.holder and holder["this_process"]

    # The old holder was only suspended. It comes back, finds the lease gone and stops.
    assert first.coordinator.step() is False
    assert first.coordinator.role == STANDBY
    assert first.calls == ["start a", "start b", "stop a"]
    clock.advance(60)
    assert ran(first) == []
    assert "minute" in ran(second)


def test_a_job_does_not_run_twice_across_the_hand_over(two, clock):
    first, second = two
    first.start()
    second.start()
    began = clock()
    assert "minute" in ran(first)                             # the run for this minute
    clock.advance(31)
    assert second.coordinator.step() is True                  # hand-over inside that minute
    assert "minute" not in ran(second)                        # its key is taken
    job = second.scheduler.job("minute")
    assert job.already_run == 1 and job.runs == 0
    assert job.next_due == (began // 60 + 1) * 60             # the next minute, not later
    assert first.runs == [("a", began)]

    clock.advance(29)                                         # the next minute begins
    assert "minute" in ran(second)
    assert first.runs == [("a", began), ("b", began + 60)]
    key = second.coordinator.lease.last_run("minute")
    assert key["holder"] == second.coordinator.holder and key["slot"] == began // 60 + 1


def test_a_clean_stop_hands_over_without_the_wait(two, clock):
    first, second = two
    first.start()
    second.start()
    first.stop()
    assert first.calls == ["start a", "stop a", "close a"]
    clock.advance(1)
    assert second.coordinator.step() is True
    assert first.calls[-1] == "start b"


def test_a_standby_that_stops_closes_what_requests_opened_and_nothing_else(two):
    first, second = two
    first.start()
    second.start()
    second.stop()
    assert first.calls == ["start a", "close b"]
    assert first.coordinator.lease.read()["holder"] == first.coordinator.holder


def test_a_store_that_cannot_be_written_is_not_a_reason_to_stop_at_once(two, clock):
    first, _ = two
    first.start()

    def broken(now):
        raise RuntimeError("database is locked")

    first.coordinator.lease.renew = broken
    clock.advance(10)
    assert first.coordinator.step() is True                   # 10 s without a renewal
    assert "database is locked" in first.coordinator.status()["error"]
    clock.advance(25)                                         # 35 s: another may hold it now
    assert first.coordinator.step() is False
    assert first.calls == ["start a", "stop a"]


# -- the roles a setting fixes -----------------------------------------------------------

def test_an_api_process_never_takes_the_lease(tmp_path, clock):
    calls, runs = [], []
    app = process(tmp_path, clock, "a", calls, runs, role="api")
    try:
        app.start()
        for _ in range(3):
            clock.advance(120)
            assert app.coordinator.step() is False
        assert app.coordinator.role == API
        assert calls == [] and ran(app) == [] and runs == []
        assert app.coordinator.lease.read() is None
        state = app.coordinator.status()
        assert state["mode"] == "api" and state["lease"]["holder"] is None
        assert state["api_open"] is True and state["runs_background_work"] is False
    finally:
        app.close()


def test_a_worker_process_runs_the_work_and_closes_the_api(tmp_path, clock):
    calls, runs = [], []
    app = process(tmp_path, clock, "a", calls, runs, role="worker")
    try:
        app.start()
        assert app.coordinator.role == WORKER and calls == ["start a"]
        assert "minute" in ran(app)
        caller = Client(app)
        assert caller.get("/healthz").status == 200
        for method, path in (("GET", "/v1/me"), ("POST", "/v1/auth/login"),
                             ("POST", "/v1/auth/setup"), ("GET", "/v1/nothing")):
            refused = caller.send(method, path, {"username": "x", "password": "y"}
                                  if method == "POST" else None)
            assert refused.status == 503 and error_code(refused) == "worker_only"
            assert "role worker" in error_message(refused)
        assert app.coordinator.status()["api_open"] is False
        assert app.auth.setup_required()                      # nothing got through
    finally:
        app.close()


def test_what_a_worker_still_answers():
    assert OPEN_PATHS == ("/healthz", "/readyz", "/metrics", "/v1/health", "/v1/status")
    assert open_path("/v1/health") and open_path("/v1/health/ingest")
    assert open_path("/readyz"), "the readiness probe asks a worker as it asks every role"
    assert not open_path("/v1/healthy") and not open_path("/v1/me") and not open_path("/")


def test_the_role_and_the_timeout_are_settings(tmp_path):
    base = {"data_dir": str(tmp_path)}
    config = from_mapping(base)
    assert (config["role"], config["lease_timeout"]) == ("auto", 30)
    assert from_mapping(dict(base, role="worker", lease_timeout=10))["lease_timeout"] == 10
    assert MODES == ("auto", "api", "worker")
    with pytest.raises(ConfigError) as wrong:
        from_mapping(dict(base, role="boss"))
    assert "auto, api or worker" in str(wrong.value)
    with pytest.raises(ConfigError):
        from_mapping(dict(base, lease_timeout=0))
    with pytest.raises(ValueError):
        Coordinator(None, mode="boss")


def test_the_timeout_setting_reaches_the_lease(tmp_path, clock):
    first = process(tmp_path, clock, "a", config={"lease_timeout": 5})
    second = process(tmp_path, clock, "b", config={"lease_timeout": 5})
    try:
        first.start()
        second.start()
        clock.advance(4)
        assert second.coordinator.step() is False
        clock.advance(2)
        assert second.coordinator.step() is True
    finally:
        first.close()
        second.close()


# -- what is shown --------------------------------------------------------------------------

def test_status_shows_the_role_and_the_holder_to_both_processes(two, clock):
    first, second = two
    first.start()
    second.start()
    admin = Client(first)
    admin.setup(password=PASSWORD)
    clock.advance(4)
    first.coordinator.step()
    second.coordinator.step()

    mine = admin.get("/v1/status").json_body()["process"]
    assert mine["role"] == "primary" and mine["mode"] == "auto"
    assert mine["id"] == first.coordinator.holder
    assert mine["lease"]["holder"]["this_process"] is True
    assert mine["lease"]["holder"]["seconds_since_renewal"] == 0
    assert sorted(row["role"] for row in mine["processes"]) == ["primary", "standby"]
    assert [row["this_process"] for row in mine["processes"]].count(True) == 1

    other = Client(second)
    assert other.login(ADMIN).status == 200
    theirs = other.get("/v1/status").json_body()["process"]
    assert theirs["role"] == "standby" and theirs["holds_lease"] is False
    assert theirs["lease"]["holder"]["id"] == first.coordinator.holder
    assert theirs["lease"]["holder"]["this_process"] is False
    assert theirs["lease"]["holder"]["live"] is True
    assert theirs["lease"]["holder"]["renewed_at"].endswith("Z")
    assert [row["id"] for row in second.coordinator.shared()] == [first.coordinator.holder]


def test_a_dead_holder_is_shown_as_not_live_until_someone_takes_over(two, clock):
    first, second = two
    first.start()
    second.start()
    clock.advance(45)
    holder = second.coordinator.status()["lease"]["holder"]
    assert holder["live"] is False and holder["seconds_since_renewal"] == 45


def test_healthz_says_more_only_to_a_caller_who_may_read_the_settings(two):
    first, _ = two
    first.start()
    anonymous = Client(first).get("/healthz").json_body()
    assert sorted(anonymous) == ["status", "time"]
    admin = Client(first)
    admin.setup(password=PASSWORD)
    detail = admin.get("/healthz").json_body()
    assert detail["status"] == "ok" and detail["process"]["role"] == "primary"
    assert detail["process"]["lease"]["holder"]["this_process"] is True


# -- what a process without the lease still writes ------------------------------------------

class Usage(object):
    """The part of the `sysindex` service a process without the lease still uses."""

    def __init__(self):
        self.waiting, self.written, self.ticks = [], [], 0

    def write_usage(self, event):
        self.waiting.append(event)

    def flush(self):
        self.written.extend(self.waiting)
        del self.waiting[:]
        return True

    def tick(self, now):
        self.ticks += 1


def test_a_standby_writes_the_usage_events_of_its_own_requests(two):
    first, second = two
    first.start()
    second.start()
    second.record_usage("queries", 1, index="main")           # queued: no service yet
    service = second.services["sysindex"] = Usage()
    assert second.flush_local() is True
    assert [event["metric"] for event in service.written] == ["queries_run"]
    assert service.ticks == 0                                 # and it ran no tick for it
    assert second.flush_local() is True and len(service.written) == 1


def test_a_failed_local_flush_is_logged_and_loses_nothing(tmp_path, clock):
    logs = []
    app = process(tmp_path, clock, "a", role="api", logs=logs)
    try:
        app.start()
        app.record_usage("queries", 1, index="main")

        class Broken(Usage):
            def flush(self):
                raise RuntimeError("engine is away")

        service = app.services["sysindex"] = Broken()
        assert app.flush_local() is False
        assert len(service.waiting) == 1
        assert any("engine is away" in line for line in logs)
    finally:
        app.close()


# -- the banner -------------------------------------------------------------------------------

def test_the_banner_says_nothing_about_the_role_of_a_process_that_does_everything(two):
    from trailgrep.server.main import role_lines, startup_lines
    first, _ = two
    assert role_lines(first) == []                            # not started
    first.start()
    assert role_lines(first) == []
    assert not any("Role" in line for line in startup_lines(first))


def test_the_banner_of_a_standby_names_the_holder_and_the_wait(two):
    import os

    from trailgrep.server.main import startup_lines
    first, second = two
    first.start()
    second.start()
    text = "\n".join(startup_lines(second))
    assert "Role     standby." in text
    assert "pid %d" % os.getpid() in text
    assert "runs no background work" in text and "for 30 seconds" in text


def test_the_banner_of_an_api_process_warns_when_nothing_does_the_work(tmp_path, clock):
    from trailgrep.server.main import role_lines
    app = process(tmp_path, clock, "a", role="api")
    worker = process(tmp_path, clock, "b", role="worker")
    try:
        app.start()
        alone = "\n".join(role_lines(app))
        assert "TRAILGREP_ROLE=api" in alone and "No process holds the worker lease now" in alone
        worker.start()
        assert "No process holds" not in "\n".join(role_lines(app))
        closed = "\n".join(role_lines(worker))
        assert "TRAILGREP_ROLE=worker" in closed and "/v1/status only" in closed
    finally:
        app.close()
        worker.close()


def test_the_loop_of_a_standby_does_not_run(tmp_path, clock):
    """With the scheduler on, only the holder has a scheduler thread."""
    first = process(tmp_path, clock, "a", config={"scheduler": True})
    second = process(tmp_path, clock, "b", config={"scheduler": True})
    try:
        first.start()
        second.start()
        assert first.scheduler.running and not second.scheduler.running
        assert second.scheduler.lag()[0] == 0                 # and it is not "behind"
        first.stop()
        clock.advance(1)
        second.coordinator.step()
        assert second.scheduler.running
    finally:
        first.close()
        second.close()


# -- a process that never started as a server ------------------------------------------------

def test_a_process_that_never_started_says_so_and_is_not_called_a_standby(two):
    """A command that works on the data directory builds an app and never starts it. It
    takes no part in the lease, so its status must not promise a take-over."""
    first, tool = two
    first.start()
    assert tool.coordinator.role == INACTIVE == "inactive"
    state = tool.coordinator.status()
    assert state["role"] == "inactive" and state["holds_lease"] is False
    assert state["lease"]["holder"]["this_process"] is False       # the server holds it
    assert state["lease"]["holder"]["id"] == first.coordinator.holder
    assert [row["role"] for row in state["processes"]] == ["primary"]   # the tool is not listed
    admin = Client(tool)
    admin.setup(password=PASSWORD)
    assert admin.get("/v1/status").json_body()["process"]["role"] == "inactive"


def test_a_stopped_process_is_inactive_whatever_its_setting(tmp_path, clock):
    for mode in MODES:
        app = process(tmp_path / mode, clock, mode, role=mode)
        try:
            assert app.coordinator.role == INACTIVE
            app.start()
            assert app.coordinator.role == {"auto": PRIMARY, "api": API, "worker": WORKER}[mode]
            app.stop()
            assert app.coordinator.role == INACTIVE
        finally:
            app.close()


# -- a restart does not wait for the timeout ----------------------------------------------

HERE = "siem-1|0242ac110002|boot-a|pid:[4026531836]"


class Pids(object):
    """A stand-in for the question "does this process id still exist on this machine"."""

    def __init__(self, *gone):
        self.gone = set(gone)
        self.asked = []

    def __call__(self, pid):
        self.asked.append(pid)
        return pid in self.gone


def placed(app, pid, pids, place=HERE, host="siem-1"):
    """Make an app's coordinator a process `pid` of `place`, with a stand-in pid check."""
    lease = app.coordinator.lease
    lease.pid, lease.host, lease.place = pid, host, place
    app.coordinator._gone = pids
    return app


def test_a_process_started_after_the_holder_was_killed_is_primary_at_once(tmp_path, clock):
    calls, logs = [], []
    pids = Pids()
    first = placed(process(tmp_path, clock, "a", calls), 74520, pids)
    second = placed(process(tmp_path, clock, "b", calls, logs=logs), 74777, pids)
    try:
        first.start()
        assert first.coordinator.role == PRIMARY
        # Killed: it does not stop, release or renew. Its row names a process that is gone.
        pids.gone.add(74520)
        clock.advance(1)
        second.start()
        assert second.coordinator.role == PRIMARY, "no 30 seconds as a standby"
        assert calls == ["start a", "start b"]
        status = second.coordinator.status()
        assert status["lease"]["holder"]["id"] == second.coordinator.holder
        assert status["lease"]["holder"]["pid"] == 74777
        assert [row["id"] for row in status["processes"]] == [second.coordinator.holder]
        said = [line for line in logs if "holds the worker lease" in line]
        assert len(said) == 1 and "process 74520 on this host) no longer exists" in said[0]
        assert first.coordinator.holder in said[0]
    finally:
        first.close()
        second.close()


def test_a_holder_that_still_exists_is_waited_for_as_before(tmp_path, clock):
    calls = []
    pids = Pids()
    first = placed(process(tmp_path, clock, "a", calls), 74520, pids)
    second = placed(process(tmp_path, clock, "b", calls), 74777, pids)
    try:
        first.start()
        clock.advance(1)
        second.start()
        assert second.coordinator.role == STANDBY and pids.asked == [74520]
        clock.advance(29)
        assert second.coordinator.step() is False             # quiet for 30 s: not yet
        clock.advance(1)
        assert second.coordinator.step() is True              # the timeout, as ever
        assert second.coordinator.lease.taken["reason"] == "expired"
    finally:
        first.close()
        second.close()


@pytest.mark.parametrize("why, host, place", [
    ("another host", "siem-2", "siem-2|0242ac110009|boot-z|pid:[4026531836]"),
    ("another container with the same host name", "siem-1",
     "siem-1|0242ac110002|boot-a|pid:[4026532999]"),
])
def test_a_holder_elsewhere_is_only_replaced_after_the_timeout(tmp_path, clock, why, host,
                                                               place):
    """The rule for a holder this process cannot look up is not weakened: its process
    id is not even asked about."""
    pids = Pids(74520)                                        # "gone", if it were asked
    first = placed(process(tmp_path, clock, "a"), 74520, pids)
    second = placed(process(tmp_path, clock, "b"), 74777, pids, place=place, host=host)
    try:
        first.start()
        clock.advance(1)
        second.start()
        assert second.coordinator.role == STANDBY, why
        clock.advance(29)
        assert second.coordinator.step() is False
        assert pids.asked == []
        clock.advance(1)
        assert second.coordinator.step() is True
    finally:
        first.close()
        second.close()


def test_the_early_take_over_can_be_turned_off_and_is_on_by_default(tmp_path, clock):
    from trailgrep.store.lease import pid_gone
    app = process(tmp_path, clock, "a")
    try:
        assert app.coordinator._gone is pid_gone
        assert app.coordinator.lease.place is not None
        off = Coordinator(app, gone=False, holder="h_off", host="siem-1", pid=5,
                          place=HERE)
        assert off._gone is None and off.lease.place == HERE and off.lease.pid == 5
        own = Coordinator(app, gone=Pids(), holder="h_own")
        assert isinstance(own._gone, Pids)
    finally:
        app.close()


def test_two_processes_with_one_process_id_never_take_each_other_for_gone(two, clock):
    """Both apps of a test are this very process, as two containers can both run the
    server as process 1. Neither can look the other up, so the timeout decides."""
    first, second = two
    pids = Pids(first.coordinator.lease.pid)
    first.coordinator._gone = second.coordinator._gone = pids
    first.start()
    second.start()
    assert second.coordinator.role == STANDBY and pids.asked == []


# -- SIGTERM is a clean stop --------------------------------------------------------------

class Listening(object):
    """A stand-in for the socket server: `serve_forever` does what the test says."""

    def __init__(self, forever, on_close=None):
        self.forever, self.on_close = forever, on_close
        self.closed = False

    def serve_forever(self, poll_interval=0.5):
        self.forever()

    def server_close(self):
        self.closed = True
        if self.on_close is not None:
            self.on_close()


def terminate_this_process():
    """Send SIGTERM to this process and wait to be interrupted, as a server does."""
    import os
    import signal
    import time
    os.kill(os.getpid(), signal.SIGTERM)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        time.sleep(0.01)
    raise AssertionError("SIGTERM did not end the server")


def needs_main_thread():
    import signal
    import threading
    if threading.current_thread() is not threading.main_thread() \
            or not hasattr(signal, "SIGTERM"):
        pytest.skip("signals are handled in the main thread only")
    return signal


def test_sigterm_stops_the_server_and_gives_the_lease_up(tmp_path, clock):
    signal = needs_main_thread()
    from trailgrep.server import httpd
    calls, shown = [], []
    first = process(tmp_path, clock, "a", calls)
    second = process(tmp_path, clock, "b", calls)
    before = signal.getsignal(signal.SIGTERM)
    server = Listening(terminate_this_process)
    try:
        httpd.serve(first, ready=shown.append, server=server)
        assert shown == [server] and server.closed
        assert calls == ["start a", "stop a", "close a"]       # the clean stop ran
        assert first.coordinator.role == INACTIVE
        assert first.coordinator.lease.read() is None, "the lease was given up"
        assert signal.getsignal(signal.SIGTERM) is before, "the handler is ours only while serving"
        # The process that starts next is primary at once, at the same moment.
        second.start()
        assert second.coordinator.role == PRIMARY
        assert calls[-1] == "start b"
    finally:
        first.close()
        second.close()


def test_a_second_sigterm_does_not_cut_the_stop_short(tmp_path, clock):
    signal = needs_main_thread()
    import os

    from trailgrep.server import httpd
    calls = []
    app = process(tmp_path, clock, "a", calls)
    again = lambda: os.kill(os.getpid(), signal.SIGTERM)     # noqa: E731 - during the stop
    try:
        httpd.serve(app, server=Listening(terminate_this_process, on_close=again))
        assert calls == ["start a", "stop a", "close a"]
        assert app.coordinator.lease.read() is None
    finally:
        app.close()


def test_ctrl_c_still_stops_the_server_the_same_way(tmp_path, clock):
    from trailgrep.server import httpd
    calls = []
    app = process(tmp_path, clock, "a", calls)

    def interrupted():
        raise KeyboardInterrupt()

    try:
        server = Listening(interrupted)
        httpd.serve(app, server=server)
        assert server.closed and calls == ["start a", "stop a", "close a"]
        assert app.coordinator.lease.read() is None
    finally:
        app.close()


def test_outside_the_main_thread_sigterm_is_left_alone():
    import signal
    import threading

    from trailgrep.server import httpd
    if not hasattr(signal, "SIGTERM"):
        pytest.skip("no SIGTERM here")
    before = signal.getsignal(signal.SIGTERM)
    seen = []

    def run():
        with httpd.stop_on_terminate() as handler:
            seen.append((signal.getsignal(signal.SIGTERM) is before, handler.stopping))

    thread = threading.Thread(target=run)
    thread.start()
    thread.join(10)
    assert seen == [(True, False)]
    # The handler itself: the first signal interrupts, a later one does nothing.
    handler = httpd._Terminate()
    with pytest.raises(KeyboardInterrupt):
        handler(signal.SIGTERM, None)
    assert handler(signal.SIGTERM, None) is None

"""The threads of the syslog intake on `GET /metrics` of a server.

A listener that is `failed` and a flusher that is not there were in the log only. The
intake service is the real one, on the server's own registry, read through
`App.handle` by a signed-in administrator; its sockets are stand-ins and its listener
starts no thread. What it does with them is tested in `tests/intake`.
"""

import threading

from test_server_platform_metrics import lines_of, page_of

from trailgrep.intake import listeners as listeners_module
from trailgrep.intake import service as service_module
from trailgrep.intake.service import IntakeService

FLUSHER = ("trailgrep_intake_flusher_running",
           "trailgrep_intake_flusher_start_failures_total",
           "trailgrep_intake_flusher_restarts_total")
LISTENER = ("trailgrep_intake_listener_listening",
            "trailgrep_intake_listener_start_failures_total",
            "trailgrep_intake_listener_restarts_total")
LABEL = '{listener="lsn_edge",protocol="udp"}'
STORED = {"id": "lsn_edge", "name": "edge", "protocol": "udp", "host": "0.0.0.0",
          "port": 5514, "receiver_id": "cr_none", "allow": [], "tls": None,
          "enabled": True}


class Socket(object):
    def close(self):
        pass


class Layer(object):
    """Where the listener gets its socket: one that nothing arrives on."""

    def udp(self, host, port):
        return Socket()


def shown(client):
    text = page_of(client)
    return ([lines_of(text, name) for name in FLUSHER],
            [lines_of(text, name) for name in LISTENER])


def test_the_threads_of_the_syslog_intake_are_on_the_metrics_page(app, admin, clock,
                                                                  monkeypatch):
    assert shown(admin) == ([{}, {}, {}], [{}, {}, {}]), "the service is not loaded"

    short = [True]                                       # no thread can be had
    real = threading.Thread.start

    def start(thread):
        if short and thread.name == "trailgrep-intake-flush":
            raise RuntimeError("can't start new thread")
        return real(thread)

    def spawn(target, name):
        if short:
            raise RuntimeError("can't start new thread")
        return None                                      # nothing arrives: none is needed

    monkeypatch.setattr(threading.Thread, "start", start)
    monkeypatch.setattr(service_module, "FLUSH_SECONDS", 0.01)
    app.store.set_setting(listeners_module.SETTING, {"items": [STORED]})
    service = IntakeService(app, layer=Layer(), spawn=spawn)
    app.services["intake"] = service
    try:
        assert shown(admin) == ([{}, {}, {}], [{}, {}, {}]), "not started: it runs none"
        service.start()
        assert shown(admin) == ([{"": 0}, {"": 1}, {"": 0}],
                                [{LABEL: 0}, {LABEL: 1}, {LABEL: 0}])

        del short[:]                                     # threads can be had again
        clock.advance(listeners_module.RETRY_SECONDS)
        service.tick()
        assert shown(admin) == ([{"": 1}, {"": 1}, {"": 0}],
                                [{LABEL: 1}, {LABEL: 1}, {LABEL: 0}])
    finally:
        service.stop()
        app.services.pop("intake", None)
    assert shown(admin) == ([{}, {}, {}], [{}, {}, {}])

"""`GET /v1/status` does not say that all is well while a service that was to start did
not, runs without something it needs, or the stored secrets cannot be checked.

The registry of services keeps why a service was skipped, and the status reads it. All
through `App.handle`; nothing opens a socket.
"""

import sys
import types

import pytest
from server_testlib import Client, make_app

from trailgrep.api.services import impaired, load_services, service_name
from trailgrep.api.testing import FakeApp


# ------------------------------------------------------------------ the service registry


def module(name, create):
    made = types.ModuleType(name)
    made.NAME = name.split(".")[1]
    made.create = create
    return made


def refuses(app):
    raise RuntimeError("the state file\n cannot be opened")


def test_a_service_that_fails_to_start_is_kept_with_its_reason(monkeypatch):
    monkeypatch.setitem(sys.modules, "trailgrep.broken.service",
                        module("trailgrep.broken.service", refuses))
    monkeypatch.setitem(sys.modules, "trailgrep.sound.service",
                        module("trailgrep.sound.service", lambda app: object()))
    app, logs = FakeApp(), []
    entries = load_services(app, ("trailgrep.broken.service", "trailgrep.sound.service",
                                  "trailgrep.absent.service"), logs.append)
    assert [entry.name for entry in entries] == ["sound"] and sorted(app.services) == ["sound"]
    assert app.services_failed == {"broken": "RuntimeError: the state file cannot be opened"}
    assert len(logs) == 2           # both were logged; only one of them is a failure
    with pytest.raises(RuntimeError):
        load_services(FakeApp(), ("trailgrep.broken.service",), strict=True)


def test_a_module_that_is_not_installed_is_not_a_failure_but_a_broken_import_is(monkeypatch):
    def broken_import(app):
        import trailgrep.no_such_dependency  # noqa: F401
    monkeypatch.setitem(sys.modules, "trailgrep.needy.service",
                        module("trailgrep.needy.service", broken_import))
    app = FakeApp()
    load_services(app, ("trailgrep.absent.service", "elsewhere_absent_service",
                        "trailgrep.needy.service"))
    assert list(app.services_failed) == ["needy"]
    assert app.services_failed["needy"].startswith("ModuleNotFoundError: ")
    assert service_name("trailgrep.detect.service") == "detect"
    assert service_name("elsewhere.service") == "elsewhere.service"


def test_impaired_collects_what_the_services_say():
    class Service(object):
        def __init__(self, impaired=None):
            self.impaired = impaired
    found = impaired({"detect": Service("its state file\n could not be opened."),
                      "cases": Service(), "health": object(), "odd": Service(7),
                      "blank": Service("  ")})
    assert found == {"detect": "its state file could not be opened."}


def test_status_is_degraded_for_a_failed_or_an_impaired_service_only(tmp_path):
    """An app that was asked for no service misses them all and is `ok`: nothing that
    was to start failed."""
    app = make_app(tmp_path)
    try:
        admin = Client(app)
        admin.setup()
        status = admin.get("/v1/status").json_body()
        assert status["status"] == "ok" and "detect" in status["services"]["missing"]
        assert status["services"]["failed"] == {} and status["services"]["impaired"] == {}

        app.services_failed = {"reports": "DatabaseError: file is not a database"}
        status = admin.get("/v1/status").json_body()
        assert status["status"] == "degraded"
        assert status["services"]["failed"] == {"reports": "DatabaseError: file is not a "
                                                           "database"}
        assert status["reasons"]["services.reports"].startswith(
            "The reports service is not running: it did not start (DatabaseError")

        app.services_failed = {}

        class Impaired(object):
            impaired = "its state file could not be opened."
        app.services["detect"] = Impaired()
        status = admin.get("/v1/status").json_body()
        assert status["status"] == "degraded"
        assert status["services"]["impaired"] == {"detect": "its state file could not be "
                                                            "opened."}
        assert status["reasons"]["services.detect"] == (
            "The detect service is impaired: its state file could not be opened.")
    finally:
        app.close()


def test_status_says_so_when_the_stored_secrets_cannot_be_checked(tmp_path, monkeypatch):
    logs = []
    app = make_app(tmp_path, logs=logs)
    try:
        admin = Client(app)
        admin.setup()

        def broken(limit=500):
            raise RuntimeError("database disk image is malformed")
        monkeypatch.setattr(app.store, "secret_status", broken)
        status = admin.get("/v1/status").json_body()
        assert status["status"] == "degraded" and status["store"]["secrets_unreadable"] is None
        assert status["reasons"]["store.secrets"].startswith(
            "The stored secrets could not be checked.")
        assert any("the stored secrets could not be checked" in line for line in logs)
    finally:
        app.close()

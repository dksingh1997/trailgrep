"""Report runs live in `<data_dir>/reports.db`, beside the store. A backup of the data
directory must carry them: this runs the server's own backup and restore over a data
directory that holds a report run and reads the run and its file back.

The app is the real `trailgrep.server.app.App` with the fake engine; no socket is opened.
"""

import os

import pytest

from trailgrep.api.http import Request
from trailgrep.auth import Principal
from trailgrep.reports.runs import RunLog
from trailgrep.reports.service import ReportService
from test_reports_service import NOW, Clock, Wire, report


@pytest.fixture
def server(tmp_path):
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.server.app import App
    data = tmp_path / "data"
    data.mkdir()
    app = App({"data_dir": str(data), "public_url": "https://trailgrep.example.com"},
              engine=FakeEngine(), clock=Clock(),
              env={"TRAILGREP_SECRET_KEY": "test-secret-key-for-reports-0001"},
              service_modules=[], route_modules=[], log=lambda message: None)
    try:
        app.engine.add("main", [{"_time": "2026-12-21T11:%02d:00.000Z" % minute,
                                 "_type": "okta:system",
                                 "ecs": {"event": {"action": "user-login"}}}
                                for minute in range(12)])
        service = ReportService(app, transport=Wire())
        app.services["reports"] = service
        yield app, service, str(data)
    finally:
        app.services["reports"].stop()
        app.close()


def test_the_run_log_is_a_database_in_the_data_directory(server):
    from trailgrep.server.backup import find_databases
    app, service, data = server
    assert service.log.path == os.path.join(data, "reports.db")
    names, _ = find_databases(data)
    assert "reports.db" in names and "trailgrep.db" in names


def test_a_backup_and_restore_brings_back_the_runs_and_their_output(server, tmp_path):
    from trailgrep.server.backup import backup, restore, verify
    app, service, data = server
    record = service.create(report(format="csv"))
    caller = Request.build("POST", "/v1/reports/x/run", principal=Principal.system())
    run = service.run_now(caller, record.id)
    assert run["status"] == "succeeded", run["error"]
    name, _, output = service.download(record.id, run["id"], "01-events.csv")
    assert output == b"count\r\n12\r\n"

    target = str(tmp_path / "trailgrep-backup.tar.gz")
    manifest = backup(data, target, now=NOW)
    assert "reports.db" in [entry["path"] for entry in manifest["databases"]]
    assert verify(target) == []

    fresh = str(tmp_path / "restored")
    restored = restore(target, fresh, now=NOW)
    assert "reports.db" in restored["restored"]
    log = RunLog(os.path.join(fresh, "reports.db"))
    try:
        kept = log.get(run["id"])
        assert kept["status"] == "succeeded" and kept["report_id"] == record.id
        assert kept["period"] == run["period"] and kept["files"] == run["files"]
        files = {item["name"]: item["data"] for item in log.files(run["id"])}
        assert files[name] == output
        assert log.last(record.id)["id"] == run["id"]
    finally:
        log.close()

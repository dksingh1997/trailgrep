"""Exercise the external freshness check with the real chunk writer and query route."""

import importlib.util
import json
from pathlib import Path

import pytest

from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.cluster.ingestnode import NodeSettings, run_node
from trailgrep.engine import open_engine
from trailgrep.objstore import open_store
from trailgrep.server import App


PATH = Path(__file__).resolve().parents[2] / "deploy" / "monitoring" / "canary.py"
SPEC = importlib.util.spec_from_file_location("canary", PATH)
canary = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(canary)


def test_probe_indexes_one_synthetic_object_and_finds_it_via_query_api(tmp_path):
    source = (tmp_path / "source").as_uri()
    rule = {"id": "probe", "name": "probe", "index": canary.INDEX,
            "source_type": "custom:json", "prefix": "", "key_regex": ".*"}
    settings = NodeSettings(source=source, rule=rule, job="probe", engine="chunk",
                            engine_url=str(tmp_path / "chunks"), partitions=1,
                            options={"scan_workers": 0})
    engine = open_engine("chunk", settings.engine_url, scan_workers=0, search_nodes=())
    app = App({"data_dir": str(tmp_path / "api")}, engine=engine, log=lambda *args: None,
              env={}, route_modules=("query",), service_modules=("trailgrep.queryapi.service",))
    try:
        app.store.create("roles", {"name": "probe", "permissions": ["query:run"],
                                   "indexes": [canary.INDEX]})
        username = "probe@example.com"
        user = app.auth.create_user(username, roles=["probe"])
        principal = Principal("user", user_id=user.id, username=username)

        seen = []

        def query(body, timeout):
            assert 0 < timeout <= 10
            result = run_node(settings)
            assert result["ok"] and result["events"] == (0 if seen else 1), result.get("errors")
            seen.append(body)
            response = call(app, app.router, "POST", "/v1/query", body, principal=principal)
            assert response.status == 200
            return response.json_body()

        assert canary.measure(open_store(source), query, 10) >= 0
        assert len(seen) == 2 and seen[0] == seen[1]
        assert not list((tmp_path / "source").glob("probe-*.json"))
        assert run_node(settings)["events"] == 0
    finally:
        app.close()


@pytest.mark.parametrize("meta,count", [({"partial": True}, 1), ({"exact": False}, 1),
                                        ({"approximate": True}, 1), ({}, 2)])
def test_rejects_incomplete_or_duplicate_canaries(tmp_path, meta, count):
    result = {"columns": ["n"], "rows": [[count]], "meta": {"exact": True, **meta}}
    with pytest.raises(ValueError):
        canary.measure(open_store(tmp_path.as_uri()), lambda body, timeout: result, 1)


def test_freshness_timeout_retries_zero_counts_with_a_deadline(tmp_path):
    now = [0]
    result = {"columns": ["n"], "rows": [[0]], "meta": {"exact": True}}

    def wait(t):
        now[0] += t

    with pytest.raises(TimeoutError):
        canary.measure(open_store(tmp_path.as_uri()), lambda body, timeout: result, 3,
                       clock=lambda: now[0], sleep=wait)
    assert now[0] == 3


def test_config_failure_cannot_disclose_the_query_credential(tmp_path, capsys):
    token_file = tmp_path / "key"
    token_file.write_text("secret-marker-here")
    output = tmp_path / "canary.prom"
    canary.write_metrics(output, 0.1)
    assert "trailgrep_canary_time_to_search_seconds 0.100000" in output.read_text()
    code = canary.main(["--source", tmp_path.as_uri(), "--api", "http://example.com",
                        "--token-file", str(token_file), "--output", str(output)])
    assert code == 1 and "trailgrep_canary_ok 0" in output.read_text()
    assert "time_to_search" not in output.read_text()
    assert "secret-marker" not in output.read_text() and not any(capsys.readouterr())
    assert not any(tmp_path.glob("probe-*.json"))


def test_https_query_rejects_redirects_and_never_authenticates_at_a_second_origin(monkeypatch):
    seen = []

    class Connection:
        def __init__(self, host, port, timeout):
            assert host == "example.com" and timeout <= 5

        def request(self, method, path, body, headers):
            seen.append((method, path))
            assert headers["Authorization"] == "Bearer private"
            assert json.loads(body) == canary.query_body("test")

        def getresponse(self):
            return type("Response", (), {"status": 302})()

        def close(self):
            seen.append("close")

    monkeypatch.setattr(canary.http.client, "HTTPSConnection", Connection)
    with pytest.raises(ValueError):
        canary.client("https://example.com", "private")(canary.query_body("test"), 8)
    assert seen == [("POST", "/v1/query"), "close"]


def test_canary_rules_have_scrapable_source_metrics(tmp_path):
    import re
    import yaml

    page = tmp_path / "probe.prom"
    canary.write_metrics(page, 1.1)
    metrics = set(re.findall(r"(?m)^(trailgrep_[a-z0-9_]+)(?:\{| )", page.read_text()))
    rules = yaml.safe_load((PATH.parent / "canary.rules.yml").read_text())["groups"][0]["rules"]
    assert len(rules) == 4
    for rule in rules:
        assert set(re.findall(r"\btrailgrep_[a-z0-9_]+", rule["expr"])) <= metrics


def test_late_duplicate_is_rejected_and_source_is_cleaned(tmp_path):
    answers = iter([1, 2])
    now = [0.0]

    def query(*_args):
        return {"meta": {"exact": True}, "columns": ["n"], "rows": [[next(answers)]]}

    with pytest.raises(canary.ProbeFailure, match="duplicate"):
        canary.measure(open_store(tmp_path.as_uri()), query, 5, clock=lambda: now[0],
                       sleep=lambda dt: now.__setitem__(0, now[0] + dt))
    assert not list(tmp_path.glob("probe-*.json"))


@pytest.mark.parametrize("cause", ["upload", "query", "incomplete", "duplicate", "cleanup"])
def test_canary_reports_bounded_failure_categories_and_never_leaks_details(tmp_path, monkeypatch, cause):
    class Store:
        def put(self, key, data):
            if cause == "upload":
                raise OSError("sensitive-auth-string")

        def delete(self, key):
            if cause == "cleanup":
                raise PermissionError("sensitive-auth-string")

    def query(*_args):
        if cause == "cleanup":
            return {"meta": {"exact": True}, "columns": ["n"], "rows": [[1]]}
        if cause == "query":
            raise ValueError("sensitive-auth-string")
        return {"meta": {"exact": cause != "incomplete"}, "columns": ["n"], "rows": [[2]]}

    monkeypatch.setattr(canary, "open_store", lambda *_: Store())
    monkeypatch.setattr(canary, "client", lambda *_: query)
    token = tmp_path / "token"
    token.write_text("private")
    path = tmp_path / "check.prom"
    assert canary.main(["--api", "https://example.org", "--token-file", str(token),
                        "--source", str(tmp_path), "--output", str(path)]) == 1
    assert 'trailgrep_canary_result{reason="%s"} 1' % cause in path.read_text()
    assert "sensitive-auth-string" not in path.read_text()


def test_unavailable_endpoint_has_a_separate_timeout_category(tmp_path):
    now = [0]
    with pytest.raises(canary.ProbeTimeout, match="unavailable"):
        canary.measure(open_store(tmp_path.as_uri()), lambda *_: None, 2, clock=lambda: now[0],
                       sleep=lambda dt: now.__setitem__(0, now[0] + dt))
    assert not list(tmp_path.glob("probe-*.json"))


def test_transport_errors_are_retried_until_the_canary_deadline(tmp_path):
    import socket
    import ssl

    for error in (socket.timeout(), socket.gaierror(), ssl.SSLCertVerificationError()):
        now, attempts = [0], []
        def unavailable(_, remaining):
            attempts.append(remaining)
            raise error
        with pytest.raises(canary.ProbeTimeout, match="unavailable"):
            canary.measure(open_store(tmp_path.as_uri()), unavailable, 3, clock=lambda: now[0],
                           sleep=lambda dt: now.__setitem__(0, now[0] + dt))
        assert attempts == [3, 2, 1]


def test_cleanup_never_masks_a_critical_canary_failure():
    class Store:
        def put(self, key, data):
            pass

        def delete(self, key):
            raise OSError("cleanup")

    with pytest.raises(canary.ProbeFailure, match="incomplete"):
        canary.measure(Store(), lambda *_: {}, 2)

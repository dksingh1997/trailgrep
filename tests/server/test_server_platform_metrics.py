"""`GET /metrics`: the Prometheus text format, who may read it, and what it counts.
Every request goes through `App.handle`; nothing opens a socket."""

import re

import pytest
from server_testlib import (PASSWORD, SECRET_KEY, Client, audit_events, error_code,
                            error_message, header, make_app, make_engine)

from trailgrep.auth import Principal
from trailgrep.server.config import ConfigError, load_config
from trailgrep.server.metrics import CONTENT_TYPE, METRICS, Metrics, Sample

TOKEN = "scrape-token-0123456789abcdef"


def lines_of(text, name):
    """The sample lines of one metric: `{labels text or "": value}`."""
    found = {}
    for line in text.splitlines():
        match = re.match(r"^%s(\{.*\})? (\S+)$" % re.escape(name), line)
        if match:
            found[match.group(1) or ""] = float(match.group(2))
    return found


# -- the registry --------------------------------------------------------------------------

def test_render_is_the_prometheus_text_format():
    metrics = Metrics(buckets=(0.1, 1.0))
    metrics.inc("trailgrep_http_requests_total", {"method": "GET", "route": "/v1/me", "status": "200"})
    metrics.inc("trailgrep_http_requests_total", {"status": "200", "route": "/v1/me", "method": "GET"}, 2)
    metrics.inc("trailgrep_ingest_bytes_total", None, 1536)
    for seconds in (0.05, 0.5, 5.0):
        metrics.observe("trailgrep_http_request_duration_seconds", {"route": "/v1/me"}, seconds)
    text = metrics.render()

    assert text.endswith("\n")
    assert "# HELP trailgrep_http_requests_total API and web app requests answered" in text
    assert "# TYPE trailgrep_http_requests_total counter\n" in text
    assert 'trailgrep_http_requests_total{method="GET",route="/v1/me",status="200"} 3\n' in text
    assert "trailgrep_ingest_bytes_total 1536\n" in text
    assert "# TYPE trailgrep_http_request_duration_seconds histogram\n" in text
    for expected in ('trailgrep_http_request_duration_seconds_bucket{route="/v1/me",le="0.1"} 1',
                     'trailgrep_http_request_duration_seconds_bucket{route="/v1/me",le="1"} 2',
                     'trailgrep_http_request_duration_seconds_bucket{route="/v1/me",le="+Inf"} 3',
                     'trailgrep_http_request_duration_seconds_sum{route="/v1/me"} 5.55',
                     'trailgrep_http_request_duration_seconds_count{route="/v1/me"} 3'):
        assert expected + "\n" in text
    assert metrics.value("trailgrep_http_requests_total",
                         {"method": "GET", "route": "/v1/me", "status": "200"}) == 3
    assert metrics.count("trailgrep_http_request_duration_seconds", {"route": "/v1/me"}) == 3
    # Every line is a comment or `name{labels} value`.
    for line in text.splitlines():
        assert line.startswith("# ") or re.match(
            r'^[a-z_][a-z0-9_]*(\{([a-z_]+="[^"]*",?)*\})? [0-9eE+.\-]+(Inf|NaN)?$', line), line


def test_every_declared_metric_is_on_the_page_before_anything_happened():
    text = Metrics().render()
    for name, (kind, _) in METRICS.items():
        assert "# TYPE %s %s\n" % (name, kind) in text
    assert "trailgrep_ingest_events_total 0\n" in text


def test_label_values_are_escaped_and_series_are_bounded():
    metrics = Metrics()
    metrics.inc("trailgrep_queries_total", {"source": 'a"b\\c\nd', "outcome": "success"})
    assert 'source="a\\"b\\\\c\\nd"' in metrics.render()
    for number in range(6000):
        metrics.inc("trailgrep_audit_events_total", {"outcome": "o%d" % number})
    shown = lines_of(metrics.render(), "trailgrep_audit_events_total")
    assert len(shown) <= 5001 and shown['{overflow="true"}'] >= 1000


def test_a_collector_that_fails_is_left_out_and_counted():
    metrics = Metrics()
    metrics.add_collector(lambda: [Sample("trailgrep_good", "gauge", "Fine.", [({}, 7)])], "good")

    def broken():
        raise RuntimeError("the reading failed")
    metrics.add_collector(broken, "broken")
    text = metrics.render()
    assert "# TYPE trailgrep_good gauge\ntrailgrep_good 7\n" in text
    assert 'trailgrep_metrics_collector_errors_total{collector="broken"} 1\n' in text
    assert "the reading failed" not in text


# -- who may read it -----------------------------------------------------------------------

@pytest.fixture
def scraped(tmp_path, clock):
    app = make_app(tmp_path, clock=clock, env={"TRAILGREP_SECRET_KEY": SECRET_KEY})
    yield app
    app.close()


def with_token(tmp_path, clock=None):
    return make_app(tmp_path, clock=clock, config={"metrics_token": TOKEN})


def test_the_page_is_never_public(app):
    anonymous = Client(app)
    refused = anonymous.get("/metrics")
    assert refused.status == 401 and error_code(refused) == "unauthenticated"
    assert header(refused, "www-authenticate")
    assert b"trailgrep_http_requests_total" not in refused.data()
    for sent in ("Bearer ", "Bearer anything-at-all", "Bearer None", "Basic abc"):
        assert anonymous.get("/metrics", headers={"Authorization": sent}).status == 401


def test_an_administrator_reads_it_and_a_role_without_settings_read_does_not(app, admin, member):
    page = admin.get("/metrics")
    assert page.status == 200
    assert page.content_type == CONTENT_TYPE
    assert header(page, "cache-control") == "no-store"
    assert b"# TYPE trailgrep_http_requests_total counter" in page.data()

    made = admin.post("/v1/roles", {"name": "searcher", "permissions": ["query:run"]})
    assert made.status == 201
    ann = member("ann@example.com", "searcher")
    refused = ann.get("/metrics")
    assert refused.status == 403 and "settings:read" in error_message(refused)
    denied = [event for event in audit_events(app) if event["action"] == "access.denied"]
    assert denied and denied[-1]["detail"]["permission"] == "settings:read"
    assert b"trailgrep_" not in refused.data().replace(b"trailgrep_session", b"")

    key = admin.post("/v1/api-keys", {"name": "ops"}).json_body()["key"]
    assert Client(app, key=key).get("/metrics").status == 200


def test_the_metrics_token_reads_the_page_and_nothing_else(tmp_path):
    app = with_token(tmp_path)
    try:
        scraper = Client(app, ip="203.0.113.40")
        bearer = {"Authorization": "Bearer " + TOKEN}
        page = scraper.get("/metrics", headers=bearer)
        assert page.status == 200 and b"trailgrep_build_info" in page.data()
        assert TOKEN.encode("ascii") not in page.data()

        assert scraper.get("/metrics", headers={"Authorization": "Bearer " + TOKEN[:-1]}).status == 401
        assert scraper.get("/metrics", headers={"Authorization": "Bearer " + TOKEN + "x"}).status == 401
        assert scraper.get("/metrics").status == 401
        assert scraper.get("/metrics?token=" + TOKEN).status == 401     # never in a URL
        for path in ("/v1/me", "/v1/users", "/v1/status", "/v1/openapi.json"):
            assert scraper.get(path, headers=bearer).status == 401, path
        assert scraper.post("/metrics", headers=bearer).status in (401, 405)
        assert scraper.get("/metrics", headers={"Authorization": "Splunk " + TOKEN}).status == 401
        assert scraper.get("/metrics", headers=bearer).request.principal is None
    finally:
        app.close()


def test_the_token_is_counted_against_the_anonymous_rate_limit(tmp_path):
    app = make_app(tmp_path, config={"metrics_token": TOKEN, "rate_limit": "anonymous=3"})
    try:
        scraper = Client(app, ip="203.0.113.41")
        bearer = {"Authorization": "Bearer " + TOKEN}
        answers = [scraper.get("/metrics", headers=bearer).status for _ in range(4)]
        assert answers == [200, 200, 200, 429]
    finally:
        app.close()


def test_without_a_configured_token_no_bearer_opens_the_page(app):
    for sent in ("", "None", "(set)", "null"):
        refused = Client(app).get("/metrics", headers={"Authorization": "Bearer " + sent})
        assert refused.status == 401


def test_the_token_is_a_secret_setting(tmp_path):
    env = {"TRAILGREP_DATA_DIR": str(tmp_path / "data"), "TRAILGREP_METRICS_TOKEN": TOKEN}
    config = load_config(env)
    assert config.metrics_token == TOKEN
    assert config["metrics_token"] == "(set)" and TOKEN not in repr(dict(config))
    assert "metrics_token" not in config.to_public()
    assert load_config({"TRAILGREP_DATA_DIR": str(tmp_path / "data")}).metrics_token is None

    with pytest.raises(ConfigError) as caught:
        load_config(dict(env, TRAILGREP_METRICS_TOKEN="tiny-token"))
    assert "at least 16 characters" in str(caught.value)
    assert "tiny-token" not in str(caught.value)

    path = tmp_path / "trailgrep.yaml"
    path.write_text("metrics_token: %s\n" % TOKEN)
    with pytest.raises(ConfigError) as caught:
        load_config({"TRAILGREP_DATA_DIR": str(tmp_path / "data")}, str(path))
    assert "does not belong in the config file" in str(caught.value)
    assert TOKEN not in str(caught.value)


# -- what it counts ------------------------------------------------------------------------

def page_of(client):
    response = client.get("/metrics")
    assert response.status == 200
    return response.data().decode("utf-8")


def test_requests_by_route_and_status_and_their_latency(app, admin):
    for _ in range(3):
        admin.get("/v1/me")
    admin.get("/v1/users/usr_does_not_exist")
    admin.get("/v1/no/such/path")
    Client(app).get("/v1/me")
    text = page_of(admin)

    requests = lines_of(text, "trailgrep_http_requests_total")
    assert requests['{method="GET",route="/v1/me",status="200"}'] == 3
    assert requests['{method="GET",route="/v1/me",status="401"}'] == 1
    assert requests['{method="GET",route="/v1/users/{id}",status="404"}'] == 1   # the pattern
    assert requests['{method="GET",route="unmatched",status="404"}'] == 1
    assert requests['{method="POST",route="/v1/auth/setup",status="201"}'] == 1
    assert "usr_does_not_exist" not in text and "/v1/no/such/path" not in text

    counts = lines_of(text, "trailgrep_http_request_duration_seconds_count")
    assert counts['{method="GET",route="/v1/me"}'] == 4
    buckets = lines_of(text, "trailgrep_http_request_duration_seconds_bucket")
    assert buckets['{method="GET",route="/v1/me",le="+Inf"}'] == 4
    assert lines_of(text, "trailgrep_http_request_duration_seconds_sum")[
        '{method="GET",route="/v1/me"}'] >= 0


def test_ingest_and_collect_counters_follow_recorded_usage(app, admin):
    app.record_usage("bytes_ingested", 4096, index="main", source="aws:cloudtrail")
    app.record_usage("events_ingested", 12, index="main", source="aws:cloudtrail")
    app.record_usage("bytes_ingested", 1024, index="other")
    app.record_usage("bytes_collected", 9000, source="push")
    app.record_usage("events_collected", 30, source="push")
    text = page_of(admin)
    assert lines_of(text, "trailgrep_ingest_bytes_total") == {"": 5120}
    assert lines_of(text, "trailgrep_ingest_events_total") == {"": 12}
    assert lines_of(text, "trailgrep_collected_bytes_total") == {"": 9000}
    assert lines_of(text, "trailgrep_collected_events_total") == {"": 30}


def test_queries_are_counted_by_source_and_outcome(app, admin):
    def run_query(app_, request):
        result = app_.query(request, request.json_object().get("query"))
        return {"events": result.events, "meta": result.meta}
    app.router.post("/v1/query", run_query, permission="query:run")

    assert admin.post("/v1/query", {"query": "team=a"}).status == 200
    assert admin.post("/v1/query", {"query": "team=b"}).status == 200
    app.query(Principal.system(), "hello", source="detection")
    text = page_of(admin)
    queries = lines_of(text, "trailgrep_queries_total")
    assert queries['{outcome="success",source="app"}'] == 2
    assert queries['{outcome="success",source="detection"}'] == 1
    assert lines_of(text, "trailgrep_query_duration_seconds_count")['{source="app"}'] == 2
    assert lines_of(text, "trailgrep_query_events_scanned_total")[""] > 0


def test_alerts_and_sink_deliveries_come_from_the_store(app, admin, clock):
    for number, status in enumerate(("open", "open", "closed")):
        app.store.create("alerts", {
            "rule_id": "test.rule", "title": "Alert %d" % number, "severity": "high",
            "status": status, "first_seen": "2026-12-24T09:00:00Z"})
    for status in ("delivered", "delivered", "delivered", "failed", "retrying"):
        app.store.create("deliveries", {"alert_id": "alr_1", "sink_id": "snk_1",
                                        "status": status, "time": "2026-12-24T09:00:00Z"})
    clock.advance(16)                                    # past the collector's memory
    text = page_of(admin)
    assert "trailgrep_metrics_collector_errors_total{" not in text
    assert lines_of(text, "trailgrep_alerts_raised_total") == {"": 3}
    alerts = lines_of(text, "trailgrep_alerts")
    assert alerts['{status="open"}'] == 2 and alerts['{status="closed"}'] == 1
    deliveries = lines_of(text, "trailgrep_sink_deliveries_total")
    assert deliveries['{status="delivered"}'] == 3 and deliveries['{status="failed"}'] == 1
    assert deliveries['{status="retrying"}'] == 1 and deliveries['{status="skipped"}'] == 0
    assert lines_of(text, "trailgrep_sink_delivery_failures_total") == {"": 1}
    assert lines_of(text, "trailgrep_audit_backlog_events")[""] > 0


def test_scheduler_lag_is_on_the_page(app, admin, clock):
    ran = []
    job = app.scheduler.add("test.slow", 60, ran.append)
    app.scheduler.run_due(clock())
    assert ran and job.runs == 1
    text = page_of(admin)
    assert lines_of(text, "trailgrep_scheduler_running") == {"": 0}
    assert lines_of(text, "trailgrep_scheduler_lag_seconds") == {"": 0}
    assert lines_of(text, "trailgrep_scheduler_job_runs_total")['{job="test.slow"}'] == 1

    app.scheduler.expected = True                         # as after start(), but no thread runs
    clock.advance(60 + 45)                                # due 45 seconds ago, never started
    text = page_of(admin)
    assert lines_of(text, "trailgrep_scheduler_job_lag_seconds")['{job="test.slow"}'] == 45
    assert lines_of(text, "trailgrep_scheduler_lag_seconds")[""] >= 45

    job.running, job.last_started = True, clock() - 500  # a run that will not end
    text = page_of(admin)
    assert lines_of(text, "trailgrep_scheduler_job_lag_seconds")['{job="test.slow"}'] == 440
    app.scheduler.expected = False


def test_a_failing_job_is_counted(app, admin, clock):
    def fail(now):
        raise RuntimeError("no")
    app.scheduler.add("test.broken", 60, fail)
    app.scheduler.run_due(clock())
    text = page_of(admin)
    assert lines_of(text, "trailgrep_scheduler_job_failures_total")['{job="test.broken"}'] == 1


class Engine(object):
    """The fake engine, with a switch for whether it answers."""

    def __init__(self):
        self.inner = make_engine()
        self.up = True

    def health(self):
        if not self.up:
            raise OSError("connection refused")
        return True

    def __getattr__(self, name):
        return getattr(self.inner, name)


def test_engine_reachability_is_on_the_page(tmp_path, clock):
    engine = Engine()
    app = make_app(tmp_path, clock=clock, engine=engine)
    try:
        client = Client(app)
        assert client.setup().status == 201
        assert lines_of(page_of(client), "trailgrep_engine_up") == {"": 1}
        engine.up = False
        assert lines_of(page_of(client), "trailgrep_engine_up") == {"": 1}   # remembered 15 s
        clock.advance(16)
        assert lines_of(page_of(client), "trailgrep_engine_up") == {"": 0}
        engine.up = True
        clock.advance(16)
        assert lines_of(page_of(client), "trailgrep_engine_up") == {"": 1}
    finally:
        app.close()


def test_the_page_has_the_build_the_disk_and_the_process_readings(app, admin):
    text = page_of(admin)
    assert re.search(r'^trailgrep_build_info\{version="[^"]+"\} 1$', text, re.M)
    assert lines_of(text, "trailgrep_uptime_seconds")[""] >= 0
    assert lines_of(text, "trailgrep_data_dir_free_bytes")[""] > 0
    assert lines_of(text, "trailgrep_data_dir_total_bytes")[""] > 0
    assert lines_of(text, "trailgrep_audit_writer_consecutive_failures") == {"": 0}
    assert lines_of(text, "trailgrep_rate_limit_callers")[""] >= 1
    assert lines_of(text, "trailgrep_idempotency_keys") == {"": 0}
    assert lines_of(text, "trailgrep_audit_events_total")['{outcome="success"}'] >= 1
    assert PASSWORD not in text and SECRET_KEY not in text


def test_metrics_is_an_api_path_so_the_web_app_never_answers_it(app):
    from trailgrep.server.static import is_api_path
    assert is_api_path("/metrics") and not is_api_path("/metrics.html")


def test_audit_events_are_counted_whoever_wrote_them(app, admin, member):
    """Services write audit events straight to the store (a new user, a sign-in); the
    counter covers those too, not only the events of `App.audit`."""
    assert admin.post("/v1/roles", {"name": "searcher",
                                    "permissions": ["query:run"]}).status == 201
    reader = member("reader@example.com", "searcher")
    assert reader.post("/v1/users", {"username": "x@example.com"}).status == 403
    events = audit_events(app)
    assert len(events) >= 5
    by_outcome = {}
    for event in events:
        by_outcome[event["outcome"]] = by_outcome.get(event["outcome"], 0) + 1
    assert by_outcome.get("denied", 0) >= 1
    shown = lines_of(page_of(admin), "trailgrep_audit_events_total")
    assert shown == {'{outcome="%s"}' % outcome: count for outcome, count in by_outcome.items()}

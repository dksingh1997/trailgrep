"""Log lines: text by default, one JSON object per line with `log_format: json`,
credentials hidden in both, and query text only with `log_queries`. Everything logs
through `App.log`."""

import io
import json

import pytest
from server_testlib import PASSWORD, Client, Clock, make_app

from trailgrep.auth import Principal
from trailgrep.server import context, httpd, logs
from trailgrep.server.config import ConfigError, from_mapping

KEY = "tgk_0123456789abcdef0123456789abcdef"


def json_app(tmp_path, lines, **config):
    settings = {"log_format": "json"}
    settings.update(config)
    return make_app(tmp_path, lines, Clock(), config=settings,
                    auth_overrides={"password_iterations": 1000, "setup_from_anywhere": True})


def parsed(lines):
    return [json.loads(line) for line in lines]


# -- the setting -----------------------------------------------------------------------------

def test_text_is_the_default_and_the_message_is_written_as_it_was(tmp_path):
    lines = []
    app = make_app(tmp_path, lines)
    try:
        assert app.config["log_format"] == "text" and app.config["log_queries"] is False
        app.log("sinks: delivery to secops-slack failed: timed out")
        assert lines == ["sinks: delivery to secops-slack failed: timed out"]
    finally:
        app.close()


def test_the_format_must_be_one_the_server_knows(tmp_path):
    with pytest.raises(ConfigError) as wrong:
        from_mapping({"data_dir": str(tmp_path), "log_format": "xml"})
    assert "text or json" in str(wrong.value)
    assert logs.FORMATS == ("text", "json")


def test_text_lines_on_standard_error_start_with_the_time(tmp_path, monkeypatch):
    from trailgrep.server.app import App
    seen = io.StringIO()
    monkeypatch.setattr("sys.stderr", seen)
    app = App({"data_dir": str(tmp_path / "data")}, clock=Clock(), env={},
              route_modules=(), service_modules=())
    try:
        app.log("ready")
        app.config._values["log_format"] = "json"
        app.log("ready")
    finally:
        app.close()
    text, line = seen.getvalue().splitlines()[-2:]
    assert text == "2026-12-24T10:00:00Z ready"
    assert json.loads(line) == {"ts": "2026-12-24T10:00:00.000Z", "level": "info",
                                "msg": "ready"}


# -- json lines ------------------------------------------------------------------------------

def test_a_json_line_outside_any_request_has_the_time_the_level_and_the_message(tmp_path):
    lines = []
    app = json_app(tmp_path, lines)
    try:
        app.log("role: this process holds the worker lease")
        app.log("scheduled job detect failed: RuntimeError: boom\nTraceback (most recent")
        app.log("a note", level="warning")
    finally:
        app.close()
    first, second, third = parsed(lines[:3])
    assert first == {"ts": "2026-12-24T10:00:00.000Z", "level": "info",
                     "msg": "role: this process holds the worker lease"}
    assert second["level"] == "error" and "\n" in second["msg"]
    assert "\n" not in lines[1]                               # one line, whatever it says
    assert third["level"] == "warning"
    assert all(list(item)[:3] == ["ts", "level", "msg"] for item in (first, second, third))


def test_a_line_written_while_a_job_runs_carries_the_id_of_that_run(tmp_path):
    lines = []
    app = json_app(tmp_path, lines)
    try:
        app.scheduler.add("noisy", 60, lambda now: app.log("noisy: nothing to do"))
        app.scheduler.run_due()
    finally:
        app.close()
    found = [item for item in parsed(lines) if item["msg"] == "noisy: nothing to do"]
    assert len(found) == 1
    assert found[0]["request_id"].startswith("job_") and found[0]["source"] == "system"
    assert "method" not in found[0] and "actor" not in found[0]


def test_a_line_written_inside_a_request_names_the_request_and_the_callers_id(tmp_path):
    lines = []
    app = json_app(tmp_path, lines)
    try:
        admin = Client(app)
        admin.setup(password=PASSWORD)
        app.router.get("/v1/noisy", lambda a, request: a.log("noisy: hello") or {"ok": True})
        answer = admin.get("/v1/noisy?secret=1", headers={"X-Request-Id": "req-from-caller"})
        assert answer.status == 200
        user_id = answer.request.principal.id
    finally:
        app.close()
    line = [item for item in parsed(lines) if item["msg"] == "noisy: hello"][0]
    assert line["request_id"] == "req-from-caller"
    assert (line["method"], line["path"], line["source"]) == ("GET", "/v1/noisy", "app")
    assert line["actor"] == user_id and user_id.startswith("usr_")
    assert "root@example.com" not in json.dumps(line)         # an id, never a name


def test_the_access_line_in_json_has_the_status_and_the_time_and_no_name(tmp_path):
    lines = []
    app = json_app(tmp_path, lines)
    try:
        class Answer(object):
            log_user, log_id = "root@example.com", "req_1"
            log_actor, log_source = "usr_0001", "api"

        text = httpd.access_line("198.51.100.7", "GET", "/v1/users?token=%s" % KEY, 200,
                                 512, 0.0123, Answer.log_user, Answer.log_id)
        app.log(text, **httpd.access_fields("198.51.100.7", "GET",
                                            "/v1/users?token=%s" % KEY, 200, 512, 0.0123,
                                            Answer))
        app.log("x", **httpd.access_fields(None, "POST", "/v1/query", 503, 0, 2.0, None))
    finally:
        app.close()
    line, failed = parsed(lines[:2])
    assert line == {"ts": "2026-12-24T10:00:00.000Z", "level": "info", "msg": "request",
                    "request_id": "req_1", "method": "GET", "path": "/v1/users",
                    "status": 200, "ms": 12, "actor": "usr_0001", "source": "api",
                    "ip": "198.51.100.7", "bytes": 512}
    assert list(line) == [key for key in logs.KEYS if key in line]
    assert failed["level"] == "error" and failed["status"] == 503 and failed["ms"] == 2000
    assert "actor" not in failed and "ip" not in failed
    assert KEY not in lines[0] and "root@example.com" not in lines[0]


def test_the_text_access_line_is_what_it_was(tmp_path):
    lines = []
    app = make_app(tmp_path, lines)
    try:
        text = httpd.access_line("198.51.100.7", "GET", "/v1/me", 200, 512, 0.003,
                                 "root@example.com", "req_1")
        app.log(text, **httpd.access_fields("198.51.100.7", "GET", "/v1/me", 200, 512,
                                            0.003, None))
    finally:
        app.close()
    assert lines == ["198.51.100.7 GET /v1/me 200 512B 3ms user=root@example.com id=req_1"]


# -- never a credential ----------------------------------------------------------------------

@pytest.mark.parametrize("message, gone, kept", [
    ("key %s was refused" % KEY, KEY, "tgk_[hidden] was refused"),
    ("session pls_abcdef0123456789 ended", "abcdef0123456789", "pls_[hidden]"),
    ("challenge plm_abcdef0123 and pscim_abcdef0123", "abcdef0123", "pscim_[hidden]"),
    ("sent Authorization: Bearer eyJhbGciOi.abc.def to the sink", "eyJhbGciOi",
     "Bearer [hidden]"),
    ("POST https://hooks.example.com/x?token=s3cr3t-value&channel=ops failed", "s3cr3t-value",
     "token=[hidden]&channel=ops"),
    ('body {"client_secret": "hunter2-hunter2", "name": "okta"}', "hunter2-hunter2",
     '"name": "okta"'),
    ("smtp_password=walnut-tram-Signal-88;", "walnut-tram", "smtp_password=[hidden];"),
    ("fetching https://reader:topsecretvalue@feeds.example.com/list.csv", "topsecretvalue",
     "https://[hidden]@feeds.example.com/list.csv"),
    ("X-Api-Key: 0123456789abcdef", "0123456789abcdef", "X-Api-Key: [hidden]"),
])
def test_what_looks_like_a_credential_is_hidden_in_both_formats(tmp_path, message, gone, kept):
    assert gone not in logs.scrub(message) and kept in logs.scrub(message)
    for kind in logs.FORMATS:
        lines = []
        app = make_app(tmp_path / kind, lines, config={"log_format": kind})
        try:
            app.log(message)
        finally:
            app.close()
        assert gone not in lines[0] and logs.HIDDEN in lines[0]


@pytest.mark.parametrize("message", [
    "the metrics token is not set",
    "lookups: tor_exit_nodes refreshed, 1204 rows",
    "detect: rule aws.iam.access-key-created ran in 12 ms",
    "housekeeping.sessions purged 3 sessions",
    "service plans could not start",
])
def test_an_ordinary_message_is_left_alone(message):
    assert logs.scrub(message) == message


def test_a_token_in_a_field_is_hidden_too(tmp_path):
    lines = []
    app = json_app(tmp_path, lines)
    try:
        app.log("request", path="/v1/api-keys/%s" % KEY, request_id="Bearer abcdef012345",
                actor={"id": "usr_1", "name": "root@example.com"})
    finally:
        app.close()
    line = parsed(lines)[0]
    assert line["path"] == "/v1/api-keys/tgk_[hidden]"
    assert line["request_id"] == "Bearer [hidden]" and line["actor"] == "usr_1"


def test_a_log_line_never_breaks_what_logged_it(tmp_path):
    app = json_app(tmp_path, None)
    try:
        app._log = lambda line: 1 / 0
        app.log("still fine")
        app._log = None

        class Odd(object):
            def __str__(self):
                raise RuntimeError("no words")

        app.log(Odd())
    finally:
        app.close()


# -- query text ------------------------------------------------------------------------------

def run_query(tmp_path, lines, **config):
    app = json_app(tmp_path, lines, **config)
    try:
        admin = Client(app)
        admin.setup(password=PASSWORD)
        app.router.post("/v1/query", lambda a, request: a.query(
            request, request.json()["query"], "-1h", None).to_dict())
        answer = admin.post("/v1/query", {"query": "eventName=ConsoleLogin token=abc123"})
        assert answer.status == 200, answer.json_body()
        app.query(Principal.system(), "eventName=AssumeRole")    # a rule: not a caller
        app.log("after", query="not shown without the setting")
    finally:
        app.close()
    return parsed(lines)


def test_query_text_is_not_logged_unless_the_debug_setting_is_on(tmp_path):
    lines = []
    found = run_query(tmp_path, lines)
    assert not any("ConsoleLogin" in line for line in lines)
    assert not any("query" in item for item in found)


def test_with_the_debug_setting_each_query_a_caller_runs_is_one_line(tmp_path):
    lines = []
    found = run_query(tmp_path, lines, log_queries=True)
    ran = [item for item in found if item["msg"].startswith("query ran in ")]
    assert len(ran) == 1
    assert ran[0]["query"] == "eventName=ConsoleLogin token=[hidden]"
    assert ran[0]["actor"].startswith("usr_") and ran[0]["path"] == "/v1/query"
    assert ran[0]["level"] == "info" and isinstance(ran[0]["ms"], int)
    assert found[-1]["query"] == "not shown without the setting"


def test_the_debug_setting_adds_the_text_to_a_text_line_as_well(tmp_path):
    lines = []
    app = make_app(tmp_path, lines, config={"log_queries": True})
    try:
        app.log("query ran in 3 ms, 10 events scanned", query="eventName=ConsoleLogin")
        app.config._values["log_queries"] = False
        app.log("query ran in 3 ms, 10 events scanned", query="eventName=ConsoleLogin")
    finally:
        app.close()
    assert lines == ["query ran in 3 ms, 10 events scanned query=eventName=ConsoleLogin",
                     "query ran in 3 ms, 10 events scanned"]


def test_the_scope_is_what_gives_a_line_its_request(tmp_path):
    line = logs.record("x", 1_800_000_000.0, scope=None)
    assert sorted(line) == ["level", "msg", "ts"]
    with context.scope("req_abc", context.CLI) as scope:
        line = logs.record("x", 1_800_000_000.0, scope=scope)
    assert line["request_id"] == "req_abc" and line["source"] == "cli"


def test_the_line_about_a_failed_job_carries_the_id_of_that_run(tmp_path):
    lines = []
    app = json_app(tmp_path, lines)

    def broken(now):
        app.log("reports: starting")
        raise RuntimeError("the engine did not answer")

    try:
        app.scheduler.add("reports", 60, broken)
        app.scheduler.run_due()
        job = app.scheduler.job("reports")
        assert (job.failures, job.runs) == (1, 1)
        assert job.last_error.startswith("RuntimeError. Traceback:")
        assert "the engine did not answer" not in job.last_error
    finally:
        app.close()
    found = parsed(lines)
    began = [item for item in found if item["msg"] == "reports: starting"][0]
    failed = [item for item in found if item["msg"].startswith("scheduled job reports failed")][0]
    assert failed["level"] == "error" and failed["source"] == "system"
    assert failed["request_id"] == began["request_id"]        # one id for the whole run
    assert failed["request_id"].startswith("job_")


@pytest.mark.parametrize("secret", [
    'password="marker secret with spaces"',
    r"""body {"client_secret": "value \"with quotes\" marker"}""",
    """token='this includes a marker at the end'""",
    'session_token="a truncated marker',
    'AccountKey=marker-value;EndpointSuffix=example.org',
    'Authorization: SharedKey testaccount:marker0123+/==',
    'https://example.org/object?sv=1&sig=marker%2Bexample%3D&sp=r',
    'AWS_ACCESS_KEY_ID=marker-123',
    'trailgrep_push_marker_and_more',
])
def test_cloud_and_quoted_secrets_are_hidden_in_all_operational_fields(secret):
    for kind in logs.FORMATS:
        line = logs.render(kind, secret, 12345, {"query": secret, "actor": secret}, queries=True)
        assert "marker" not in line and logs.HIDDEN in line


def test_exception_rendering_omits_source_local_variables_and_chained_messages():
    from trailgrep.core.diagnostics import failure_trace

    def broken():
        try:
            raise ValueError("source-marker")
        except ValueError as cause:
            raise RuntimeError("chained-marker") from cause

    try:
        broken()
    except RuntimeError as error:
        rendered = failure_trace(error)
    assert "marker" not in rendered and "broken:" in rendered
    assert "RuntimeError" in rendered and "test_server_platform_logs.py" not in rendered
    assert "\n" not in logs.render("text", "line one\r\nforged", 12345)


def test_prose_and_safe_error_detail_remain_readable():
    import errno
    from trailgrep.core.diagnostics import failure_trace
    text = "the basic idea is simple and the bearer of bad news arrived"
    assert logs.scrub(text) == text
    for value in ["authorization: basic abc", "bearer xyz", "authorization: Bearer x",
                  "the bearer longlowercase", "the bearer aBc", "the bearer a3x"]:
        assert "[hidden]" in logs.scrub(value)
    error = OSError(errno.ENOSPC, "secret detail", "/private/customer")
    report = failure_trace(error)
    assert "secret" not in report and "private" not in report
    assert "space" in report.lower()

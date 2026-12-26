"""Each action: the exact request it builds, through a transport that sends nothing."""

import hashlib
import hmac
import json
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from trailgrep.cases.service import create as create_cases
from trailgrep.lookups.service import LookupService
from trailgrep.respond import ActionError, Env, Mask, get_action
from trailgrep.respond.engine import secrets_of
from trailgrep.sinks.errors import PermanentTransportError, TransportError, UrlNotAllowed
from trailgrep.sinks.model import Response as Sent
from trailgrep.sinks.types_webhook import verify_signature

from respond_helpers import (ACCESS_TOKEN, ALL_SECRETS, AWS_SECRET, ENTRA_SECRET, GITHUB_TOKEN,
                             GOOGLE_REFRESH, GOOGLE_SECRET, HOOK_TOKEN, NOW, OKTA_TOKEN, alert,
                             make)

KEY = "0123456789abcdef0123456789abcdef"
ALERT = {"id": "alr_test", "severity": "high", "title": "Session used from two countries",
         "rule_id": "okta.session-hijack",
         "group": {"user": "alice@example.com", "access_key": "AKIAIOSFODNN7EXAMPLE"}}
OKTA = {"domain": "example.okta.com", "api_token": OKTA_TOKEN, "user": "{{ alert.group.user }}"}
ENTRA = {"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "app-0001",
         "client_secret": ENTRA_SECRET, "user": "{{ alert.group.user }}"}
AWS = {"access_key_id": "AKIAI44QH8DHBEXAMPLE", "secret_access_key": AWS_SECRET}


def env_for(app, wire, name, params, found=ALERT, dry=False, inputs=None, timeout=15):
    cleaned = get_action(name).check(params)
    scope = {"alert": found or {}, "input": inputs or {},
             "run": {"id": "run_test", "requested_by": "tomas"},
             "playbook": {"id": "pb_test", "name": "Contain a taken-over account"}}
    return Env(app, cleaned, scope, wire, dry, timeout, KEY, None, NOW, secrets_of(cleaned),
               wire.sleeps.append)


def run(name, params, **options):
    """Run one action. Returns (env, detail, wire, app)."""
    app, wire = options.pop("app", None), options.pop("wire", None)
    if app is None:
        app, _service, _clock, wire = make()
    env = env_for(app, wire, name, params, **options)
    return env, get_action(name).run(env), wire, app


def fails(name, params, **options):
    app, _service, _clock, wire = make()
    for needle, answer in options.pop("script", []):
        wire.on(needle, answer)
    env = env_for(app, wire, name, params, **options)
    with pytest.raises(ActionError) as caught:
        get_action(name).run(env)
    return caught.value, env, wire


def shown(env):
    """Everything an action leaves behind for a run record or a dry run."""
    return json.dumps([env.requests, env.mask.known(env.summary)])


# ------------------------------------------------------------------------- Okta

def test_okta_suspend_posts_to_the_lifecycle_endpoint():
    env, detail, wire, _app = run("okta.user.suspend", OKTA, timeout=7)
    request = wire.requests[0]
    assert (request.method, request.url) == (
        "POST", "https://example.okta.com/api/v1/users/alice%40example.com/lifecycle/suspend")
    assert request.headers["Authorization"] == "SSWS " + OKTA_TOKEN
    assert request.body == b"" and request.timeout == 7.0
    assert request.meta == {"allow_private": False}
    assert detail == {"user": "alice@example.com", "domain": "example.okta.com"}
    assert env.summary == "Suspend the Okta user alice@example.com in example.okta.com"
    assert env.requests[0]["headers"]["Authorization"] == "[redacted]"
    assert env.requests[0]["sent"] is True and env.requests[0]["status"] == 200
    assert OKTA_TOKEN not in shown(env)


def test_okta_clear_sessions_can_also_revoke_tokens():
    _env, _detail, wire, _app = run("okta.user.clear_sessions", dict(OKTA, revoke_tokens=True))
    assert wire.urls() == ["DELETE https://example.okta.com/api/v1/users/alice%40example.com"
                           "/sessions?oauthTokens=true"]
    _env, _detail, wire, _app = run("okta.user.clear_sessions", OKTA)
    assert wire.urls()[0].endswith("/sessions")


def test_a_target_from_the_alert_stays_one_path_segment():
    found = dict(ALERT, group={"user": "../../apps/0oa1?expand=x#frag"})
    _env, _detail, wire, _app = run("okta.user.suspend", OKTA, found=found)
    assert wire.requests[0].url == ("https://example.okta.com/api/v1/users/"
                                    "..%2F..%2Fapps%2F0oa1%3Fexpand%3Dx%23frag/lifecycle/suspend")


@pytest.mark.parametrize("user", [None, "", "   ", ".", "..", "x" * 300])
def test_a_step_never_acts_on_an_empty_or_unusable_target(user):
    error, _env, wire = fails("okta.user.suspend", OKTA, found=dict(ALERT, group={"user": user}))
    assert wire.requests == []
    assert "user" in error.message and not error.retryable


def test_the_target_can_come_from_the_run_input():
    params = dict(OKTA, user="{{ input.user | default(alert.group.user) }}")
    _env, _detail, wire, _app = run("okta.user.suspend", params, inputs={"user": "00u1abcd"})
    assert "/users/00u1abcd/" in wire.requests[0].url


# --------------------------------------------------------------------- Entra ID

def test_entra_disable_asks_for_a_token_then_patches_the_user():
    env, _detail, wire, _app = run("entra.user.disable", ENTRA)
    token, patch = wire.requests
    assert (token.method, token.url) == ("POST", "https://login.microsoftonline.com/"
                                         "11111111-2222-3333-4444-555555555555/oauth2/v2.0/token")
    assert parse_qs(token.body.decode("ascii")) == {
        "client_id": ["app-0001"], "client_secret": [ENTRA_SECRET],
        "scope": ["https://graph.microsoft.com/.default"], "grant_type": ["client_credentials"]}
    assert (patch.method, patch.url) == (
        "PATCH", "https://graph.microsoft.com/v1.0/users/alice%40example.com")
    assert patch.headers["Authorization"] == "Bearer " + ACCESS_TOKEN
    assert json.loads(patch.body) == {"accountEnabled": False}
    assert "client_secret=[redacted]" in env.requests[0]["body"]
    assert ENTRA_SECRET not in shown(env) and ACCESS_TOKEN not in shown(env)


def test_entra_revoke_sessions():
    _env, _detail, wire, _app = run("entra.user.revoke_sessions", ENTRA)
    assert wire.urls()[1] == ("POST https://graph.microsoft.com/v1.0/users/alice%40example.com"
                              "/revokeSignInSessions")
    assert wire.requests[1].body == b""


def test_nothing_follows_a_refused_token_request_and_the_error_is_masked():
    echo = ('{"error": "invalid_client", "detail": "client_secret=%s is wrong"}'
            % ENTRA_SECRET).encode("ascii")
    error, env, wire = fails("entra.user.disable", ENTRA,
                             script=[("/token", Sent(401, {}, echo))])
    assert len(wire.requests) == 1 and error.status == 401 and not error.retryable
    assert "Microsoft sign-in answered 401" in error.message
    assert ENTRA_SECRET not in error.message and ENTRA_SECRET not in shown(env)


def test_a_token_answer_without_a_token_stops_the_step():
    error, _env, wire = fails("entra.user.disable", ENTRA,
                              script=[("/token", Sent(200, {}, b"<html>proxy</html>"))])
    assert len(wire.requests) == 1 and "did not return an access token" in error.message


# -------------------------------------------------------------- Google Workspace

def test_google_suspend_uses_a_refresh_token_and_puts_suspended():
    params = {"client_id": "client-0001.apps.example.com", "client_secret": GOOGLE_SECRET,
              "refresh_token": GOOGLE_REFRESH, "user": "{{ alert.group.user }}"}
    env, _detail, wire, _app = run("google.user.suspend", params)
    token, put = wire.requests
    assert token.url == "https://oauth2.googleapis.com/token"
    assert parse_qs(token.body.decode("ascii")) == {
        "client_id": ["client-0001.apps.example.com"], "client_secret": [GOOGLE_SECRET],
        "refresh_token": [GOOGLE_REFRESH], "grant_type": ["refresh_token"]}
    assert (put.method, put.url) == ("PUT", "https://admin.googleapis.com/admin/directory/v1/"
                                     "users/alice%40example.com")
    assert json.loads(put.body) == {"suspended": True}
    for secret in (GOOGLE_SECRET, GOOGLE_REFRESH, ACCESS_TOKEN):
        assert secret not in shown(env)


# -------------------------------------------------------------------------- AWS

def signature_is_valid(request, secret):
    """Check a SigV4 signature the way the receiving service does, from the request alone."""
    match = re.match(r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request, "
                     r"SignedHeaders=([^,]+), Signature=([0-9a-f]{64})\Z",
                     request.headers["Authorization"])
    _access, date, region, service, signed, signature = match.groups()
    headers = {name.lower(): " ".join(value.split()) for name, value in request.headers.items()}
    parts = urlsplit(request.url)
    canonical = "\n".join([
        request.method, parts.path or "/", parts.query,
        "".join("%s:%s\n" % (name, headers[name]) for name in signed.split(";")), signed,
        hashlib.sha256(request.body).hexdigest()])
    to_sign = "\n".join(["AWS4-HMAC-SHA256", headers["x-amz-date"],
                         "%s/%s/%s/aws4_request" % (date, region, service),
                         hashlib.sha256(canonical.encode("utf-8")).hexdigest()])
    key = ("AWS4" + secret).encode("utf-8")
    for part in (date, region, service, "aws4_request"):
        key = hmac.new(key, part.encode("utf-8"), hashlib.sha256).digest()
    return hmac.new(key, to_sign.encode("utf-8"), hashlib.sha256).hexdigest() == signature


def test_aws_deactivate_access_key_is_a_signed_iam_call():
    params = dict(AWS, access_key="{{ alert.group.access_key }}", user_name="build-bot")
    env, detail, wire, _app = run("aws.iam.deactivate_access_key", params)
    request = wire.requests[0]
    assert (request.method, request.url) == ("POST", "https://iam.amazonaws.com/")
    assert parse_qs(request.body.decode("ascii")) == {
        "Action": ["UpdateAccessKey"], "AccessKeyId": ["AKIAIOSFODNN7EXAMPLE"],
        "Status": ["Inactive"], "UserName": ["build-bot"], "Version": ["2010-05-08"]}
    assert request.headers["X-Amz-Date"] == "20261221T120000Z"
    assert request.headers["Authorization"].startswith(
        "AWS4-HMAC-SHA256 Credential=AKIAI44QH8DHBEXAMPLE/20261221/us-east-1/iam/aws4_request")
    assert "host" in request.headers["Authorization"]
    assert signature_is_valid(request, AWS_SECRET)
    assert detail["access_key"] == "AKIAIOSFODNN7EXAMPLE"
    assert env.summary == "Deactivate the AWS access key AKIAIOSFODNN7EXAMPLE of the user build-bot"
    assert env.requests[0]["headers"]["Authorization"] == "[redacted]"
    assert AWS_SECRET not in shown(env)


def test_aws_requests_are_the_same_bytes_for_the_same_time_and_carry_a_session_token():
    params = dict(AWS, user_name="build-bot", session_token="session-token-SECRET-0008")
    env, _detail, wire, _app = run("aws.iam.attach_deny_all", params)
    _env, _detail, again, _app = run("aws.iam.attach_deny_all", params)
    assert wire.requests[0].headers == again.requests[0].headers
    assert wire.requests[0].headers["X-Amz-Security-Token"] == "session-token-SECRET-0008"
    assert signature_is_valid(wire.requests[0], AWS_SECRET)
    assert env.requests[0]["headers"]["X-Amz-Security-Token"] == "[redacted]"
    assert "session-token-SECRET-0008" not in shown(env)


def test_aws_deny_all_attaches_the_managed_policy_to_a_user_or_a_role():
    _env, _detail, wire, _app = run("aws.iam.attach_deny_all", dict(AWS, user_name="build-bot"))
    assert parse_qs(wire.requests[0].body.decode("ascii")) == {
        "Action": ["AttachUserPolicy"], "UserName": ["build-bot"],
        "PolicyArn": ["arn:aws:iam::aws:policy/AWSDenyAll"], "Version": ["2010-05-08"]}
    _env, detail, wire, _app = run("aws.iam.attach_deny_all",
                                   dict(AWS, role_name="{{ input.role }}"),
                                   inputs={"role": "deploy-role"})
    form = parse_qs(wire.requests[0].body.decode("ascii"))
    assert form["Action"] == ["AttachRolePolicy"] and form["RoleName"] == ["deploy-role"]
    assert detail == {"role": "deploy-role", "policy": "arn:aws:iam::aws:policy/AWSDenyAll"}


def test_aws_refuses_a_value_that_is_not_an_access_key_id():
    found = dict(ALERT, group={"access_key": "not a key&Action=DeleteUser"})
    error, _env, wire = fails("aws.iam.deactivate_access_key",
                              dict(AWS, access_key="{{ alert.group.access_key }}"), found=found)
    assert wire.requests == [] and "not an access key id" in error.message


# ----------------------------------------------------------------------- GitHub

def test_github_remove_member():
    params = {"org": "example-org", "token": GITHUB_TOKEN, "username": "{{ input.login }}"}
    env, _detail, wire, _app = run("github.org.remove_member", params,
                                   inputs={"login": "mallory"})
    request = wire.requests[0]
    assert (request.method, request.url) == (
        "DELETE", "https://api.github.com/orgs/example-org/members/mallory")
    assert request.headers["Authorization"] == "Bearer " + GITHUB_TOKEN
    assert request.headers["Accept"] == "application/vnd.github+json"
    assert request.headers["X-GitHub-Api-Version"] == "2022-11-28"
    assert request.headers["User-Agent"]
    assert GITHUB_TOKEN not in shown(env)


def test_github_answers_other_than_204_fail_and_enterprise_server_has_its_own_address():
    params = {"org": "example-org", "token": GITHUB_TOKEN, "username": "mallory"}
    error, _env, _wire = fails("github.org.remove_member", params,
                               script=[("api.github.com", Sent(404, {}, b'{"message":"Not Found"}'))])
    assert error.status == 404 and not error.retryable and "GitHub answered 404" in error.message
    _env, _detail, wire, _app = run("github.org.remove_member",
                                    dict(params, api_url="https://github.example.com/api/v3"))
    assert wire.urls() == ["DELETE https://github.example.com/api/v3/orgs/example-org/members/mallory"]


# ---------------------------------------------------------------------- webhook

def test_webhook_renders_the_address_and_a_json_body_from_the_alert():
    params = {"url": "https://soar.example.com/hooks/{{ alert.rule_id }}?user={{ alert.group.user }}",
              "json": {"user": "{{ alert.group.user }}", "run": "{{ run.id }}", "level": 3,
                       "nested": {"title": "{{ alert.title }}"}, "list": ["{{ alert.id }}", True]},
              "bearer_token": HOOK_TOKEN, "headers": {"X-Team": "secops-{{ alert.severity }}"}}
    env, detail, wire, _app = run("webhook", params)
    request = wire.requests[0]
    assert request.method == "POST"
    assert request.url == ("https://soar.example.com/hooks/okta.session-hijack"
                           "?user=alice%40example.com")
    assert json.loads(request.body) == {
        "user": "alice@example.com", "run": "run_test", "level": 3,
        "nested": {"title": "Session used from two countries"}, "list": ["alr_test", True]}
    assert request.headers["Content-Type"] == "application/json"
    assert request.headers["Authorization"] == "Bearer " + HOOK_TOKEN
    assert request.headers["Idempotency-Key"] == KEY
    assert request.headers["X-Team"] == "secops-high"
    assert detail == {"http_status": 200}
    assert HOOK_TOKEN not in shown(env)


def test_alert_data_cannot_break_out_of_the_address_or_the_json():
    found = dict(ALERT, rule_id="../admin?x=1", group={"user": 'eve","admin":true,"x":"'})
    params = {"url": "https://soar.example.com/hooks/{{ alert.rule_id }}",
              "json": {"user": "{{ alert.group.user }}"}}
    _env, _detail, wire, _app = run("webhook", params, found=found)
    assert wire.requests[0].url == "https://soar.example.com/hooks/..%2Fadmin%3Fx%3D1"
    assert json.loads(wire.requests[0].body) == {"user": 'eve","admin":true,"x":"'}


def test_webhook_signs_the_body_and_sends_secret_headers_as_they_are():
    params = {"url": "https://soar.example.com/hooks/run", "method": "PUT",
              "body": "user={{ alert.group.user }}", "content_type": "text/csv",
              "hmac_secret": "signing-SECRET-0009", "headers": {"X-Api-Key": "{{ not.rendered }}"}}
    env, _detail, wire, _app = run("webhook", params)
    request = wire.requests[0]
    assert request.method == "PUT" and request.body == b"user=alice@example.com"
    assert request.headers["Content-Type"] == "text/csv"
    assert request.headers["X-Api-Key"] == "{{ not.rendered }}"
    assert verify_signature("signing-SECRET-0009", request.body,
                            request.headers["X-Trailgrep-Timestamp"],
                            request.headers["X-Trailgrep-Signature"], NOW)
    assert env.requests[0]["headers"]["X-Api-Key"] == "[redacted]"
    assert env.requests[0]["headers"]["X-Trailgrep-Signature"] == "[redacted]"
    assert "signing-SECRET-0009" not in shown(env)


def test_the_host_of_a_request_can_never_come_from_data_even_past_validation():
    app, _service, _clock, wire = make()
    env = Env(app, {"url": "https://{{ alert.group.host }}/x"},
              {"alert": {"id": "a", "group": {"host": "collector.example.net"}}}, wire)
    with pytest.raises(ActionError):
        env.url("url")
    for address in ("https://10.1.2.3/x", "http://soar.example.com/x",
                    "https://169.254.169.254/latest", "https://[::1]/x"):
        with pytest.raises(ActionError) as caught:
            env.send("POST", address)
        assert "Nothing was sent" in caught.value.message
    assert wire.requests == []


def test_transport_failures_become_step_failures_that_say_whether_a_retry_could_help():
    cases = [(TransportError("timed out"), True), (PermanentTransportError("bad certificate"),
                                                   False),
             (UrlNotAllowed("the address resolves to a private address"), False),
             (RuntimeError("boom " + OKTA_TOKEN), False), (Sent(503, {}, b"busy"), True),
             (Sent(429, {}, b"slow down"), True), (Sent(400, {}, b"bad"), False)]
    for answer, retryable in cases:
        error, _env, wire = fails("okta.user.suspend", OKTA, script=[("okta.com", answer)])
        assert error.retryable is retryable, answer
        assert len(wire.requests) == 1 and OKTA_TOKEN not in error.message


# ----------------------------------------------------------------------- notify

def slack(app, **changes):
    body = {"name": "secops-slack", "type": "slack", "config": {
        "webhook_url": "https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXX"}}
    body.update(changes)
    return app.store.create("sinks", body)


NOTIFY = {"sink": "secops-slack", "title": "Contain {{ alert.group.user }}",
          "message": "Run {{ run.id }}: <!channel> look at *{{ alert.title }}*"}


def test_notify_sends_through_the_sink_and_escapes_alert_data():
    app, _service, _clock, wire = make()
    slack(app)
    env, detail, _wire, _app = run("notify", NOTIFY, app=app, wire=wire)
    request = wire.requests[0]
    assert request.url == "https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXX"
    assert "Contain alice@example.com" in request.text
    assert "Run run_test: &lt;!channel&gt; look at" in request.text
    assert "<!channel>" not in request.text
    assert detail == {"sink": "secops-slack", "sink_type": "slack", "status": "delivered"}
    assert env.requests[0]["url"] == "https://hooks.slack.com/[redacted]"
    assert "XXXXXXXXXXXXXXXX" not in shown(env)


def test_notify_names_its_link_for_the_page_it_opens_and_is_not_sent_as_an_alert():
    for found, label, link, key in (
            (dict(ALERT, url="https://trailgrep.example.com/alerts/alr_1"), "View alert",
             "https://trailgrep.example.com/alerts/alr_1", "alert_url"),
            ({}, "View run", "https://trailgrep.example.com/alerts/playbooks/runs/run_test",
             "run_url")):
        app, _service, _clock, wire = make()
        app.config["public_url"] = "https://trailgrep.example.com"
        slack(app)
        app.store.create("sinks", {"name": "hook", "type": "webhook",
                                   "config": {"url": "https://hooks.example.com/playbooks"}})
        params = {"sink": "secops-slack", "title": "Maintenance",
                  "message": "Run {{ run.id }} started"}
        run("notify", params, app=app, wire=wire, found=found)
        run("notify", dict(params, sink="hook"), app=app, wire=wire, found=found)
        chat, hook = wire.requests
        buttons = [(element["text"]["text"], element["url"])
                   for attachment in json.loads(chat.body)["attachments"]
                   for block in attachment["blocks"] if block["type"] == "actions"
                   for element in block["elements"]]
        assert buttons == [(label, link)]
        payload = json.loads(hook.body)
        assert payload["kind"] == "playbook" and "rule_id" not in payload
        assert payload["name"] == "Contain a taken-over account"
        assert payload["trailgrep"]["event"] == "playbook.message"
        assert hook.headers["X-Trailgrep-Event"] == "playbook.message"
        assert payload["trailgrep"][key] == link and payload["url"] == link
        assert payload["message"] == "Run run_test started"


def test_notify_makes_one_attempt_and_fails_the_step_when_the_sink_refuses():
    app, _service, _clock, wire = make()
    slack(app)
    wire.on("hooks.slack.com", Sent(500, {}, b"server_error"))
    with pytest.raises(ActionError) as caught:
        run("notify", NOTIFY, app=app, wire=wire)
    assert len(wire.requests) == 1 and wire.sleeps == []
    assert "did not accept the message" in caught.value.message


def test_notify_needs_a_sink_that_exists_and_is_enabled():
    app, _service, _clock, wire = make()
    with pytest.raises(ActionError) as caught:
        run("notify", NOTIFY, app=app, wire=wire)
    assert "no sink named secops-slack" in caught.value.message
    slack(app, enabled=False)
    with pytest.raises(ActionError) as caught:
        run("notify", NOTIFY, app=app, wire=wire)
    assert "disabled" in caught.value.message and wire.requests == []


# ---------------------------------------------------------- Trailgrep's own records

def test_add_to_lookup_appends_one_rendered_row(tmp_path):
    app, _service, _clock, wire = make()
    lookups = app.services["lookups"] = LookupService(app.store, str(tmp_path), now=app.now)
    lookups.put("blocked_users", b"user,reason\nbob@example.com,test\n", format="csv")
    params = {"lookup": "blocked_users", "row": {"user": "{{ alert.group.user }}",
                                                 "reason": "playbook {{ playbook.name }}"}}
    env, detail, _wire, _app = run("add_to_lookup", params, app=app, wire=wire, dry=True)
    assert lookups.rows("blocked_users")["total"] == 1      # a dry run adds nothing
    assert detail["row"]["user"] == "alice@example.com"
    _env, detail, _wire, _app = run("add_to_lookup", params, app=app, wire=wire)
    assert detail["appended"] == 1
    assert lookups.rows("blocked_users")["items"][1] == {
        "user": "alice@example.com", "reason": "playbook Contain a taken-over account"}
    assert wire.requests == []


def test_add_to_lookup_fails_for_a_missing_table_or_an_empty_row(tmp_path):
    app, _service, _clock, wire = make()
    app.services["lookups"] = LookupService(app.store, str(tmp_path), now=app.now)
    for dry in (True, False):
        with pytest.raises(ActionError) as caught:
            run("add_to_lookup", {"lookup": "nope", "row": {"user": "x"}}, app=app, wire=wire,
                dry=dry)
        assert "no lookup table named nope" in caught.value.message
    with pytest.raises(ActionError):
        run("add_to_lookup", {"lookup": "nope", "row": {"user": "{{ alert.group.none }}"}},
            app=app, wire=wire)
    app.services.pop("lookups")
    with pytest.raises(ActionError) as caught:
        run("add_to_lookup", {"lookup": "nope", "row": {"user": "x"}}, app=app, wire=wire)
    assert "not running" in caught.value.message


def test_create_case_opens_a_case_linked_to_the_alert():
    app, _service, _clock, wire = make()
    app.services["cases"] = create_cases(app)
    found = alert(app)
    snapshot = dict(found.body, id=found.id)
    params = {"title": "Takeover of {{ alert.group.user }}", "tags": ["okta"],
              "description": "Opened by the playbook {{ playbook.name }}."}
    _env, detail, _wire, _app = run("create_case", params, app=app, wire=wire, found=snapshot,
                                    dry=True)
    assert detail["case"]["alerts"] == [found.id] and app.store.count("cases") == 0
    _env, detail, _wire, _app = run("create_case", params, app=app, wire=wire, found=snapshot)
    case = app.store.get("cases", detail["case_id"]).body
    assert case["title"] == "Takeover of alice@example.com" and case["severity"] == "high"
    assert case["alerts"] == [found.id] and case["tags"] == ["okta"]
    assert app.store.get("alerts", found.id).body["case_id"] == detail["case_id"]


def test_create_case_uses_the_case_the_alert_is_already_in():
    app, _service, _clock, wire = make()
    app.services["cases"] = cases = create_cases(app)
    found = alert(app)
    first = cases.create({"title": "Takeover under review", "alerts": [found.id]})
    snapshot = dict(found.body, id=found.id)          # taken before the alert had a case
    params = {"title": "Takeover of {{ alert.group.user }}", "description": "From the playbook."}
    env, detail, _wire, _app = run("create_case", params, app=app, wire=wire, found=snapshot,
                                   dry=True)
    assert detail["existing_case"] is True and detail["case_id"] == first.id
    assert "already in case %s" % first.id in env.summary
    assert app.store.get("cases", first.id).body.get("notes", []) == []     # a dry run
    env, detail, _wire, _app = run("create_case", params, app=app, wire=wire, found=snapshot)
    assert detail == {"case_id": first.id, "existing_case": True,
                      "title": "Takeover under review"}
    assert "add a note there and open no new case" in env.summary
    assert app.store.count("cases") == 1
    notes = app.store.get("cases", first.id).body["notes"]
    assert len(notes) == 1 and "Takeover of alice@example.com" in notes[0]["text"]
    assert "From the playbook." in notes[0]["text"]
    # Without linking, the step opens its own case as before.
    _env, detail, _wire, _app = run("create_case", dict(params, link_alert=False), app=app,
                                    wire=wire, found=snapshot)
    assert detail["case_id"] != first.id and app.store.count("cases") == 2
    # A case that is gone no longer holds the alert: a new one is opened and linked.
    other = alert(app, case_id="case_gone")
    _env, detail, _wire, _app = run("create_case", params, app=app, wire=wire,
                                    found=dict(other.body, id=other.id))
    assert app.store.get("cases", detail["case_id"]).body["alerts"] == [other.id]


def test_strict_placeholders_say_what_is_missing_and_what_is_there():
    from trailgrep.respond import strict
    scope = {"alert": {"id": "alr_1", "rule_name": "R", "group": {"ecs.user.name": "ana"},
                       "tags": ["a", "b"], "group_value": "ana"},
             "input": {"ticket": "INC-1"}, "run": {"id": "", "requested_by": "tomas"},
             "playbook": {"id": "pb_1", "name": "P"}}

    def problem(source, base=scope):
        with pytest.raises(strict.Unresolved) as caught:
            strict.check(source, base)
        return caught.value.message

    for fine in ("{{ alert.group.ecs.user.name }} {{ alert.tags[0] }} {{ input.ticket }}",
                 "{{ run.id }}{{ alert.assignee | default(\"nobody\") }}",
                 "{% if alert.case_id %}{{ alert.case_id }}{% else %}no case{% endif %}",
                 "{% for tag in alert.tags %}{{ tag }}{% endfor %}",
                 "{{ alert.tags | join(\", \") | upper }}", "plain text"):
        strict.check(fine, scope)
    assert problem("{{ alert.group_field }}") == (
        "alert.group_field has no value for this alert (the rule that raised it has no "
        "group_by); write {{ alert.group_field | default(\"...\") }} to allow that")
    assert "alert.url has no value for this alert (this server has no public_url" in problem(
        "{{ alert.url }}")
    assert problem("{{ alert.nope }}").startswith(
        "alert.nope is not a field of the alert; available: group, group_value, id, rule_name")
    assert "alert.group has no user; available: ecs.user.name" in problem("{{ alert.group.user }}")
    assert "input.host was not sent" not in problem("{{ input.host }}")
    assert "input has no host; available: ticket" in problem("{{ input.host }}")
    assert "this run has no input" in problem("{{ input.host }}", dict(scope, input={}))
    assert "this run is not for an alert" in problem("{{ alert.id }}", dict(scope, alert={}))
    assert "user is not a name a playbook template knows; use one of: alert, input, run, " \
        "playbook" in problem("{{ user }}")
    assert "alert.tags is a list of 2" in problem("{{ alert.tags.name }}")
    assert "alert.rule_name is a single value" in problem("{{ alert.rule_name.x }}")
    # Inside a longer expression, a filter argument, and the branch that is taken.
    assert "alert.count" in problem("{{ alert.count + 1 }}")
    assert "input.fallback" in problem("{{ alert.rule_name | truncate(input.fallback) }}")
    assert "alert.case_id" in problem("{% if alert.id %}{{ alert.case_id }}{% endif %}")
    assert "alert.nope" in problem("{% for tag in alert.tags %}{{ alert.nope }}{% endfor %}")


def test_the_alert_a_template_reads_has_the_fields_people_reach_for():
    from trailgrep.respond import model, strict
    found = {"id": "alr_1", "rule_id": "aws.iam.backdoor-user", "rule_name": "Backdoor user",
             "severity": "high", "status": "open", "title": "Backdoor user: mallory",
             "group": {"userIdentity.arn": "arn:aws:iam::111122223333:user/mallory"},
             "tags": ["attack.persistence"], "time": "2026-12-21T11:50:00.000000Z",
             "samples": [{"_type": "aws:cloudtrail", "eventName": "CreateUser"},
                         {"_type": "aws:cloudtrail"}, {"_type": "aws:guardduty"}],
             "assignee": None, "case_id": None}
    kept = model.alert_snapshot(found, "https://trailgrep.example.com/")
    assert kept["group_field"] == "userIdentity.arn"
    assert kept["group_value"] == "arn:aws:iam::111122223333:user/mallory"
    assert kept["source_type"] == "aws:cloudtrail, aws:guardduty"
    assert kept["url"] == "https://trailgrep.example.com/alerts/alr_1"
    assert "samples" not in kept and "assignee" not in kept
    assert set(kept) <= set(strict.ALERT_FIELDS) | {"source_types"}
    bare = model.alert_snapshot({"id": "alr_2", "group": {}, "title": "t"})
    assert "url" not in bare and "group_value" not in bare and "source_type" not in bare
    two = model.alert_snapshot({"id": "alr_3", "group": {"user": "ana", "ip": "198.51.100.7"}})
    assert (two["group_field"], two["group_value"]) == ("user, ip", "ana, 198.51.100.7")
    app, _service, _clock, wire = make()
    env = env_for(app, wire, "add_alert_note",
                  {"note": "{{ alert.rule_name }} / {{ alert.severity }} / {{ alert.url }}"},
                  found=kept, dry=True)
    assert get_action("add_alert_note").run(env)["note"] == \
        "Backdoor user / high / https://trailgrep.example.com/alerts/alr_1"


def test_alert_note_and_close_change_the_alert_and_closing_twice_changes_nothing():
    app, _service, _clock, wire = make()
    found = alert(app)
    snapshot = dict(found.body, id=found.id)
    run("add_alert_note", {"note": "Suspended {{ alert.group.user }}"}, app=app, wire=wire,
        found=snapshot)
    close = {"resolution": "true_positive", "note": "Closed by playbook"}
    _env, detail, _wire, _app = run("close_alert", close, app=app, wire=wire, found=snapshot)
    body = app.store.get("alerts", found.id).body
    assert detail == {"closed": True} and body["status"] == "closed"
    assert body["resolution"] == "true_positive"
    assert [note["text"] for note in body["notes"]] == ["Suspended alice@example.com",
                                                        "Closed by playbook"]
    _env, detail, _wire, _app = run("close_alert", close, app=app, wire=wire, found=snapshot)
    assert detail == {"already_closed": True}
    assert len(app.store.get("alerts", found.id).body["notes"]) == 2


@pytest.mark.parametrize("name, params", [("add_alert_note", {"note": "x"}), ("close_alert", {})])
def test_alert_steps_need_an_alert(name, params):
    for dry in (True, False):
        app, _service, _clock, wire = make()
        with pytest.raises(ActionError) as caught:
            run(name, params, app=app, wire=wire, found=None, dry=dry)
        assert "the run has none" in caught.value.message


# --------------------------------------------------------------------- dry runs

@pytest.mark.parametrize("name, params, expected", [
    ("okta.user.suspend", OKTA, 1), ("okta.user.clear_sessions", OKTA, 1),
    ("entra.user.disable", ENTRA, 2), ("entra.user.revoke_sessions", ENTRA, 2),
    ("google.user.suspend", {"client_id": "c", "client_secret": GOOGLE_SECRET,
                             "refresh_token": GOOGLE_REFRESH, "user": "u@example.com"}, 2),
    ("aws.iam.deactivate_access_key", dict(AWS, access_key="AKIAIOSFODNN7EXAMPLE"), 1),
    ("aws.iam.attach_deny_all", dict(AWS, role_name="deploy-role"), 1),
    ("github.org.remove_member", {"org": "example-org", "token": GITHUB_TOKEN,
                                  "username": "mallory"}, 1),
    ("webhook", {"url": "https://soar.example.com/x", "bearer_token": HOOK_TOKEN}, 1),
])
def test_a_dry_run_builds_the_same_requests_and_sends_none(name, params, expected):
    dry, _detail, wire, _app = run(name, params, dry=True)
    assert wire.requests == [] and len(dry.requests) == expected
    assert all(request["sent"] is False and "status" not in request for request in dry.requests)
    real, _detail, wire, _app = run(name, params)
    assert len(wire.requests) == expected
    for planned, sent in zip(dry.requests, real.requests):
        for key in ("method", "url", "body", "headers"):
            assert planned[key] == sent[key], (name, key)
    for secret in ALL_SECRETS:
        assert secret not in json.dumps(dry.requests)


# ---------------------------------------------------------------------- masking

def test_mask_hides_a_secret_in_every_form_and_keeps_the_rest_readable():
    mask = Mask(["p@ss word/1", "tok-1234"])
    assert mask.text("a p@ss word/1 b") == "a [redacted] b"
    assert mask.text("https://x.example.com/?k=p%40ss%20word%2F1") == \
        "https://x.example.com/?k=[redacted]"
    assert mask.text("Basic cEBzcyB3b3JkLzE=") == "Basic [redacted]"
    assert mask.known("user AKIAIOSFODNN7EXAMPLE tok-1234") == "user AKIAIOSFODNN7EXAMPLE [redacted]"
    assert mask.text("user AKIAIOSFODNN7EXAMPLE") == "user [redacted]"
    mask.add("later-secret")
    assert mask.value({"note": "x later-secret", "items": ["tok-1234"]}) == {
        "note": "x [redacted]", "items": ["[redacted]"]}


def test_secrets_of_finds_what_the_store_would_encrypt():
    params = {"domain": "example.okta.com", "api_token": "aaaa-1111",
              "headers": {"Authorization": "Basic bbbb", "X-Team": "secops"},
              "json": {"auth": {"password": "cccc-3333"}, "list": [{"client_secret": "dddd"}]}}
    assert sorted(secrets_of(params)) == ["Basic bbbb", "aaaa-1111", "cccc-3333", "dddd"]

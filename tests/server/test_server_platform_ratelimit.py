"""Rate limits: a token bucket per credential, per source address for callers without
one, and a higher bucket for the push receivers. Every request goes through
`App.handle`; the clock is a test clock."""

import pytest
from server_testlib import (PASSWORD, Client, Clock, audit_events, error_code, error_message,
                            header, make_app)

from trailgrep.server.config import ConfigError, load_config
from trailgrep.server.ratelimit import (BUCKETS, DEFAULT_RATES, RateLimiter, bucket_for,
                                     caller_key, format_rates, parse_rates)


# -- the settings --------------------------------------------------------------------------

def test_parse_rates():
    assert parse_rates(None) == {"api": 1200, "anonymous": 120, "ingest": 6000}
    assert parse_rates(DEFAULT_RATES) == parse_rates("") == parse_rates(True)
    assert parse_rates("api=30") == {"api": 30, "anonymous": 120, "ingest": 6000}
    assert parse_rates("API=30; ingest=off anonymous=0") == {
        "api": 30, "anonymous": 0, "ingest": 0}
    assert parse_rates({"ingest": 9000}) == {"api": 1200, "anonymous": 120, "ingest": 9000}
    for off in ("off", "0", "none", False):
        assert parse_rates(off) == {"api": 0, "anonymous": 0, "ingest": 0}
    assert format_rates(parse_rates("api=30")) == "api=30,anonymous=120,ingest=6000"
    assert BUCKETS == ("api", "anonymous", "ingest")


@pytest.mark.parametrize("text, words", [
    ("api", "has no ="), ("web=5", "unknown bucket 'web'"), ("api=fast", "whole number"),
    ("api=-5", "whole number"), ("api=1.5", "whole number")])
def test_parse_rates_says_what_to_write(text, words):
    with pytest.raises(ValueError) as caught:
        parse_rates(text)
    assert words in str(caught.value)


def test_the_setting_is_read_from_the_environment_and_checked(tmp_path):
    env = {"TRAILGREP_DATA_DIR": str(tmp_path / "d"), "TRAILGREP_RATE_LIMIT": "api=50,ingest=off"}
    config = load_config(env)
    assert config.rates == {"api": 50, "anonymous": 120, "ingest": 0}
    assert load_config({"TRAILGREP_DATA_DIR": str(tmp_path / "d")}).rates["api"] == 1200
    with pytest.raises(ConfigError) as caught:
        load_config(dict(env, TRAILGREP_RATE_LIMIT="api=lots"))
    assert "rate" in str(caught.value) and "whole number" in str(caught.value)


# -- the bucket ----------------------------------------------------------------------------

def test_a_bucket_allows_a_burst_then_holds_the_caller_to_the_rate():
    clock = Clock()
    limiter = RateLimiter({"api": 6}, clock=clock)          # one request every ten seconds
    first = limiter.check("api", "key:one")
    assert first.allowed and first.limit == 6 and first.remaining == 5 and first.reset == 10
    assert [limiter.check("api", "key:one").remaining for _ in range(5)] == [4, 3, 2, 1, 0]

    refused = limiter.check("api", "key:one")
    assert not refused.allowed and refused.remaining == 0
    assert refused.retry_after == 10 and refused.reset == 60
    assert dict(refused.headers()) == {
        "X-RateLimit-Limit": "6", "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "60",
        "Retry-After": "10"}

    clock.advance(4)
    assert limiter.check("api", "key:one").retry_after == 6
    clock.advance(6)
    again = limiter.check("api", "key:one")
    assert again.allowed and again.remaining == 0
    assert "Retry-After" not in dict(again.headers())
    clock.advance(600)                                       # never more than one minute's worth
    assert limiter.check("api", "key:one").remaining == 5
    assert limiter.refusals("api", "key:one") == 2


def test_callers_and_buckets_do_not_share_tokens():
    limiter = RateLimiter({"api": 1, "anonymous": 1}, clock=Clock())
    assert limiter.check("api", "key:one").allowed
    assert not limiter.check("api", "key:one").allowed
    assert limiter.check("api", "key:two").allowed
    assert limiter.check("anonymous", "key:one").allowed
    assert limiter.callers() == 3


def test_a_refusal_asks_for_an_audit_record_once_per_window():
    clock = Clock()
    limiter = RateLimiter({"api": 1}, clock=clock)
    limiter.check("api", "key:one")
    asked = []
    for _ in range(50):
        asked.append(limiter.check("api", "key:one").audit)
        clock.advance(0.5)                                   # half a token every 30 s
    assert asked.count(True) == 1 and asked[0] is True
    clock.advance(40)                                        # 65 s after the first refusal
    limiter.check("api", "key:one")                          # one token had come back
    late = limiter.check("api", "key:one")
    assert not late.allowed and late.audit is True


def test_a_bucket_that_is_off_and_a_full_table():
    limiter = RateLimiter({"api": 0, "anonymous": 2}, clock=Clock(), max_callers=2)
    for _ in range(100):
        verdict = limiter.check("api", "key:one")
        assert verdict.allowed and verdict.headers() == []
    assert limiter.callers() == 0 and limiter.enabled
    assert not RateLimiter(parse_rates("off")).enabled
    for address in ("ip:198.51.100.1", "ip:198.51.100.2", "ip:198.51.100.3"):
        limiter.check("anonymous", address)
    assert limiter.callers() == 2                            # the oldest was forgotten


class Principal(object):
    def __init__(self, **parts):
        self.kind = parts.pop("kind", "user")
        self.key_id = parts.pop("key_id", None)
        self.session_id = parts.pop("session_id", None)
        self.user_id = parts.pop("user_id", None)


def test_who_a_request_is_counted_as():
    assert caller_key(Principal(key_id="key_1", user_id="usr_1"), "198.51.100.7") == "key:key_1"
    assert caller_key(Principal(session_id="ses_1", user_id="usr_1"), None) == "session:ses_1"
    assert caller_key(Principal(user_id="usr_1"), None) == "user:usr_1"
    assert caller_key(None, "198.51.100.7") == "ip:198.51.100.7"
    assert caller_key(None, None) == "ip:unknown"
    assert caller_key(Principal(kind="system", user_id="system"), "198.51.100.7") == \
        "ip:198.51.100.7"
    assert bucket_for("/v1/users", True) == "api" and bucket_for("/v1/users", False) == "anonymous"
    for path in ("/v1/collect/hec/src_1", "/services/collector/event"):
        assert bucket_for(path, False) == "ingest" and bucket_for(path, True) == "ingest"


# -- through the app -----------------------------------------------------------------------

@pytest.fixture
def limited(tmp_path, clock):
    app = make_app(tmp_path, clock=clock,
                   config={"rate_limit": "api=5,anonymous=4,ingest=8"})
    yield app
    app.close()


def signed_in(app, ip="198.51.100.7"):
    client = Client(app, ip=ip)
    assert client.setup().status == 201
    return client


def refusals(app):
    return [event for event in audit_events(app) if event["action"] == "rate_limit.exceeded"]


def test_a_session_gets_headers_and_then_429(limited, clock):
    client = signed_in(limited)
    seen = [client.get("/v1/me") for _ in range(5)]
    assert [response.status for response in seen] == [200] * 5
    assert [header(response, "x-ratelimit-limit") for response in seen] == ["5"] * 5
    assert [header(response, "x-ratelimit-remaining") for response in seen] == [
        "4", "3", "2", "1", "0"]
    assert header(seen[0], "x-ratelimit-reset") == "12" and header(seen[0], "retry-after") is None

    refused = client.get("/v1/me")
    assert refused.status == 429 and error_code(refused) == "rate_limited"
    assert "the limit is 5 per minute" in error_message(refused)
    assert "Wait 12 seconds" in error_message(refused)
    assert header(refused, "retry-after") == "12"
    assert header(refused, "x-ratelimit-limit") == "5"
    assert header(refused, "x-ratelimit-remaining") == "0"
    assert header(refused, "x-ratelimit-reset") == "60"
    error = refused.json_body()["error"]
    assert (error["retry_after"], error["limit"], error["bucket"]) == (12, 5, "api")
    assert header(refused, "x-request-id")

    clock.advance(12)
    assert client.get("/v1/me").status == 200
    assert client.get("/v1/me").status == 429


def test_a_refused_write_changes_nothing(limited):
    client = signed_in(limited)
    for _ in range(5):
        client.get("/v1/me")
    refused = client.post("/v1/roles", {"name": "night-shift", "permissions": ["query:run"]})
    assert refused.status == 429
    assert limited.store.count("roles", {"name": "night-shift"}) == 0


def test_each_credential_has_its_own_bucket(limited, clock):
    root = signed_in(limited)
    made = root.post("/v1/users", {"username": "ann@example.com", "password": PASSWORD,
                                   "roles": ["analyst"]})
    assert made.status == 201
    key = root.post("/v1/api-keys", {"name": "ci"}).json_body()["key"]
    for _ in range(3):
        root.get("/v1/me")
    assert root.get("/v1/me").status == 429                  # 2 writes + 3 reads used it up

    clock.advance(1)
    ann = Client(limited, ip="198.51.100.7")                 # the same address as root
    assert ann.login("ann@example.com").status == 200
    assert [ann.get("/v1/me").status for _ in range(5)] == [200] * 5
    assert ann.get("/v1/me").status == 429

    with_key = Client(limited, key=key, ip="198.51.100.7")   # root's key, not root's session
    assert [with_key.get("/v1/me").status for _ in range(5)] == [200] * 5
    assert with_key.get("/v1/me").status == 429


def test_callers_without_a_credential_are_counted_by_address(limited):
    here = Client(limited, ip="203.0.113.5")
    answers = [here.get("/v1/me").status for _ in range(6)]
    assert answers == [401, 401, 401, 401, 429, 429]
    limited_one = here.get("/v1/me")
    assert header(limited_one, "x-ratelimit-limit") == "4"
    assert limited_one.json_body()["error"]["bucket"] == "anonymous"

    elsewhere = Client(limited, ip="203.0.113.6")
    assert elsewhere.get("/v1/me").status == 401

    wrong_key = Client(limited, key="tgk_" + "0" * 32, ip="203.0.113.5")
    assert wrong_key.get("/v1/me").status == 429              # a wrong key is no credential


def test_a_refusal_is_audited_once_per_window(limited, clock):
    client = signed_in(limited)
    for _ in range(5):
        client.get("/v1/me")
    for _ in range(40):
        assert client.get("/v1/me").status == 429
    found = refusals(limited)
    assert len(found) == 1
    event = found[0]
    assert event["outcome"] == "denied"
    assert event["detail"]["bucket"] == "api" and event["detail"]["limit"] == 5
    assert event["detail"]["caller"].startswith("session:")
    assert event["detail"]["reason"] == "more than 5 requests per minute"
    assert event["detail"]["request_id"] and event["detail"]["source"] == "app"

    clock.advance(61)                                         # a new window
    for _ in range(5):
        client.get("/v1/me")
    for _ in range(10):
        assert client.get("/v1/me").status == 429
    assert len(refusals(limited)) == 2
    assert limited.metrics.value("trailgrep_http_requests_rate_limited_total",
                                 {"bucket": "api"}) == 50


def test_the_health_probe_is_never_limited(limited):
    probe = Client(limited, ip="203.0.113.9")
    answers = [probe.get("/healthz") for _ in range(30)]
    assert {response.status for response in answers} == {200}
    assert header(answers[0], "x-ratelimit-limit") is None
    assert probe.get("/v1/me").status == 401                  # and it used no tokens


def test_push_paths_have_their_own_higher_bucket(limited):
    sender = Client(limited, ip="203.0.113.20")
    for _ in range(4):
        sender.get("/v1/me")
    assert sender.get("/v1/me").status == 429                 # the anonymous bucket is empty
    pushed = [sender.post("/services/collector/event", {"event": "hello"}) for _ in range(9)]
    assert [response.status for response in pushed[:8]] == [404] * 8   # no receiver is loaded
    assert header(pushed[0], "x-ratelimit-limit") == "8"
    assert pushed[8].status == 429
    assert pushed[8].json_body()["error"]["bucket"] == "ingest"
    assert sender.post("/v1/collect/hec/src_1", {}).status == 429     # the same bucket
    other = Client(limited, ip="203.0.113.21")
    assert other.post("/v1/collect/hec/src_1", {}).status == 404


def test_limits_can_be_turned_off(tmp_path):
    app = make_app(tmp_path, config={"rate_limit": "off"})
    try:
        client = signed_in(app)
        answers = [client.get("/v1/me") for _ in range(200)]
        assert {response.status for response in answers} == {200}
        assert header(answers[0], "x-ratelimit-limit") is None
        assert app.limiter.callers() == 0
    finally:
        app.close()


def test_the_default_limits_are_on(tmp_path):
    app = make_app(tmp_path)
    try:
        assert app.limiter.rates == {"api": 1200, "anonymous": 120, "ingest": 6000}
        client = signed_in(app)
        assert header(client.get("/v1/me"), "x-ratelimit-limit") == "1200"
    finally:
        app.close()


def test_the_sign_in_lockout_is_still_there(tmp_path, clock):
    app = make_app(tmp_path, clock=clock, config={"rate_limit": "off"})
    try:
        signed_in(app)
        guesser = Client(app, ip="203.0.113.30")
        codes = [guesser.login("root@example.com", "wrong-password-%d" % number).status
                 for number in range(8)]
        assert codes == [401] * 5 + [429] * 3
        locked = guesser.login("root@example.com")            # the right password, too late
        assert locked.status == 429 and error_code(locked) == "account_locked"
        assert int(header(locked, "retry-after")) > 0
    finally:
        app.close()

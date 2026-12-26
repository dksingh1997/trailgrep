"""API key hardening: network ranges, required expiry, last use, stale keys, and that the
secret is shown once and compared in constant time."""

import hmac

import pytest
FAST = {"password_iterations": 1000}   # as in conftest.py

from trailgrep.auth import Auth, AuthError, Unauthenticated
from trailgrep.auth import apikeys
from trailgrep.auth.apikeys import address_allowed, clean_cidrs, key_hash
from trailgrep.store import ValidationError

PASSWORD = "correct horse battery staple"
DAY = 86400


@pytest.fixture
def owner(auth):
    return auth.create_user("root@example.com", PASSWORD, roles=["admin"])


def audit(store, action):
    return [event for event in store.drain_audit(1000) if event["action"] == action]


# --- allowed_cidrs --------------------------------------------------------------------------


@pytest.mark.parametrize("given,stored", [
    (None, []), ([], []),
    (["198.51.100.0/24"], ["198.51.100.0/24"]),
    (["198.51.100.7"], ["198.51.100.7/32"]),                    # one address
    (["198.51.100.7/24"], ["198.51.100.0/24"]),                 # host bits dropped
    ([" 2001:db8::/32 ", "2001:db8::1"], ["2001:db8::/32", "2001:db8::1/128"]),
    (["203.0.113.0/24", "203.0.113.0/24"], ["203.0.113.0/24"]),
])
def test_ranges_are_stored_in_one_spelling(given, stored):
    assert clean_cidrs(given) == stored


@pytest.mark.parametrize("bad", [
    "198.51.100.0/24", ["198.51.100.0/33"], ["not-a-range"], [""], [None], [7],
    ["198.51.100.0/24"] * 0 + ["example.com"], ["203.0.113.%d" % n for n in range(51)],
])
def test_a_faulty_range_is_refused(bad):
    with pytest.raises(ValidationError) as caught:
        clean_cidrs(bad)
    assert caught.value.field == "allowed_cidrs"


@pytest.mark.parametrize("cidrs,ip,inside", [
    ([], "203.0.113.9", True),                                  # no limit
    (["198.51.100.0/24"], "198.51.100.7", True),
    (["198.51.100.0/24"], "198.51.101.7", False),
    (["198.51.100.0/24"], "::ffff:198.51.100.7", True),         # IPv4 in its IPv6 form
    (["198.51.100.0/24", "2001:db8::/32"], "2001:db8::42", True),
    (["2001:db8::/32"], "198.51.100.7", False),
    (["198.51.100.0/24"], None, False),                         # unknown address: outside
    (["198.51.100.0/24"], "not an address", False),
    (["198.51.100.0/24"], "198.51.100.7, 203.0.113.9", False),
])
def test_which_addresses_are_inside(cidrs, ip, inside):
    assert address_allowed(cidrs, ip) is inside


def test_a_key_works_only_from_its_ranges(auth, store, owner, clock):
    key, record = auth.keys.create(owner.id, "ci", allowed_cidrs=["198.51.100.0/24"])
    assert record.body["allowed_cidrs"] == ["198.51.100.0/24"]
    assert auth.authenticate("Bearer " + key, ip="198.51.100.7").key_id == record.id
    used = store.get("api_keys", record.id).body
    assert used["last_used_ip"] == "198.51.100.7"

    clock.advance(120)
    for address, shown in (("203.0.113.9", "203.0.113.9"), (None, "an unknown address")):
        with pytest.raises(AuthError) as caught:
            auth.authenticate("Bearer " + key, ip=address)
        assert caught.value.status == 403
        assert caught.value.code == "api_key_address_not_allowed"
        assert shown in caught.value.message
        assert "198.51.100" not in caught.value.message          # the ranges stay private
    # a refused use is not a use
    assert store.get("api_keys", record.id).body == used
    events = audit(store, "auth.api_key")
    assert [event["outcome"] for event in events] == ["denied", "denied"]
    assert events[0]["detail"] == {"reason": "address not allowed", "key_id": record.id,
                                   "prefix": key[:8], "ip": "203.0.113.9"}
    assert events[0]["actor"]["ip"] == "203.0.113.9" and events[0]["actor"]["key_id"] == record.id
    assert key not in str(events)
    # a wrong key from a wrong address learns nothing about ranges
    with pytest.raises(Unauthenticated):
        auth.authenticate("Bearer tgk_" + "0" * 32, ip="203.0.113.9")


def test_a_key_without_ranges_works_from_anywhere(auth, owner):
    key, record = auth.keys.create(owner.id, "anywhere")
    assert "allowed_cidrs" not in record.body
    for address in ("203.0.113.9", "2001:db8::1", None):
        assert auth.authenticate("Bearer " + key, ip=address).key_id == record.id
    with pytest.raises(ValidationError):
        auth.keys.create(owner.id, "bad", allowed_cidrs=["everywhere"])


# --- expiry by policy -----------------------------------------------------------------------


def test_without_the_policy_a_key_may_live_for_ever(auth, owner):
    assert auth.settings()["api_key_max_days"] == 0
    _, record = auth.keys.create(owner.id, "forever")
    assert "expires_at" not in record.body


def test_with_the_policy_every_new_key_expires(store, clock):
    auth = Auth(store, dict(FAST, api_key_max_days=30))
    owner = auth.create_user("root@example.com", PASSWORD, roles=["admin"])
    key, record = auth.keys.create(owner.id, "default")
    assert record.body["expires_at"] == "2027-01-19T12:00:00.000000Z"     # 30 days on
    _, short = auth.keys.create(owner.id, "short", expires_in_days=7)
    assert short.body["expires_at"] == "2026-12-27T12:00:00.000000Z"
    with pytest.raises(ValidationError) as caught:
        auth.keys.create(owner.id, "long", expires_in_days=31)
    assert "at most 30 days" in str(caught.value)
    with pytest.raises(ValidationError):
        auth.keys.create(owner.id, "long", expires_at="2028-01-01T00:00:00Z")
    # and it does run out
    assert auth.authenticate("Bearer " + key).key_id == record.id
    clock.advance(30 * DAY + 1)
    with pytest.raises(Unauthenticated):
        auth.authenticate("Bearer " + key)
    assert auth.keys.more(store.get("api_keys", record.id))["expired"] is True


def test_the_policy_is_a_setting_with_a_range(store, auth):
    store.set_setting("auth", {"api_key_max_days": 90})
    assert auth.settings()["api_key_max_days"] == 90
    for bad in (-1, 3651, "90", True):
        with pytest.raises(ValidationError):
            store.set_setting("auth", {"api_key_max_days": bad})


# --- last use and stale keys ----------------------------------------------------------------


def test_last_use_is_remembered_with_the_address(auth, store, owner, clock):
    key, record = auth.keys.create(owner.id, "ci")
    assert auth.keys.more(record) == {"last_used_from": None, "allowed_cidrs": [],
                                      "expired": False, "service_account": False}
    auth.authenticate("Bearer " + key, ip="198.51.100.7")
    first = store.get("api_keys", record.id)
    assert first.body["last_used_at"] == "2026-12-20T12:00:00.000000Z"
    assert auth.keys.more(first)["last_used_from"] == "198.51.100.7"
    assert first.version == record.version                 # bookkeeping, not an edit
    clock.advance(5)
    auth.authenticate("Bearer " + key, ip="203.0.113.9")   # a new address is written at once
    assert auth.keys.more(store.get("api_keys", record.id))["last_used_from"] == "203.0.113.9"


def test_unused_keys_can_be_found(auth, store, owner, clock):
    old_key, old = auth.keys.create(owner.id, "old")
    _, never = auth.keys.create(owner.id, "never used")
    clock.advance(40 * DAY)
    busy_key, busy = auth.keys.create(owner.id, "busy")
    auth.authenticate("Bearer " + old_key)                  # used 0 days ago
    clock.advance(20 * DAY)
    auth.authenticate("Bearer " + busy_key)
    everything = store.list_all("api_keys")

    def names(days):
        return [record.body["name"] for record in auth.keys.unused(everything, days)]

    assert names(0) == ["old", "never used", "busy"]
    assert names(10) == ["old", "never used"]               # old: 20 days; never: made 60 ago
    assert names(30) == ["never used"]
    assert names(90) == []


# --- shown once, compared in constant time --------------------------------------------------


def test_only_the_hash_is_kept_and_the_key_is_shown_once(auth, store, owner):
    key, record = auth.keys.create(owner.id, "ci")
    assert "key_hash" not in record.body and key not in str(record.body)
    private = store.get("api_keys", record.id, private=True)
    assert private.body["key_hash"] == key_hash(key) and len(key_hash(key)) == 64
    raw = store._conn().execute("SELECT body FROM api_keys").fetchall()
    assert key not in str(raw) and key[12:] not in str(raw)
    assert record.body["prefix"] == key[:8]


def test_the_hash_is_compared_in_constant_time(auth, owner, monkeypatch):
    key, record = auth.keys.create(owner.id, "ci")
    calls = []
    real = hmac.compare_digest

    def watched(left, right):
        calls.append((left, right))
        return real(left, right)

    monkeypatch.setattr(apikeys.hmac, "compare_digest", watched)
    assert auth.authenticate("Bearer " + key).key_id == record.id
    assert calls == [(key_hash(key), key_hash(key))]
    # and the answer does not depend on the lookup alone
    monkeypatch.setattr(apikeys.hmac, "compare_digest", lambda left, right: False)
    with pytest.raises(Unauthenticated):
        auth.authenticate("Bearer " + key)


# --- through the API ------------------------------------------------------------------------


def test_the_key_form_takes_ranges_and_the_views_show_them(app, admin):
    import auth_flowlib as flow
    made = admin.post("/v1/api-keys", {"name": "ci", "allowed_cidrs": ["198.51.100.0/24"],
                                       "expires_in_days": 30})
    assert made.status == 201, made.data()
    shown = made.json_body()
    assert shown["allowed_cidrs"] == ["198.51.100.0/24"] and shown["expired"] is False
    assert shown["last_used_at"] is None and shown["last_used_from"] is None
    assert shown["service_account"] is False and shown["key"].startswith("tgk_")

    inside = flow.Client(app, key=shown["key"], ip="198.51.100.20")
    assert inside.get("/v1/me").status == 200
    outside = flow.Client(app, key=shown["key"], ip="203.0.113.9")
    refused = outside.get("/v1/me")
    assert refused.status == 403
    assert flow.error_code(refused) == "api_key_address_not_allowed"
    assert "203.0.113.9" in flow.error_message(refused)
    denied = [event for event in flow.audit_events(app)
              if event["action"] == "auth.api_key" and event["outcome"] == "denied"]
    assert len(denied) == 1 and denied[0]["detail"]["ip"] == "203.0.113.9"

    listed = admin.get("/v1/api-keys").json_body()["items"]
    assert len(listed) == 1 and "key" not in listed[0] and "key_hash" not in listed[0]
    assert listed[0]["last_used_from"] == listed[0]["last_used_ip"] == "198.51.100.20"
    assert listed[0]["allowed_cidrs"] == ["198.51.100.0/24"]

    bad = admin.post("/v1/api-keys", {"name": "x", "allowed_cidrs": ["office"]})
    assert bad.status == 400 and bad.json_body()["error"]["field"] == "allowed_cidrs"
    typo = admin.post("/v1/api-keys", {"name": "x", "allowed_cidr": ["198.51.100.0/24"]})
    assert typo.status == 400 and flow.error_code(typo) == "unknown_field"


def test_stale_keys_and_keys_someone_made_can_be_listed(app, admin, member):
    import auth_flowlib as flow
    ann = member("ann@example.com", "analyst")
    mine = ann.post("/v1/api-keys", {"name": "ann's own"}).json_body()
    bot = admin.post("/v1/service-accounts", {"name": "bot", "roles": ["reader"]}).json_body()
    made = admin.post("/v1/service-accounts/%s/keys" % bot["id"], {"name": "pipeline"})
    used = flow.Client(app, key=made.json_body()["key"])
    flow.tick(app, 45 * DAY)
    assert used.get("/v1/me").status == 200                  # the pipeline key is in use
    assert admin.login(flow.ADMIN).status == 200             # sessions do not last 45 days
    assert ann.login("ann@example.com").status == 200

    def names(query):
        answer = admin.get("/v1/api-keys?" + query)
        assert answer.status == 200, answer.data()
        body = answer.json_body()
        assert body["total"] == len(body["items"]) and body["next"] is None
        return [item["name"] for item in body["items"]]

    assert names("unused_days=30") == ["ann's own"]
    assert names("unused_days=0") == ["ann's own", "pipeline"]
    assert names("unused_days=90") == []
    assert names("created_by=%s" % admin.user_id) == ["pipeline"]
    assert names("created_by=%s" % ann.user_id) == ["ann's own"]
    assert names("unused_days=30&created_by=%s" % admin.user_id) == []
    assert admin.get("/v1/api-keys?unused_days=soon").status == 400
    assert admin.get("/v1/api-keys?unused_days=-1").status == 400
    # someone without keys:read sees only their own, with the filter too
    seen = ann.get("/v1/api-keys?unused_days=0").json_body()["items"]
    assert [item["id"] for item in seen] == [mine["id"]]


def test_the_address_is_the_forwarded_one_only_behind_a_trusted_proxy(auth, owner):
    # The server works the caller's address out once, for sign-in, the audit log and
    # this check alike: the peer, or with trust_proxy the last forwarded entry.
    from trailgrep.server.httpd import client_ip
    key, record = auth.keys.create(owner.id, "ci", allowed_cidrs=["198.51.100.0/24"])
    proxy, headers = "203.0.113.1", {"x-forwarded-for": "203.0.113.50, 198.51.100.7"}
    behind = client_ip(proxy, headers, True)
    assert behind == "198.51.100.7"
    assert auth.authenticate("Bearer " + key, ip=behind).key_id == record.id
    direct = client_ip(proxy, headers, False)
    assert direct == proxy                           # the header is not believed
    with pytest.raises(AuthError) as caught:
        auth.authenticate("Bearer " + key, ip=direct)
    assert caught.value.code == "api_key_address_not_allowed"

"""Capture recipes for reports, compliance packs, playbooks and the smaller routes.

`capture.py` calls every recipe listed here the way it calls its own: `FIRST` runs
before the automatic GETs, so that the lists they read hold what was made here (two
reports, two playbooks and their runs); `LAST` runs after them, so that what it changes
(a merged case, an imported dashboard, extra lookup rows) is in no other fixture.

Nothing here leaves the machine. Reports are run with `?deliver=false`, and the only
playbook that is run or approved is made of `add_alert_note` steps, which write to the
store. The playbook that names a vendor is only read and dry-run: a dry run builds the
request and stops before sending it.

Python 3.9, standard library only.
"""

import base64
import hashlib
import hmac
import json
import struct
from typing import Any, Callable, Dict, List, Tuple  # noqa: F401 (used in type comments)

Key = Tuple[str, str]
Answer = Tuple[int, Any, str]

REPORT = {
    "name": "Weekly sign-in review",
    "description": "Sign-ins per day and the accounts that failed most.",
    "schedule": "weekly monday 08:00", "timezone": "Europe/Berlin", "format": "html",
    "sections": [
        {"title": "Okta events per day", "kind": "line", "query": "_type=okta:system | timechart span=1d count()"},
        {"title": "Failed sign-ins by user", "kind": "table", "limit": 20,
         "query": "_type=okta:system ecs.event.outcome=failure | stats count() as failures by ecs.user.name | sort -failures"},
    ],
}
SCRATCH_REPORT = {"name": "Scratch report", "schedule": "daily 07:00", "query": "* | stats count()"}
PACK = "soc2"
CONTROL = "CC6.1"
# Every step is a note on the alert, so a run of this playbook changes only the store.
PLAYBOOK = {
    "name": "Record the hand-over",
    "description": "Notes on the alert who picked it up, then, once approved, that it was handed to the on-call engineer.",
    "trigger": "manual",
    "steps": [
        {"id": "picked-up", "name": "Say who picked it up", "action": "add_alert_note",
         "params": {"note": "Picked up by {{ run.requested_by }}. Ticket: {{ input.ticket }}"}},
        {"id": "handed-over", "name": "Record the hand-over", "action": "add_alert_note", "requires_approval": True,
         "params": {"note": "Handed over to the on-call engineer (run {{ run.id }})."}},
    ],
}
# Read and dry-run only: it shows a high-risk step and a stored secret as a marker.
VENDOR_PLAYBOOK = {
    "name": "Suspend the Okta user",
    "description": "Suspends the user named when the run is asked for and ends their sessions. Both steps wait for approval.",
    "trigger": "manual",
    "steps": [
        {"id": "suspend", "action": "okta.user.suspend",
         "params": {"domain": "example.okta.com", "api_token": "00-demo-token-not-a-real-one", "user": "{{ input.user }}"}},
        {"id": "sessions", "action": "okta.user.clear_sessions",
         "params": {"domain": "example.okta.com", "api_token": "00-demo-token-not-a-real-one", "user": "{{ input.user }}"}},
    ],
}
SCRATCH_PLAYBOOK = {"name": "Scratch playbook", "trigger": "manual",
                    "steps": [{"action": "add_alert_note", "params": {"note": "Scratch."}}]}
LOOKUP = {"name": "vip_users", "key_column": "user", "description": "Accounts whose alerts are raised one severity higher.",
          "rows": [{"user": "maya.patel@example.com", "team": "finance"}, {"user": "emma.larsen@example.com", "team": "platform"}]}


def _call(session, method, target, body=None, client=None):
    # type: (Any, str, str, Any, Any) -> Answer
    status, found = (client or session.admin).call(method, target, body)
    return status, found, "" if body is None else json.dumps(body)


def _analyst(session):
    # type: (Any) -> Any
    if "analyst" not in session.keep:
        session.keep["analyst"] = session.demo.client("analyst")
    return session.keep["analyst"]


def _alert(session):
    # type: (Any) -> str
    """The newest alert: the one GET /v1/alerts/{id} is captured for."""
    if "alert" not in session.keep:
        session.keep["alert"] = session.admin.must("GET", "/v1/alerts?limit=1")["items"][0]["id"]
    return session.keep["alert"]


# ---------------------------------------------------------------------------- reports

def _report(session):
    # type: (Any) -> str
    if "report" not in session.keep:
        session.keep["report"] = session.admin.must("POST", "/v1/reports", REPORT)["id"]
    return session.keep["report"]


def _report_create(session):
    # type: (Any) -> Answer
    status, found = session.admin.call("POST", "/v1/reports", REPORT)
    if status < 300:
        session.keep["report"] = found["id"]
    return status, found, json.dumps(REPORT)


def _report_run(session):
    # type: (Any) -> Answer
    status, found = session.admin.call("POST", "/v1/reports/%s/run?deliver=false" % _report(session))
    if status < 300:
        session.keep["report_run"] = found["id"]
    return status, found, "deliver=false"


def _report_run_id(session):
    # type: (Any) -> str
    if "report_run" not in session.keep:
        _report_run(session)
    return session.keep["report_run"]


def _report_download(session):
    # type: (Any) -> Answer
    """The answer is the file itself; it is wrapped so that the fixture is JSON."""
    run = session.admin.must("GET", "/v1/reports/%s/runs/%s" % (_report(session), _report_run_id(session)))
    status, text = session.admin.call("GET", run["download"], raw=True)
    first = (run.get("files") or [{}])[0]
    return status, {"content_type": first.get("content_type"), "filename": first.get("name"), "body": text}, ""


def _report_delete(session):
    # type: (Any) -> Answer
    made = session.admin.must("POST", "/v1/reports", SCRATCH_REPORT)
    return _call(session, "DELETE", "/v1/reports/" + made["id"])


# What a report is made of. A read returns more (`section_count`, the last run), and the
# server refuses a PUT that sends `section_count` back, so the web sends only these.
REPORT_FIELDS = ("name", "description", "schedule", "timezone", "range", "sections", "format", "delivery", "enabled", "version")


def _report_put(session):
    # type: (Any) -> Answer
    current = session.admin.must("GET", "/v1/reports/" + _report(session))
    body = dict((key, current[key]) for key in REPORT_FIELDS if key in current)
    body["description"] = "Sign-ins per day and the accounts that failed most, for the Monday review."
    return _call(session, "PUT", "/v1/reports/" + current["id"], body)


# ------------------------------------------------------------------------- compliance

def _evidence(session, method):
    # type: (Any, str) -> Answer
    """One control of one pack: the whole pack would be a fixture of several hundred KB."""
    if method == "GET":
        sent = "start=-7d&end=now&controls=%s" % CONTROL
        status, found = session.admin.call("GET", "/v1/compliance/packs/%s/evidence?%s" % (PACK, sent))
        return status, found, sent
    return _call(session, "POST", "/v1/compliance/packs/%s/evidence" % PACK,
                 {"start": "-7d", "end": "now", "controls": [CONTROL]})


# -------------------------------------------------------------------------- playbooks

def _playbook(session):
    # type: (Any) -> str
    if "playbook" not in session.keep:
        session.keep["playbook"] = session.admin.must("POST", "/v1/playbooks", PLAYBOOK)["id"]
    return session.keep["playbook"]


def _vendor_playbook(session):
    # type: (Any) -> str
    if "vendor_playbook" not in session.keep:
        session.keep["vendor_playbook"] = session.admin.must("POST", "/v1/playbooks", VENDOR_PLAYBOOK)["id"]
    return session.keep["vendor_playbook"]


def _playbook_create(session):
    # type: (Any) -> Answer
    _playbook(session)
    status, found = session.admin.call("POST", "/v1/playbooks", VENDOR_PLAYBOOK)
    if status < 300:
        session.keep["vendor_playbook"] = found["id"]
    shown = json.loads(json.dumps(VENDOR_PLAYBOOK))
    for step in shown["steps"]:
        step["params"]["api_token"] = "(the token)"
    return status, found, json.dumps(shown)


def _playbook_put(session):
    # type: (Any) -> Answer
    """What was read is sent back: the secret markers keep the stored tokens."""
    current = session.admin.must("GET", "/v1/playbooks/" + _vendor_playbook(session))
    return _call(session, "PUT", "/v1/playbooks/" + current["id"], dict(current, max_runs_per_hour=10))


def _ask(session, ticket):
    # type: (Any, str) -> Any
    """The analyst asks for a run of the note playbook; it stops at the approval."""
    body = {"alert_id": _alert(session), "input": {"ticket": ticket}}
    return _analyst(session).call("POST", "/v1/playbooks/%s/run" % _playbook(session), body) + (json.dumps(body),)


def _playbook_run(session):
    # type: (Any) -> Answer
    status, found, sent = _ask(session, "SEC-1042")
    if status < 300:
        session.keep["playbook_run"] = found["id"]
    return status, found, sent


def _waiting_run(session):
    # type: (Any) -> str
    if "playbook_run" not in session.keep:
        _playbook_run(session)
    return session.keep["playbook_run"]


def _approve(session):
    # type: (Any) -> Answer
    return _call(session, "POST", "/v1/playbook-runs/%s/approve" % _waiting_run(session),
                 {"comment": "Checked with the on-call engineer."})


def _reject(session):
    # type: (Any) -> Answer
    _status, found, _sent = _ask(session, "SEC-1043")
    return _call(session, "POST", "/v1/playbook-runs/%s/reject" % found["id"], {"reason": "Already handed over by phone."})


def _cancel(session):
    # type: (Any) -> Answer
    _status, found, _sent = _ask(session, "SEC-1044")
    return _call(session, "POST", "/v1/playbook-runs/%s/cancel" % found["id"], {"reason": "Asked for by mistake."},
                 client=_analyst(session))


def _switch(session):
    # type: (Any) -> Answer
    """Off with a reason is the answer kept; then on again, so that the runs above and
    the demo itself are not left switched off."""
    body = {"enabled": False, "reason": "Paused while the on-call rota changes."}
    answer = _call(session, "PUT", "/v1/playbooks/settings", body)
    session.admin.must("PUT", "/v1/playbooks/settings", {"enabled": True})
    return answer


def _playbook_delete(session):
    # type: (Any) -> Answer
    made = session.admin.must("POST", "/v1/playbooks", SCRATCH_PLAYBOOK)
    return _call(session, "DELETE", "/v1/playbooks/" + made["id"])


# ------------------------------------------------------------- checks of past data

def _backtest(session):
    # type: (Any) -> Dict[str, Any]
    """One check of past data over the rules the newest alerts came from."""
    if "backtest" not in session.keep:
        alerts = session.admin.must("GET", "/v1/alerts?limit=50")["items"]
        rules = []  # type: List[str]
        for alert in alerts:
            if alert["rule_id"] not in rules and not alert["rule_id"].startswith("correlation."):
                rules.append(alert["rule_id"])
        body = {"start": "-7d", "end": "now", "rule_ids": sorted(rules)[:4], "wait_seconds": 30}
        status, found = session.admin.call("POST", "/v1/rules/backtest", body)
        session.keep["backtest"] = {"status": status, "found": found, "body": body}
    return session.keep["backtest"]


def _backtest_start(session):
    # type: (Any) -> Answer
    made = _backtest(session)
    return made["status"], made["found"], json.dumps(made["body"])


FIRST = [
    # Compliance first: installing a pack makes the report the reports list starts with.
    (("GET", "/v1/compliance/packs/{id}"), lambda s: _call(s, "GET", "/v1/compliance/packs/" + PACK)),
    (("GET", "/v1/compliance/packs/{id}/evidence"), lambda s: _evidence(s, "GET")),
    (("POST", "/v1/compliance/packs/{id}/evidence"), lambda s: _evidence(s, "POST")),
    (("POST", "/v1/compliance/packs/{id}/install"), lambda s: _call(s, "POST", "/v1/compliance/packs/%s/install" % PACK, {})),
    (("POST", "/v1/reports"), _report_create),
    (("POST", "/v1/reports/preview"), lambda s: _call(s, "POST", "/v1/reports/preview", dict(REPORT, sections=REPORT["sections"][1:]))),
    (("PUT", "/v1/reports/{id}"), _report_put),
    (("PATCH", "/v1/reports/{id}"), lambda s: _call(s, "PATCH", "/v1/reports/" + _report(s), {"timezone": "Europe/London"})),
    (("POST", "/v1/reports/{id}/run"), _report_run),
    (("GET", "/v1/reports/{id}"), lambda s: _call(s, "GET", "/v1/reports/" + _report(s))),
    (("GET", "/v1/reports/{id}/runs"), lambda s: _call(s, "GET", "/v1/reports/%s/runs" % _report(s))),
    (("GET", "/v1/reports/{id}/runs/{run_id}"), lambda s: _call(s, "GET", "/v1/reports/%s/runs/%s" % (_report(s), _report_run_id(s)))),
    (("GET", "/v1/reports/{id}/runs/{run_id}/download"), _report_download),
    # The analyst takes it over, so the list holds a report the administrator does not own.
    (("POST", "/v1/reports/{id}/take-ownership"),
     lambda s: _call(s, "POST", "/v1/reports/%s/take-ownership" % _report(s), client=_analyst(s))),
    (("DELETE", "/v1/reports/{id}"), _report_delete),
    (("POST", "/v1/playbooks"), _playbook_create),
    (("PUT", "/v1/playbooks/{id}"), _playbook_put),
    (("PATCH", "/v1/playbooks/{id}"), lambda s: _call(s, "PATCH", "/v1/playbooks/" + _vendor_playbook(s), {"enabled": False})),
    (("GET", "/v1/playbooks/{id}"), lambda s: _call(s, "GET", "/v1/playbooks/" + _vendor_playbook(s))),
    (("POST", "/v1/playbooks/{id}/dry-run"),
     lambda s: _call(s, "POST", "/v1/playbooks/%s/dry-run" % _vendor_playbook(s),
                     {"alert_id": _alert(s), "input": {"user": "maya.patel@example.com"}})),
    (("POST", "/v1/playbooks/{id}/run"), _playbook_run),
    (("POST", "/v1/playbook-runs/{id}/approve"), _approve),
    (("POST", "/v1/playbook-runs/{id}/reject"), _reject),
    (("POST", "/v1/playbook-runs/{id}/cancel"), _cancel),
    # One more run is left waiting, so the lists show a run that can still be approved.
    (("GET", "/v1/playbooks/{id}/runs"), lambda s: (_ask(s, "SEC-1045"), _call(s, "GET", "/v1/playbooks/%s/runs" % _playbook(s)))[1]),
    (("GET", "/v1/playbook-runs/{id}"), lambda s: _call(s, "GET", "/v1/playbook-runs/" + _waiting_run(s))),
    (("PUT", "/v1/playbooks/settings"), _switch),
    (("DELETE", "/v1/playbooks/{id}"), _playbook_delete),
    (("GET", "/v1/entities/resolve"), lambda s: _call(s, "GET", "/v1/entities/resolve?q=203.0.113.66")),
    (("POST", "/v1/cases/{id}/pins"), lambda s: _pins(s)),
    (("GET", "/v1/usage/quote"), lambda s: _call(s, "GET", "/v1/usage/quote?gb_per_day=250&profile=lean&retention_days=30")),
    (("GET", "/v1/rules/{id}/versions/{n}"), lambda s: _call(
        s, "GET", "/v1/rules/%s/versions/1" % s.admin.must("GET", "/v1/rules?limit=1")["items"][0]["id"])),
]  # type: List[Tuple[Key, Callable[[Any], Answer]]]


# ---------------------------------------------------------------- the smaller routes

def _cases(session):
    # type: (Any) -> List[Dict[str, Any]]
    return session.admin.must("GET", "/v1/cases")["items"]


def _pins(session):
    # type: (Any) -> Answer
    """The first case gets one pin of every kind: an event, a query, a saved query, and
    a saved query that is deleted afterwards, which every reader then sees as hidden."""
    base = "/v1/cases/%s/pins" % _cases(session)[0]["id"]
    session.admin.must("POST", base, {"event_id": session.event_id(), "note": "The first call from the unfamiliar address."})
    saved = session.admin.must("GET", "/v1/saved-queries")["items"][0]
    session.admin.must("POST", base, {"saved_query_id": saved["id"], "note": "Run again after the keys are rotated."})
    gone = session.admin.must("POST", "/v1/saved-queries", {
        "name": "Scratch: calls from 203.0.113.66", "description": "", "query": "ecs.source.ip=203.0.113.66",
        "start": "-7d", "end": "now", "shared": False, "tags": []})
    session.admin.must("POST", base, {"saved_query_id": gone["id"]})
    session.admin.must("DELETE", "/v1/saved-queries/" + gone["id"])
    return _call(session, "POST", base, {"query": "ecs.source.ip=203.0.113.66 | stats count() as calls by eventName",
                                         "start": "-14d", "end": "now", "note": "What the address did, by call."})


def _listener(session):
    # type: (Any) -> Dict[str, Any]
    """A syslog listener on the receiver of a push connection. It is made switched off:
    the server opens a socket only for a listener that is enabled, and the capture
    opens no port."""
    if "listener" not in session.keep:
        answer = _listener_create(session)
        if answer[0] >= 300:
            raise RuntimeError("POST /v1/intake/listeners answered %d: %s" % (answer[0], json.dumps(answer[1])[:300]))
    return session.keep["listener"]


def _listener_create(session):
    # type: (Any) -> Answer
    pushed = session.admin.must("POST", "/v1/connections", {
        "name": "Firewall syslog", "method": "push", "source_type": "syslog:rfc5424", "index": "demo-network"})
    session.keep["listener_connection"] = pushed["id"]
    body = {"name": "Firewall syslog", "protocol": "udp", "port": 5514, "receiver_id": pushed["receiver"]["id"],
            "allow": ["198.51.100.0/24"], "enabled": False}
    status, found = session.admin.call("POST", "/v1/intake/listeners", body)
    if status < 300:
        session.keep["listener"] = found
    return status, found, json.dumps(body)


def _listener_put(session):
    # type: (Any) -> Answer
    """A second network may send to it. It stays switched off, so no socket is opened."""
    kept = _listener(session)
    body = {"name": kept["name"], "protocol": kept["protocol"], "port": kept["port"], "receiver_id": kept["receiver_id"],
            "allow": ["198.51.100.0/24", "203.0.113.0/24"], "enabled": False}
    return _call(session, "PUT", "/v1/intake/listeners/" + kept["id"], body)


def _rejects_clear(session):
    # type: (Any) -> Answer
    """The kept rejected records of the push connection are dropped (it has none: the
    answer says so). The body carries the connection's name, as a deletion does."""
    _listener(session)
    ident = session.keep["listener_connection"]
    name = session.admin.must("GET", "/v1/connections/" + ident)["name"]
    return _call(session, "DELETE", "/v1/connections/%s/rejects" % ident, {"name": name})


# ------------------------------------------------- two-step sign-in and the account

#: What stands in for values that are random on every run.
SETUP_KEY = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
RECOVERY = ["abcd-efgh-jkmn-pq%02d" % (number + 22) for number in range(10)]


def _totp(secret, now, step=30, digits=6):
    # type: (str, float, int, int) -> str
    """The code an authenticator app shows for `secret` at `now` (RFC 6238, SHA-1)."""
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", int(now // step)), hashlib.sha1).digest()
    at = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[at:at + 4])[0] & 0x7FFFFFFF) % (10 ** digits)).zfill(digits)


def _account(session):
    # type: (Any) -> Dict[str, Answer]
    """One walk through the account routes, every answer kept: the analyst turns
    two-step sign-in on, signs in with a recovery code, gets new codes and turns it off;
    then the workspace requires the step, the reader sets it up while signing in, and
    the administrator resets it and ends the reader's sessions."""
    if "account" in session.keep:
        return session.keep["account"]
    from mockgen import realapp
    demo = session.demo
    kept = {}  # type: Dict[str, Answer]

    def code(secret):
        # type: (str) -> str
        """The next code of the app. A code works once and only a later one works after
        it, so the fixed clock is moved on by one period first (it otherwise moves a
        second with every request)."""
        demo.clock.time += 30.0
        return _totp(secret, demo.clock())

    def ask(name, client, method, target, body=None, shown=None):
        # type: (str, Any, str, str, Any, Any) -> Any
        status, found = client.call(method, target, body)
        if status >= 300:
            raise RuntimeError("%s %s answered %d: %s" % (method, target, status, json.dumps(found)[:300]))
        sent = shown if shown is not None else body
        kept[name] = (status, found, "" if sent is None else json.dumps(sent))
        return found

    analyst = demo.client("analyst")
    setup = ask("enroll", analyst, "POST", "/v1/auth/mfa/enroll", {"password": realapp.PASSWORD}, {"password": "(the password)"})
    secret = setup["secret"]
    done = ask("enroll_confirm", analyst, "POST", "/v1/auth/mfa/enroll/confirm", {"code": code(secret)}, {"code": "123456"})
    # Signing in again now takes the second step: a recovery code stands in for the app.
    again = realapp.Client(demo)
    status, refused = again.call("POST", "/v1/auth/login", {"username": realapp.PEOPLE["analyst"][0], "password": realapp.PASSWORD})
    if status != 403 or not isinstance(refused.get("mfa"), dict):
        raise RuntimeError("Signing in with two-step sign-in on answered %d: %s" % (status, json.dumps(refused)[:300]))
    kept["login_refused"] = (status, refused, "")
    again.csrf = refused["mfa"]["csrf_token"]
    # What the page has to explain at this step: a code that is not right, and a step
    # that is over (here: a browser that never started one).
    kept["verify_wrong"] = again.call("POST", "/v1/auth/mfa/verify", {"code": "000000"}) + ("",)
    kept["verify_expired"] = realapp.Client(demo).call("POST", "/v1/auth/mfa/verify", {"code": "000000"}) + ("",)
    ask("verify", again, "POST", "/v1/auth/mfa/verify", {"code": done["recovery_codes"][0]}, {"code": RECOVERY[0]})
    ask("recovery_codes", analyst, "POST", "/v1/auth/mfa/recovery-codes", {"code": code(secret)}, {"code": "123456"})
    ask("revoke_others", analyst, "POST", "/v1/auth/sessions/revoke-others")
    ask("disable", analyst, "POST", "/v1/auth/mfa/disable", {"code": code(secret)}, {"code": "123456"})

    # The reader changes their password, then the workspace asks everyone for the step.
    reader = demo.client("reader")
    fresh = "a-Longer-passphrase-for-2027"
    ask("password", reader, "POST", "/v1/auth/password", {"current_password": realapp.PASSWORD, "new_password": fresh},
        {"current_password": "(the password)", "new_password": "(the new password)"})
    admin = session.admin
    before = admin.call("GET", "/v1/settings/auth")[1]
    value = dict(before.get("value") or {}) if isinstance(before, dict) else {}
    admin.must("PUT", "/v1/settings/auth", {"value": dict(value, require_mfa=True)})

    def sign_in(client, username, password):
        # type: (Any, str, str) -> Dict[str, Any]
        """A sign-in that stops at the second step: the refusal, with its token kept."""
        status, refused = client.call("POST", "/v1/auth/login", {"username": username, "password": password})
        if status != 403 or not isinstance(refused, dict) or not isinstance(refused.get("mfa"), dict):
            raise RuntimeError("Signing in where the step is required answered %d: %s" % (status, json.dumps(refused)[:300]))
        client.csrf = refused["mfa"]["csrf_token"]
        return refused

    # From here on every session without the step is over, the administrator's too: the
    # reader sets the step up while signing in (kept), and so does the administrator.
    late = realapp.Client(demo)
    kept["login_enroll"] = (403, sign_in(late, realapp.PEOPLE["reader"][0], fresh), "")
    first = ask("setup", late, "POST", "/v1/auth/mfa/setup")
    ask("setup_confirm", late, "POST", "/v1/auth/mfa/setup/confirm", {"code": code(first["secret"])}, {"code": "123456"})
    sign_in(admin, realapp.PEOPLE["admin"][0], realapp.PASSWORD)
    own = admin.must("POST", "/v1/auth/mfa/setup")["secret"]
    admin.must("POST", "/v1/auth/mfa/setup/confirm", {"code": code(own)})
    admin.must("PUT", "/v1/settings/auth", {"value": dict(value, require_mfa=False)})
    who = [user for user in admin.must("GET", "/v1/users")["items"] if user.get("username") == realapp.PEOPLE["reader"][0]][0]
    ask("end_sessions", admin, "DELETE", "/v1/users/%s/sessions" % who["id"])
    ask("reset", admin, "POST", "/v1/users/%s/mfa/reset" % who["id"], {"reason": "Lost phone; identity checked by the help desk."})
    # The administrator is left as they were found: without the step.
    admin.must("POST", "/v1/auth/mfa/disable", {"code": code(own)})
    session.keep["account"] = kept
    return kept


def _setup_key(body):
    # type: (Any) -> Any
    """The key and the codes are random on every run: fixed stand-ins, in the same form."""
    if not isinstance(body, dict):
        return body
    if isinstance(body.get("secret"), str):
        if isinstance(body.get("otpauth_uri"), str):
            body["otpauth_uri"] = body["otpauth_uri"].replace(body["secret"], SETUP_KEY)
        body["secret"] = SETUP_KEY
    if isinstance(body.get("recovery_codes"), list):
        body["recovery_codes"] = RECOVERY[:len(body["recovery_codes"])]
    return body


def _shown_once(body):
    # type: (Any) -> Any
    """A new API key is random on every run: a fixed stand-in, in the same form."""
    if isinstance(body, dict) and isinstance(body.get("key"), str):
        body["key"] = NEW_KEY
        body["prefix"] = NEW_KEY[:8]
    return body


TIDY = {
    ("POST", "/v1/service-accounts/{id}/keys"): _shown_once,
    ("POST", "/v1/auth/mfa/enroll"): _setup_key,
    ("POST", "/v1/auth/mfa/enroll/confirm"): _setup_key,
    ("POST", "/v1/auth/mfa/setup"): _setup_key,
    ("POST", "/v1/auth/mfa/setup/confirm"): _setup_key,
    ("POST", "/v1/auth/mfa/recovery-codes"): _setup_key,
}  # type: Dict[Key, Callable[[Any], Any]]


def _suggestions(session):
    # type: (Any) -> Answer
    """The first case that has a suggestion in the last 30 days."""
    answer = (404, None, "")  # type: Answer
    for case in _cases(session):
        sent = "window=30d"
        status, found = session.admin.call("GET", "/v1/cases/%s/suggestions?%s" % (case["id"], sent))
        answer = (status, found, sent)
        if status == 200 and found.get("items"):
            break
    return answer


def _merge(session):
    # type: (Any) -> Answer
    made = [session.admin.must("POST", "/v1/cases", {"title": title, "severity": "medium"})
            for title in ("Sign-ins from an unfamiliar address", "Sign-ins from an unfamiliar address (second report)")]
    return _call(session, "POST", "/v1/cases/%s/merge" % made[0]["id"], {"source": made[1]["id"]})


def _lookup(session):
    # type: (Any) -> str
    if "lookup" not in session.keep:
        session.admin.must("POST", "/v1/lookup-tables", LOOKUP)
        session.keep["lookup"] = LOOKUP["name"]
    return session.keep["lookup"]


def _import_dashboard(session):
    # type: (Any) -> Answer
    listed = session.admin.must("GET", "/v1/dashboards")["items"]
    exported = session.admin.must("GET", "/v1/dashboards/%s/export" % listed[0]["id"])
    return _call(session, "POST", "/v1/dashboards/import", exported)


def _installed_pack(session):
    # type: (Any) -> str
    for pack in session.admin.must("GET", "/v1/rule-packs")["items"]:
        if pack.get("status") == "installed" and (pack.get("rule_count") or 0) <= 40:
            return pack["id"]
    raise RuntimeError("The demo data has no small installed rule pack.")


def _pack_install(session):
    # type: (Any) -> Answer
    """The smallest pack the demo has not installed, installed into staging."""
    packs = [pack for pack in session.admin.must("GET", "/v1/rule-packs")["items"] if pack.get("status") == "available"]
    if not packs:
        raise RuntimeError("The demo data has installed every rule pack.")
    pack = sorted(packs, key=lambda entry: (entry.get("rule_count") or 0, entry["id"]))[0]
    return _call(session, "POST", "/v1/rule-packs/%s/install" % pack["id"], {"status": "staging"})


def _storage_account(session):
    # type: (Any) -> Dict[str, Any]
    return session.admin.must("GET", "/v1/storage-accounts")["items"][0]


def _session_delete(session):
    # type: (Any) -> Answer
    """A reader signs in; the administrator ends that session."""
    session.demo.client("reader")
    other = [item for item in session.admin.must("GET", "/v1/sessions")["items"] if not item.get("current")]
    reader = [item for item in other if item.get("user") == "demo-reader"]
    return _call(session, "DELETE", "/v1/sessions/" + (reader or other)[0]["id"])


def _user_delete(session):
    # type: (Any) -> Answer
    made = session.admin.must("POST", "/v1/users", {"username": "leaver@example.com", "email": "leaver@example.com",
                                                    "name": "Lee Leaver", "roles": ["reader"]})
    return _call(session, "DELETE", "/v1/users/" + made["id"])


def _setting_delete(session):
    # type: (Any) -> Answer
    session.admin.must("PUT", "/v1/settings/pricing", {"value": {"currency": "USD", "rates": []}})
    return _call(session, "DELETE", "/v1/settings/pricing")


# ------------------------------------------------------------- the settings pages

SERVICE_ACCOUNT = {"name": "ci-deploy", "description": "Sends deploy events from the build system.", "roles": ["ingest"]}
NEW_KEY = "tgk_0123456789abcdef0123456789abcdef"
HOLD = {"reason": "Kept for the review of case 2026-014.", "reference": "CASE-2026-014"}


def _service_account(session):
    # type: (Any) -> Dict[str, Any]
    if "service_account" not in session.keep:
        session.keep["service_account"] = session.admin.must("POST", "/v1/service-accounts", SERVICE_ACCOUNT)
    return session.keep["service_account"]


def _service_account_create(session):
    # type: (Any) -> Answer
    status, found = session.admin.call("POST", "/v1/service-accounts", SERVICE_ACCOUNT)
    if status < 300:
        session.keep["service_account"] = found
    return status, found, json.dumps(SERVICE_ACCOUNT)


def _service_account_put(session):
    # type: (Any) -> Answer
    account = _service_account(session)
    body = {"roles": account["roles"], "description": "Sends deploy events.", "version": account.get("version")}
    answer = _call(session, "PUT", "/v1/service-accounts/" + account["id"], body)
    if answer[0] < 300:
        session.keep["service_account"] = answer[1]
    return answer


def _service_key(session):
    # type: (Any) -> Dict[str, Any]
    if "service_key" not in session.keep:
        session.keep["service_key"] = session.admin.must(
            "POST", "/v1/service-accounts/%s/keys" % _service_account(session)["id"], {"name": "build server", "expires_in_days": 90})
    return session.keep["service_key"]


def _service_key_create(session):
    # type: (Any) -> Answer
    body = {"name": "build server", "expires_in_days": 90}
    status, found = session.admin.call("POST", "/v1/service-accounts/%s/keys" % _service_account(session)["id"], body)
    if status < 300:
        session.keep["service_key"] = found
    return status, found, json.dumps(body)


def _hold_index(session):
    # type: (Any) -> str
    """An ordinary index with events: the first one the list names."""
    for index in session.admin.must("GET", "/v1/indexes")["items"]:
        if not index.get("builtin") and index.get("events"):
            return index["name"]
    raise RuntimeError("The demo data has no ordinary index with events.")


def _hold_release(session):
    # type: (Any) -> Answer
    name = _hold_index(session)
    if not session.admin.must("GET", "/v1/indexes/" + name)["legal_hold"]["on"]:
        session.admin.must("POST", "/v1/indexes/%s/legal-hold" % name, HOLD)
    return _call(session, "DELETE", "/v1/indexes/%s/legal-hold" % name, {"reason": "The review is closed."})


# ------------------------------------------------------- tuning a rule, and a revert

WINDOW = {"duration": "4h", "reason": "The identity provider is being moved."}


def _tuned_rule(session):
    # type: (Any) -> str
    """A first-seen rule of the demo: the one that is overridden, muted and reverted."""
    if "tuned_rule" not in session.keep:
        found = session.admin.must("GET", "/v1/rules?type=new_value&limit=1")["items"]
        if not found:
            raise RuntimeError("The demo data has no first-seen rule.")
        session.keep["tuned_rule"] = found[0]["id"]
    return session.keep["tuned_rule"]


def _window(session):
    # type: (Any) -> Dict[str, Any]
    if "window" not in session.keep:
        session.keep["window"] = session.admin.must("POST", "/v1/rules/%s/maintenance-windows" % _tuned_rule(session), WINDOW)
    return session.keep["window"]


def _window_create(session):
    # type: (Any) -> Answer
    status, found = session.admin.call("POST", "/v1/rules/%s/maintenance-windows" % _tuned_rule(session), WINDOW)
    if status < 300:
        session.keep["window"] = found
    return status, found, json.dumps(WINDOW)


def _revert(session):
    # type: (Any) -> Answer
    """The rule gets a second version (a shorter learning period) and is reverted to its first."""
    rule_id = _tuned_rule(session)
    rule = session.admin.must("GET", "/v1/rules/" + rule_id)
    session.admin.must("PUT", "/v1/rules/" + rule_id, {"yaml": rule["yaml"].replace("learning: 7d", "learning: 3d")})
    return _call(session, "POST", "/v1/rules/%s/revert" % rule_id, {"version": 1})


FEED_URL = "https://feeds.example.com/blocklist.txt"
FEED = {"name": "blocklist", "title": "Example blocklist", "type": "plain", "url": FEED_URL, "interval_seconds": 3600}
FEED_LINES = b"198.51.100.7\n198.51.100.23\n203.0.113.9\nbad.example.com\n"


def _feed_web(session):
    # type: (Any) -> None
    """Stand in for the feed's own server: a capture run opens no connection, so the
    list at FEED_URL is answered here and every other address is not found."""
    if session.keep.get("feed_web"):
        return
    from trailgrep.enrich import threatintel

    def web(request):
        # type: (Any) -> Any
        if request.url == FEED_URL:
            return threatintel.Response(200, FEED_LINES)
        return threatintel.Response(404)

    session.demo.app.service("connections").clients.feed_transport = web
    session.keep["feed_web"] = True


def _threat_feed_create(session):
    # type: (Any) -> Answer
    _feed_web(session)
    answer = _call(session, "POST", "/v1/threat-feeds", FEED)
    session.keep["threat_feed"] = answer[1]
    return answer


def _threat_feed(session):
    # type: (Any) -> Dict[str, Any]
    """A threat feed of the workspace's own: a plain list of addresses and names."""
    if "threat_feed" not in session.keep:
        _threat_feed_create(session)
    return session.keep["threat_feed"]


def _threat_feed_test(session):
    # type: (Any) -> Answer
    """The definition is fetched and read before it is saved; nothing is written."""
    _feed_web(session)
    return _call(session, "POST", "/v1/threat-feeds/test", FEED)


def _backfill_estimate(session):
    # type: (Any) -> Answer
    rule = session.admin.must("GET", "/v1/index-rules")["items"][0]
    return _call(session, "POST", "/v1/backfills/estimate", {"index_rule_id": rule["id"], "start": "-7d", "end": "now"})


LAST = [
    # A check of past data searches from several threads at once, so the order of what it
    # leaves in the audit log and the query history differs from run to run: it comes
    # after every list has been read.
    (("POST", "/v1/rules/backtest"), _backtest_start),
    (("GET", "/v1/rules/backtest"), lambda s: (_backtest(s), _call(s, "GET", "/v1/rules/backtest"))[1]),
    (("GET", "/v1/rules/backtest/{id}"), lambda s: _call(s, "GET", "/v1/rules/backtest/" + _backtest(s)["found"]["id"])),
    (("DELETE", "/v1/rules/backtest/{id}"), lambda s: _call(s, "DELETE", "/v1/rules/backtest/" + _backtest(s)["found"]["id"])),
    (("GET", "/v1/cases/{id}/suggestions"), _suggestions),
    (("POST", "/v1/cases/{id}/merge"), _merge),
    (("PATCH", "/v1/lookup-tables/{name}"),
     lambda s: _call(s, "PATCH", "/v1/lookup-tables/" + _lookup(s), {"description": "Accounts watched more closely."})),
    (("POST", "/v1/lookup-tables/{name}/rows"),
     lambda s: _call(s, "POST", "/v1/lookup-tables/%s/rows" % _lookup(s), {"rows": [{"user": "noah.kim@example.com", "team": "finance"}]})),
    (("PATCH", "/v1/dashboards/{id}"),
     lambda s: _call(s, "PATCH", "/v1/dashboards/" + s.admin.must("GET", "/v1/dashboards")["items"][0]["id"], {"tags": ["aws", "weekly"]})),
    (("POST", "/v1/dashboards/import"), _import_dashboard),
    # The analyst takes over a dashboard and a saved query the administrator can see.
    (("POST", "/v1/dashboards/{id}/take-ownership"),
     lambda s: _call(s, "POST", "/v1/dashboards/%s/take-ownership" % s.admin.must("GET", "/v1/dashboards")["items"][0]["id"], client=_analyst(s))),
    (("POST", "/v1/saved-queries/{id}/take-ownership"),
     lambda s: _call(s, "POST", "/v1/saved-queries/%s/take-ownership" % s.admin.must("GET", "/v1/saved-queries")["items"][0]["id"])),
    (("POST", "/v1/rule-packs/{id}/status"),
     lambda s: _call(s, "POST", "/v1/rule-packs/%s/status" % _installed_pack(s), {"status": "staging"})),
    (("POST", "/v1/rule-packs/{id}/install"), _pack_install),
    (("POST", "/v1/storage-accounts/{id}/test"), lambda s: _call(s, "POST", "/v1/storage-accounts/%s/test" % _storage_account(s)["id"], {})),
    (("PUT", "/v1/storage-accounts/{id}"),
     lambda s: (lambda account: _call(s, "PUT", "/v1/storage-accounts/" + account["id"], account))(_storage_account(s))),
    (("POST", "/v1/backfills/estimate"), _backfill_estimate),
    # A monthly ingest budget; set after GET /v1/usage/budget was read without one.
    (("PUT", "/v1/usage/budget"),
     lambda s: _call(s, "PUT", "/v1/usage/budget", {"monthly_gb": 500, "warn_at": [0.8, 1.0], "on_exceed": "notify"})),
    # A syslog listener (`_listener`); made here, after the connections were read.
    (("POST", "/v1/intake/listeners"), _listener_create),
    (("GET", "/v1/intake/listeners"), lambda s: (_listener(s), _call(s, "GET", "/v1/intake/listeners"))[1]),
    (("GET", "/v1/intake/listeners/{id}"), lambda s: _call(s, "GET", "/v1/intake/listeners/" + _listener(s)["id"])),
    (("PUT", "/v1/intake/listeners/{id}"), _listener_put),
    (("DELETE", "/v1/connections/{id}/rejects"), _rejects_clear),
    (("DELETE", "/v1/intake/listeners/{id}"), lambda s: _call(s, "DELETE", "/v1/intake/listeners/" + _listener(s)["id"])),
    # The settings pages. A preview of a deletion deletes nothing; the hold is placed and
    # released; the service account gets a key, loses it and is deleted.
    (("POST", "/v1/indexes/{name}/deletions"), lambda s: _call(s, "POST", "/v1/indexes/%s/deletions" % _hold_index(s), {
        "query": "eventName=GetCallerIdentity", "start": "-7d", "end": "now", "dry_run": True})),
    (("POST", "/v1/indexes/{name}/legal-hold"), lambda s: _call(s, "POST", "/v1/indexes/%s/legal-hold" % _hold_index(s), HOLD)),
    (("DELETE", "/v1/indexes/{name}/legal-hold"), _hold_release),
    (("POST", "/v1/service-accounts"), _service_account_create),
    (("PUT", "/v1/service-accounts/{id}"), _service_account_put),
    (("POST", "/v1/service-accounts/{id}/keys"), _service_key_create),
    (("DELETE", "/v1/service-accounts/{id}/keys/{key_id}"),
     lambda s: _call(s, "DELETE", "/v1/service-accounts/%s/keys/%s" % (_service_account(s)["id"], _service_key(s)["id"]))),
    (("DELETE", "/v1/service-accounts/{id}"), lambda s: _call(s, "DELETE", "/v1/service-accounts/" + _service_account(s)["id"])),
    # A threat feed (`_threat_feed`): none is on in the demo, so one is tried, added,
    # fetched from a stand-in for its server, read, slowed down and removed.
    (("POST", "/v1/threat-feeds/test"), _threat_feed_test),
    (("POST", "/v1/threat-feeds"), _threat_feed_create),
    (("POST", "/v1/threat-feeds/{id}/refresh"), lambda s: _call(s, "POST", "/v1/threat-feeds/%s/refresh" % _threat_feed(s)["id"], {})),
    (("GET", "/v1/threat-feeds/{id}"), lambda s: _call(s, "GET", "/v1/threat-feeds/" + _threat_feed(s)["id"])),
    (("GET", "/v1/threat-feeds"), lambda s: (_threat_feed(s), _call(s, "GET", "/v1/threat-feeds"))[1]),
    (("PUT", "/v1/threat-feeds/{id}"), lambda s: _call(s, "PUT", "/v1/threat-feeds/" + _threat_feed(s)["id"], {"interval_seconds": 7200})),
    (("DELETE", "/v1/threat-feeds/{id}"), lambda s: _call(s, "DELETE", "/v1/threat-feeds/" + _threat_feed(s)["id"])),
    # A rule is tuned without being edited, then reverted to its first version.
    (("PUT", "/v1/rules/{id}/overrides"),
     lambda s: _call(s, "PUT", "/v1/rules/%s/overrides" % _tuned_rule(s), {"severity": "high", "dedup": "2h"})),
    (("POST", "/v1/rules/{id}/maintenance-windows"), _window_create),
    (("DELETE", "/v1/rules/{id}/maintenance-windows/{wid}"),
     lambda s: _call(s, "DELETE", "/v1/rules/%s/maintenance-windows/%s" % (_tuned_rule(s), _window(s)["id"]))),
    (("POST", "/v1/rules/{id}/revert"), _revert),
    # The response targets: the whole object is replaced; critical alerts get ten minutes.
    (("PUT", "/v1/alerts/sla"), lambda s: _call(s, "PUT", "/v1/alerts/sla", {"value": {"critical": {"acknowledge": "10m", "resolve": "4h"}}})),
    # Nothing is under an earlier key in the demo, so this rewrites nothing.
    (("POST", "/v1/admin/secrets/rotate"), lambda s: _call(s, "POST", "/v1/admin/secrets/rotate", {})),
    (("DELETE", "/v1/sessions/{id}"), _session_delete),
    # The account routes, one walk (`_account`): they change who can sign in and how.
    (("POST", "/v1/auth/mfa/enroll"), lambda s: _account(s)["enroll"]),
    (("POST", "/v1/auth/mfa/enroll/confirm"), lambda s: _account(s)["enroll_confirm"]),
    (("POST", "/v1/auth/mfa/verify"), lambda s: _account(s)["verify"]),
    (("POST", "/v1/auth/mfa/recovery-codes"), lambda s: _account(s)["recovery_codes"]),
    (("POST", "/v1/auth/sessions/revoke-others"), lambda s: _account(s)["revoke_others"]),
    (("POST", "/v1/auth/mfa/disable"), lambda s: _account(s)["disable"]),
    (("POST", "/v1/auth/password"), lambda s: _account(s)["password"]),
    (("POST", "/v1/auth/mfa/setup"), lambda s: _account(s)["setup"]),
    (("POST", "/v1/auth/mfa/setup/confirm"), lambda s: _account(s)["setup_confirm"]),
    (("POST", "/v1/users/{id}/mfa/reset"), lambda s: _account(s)["reset"]),
    (("DELETE", "/v1/users/{id}/sessions"), lambda s: _account(s)["end_sessions"]),
    (("DELETE", "/v1/users/{id}"), _user_delete),
    (("DELETE", "/v1/settings/{name}"), _setting_delete),
    # The very last write: it takes away the data every other answer was read from.
    (("DELETE", "/v1/demo"), lambda s: _call(s, "DELETE", "/v1/demo")),
]  # type: List[Tuple[Key, Callable[[Any], Answer]]]

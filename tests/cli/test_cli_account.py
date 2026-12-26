"""`trailgrep auth ...`, `trailgrep usage quote`, and the header that tells the server a request
comes from the command line."""

import json

from cli_testlib import API_URL, Cli, Scripted, Terminal, denied_cli, one_error, refused, session

from trailgrep.auth import totp

PASSWORD = "walnut tram Signal 88 orchard"
NEW_PASSWORD = "maple Ferry 71 lantern quiet"


def with_user(tmp_path, **parts):
    cli = Cli(tmp_path, **parts)
    cli.ok("users", "create", "dana", "--role", "admin", "--password-stdin",
           stdin=PASSWORD + "\n")
    return cli


def signed_in(cli, password=PASSWORD):
    """A session of dana on the same data directory, kept open: `(client, app)`."""
    from trailgrep.sdk import Client, LocalTransport
    from trailgrep.server.config import load_config
    config = load_config(cli.env, None, {"data_dir": cli.data_dir, "scheduler": False})
    app = cli.app_factory(config, cli.env, lambda message: None)
    client = Client(transport=LocalTransport(app, authenticate=True), api_key="", env={})
    client.login("dana", password)
    return client, app


def enrolled(cli):
    """Turn two-step sign-in on for dana and return the authenticator's secret."""
    client, app = signed_in(cli)
    secret = client.auth.mfa_enroll(PASSWORD)["secret"]
    client.auth.mfa_enroll_confirm(code(cli, secret))
    client.logout()
    app.close()
    cli.clock.now += 90          # a code works once: move on to codes not used yet
    return secret


def code(cli, secret, ahead=0):
    return totp.code_at(secret, totp.step_at(cli.clock.now) + ahead)


def audit(cli):
    with session(cli) as client:
        return client.audit.list(limit=50)["items"]


# ---------------------------------------------------------------------- the client header


def test_every_request_to_a_server_says_it_comes_from_the_command_line(tmp_path):
    transport = Scripted((200, {"items": [], "next": None}))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    cli.ok("index", "list", "--api-url", API_URL, "--api-key", "tgk_test", data_dir=False)
    cli.ok("rules", "list", "--api-url", API_URL, "--api-key", "tgk_test", data_dir=False)
    assert len(transport.calls) == 2
    for call in transport.calls:
        sent = {name.lower(): value for name, value in call["headers"].items()}
        assert sent["x-trailgrep-client"] == "cli"
        assert sent["authorization"] == "Bearer tgk_test"


def test_the_audit_log_names_the_command_line_as_the_source(tmp_path):
    cli = Cli(tmp_path)
    cli.ok("index", "create", "from-the-cli")
    made = [item for item in audit(cli) if item["action"] == "index.create"
            and item["target"] == "from-the-cli"]
    assert [item["source"] for item in made] == ["cli"]


# -------------------------------------------------------------------------------- usage


def test_usage_quote_prints_the_numbers_of_the_api(tmp_path):
    cli = Cli(tmp_path)
    with session(cli) as client:
        plain = client.usage.quote("250")
        chosen = client.usage.quote("250", profile="full", retention_days=90,
                                    hosted_index=True)
    assert cli.ok("usage", "quote", "--gb-per-day", "250", "--json").json() == plain
    assert cli.ok("usage", "quote", "--gb-per-day", "250", "--profile", "full",
                  "--retention-days", "90", "--hosted-index", "--json").json() == chosen
    assert chosen["month"]["amount"] != plain["month"]["amount"]

    shown = cli.ok("usage", "quote", "--gb-per-day", "250", "--profile", "full",
                   "--retention-days", "90", "--hosted-index")
    lines = dict(line.split(None, 1) for line in
                 shown.out.replace("month amount", "month_amount")
                 .replace("year amount", "year_amount").splitlines() if " " in line)
    assert lines["month_amount"].strip() == "%s %s" % (
        format(chosen["month"]["amount"], ",.2f"), chosen["currency"])
    assert lines["year_amount"].strip() == "%s %s" % (
        format(chosen["year"]["amount"], ",.2f"), chosen["currency"])
    assert lines["profile"].strip() == "full" and lines["retention"].strip() == "90 days"
    assert "ingest                 250.00 GB a day" in shown.out
    assert "index kept by          the hosted service" in shown.out
    # The base fee is a line of its own, so the amount can be checked by hand: the
    # list price is 20 USD a month plus 0.115 USD per GB kept 90 days by the service.
    assert "base fee a month       20.00 USD" in shown.out
    assert "rate per GB            0.115 USD" in shown.out
    assert "month base fee         20.00 USD" in shown.out
    assert "year base fee          240.00 USD" in shown.out
    assert "month usage            %s USD" % format(chosen["month"]["usage_amount"],
                                                    ",.2f") in shown.out
    assert chosen["month"]["amount"] == round(chosen["month"]["usage_amount"] + 20, 2)
    # The list price has no free allowance, so no line is printed for one.
    assert "free each month" not in shown.out
    # What the figures assume goes to standard error, so the table stays clean.
    assert [line for line in shown.err.splitlines() if line.startswith("note: ")]


def test_usage_quote_takes_every_profile_at_the_one_list_rate(tmp_path):
    cli = Cli(tmp_path)
    slim = cli.ok("usage", "quote", "--gb-per-day", "250", "--profile", "slim", "--json").json()
    assert slim["profile"] == "slim" and slim["rate_per_gb"] == 0.1
    assert (slim["month"]["amount"], slim["year"]["amount"]) == (780.42, 9365.04)
    for profile in ("full", "lean", "compact"):
        other = cli.ok("usage", "quote", "--gb-per-day", "250", "--profile", profile,
                       "--json").json()
        assert dict(slim, profile=profile) == other
    shown = cli.ok("usage", "quote", "--gb-per-day", "250", "--profile", "slim").out
    assert [line.split() for line in shown.splitlines() if line.startswith("profile")] == [
        ["profile", "slim"]]


def test_usage_quote_sends_only_what_was_given(tmp_path):
    transport = Scripted((200, {"gb_per_day": 5.0, "month": {}, "year": {}}))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    cli.ok("usage", "quote", "--gb-per-day", "5", "--api-url", API_URL, "--api-key", "tgk_x",
           data_dir=False)
    assert transport.calls[0]["path"] == "/v1/usage/quote"
    assert transport.calls[0]["query"] == {"gb_per_day": "5"}


def test_usage_quote_refuses_a_bad_number_and_reports_a_server_refusal(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("usage", "quote", "--gb-per-day", "lots"), 2, "--gb-per-day", "250")
    one_error(cli.run("usage", "quote", "--gb-per-day", "-3"), 2, "--gb-per-day")
    one_error(cli.run("usage", "quote", "--gb-per-day", "5", "--retention-days", "0"), 2,
              "--retention-days must be 1 or more")
    one_error(cli.run("usage", "quote"), 2, "the following arguments are required: "
                                             "--gb-per-day")
    one_error(cli.run("usage", "quote", "--gb-per-day", "5", "--profile", "tiny"), 2,
              "invalid choice: 'tiny'")
    refused(denied_cli(tmp_path / "denied"), "usage", "quote", "--gb-per-day", "5")


# ----------------------------------------------------------------- password and sessions


def test_auth_password_changes_the_password_of_the_user_who_signs_in(tmp_path):
    cli = with_user(tmp_path)
    done = cli.ok("auth", "password", "--username", "dana",
                  stdin=PASSWORD + "\n" + NEW_PASSWORD + "\n")
    assert done.out == "Changed the password of dana. 0 other sessions ended.\n"
    assert PASSWORD not in done.out + done.err and NEW_PASSWORD not in done.out + done.err
    # The old password no longer signs in and the new one does.
    old = cli.run("auth", "sessions", "--username", "dana", "--revoke-others",
                  stdin=PASSWORD + "\n")
    one_error(old, 1, "invalid user name or password")
    cli.ok("auth", "sessions", "--username", "dana", "--revoke-others",
           stdin=NEW_PASSWORD + "\n")
    actions = [item["action"] for item in audit(cli) if item["source"] == "cli"]
    assert "auth.login" in actions
    # The command signs out when it is done: nothing is left signed in.
    assert "dana has no session" in cli.ok("auth", "sessions", "--user", "dana").out


def test_auth_password_fails_for_a_wrong_or_weak_password(tmp_path):
    cli = with_user(tmp_path)
    wrong = cli.run("auth", "password", "--username", "dana",
                    stdin="not the password 4711\n" + NEW_PASSWORD + "\n")
    one_error(wrong, 1, "invalid user name or password")
    assert wrong.out == ""
    weak = cli.run("auth", "password", "--username", "dana", stdin=PASSWORD + "\nshort\n")
    one_error(weak, 1, "at least 12 characters")
    one_error(cli.run("auth", "password", "--username", "dana", stdin=PASSWORD + "\n"), 2,
              "New password was not given")
    one_error(cli.run("auth", "password", "--username", "dana", stdin=""), 2,
              "Password for dana was not given")
    one_error(cli.run("auth", "password"), 2, "the following arguments are required: "
                                               "--username")
    # Nothing changed: the first password still signs in.
    cli.ok("auth", "mfa", "status", "--username", "dana", stdin=PASSWORD + "\n")


def test_auth_password_asks_on_a_terminal_without_reading_standard_input(tmp_path):
    asked = []

    def typed(prompt, stream):
        asked.append(prompt)
        return PASSWORD if prompt.startswith("Password for") else NEW_PASSWORD

    cli = with_user(tmp_path, getpass=typed)
    cli.ok("auth", "password", "--username", "dana", stdin=Terminal(""))
    assert asked == ["Password for dana: ", "New password: "]
    cli.ok("auth", "mfa", "status", "--username", "dana", stdin=NEW_PASSWORD + "\n")


def test_auth_sessions_lists_and_ends_the_sessions_of_a_user(tmp_path):
    cli = with_user(tmp_path)
    assert cli.ok("auth", "sessions", "--user", "dana").out == \
        "dana has no session: nobody is signed in as them.\n"
    client, app = signed_in(cli)
    try:
        shown = cli.ok("auth", "sessions", "--user", "dana")
        assert shown.out.splitlines()[0].split()[:2] == ["ID", "STARTED"]
        assert len(shown.out.splitlines()) == 2
        assert shown.out.splitlines()[1].split()[1] == "2026-12-24T10:00:00Z"   # when it began
        listed = cli.ok("auth", "sessions", "--user", "dana", "--json").json()
        assert len(listed["items"]) == 1 and listed["mfa"]["enabled"] is False
        assert "pls_" not in json.dumps(listed)             # never the token itself
        # Signing in from the command line and ending "the others" ends that session.
        ended = cli.ok("auth", "sessions", "--username", "dana", "--revoke-others",
                       stdin=PASSWORD + "\n")
        assert ended.out == "Ended 1 other session of dana.\n"
        assert cli.ok("auth", "sessions", "--user", "dana", "--json").json()["items"] == []
    finally:
        app.close()
    client, app = signed_in(cli)
    try:
        assert cli.ok("auth", "sessions", "--user", "dana", "--revoke").out == \
            "Ended 1 session of dana.\n"
        assert cli.ok("auth", "sessions", "--user", "dana", "--json").json()["items"] == []
    finally:
        app.close()


def test_auth_sessions_says_what_is_missing_and_fails_for_an_unknown_user(tmp_path):
    cli = with_user(tmp_path)
    one_error(cli.run("auth", "sessions"), 2, "--user NAME", "--username NAME")
    one_error(cli.run("auth", "sessions", "--username", "dana"), 2, "--revoke-others")
    one_error(cli.run("auth", "sessions", "--username", "dana", "--revoke"), 2,
              "--revoke ends every session of a user and goes with --user")
    one_error(cli.run("auth", "sessions", "--user", "dana", "--revoke-others"), 2,
              "--revoke-others ends your own other sessions")
    one_error(cli.run("auth", "sessions", "--user", "dana", "--username", "dana"), 2,
              "not both")
    missing = cli.run("auth", "sessions", "--user", "nobody")
    one_error(missing, 1, "No user has the username or id nobody")
    assert missing.out == ""
    refused(denied_cli(tmp_path / "denied"), "auth", "sessions", "--user", "dana")


# ----------------------------------------------------------------------- two-step sign-in


def test_auth_mfa_status_shows_a_user_to_an_administrator_and_to_themselves(tmp_path):
    cli = with_user(tmp_path)
    before = cli.ok("auth", "mfa", "status", "--user", "dana")
    assert "user                       dana\n" in before.out
    assert "two-step sign-in           off\n" in before.out
    secret = enrolled(cli)
    after = cli.ok("auth", "mfa", "status", "--user", "dana", "--json").json()
    assert after["enabled"] is True and after["method"] == "totp"
    assert after["recovery_codes_left"] == 10 and after["username"] == "dana"
    assert secret not in json.dumps(after)

    # The user's own view needs the password and, now, a code from the authenticator.
    own = cli.ok("auth", "mfa", "status", "--username", "dana",
                 stdin=PASSWORD + "\n" + code(cli, secret) + "\n")
    assert "two-step sign-in           on\n" in own.out
    assert "this sign-in passed it     yes\n" in own.out
    assert "recovery codes left        10\n" in own.out


def test_auth_mfa_status_fails_without_a_code_or_a_name(tmp_path):
    cli = with_user(tmp_path)
    secret = enrolled(cli)
    one_error(cli.run("auth", "mfa", "status", "--username", "dana", stdin=PASSWORD + "\n"), 2,
              "Code from the authenticator app was not given")
    wrong = "000000" if code(cli, secret) != "000000" else "111111"
    bad = cli.run("auth", "mfa", "status", "--username", "dana",
                  stdin=PASSWORD + "\n" + wrong + "\n")
    assert bad.code == 1 and len(bad.error_lines) == 1 and bad.out == ""
    one_error(cli.run("auth", "mfa", "status"), 2, "Say whose", "--user NAME")
    one_error(cli.run("auth", "mfa", "status", "--user", "nobody"), 1,
              "No user has the username or id nobody")
    one_error(cli.run("auth", "mfa", "status", "--user", "dana", "--username", "dana"), 2,
              "not both")


def test_auth_mfa_status_with_an_api_key_asks_the_server_who_the_key_is(tmp_path):
    transport = Scripted((200, {"enabled": False, "pending": False, "method": None,
                                "required": True, "recovery_codes_left": 0,
                                "exempt": True}))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    shown = cli.ok("auth", "mfa", "status", "--api-url", API_URL, "--api-key", "tgk_test",
                   data_dir=False)
    assert [(call["method"], call["path"]) for call in transport.calls] == \
        [("GET", "/v1/auth/mfa")]
    assert "required by the workspace  yes\n" in shown.out
    assert "exempt                     yes: no password sign-in to protect\n" in shown.out
    refused(denied_cli(tmp_path / "denied"), "auth", "mfa", "status")


def test_auth_mfa_recovery_codes_prints_ten_new_codes(tmp_path):
    cli = with_user(tmp_path)
    secret = enrolled(cli)
    made = cli.ok("auth", "mfa", "recovery-codes", "--username", "dana",
                  stdin="\n".join([PASSWORD, code(cli, secret), code(cli, secret, 1)]) + "\n")
    codes = made.out.split()
    assert len(codes) == len(set(codes)) == 10
    assert "Store these 10 codes now" in made.err
    cli.clock.now += 90
    listed = cli.ok("auth", "mfa", "recovery-codes", "--username", "dana", "--json",
                    stdin="\n".join([PASSWORD, code(cli, secret), code(cli, secret, 1)]) + "\n")
    again = listed.json()["recovery_codes"]
    assert len(again) == 10 and not set(again) & set(codes)
    # A recovery code signs in once, in place of the authenticator.
    cli.ok("auth", "mfa", "status", "--username", "dana", stdin=PASSWORD + "\n" + again[0] + "\n")
    used = cli.run("auth", "mfa", "status", "--username", "dana",
                   stdin=PASSWORD + "\n" + again[0] + "\n")
    assert used.code == 1 and len(used.error_lines) == 1
    assert cli.ok("auth", "mfa", "status", "--user", "dana", "--json").json()[
        "recovery_codes_left"] == 9


def test_auth_mfa_recovery_codes_fails_when_the_code_was_used_or_two_step_is_off(tmp_path):
    cli = with_user(tmp_path)
    off = cli.run("auth", "mfa", "recovery-codes", "--username", "dana",
                  stdin=PASSWORD + "\n123456\n")
    one_error(off, 1, "two-step sign-in is not on")
    assert off.out == ""
    secret = enrolled(cli)
    same = code(cli, secret)
    reused = cli.run("auth", "mfa", "recovery-codes", "--username", "dana",
                     stdin="\n".join([PASSWORD, same, same]) + "\n")
    one_error(reused, 1, "already used")
    assert reused.out == ""
    one_error(cli.run("auth", "mfa", "recovery-codes"), 2,
              "the following arguments are required: --username")


def test_auth_mfa_disable_turns_two_step_sign_in_off(tmp_path):
    cli = with_user(tmp_path)
    secret = enrolled(cli)
    done = cli.ok("auth", "mfa", "disable", "--username", "dana",
                  stdin="\n".join([PASSWORD, code(cli, secret), code(cli, secret, 1)]) + "\n")
    assert done.out == "Two-step sign-in is off for dana.\n"
    assert cli.ok("auth", "mfa", "status", "--user", "dana", "--json").json()["enabled"] is False
    # The password alone signs in again.
    cli.ok("auth", "mfa", "status", "--username", "dana", stdin=PASSWORD + "\n")


def test_auth_mfa_disable_fails_when_it_is_off_or_the_code_is_missing(tmp_path):
    cli = with_user(tmp_path)
    off = cli.run("auth", "mfa", "disable", "--username", "dana", stdin=PASSWORD + "\n123456\n")
    one_error(off, 1, "two-step sign-in is not on")
    secret = enrolled(cli)
    one_error(cli.run("auth", "mfa", "disable", "--username", "dana",
                      stdin=PASSWORD + "\n" + code(cli, secret) + "\n"), 2,
              "to confirm was not given")
    assert cli.ok("auth", "mfa", "status", "--user", "dana", "--json").json()["enabled"] is True


def test_auth_mfa_reset_removes_the_authenticator_of_a_user(tmp_path):
    cli = with_user(tmp_path)
    secret = enrolled(cli)
    done = cli.ok("auth", "mfa", "reset", "dana", "--yes", "--reason", "lost the phone")
    assert done.out == "Removed the authenticator of dana and ended their sessions.\n"
    assert cli.ok("auth", "mfa", "status", "--user", "dana", "--json").json()["enabled"] is False
    cli.ok("auth", "mfa", "status", "--username", "dana", stdin=PASSWORD + "\n")
    again = cli.ok("auth", "mfa", "reset", "dana", "--yes")
    assert again.out == "dana had no authenticator. Nothing was changed.\n"
    reset = [item for item in audit(cli) if item["action"] == "mfa.reset"]
    assert reset and all(item["source"] == "cli" for item in reset)
    assert secret not in json.dumps(reset)


def test_auth_mfa_reset_asks_first_and_fails_for_an_unknown_user(tmp_path):
    cli = with_user(tmp_path)
    secret = enrolled(cli)
    one_error(cli.run("auth", "mfa", "reset", "dana"), 2, "Pass --yes to go ahead")
    typed = cli.run("auth", "mfa", "reset", "dana", stdin=Terminal("someone else\n"))
    assert typed.code == 1 and typed.out == ""
    assert "Type the username to confirm:" in typed.err
    assert typed.err.endswith("trailgrep: Nothing was changed: the name did not match.\n")
    assert cli.ok("auth", "mfa", "status", "--user", "dana", "--json").json()["enabled"] is True
    agreed = cli.ok("auth", "mfa", "reset", "dana", stdin=Terminal("dana\n"))
    assert agreed.out == "Removed the authenticator of dana and ended their sessions.\n"
    one_error(cli.run("auth", "mfa", "reset", "nobody", "--yes"), 1,
              "No user has the username or id nobody")
    one_error(cli.run("auth", "mfa", "reset"), 2, "the following arguments are required: user")
    refused(denied_cli(tmp_path / "denied"), "auth", "mfa", "reset", "dana", "--yes")
    assert secret


# ------------------------------------------------------------- signing in against a server


class SignIn(object):
    """A server that signs `dana` in: it sets the session cookie, then wants that token
    as a bearer. `calls` remembers the requests."""

    def __init__(self, second_step=False):
        self.calls = []
        self.second_step = second_step

    def __call__(self, method, path, query, body, headers):
        sent = {name.lower(): value for name, value in headers.items()}
        self.calls.append({"method": method, "path": path, "body": body, "headers": sent})
        plain = {"content-type": "application/json"}

        def answer(status, payload, **extra):
            return status, dict(plain, **extra), json.dumps(payload).encode("utf-8")

        if path == "/v1/auth/login":
            if body != {"username": "dana", "password": PASSWORD}:
                return answer(401, {"error": {"code": "unauthenticated",
                                              "message": "invalid user name or password"}})
            if self.second_step:
                return answer(403, {"error": {"code": "mfa_required", "message": "a code is "
                                              "needed", "details": {}},
                                    "mfa": {"csrf_token": "csrf-1"}},
                              **{"set-cookie": "trailgrep_mfa=half-1; Path=/; HttpOnly"})
            return answer(200, {"user": {"username": "dana"}},
                          **{"set-cookie": "trailgrep_session=pls_test1; Path=/; HttpOnly"})
        if path == "/v1/auth/mfa/verify":
            assert sent.get("cookie") == "trailgrep_mfa=half-1"
            assert sent.get("x-csrf-token") == "csrf-1"
            return answer(200, {"user": {"username": "dana"}},
                          **{"set-cookie": "trailgrep_session=pls_test1; Path=/; HttpOnly"})
        if sent.get("authorization") != "Bearer pls_test1":
            return answer(401, {"error": {"code": "unauthenticated", "message": "sign in"}})
        if path == "/v1/auth/sessions/revoke-others":
            return answer(200, {"revoked": 2})
        if path == "/v1/auth/logout":
            return answer(200, {"ok": True})
        return answer(404, {"error": {"code": "not_found", "message": "no such route"}})


def test_a_command_that_signs_in_to_a_server_uses_the_session_and_signs_out(tmp_path):
    server = SignIn()
    cli = Cli(tmp_path, transport_factory=lambda url: server)
    done = cli.ok("auth", "sessions", "--username", "dana", "--revoke-others",
                  "--api-url", API_URL, data_dir=False, stdin=PASSWORD + "\n",
                  env={"TRAILGREP_API_KEY": ""})
    assert done.out == "Ended 2 other sessions of dana.\n"
    assert [call["path"] for call in server.calls] == [
        "/v1/auth/login", "/v1/auth/sessions/revoke-others", "/v1/auth/logout"]
    assert "authorization" not in server.calls[0]["headers"]
    assert all(call["headers"]["x-trailgrep-client"] == "cli" for call in server.calls)


def test_a_command_that_signs_in_to_a_server_sends_the_code_as_the_second_step(tmp_path):
    server = SignIn(second_step=True)
    cli = Cli(tmp_path, transport_factory=lambda url: server)
    done = cli.ok("auth", "sessions", "--username", "dana", "--revoke-others",
                  "--api-url", API_URL, data_dir=False, stdin=PASSWORD + "\n123456\n")
    assert done.out == "Ended 2 other sessions of dana.\n"
    assert [call["path"] for call in server.calls] == [
        "/v1/auth/login", "/v1/auth/mfa/verify", "/v1/auth/sessions/revoke-others",
        "/v1/auth/logout"]
    assert server.calls[1]["body"] == {"code": "123456"}
    wrong = cli.run("auth", "sessions", "--username", "dana", "--revoke-others",
                    "--api-url", API_URL, data_dir=False, stdin="not the password 4711\n")
    one_error(wrong, 1, "invalid user name or password")
    assert wrong.out == ""

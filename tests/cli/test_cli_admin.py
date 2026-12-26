"""`lookup`, `keys` and `users`."""

import json
import re

import pytest
from cli_testlib import API_URL, Cli, Scripted, denied_cli, one_error, refused, session

from trailgrep.auth import Principal
from trailgrep.auth.errors import Unauthenticated
from trailgrep.sdk import LocalTransport

CSV = "user,team\nalice@example.com,a\nbob@example.com,b\n"


# ---------------------------------------------------------------------------- lookup


def test_lookup_put_creates_and_replaces_a_table(tmp_path):
    cli = Cli(tmp_path)
    path = cli.write("vips.csv", CSV)
    made = cli.ok("lookup", "put", "vips", path, "--description", "People to watch")
    assert made.out == "Saved the lookup table vips: 2 rows, key column user (exact), version 1.\n"
    cli.write("vips.csv", CSV + "carol@example.com,a\n")
    again = cli.ok("lookup", "put", "vips", path, "--key-type", "ci", "--json").json()
    assert (again["rows"], again["key_type"], again["version"]) == (3, "ci", 2)
    with session(cli) as client:
        client.app.engine.add("main", [{"_time": "2026-12-24T09:59:30Z", "_type": "custom:json",
                                        "user": "Alice@Example.com"}])
    found = cli.ok("query", "user=* | lookup vips user output team", "--json").json()
    assert [event["team"] for event in found["events"]] == ["a"]

    lines = cli.write("teams.jsonl", "".join(json.dumps({"team": name, "lead": lead}) + "\n"
                                             for name, lead in (("a", "alice"), ("b", "bob"))))
    keyed = cli.ok("lookup", "put", "teams", lines, "--key-column", "team", "--json").json()
    assert (keyed["rows"], keyed["key_column"], keyed["format"]) == (2, "team", "jsonl")


def test_lookup_put_refuses_missing_files_and_unknown_kinds(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("lookup", "put", "vips", str(tmp_path / "nope.csv")), 2, "No such file")
    one_error(cli.run("lookup", "put", "vips", cli.write("vips.txt", CSV)), 2,
              "is not a .csv, .jsonl, .json or .mmdb file")
    one_error(cli.run("lookup", "put", "vips"), 2, "the following arguments are required: file")
    one_error(cli.run("lookup", "put", "vips", cli.write("v.csv", CSV), "--key-type", "fuzzy"),
              2, "invalid choice: 'fuzzy'")
    bad = cli.run("lookup", "put", "vips", cli.write("v.csv", CSV), "--key-column", "nope")
    one_error(bad, 1, "nope")
    assert bad.out == ""
    broken = cli.run("lookup", "put", "geo", cli.write("geo.mmdb", "not a database"))
    assert broken.code == 1 and len(broken.error_lines) == 1


def test_lookup_list_shows_the_tables(tmp_path):
    cli = Cli(tmp_path)
    cli.ok("lookup", "put", "vips", cli.write("vips.csv", CSV))
    lines = cli.ok("lookup", "list").out.splitlines()
    assert lines[0].split() == ["NAME", "ROWS", "SIZE", "KEY", "MATCH", "FORMAT", "VERSION",
                                "UPDATED"]
    row = [line.split() for line in lines if line.startswith("vips ")][0]
    assert row[1] == "2" and row[-5:-2] == ["user", "exact", "csv"]
    names = [item["name"] for item in cli.ok("lookup", "list", "--json").json()["items"]]
    assert "vips" in names


def test_lookup_list_fails_with_the_servers_message(tmp_path):
    refused(denied_cli(tmp_path), "lookup", "list")


def test_lookup_rm_deletes_a_table(tmp_path):
    cli = Cli(tmp_path)
    cli.ok("lookup", "put", "vips", cli.write("vips.csv", CSV))
    assert cli.ok("lookup", "rm", "vips").out == "Deleted the lookup table vips.\n"
    names = [item["name"] for item in cli.ok("lookup", "list", "--json").json()["items"]]
    assert "vips" not in names


def test_lookup_rm_fails_for_an_unknown_table(tmp_path):
    cli = Cli(tmp_path)
    result = cli.run("lookup", "rm", "vips")
    one_error(result, 1, "There is no lookup table named vips.")
    assert result.out == ""
    one_error(cli.run("lookup", "rm"), 2, "the following arguments are required: name")


# ----------------------------------------------------------------------------- users


def test_users_create_list_and_set_role(tmp_path):
    cli = Cli(tmp_path)
    assert cli.ok("users", "list").out == ("No user yet. Create the first administrator with: "
                                           "trailgrep users create <username> --admin "
                                           "--password-stdin\n")
    made = cli.ok("users", "create", "alice", "--role", "analyst", "--email",
                  "alice@example.com", "--name", "Alice Example")
    assert made.out.startswith("Created the user alice (usr_")
    assert made.out.endswith(") with the roles analyst.\n")
    bot = cli.ok("users", "create", "ci-bot", "--service", "--json").json()
    assert (bot["type"], bot["roles"]) == ("service", [])

    lines = cli.ok("users", "list").out.splitlines()
    assert lines[0].split() == ["ID", "USERNAME", "ROLES", "TYPE", "STATUS", "EMAIL", "LAST",
                                "SEEN"]
    alice = [line.split() for line in lines if " alice " in line][0]
    assert alice[1:4] == ["alice", "analyst", "human"]

    changed = cli.ok("users", "set-role", "alice", "detection_engineer", "reader")
    assert changed.out == "The user alice now holds: detection_engineer, reader.\n"
    by_id = cli.ok("users", "set-role", bot["id"], "ingest", "--json").json()
    assert by_id["roles"] == ["ingest"]
    users = {item["username"]: item for item in cli.ok("users", "list", "--json").json()["items"]}
    assert users["alice"]["roles"] == ["detection_engineer", "reader"]


def test_users_create_reads_a_password_from_standard_input(tmp_path):
    cli = Cli(tmp_path)
    made = cli.ok("users", "create", "dana", "--role", "admin", "--password-stdin", "--json",
                  stdin="walnut tram Signal 88 orchard\n").json()
    assert made["auth"] == "password"
    assert "walnut tram" not in json.dumps(made)
    weak = cli.run("users", "create", "erin", "--password-stdin", stdin="short\n")
    assert weak.code == 1 and len(weak.error_lines) == 1 and weak.out == ""
    one_error(cli.run("users", "create", "erin", "--password-stdin", stdin=""), 2,
              "standard input held no password")


def test_users_create_admin_makes_the_first_administrator_of_a_data_directory(tmp_path):
    cli = Cli(tmp_path)
    cli.ok("keys", "create", "--name", "ci", "--role", "reader")   # only a service user
    with session(cli) as client:
        assert client.app.first_run is True, "a service user cannot sign in"
    password = "walnut tram Signal 88 orchard"
    made = cli.ok("users", "create", "dana", "--admin", "--email", "dana@example.com",
                  "--password-stdin", stdin=password + "\n")
    assert made.out.startswith("Created the user dana (usr_") \
        and made.out.endswith(") with the roles admin.\n")
    assert made.err == ("note: Next: start the server with `trailgrep serve --data-dir %s`, "
                        "open http://127.0.0.1:8280 and sign in as dana.\n" % cli.data_dir)
    assert password not in made.out + made.err
    with session(cli) as client:
        assert client.app.first_run is False, "an administrator can sign in now"
        assert password not in json.dumps(client.audit.list(limit=50))
    users = {item["username"]: item for item in cli.ok("users", "list", "--json").json()["items"]}
    assert users["dana"]["roles"] == ["admin"] and users["dana"]["email"] == "dana@example.com"
    # The password signs in, and --admin beside --role does not repeat the role.
    cli.ok("auth", "mfa", "status", "--username", "dana", stdin=password + "\n")
    both = cli.ok("users", "create", "erin", "--admin", "--role", "admin", "--role", "analyst",
                  "--json").json()
    assert both["roles"] == ["admin", "analyst"]
    assert "Next:" not in cli.ok("users", "create", "frank", "--admin").err, \
        "without a password there is nothing to sign in with"


def test_users_create_admin_fails_for_a_weak_password_and_changes_nothing(tmp_path):
    cli = Cli(tmp_path)
    weak = cli.run("users", "create", "dana", "--admin", "--password-stdin", stdin="short\n")
    assert weak.code == 1 and len(weak.error_lines) == 1 and weak.out == ""
    assert "short" not in weak.err.replace("is too short", "")
    assert cli.ok("users", "list", "--json").json()["items"] == []
    named = cli.run("users", "create", "dana", "--admin", "--password-stdin",
                    stdin="dana likes long walks 42\n")
    assert named.code == 1 and named.out == "" and "dana likes long walks" not in named.err


def test_users_create_fails_for_an_unknown_role_and_a_taken_name(tmp_path):
    cli = Cli(tmp_path)
    unknown = cli.run("users", "create", "alice", "--role", "wizard")
    one_error(unknown, 1, "wizard")
    assert unknown.out == ""
    cli.ok("users", "create", "alice")
    taken = cli.run("users", "create", "alice")
    assert taken.code == 1 and len(taken.error_lines) == 1
    one_error(cli.run("users", "create"), 2, "the following arguments are required: username")


def test_users_set_role_fails_for_an_unknown_user_or_role(tmp_path):
    cli = Cli(tmp_path)
    nobody = cli.run("users", "set-role", "nobody", "admin")
    one_error(nobody, 1, "No user has the username or id nobody", "trailgrep users list")
    cli.ok("users", "create", "alice", "--role", "analyst")
    one_error(cli.run("users", "set-role", "alice", "wizard"), 1, "wizard")
    one_error(cli.run("users", "set-role", "alice"), 2,
              "the following arguments are required: role")
    assert cli.ok("users", "list", "--json").json()["items"][0]["roles"] == ["analyst"]


def test_users_list_fails_with_the_servers_message(tmp_path):
    refused(denied_cli(tmp_path), "users", "list")


# ------------------------------------------------------------------------------ keys


def test_keys_create_on_a_data_directory_makes_a_service_user_for_the_key(tmp_path):
    cli = Cli(tmp_path)
    made = cli.ok("keys", "create", "--name", "triage agent", "--role", "agent")
    fields = dict(line.split(None, 1) for line in made.out.splitlines())
    assert fields["name"] == "triage agent" and fields["roles"] == "agent"
    assert fields["owner"] == "svc-triage-agent" and fields["expires"] == "never"
    assert fields["key"].startswith("tgk_") and len(fields["key"]) == 36
    assert made.err.startswith("note: Store the key now: it is not shown again.")

    users = cli.ok("users", "list", "--json").json()["items"]
    assert [(user["username"], user["type"], user["roles"]) for user in users] == \
        [("svc-triage-agent", "service", ["agent"])]

    more = cli.ok("keys", "create", "--name", "triage agent", "--role", "reader",
                  "--expires-in-days", "30", "--json").json()
    assert more["roles"] == ["reader"] and more["expires_at"].startswith("2027-01-23")
    users = cli.ok("users", "list", "--json").json()["items"]
    assert len(users) == 1 and users[0]["roles"] == ["agent", "reader"]

    listed = cli.ok("keys", "list")
    assert fields["key"] not in listed.out and fields["key"][:8] in listed.out
    assert len(cli.ok("keys", "list", "--json").json()["items"]) == 2


def test_the_key_a_command_prints_signs_in_to_the_api(tmp_path):
    cli = Cli(tmp_path)
    key = cli.ok("keys", "create", "--name", "reader", "--role", "reader", "--json").json()["key"]
    with_key = Cli(tmp_path)
    app = []

    def transport(base_url):
        from trailgrep.server.config import load_config
        config = load_config(with_key.env, None, {"data_dir": with_key.data_dir,
                                                  "scheduler": False})
        app.append(with_key.app_factory(config, with_key.env, lambda message: None))
        principal = app[0].auth.keys.authenticate(key)
        assert principal is not None
        return LocalTransport(app[0], principal=principal)

    with_key.deps.transport_factory = transport
    try:
        assert with_key.ok("index", "list", "--api-url", API_URL, "--api-key", key,
                           data_dir=False).out.splitlines()[1].startswith("main ")
        denied = with_key.run("index", "create", "x", "--api-url", API_URL, "--api-key", key,
                              data_dir=False)
        assert denied.code == 1 and len(denied.error_lines) == 1
        assert not with_key.engine.index_exists("x")
    finally:
        app[0].close()


def test_keys_create_for_a_named_user_and_through_a_server(tmp_path):
    cli = Cli(tmp_path)
    cli.ok("users", "create", "alice", "--role", "analyst")
    made = cli.ok("keys", "create", "--name", "laptop", "--role", "analyst", "--user", "alice",
                  "--json").json()
    assert made["owner"] == "alice" and made["roles"] == ["analyst"]
    assert len(cli.ok("users", "list", "--json").json()["items"]) == 1

    transport = Scripted((201, {"id": "key_1", "name": "ci", "roles": ["reader"],
                                "owner": "dana", "expires_at": None, "key": "tgk_" + "0" * 32}))
    remote = Cli(tmp_path / "remote", transport_factory=lambda url: transport)
    remote.ok("keys", "create", "--name", "ci", "--role", "reader", "--api-url", API_URL,
              data_dir=False)
    assert [(call["method"], call["path"]) for call in transport.calls] == \
        [("POST", "/v1/api-keys")]                  # the key belongs to the caller
    assert transport.calls[0]["body"] == {"name": "ci", "roles": ["reader"]}


def test_keys_create_fails_for_unknown_roles_users_and_bad_values(tmp_path):
    cli = Cli(tmp_path)
    unknown = cli.run("keys", "create", "--name", "x", "--role", "wizard")
    one_error(unknown, 1, "wizard")
    assert unknown.out == "" and cli.ok("keys", "list", "--json").json()["items"] == []
    one_error(cli.run("keys", "create", "--name", "x", "--role", "reader", "--user", "nobody"),
              1, "No user has the username or id nobody")
    cli.ok("users", "create", "alice", "--role", "reader")
    beyond = cli.run("keys", "create", "--name", "x", "--role", "admin", "--user", "alice")
    assert beyond.code == 1 and len(beyond.error_lines) == 1
    one_error(cli.run("keys", "create", "--role", "reader"), 2,
              "the following arguments are required: --name")
    one_error(cli.run("keys", "create", "--name", "x"), 2,
              "the following arguments are required: --role")
    one_error(cli.run("keys", "create", "--name", "x", "--role", "reader",
                      "--expires-in-days", "0"), 2, "--expires-in-days must be more than zero")


def test_keys_list_fails_with_the_servers_message(tmp_path):
    refused(denied_cli(tmp_path), "keys", "list")


def test_keys_revoke(tmp_path):
    cli = Cli(tmp_path)
    made = cli.ok("keys", "create", "--name", "ci", "--role", "reader", "--json").json()
    assert cli.ok("keys", "revoke", made["id"]).out == "Revoked the API key %s.\n" % made["id"]
    assert cli.ok("keys", "list", "--json").json()["items"] == []
    with session(cli) as client:
        with pytest.raises(Unauthenticated):
            client.app.auth.keys.authenticate(made["key"])


def test_keys_revoke_fails_for_an_unknown_key(tmp_path):
    cli = Cli(tmp_path)
    result = cli.run("keys", "revoke", "key_nope")
    one_error(result, 1, "key_nope")
    assert result.out == ""
    one_error(cli.run("keys", "revoke"), 2, "the following arguments are required: id")


def test_a_reader_cannot_manage_users_through_the_command_line(tmp_path):
    cli = Cli(tmp_path)
    cli.ok("users", "create", "rita", "--role", "reader")
    apps = []

    def transport(base_url):
        from trailgrep.server.config import load_config
        config = load_config(cli.env, None, {"data_dir": cli.data_dir, "scheduler": False})
        apps.append(cli.app_factory(config, cli.env, lambda message: None))
        user = [record for record in apps[0].store.list_all("users")
                if record.body.get("username") == "rita"][0]
        return LocalTransport(apps[0], principal=Principal(
            user_id=user.id, name="rita", roles=("reader",)))

    cli.deps.transport_factory = transport
    try:
        result = cli.run("users", "create", "mallory", "--role", "admin", "--api-url", API_URL,
                         data_dir=False)
        assert result.code == 1 and len(result.error_lines) == 1 and result.out == ""
    finally:
        apps[0].close()
    cli.deps.transport_factory = None
    names = [user["username"] for user in cli.ok("users", "list", "--json").json()["items"]]
    assert names == ["rita"]


# ------------------------------------------------------------------------------ admin

ROTATE = "/v1/admin/secrets/rotate"
NEW_KEY = "another-test-only-key-fedcba9876543210"
THIRD_KEY = "a-third-test-only-key-00112233445566"


def record(text):
    """The `name  value` lines of a printed record, as a dict."""
    found = {}
    for line in text.splitlines():
        parts = re.split(r"\s{2,}", line.strip(), 1)
        if len(parts) == 2:
            found[parts[0]] = parts[1]
    return found


def test_admin_rotate_secrets_re_encrypts_with_the_new_key(tmp_path):
    cli = Cli(tmp_path)
    old_key = cli.env["TRAILGREP_SECRET_KEY"]
    with session(cli) as client:
        sink = client.sinks.create({"name": "hook", "type": "webhook", "config": {
            "url": "https://hooks.example.com/a", "hmac_secret": "hook-hmac-7f3a9c",
            "headers": {"X-Token": "env:TRAILGREP_SECRET_HOOK"}}})
    # Nothing to do while every secret is under the key in use.
    assert cli.ok("admin", "rotate-secrets").out.startswith(
        "Every stored secret is already encrypted with the current key (key id ")
    # The new key in TRAILGREP_SECRET_KEY, the one before in TRAILGREP_SECRET_KEY_OLD.
    both = {"TRAILGREP_SECRET_KEY": NEW_KEY, "TRAILGREP_SECRET_KEY_OLD": old_key}
    waiting = cli.ok("admin", "rotate-secrets", "--status", env=both)
    shown = record(waiting.out)
    assert shown["under an earlier key"] == "1" and shown["needs rotation"] == "yes"
    assert shown["kept as references"] == "1" and shown["under the current key"] == "0"
    row = waiting.out.splitlines()[-1].split()
    assert row[:2] == ["sinks", "hook"] and row[-3] == "config.hmac_secret" and row[-1] == "old"
    status = cli.ok("admin", "rotate-secrets", "--status", "--json", env=both).json()
    assert (status["old"], status["current"], status["needs_rotation"]) == (1, 0, True)

    done = cli.ok("admin", "rotate-secrets", env=both)
    assert done.out.startswith("Re-encrypted 1 stored secret with the current key (key id ")
    assert done.out.endswith("remove TRAILGREP_SECRET_KEY_OLD.\n")
    assert "hook-hmac-7f3a9c" not in done.out + done.err + waiting.out
    again = cli.ok("admin", "rotate-secrets", "--json", env=both).json()
    assert again["rotated"] == 0 and again["old_keys_still_needed"] is False
    # The new key alone reads the secret now, and the change is in the audit log.
    cli.env.update(TRAILGREP_SECRET_KEY=NEW_KEY, TRAILGREP_SECRET_HOOK="from-the-environment")
    with session(cli) as client:
        stored = client.app.store.reveal("sinks", sink["id"]).body["config"]
        assert stored["hmac_secret"] == "hook-hmac-7f3a9c"
        assert stored["headers"]["X-Token"] == "from-the-environment"   # a reference still
        found = [item for item in client.audit.list(limit=20)["items"]
                 if item["action"] == "secrets.rotate"]
        assert found and found[-1]["source"] == "cli"
        assert client.secrets.status()["needs_rotation"] is False


def test_admin_rotate_secrets_fails_without_the_keys_and_changes_nothing(tmp_path):
    cli = Cli(tmp_path)
    with session(cli) as client:
        sink = client.sinks.create({"name": "hook", "type": "webhook", "config": {
            "url": "https://hooks.example.com/a", "hmac_secret": "hook-hmac-7f3a9c"}})
    # A new key without the one before: the stored secret cannot be read.
    lost = cli.run("admin", "rotate-secrets", env={"TRAILGREP_SECRET_KEY": NEW_KEY})
    one_error(lost, 1, "1 stored secret is under a key this server was not started with",
              "Nothing was changed", "TRAILGREP_SECRET_KEY_OLD")
    shown = cli.ok("admin", "rotate-secrets", "--status", env={"TRAILGREP_SECRET_KEY": NEW_KEY})
    assert record(shown.out)["unreadable"] == "1"
    assert shown.err.startswith("note: 1 stored secret is under a key the server was not "
                                "started with.")
    # The wrong earlier key does not help either.
    one_error(cli.run("admin", "rotate-secrets", env={
        "TRAILGREP_SECRET_KEY": NEW_KEY, "TRAILGREP_SECRET_KEY_OLD": THIRD_KEY}), 1,
        "Nothing was changed")
    one_error(cli.run("admin", "rotate-secrets", env={"TRAILGREP_SECRET_KEY": ""}), 1,
              "TRAILGREP_SECRET_KEY is not set")
    with session(cli) as client:
        stored = client.app.store.reveal("sinks", sink["id"]).body["config"]
        assert stored["hmac_secret"] == "hook-hmac-7f3a9c"
    refused(denied_cli(tmp_path / "denied"), "admin", "rotate-secrets")
    refused(denied_cli(tmp_path / "denied2"), "admin", "rotate-secrets", "--status")


def test_admin_rotate_secrets_through_a_server(tmp_path):
    transport = Scripted((200, {"rotated": 4, "key_id": "ab12cd34", "old_key_ids": ["ffee0011"],
                                "old_keys_still_needed": True}))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    done = cli.ok("admin", "rotate-secrets", "--api-url", API_URL, "--api-key", "tgk_test",
                  data_dir=False)
    assert done.out == ("Re-encrypted 4 stored secrets with the current key (key id "
                        "ab12cd34). Some stored secrets are still under an earlier key: "
                        "keep TRAILGREP_SECRET_KEY_OLD and look at `trailgrep admin rotate-secrets "
                        "--status`.\n")
    assert [(call["method"], call["path"], call["body"]) for call in transport.calls] == \
        [("POST", ROTATE, {})]

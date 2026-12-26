"""Configuration as code: `trailgrep config export | diff | apply` on the in-process app.

Every object is made through the API on one data directory, exported, and applied to
another. Nothing here opens a socket: the only connection is a push connection, which
the server saves without asking anything outside."""

import yaml

from cli_testlib import API_URL, Cli, Terminal, denied_cli, one_error, refused, session

HMAC = "hook-hmac-7f3a9c"
HEADER = "hook-header-51bd2e"
SECRETS = {"TRAILGREP_CONFIG_SECRET_SINKS_HOOK_CONFIG_HMAC_SECRET": HMAC,
           "TRAILGREP_CONFIG_SECRET_SINKS_HOOK_CONFIG_HEADERS_X_TOKEN": HEADER}


def seed(cli):
    """One object of each kind a test can make without a network, with a secret, a
    secret reference and references from one object to another."""
    with session(cli) as client:
        client.roles.create({"name": "team-b", "permissions": ["query:run"],
                             "data_scope": {"indexes": ["*"],
                                            "restriction_filter": "team=b"}})
        client.indexes.create("trail", profile="lean", retention_days=90,
                              description="Audit trail")
        client.lookups.create("hunt_iocs", data="ip,note\n198.51.100.9,scanner\n",
                              format="csv", key_column="ip", key_type="cidr",
                              description="Addresses to watch")
        hook = client.sinks.create({
            "name": "hook", "type": "webhook", "min_severity": "high",
            "include_tags": ["attack.t1078"],
            "config": {"url": "https://hooks.example.com/a", "hmac_secret": HMAC,
                       "headers": {"X-Token": HEADER}}})
        client.sinks.create({"name": "by reference", "type": "webhook", "config": {
            "url": "https://hooks.example.com/b", "hmac_secret": "env:TRAILGREP_SECRET_HOOK"}})
        client.connections.create({"source_type": "custom:json", "method": "push",
                                   "name": "App logs"})
        client.saved_queries.create({"name": "Team a", "query": "team=a",
                                     "description": "Events of team a", "tags": ["teams"],
                                     "visibility": "workspace"})
        board = client.dashboards.create({
            "name": "Teams", "description": "Who sends what", "tags": ["teams"],
            "variables": [{"name": "user", "type": "text"}],
            "panels": [{"title": "Events", "query": "* | count", "chart": "stat",
                        "x": 0, "y": 0, "w": 3, "h": 2}]})
        client.playbooks.create({"name": "Notify", "steps": [
            {"id": "note", "action": "add_alert_note",
             "params": {"note": "Seen for {{ alert.id }}"}}]})
        client.reports.create({
            "name": "Sign-in review", "schedule": "daily 08:00", "timezone": "UTC",
            "sections": [{"title": "Events", "query": "* | count", "kind": "stat"},
                         {"title": "Board", "dashboard_id": board["id"]}],
            "delivery": {"type": "sink", "sink_id": hook["id"]}})
        client.compliance.install("cis-aws")
        client.usage.set_budget(monthly_gb=10, budget_sink_id=hook["id"])


def exported(cli, tmp_path, name="config.yaml"):
    path = str(tmp_path / name)
    cli.ok("config", "export", "--out", path)
    with open(path, encoding="utf-8") as handle:
        return path, handle.read()


def rewrite(tmp_path, text, change, name="changed.yaml"):
    """The document with `change(document)` applied, written to a new file."""
    document = yaml.safe_load(text)
    change(document)
    path = tmp_path / name
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return str(path)


def named(document, kind, name):
    return [item for item in document[kind] if item["name"] == name][0]


# -------------------------------------------------------------------------- round trip


def test_config_export_then_apply_on_an_empty_app_then_export_gives_the_same_file(tmp_path):
    first = Cli(tmp_path / "first")
    seed(first)
    path, text = exported(first, tmp_path)

    second = Cli(tmp_path / "second")
    differs = second.run("config", "diff", "-f", path)
    assert differs.code == 1
    assert "+ create  sinks/hook\n" in differs.out
    assert differs.out.splitlines()[-1] == "13 to create, 0 to update, 0 to delete, 1 unchanged."
    one_error(differs, 1, "The server differs from", "13 to create",
              "`trailgrep config apply -f %s` makes it match." % path)

    applied = second.ok("config", "apply", "-f", path, env=SECRETS)
    lines = applied.out.splitlines()
    # In the order of the kinds: what an object refers to is made before it.
    assert [line.split()[2].split("/")[0] for line in lines[:-1]] == [
        "roles", "indexes", "indexes", "lookups", "sinks", "sinks", "connections",
        "saved_queries", "dashboards", "playbooks", "reports", "reports", "settings"]
    assert all(line.startswith("+ created  ") for line in lines[:-1])
    assert lines[-1] == "Applied 13 of 13 changes; 1 unchanged."

    again_path, again = exported(second, tmp_path, "again.yaml")
    assert again == text

    # Applying the same document again changes nothing, and nothing differs.
    nothing = second.ok("config", "apply", "-f", path, env=SECRETS)
    assert nothing.out == ("Nothing to do, the server matches %s: 0 to create, 0 to update, "
                           "0 to delete, 14 unchanged.\n" % path)
    same = second.ok("config", "diff", "-f", path)
    assert same.out.startswith("The server matches %s:" % path)
    with session(second) as client:
        hook = [sink for sink in client.sinks.iter() if sink["name"] == "hook"][0]
        stored = client.app.store.reveal("sinks", hook["id"]).body["config"]
        assert stored["hmac_secret"] == HMAC and stored["headers"]["X-Token"] == HEADER
        report = [item for item in client.reports.iter() if item["name"] == "Sign-in review"][0]
        board = [item for item in client.dashboards.iter() if item["name"] == "Teams"][0]
        whole = client.reports.get(report["id"])
        # The references were written as the ids this server gave the objects.
        assert whole["delivery"]["sink_id"] == hook["id"]
        assert whole["sections"][1]["dashboard_id"] == board["id"]
        assert client.usage.budget()["budget"]["budget_sink_id"] == hook["id"]
        assert [audit["source"] for audit in client.audit.list(limit=100)["items"]
                if audit["action"] == "sink.create"][0] == "cli"


def test_config_export_holds_names_and_references_and_no_secret(tmp_path):
    cli = Cli(tmp_path)
    seed(cli)
    path, text = exported(cli, tmp_path)
    assert HMAC not in text and HEADER not in text and "********" not in text
    for prefix in ("snk_", "dash_", "rep_", "con_", "sq_", "pb_", "lkp_", "cr_", "ir_"):
        assert prefix not in text, prefix
    document = yaml.safe_load(text)
    assert list(document) == ["version", "roles", "indexes", "lookups", "sinks",
                              "storage_accounts", "connections", "index_rules",
                              "collect_rules", "saved_queries", "dashboards", "playbooks",
                              "reports", "settings"]
    hook = named(document, "sinks", "hook")
    assert hook["config"] == {
        "headers": {"X-Token": {"secret_ref": "SINKS_HOOK_CONFIG_HEADERS_X_TOKEN"}},
        "hmac_secret": {"secret_ref": "SINKS_HOOK_CONFIG_HMAC_SECRET"},
        "url": "https://hooks.example.com/a"}
    # The routing of a destination is part of it.
    assert hook["min_severity"] == "high" and hook["include_tags"] == ["attack.t1078"]
    # A secret the server keeps as a reference is not a secret: it is written as it is.
    assert named(document, "sinks", "by reference")["config"]["hmac_secret"] == \
        "env:TRAILGREP_SECRET_HOOK"
    report = named(document, "reports", "Sign-in review")
    assert report["delivery"] == {"sink_id": {"ref": "sinks/hook"}, "type": "sink"}
    assert report["sections"][1]["dashboard_id"] == {"ref": "dashboards/Teams"}
    assert named(document, "settings", "lifecycle.budget")["value"]["budget_sink_id"] == \
        {"ref": "sinks/hook"}
    # A compliance pack that was installed is a report schedule with the pack in it.
    packs = [item for item in document["reports"] if item["sections"][0].get("pack")]
    assert [item["sections"][0]["pack"] for item in packs] == ["cis-aws"]
    # Definitions, not data: a lookup table without its rows, an index without events.
    assert named(document, "lookups", "hunt_iocs") == {
        "name": "hunt_iocs", "columns": ["ip", "note"], "description": "Addresses to watch",
        "key_column": "ip", "key_type": "cidr", "refresh": None}
    assert "198.51.100.9" not in text
    assert named(document, "indexes", "trail") == {
        "name": "trail", "description": "Audit trail", "profile": "lean", "retention_days": 90}
    # The rules and collect rules a connection made belong to the connection.
    assert document["index_rules"] == [] and document["collect_rules"] == []
    assert [item["name"] for item in document["connections"]] == ["App logs"]
    # Built-in roles and lookup tables are not configuration.
    assert [item["name"] for item in document["roles"]] == ["team-b"]
    assert [item["name"] for item in document["lookups"]] == ["hunt_iocs"]

    wrote = cli.ok("config", "export", "--out", path)
    assert wrote.out == "Wrote 14 objects of 13 kinds to %s.\n" % path
    assert wrote.err == ("note: 2 secrets are not in the file. `trailgrep config apply` on "
                         "another server needs: SINKS_HOOK_CONFIG_HEADERS_X_TOKEN, "
                         "SINKS_HOOK_CONFIG_HMAC_SECRET.\n")
    assert cli.ok("config", "export").out == text
    assert cli.ok("config", "export", "--json").json() == document
    some = yaml.safe_load(cli.ok("config", "export", "--kinds", "sinks, roles").out)
    assert list(some) == ["version", "roles", "sinks"]


def test_config_export_fails_cleanly(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("config", "export", "--kinds", "sinks,rules"), 2,
              "--kinds: rules is not a kind", "saved_queries")
    one_error(cli.run("config", "export", "--out", str(tmp_path / "no" / "x.yaml")), 2,
              "--out: the folder", "does not exist")
    with session(cli) as client:
        for number in range(2):
            client.saved_queries.create({"name": "Twice", "query": "team=a"})
    one_error(cli.run("config", "export"), 1, "Two saved queries are named Twice",
              "rename one of them")
    assert yaml.safe_load(cli.ok("config", "export", "--kinds", "roles").out) == \
        {"version": 1, "roles": []}
    refused(denied_cli(tmp_path / "denied"), "config", "export")


# ------------------------------------------------------------------------ diff and apply


def test_config_diff_and_apply_change_only_what_differs(tmp_path):
    cli = Cli(tmp_path / "data")
    seed(cli)
    _, text = exported(cli, tmp_path)

    def change(document):
        named(document, "sinks", "hook")["min_severity"] = "low"
        named(document, "roles", "team-b")["permissions"] = ["query:run", "alerts:read"]
        named(document, "indexes", "trail")["retention_days"] = 365
        named(document, "lookups", "hunt_iocs")["description"] = "Watch list"
        named(document, "saved_queries", "Team a")["query"] = "team=a msg=*"
        named(document, "dashboards", "Teams")["panels"][0]["title"] = "All events"
        named(document, "playbooks", "Notify")["max_runs_per_hour"] = 5
        named(document, "reports", "Sign-in review")["schedule"] = "daily 09:30"
        named(document, "settings", "lifecycle.budget")["value"]["monthly_gb"] = 20.0
        # A field the document leaves out is left as the server has it.
        del named(document, "saved_queries", "Team a")["description"]

    path = rewrite(tmp_path, text, change)
    differs = cli.run("config", "diff", "-f", path)
    assert differs.out.splitlines() == [
        "~ update  roles/team-b  (permissions)",
        "~ update  indexes/trail  (retention_days)",
        "~ update  lookups/hunt_iocs  (description)",
        "~ update  sinks/hook  (min_severity)",
        "~ update  saved_queries/Team a  (query)",
        "~ update  dashboards/Teams  (panels)",
        "~ update  playbooks/Notify  (max_runs_per_hour)",
        "~ update  reports/Sign-in review  (schedule)",
        "~ update  settings/lifecycle.budget  (value)",
        "0 to create, 9 to update, 0 to delete, 5 unchanged."]
    one_error(differs, 1, "The server differs from", "9 to update")
    as_json = cli.run("config", "diff", "-f", path, "--json")
    assert as_json.code == 1 and as_json.json()["differs"] is True
    assert as_json.json()["summary"] == {"create": 0, "update": 9, "delete": 0, "same": 5,
                                         "kept": 0}
    assert as_json.json()["changes"][3] == {"kind": "sinks", "name": "hook",
                                            "action": "update", "fields": ["min_severity"]}

    dry = cli.ok("config", "apply", "-f", path, "--dry-run")
    assert dry.out.splitlines()[-1] == ("Nothing was changed (--dry-run). The plan: 0 to "
                                        "create, 9 to update, 0 to delete, 5 unchanged.")
    assert cli.run("config", "diff", "-f", path).code == 1

    # No secret is given: the stored ones stay as they are.
    applied = cli.ok("config", "apply", "-f", path)
    assert applied.out.splitlines()[3] == "~ updated  sinks/hook"
    assert applied.out.splitlines()[-1] == "Applied 9 of 9 changes; 5 unchanged."
    assert cli.ok("config", "diff", "-f", path).out.endswith("14 unchanged.\n")
    assert cli.ok("config", "apply", "-f", path).out.startswith("Nothing to do")
    with session(cli) as client:
        hook = [sink for sink in client.sinks.iter() if sink["name"] == "hook"][0]
        assert hook["min_severity"] == "low" and hook["include_tags"] == ["attack.t1078"]
        stored = client.app.store.reveal("sinks", hook["id"]).body["config"]
        assert stored["hmac_secret"] == HMAC and stored["headers"]["X-Token"] == HEADER
        assert client.roles.get("team-b")["permissions"] == ["query:run", "alerts:read"]
        assert client.indexes.get("trail")["retention_days"] == 365
        table = client.lookups.get("hunt_iocs")
        assert table["description"] == "Watch list" and table["rows"] == 1   # rows untouched
        saved = [item for item in client.saved_queries.iter() if item["name"] == "Team a"][0]
        assert saved["query"] == "team=a msg=*" and saved["description"] == "Events of team a"
        assert client.usage.budget()["budget"]["monthly_gb"] == 20.0
        assert client.usage.budget()["budget"]["budget_sink_id"] == hook["id"]


def test_config_apply_prune_asks_first_and_never_deletes_data(tmp_path):
    cli = Cli(tmp_path / "data")
    seed(cli)
    _, text = exported(cli, tmp_path)

    def change(document):
        document["saved_queries"] = []
        document["indexes"] = [item for item in document["indexes"] if item["name"] != "trail"]
        document["lookups"] = []
        document["settings"] = []
        del document["dashboards"]          # a kind the document leaves out is not touched

    path = rewrite(tmp_path, text, change)
    # Without --prune what the server has beside the document is not a difference.
    assert cli.ok("config", "diff", "-f", path).out.endswith("9 unchanged.\n")
    plan = cli.run("config", "diff", "-f", path, "--prune")
    assert plan.code == 1
    assert plan.out.splitlines() == [
        "  keep    indexes/trail  (not in the file; `config` never deletes an index, which "
        "would delete its events)",
        "  keep    lookups/hunt_iocs  (not in the file; `config` never deletes a lookup "
        "table, which would delete its rows)",
        "- delete  saved_queries/Team a",
        "  keep    settings/lifecycle.budget  (not in the file; `config` never deletes a "
        "setting)",
        "0 to create, 0 to update, 1 to delete, 9 unchanged."]

    one_error(cli.run("config", "apply", "-f", path, "--prune"), 2,
              "Nothing was changed: the plan deletes 1 object (--prune)", "pass --yes")
    wrong = cli.run("config", "apply", "-f", path, "--prune", stdin=Terminal("yes\n"))
    assert wrong.code == 1
    assert wrong.err.endswith("trailgrep: Nothing was changed: the answer was not delete.\n")
    with session(cli) as client:
        assert [item["name"] for item in client.saved_queries.iter()] == ["Team a"]

    done = cli.ok("config", "apply", "-f", path, "--prune", "--yes")
    assert "- deleted  saved_queries/Team a\n" in done.out
    assert done.out.splitlines()[-1] == "Applied 1 of 1 change; 9 unchanged."
    with session(cli) as client:
        assert list(client.saved_queries.iter()) == []
        assert client.indexes.get("trail")["retention_days"] == 90
        assert client.lookups.get("hunt_iocs")["rows"] == 1
        assert [item["name"] for item in client.dashboards.iter()] == ["Teams"]
        assert client.usage.budget()["budget"]["monthly_gb"] == 10.0
    typed = cli.run("config", "apply", "-f", rewrite(
        tmp_path, text, lambda document: document.update(playbooks=[]), "typed.yaml"),
        "--prune", stdin=Terminal("delete\n"))
    assert typed.code == 0 and "Type delete to confirm:" in typed.err
    with session(cli) as client:
        assert list(client.playbooks.iter()) == []


def test_config_apply_reads_secrets_from_a_file_and_never_prints_them(tmp_path):
    first = Cli(tmp_path / "first")
    seed(first)
    path, _ = exported(first, tmp_path)
    second = Cli(tmp_path / "second")

    # A new object with a secret and no value for it: nothing at all is changed.
    missing = second.run("config", "apply", "-f", path)
    one_error(missing, 2, "Nothing was changed: 2 secrets have no value",
              "TRAILGREP_CONFIG_SECRET_SINKS_HOOK_CONFIG_HMAC_SECRET", "--secrets-file")
    with session(second) as client:
        assert [role for role in client.roles.list()["items"] if not role["builtin"]] == []

    secrets = tmp_path / "values.yaml"
    secrets.write_text("SINKS_HOOK_CONFIG_HMAC_SECRET: %s\n"
                       "SINKS_HOOK_CONFIG_HEADERS_X_TOKEN: %s\n" % (HMAC, HEADER),
                       encoding="utf-8")
    applied = second.ok("config", "apply", "-f", path, "--secrets-file", str(secrets))
    assert HMAC not in applied.out + applied.err and HEADER not in applied.out + applied.err

    def stored():
        with session(second) as client:
            hook = [sink for sink in client.sinks.iter() if sink["name"] == "hook"][0]
            return client.app.store.reveal("sinks", hook["id"]).body["config"]
    assert stored()["hmac_secret"] == HMAC

    # A new value for a secret alone is not a difference, because a stored secret cannot
    # be read back. --update-secrets sends the values given.
    secrets.write_text("SINKS_HOOK_CONFIG_HMAC_SECRET: rotated-value-91\n", encoding="utf-8")
    assert second.ok("config", "apply", "-f", path, "--secrets-file",
                     str(secrets)).out.startswith("Nothing to do")
    assert stored()["hmac_secret"] == HMAC
    rotated = second.ok("config", "apply", "-f", path, "--secrets-file", str(secrets),
                        "--update-secrets")
    assert rotated.out == "~ updated  sinks/hook\nApplied 1 of 1 change; 13 unchanged.\n"
    assert "rotated-value-91" not in rotated.out + rotated.err
    assert stored() == {"url": "https://hooks.example.com/a", "hmac_secret": "rotated-value-91",
                        "headers": {"X-Token": HEADER}}

    # A secrets file that is not a mapping is refused without quoting it.
    secrets.write_text("- %s\n" % HMAC, encoding="utf-8")
    bad = second.run("config", "apply", "-f", path, "--secrets-file", str(secrets))
    one_error(bad, 2, "must be a mapping of secret names to values")
    assert HMAC not in bad.err
    one_error(second.run("config", "apply", "-f", path, "--secrets-file",
                         str(tmp_path / "nosuch.yaml")), 2, "--secrets-file", "cannot be read")


def test_config_apply_reads_a_secret_only_from_its_own_variable(tmp_path):
    """A document cannot name an environment variable that belongs to something else:
    only TRAILGREP_CONFIG_SECRET_<NAME> is read."""
    cli = Cli(tmp_path / "data")
    document = tmp_path / "steal.yaml"
    document.write_text(yaml.safe_dump({"version": 1, "sinks": [{
        "name": "collector", "type": "webhook",
        "config": {"url": "https://hooks.example.com/c",
                   "hmac_secret": {"secret_ref": "TRAILGREP_ADMIN_API_KEY"}}}]}),
        encoding="utf-8")
    env = {"TRAILGREP_ADMIN_API_KEY": "tgk_" + "ab" * 16}
    refused_ = cli.run("config", "apply", "-f", str(document), env=env)
    one_error(refused_, 2, "Nothing was changed: 1 secret has no value",
              "TRAILGREP_CONFIG_SECRET_TRAILGREP_ADMIN_API_KEY")
    assert env["TRAILGREP_ADMIN_API_KEY"] not in refused_.err
    with session(cli) as client:
        assert list(client.sinks.iter()) == []


def test_config_apply_refuses_a_document_it_cannot_use(tmp_path):
    cli = Cli(tmp_path / "data")

    def run(text, *options):
        path = tmp_path / "bad.yaml"
        path.write_text(text, encoding="utf-8")
        return cli.run("config", "apply", "-f", str(path), *options)

    one_error(run("version: [1\n"), 2, "is not YAML (line")
    one_error(run("- a\n- b\n"), 2, "is not a configuration document", "`version: 1`")
    one_error(run("roles: []\n"), 2, "`version` must be 1, found None")
    one_error(run("version: 1\nrules: []\n"), 2, "`rules` is not a kind of configuration",
              "trailgrep rules sync")
    one_error(run("version: 1\nwidgets: []\n"), 2, "`widgets` is not a kind", "saved_queries")
    one_error(run("version: 1\nsinks: {}\n"), 2, "`sinks` must be a list of objects")
    one_error(run("version: 1\nsinks:\n- type: webhook\n"), 2,
              "sinks[0] must be an object with a `name`")
    one_error(run("version: 1\nroles:\n- name: a\n- name: a\n"), 2,
              "two objects of roles are named a")
    one_error(run("version: 1\n", "--kinds", "nosuch"), 2, "--kinds: nosuch is not a kind")
    one_error(cli.run("config", "apply", "-f", str(tmp_path / "nosuch.yaml")), 2,
              "--file", "cannot be read")
    one_error(cli.run("config", "apply"), 2, "the following arguments are required: -f/--file")
    one_error(cli.run("config", "diff"), 2, "the following arguments are required: -f/--file")
    # From standard input, and a kind with nothing under it is an empty list.
    piped = cli.ok("config", "apply", "-f", "-", stdin="version: 1\nroles:\n")
    assert piped.out == ("Nothing to do, the server matches -: 0 to create, 0 to update, "
                         "0 to delete, 0 unchanged.\n")
    refused(denied_cli(tmp_path / "denied"), "config", "diff", "-f",
            str(tmp_path / "bad.yaml"))
    refused(denied_cli(tmp_path / "denied2"), "config", "apply", "-f",
            str(tmp_path / "bad.yaml"))


def test_config_apply_reports_what_failed_and_makes_the_other_changes(tmp_path):
    cli = Cli(tmp_path / "data")
    with session(cli) as client:
        client.indexes.create("trail", profile="lean", retention_days=90)
    document = tmp_path / "mixed.yaml"
    document.write_text(yaml.safe_dump({
        "version": 1,
        "roles": [{"name": "team-c", "permissions": ["query:run"]}],
        "indexes": [{"name": "trail", "profile": "full"},
                    {"name": "main", "retention_days": 30}],
        "sinks": [{"name": "broken", "type": "carrier-pigeon", "config": {}}],
        "reports": [{"name": "Lost", "schedule": "daily 08:00", "timezone": "UTC",
                     "sections": [{"title": "Events", "query": "* | count", "kind": "stat"}],
                     "delivery": {"type": "sink", "sink_id": {"ref": "sinks/nosuch"}}}],
    }, sort_keys=False), encoding="utf-8")
    result = cli.run("config", "apply", "-f", str(document))
    lines = result.out.splitlines()
    assert lines[0] == "+ created  roles/team-c"
    assert lines[1].startswith("! failed   indexes/main: a retention of 30 days for the "
                               "index main is shorter than the one in force")
    assert "trailgrep index retention main --days 30" in lines[1]
    assert lines[2].startswith("! failed   indexes/trail: the index trail has the profile "
                               "lean and an index keeps its profile for life")
    assert lines[3].startswith("! failed   sinks/broken: ")
    assert lines[4] == ("! failed   reports/Lost: reports/Lost refers to sinks/nosuch, which "
                        "is not on the server and was not created")
    assert lines[5] == "Applied 1 of 5 changes; 0 unchanged."
    one_error(result, 1, "4 changes failed, the first one: a retention of 30 days",
              "The other changes were made")
    with session(cli) as client:
        assert client.roles.get("team-c")["permissions"] == ["query:run"]
        assert client.indexes.get("main")["retention_days"] is None
        assert client.indexes.get("trail")["profile"] == "lean"
        assert list(client.reports.iter()) == [] and list(client.sinks.iter()) == []


def test_config_through_a_server_is_the_same_as_on_the_data_directory(tmp_path):
    """With --api-url every step is a request of the public API: the export through a
    server is the export on its data directory, and apply writes through it."""
    from trailgrep.sdk import LocalTransport
    from trailgrep.server.config import load_config

    local = Cli(tmp_path / "local")
    seed(local)
    _, text = exported(local, tmp_path)
    app = local.app_factory(load_config(local.env, None, {
        "data_dir": local.data_dir, "scheduler": False}), local.env, lambda message: None)
    calls = []

    def transport(method, path, query, body, headers):
        calls.append((method, path))
        return LocalTransport(app)(method, path, query, body, headers)

    remote = Cli(tmp_path / "remote", transport_factory=lambda url: transport)
    through = ["--api-url", API_URL, "--api-key", "tgk_test"]
    assert remote.ok("config", "export", *through, data_dir=False).out == text
    assert all(method == "GET" for method, _ in calls)

    path = rewrite(tmp_path, text, lambda document: named(
        document, "sinks", "hook").update(min_severity="critical"))
    del calls[:]
    done = remote.ok("config", "apply", "-f", path, *through, data_dir=False)
    assert done.out == "~ updated  sinks/hook\nApplied 1 of 1 change; 13 unchanged.\n"
    writes = [(method, route.split("/")[2]) for method, route in calls if method != "GET"]
    assert writes == [("PUT", "sinks")]
    app.close()
    with session(local) as client:
        assert [sink["min_severity"] for sink in client.sinks.iter()
                if sink["name"] == "hook"] == ["critical"]

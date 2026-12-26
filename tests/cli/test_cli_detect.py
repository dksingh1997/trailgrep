"""`rules` and `packs`."""

import io
import os
import tarfile
import zipfile

from cli_testlib import (API_URL, BAD_RULE, FAILING_RULE, RULE, Cli, Scripted, denied_cli,
                         one_error, refused, session)

from trailgrep.cli.errors import CliError

SIGMA = """title: Console login
id: 5b2c2f0e-0b6c-4a8e-9d4f-2f0a1e7c9b11
status: test
description: A console sign-in was seen.
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventName: ConsoleLogin
  condition: selection
level: medium
"""


def rules_folder(cli, name="rules"):
    cli.write("%s/team-a.yml" % name, RULE)
    return str(cli.root / name)


# -------------------------------------------------------------------------- validate


def test_rules_validate_passes_valid_files(tmp_path):
    cli = Cli(tmp_path)
    folder = rules_folder(cli)
    result = cli.ok("rules", "validate", folder)
    assert result.out == "1 rule file checked: 1 valid, 0 not valid.\n" and result.err == ""
    assert cli.ok("rules", "validate", os.path.join(folder, "team-a.yml"), "--strict", "--json") \
        .json() == {"ok": True, "files": 1, "rules": 1, "errors": []}
    assert not (tmp_path / "data").exists()               # needs no data directory


def test_rules_validate_fails_with_status_3_and_names_every_problem(tmp_path):
    cli = Cli(tmp_path)
    folder = rules_folder(cli)
    bad = cli.write("rules/broken.yml", BAD_RULE)
    result = cli.run("rules", "validate", folder)
    one_error(result, 3, "1 rule file is not valid")
    lines = result.out.splitlines()
    assert lines[0] == ("ERROR %s: `severity`: must be one of info, low, medium, high, critical"
                        % bad)
    assert lines[1].startswith("ERROR %s: `query`: does not parse: unknown stage `nosuchstage`"
                               % bad)
    assert lines[-1] == "2 rule files checked: 1 valid, 1 not valid."
    shown = cli.run("rules", "validate", folder, "--json")
    assert shown.code == 3 and shown.json()["ok"] is False
    assert shown.json()["errors"][0]["file"] == bad


def test_rules_validate_strict_asks_for_both_kinds_of_test(tmp_path):
    cli = Cli(tmp_path)
    path = cli.write("rules/untested.yml", RULE.split("tests:")[0])
    assert cli.run("rules", "validate", path).code == 0
    result = cli.run("rules", "validate", path, "--strict")
    one_error(result, 3, "1 rule file is not valid")
    assert "needs at least one test that expects an alert" in result.out


def test_rules_validate_refuses_missing_paths_and_empty_folders(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("rules", "validate", str(tmp_path / "nope")), 2, "No such file or folder")
    (tmp_path / "empty").mkdir()
    one_error(cli.run("rules", "validate", str(tmp_path / "empty")), 2, "No rule file")
    one_error(cli.run("rules", "validate"), 2, "the following arguments are required: paths")


# ------------------------------------------------------------------------------ test


def test_rules_test_runs_the_inline_tests(tmp_path):
    cli = Cli(tmp_path)
    folder = rules_folder(cli)
    result = cli.ok("rules", "test", folder)
    assert result.out.splitlines() == [
        "PASS  test.team-a-seen  'one event of team a raises an alert'",
        "PASS  test.team-a-seen  'team b alone raises nothing'",
        "1 rule, 2 tests: 2 passed, 0 failed, 0 errors.",
    ]
    assert cli.ok("rules", "test", folder, "--quiet").out == \
        "1 rule, 2 tests: 2 passed, 0 failed, 0 errors.\n"
    shown = cli.ok("rules", "test", folder, "--json").json()
    assert (shown["ok"], shown["passed"], shown["failed"], shown["rules"]) == (True, 2, 0, 1)


def test_rules_test_fails_with_status_3_when_a_test_fails(tmp_path):
    cli = Cli(tmp_path)
    folder = rules_folder(cli)
    cli.write("rules/wrong.yml", FAILING_RULE)
    result = cli.run("rules", "test", folder, "--quiet")
    one_error(result, 3, "1 test failed")
    assert result.out.splitlines() == [
        "FAIL  test.wrong-expectation  'team b alone raises nothing': expected 5 alert(s), got 0",
        "2 rules, 4 tests: 3 passed, 1 failed, 0 errors.",
    ]
    shown = cli.run("rules", "test", folder, "--json")
    assert shown.code == 3 and shown.json()["failed"] == 1


def test_rules_test_fails_with_status_3_for_an_invalid_file_and_notes_untested_rules(tmp_path):
    cli = Cli(tmp_path)
    cli.write("rules/broken.yml", BAD_RULE)
    cli.write("rules/untested.yml", RULE.split("tests:")[0])
    result = cli.run("rules", "test", str(tmp_path / "rules"))
    assert result.code == 3
    assert result.err.splitlines() == [
        "note: 1 rule has no inline test: test.team-a-seen",
        "trailgrep: 1 rule problem found. The lines above say which.",
    ]
    assert result.out.splitlines()[-1] == "1 rule, 0 tests: 0 passed, 0 failed, 1 error."
    one_error(cli.run("rules", "test", str(tmp_path / "nope")), 2, "No such file or folder")


# ---------------------------------------------------------------- list, enable, disable


def test_rules_list_filters_by_status_severity_and_tag(tmp_path):
    cli = Cli(tmp_path)
    assert cli.ok("rules", "list").out.startswith("No rule matches.")
    cli.ok("rules", "sync", rules_folder(cli))
    row = cli.ok("rules", "list").out.splitlines()[1]
    assert row.split()[0] == "test.team-a-seen" and " high " in row and " staging " in row
    assert len(cli.ok("rules", "list", "--status", "staging", "--severity", "high", "--tag",
                      "attack.t1078", "--json").json()["items"]) == 1
    assert cli.ok("rules", "list", "--status", "active", "--json").json()["items"] == []
    assert cli.ok("rules", "list", "--tag", "nope", "--json").json()["items"] == []


def test_rules_list_fails_with_the_servers_message_and_refuses_bad_filters(tmp_path):
    refused(denied_cli(tmp_path), "rules", "list")
    one_error(Cli(tmp_path).run("rules", "list", "--status", "asleep"), 2,
              "invalid choice: 'asleep'")


def test_rules_enable_and_disable(tmp_path):
    cli = Cli(tmp_path)
    cli.ok("rules", "sync", rules_folder(cli))
    on = cli.ok("rules", "enable", "test.team-a-seen")
    assert on.out == "Enabled the rule test.team-a-seen: it is active.\n"
    assert cli.ok("rules", "list", "--status", "active", "--json").json()["items"][0]["id"] == \
        "test.team-a-seen"
    off = cli.ok("rules", "disable", "test.team-a-seen")
    assert off.out == "Disabled the rule test.team-a-seen: it is paused.\n"
    assert cli.ok("rules", "disable", "test.team-a-seen").out == \
        "The rule test.team-a-seen is paused already.\n"
    assert cli.ok("rules", "enable", "test.team-a-seen", "--json").json()["status"] == "active"


def test_rules_enable_and_disable_fail_for_an_unknown_rule(tmp_path):
    cli = Cli(tmp_path)
    for command in ("enable", "disable"):
        result = cli.run("rules", command, "test.nope")
        one_error(result, 1, "No such rule.", "test.nope")
        assert result.out == ""
        one_error(cli.run("rules", command), 2, "the following arguments are required: id")


def test_rules_enable_refuses_a_rule_whose_tests_fail(tmp_path):
    cli = Cli(tmp_path)
    with session(cli) as client:
        client.rules.create(FAILING_RULE)
    result = cli.run("rules", "enable", "test.wrong-expectation")
    assert result.code == 1 and result.err.startswith("trailgrep: ") and result.out == ""
    assert cli.ok("rules", "list", "--json").json()["items"][0]["status"] == "staging"


# ------------------------------------------------------------------------------ sync


def test_rules_sync_applies_a_folder_and_prunes_what_is_gone(tmp_path):
    cli = Cli(tmp_path)
    folder = rules_folder(cli)
    dry = cli.ok("rules", "sync", folder, "--dry-run")
    assert dry.out.startswith("Dry run of %s: would create 1, update 0 and delete 0 rules"
                              % folder)
    assert cli.ok("rules", "list", "--json").json()["items"] == []

    first = cli.ok("rules", "sync", folder)
    assert first.out.splitlines() == [
        "Synced %s: 1 created, 0 updated, 0 deleted, 0 unchanged." % folder,
        "  created  test.team-a-seen"]
    assert cli.ok("rules", "sync", folder).out == \
        "Synced %s: 0 created, 0 updated, 0 deleted, 1 unchanged.\n" % folder

    cli.write("rules/team-b.yml", RULE.replace("test.team-a-seen", "test.team-b-seen"))
    os.remove(os.path.join(folder, "team-a.yml"))
    kept = cli.ok("rules", "sync", folder, "--no-prune", "--json").json()
    assert (kept["created"], kept["deleted"]) == (1, 0)
    pruned = cli.ok("rules", "sync", folder, "--json").json()
    assert (pruned["created"], pruned["deleted"], pruned["unchanged"]) == (0, 1, 1)
    assert [item["id"] for item in cli.ok("rules", "list", "--json").json()["items"]] == \
        ["test.team-b-seen"]


def test_rules_sync_takes_an_archive_and_skips_hidden_folders_and_links(tmp_path):
    cli = Cli(tmp_path)
    folder = rules_folder(cli)
    cli.write("rules/.git/config.yml", BAD_RULE)            # not a rule: a hidden folder
    os.symlink(os.path.join(folder, "team-a.yml"), os.path.join(folder, "link.yml"))
    assert cli.ok("rules", "sync", folder, "--json").json()["created"] == 1

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("repo-main/rules/team-c.yml",
                         RULE.replace("test.team-a-seen", "test.team-c-seen"))
    path = tmp_path / "rules.zip"
    path.write_bytes(buffer.getvalue())
    zipped = cli.ok("rules", "sync", str(path), "--no-prune", "--json").json()
    assert zipped["changes"]["created"] == ["test.team-c-seen"]


def test_rules_sync_clones_a_git_url_with_the_injected_runner(tmp_path):
    commands = []

    def fake_git(command, cwd=None):
        commands.append(list(command))
        if command[1] == "clone":
            target = command[-1]
            os.makedirs(os.path.join(target, "rules"))
            with open(os.path.join(target, "rules", "team-a.yml"), "w") as handle:
                handle.write(RULE)
            os.makedirs(os.path.join(target, ".git"))
            return ""
        return "0123abcd\n"

    cli = Cli(tmp_path, run=fake_git)
    url = "https://git.example.com/security/rules.git"
    result = cli.ok("rules", "sync", url, "--ref", "main", "--json").json()
    assert (result["created"], result["commit"]) == (1, "0123abcd")
    clone = commands[0]
    assert clone[:6] == ["git", "clone", "--quiet", "--depth", "1", "--branch"]
    assert clone[6:9] == ["main", "--", url]
    assert not os.path.exists(clone[-1])                   # the scratch checkout is gone
    assert commands[1][:2] == ["git", "-C"] and commands[1][-2:] == ["rev-parse", "HEAD"]

    def no_git(command, cwd=None):
        raise CliError("git could not be run: No such file or directory")

    broken = Cli(tmp_path / "other", run=no_git).run("rules", "sync", url)
    one_error(broken, 1, "git could not be run")


def test_rules_sync_refuses_everything_when_one_rule_is_invalid(tmp_path):
    cli = Cli(tmp_path)
    folder = rules_folder(cli)
    cli.write("rules/broken.yml", BAD_RULE)
    result = cli.run("rules", "sync", folder)
    one_error(result, 1, "nothing was changed")
    assert result.out.splitlines()[0] == \
        "ERROR broken.yml: `severity`: must be one of info, low, medium, high, critical"
    assert cli.ok("rules", "list", "--json").json()["items"] == []
    quiet = cli.run("rules", "sync", folder, "--json")
    assert quiet.code == 1 and quiet.out == ""


def test_rules_sync_refuses_sources_it_cannot_read(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("rules", "sync", str(tmp_path / "nope")), 2, "No such folder",
              "a git URL such as")
    (tmp_path / "empty").mkdir()
    one_error(cli.run("rules", "sync", str(tmp_path / "empty")), 2, "No rule file")
    one_error(cli.run("rules", "sync", cli.write("notes.txt", "x")), 2, "not a .zip, .tar")
    one_error(cli.run("rules", "sync", rules_folder(cli), "--ref", "main"), 2,
              "--ref goes with a git URL")
    one_error(cli.run("rules", "sync", "ext::sh -c id"), 2, "No such folder")
    one_error(cli.run("rules", "sync"), 2, "the following arguments are required: source")


def test_the_tarball_of_a_folder_holds_only_rule_files(tmp_path):
    from trailgrep.cli.commands.detect import _pack_folder
    cli = Cli(tmp_path)
    folder = rules_folder(cli)
    cli.write("rules/aws/root.yaml", RULE)
    cli.write("rules/README.md", "notes")
    cli.write("rules/.github/workflows/ci.yml", "x: 1")
    data, count = _pack_folder(folder)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        assert sorted(archive.getnames()) == ["aws/root.yaml", "team-a.yml"]
    assert count == 2


# ---------------------------------------------------------------------- import-sigma


def test_rules_import_sigma_prints_or_writes_the_converted_rules(tmp_path):
    cli = Cli(tmp_path)
    sigma = cli.write("sigma/console-login.yml", SIGMA)
    printed = cli.ok("rules", "import-sigma", sigma)
    assert "id: sigma.console-login-5b2c2f0e" in printed.out
    assert "_type=aws:cloudtrail" in printed.out
    assert printed.err == "converted 1, refused 0\n"

    out = str(tmp_path / "converted")
    written = cli.ok("rules", "import-sigma", str(tmp_path / "sigma"), "--out", out)
    target = os.path.join(out, "sigma.console-login-5b2c2f0e.yml")
    assert written.out == "" and written.err.splitlines()[0] == "wrote %s" % target
    assert cli.ok("rules", "validate", out).out == "1 rule file checked: 1 valid, 0 not valid.\n"

    typed = cli.ok("rules", "import-sigma", sigma, "--source-type", "custom:json", "--json")
    assert typed.json()["rules"][0]["rule"]["query"].startswith("_type=custom:json")


def test_rules_import_sigma_fails_for_missing_input_and_kept_files(tmp_path):
    cli = Cli(tmp_path)
    missing = cli.run("rules", "import-sigma", str(tmp_path / "nope"))
    one_error(missing, 2, "No such file or folder")
    assert missing.out == ""
    (tmp_path / "empty").mkdir()
    one_error(cli.run("rules", "import-sigma", str(tmp_path / "empty")), 2,
              "The Sigma rules could not be read", "no .yml or .yaml file was found")

    sigma = cli.write("sigma/console-login.yml", SIGMA)
    out = str(tmp_path / "converted")
    cli.ok("rules", "import-sigma", sigma, "--out", out)
    kept = cli.run("rules", "import-sigma", sigma, "--out", out)
    assert kept.code == 1
    assert kept.err.splitlines()[0].startswith("kept ")
    assert kept.err.splitlines()[-1] == \
        "trailgrep: Some rules were refused, kept or need a check. The lines above say which."
    assert cli.ok("rules", "import-sigma", sigma, "--out", out, "--force").err.startswith("wrote ")


# -------------------------------------------------------------------------- backtest


def test_rules_backtest_reports_what_a_rule_file_would_have_raised(tmp_path):
    cli = Cli(tmp_path)
    path = cli.write("rules/team-a.yml", RULE)
    result = cli.ok("rules", "backtest", path, "--start", "-1h", "--end", "now")
    assert result.out.splitlines() == [
        "Rule test.team-a-seen from 2026-12-24T09:00:00Z to 2026-12-24T10:00:00Z (replay).",
        "It would have raised 1 alert (0 more suppressed as repeats) from 3 events read.",
        "",
        "DAY         ALERTS  SUPPRESSED",
        "2026-12-24  1       0",
    ]
    shown = cli.ok("rules", "backtest", path, "--start", "2026-12-24T09:00:00Z", "--end",
                   "2026-12-24T10:00:00Z", "--json").json()
    assert (shown["would_raise"], shown["events_scanned"]) == (1, 3)
    assert cli.ok("rules", "list", "--json").json()["items"] == []     # nothing was saved

    cli.ok("rules", "sync", str(tmp_path / "rules"))
    stored = cli.ok("rules", "backtest", "test.team-a-seen", "--start", "-1h", "--end", "now")
    assert "It would have raised 1 alert" in stored.out


def test_rules_backtest_fails_for_bad_rules_and_ranges(tmp_path):
    cli = Cli(tmp_path)
    bad = cli.write("rules/broken.yml", BAD_RULE)
    invalid = cli.run("rules", "backtest", bad, "--start", "-1h", "--end", "now")
    one_error(invalid, 1, "The rule is not valid:", "`severity`", "trailgrep rules validate")
    assert invalid.out == ""
    one_error(cli.run("rules", "backtest", "test.nope", "--start", "-1h", "--end", "now"), 1,
              "No such rule.")
    one_error(cli.run("rules", "backtest", str(tmp_path / "nope.yml"), "--start", "-1h",
                      "--end", "now"), 2, "No such rule file")
    good = cli.write("rules/team-a.yml", RULE)
    one_error(cli.run("rules", "backtest", good, "--start", "now", "--end", "-1h"), 2,
              "--start must be before --end")
    one_error(cli.run("rules", "backtest", good, "--end", "now"), 2,
              "the following arguments are required: --start")


# ----------------------------------------------------------------------------- packs


def test_packs_list_and_install(tmp_path):
    cli = Cli(tmp_path)
    packs = {item["id"]: item for item in cli.ok("packs", "list", "--json").json()["items"]}
    assert packs["github"]["status"] == "available" and packs["github"]["rule_count"] > 10
    assert cli.ok("packs", "list").out.splitlines()[0].split()[:4] == \
        ["ID", "NAME", "VERSION", "RULES"]
    count = packs["github"]["rule_count"]
    installed = cli.ok("packs", "install", "github")
    assert installed.out == ("Installed the pack github: %d rules created as staging, 0 updated, "
                             "0 unchanged.\n" % count)
    again = cli.ok("packs", "install", "github", "--json").json()
    assert len(again["unchanged"]) == count and not again["created"]
    assert len(cli.ok("rules", "list", "--status", "staging", "--json").json()["items"]) == count


PACK_RULE = "id: acme.%s\nname: Rule %s\nseverity: low\nquery: %s\nwindow: 15m\nevery: 5m\n"


def pack_rule(cli, name, query="team=a"):
    return cli.write("packs/acme/%s.yaml" % name, PACK_RULE % (name, name, query))


def test_an_upgrade_says_what_happened_to_the_rules_the_pack_dropped(tmp_path, monkeypatch):
    """A pack of four rules in a temp folder is installed, two of its rules are edited
    here, and the pack then drops two rules, changes one and gains one."""
    cli = Cli(tmp_path)
    cli.write("packs/acme/pack.yaml", 'id: acme\nname: "Acme"\ndescription: "A test pack."\n'
              'version: 1\nsource_types:\n  - "custom:json"\nmaintainer: Tests\n')
    paths = dict((name, pack_rule(cli, name)) for name in ("one", "two", "three", "four"))
    monkeypatch.setenv("TRAILGREP_RULES_DIR", str(tmp_path / "packs"))

    assert cli.ok("packs", "list").out.splitlines()[1].split() == \
        ["acme", "Acme", "1", "4", "available", "-", "-", "custom:json"]
    assert cli.ok("packs", "install", "acme").out == \
        "Installed the pack acme: 4 rules created as staging, 0 updated, 0 unchanged.\n"
    fresh = cli.ok("packs", "list")
    assert fresh.out.splitlines()[1].split() == \
        ["acme", "Acme", "1", "4", "installed", "1", "no", "custom:json"]
    assert fresh.err == ""

    with session(cli) as client:
        for name in ("two", "four"):      # edited here; the pack's label stays on them
            text = client.rules.get("acme.%s" % name)["yaml"]
            client.rules.update("acme.%s" % name, text.replace("severity: low",
                                                               "severity: high"))
    os.remove(paths["one"])               # dropped, never edited
    os.remove(paths["two"])               # dropped, edited here
    pack_rule(cli, "three", "team=b")     # changed by the pack
    pack_rule(cli, "five")                # new in the pack

    behind = cli.ok("packs", "list")
    row = behind.out.splitlines()[1]
    assert row.split()[:6] == ["acme", "Acme", "1", "3", "update_available", "1"]
    assert "  1 new, 1 changed, 2 removed  " in row
    assert behind.err.startswith("note: OUTDATED counts what `trailgrep packs install <id>` "
                                 "would do:")
    listed = cli.ok("packs", "list", "--json").json()["items"][0]
    assert listed["update_available"] is True
    assert listed["update"] == {"new": 1, "changed": 1, "removed": 2}

    upgraded = cli.ok("packs", "install", "acme")
    assert upgraded.out.splitlines() == [
        "Installed the pack acme: 1 rules created as staging, 1 updated, 0 unchanged.",
        "1 rule was edited here and kept. Pass --force to replace them with the shipped "
        "ones.",
        "1 rule the pack no longer ships was deleted, because nobody had edited it: "
        "acme.one. The alerts it opened stay.",
        "1 rule the pack no longer ships was kept and paused, because somebody edited it "
        "here: acme.two. From now on installs leave it alone."]
    assert "left in place" not in upgraded.out
    with session(cli) as client:
        rules = {rule["id"]: rule["status"] for rule in client.rules.iter()}
    assert rules == {"acme.two": "paused", "acme.three": "staging", "acme.four": "staging",
                     "acme.five": "staging"}, "acme.one is gone, acme.two is paused"

    after = cli.ok("packs", "list")
    assert after.out.splitlines()[1].split() == \
        ["acme", "Acme", "1", "3", "installed", "1", "no", "custom:json"]
    assert after.err == ("note: 1 rule that a pack no longer ships was kept, paused, because "
                         "it was edited here. `trailgrep rules list --status paused` shows "
                         "paused rules.\n")
    again = cli.ok("packs", "install", "acme", "--json").json()
    assert (again["removed"], again["kept_modified"], again["needs_promote"]) == ([], [], [])


def test_an_upgrade_names_the_rules_it_could_not_take_out_or_keep_active(tmp_path):
    answer = {"id": "aws", "version": "2", "previous_version": "1", "created": [],
              "updated": ["aws.a", "aws.b"], "unchanged": ["aws.c"], "changed": [],
              "removed": ["aws.r%d" % number for number in range(1, 8)],
              "kept_modified": ["aws.k1", "aws.k2"], "needs_promote": ["aws.n1"],
              "demoted": ["aws.a", "aws.b"], "errors": [], "status": "installed"}
    transport = Scripted((200, answer))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    result = cli.run("packs", "install", "aws", "--api-url", API_URL, data_dir=False)
    assert result.code == 0 and result.out.splitlines() == [
        "Installed the pack aws: 0 rules created as staging, 2 updated, 1 unchanged.",
        "7 rules the pack no longer ships were deleted, because nobody had edited them: "
        "aws.r1, aws.r2, aws.r3, aws.r4, aws.r5 and 2 more (--json names them all). The "
        "alerts they opened stay.",
        "2 rules the pack no longer ships were kept and paused, because somebody edited "
        "them here: aws.k1, aws.k2. From now on installs leave them alone.",
        "1 rule the pack no longer ships was left untouched, because taking it out needs "
        "the permission rules:promote: aws.n1. The pack stays outdated until someone with "
        "that permission installs it.",
        "2 active rules went back to staging, because the upgrade rewrote them and keeping "
        "a rule active needs the permission rules:promote: aws.a, aws.b."]
    assert transport.calls[-1]["body"] == {"status": "staging", "force": False}
    as_json = cli.run("packs", "install", "aws", "--json", "--api-url", API_URL,
                      data_dir=False)
    assert as_json.json() == answer

    # The list of a server from before the counts, and a pack whose version alone moved.
    older = {"id": "aws", "name": "AWS", "version": "2", "rule_count": 3,
             "status": "update_available", "installed_version": "1",
             "outdated": ["aws.a", "aws.b"], "source_types": ["aws:cloudtrail"]}
    labels = dict(older, id="okta", outdated=[], update_available=True,
                  update={"new": 0, "changed": 0, "removed": 0})
    transport = Scripted((200, {"items": [older, labels]}))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    rows = cli.run("packs", "list", "--api-url", API_URL, data_dir=False).out.splitlines()
    assert rows[1].split()[5:8] == ["1", "2", "changed"]
    assert rows[2].split()[5:7] == ["1", "yes"]


def test_packs_install_fails_for_an_unknown_pack(tmp_path):
    cli = Cli(tmp_path)
    result = cli.run("packs", "install", "nope")
    one_error(result, 1, "No such rule pack.")
    assert result.out == ""
    one_error(cli.run("packs", "install", "github", "--status", "loud"), 2, "invalid choice")
    refused(denied_cli(tmp_path / "remote"), "packs", "list")

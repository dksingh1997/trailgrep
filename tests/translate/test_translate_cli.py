"""`python3 -m trailgrep.translate`: the command line over the translators."""

import io
import json
import os
import subprocess
import sys
import zipfile

import yaml

from trailgrep.query import parse
from trailgrep.rulepacks.check import check_rule
from trailgrep.translate.cli import main, sigma_files

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                   "src")

LOGIN = """
title: Console login without MFA
id: 5a3e1f7c-1111-4222-8333-444455556666
logsource: {product: aws, service: cloudtrail}
detection:
  selection:
    eventName: ConsoleLogin
    additionalEventData.MFAUsed: 'No'
  condition: selection
level: high
"""
NEEDS_LIST = """
title: Needs a list
logsource: {product: aws, service: cloudtrail}
detection:
  selection:
    userIdentity.userName|expand: '%admins%'
  condition: selection
level: low
"""
LOGIN_FILE = "sigma.console-login-without-mfa-5a3e1f7c.yml"


def run(*argv, **kwargs):
    out, err = io.StringIO(), io.StringIO()
    stdin = io.StringIO(kwargs.get("stdin", ""))
    status = main(list(argv), out, err, stdin)
    return status, out.getvalue(), err.getvalue()


def rules_folder(tmp_path, with_refusal=True):
    folder = tmp_path / "sigma"
    (folder / "cloud").mkdir(parents=True)
    (folder / "cloud" / "login.yml").write_text(LOGIN, encoding="utf-8")
    if with_refusal:
        (folder / "list.yaml").write_text(NEEDS_LIST, encoding="utf-8")
    (folder / "README.md").write_text("not a rule", encoding="utf-8")
    return folder


def test_query_prints_the_query_and_keeps_notes_apart():
    status, out, err = run("query", "--from", "spl",
                           "index=aws eventName=ConsoleLogin | stats count by user")
    assert status == 0
    assert parse(out) == parse('_index=aws eventName:"ConsoleLogin" '
                               '| where lower(eventName) == "consolelogin" '
                               "| stats count() by user")
    assert "note: `field=value` ignores case in SPL" in err
    assert "read as" not in err


def test_query_detects_the_language_and_reads_standard_input():
    status, out, err = run("query", stdin="@index=aws eventName: ConsoleLogin | count")
    assert status == 0
    assert out == "_index=aws eventName:ConsoleLogin\n| stats count()\n"
    assert "read as: scanner" in err


def test_query_options():
    status, out, _err = run("query", "--from", "spl", "--case-sensitive", "user=alice")
    assert (status, out) == (0, 'user="alice"\n')
    status, out, err = run("query", "--from", "spl", "index=web earliest=-4h error")
    assert out == "_index=web error\n" and "time range: start=-4h\n" in err
    status, out, err = run("query", "--from", "spl", "index=web earliest=-24h latest=now error")
    assert out == "_index=web error\n" and "time range: start=-1d end=now\n" in err
    status, out, err = run("query", "--from", "spl", "index=web error")
    assert "time range" not in err


def test_query_that_leaves_something_out_exits_with_1():
    status, out, err = run("query", "--from", "spl", "index=web | transaction session_id")
    assert status == 1 and out == "_index=web\n"
    assert "not translated: the command `transaction`." in err


def test_query_that_cannot_be_read_exits_with_2():
    status, out, err = run("query", "--from", "spl", 'index=web user="x')
    assert status == 2 and out == ""
    assert err == "error: a double quote is never closed (at character 17)\n"


def test_query_as_json():
    status, out, _err = run("query", "--json", "--from", "spl", "error | stats count")
    data = json.loads(out)
    assert status == 0 and data["query"] == "error\n| stats count()" and data["complete"]


def test_a_sigma_rule_through_query_prints_the_rule():
    status, out, err = run("query", stdin=LOGIN)
    assert status == 0 and "read as: sigma" in err
    assert parse(out)                       # one rule: the query itself is printed
    status, out, _err = run("query", "--source-type", "x:y", "--index", "z", stdin=LOGIN)
    assert out.startswith("_index=z _type=x:y ")


def test_sigma_writes_one_rule_file_per_rule(tmp_path):
    folder = rules_folder(tmp_path)
    out_dir = tmp_path / "converted"
    status, out, err = run("sigma", str(folder), "--out", str(out_dir))
    assert status == 1                       # one rule was refused
    assert out == ""
    assert os.listdir(str(out_dir)) == [LOGIN_FILE]
    assert "wrote %s" % os.path.join(str(out_dir), LOGIN_FILE) in err
    assert "refused Needs a list (%s): the `expand` modifier" % os.path.join(
        str(folder), "list.yaml") in err
    assert err.endswith("converted 1, refused 1\n")
    path = str(out_dir / LOGIN_FILE)
    rule = yaml.safe_load(open(path, encoding="utf-8"))
    assert rule["id"] == "sigma.console-login-without-mfa-5a3e1f7c"
    assert rule["status"] == "staging" and rule["origin"] == "sigma"
    assert sorted(problem.message for problem in check_rule(path)) == [
        "needs at least one test that expects an alert",
        "needs at least one test that expects no alert"]


def test_sigma_does_not_replace_a_rule_file_unless_forced(tmp_path):
    folder = rules_folder(tmp_path, with_refusal=False)
    out_dir = tmp_path / "converted"
    assert run("sigma", str(folder), "--out", str(out_dir))[0] == 0
    path = out_dir / LOGIN_FILE
    path.write_text("edited by hand\n", encoding="utf-8")
    status, _out, err = run("sigma", str(folder), "--out", str(out_dir))
    assert status == 1 and "it already exists (use --force to replace it)" in err
    assert path.read_text(encoding="utf-8") == "edited by hand\n"
    assert run("sigma", str(folder), "--out", str(out_dir), "--force")[0] == 0
    assert path.read_text(encoding="utf-8").startswith("# Converted from a Sigma rule")


def test_sigma_without_out_prints_the_rule_files(tmp_path):
    folder = rules_folder(tmp_path, with_refusal=False)
    status, out, err = run("sigma", str(folder / "cloud" / "login.yml"), "--case-sensitive")
    assert status == 0 and err == "converted 1, refused 0\n"
    rule = yaml.safe_load(out)
    assert rule["query"] == ('_type=aws:cloudtrail eventName="ConsoleLogin" '
                             'additionalEventData.MFAUsed="No"')


def test_sigma_reads_zip_archives_and_prints_json(tmp_path):
    archive = tmp_path / "rules.zip"
    with zipfile.ZipFile(str(archive), "w") as handle:
        handle.writestr("a/login.yml", LOGIN)
        handle.writestr("a/list.yml", NEEDS_LIST)
    status, out, _err = run("sigma", str(archive), "--json")
    data = json.loads(out)
    assert status == 1
    assert [entry["file"] for entry in data["rules"]] == ["a/login.yml"]
    assert [entry["title"] for entry in data["refused"]] == ["Needs a list"]
    assert data["written"] == [] and data["skipped"] == []


def test_sigma_errors(tmp_path):
    status, _out, err = run("sigma", str(tmp_path / "missing"))
    assert status == 2 and "there is no file or folder named" in err
    empty = tmp_path / "empty"
    empty.mkdir()
    status, _out, err = run("sigma", str(empty))
    assert status == 2 and "no .yml or .yaml file was found" in err


def test_sigma_files_walks_folders_in_order(tmp_path):
    folder = rules_folder(tmp_path)
    files, archives = sigma_files([str(folder)])
    assert [os.path.relpath(name, str(folder)) for name, _text in files] == [
        "list.yaml", os.path.join("cloud", "login.yml")]
    assert archives == []


def test_no_command_prints_help():
    status, out, err = run()
    assert status == 2 and out == "" and "usage:" in err


def test_the_module_runs_as_a_program():
    env = dict(os.environ, PYTHONPATH=SRC)
    done = subprocess.run(
        [sys.executable, "-m", "trailgrep.translate", "query", "--from", "spl", "status=404"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, universal_newlines=True)
    assert (done.returncode, done.stdout) == (0, "status=404\n")


# ---------------------------------------------------------------------------- rules


TRAIL = """
name: CloudTrail logging stopped
enabled: Active
description: Someone stopped or deleted a trail.
severity: High
query_text: |
  %ingest.source_type="aws:cloudtrail"
  eventName: (StopLogging DeleteTrail)
  | count by userIdentity.arn
time_range_s: 900
run_frequency_s: 300
alert_per_row: true
tests:
  - name: One call is enough
    now_timestamp: "2026-12-20T10:04:00Z"
    dataset_inline: |
      {"@scnr.datetime": "2026-12-20T10:00:00Z", "@scnr.source_type": "aws:cloudtrail", "eventName": "StopLogging", "userIdentity": {"arn": "arn:aws:iam::111122223333:user/dana"}}
    expected_detection_result: true
  - name: Other calls are ignored
    now_timestamp: "2026-12-20T10:04:00Z"
    dataset_inline: |
      {"@scnr.datetime": "2026-12-20T10:00:00Z", "@scnr.source_type": "aws:cloudtrail", "eventName": "DescribeTrails", "userIdentity": {"arn": "arn:aws:iam::111122223333:user/dana"}}
    expected_detection_result: false
"""
NOISY = """
name: Hosts with many server errors
severity: Low
query_text: status >= 500 | count by host | sort -host
time_range_s: 3600
run_frequency_s: 600
"""
TRAIL_FILE = "imported.cloudtrail-logging-stopped.yml"


def old_rules(tmp_path, with_refusal=True):
    folder = tmp_path / "old-rules"
    folder.mkdir()
    (folder / "trail.yml").write_text(TRAIL, encoding="utf-8")
    if with_refusal:
        (folder / "noisy.yml").write_text(NOISY, encoding="utf-8")
    return folder


def test_rules_writes_one_file_per_rule_and_names_the_refusals(tmp_path):
    folder, out_dir = old_rules(tmp_path), tmp_path / "converted"
    status, out, err = run("rules", str(folder), "--out", str(out_dir), "--status", "staging")
    assert status == 1 and out == ""
    assert os.listdir(str(out_dir)) == [TRAIL_FILE]
    assert "wrote %s" % (out_dir / TRAIL_FILE) in err
    assert "refused Hosts with many server errors (%s): the stage `sort`" % (
        folder / "noisy.yml") in err
    assert err.endswith("converted 1, refused 1\n")
    path = str(out_dir / TRAIL_FILE)
    rule = yaml.safe_load(open(path, encoding="utf-8"))
    assert rule["status"] == "staging" and rule["origin"] == "scanner"
    assert rule["group_by"] == ["userIdentity.arn"]
    parse(rule["query"])
    assert check_rule(path) == []


def test_rules_keeps_the_status_of_the_rule_without_the_option(tmp_path):
    folder = old_rules(tmp_path, with_refusal=False)
    status, out, err = run("rules", str(folder / "trail.yml"))
    assert status == 0 and err == "converted 1, refused 0\n"
    assert out.startswith("# Converted from a Scanner detection rule: CloudTrail logging stopped")
    assert yaml.safe_load(out)["status"] == "active"


def test_rules_keeps_an_existing_file_unless_forced(tmp_path):
    folder, out_dir = old_rules(tmp_path, with_refusal=False), tmp_path / "converted"
    assert run("rules", str(folder), "--out", str(out_dir))[0] == 0
    path = out_dir / TRAIL_FILE
    path.write_text("mine\n", encoding="utf-8")
    status, _out, err = run("rules", str(folder), "--out", str(out_dir))
    assert status == 1 and "kept %s: it already exists" % path in err
    assert path.read_text(encoding="utf-8") == "mine\n"
    status, _out, err = run("rules", str(folder), "--out", str(out_dir), "--force")
    assert status == 0 and "wrote %s" % path in err
    assert path.read_text(encoding="utf-8") != "mine\n"


def test_rules_as_json_and_with_plain_equals(tmp_path):
    folder = tmp_path / "old-rules"
    folder.mkdir()
    (folder / "admin.yml").write_text(
        "name: Admin sign-in\nseverity: Medium\nquery_text: user.name = admin\n",
        encoding="utf-8")
    status, out, _err = run("rules", str(folder), "--json")
    data = json.loads(out)
    assert status == 0 and data["refused"] == [] and data["written"] == []
    assert data["rules"][0]["source"] == str(folder / "admin.yml")
    assert "| where lower(user.name)" in data["rules"][0]["rule"]["query"]
    status, out, _err = run("rules", str(folder), "--json", "--case-sensitive")
    assert json.loads(out)["rules"][0]["rule"]["query"] == 'user.name="admin"\n'


def test_rules_with_the_same_name_in_two_files_get_their_own_ids(tmp_path):
    folder, out_dir = tmp_path / "old-rules", tmp_path / "converted"
    folder.mkdir()
    for name in ("a.yml", "b.yml"):
        (folder / name).write_text(
            "name: Admin sign-in\nseverity: Low\nquery_text: 'user.name: admin'\n",
            encoding="utf-8")
    status, _out, _err = run("rules", str(folder), "--out", str(out_dir))
    assert status == 0
    assert sorted(os.listdir(str(out_dir))) == ["imported.admin-sign-in-2.yml",
                                                "imported.admin-sign-in.yml"]


def test_rules_reports_a_file_that_is_not_yaml_and_converts_the_rest(tmp_path):
    folder = old_rules(tmp_path, with_refusal=False)
    (folder / "broken.yml").write_text("name: [unclosed\n", encoding="utf-8")
    status, out, err = run("rules", str(folder))
    assert status == 1 and "the text is not valid YAML" in err
    assert "refused %s: " % (folder / "broken.yml") in err
    assert err.endswith("converted 1, refused 1\n") and "id: imported." in out


def test_rules_errors(tmp_path):
    status, _out, err = run("rules", str(tmp_path / "missing"))
    assert status == 2 and "there is no file or folder named" in err
    empty = tmp_path / "empty"
    empty.mkdir()
    status, _out, err = run("rules", str(empty))
    assert status == 2 and "no .yml or .yaml file was found" in err
    archive = tmp_path / "rules.zip"
    with zipfile.ZipFile(str(archive), "w") as handle:
        handle.writestr("a.yml", TRAIL)
    status, _out, err = run("rules", str(archive))
    assert status == 2 and "not zip archives" in err


def test_rules_prints_a_check_line_for_a_test_whose_outcome_changed(tmp_path):
    folder = tmp_path / "old-rules"
    folder.mkdir()
    (folder / "denied.yml").write_text("""
name: Denied message
severity: Low
query_text: 'message: denied'
tests:
  - name: wrong expectation
    now_timestamp: "2026-12-20T10:00:30Z"
    dataset_inline: '{"@scnr.datetime": "2026-12-20T10:00:00Z", "message": "ok"}'
    expected_detection_result: true
""", encoding="utf-8")
    status, out, err = run("rules", str(folder))
    assert status == 1
    assert ("check Denied message: The test `wrong expectation` expects a detection and "
            "the converted rule raises 0 alerts") in err
    assert "# Check: The test `wrong expectation` expects a detection" in out

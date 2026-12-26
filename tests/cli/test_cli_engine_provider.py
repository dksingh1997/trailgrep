"""`--engine` and `TRAILGREP_ENGINE` on the command line: which search engine provider a
command uses, and what is said when the name is wrong."""

import os

from cli_testlib import Cli, one_error


def served_by(tmp_path):
    calls = []
    cli = Cli(tmp_path, serve_main=lambda argv, env=None, out=None: calls.append(list(argv)) or 0)
    return cli, calls


def test_serve_hands_the_provider_and_its_address_to_the_server(tmp_path):
    cli, calls = served_by(tmp_path)
    cli.ok("serve", "--engine", "quickwit")
    assert calls[0] == ["serve", "--data-dir", cli.data_dir, "--engine", "quickwit"]
    cli.ok("serve", "--engine", "quickwit", "--engine-url", "http://10.0.0.7:7280")
    assert calls[1][3:] == ["--engine-url", "http://10.0.0.7:7280", "--engine", "quickwit"]
    cli.ok("serve")
    assert calls[2] == ["serve", "--data-dir", cli.data_dir], \
        "nothing is handed on when nothing is given: the server reads its own settings"


def test_config_show_says_where_the_provider_comes_from(tmp_path):
    cli = Cli(tmp_path)
    rows = {row["name"]: row for row in cli.ok("config", "show", "--json").json()["settings"]}
    assert (rows["engine"]["value"], rows["engine"]["from"]) == ("chunk", "default")
    assert rows["engine_url"]["value"] == os.path.join(cli.data_dir, "chunks")
    assert rows["engine_url"]["from"] == "default"
    rows = {row["name"]: row for row in
            cli.ok("--engine", "quickwit", "config", "show", "--json").json()["settings"]}
    assert (rows["engine"]["value"], rows["engine"]["from"]) == ("quickwit", "--engine")
    assert rows["engine_url"]["value"] == "http://127.0.0.1:7280"
    assert rows["engine_url"]["from"] == "default"


def test_doctor_names_the_engine_that_is_configured(tmp_path):
    cli = Cli(tmp_path, engine_probe=lambda url: (False, "no answer from %s" % url))
    named = [line for line in cli.run("--engine", "quickwit", "doctor").out.splitlines()
             if line.startswith("FAIL")]
    assert len(named) == 1 and "no answer from http://127.0.0.1:7280" in named[0]
    assert "Fix: Start the Quickwit node" in named[0] and "compose file" in named[0]
    assert "--engine or TRAILGREP_ENGINE" in named[0]
    # Trailgrep's own engine, when none is named: there is no node to start.
    usual = [line for line in cli.run("doctor").out.splitlines() if line.startswith("FAIL")]
    assert len(usual) == 1
    assert "no answer from %s" % os.path.join(cli.data_dir, "chunks") in usual[0]
    assert "Fix: Check that the folder or bucket the engine keeps its indexes in" in usual[0]
    assert "node" not in usual[0] and "--engine or TRAILGREP_ENGINE" in usual[0]


def test_doctor_on_the_engine_of_a_new_installation_leaves_nothing_behind(tmp_path):
    """The check of Trailgrep's own engine asks it whether it can make and write its
    folder. A check that left the folder there would have made the data directory."""
    from trailgrep.cli.context import _default_engine_probe
    cli = Cli(tmp_path, engine_probe=_default_engine_probe)
    cli.env["TRAILGREP_CHUNK_SCAN_WORKERS"] = "0"
    assert not os.path.exists(cli.data_dir)
    line = [line for line in cli.run("doctor").out.splitlines() if " engine " in line]
    assert line == ["ok    engine            %s can be read and written"
                    % os.path.join(cli.data_dir, "chunks")]
    assert not os.path.exists(cli.data_dir), "nothing was made to find that out"
    # An installation that is there keeps what it has, also an empty folder.
    os.makedirs(os.path.join(cli.data_dir, "chunks"))
    assert " can be read and written" in cli.run("doctor").out
    assert os.path.isdir(os.path.join(cli.data_dir, "chunks"))
    # A folder that cannot be made is said, with what to do.
    blocked = tmp_path / "a-file"
    blocked.write_text("x")
    failed = [line for line in cli.run("--engine-url", str(blocked / "chunks"), "doctor")
              .out.splitlines() if line.startswith("FAIL")]
    assert len(failed) == 1 and "cannot be read and written" in failed[0]


def test_the_address_of_a_service_needs_its_engine_named(tmp_path):
    """`--engine-url http://...` alone used to mean Quickwit. The engine when none is
    named now keeps a folder, so the command says what to add and does nothing."""
    cli = Cli(tmp_path)
    for argv, where in ((("--engine-url", "http://127.0.0.1:7280", "engine", "show"),
                         "--engine-url"),
                        (("engine", "show"), "TRAILGREP_ENGINE_URL")):
        env = {} if where == "--engine-url" else {where: "http://127.0.0.1:7280"}
        result = cli.run(*argv, env=env)
        one_error(result, 2, "%s is the address of a service (http://127.0.0.1:7280)" % where,
                  "no engine is named", "--engine or TRAILGREP_ENGINE", "quickwit")
        assert result.out == ""
    assert cli.run("--engine", "quickwit", "--engine-url", "http://127.0.0.1:7280",
                   "engine", "show").code == 0
    assert cli.run("engine", "show", env={"TRAILGREP_ENGINE": "quickwit",
                                          "TRAILGREP_ENGINE_URL": "http://127.0.0.1:7280"}
                   ).code == 0


def test_a_provider_nobody_knows_is_a_usage_error_that_lists_the_known_ones(tmp_path):
    cli = Cli(tmp_path)
    for argv in (("--engine", "elasticsearch", "status"),
                 ("--engine", "elasticsearch", "--engine-url", "http://127.0.0.1:1", "status"),
                 ("--engine", "elasticsearch", "serve")):
        result = cli.run(*argv)
        assert result.code == 2 and result.out == "", argv
        assert "--engine: unknown search engine provider 'elasticsearch'" in result.err
        assert "chunk, quickwit" in result.err and "opensearch" not in result.err
    assert cli.apps == [], "nothing was opened"

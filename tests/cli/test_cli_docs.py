"""The command line and SDK pages under `docs/site/` stay true.

- `docs/site/cli/reference.md` is what `trailgrep.cli.docgen` generates now.
- Every command is described on a page, and every `trailgrep ...` line in a `bash` block
  parses with the real argument parser.
- Every Python block on the SDK pages compiles, and the worked examples run, in order,
  against a data directory on the fake engine and print what the page shows.
"""

import contextlib
import io
import os
import re
import shlex

import pytest
from cli_testlib import NOW, REPO, Cli, session
from cli_trail_data import trail_events

import trailgrep.sdk
from trailgrep.cli import docgen
from trailgrep.cli.parser import build_parser, is_group, normalize, parse, walk

CLI_DOCS = os.path.join(REPO, "docs", "site", "cli")
SDK_DOCS = os.path.join(REPO, "docs", "site", "sdk")
CLI_PAGES = ["index.md", "server.md", "collect.md", "search.md", "rules.md", "alerts.md",
             "admin.md", "tools.md", "reference.md"]
SDK_PAGES = ["index.md", "examples.md"]
FENCE = re.compile(r"^```([a-z]*)\s*$")
SHELL_BREAKS = ("|", ">", ">>", "<", "&&", "||", ";")


def read(folder, name):
    with open(os.path.join(folder, name), encoding="utf-8") as handle:
        return handle.read()


def blocks(text):
    """The fenced blocks of a page, in order: `(language, first line number, text)`."""
    found, lang, start, held = [], None, 0, []
    for number, line in enumerate(text.split("\n"), 1):
        match = FENCE.match(line)
        if lang is None:
            if match:
                lang, start, held = match.group(1), number + 1, []
        elif line.strip() == "```":
            found.append((lang, start, "\n".join(held)))
            lang = None
        else:
            held.append(line)
    assert lang is None, "a code block is not closed"
    return found


def leaf_paths():
    return [path for path, command, _help in walk(build_parser()) if not is_group(command)]


# --------------------------------------------------------------------------- reference


def test_the_reference_page_is_what_docgen_writes_now():
    path = docgen.reference_path()
    assert path == os.path.join(CLI_DOCS, "reference.md")
    assert os.path.isfile(path), "run: PYTHONPATH=src python3 -m trailgrep.cli.docgen"
    with open(path, encoding="utf-8") as handle:
        stored = handle.read()
    assert stored == docgen.render(), (
        "docs/site/cli/reference.md is stale. Run: PYTHONPATH=src python3 -m trailgrep.cli.docgen")


def test_docgen_check_passes_on_a_fresh_file_and_fails_on_a_stale_one(tmp_path, capsys):
    fresh = tmp_path / "reference.md"
    assert docgen.main(["--out", str(fresh)]) == 0
    assert fresh.read_text(encoding="utf-8") == docgen.render()
    assert docgen.main(["--check", "--out", str(fresh)]) == 0
    fresh.write_text(fresh.read_text(encoding="utf-8") + "edited by hand\n", encoding="utf-8")
    capsys.readouterr()
    assert docgen.main(["--check", "--out", str(fresh)]) == 1
    assert "stale" in capsys.readouterr().err
    assert docgen.main(["--check", "--out", str(tmp_path / "missing.md")]) == 1


def test_the_reference_lists_every_command_and_every_option():
    text = read(CLI_DOCS, "reference.md")
    parser = build_parser()
    for path, command, _help in walk(parser):
        if is_group(command):
            continue
        assert "trailgrep %s" % " ".join(path) in text, path
        for action in command._actions:
            for option in action.option_strings:
                if option.startswith("--") and option != "--help":
                    assert "`%s" % option in text, (path, option)


# ------------------------------------------------------------------------------- pages


def test_every_page_exists_with_front_matter():
    for folder, names in ((CLI_DOCS, CLI_PAGES), (SDK_DOCS, SDK_PAGES)):
        assert sorted(name for name in os.listdir(folder) if name.endswith(".md")) == \
            sorted(names)
        for name in names:
            text = read(folder, name)
            head = text.split("---\n")[1]
            for key in ("title: ", "description: ", "order: "):
                assert key in head, (name, key)
            assert "<br" not in text and "<div" not in text, name


def test_every_command_is_described_on_a_group_page():
    pages = "\n".join(read(CLI_DOCS, name) for name in CLI_PAGES if name != "reference.md")
    missing = [" ".join(path) for path in leaf_paths()
               if "trailgrep %s" % " ".join(path) not in pages
               and "`%s`" % " ".join(path) not in pages]
    assert not missing, "commands no page describes: %s" % ", ".join(missing)


def commands_shown(text):
    """The `trailgrep ...` commands in the `bash` blocks of a page, as argument lists."""
    found = []
    for lang, start, body in blocks(text):
        if lang != "bash":
            continue
        for offset, line in enumerate(body.replace("\\\n", " ").split("\n")):
            words = shlex.split(line, comments=True)
            if "trailgrep" not in words[:1]:
                continue
            argv = []
            for word in words[1:]:
                if word in SHELL_BREAKS:
                    break
                argv.append(word)
            found.append((start + offset, argv))
    return found


def test_every_command_shown_in_the_pages_parses():
    parser = build_parser()
    count = 0
    for name in CLI_PAGES:
        for line, argv in commands_shown(read(CLI_DOCS, name)):
            try:
                args = parse(parser, normalize(argv))
            except SystemExit as stop:
                raise AssertionError("docs/site/cli/%s:%d: `trailgrep %s` does not parse (%s)"
                                     % (name, line, " ".join(argv), stop.code))
            assert callable(getattr(args, "run", None)), (name, line, argv)
            count += 1
    assert count >= 60


def test_the_text_blocks_show_no_traceback_and_no_private_path():
    for folder, names in ((CLI_DOCS, CLI_PAGES), (SDK_DOCS, SDK_PAGES)):
        for name in names:
            text = read(folder, name)
            assert "Traceback" not in text or name == "index.md", name
            for private in ("/Users/", "/private/tmp", "/tmp/claude", "pytest-of"):
                assert private not in text, (name, private)


# -------------------------------------------------------------------------- SDK pages


def test_every_python_block_on_the_sdk_pages_compiles():
    count = 0
    for name in SDK_PAGES:
        for lang, start, body in blocks(read(SDK_DOCS, name)):
            if lang == "python":
                compile(body, "docs/site/sdk/%s line %d" % (name, start), "exec")
                count += 1
    assert count >= 12


def run_examples(tmp_path, monkeypatch, name="examples.md"):
    """Run the Python blocks of a page in one namespace. `Client(...)` is answered by a
    data directory that holds the invented CloudTrail events, unless the block passes
    its own transport. The detection scheduler runs once after every block. Returns
    `(first line, what the block printed, the text block that follows it or None)`."""
    cli = Cli(tmp_path)
    cli.engine.create_index("cloudtrail")
    cli.engine.add("cloudtrail", trail_events(NOW))
    real = trailgrep.sdk.Client
    found = blocks(read(SDK_DOCS, name))
    results = []
    with session(cli) as client, monkeypatch.context() as patch:
        def make(*args, **options):
            return real(*args, **options) if options.get("transport") is not None else client

        patch.setattr(trailgrep.sdk, "Client", make)
        patch.setattr("tempfile.tempdir", str(tmp_path))
        namespace = {"__name__": "__main__"}
        for position, (lang, start, body) in enumerate(found):
            if lang != "python":
                continue
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                exec(compile(body, "%s line %d" % (name, start), "exec"), namespace)
            client.app.service("detect").tick(client.app.now())
            following = found[position + 1] if position + 1 < len(found) else None
            shown = following[2] if following is not None and following[0] == "text" else None
            results.append((start, printed.getvalue(), shown))
    return results


def test_the_worked_examples_run_and_print_what_the_page_shows(tmp_path, monkeypatch):
    results = run_examples(tmp_path, monkeypatch)
    assert len(results) >= 10
    for start, printed, shown in results:
        where = "docs/site/sdk/examples.md line %d" % start
        if shown is None:
            assert printed == "", "%s prints, but the page shows no output" % where
            continue
        assert printed.rstrip("\n") == shown.rstrip("\n"), where


def test_the_examples_page_uses_only_the_sdk_and_the_standard_library():
    allowed = {"csv", "json", "os", "tempfile", "trailgrep.sdk"}
    for lang, start, body in blocks(read(SDK_DOCS, "examples.md")):
        if lang != "python":
            continue
        for line in body.split("\n"):
            match = re.match(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))", line)
            if match:
                assert (match.group(1) or match.group(2)) in allowed, (start, line)


def test_the_stale_check_names_the_command_to_run(tmp_path):
    stale = tmp_path / "reference.md"
    stale.write_text("old\n", encoding="utf-8")
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        assert docgen.main(["--check", "--out", str(stale)]) == 1
    assert "trailgrep.cli.docgen" in err.getvalue()


@pytest.mark.parametrize("name", CLI_PAGES + ["../sdk/index.md", "../sdk/examples.md"])
def test_every_fence_has_a_language_the_site_builder_knows(name):
    for lang, start, _body in blocks(read(CLI_DOCS, name)):
        assert lang in ("bash", "text", "json", "yaml", "python", "query"), (name, start, lang)

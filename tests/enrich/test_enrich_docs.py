"""Runs the examples in `docs/site/transform/*.md`, so the pages cannot drift from the code.

Three kinds of fenced block are run:

- A `yaml` block with `steps` and `input` (or `inputs`): the steps are compiled and the
  event is run through them; what comes out must equal `output` (or `outputs`). `null`
  is a dropped event and a list is a fan-out. Other keys such a block may have:

      tables         lookup tables to create first: {name: {csv | jsonl | mmdb, key_column,
                     key_type}}; `mmdb` maps networks to records and is built with the
                     test-only writer
      files          {file name: text} written to the working directory
      metadata       the metadata handed to the steps
      source_type    the source type handed to `compile_steps` (for `normalize`)
      output_contains  like `output`, but the event may hold more than is listed

- A `yaml` block with `steps` and `error`: compiling must fail with exactly that message.

- A `python` block: it is executed in an empty working directory. When the next block
  on the page is a `text` block, that is what it must print. A block whose first line is
  `# Not run by the tests: ...` is skipped, and one whose first line is
  `# file: name.py` is written to that file instead, so later blocks can import it.
"""

import contextlib
import copy
import io
import os
import re
import sys

import pytest
import yaml

from enrich_mmdb_writer import build
from trailgrep.enrich.tables import LookupTableStore
from trailgrep.ingest.transforms import STEP_TYPES, TransformError, apply_steps, compile_steps

pytest.importorskip("trailgrep.query.parser")
pytest.importorskip("trailgrep.query.expr")

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PAGES = os.path.join(ROOT, "docs", "site", "transform")
METADATA = {"rule_id": "r-7", "rule": "Firewall logs", "index": "network",
            "key": "fw/2026/12/20/a.json.gz"}
EXAMPLE_KEYS = {"steps", "input", "output", "inputs", "outputs", "error", "tables", "files",
                "metadata", "source_type", "output_contains"}
_FENCE = re.compile(r"^(`{3,})\s*([a-z]*)\s*$")


def blocks(path):
    """`[(language, first line number, text)]` for every fenced block of a page."""
    found = []
    language = None
    first = 0
    lines = []
    with io.open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle.read().split("\n"), 1):
            match = _FENCE.match(line)
            if language is None:
                if match:
                    language, first, lines = match.group(2), number + 1, []
            elif match and not match.group(2):
                found.append((language, first, "\n".join(lines)))
                language = None
            else:
                lines.append(line)
    return found


def pages():
    if not os.path.isdir(PAGES):
        return []
    return sorted(name for name in os.listdir(PAGES) if name.endswith(".md"))


def examples():
    """Every runnable yaml example: `(id, data)`."""
    out = []
    for name in pages():
        for language, line, text in blocks(os.path.join(PAGES, name)):
            if language != "yaml":
                continue
            data = yaml.safe_load(text)
            if isinstance(data, dict) and "steps" in data and (
                    "input" in data or "inputs" in data or "error" in data):
                out.append(("%s:%d" % (name, line), data))
    return out


def programs():
    """Every python block: `(id, code, expected output or None)`."""
    out = []
    for name in pages():
        found = blocks(os.path.join(PAGES, name))
        for position, (language, line, text) in enumerate(found):
            if language != "python":
                continue
            expected = None
            if position + 1 < len(found) and found[position + 1][0] == "text":
                expected = found[position + 1][2]
            out.append(("%s:%d" % (name, line), text, expected))
    return out


EXAMPLES = examples()
PROGRAMS = programs()


def make_tables(store, tables):
    for name, spec in (tables or {}).items():
        options = {key: spec[key] for key in ("key_column", "key_type") if key in spec}
        if "mmdb" in spec:
            store.put(name, build(spec["mmdb"]), kind="mmdb")
        elif "jsonl" in spec:
            store.put(name, spec["jsonl"].encode("utf-8"), kind="jsonl", **options)
        else:
            store.put(name, spec["csv"].encode("utf-8"), kind="csv", **options)


def shown(value):
    return yaml.safe_dump(value, default_flow_style=None, sort_keys=False, allow_unicode=True)


def contains(actual, expected):
    """True when `actual` has everything `expected` lists (objects may hold more)."""
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            key in actual and contains(actual[key], value) for key, value in expected.items())
    return actual == expected and type(actual) is type(expected)


def test_the_pages_exist_and_have_examples():
    assert pages() == ["geoip.md", "index.md", "lookup-tables.md", "performance.md",
                       "redaction.md", "script-language.md", "steps.md",
                       "threat-intelligence.md"]
    assert len(EXAMPLES) >= len(STEP_TYPES)
    assert PROGRAMS


@pytest.mark.parametrize("data", [data for _, data in EXAMPLES],
                         ids=[name for name, _ in EXAMPLES])
def test_yaml_example(data, tmp_path, monkeypatch):
    assert set(data) <= EXAMPLE_KEYS, sorted(set(data) - EXAMPLE_KEYS)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("TRAILGREP_REDACT_KEY", "0123456789abcdef0123456789abcdef")
    store = LookupTableStore(str(tmp_path / "lookups"))
    make_tables(store, data.get("tables"))
    for name, text in (data.get("files") or {}).items():
        with io.open(str(tmp_path / name), "w", encoding="utf-8") as handle:
            handle.write(text)
    source = None
    if "source_type" in data:
        from trailgrep.sources import get_source
        source = get_source(data["source_type"])
        assert source is not None
    if "error" in data:
        with pytest.raises(TransformError) as caught:
            compile_steps(data["steps"], source, tables=store)
        assert str(caught.value) == data["error"]
        return
    steps = compile_steps(data["steps"], source, tables=store)
    metadata = data.get("metadata") or METADATA
    if "inputs" in data:
        inputs, expected = data["inputs"], data["outputs"]
        assert len(inputs) == len(expected)
    elif "output_contains" in data:
        inputs, expected = [data["input"]], None
    else:
        inputs, expected = [data["input"]], [data["output"]]
    actual = [apply_steps(steps, copy.deepcopy(event), metadata) for event in inputs]
    if expected is None:
        assert contains(actual[0], data["output_contains"]), "\n" + shown(actual[0])
        return
    for got, want in zip(actual, expected):
        assert got == want, "the example gives:\n" + shown(got)
        assert shown(got) == shown(want), "same values, other types or order:\n" + shown(got)


@pytest.mark.parametrize("code,expected", [(code, expected) for _, code, expected in PROGRAMS],
                         ids=[name for name, _, _ in PROGRAMS])
def test_python_example(code, expected, tmp_path, monkeypatch):
    first = code.split("\n", 1)[0]
    if first.startswith("# Not run by the tests:"):
        pytest.skip(first[2:])
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("TRAILGREP_DATA_DIR", str(tmp_path / "trailgrep-data"))
    monkeypatch.delenv("TRAILGREP_LOOKUP_DIR", raising=False)
    monkeypatch.syspath_prepend(str(tmp_path))
    # Files that earlier blocks of any page define are there for every block.
    for _, other, _ in PROGRAMS:
        head = other.split("\n", 1)[0]
        if head.startswith("# file: "):
            with io.open(str(tmp_path / head[8:].strip()), "w", encoding="utf-8") as handle:
                handle.write(other)
    if first.startswith("# file: "):
        compile(code, first[8:].strip(), "exec")  # it must at least be valid Python
        return
    for name in [name for name in sys.modules if name.startswith("trailgrep_docs_")]:
        del sys.modules[name]
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        exec(compile(code, "<docs example>", "exec"), {"__name__": "__main__"})
    if expected is not None:
        assert out.getvalue().rstrip("\n") == expected.rstrip("\n"), "\n" + out.getvalue()


def test_every_step_type_has_a_section_and_a_tested_example():
    path = os.path.join(PAGES, "steps.md")
    with io.open(path, encoding="utf-8") as handle:
        text = handle.read()
    used = set()
    for name, data in EXAMPLES:
        if name.startswith("steps.md:") and "error" not in data:
            used.update(step["type"] for step in data["steps"])
    for _, code, _ in PROGRAMS:
        used.update(re.findall(r"\"type\": \"([a-z_]+)\"", code))
    for kind in STEP_TYPES:
        assert re.search(r"^### `%s`" % (kind,), text, re.M), "no section for %s" % (kind,)
        assert kind in used, "no tested example for %s" % (kind,)
    for heading in re.findall(r"^### `([a-z_]+)`", text, re.M):
        assert heading in STEP_TYPES, "steps.md documents a step that does not exist: " + heading

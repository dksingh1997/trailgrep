"""Generate the documentation page of every registered source type.

    PYTHONPATH=src python3 -m trailgrep.sources.docgen --out docs/site/ingestion/sources

One Markdown page is written per source type, whoever registered it, plus `index.md`,
the catalog grouped by category. Everything on a page comes from the registry: the setup
steps, a sample event, the `ecs` fields the normalizer gives for the samples and three
example queries that were run over those samples (see `_docqueries`). The output depends
only on the registry, so two runs write the same bytes.

This module registers no source type. It sits in the package because the pages are a
view of the registry, and importing it has no side effect.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib
import json
import os
import pkgutil
import sys
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

import trailgrep.sources as registry
from trailgrep.sources import (CATEGORIES, CONNECTIONS, SourceType, get_source,
                               list_sources, reads_files)
from trailgrep.sources import _docqueries, _syslog

COMMAND = "PYTHONPATH=src python3 -m trailgrep.sources.docgen --out docs/site/ingestion/sources"
INDEX = "index.md"
# RFC 3164 lines carry no year; the parser takes it from the clock. Pages use this one.
PAGE_CLOCK = datetime(2026, 12, 24, tzinfo=timezone.utc)

CATEGORY_TITLES = {"cloud": "Cloud", "identity": "Identity", "code": "Code",
                   "endpoint": "Endpoint", "network": "Network", "saas": "SaaS",
                   "custom": "Custom"}
CONNECTION_SHORT = {"s3": "Object storage", "pull": "API polling", "push": "Push"}
CONNECTION_TEXT = {
    "s3": "log files land in object storage and Trailgrep reads them from the bucket.",
    "pull": "Trailgrep polls the vendor API on a schedule and keeps its place between polls.",
    "push": "the sender posts events to a Trailgrep receiver.",
}
#: For a source type that is pulled from an API: its records can also be read from
#: files (`reads_files`), or the vendor's own files are another source type.
FILES_TOO = ("- **Files instead of the API**: a bucket connection reads this source type "
             "too, from files that hold the same records as the API returns, one JSON "
             "object per line and unchanged, gzipped or not. The vendor writes no such "
             "files itself: a collector that you run does.")
FILES_TOO_LINK = " See [Open-source collectors](../open-source-collectors.md)."
FILES_ELSEWHERE = ("- **Files instead of the API**: not for this source type. The files "
                   "that the vendor writes to a bucket hold other records, the source "
                   "type %s, and a bucket connection of this type is refused.")
FORMAT_TEXT = {
    "jsonl": "one JSON object per line.",
    "json_array": "one JSON array of objects per file.",
    "json_concat": "JSON objects one after another, on one line or spread over many.",
    "cloudtrail": "a JSON object with a `Records` array, as CloudTrail writes it.",
    "csv": "comma-separated values; the first row names the fields.",
    "text": "plain text, one event per line.",
    "parquet": "Apache Parquet files.",
    "auto": "decided from the first bytes of the file and from its name.",
}
COMPRESSION_TEXT = {
    "auto": "gzip and zstd are recognized from the first bytes of the file; anything "
            "else is read as it is.",
    "none": "files are read as they are.",
    "gzip": "files are gzip-compressed.",
    "zstd": "files are zstd-compressed.",
}
_MAX_EXAMPLE = 60
_MAX_EXAMPLES = 3


def page_name(source_id: str) -> str:
    """File name of a source page. `:` is not safe in file names, so it becomes `-`."""
    return source_id.replace(":", "-") + ".md"


@contextlib.contextmanager
def _page_clock() -> Iterator[None]:
    saved = _syslog.clock
    _syslog.clock = lambda: PAGE_CLOCK
    try:
        yield
    finally:
        _syslog.clock = saved


def summaries() -> Dict[str, str]:
    """First paragraph of the docstring of the module that defines each source type."""
    registry.load_builtin()
    found = {}  # type: Dict[str, str]
    for info in sorted(pkgutil.iter_modules(registry.__path__), key=lambda item: item.name):
        if info.name.startswith("_"):
            continue
        module = importlib.import_module("%s.%s" % (registry.__name__, info.name))
        paragraph = " ".join((module.__doc__ or "").strip().split("\n\n")[0].split())
        if not paragraph:
            continue
        for value in vars(module).values():
            if isinstance(value, SourceType) and value.id not in found:
                found[value.id] = paragraph
    return found


def _quoted(text: str) -> str:
    """A YAML double-quoted scalar; JSON string syntax is a subset of it."""
    return json.dumps(text, ensure_ascii=False)


def _front_matter(title: str, description: str, order: int) -> List[str]:
    return ["---", "title: %s" % _quoted(title), "description: %s" % _quoted(description),
            "order: %d" % order, "---", ""]


def _fence(language: str, text: str) -> List[str]:
    marks = "```"
    while marks in text:
        marks += "`"
    return [marks + language] + text.split("\n") + [marks, ""]


def _code(text: str) -> str:
    """Inline code, or plain text when the value itself has a backtick."""
    return "`%s`" % text if "`" not in text else text


def _code_list(values: Sequence[str], joiner: str = "or") -> str:
    shown = [_code(value) for value in values]
    if len(shown) <= 1:
        return "".join(shown)
    return "%s %s %s" % (", ".join(shown[:-1]), joiner, shown[-1])


def _json(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, default=str)


def _files_too(source: SourceType, out_dir: str) -> List[str]:
    """One line for a source type that is pulled from an API: whether files of its
    records are read as well. Nothing for a type that declares files or is only pushed."""
    if "s3" in source.connection or "pull" not in source.connection:
        return []
    if source.files_instead:
        other = get_source(source.files_instead)
        named = "`%s`" % (source.files_instead,)
        if other is not None:
            named = "[%s](%s)" % (named, page_name(other.id))
        return [FILES_ELSEWHERE % (named,)]
    if not reads_files(source):
        return []
    text = FILES_TOO
    # Worked out from the parent folder, as the link to the storage page is.
    page = os.path.join(os.path.dirname(os.path.abspath(out_dir)),
                        "open-source-collectors.md")
    if out_dir and os.path.isfile(page):
        text += FILES_TOO_LINK
    return [text]


def _arrival(source: SourceType, out_dir: str) -> List[str]:
    lines = ["## How logs arrive", ""]
    kinds = [kind for kind in CONNECTIONS if kind in source.connection]
    for kind in kinds:
        text = CONNECTION_TEXT[kind]
        # Worked out from the parent folder, so it holds before `out_dir` exists too.
        storage = os.path.join(os.path.dirname(os.path.abspath(out_dir)), "storage", INDEX)
        if kind == "s3" and out_dir and os.path.isfile(storage):
            text += " [Cloud storage](../storage/index.md) lists the stores you can connect."
        lines.append("- **Connection** `%s`: %s" % (kind, text))
    lines += _files_too(source, out_dir)
    lines.append("- **Default format** `%s`: %s" % (
        source.default_format, FORMAT_TEXT.get(source.default_format, "see the format list.")))
    lines.append("- **Compression** `%s`: %s" % (
        source.default_compression,
        COMPRESSION_TEXT.get(source.default_compression, "as configured.")))
    if source.unwrap:
        lines.append("- **Envelope**: a file holds its events in an array under %s. Every "
                     "element of the array becomes one event, and the fields next to the "
                     "array are copied onto it." % _code_list(source.unwrap))
    if source.parse_line is not None or source.line_parser is not None:
        text = ("- **Parsing**: the text line of each event is split into named fields. "
                "Text that cannot be split stays whole in `message`.")
        if source.line_parser is not None:
            text += (" A header line in a file, when there is one, names the fields for "
                     "the rest of that file.")
        lines.append(text)
    if source.timestamp_paths:
        if len(source.timestamp_paths) == 1:
            lines.append("- **Event time**: read from `%s`." % source.timestamp_paths[0])
        else:
            lines.append("- **Event time**: the first of %s that holds a time."
                         % _code_list(source.timestamp_paths, "and"))
    else:
        lines.append("- **Event time**: no field is read as the event time by default. "
                     "Events read from a file take the time the file was last modified.")
    block = []  # type: List[str]
    if "s3" in kinds:
        if source.key_regex and "`" not in source.key_regex:
            lines.append("- **Default key pattern**: `%s`. Object keys that do not match "
                         "are skipped." % source.key_regex)
        elif source.key_regex:
            lines.append("- **Default key pattern**: shown below. Object keys that do not "
                         "match are skipped.")
            block = _fence("text", source.key_regex)
        else:
            lines.append("- **Default key pattern**: none, because these files have no "
                         "fixed layout. Point the source at a prefix that holds only "
                         "these logs, or set a key pattern on the source.")
    return lines + [""] + block


def _only_line(sample: Dict[str, Any]) -> Optional[str]:
    if list(sample) == ["message"] and isinstance(sample["message"], str):
        return sample["message"]
    return None


def _sample(source: SourceType, events: Sequence[Dict[str, Any]]) -> List[str]:
    lines = ["## Sample event", ""]
    if not source.samples:
        return lines + ["This source type has no sample event.", ""]
    sample = source.samples[0]
    line = _only_line(sample)
    if line is not None:
        lines += ["One line as it appears in the log:", ""] + _fence("text", line)
    else:
        lines += ["One event as the source delivers it:", ""] + _fence("json", _json(sample))
    if events:
        stored = dict((key, value) for key, value in events[0].items()
                      if key not in _docqueries.RESERVED)
        if stored != sample:
            lines += ["Parsed, the event has these fields. The `ecs` fields are added "
                      "to them:", ""] + _fence("json", _json(stored))
    return lines


def _example_value(value: Any) -> Optional[str]:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False,
                                                           default=str)
    if "`" in text or "\n" in text or not text.strip():
        return None
    if len(text) > _MAX_EXAMPLE:
        text = text[:_MAX_EXAMPLE - 3] + "..."
    return "`%s`" % text.replace("|", "\\|")


def normalized_fields(events: Sequence[Dict[str, Any]]) -> List[Tuple[str, List[str]]]:
    """`(field, example values)` for every `ecs` field the samples produce, sorted."""
    examples = {}  # type: Dict[str, List[str]]
    for event in events:
        for segments, value in _docqueries.leaves({"ecs": event.get("ecs") or {}}):
            shown = examples.setdefault(".".join(segments), [])
            text = _example_value(value)
            if text is not None and text not in shown and len(shown) < _MAX_EXAMPLES:
                shown.append(text)
    return sorted(examples.items())


def _fields(source: SourceType, events: Sequence[Dict[str, Any]]) -> List[str]:
    lines = ["## Normalized fields", ""]
    rows = normalized_fields(events)
    if not rows:
        return lines + ["This source type adds no `ecs` fields to its sample events. "
                        "Search it by the field names of the source.", ""]
    count = len(events)
    lines += ["The normalizer gives these `ecs` fields for the %s of this source type. "
              "A field is left out of an event when the source has no value for it."
              % ("sample event" if count == 1 else "%d sample events" % count), "",
              "| Field | Example values |", "|---|---|"]
    for name, values in rows:
        lines.append("| `%s` | %s |" % (name, ", ".join(values) or "(see the sample)"))
    return lines + [""]


def _queries(source: SourceType, events: Sequence[Dict[str, Any]]) -> List[str]:
    lines = ["## Example queries", ""]
    examples = _docqueries.example_queries(source, events)
    if not examples:
        return lines + ["No example query could be checked against the sample events of "
                        "this source type.", ""]
    for description, text in examples:
        lines += [description, ""] + _fence("query", text)
    lines += ["> **Note** Each query was run over the sample events of this source type "
              "in memory when this page was generated, and returned rows. The queries "
              "were not run against a live index.", ""]
    return lines


def render_source(source: SourceType, summary: str = "", out_dir: str = "") -> str:
    """The Markdown page of one source type."""
    with _page_clock():
        events = _docqueries.stored_events(source)
        category = CATEGORY_TITLES.get(source.category, source.category)
        order = 10 * (CATEGORIES.index(source.category) + 1)
        lines = _front_matter(
            source.title,
            "Connect %s to Trailgrep as source type %s, check a sample event and its "
            "normalized fields, and start from three example queries."
            % (source.title, source.id), order)
        lines += ["# %s" % source.title, "", summary or "%s." % source.title, "",
                  "Events of this source type are stored with `_type` set to `%s`. It is "
                  "listed under %s in the [source catalog](%s)."
                  % (source.id, category, INDEX), ""]
        lines += _arrival(source, out_dir)
        lines += ["## Set up", ""]
        setup = source.setup.strip("\n").rstrip()
        lines += (setup.split("\n") if setup
                  else ["No setup steps are recorded for this source type."]) + [""]
        lines += ["> **Note** These steps were written from public documentation. They "
                  "were not run against a live account or service.", ""]
        lines += _sample(source, events)
        lines += _fields(source, events)
        lines += _queries(source, events)
    lines += ["---", "", "This page is generated from the source registry. To change it, "
              "edit the source type and run the command on the "
              "[catalog page](%s)." % INDEX]
    return "\n".join(line.rstrip() for line in lines).rstrip("\n") + "\n"


def render_index(sources: Sequence[SourceType]) -> str:
    """The catalog page: one table of source types per category."""
    lines = _front_matter(
        "Source types",
        "Find the source type for each kind of log Trailgrep reads, see how it arrives and "
        "open its setup page.", 1)
    lines += ["# Source types", "",
              "A source type tells Trailgrep how one kind of log is recognized, parsed, "
              "timestamped and normalized. You choose it when you add a source. Its id "
              "is stored in the `_type` field of every event, so one kind of log can be "
              "searched on its own.", "",
              "Trailgrep has %d source types. Each page has the setup steps, a sample "
              "event, the normalized `ecs` fields and three example queries." % len(sources),
              ""]
    for category in CATEGORIES:
        members = sorted((source for source in sources if source.category == category),
                         key=lambda source: (source.title.lower(), source.id))
        if not members:
            continue
        lines += ["## %s" % CATEGORY_TITLES.get(category, category), "",
                  "| Source | Source type | Arrives by | Default format |", "|---|---|---|---|"]
        for source in members:
            arrives = ", ".join(CONNECTION_SHORT[kind] for kind in CONNECTIONS
                                if kind in source.connection)
            if "s3" not in source.connection and reads_files(source):
                arrives += ", files of the same records"
            lines.append("| [%s](%s) | `%s` | %s | `%s` |" % (
                source.title.replace("|", "\\|"), page_name(source.id), source.id, arrives,
                source.default_format))
        lines.append("")
    lines += ["## How these pages are made", "",
              "The pages in this folder are generated from the source registry. Run this "
              "from the repository root after you add or change a source type:", ""]
    lines += _fence("bash", COMMAND)
    lines += ["The sample events, the field tables and the example queries come from "
              "running each source type's parser and normalizer on its sample events. "
              "No page was checked against a live vendor account."]
    return "\n".join(line.rstrip() for line in lines).rstrip("\n") + "\n"


def build_pages(out_dir: str = "") -> Dict[str, str]:
    """Every page as `{file name: text}`.

    out_dir: where the pages will live. It only decides whether links to neighboring
        folders are written: a link is left out when its target does not exist.
    """
    sources = list_sources()
    described = summaries()
    pages = {INDEX: render_index(sources)}
    for source in sources:
        pages[page_name(source.id)] = render_source(source, described.get(source.id, ""),
                                                    out_dir)
    return pages


def _read(path: str) -> Optional[str]:
    try:
        with open(path, encoding="utf-8", newline="") as handle:
            return handle.read()
    except (OSError, UnicodeDecodeError):
        return None


def stale_pages(out_dir: str) -> List[str]:
    """File names under `out_dir` whose content differs from a fresh generation."""
    pages = build_pages(out_dir)
    return sorted(name for name, text in pages.items()
                  if _read(os.path.join(out_dir, name)) != text)


def write_pages(out_dir: str) -> List[str]:
    """Write every page under `out_dir`; return the names of the files that changed."""
    pages = build_pages(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    changed = []  # type: List[str]
    for name in sorted(pages):
        path = os.path.join(out_dir, name)
        if _read(path) == pages[name]:
            continue
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(pages[name])
        changed.append(name)
    return changed


def unknown_pages(out_dir: str) -> List[str]:
    """Markdown files in `out_dir` that no registered source type accounts for."""
    expected = set([INDEX] + [page_name(source.id) for source in list_sources()])
    try:
        names = os.listdir(out_dir)
    except OSError:
        return []
    return sorted(name for name in names if name.endswith(".md") and name not in expected)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m trailgrep.sources.docgen",
        description="Write one documentation page per registered source type.")
    parser.add_argument("--out", required=True, help="folder to write the pages into")
    parser.add_argument("--check", action="store_true",
                        help="write nothing; exit 1 when a page on disk is out of date")
    options = parser.parse_args(argv)
    if options.check:
        stale = stale_pages(options.out)
        for name in stale:
            print("out of date: %s" % os.path.join(options.out, name))
        print("%d of %d pages are out of date" % (len(stale), len(list_sources()) + 1))
        return 1 if stale else 0
    changed = write_pages(options.out)
    total = len(list_sources()) + 1
    print("%d pages in %s, %d written, %d unchanged"
          % (total, options.out, len(changed), total - len(changed)))
    for name in unknown_pages(options.out):
        # Never deleted here: the file may belong to someone else.
        print("not generated by this run: %s" % os.path.join(options.out, name))
    return 0


if __name__ == "__main__":
    sys.exit(main())

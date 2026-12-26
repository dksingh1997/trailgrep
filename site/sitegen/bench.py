"""The benchmarks blocks.

Two things are shown, and kept apart:

- The first measurements: a short, hand-written list in `site/pages/data/benchmarks.yaml`
  (`measured`), each row with what was run and where the number is recorded. Tests check
  it against `bench/results/measured.json`.
- The benchmark suite (B0 to B9). Its runs are read from `bench/results/*.json`. Numbers
  from a run are shown only when one of those files is a correctness run (benchmark id
  starting `b0`) that records a pass, which is the gate set in docs/PLAN.md section 5.
  In every other case the page shows the targets from the plan, labelled as targets.

A run file is a JSON object with a benchmark id. The reader accepts the shape
`bench/harness/common.py` writes (`benchmark`, `label`, `started`, `finished`, `machine`,
`dataset`, `params`, `results`) and copes with missing keys. Other JSON objects in the
folder, such as `measured.json` and `costmodel.json`, are not runs and are left alone.
"""

import glob
import html
import json
import os
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

MAX_ROWS = 40
MAX_DEPTH = 4
PASS_KEYS = ("passed", "gate_passed", "pass", "ok", "correct")
FAIL_COUNT_KEYS = ("mismatches", "failed", "failures", "errors")


def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def load_results(folder: str) -> Tuple[List[Tuple[str, Dict[str, Any]]], List[str]]:
    """(runs, warnings). A run is (file name, document). A JSON object without a benchmark
    id in its `benchmark` or `id` key or in its file name is not a run and is skipped."""
    runs = []  # type: List[Tuple[str, Dict[str, Any]]]
    warnings = []  # type: List[str]
    if not os.path.isdir(folder):
        return runs, warnings
    for path in sorted(glob.glob(os.path.join(folder, "*.json"))):
        name = os.path.basename(path)
        try:
            with open(path, encoding="utf-8") as handle:
                document = json.load(handle)
        except (OSError, ValueError) as exc:
            warnings.append("bench results: %s skipped (%s)" % (name, str(exc).split("\n")[0]))
            continue
        if not isinstance(document, dict):
            warnings.append("bench results: %s skipped (not a JSON object)" % name)
            continue
        if not benchmark_id(name, document):
            continue
        runs.append((name, document))
    return runs, warnings


def benchmark_id(name: str, document: Dict[str, Any]) -> str:
    """`B1` from `{"benchmark": "b1_ingest"}` or from the file name."""
    for candidate in (document.get("benchmark"), document.get("id"), name):
        match = re.match(r"^[Bb](\d+)", str(candidate or ""))
        if match:
            return "B" + match.group(1)
    return ""


def gate_state(document: Dict[str, Any]) -> Optional[bool]:
    """True or False when the document records the outcome of a correctness run, None
    when it says nothing."""
    results = document.get("results")
    places = [document]
    if isinstance(results, dict):
        places.append(results)
        for key in ("total", "summary", "gate"):
            if isinstance(results.get(key), dict):
                places.append(results[key])
    for place in places:
        for key in PASS_KEYS:
            if isinstance(place.get(key), bool):
                return place[key]
    for place in places[1:]:
        for key in FAIL_COUNT_KEYS:
            value = place.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                return value == 0
    return None


def gate_passed(runs: List[Tuple[str, Dict[str, Any]]]) -> bool:
    states = [gate_state(document) for name, document in runs
              if benchmark_id(name, document) == "B0"]
    return bool(states) and all(state is True for state in states)


def flatten(value: Any, prefix: str = "", depth: int = 0) -> List[Tuple[str, Any]]:
    """Scalar leaves of a nested result as (dotted key, value)."""
    rows = []  # type: List[Tuple[str, Any]]
    if isinstance(value, dict) and depth < MAX_DEPTH:
        for key in sorted(value, key=str):
            rows.extend(flatten(value[key], "%s.%s" % (prefix, key) if prefix else str(key), depth + 1))
    elif isinstance(value, (str, int, float, bool)) or value is None:
        rows.append((prefix, value))
    return rows


def format_value(value: Any) -> str:
    if value is None:
        return "not recorded"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return "{:,.3f}".format(value).rstrip("0").rstrip(".")
    if isinstance(value, int):
        return "{:,}".format(value)
    return str(value)


def _target_rows(targets: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [row for row in targets.get("targets") or [] if isinstance(row, dict)]


def render_targets(targets: Dict[str, Any]) -> str:
    rows = []  # type: List[str]
    for row in _target_rows(targets):
        rows.append(
            '<tr><th scope="row"><span class="bench-id">%s</span> %s</th><td>%s</td>'
            '<td><span class="tag tag-target">Target</span> %s</td></tr>' % (
                esc(row.get("id", "")), esc(row.get("measures", "")), esc(row.get("method", "")),
                esc(row.get("target", ""))))
    return (
        '<div class="table-wrap" role="region" aria-label="Benchmark targets" tabindex="0">'
        '<table class="data-table bench-table"><caption>Benchmark plan and targets. These are '
        'targets, not results.</caption><thead><tr><th scope="col">Benchmark</th>'
        '<th scope="col">Method</th><th scope="col">Target</th></tr></thead>'
        '<tbody>%s</tbody></table></div>' % "".join(rows))


def render_run(name: str, document: Dict[str, Any], targets: Dict[str, Any]) -> str:
    identifier = benchmark_id(name, document)
    measures = ""
    target = ""
    for row in _target_rows(targets):
        if row.get("id") == identifier:
            measures = str(row.get("measures", ""))
            target = str(row.get("target", ""))
    title = " ".join(part for part in (identifier, measures) if part) or name
    facts = []  # type: List[str]
    if document.get("finished"):
        facts.append("Finished %s" % document["finished"])
    machine = document.get("machine")
    if isinstance(machine, dict):
        described = ", ".join(str(part) for part in (
            machine.get("cpu"), "%s cores" % machine["cores"] if machine.get("cores") else None,
            "%s GB memory" % machine["memory_gb"] if machine.get("memory_gb") else None,
            machine.get("os")) if part)
        if described:
            facts.append("Machine: %s" % described)
    if document.get("label"):
        facts.append("Label: %s" % document["label"])
    leaves = flatten(document.get("results"))
    rows = "".join('<tr><th scope="row"><code>%s</code></th><td class="ta-right num">%s</td></tr>'
                   % (esc(key or "result"), esc(format_value(value)))
                   for key, value in leaves[:MAX_ROWS])
    more = ""
    if len(leaves) > MAX_ROWS:
        more = '<p class="muted">%d more values are in the result file.</p>' % (len(leaves) - MAX_ROWS)
    return (
        '<section class="bench-run"><h3>%s <span class="tag tag-measured">Measured</span></h3>'
        '<p class="muted">%s</p>%s'
        '<div class="table-wrap" role="region" aria-label="%s" tabindex="0">'
        '<table class="data-table"><thead><tr><th scope="col">Metric</th>'
        '<th scope="col" class="ta-right">Value</th></tr></thead><tbody>%s</tbody></table></div>%s'
        '<p class="muted">Result file: <code>bench/results/%s</code></p></section>' % (
            esc(title), esc(". ".join(facts)) if facts else "Run details were not recorded.",
            '<p>Target: %s</p>' % esc(target) if target else "",
            esc(title), rows, more, esc(name)))


def render_measured(measured: Dict[str, Any], fill: Callable[[Any], str]) -> str:
    """The first measurements: the caveat, one row for each figure with what was run, and
    where the figures are recorded. `fill` turns the text of the data file into HTML."""
    rows = []  # type: List[str]
    for row in measured.get("rows") or []:
        if not isinstance(row, dict):
            continue
        rows.append(
            '<tr><th scope="row">%s</th><td><span class="tag tag-measured">Measured</span> %s</td>'
            '<td>%s</td></tr>' % (fill(row.get("measures", "")), fill(row.get("result", "")),
                                  fill(row.get("how", ""))))
    if not rows:
        return ('<p class="muted">No measurement is published in this build. Everything on '
                'this page is a target.</p>')
    return (
        '<div class="callout callout-warning" role="note"><p class="callout-title">%s</p>'
        '<p>%s</p></div>\n'
        '<div class="table-wrap" role="region" aria-label="First measurements" tabindex="0">'
        '<table class="data-table bench-table" id="measured-table"><caption>%s</caption><thead>'
        '<tr><th scope="col">What</th><th scope="col">Result</th>'
        '<th scope="col">How it was measured</th></tr></thead><tbody>%s</tbody></table></div>\n'
        '<p class="muted">%s</p>' % (
            fill(measured.get("caveat_title", "")), fill(measured.get("caveat", "")),
            fill(measured.get("caption", "")), "".join(rows), fill(measured.get("setup", ""))))


def render(folder: str, targets: Dict[str, Any]) -> Tuple[str, List[str]]:
    """The benchmark suite block and any warnings."""
    runs, warnings = load_results(folder)
    if not runs:
        notice = ('<div class="callout callout-note" role="note"><p class="callout-title">'
                  'No suite results yet</p><p>The benchmark suite has not produced results in '
                  'this build. Everything in this table is a target from the build plan. A '
                  'number from the suite appears here only after the benchmark scripts '
                  'produce it and the correctness check passes on the same run.</p></div>')
        return notice + "\n" + render_targets(targets), warnings
    if not gate_passed(runs):
        notice = ('<div class="callout callout-warning" role="note"><p class="callout-title">'
                  'Results withheld</p><p>%d result file%s found, but no correctness run (B0) '
                  'records a pass, so no number from the suite is shown. Everything in this '
                  'table is a target.</p></div>'
                  % (len(runs), " was" if len(runs) == 1 else "s were"))
        return notice + "\n" + render_targets(targets), warnings
    parts = ['<div class="callout callout-note" role="note"><p class="callout-title">Measured '
             'results</p><p>The correctness check (B0) passed. The figures below are read from '
             'the benchmark result files as written by the scripts in <code>bench/</code>.</p></div>']
    for name, document in runs:
        parts.append(render_run(name, document, targets))
    parts.append('<h3 id="targets">Targets</h3>')
    parts.append(render_targets(targets))
    return "\n".join(parts), warnings

"""Turn a report document into files: self-contained HTML, CSV per block, or JSON.

    files = render(document, "html")       # [{"name", "content_type", "data"}]
    name, content_type, data = bundle(files, "weekly-sign-ins-20261221-0800")

The document is what `trailgrep.reports.runner` builds: the report's name and period and,
per section, blocks that each hold chart-ready `data`, the plain `table` behind it and
honest `meta` (partial, approximate). Rendering reads nothing else: no clock, no random
ids, no timings. The same document gives the same bytes.

HTML: one file, styles inline, charts as inline SVG, no script and no address of anything
outside the file, so it can be mailed, archived and printed. It names the report, the
period and when it was generated; a part with nothing in it says so in words; the page
follows the reader's light or dark setting and prints on white with table headings
repeated on every page. Every value from the logs is escaped. CSV: one file per block;
a text cell that a spreadsheet would read as a formula (it starts with `=`, `+`, `-` or
`@`) gets a leading apostrophe.
"""

import csv
import html
import io
import json
import re
import zipfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from . import svg

__all__ = ["render", "bundle", "render_html", "render_csv", "render_json", "slug", "stamp",
           "base_name", "CONTENT_TYPES", "TABLE_ROWS", "STYLE", "esc", "table", "csv_bytes",
           "problem_of", "rows_of"]

CONTENT_TYPES = {"html": "text/html; charset=utf-8", "csv": "text/csv; charset=utf-8",
                 "json": "application/json", "zip": "application/zip"}
TABLE_ROWS = 100           # rows of the data table shown under a chart
_FORMULA = ("=", "+", "-", "@", "\t", "\r")
_SLUG = re.compile(r"[^a-z0-9]+")
_ZIP_DATE = (1980, 1, 1, 0, 0, 0)
#: Sequential blue, light to dark, for heatmap cells.
_BLUES = ("#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e")

#: The print rules come last on purpose: a rule inside `@media print` weighs the same as
#: one outside it, so only the later one wins.
STYLE = """
:root{color-scheme:light dark;--surface:#ffffff;--page:#f9f9f9;--ink:#191919;--ink2:#666666;
--grid:#e7e7e7;--axis:#c2c2c2;--bad:#dc3c3d;--s1:#257de0;--s2:#f47230;--s3:#00b894;
--s4:#f2a600;--s5:#ee7fac;--s6:#008a17;--s7:#6a4ce2;--s8:#ec4647}
@media (prefers-color-scheme:dark){:root{--surface:#191919;--page:#0b0b0b;--ink:#efefef;
--ink2:#9c9c9c;--grid:#303030;--axis:#474747;--bad:#ee6b6b;--s1:#338ced;--s2:#e76624;
--s3:#00a888;--s4:#d28e05;--s5:#e24d8b;--s6:#0aac23;--s7:#9887ef;--s8:#eb6263}}
body{margin:0;background:var(--page);color:var(--ink);
font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:780px;margin:0 auto;padding:24px}
header,section{background:var(--surface);border-radius:8px;padding:20px 24px;margin:0 0 16px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:0 0 12px}
h3{font-size:14px;margin:20px 0 8px}h4{font-size:13px;margin:16px 0 4px}
.meta,.note,.query,footer{color:var(--ink2);font-size:12px}
.query{font-family:ui-monospace,Menlo,Consolas,monospace;word-break:break-all;margin:0 0 8px}
.error{color:var(--bad);font-weight:600}
table{border-collapse:collapse;width:100%;font-size:12px;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:4px 8px;border-bottom:1px solid var(--grid);vertical-align:top;
word-break:break-word}
th{color:var(--ink2);font-weight:600}td.num,th.num{text-align:right}
.stat-value{font-size:40px;font-weight:600;line-height:1.1}.stat-label{color:var(--ink2)}
svg.chart{max-width:100%;height:auto;display:block}
svg text{font:12px system-ui,-apple-system,"Segoe UI",sans-serif;fill:var(--ink2)}
svg text.name,svg text.value{fill:var(--ink)}
.grid{stroke:var(--grid);stroke-width:1}.axis{stroke:var(--axis);stroke-width:1}
.s1{fill:var(--s1)}.s2{fill:var(--s2)}.s3{fill:var(--s3)}.s4{fill:var(--s4)}
.s5{fill:var(--s5)}.s6{fill:var(--s6)}.s7{fill:var(--s7)}.s8{fill:var(--s8)}
.l1{stroke:var(--s1)}.l2{stroke:var(--s2)}.l3{stroke:var(--s3)}.l4{stroke:var(--s4)}
.l5{stroke:var(--s5)}.l6{stroke:var(--s6)}.l7{stroke:var(--s7)}.l8{stroke:var(--s8)}
polyline{fill:none;stroke-width:2;stroke-linejoin:round;stroke-linecap:round}
.dot{stroke:var(--surface);stroke-width:2}.wash{opacity:.1}
.legend{list-style:none;margin:0 0 8px;padding:0;display:flex;flex-wrap:wrap;gap:4px 16px;
font-size:12px;color:var(--ink2)}
.swatch{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;
background:currentColor}
.swatch.s1{color:var(--s1)}.swatch.s2{color:var(--s2)}.swatch.s3{color:var(--s3)}
.swatch.s4{color:var(--s4)}.swatch.s5{color:var(--s5)}.swatch.s6{color:var(--s6)}
.swatch.s7{color:var(--s7)}.swatch.s8{color:var(--s8)}
details{margin:8px 0 0}summary{color:var(--ink2);font-size:12px;cursor:pointer}
td.heat{text-align:right}
.statement{border-left:3px solid var(--axis);padding:4px 0 4px 12px;margin:12px 0}
.control{border-top:1px solid var(--grid);margin-top:20px;padding-top:4px}
.state{display:inline-block;border:1px solid var(--axis);border-radius:4px;padding:0 6px;
font-size:11px;font-weight:600;margin-left:8px;vertical-align:middle}
.state.bad{border-color:var(--bad);color:var(--bad)}
.print-help{border:1px solid var(--grid);border-radius:6px;padding:8px 12px;margin:12px 0 0;
font-size:12px;color:var(--ink2)}.print-help .lead{font-weight:600;color:var(--ink)}
@media print{:root{color-scheme:light;--surface:#ffffff;--page:#ffffff;--ink:#191919;
--ink2:#555555;--grid:#d0d0d0;--axis:#9a9a9a;--bad:#b42626;--s1:#257de0;--s2:#f47230;
--s3:#00b894;--s4:#f2a600;--s5:#ee7fac;--s6:#008a17;--s7:#6a4ce2;--s8:#ec4647}
@page{margin:15mm}
body{font-size:11pt}main{max-width:none;padding:0}
header,section{border-radius:0;padding:0;margin:0 0 18pt}
section+section{break-before:page;page-break-before:always}
h1,h2,h3,h4{break-after:avoid;page-break-after:avoid}
svg.chart,.stat,.legend,.statement,tr{break-inside:avoid;page-break-inside:avoid}
table{font-size:9pt;width:100%;table-layout:auto}
th,td{overflow-wrap:anywhere;word-break:break-word}
thead{display:table-header-group}tfoot{display:table-footer-group}
details:not([open])>summary{display:none}
.print-help{display:none}
.swatch,td.heat{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
""".strip()


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def slug(text: Any, default: str = "report") -> str:
    found = _SLUG.sub("-", str(text or "").lower()).strip("-")[:60].strip("-")
    return found or default


def cell(value: Any) -> str:
    """A value as text for a table or a CSV cell."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return "; ".join(cell(item) for item in value)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


# ------------------------------------------------------------------------------- HTML

def _table(columns: Sequence[Any], rows: Sequence[Sequence[Any]], limit: int = TABLE_ROWS,
           total: Optional[int] = None, held: Optional[int] = None,
           at_least: bool = False) -> str:
    """`rows` as an HTML table, `limit` of them at most. `total` is how many rows the
    query returned when that is more than `rows`, and `held` how many of them the CSV
    and JSON formats hold (every row given here, unless said): the note under a table
    that is cut says where the other rows are, and does not promise rows no format has.
    `at_least`: `total` is a lower bound, and the note says "of at least"."""
    names = [item["name"] if isinstance(item, Mapping) else item for item in columns]
    numeric = [bool(rows) and all(_is_number(row[place]) or row[place] is None
                                  for row in rows if place < len(row))
               and any(place < len(row) and _is_number(row[place]) for row in rows)
               for place in range(len(names))]
    out = ["<table><thead><tr>"]
    for place, name in enumerate(names):
        out.append('<th%s>%s</th>' % (' class="num"' if numeric[place] else "", esc(name)))
    out.append("</tr></thead><tbody>")
    for row in rows[:limit]:
        out.append("<tr>")
        for place in range(len(names)):
            value = row[place] if place < len(row) else None
            if numeric[place]:
                out.append('<td class="num">%s</td>' % esc(svg.number(value)))
            else:
                out.append("<td>%s</td>" % esc(cell(value)))
        out.append("</tr>")
    out.append("</tbody></table>")
    count = len(rows) if total is None else max(total, len(rows))
    shown = min(limit, len(rows))
    others = len(rows) if held is None else held
    if count > shown:
        if others >= count:
            where = "The CSV and JSON formats hold every row the query returned."
        elif others > shown:
            where = ("The CSV and JSON formats hold the first %s. This part keeps no more "
                     "rows than its limit, in any format." % svg.number(others))
        else:
            where = ("This part keeps no more rows than its limit, in any format. Raise the "
                     "limit, or sort the query so that the rows that matter come first.")
        out.append('<p class="note">Showing %s of %s%s rows. %s</p>'
                   % (svg.number(shown), "at least " if at_least and count == total else "",
                      svg.number(count), where))
    if not rows:
        out.append(NO_ROWS)
    return "".join(out)


#: The same table for other packages that add to a report (compliance evidence).
table = _table


NO_ROWS = '<p class="note">No rows in this period.</p>'


def _heatmap(data: Mapping[str, Any]) -> str:
    xs, ys = list(data.get("x") or []), list(data.get("y") or [])
    if not xs or not ys or not data.get("cells"):
        return NO_ROWS
    low, high = data.get("min") or 0, data.get("max") or 0
    grid = {}  # type: Dict[Tuple[int, int], Any]
    for column, line, value in data.get("cells") or []:
        grid[(column, line)] = value
    span = data.get("span_seconds")
    out = ["<table><thead><tr><th></th>"]
    out.extend('<th class="num">%s</th>' % esc(svg.time_label(item, span) if data.get("time")
                                               else item) for item in xs)
    out.append("</tr></thead><tbody>")
    for line, name in enumerate(ys):
        out.append("<tr><th>%s</th>" % esc(name))
        for column in range(len(xs)):
            value = grid.get((column, line))
            if value is None:
                out.append('<td class="heat"></td>')
                continue
            share = 0.0 if high == low else (value - low) / float(high - low)
            step = min(int(share * len(_BLUES)), len(_BLUES) - 1)
            ink = "#191919" if step < 3 else "#ffffff"
            out.append('<td class="heat" style="background:%s;color:%s">%s</td>'
                       % (_BLUES[step], ink, esc(svg.number(value))))
        out.append("</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def _chart(block: Mapping[str, Any], label: Any = None) -> str:
    """The drawing for one block's shaped data. `label` names the drawing for a reader
    who cannot see it: the block's title, else the title of its section."""
    data = block.get("data") or {}
    kind = data.get("kind")
    title = block.get("title") or label or block.get("id") or "chart"
    series = list(data.get("series") or [])
    names = [item.get("name") for item in series]
    more = ""
    if len(series) > svg.MAX_SERIES:
        more = ('<p class="note">%d more series are not drawn. They are in the data below.'
                '</p>' % (len(series) - svg.MAX_SERIES))
    if kind == "stat" and data.get("value") is None:
        return '<p class="note">No value in this period: the query returned no rows.</p>'
    if kind == "stat":
        # A number that is a lower bound says so where it is read, above the number.
        bound = '<div class="stat-label">at least</div>' if data.get("at_least") is True \
            else ""
        return ('<div class="stat">%s<div class="stat-value">%s%s</div><div class="stat-label">'
                '%s</div></div>' % (bound, esc(svg.number(data.get("value"))),
                                    esc(" " + data["unit"]) if data.get("unit") else "",
                                    esc(data.get("label") or "")))
    if kind == "table":
        other = block.get("table")
        return _table(data.get("columns") or [], data.get("rows") or [],
                      len(data.get("rows") or []) or 1, data.get("total_rows"),
                      len(other.get("rows") or []) if isinstance(other, Mapping) else None,
                      data.get("at_least") is True)
    if kind == "pie":
        slices = data.get("slices") or []
        if not slices:
            return NO_ROWS
        return svg.hbars([item["name"] for item in slices],
                         [{"name": data.get("label") or "value",
                           "values": [item["value"] for item in slices]}], title, shares=True)
    if kind == "heatmap":
        return _heatmap(data)
    if kind == "map-table":
        rows = [[item.get("code"), item.get("value"),
                 "%s%%" % svg.number(round(100.0 * (item.get("share") or 0), 1))]
                for item in data.get("rows") or []]
        return _table([data.get("code_column") or "country", data.get("label") or "value",
                       "share"], rows, len(rows) or 1)
    if not any(value for item in series for value in item.get("values") or []):
        return NO_ROWS
    span = data.get("span_seconds")
    if kind == "bar" and not data.get("time"):
        return svg.legend(names) + svg.hbars(data.get("categories") or [], series, title) + more
    if kind == "bar" and (len(series) == 1 or data.get("stacked")):
        return svg.legend(names) + svg.columns(data.get("x") or [], series, span, title) + more
    return svg.legend(names) + svg.lines(data.get("x") or [], series, span, title,
                                         area=kind == "area") + more


#: What a drawing that leaves part of its result out says: the sentence that is true of
#: every such drawing, then how a chart of its kind chooses what it keeps. A chart does
#: not always keep the largest groups, so no sentence here says that it did.
NOT_ALL = "Not all of the result is drawn."
_KEEPS = {
    "heatmap": "A heatmap keeps the first columns the query returned and the rows with "
               "the largest totals.",
    "pie": "A pie keeps the largest slices.",
    "map-table": "A map table keeps the countries with the largest values.",
}
_KEEPS_BY_NAME = ("A chart over names keeps the first groups the query returned, so sort "
                  "the query to choose them.")
_KEEPS_OVER_TIME = "A chart over time keeps the series with the largest totals."


def _left_out(data: Mapping[str, Any]) -> str:
    """What the page says under a drawing whose data is marked `truncated`."""
    kind = data.get("kind")
    if kind in _KEEPS:
        rule = _KEEPS[kind]
    elif data.get("categories") is not None and not data.get("time"):
        rule = _KEEPS_BY_NAME
    else:
        rule = _KEEPS_OVER_TIME
    return "%s %s" % (NOT_ALL, rule)


#: What a part says when it carries only the query's own word that it is partial.
PARTIAL = ("The result does not cover every matching event: a read of the engine stopped "
           "early, as at the scan limit. Its figures are a lower bound.")


def problem_of(block: Mapping[str, Any]) -> Optional[str]:
    """Why a block that ran does not hold every matching event, in words, or None. The
    runner says it in `incomplete`; a block that has only the query's `meta.partial`
    gets the general sentence, so that no format leaves it out."""
    if block.get("status") != "ok":
        return None
    found = block.get("incomplete")
    if isinstance(found, Mapping):
        return str(found.get("message") or PARTIAL)
    meta = block.get("meta")
    if isinstance(meta, Mapping) and (meta.get("partial") or meta.get("unacknowledged")):
        return PARTIAL
    return None


def rows_of(block: Mapping[str, Any]) -> Optional[Tuple[int, int, bool]]:
    """`(rows kept, rows the query returned, the second is a lower bound)` for a block
    that keeps fewer rows than its query returned, or None. Read from the table the
    formats write, so a number said about a file is a number of that file."""
    table = block.get("table")
    if not isinstance(table, Mapping):
        return None
    rows = len(table.get("rows") or [])
    total = _whole(table.get("total_rows"))
    if total is None or total <= rows:
        return None
    return rows, total, table.get("at_least") is True


def _count_words(found: Tuple[int, int, bool]) -> str:
    return "%s of %s%s" % (svg.number(found[0]), "at least " if found[2] else "",
                           svg.number(found[1]))


def _block(block: Mapping[str, Any], heading: str = "h3", label: Any = None) -> str:
    out = []
    if block.get("title"):
        out.append("<%s>%s</%s>" % (heading, esc(block["title"]), heading))
    if block.get("query"):
        out.append('<p class="query">%s</p>' % esc(block["query"]))
    if block.get("status") != "ok":
        error = block.get("error") or {}
        out.append('<p class="error">This part could not be run: %s</p>'
                   % esc(error.get("message") or "unknown error"))
        return "".join(out)
    data = block.get("data") or {}
    problem = problem_of(block)
    if problem is not None:
        # Before the drawing, and in the colour of a failure: it is read first.
        out.append('<p class="error">Incomplete: %s</p>' % esc(problem))
    out.append(_chart(block, label))
    if data.get("note"):
        out.append('<p class="note">%s</p>' % esc(data["note"]))
    meta = block.get("meta") or {}
    facts = []
    cut = block.get("cut")
    found = rows_of(block)
    drawn = isinstance(cut, Mapping) and cut.get("figure") is True and found is not None \
        and data.get("kind") != "table"
    several = _whole(data.get("total_rows")) if data.get("kind") == "stat" else None
    if several is not None and several > 1:
        # The number of a result with several rows is the first row's. It does not
        # change with the rows that were kept, so it is not said to be made from them.
        facts.append("This number is from the first of the %s%s rows the query returned."
                     % ("at least " if data.get("at_least") is True
                        or (found is not None and found[2]) else "", svg.number(several)))
    elif drawn:
        # The table says so itself; a chart or a number is told here, where it prints.
        facts.append("%s the first %s rows the query returned. This part keeps no more rows "
                     "than its limit, in any format. Raise the limit, or sort the query so "
                     "that the rows that matter come first."
                     % ("This number is taken from" if data.get("kind") == "stat"
                        else "Drawn from", _count_words(found)))
    if meta.get("approximate"):
        facts.append("Approximate: distinct counts or percentiles are engine estimates.")
    if data.get("truncated") and data.get("kind") != "table":
        facts.append(_left_out(data))
    for fact in facts:
        out.append('<p class="note">%s</p>' % esc(fact))
    table = block.get("table")
    if table and data.get("kind") not in ("table", "stat", "map-table"):
        out.append("<details><summary>Data</summary>%s</details>"
                   % _table(table.get("columns") or [], table.get("rows") or [],
                            total=_whole(table.get("total_rows")),
                            at_least=table.get("at_least") is True))
    return "".join(out)


def _section(section: Mapping[str, Any]) -> str:
    out = ["<section>"]
    if section.get("title"):
        out.append("<h2>%s</h2>" % esc(section["title"]))
    if section.get("status") == "skipped":
        out.append('<p class="note">Left out of this run: %s</p>'
                   % esc(section.get("note") or "no reason given"))
    elif section.get("status") != "ok" and section.get("error"):
        out.append('<p class="error">This section could not be run: %s</p>'
                   % esc(section["error"].get("message") or "unknown error"))
    if section.get("evidence") is not None:
        try:
            from trailgrep.compliance.render import fragment
            out.append(fragment(section["evidence"]))
        except ImportError:
            out.append('<p class="error">The compliance package is not installed.</p>')
    blocks = section.get("blocks") or []
    for block in blocks:
        out.append(_block(block, "h3" if len(blocks) > 1 or section.get("title") else "h2",
                          section.get("title")))
    if not blocks and section.get("evidence") is None and section.get("status") == "ok":
        out.append('<p class="note">Nothing to show: %s.</p>'
                   % ("this dashboard has no panels" if section.get("source") == "dashboard"
                      else "this section has no parts"))
    out.append("</section>")
    return "".join(out)


#: Shown on screen and left out of the printed page. It is words and not a button: a
#: button that opens the print dialog needs a script, and a report holds none (it is also
#: sent with a policy that would not let one run).
PRINT_HELP = ('<p class="print-help"><span class="lead">Print or save as PDF:</span> use your '
              "browser's Print command (Ctrl+P, or Cmd+P on a Mac) and choose Save as PDF as "
              "the destination. The page is laid out for A4 and Letter paper, and this note "
              "is not printed.</p>")


def css_string(text: Any, limit: int = 160) -> str:
    """`text` as a CSS string. Only ASCII letters and digits are written as they are;
    every other character is a six-digit escape followed by the space that ends it, and
    control characters are dropped. So nothing in a report's name can end the string,
    the rule or the style element it is written into."""
    out = []
    for ch in str(text)[:limit]:
        if ch.isascii() and ch.isalnum():
            out.append(ch)
        elif ord(ch) >= 32 and ord(ch) != 127:
            out.append("\\%06x " % ord(ch))
    return '"%s"' % "".join(out)


def page_style(label: Any) -> str:
    """The print rule that puts `label` and the page number at the foot of every page.
    It uses page margin boxes, which Chromium-based browsers print; a browser that does
    not know them ignores the two inner rules and prints the rest as before."""
    box = "font:9pt system-ui,sans-serif;color:#555555"
    return ("@media print{@page{@bottom-left{content:%s;%s}@bottom-right{content:\"Page \" "
            "counter(page) \" of \" counter(pages);%s}}}" % (css_string(label), box, box))


def render_html(document: Mapping[str, Any]) -> bytes:
    report = document.get("report") or {}
    period = document.get("period") or {}
    name = report.get("name") or "Report"
    foot = "%s, %s to %s (UTC)" % (name, period.get("start"), period.get("end"))
    out = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           "<title>%s</title><style>%s%s</style></head><body><main><header>"
           % (esc(name), STYLE, page_style(foot)),
           "<h1>%s</h1>" % esc(name)]
    if report.get("description"):
        out.append("<p>%s</p>" % esc(report["description"]))
    facts = ["Period: %s to %s (UTC)" % (period.get("start"), period.get("end")),
             "Generated: %s" % document.get("generated_at")]
    if document.get("ran_as"):
        facts.append("Run as %s, and limited to what that account may read"
                     % document["ran_as"])
    if report.get("schedule_text"):
        facts.append(report["schedule_text"])
    out.append('<p class="meta">%s</p>' % " &middot; ".join(esc(item) for item in facts))
    # The runner counts the incomplete parts among `errors` and says how many they are;
    # a document that does not say is counted here, and its `errors` are all failures.
    counted = _whole(document.get("incomplete"))
    partial = counted if counted is not None else sum(
        1 for section in document.get("sections") or []
        for block in section.get("blocks") or [] if problem_of(block) is not None)
    broken = (_whole(document.get("errors")) or 0) - (partial if counted is not None else 0)
    if broken > 0:
        out.append('<p class="error">%s of this report could not be run. The reason is shown '
                   'in its place.</p>' % ("One part" if broken == 1 else "%d parts" % broken))
    if partial:
        out.append('<p class="error">%s of this report %s not cover every matching event, so '
                   'this report is incomplete. The reason is shown with %s.</p>'
                   % ("One part" if partial == 1 else "%d parts" % partial,
                      "does" if partial == 1 else "do", "it" if partial == 1 else "each"))
    out.append(PRINT_HELP)
    out.append("</header>")
    out.extend(_section(section) for section in document.get("sections") or [])
    out.append("<footer>Generated by Trailgrep.</footer></main></body></html>\n")
    return "".join(out).encode("utf-8")


# -------------------------------------------------------------------------- CSV, JSON

def _safe(value: Any) -> Any:
    """A CSV cell. Numbers stay numbers; text that a spreadsheet would run as a formula
    gets a leading apostrophe."""
    if _is_number(value):
        return int(value) if isinstance(value, float) and value.is_integer() else value
    text = cell(value)
    return "'" + text if text.startswith(_FORMULA) else text


def _whole(value: Any) -> Optional[int]:
    """A count as a document gives it, or None when it gives none that can be used."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 \
        else None


def csv_bytes(columns: Sequence[Any], rows: Sequence[Sequence[Any]]) -> bytes:
    handle = io.StringIO()
    writer = csv.writer(handle, lineterminator="\r\n")
    writer.writerow([_safe(str(item["name"] if isinstance(item, Mapping) else item))
                     for item in columns])
    for row in rows:
        writer.writerow([_safe(value) for value in row])
    return handle.getvalue().encode("utf-8")


def render_csv(document: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """One CSV file per block, numbered in report order. A block that failed gets a
    file with one `error` column, so a missing file never hides a failure. A block that
    kept fewer rows than its query returned is followed by a file that says how many,
    so a file that is cut is never taken for the whole result. A block whose query did
    not read every matching event is followed by a file with the columns `incomplete`
    and `reason`. A notice is a file of its own: the file of the rows stays a plain
    table that a program reads without skipping a line."""
    files = []  # type: List[Dict[str, Any]]

    def add(title: Any, data: bytes) -> None:
        name = "%02d-%s.csv" % (len(files) + 1, slug(title, "section"))
        files.append({"name": name, "content_type": CONTENT_TYPES["csv"], "data": data})

    for section in document.get("sections") or []:
        if section.get("status") == "skipped":
            add(section.get("title") or section.get("id"),
                csv_bytes(["left_out"], [[section.get("note")]]))
        elif section.get("status") != "ok" and section.get("error"):
            add(section.get("title") or section.get("id"),
                csv_bytes(["error"], [[section["error"].get("message")]]))
        if section.get("evidence") is not None:
            try:
                from trailgrep.compliance.render import tables as evidence_tables
                found = evidence_tables(section["evidence"])
            except ImportError:
                found = [(section.get("title") or section.get("id"), ["error"],
                          [["The compliance package is not installed."]])]
            for title, columns, rows in found:
                add(title, csv_bytes(columns, rows))
        for block in section.get("blocks") or []:
            title = block.get("title") or section.get("title") or block.get("id")
            if block.get("status") != "ok":
                add(title, csv_bytes(["error"], [[(block.get("error") or {}).get("message")]]))
                continue
            table = block.get("table") or {}
            rows = table.get("rows") or []
            add(title, csv_bytes(table.get("columns") or [], rows))
            found = rows_of(block)
            if found is not None:
                # A lower bound gets columns of its own, so that it is never read as a count.
                names = ["rows_kept", "rows_returned_at_least", "rows_left_out_at_least"] \
                    if found[2] else ["rows_kept", "rows_returned", "rows_left_out"]
                add("%s rows left out" % (title,),
                    csv_bytes(names, [[found[0], found[1], found[1] - found[0]]]))
            problem = problem_of(block)
            if problem is not None:
                code = (block.get("incomplete") or {}).get("code") \
                    if isinstance(block.get("incomplete"), Mapping) else None
                add("%s incomplete" % (title,),
                    csv_bytes(["incomplete", "reason"], [[code or "partial_result", problem]]))
    return files


def render_json(document: Mapping[str, Any]) -> bytes:
    return (json.dumps(document, sort_keys=True, indent=1, ensure_ascii=False,
                       default=str) + "\n").encode("utf-8")


def stamp(document: Mapping[str, Any]) -> str:
    """`20261221-0800` from the document's `generated_at`, or "" when it has none."""
    found = re.sub(r"[^0-9T]", "", str(document.get("generated_at") or ""))[:13]
    return found.replace("T", "-")


def base_name(document: Mapping[str, Any]) -> str:
    """`weekly-sign-ins-20261221-0800`: the report's name and when it was generated."""
    report = document.get("report") or {}
    when = stamp(document)
    return "%s-%s" % (slug(report.get("name")), when) if when else slug(report.get("name"))


def render(document: Mapping[str, Any], fmt: str) -> List[Dict[str, Any]]:
    """The files of a report in one format: `[{"name", "content_type", "data"}]`."""
    base = base_name(document)
    if fmt == "html":
        return [{"name": base + ".html", "content_type": CONTENT_TYPES["html"],
                 "data": render_html(document)}]
    if fmt == "json":
        return [{"name": base + ".json", "content_type": CONTENT_TYPES["json"],
                 "data": render_json(document)}]
    if fmt == "csv":
        return render_csv(document)
    raise ValueError("unknown report format %r" % (fmt,))


def bundle(files: Sequence[Mapping[str, Any]], base: str) -> Tuple[str, str, bytes]:
    """One download for a run: the file itself when there is one, else a zip of them.
    The zip stores files uncompressed with a fixed date, so it too is the same bytes
    for the same files."""
    if len(files) == 1:
        only = files[0]
        return only["name"], only["content_type"], bytes(only["data"])
    handle = io.BytesIO()
    with zipfile.ZipFile(handle, "w", zipfile.ZIP_STORED) as archive:
        for item in files:
            info = zipfile.ZipInfo(item["name"], date_time=_ZIP_DATE)
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = 0o644 << 16
            archive.writestr(info, bytes(item["data"]))
    return base + ".zip", CONTENT_TYPES["zip"], handle.getvalue()

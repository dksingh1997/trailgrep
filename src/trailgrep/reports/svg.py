"""Inline SVG charts for the HTML report. No script, no external file, no clock.

Every function takes chart-ready data (the shapes of `trailgrep.dashboards.shape`) and
returns SVG text. The same data gives the same text, byte for byte: coordinates are
rounded to one decimal and nothing depends on set order or the time of day.

Colors are CSS classes (`s1` to `s8` fill, `l1` to `l8` stroke) that the report's
style sheet maps to one fixed palette for light and dark pages, so a series keeps its
color wherever it appears. At most eight series are drawn; the rest stay in the data
table under the chart. Bars are at most 24 px thick with a rounded data end, lines are
2 px, and every mark carries a `<title>` with its exact value.
"""

import math
from typing import Any, List, Optional, Sequence, Tuple
from xml.sax.saxutils import escape as _escape

__all__ = ["MAX_SERIES", "hbars", "columns", "lines", "legend", "number", "compact",
           "time_label"]

WIDTH = 720
MAX_SERIES = 8
MAX_POINTS = 400
_CHAR = 6.4          # estimated width of one 12 px character
_BAR = 16
_RADIUS = 4


def esc(text: Any) -> str:
    return _escape(str(text), {'"': "&quot;", "'": "&#39;"})


def _c(value: float) -> str:
    """A coordinate: one decimal, no trailing `.0`, never `-0`."""
    text = "%.1f" % value
    if text.endswith(".0"):
        text = text[:-2]
    return "0" if text in ("-0", "") else text


def is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) \
        and not (isinstance(value, float) and (math.isnan(value) or math.isinf(value)))


def number(value: Any) -> str:
    """A value as the report prints it: 1,284 or 3.75; a dash for nothing."""
    if value is None:
        return "\u2013"
    if isinstance(value, bool):
        return "true" if value else "false"
    if is_number(value):
        if isinstance(value, float) and not value.is_integer():
            text = ("%.2f" % value).rstrip("0").rstrip(".")
            whole, _, rest = text.partition(".")
            sign = "-" if whole.startswith("-") else ""
            return sign + "{:,}".format(int(whole.lstrip("-") or 0)) + ("." + rest if rest else "")
        return "{:,}".format(int(value))
    return str(value)


def compact(value: float) -> str:
    """An axis tick: 0, 500, 10K, 2.5M."""
    for limit, suffix in ((1e9, "B"), (1e6, "M"), (1e4, "K")):
        if abs(value) >= limit:
            scale = 1e3 if suffix == "K" else limit
            text = ("%.1f" % (value / scale)).rstrip("0").rstrip(".")
            return text + suffix
    return number(value)


def time_label(text: Any, span: Optional[int] = None) -> str:
    """A bucket start for an axis: the date, with the time when buckets are shorter
    than a day."""
    text = str(text)
    if len(text) >= 16 and text[4:5] == "-" and text[10:11] in "T ":
        if span is not None and span >= 86400:
            return text[:10]
        return "%s %s" % (text[:10], text[11:16])
    return text


def _clip(text: Any, limit: int) -> str:
    text = str(text)
    return text if len(text) <= limit else text[:limit - 1] + "\u2026"


def _ticks(top: float) -> List[float]:
    """Round axis values from 0 up to at least `top`: about four steps of 1, 2 or 5."""
    if top <= 0:
        return [0.0, 1.0]
    raw = top / 4.0
    power = 10 ** math.floor(math.log10(raw))
    step = power * 10
    for factor in (1, 2, 5):
        if raw <= factor * power:
            step = factor * power
            break
    count = int(math.ceil(top / step - 1e-9))
    return [step * place for place in range(count + 1)]


def _top(series: Sequence[Any], stacked: bool = False) -> float:
    if stacked:
        size = max([len(item["values"]) for item in series] or [0])
        sums = [sum(item["values"][place] for item in series
                    if place < len(item["values"]) and is_number(item["values"][place])
                    and item["values"][place] > 0) for place in range(size)]
        return float(max(sums or [0]))
    found = [value for item in series for value in item["values"] if is_number(value)]
    return float(max(found + [0]))


def _open(height: float, label: str) -> str:
    # No xmlns: the drawing sits inside an HTML page, which needs none, and so the file
    # holds no address at all.
    return ('<svg viewBox="0 0 %d %s" width="%d" height="%s" role="img" aria-label="%s" '
            'class="chart">' % (WIDTH, _c(height), WIDTH, _c(height), esc(label)))


def _bar_right(x: float, y: float, width: float, height: float) -> str:
    """A bar that grows to the right: square at the baseline, rounded at the data end."""
    radius = min(_RADIUS, height / 2.0, width)
    if width <= 0:
        return ""
    return "M%s,%sh%sa%s,%s 0 0 1 %s,%sv%sa%s,%s 0 0 1 -%s,%sh-%sz" % (
        _c(x), _c(y), _c(width - radius), _c(radius), _c(radius), _c(radius), _c(radius),
        _c(height - 2 * radius), _c(radius), _c(radius), _c(radius), _c(radius),
        _c(width - radius))


def _bar_up(x: float, y: float, width: float, height: float, rounded: bool = True) -> str:
    """A column that grows upwards from `y + height`: rounded at the top only."""
    radius = min(_RADIUS, width / 2.0, height) if rounded else 0.0
    if height <= 0:
        return ""
    return "M%s,%sv-%sa%s,%s 0 0 1 %s,-%sh%sa%s,%s 0 0 1 %s,%sv%sz" % (
        _c(x), _c(y + height), _c(height - radius), _c(radius), _c(radius), _c(radius),
        _c(radius), _c(width - 2 * radius), _c(radius), _c(radius), _c(radius), _c(radius),
        _c(height - radius))


def hbars(categories: Sequence[Any], series: Sequence[Any], label: str = "",
          shares: bool = False) -> str:
    """Horizontal bars, one row per category. One series: a single color with the
    value at the tip. Several: grouped bars, named by the legend. With `shares` the
    tip shows each bar's share of the total as well (the part-to-whole form)."""
    series = list(series)[:MAX_SERIES]
    names = [_clip(item, 34) for item in categories]
    gutter = min(250.0, max([len(name) for name in names] + [4]) * _CHAR + 16)
    single = len(series) == 1
    thick = _BAR if single else 10
    band = len(series) * (thick + 2) + 12
    top_pad, bottom_pad, right_pad = 6.0, 24.0, 96.0 if single else 16.0
    plot = WIDTH - gutter - right_pad
    ticks = _ticks(_top(series))
    scale = plot / ticks[-1]
    height = top_pad + band * len(names) + bottom_pad
    total = sum(value for value in (series[0]["values"] if series else []) if is_number(value))
    out = [_open(height, label)]
    for tick in ticks:
        x = gutter + tick * scale
        out.append('<line class="grid" x1="%s" y1="%s" x2="%s" y2="%s"/>'
                   % (_c(x), _c(top_pad), _c(x), _c(height - bottom_pad)))
        out.append('<text class="tick" x="%s" y="%s" text-anchor="middle">%s</text>'
                   % (_c(x), _c(height - 8), esc(compact(tick))))
    for row, name in enumerate(names):
        y = top_pad + row * band + 6
        middle = y + (band - 12) / 2.0 + 4
        out.append('<text class="name" x="%s" y="%s" text-anchor="end"><title>%s</title>%s'
                   '</text>' % (_c(gutter - 8), _c(middle), esc(categories[row]), esc(name)))
        for place, item in enumerate(series):
            value = item["values"][row] if row < len(item["values"]) else None
            if not is_number(value) or value <= 0:
                continue
            width = max(value * scale, 1.0)
            bar_y = y + place * (thick + 2)
            out.append('<path class="s%d" d="%s"><title>%s, %s: %s</title></path>' % (
                place + 1, _bar_right(gutter, bar_y, width, thick), esc(categories[row]),
                esc(item["name"]), esc(number(value))))
            if single:
                shown = number(value)
                if shares and total > 0:
                    shown += " (%s%%)" % number(round(100.0 * value / total, 1))
                out.append('<text class="value" x="%s" y="%s">%s</text>'
                           % (_c(gutter + width + 6), _c(bar_y + thick - 4), esc(shown)))
    out.append('<line class="axis" x1="%s" y1="%s" x2="%s" y2="%s"/>'
               % (_c(gutter), _c(top_pad), _c(gutter), _c(height - bottom_pad)))
    out.append("</svg>")
    return "".join(out)


def _frame(x_labels: Sequence[Any], ticks: Sequence[float], span: Optional[int], label: str,
           height: float = 260.0) -> Tuple[List[str], float, float, float, float]:
    """The shared frame of the time charts: gridlines, tick labels, three x labels."""
    left, right, top, bottom = 52.0, 20.0, 10.0, 28.0
    plot_w, plot_h = WIDTH - left - right, height - top - bottom
    out = [_open(height, label)]
    for tick in ticks:
        y = top + plot_h - (tick / ticks[-1]) * plot_h
        out.append('<line class="grid" x1="%s" y1="%s" x2="%s" y2="%s"/>'
                   % (_c(left), _c(y), _c(WIDTH - right), _c(y)))
        out.append('<text class="tick" x="%s" y="%s" text-anchor="end">%s</text>'
                   % (_c(left - 6), _c(y + 4), esc(compact(tick))))
    if x_labels:
        places = sorted(set([0, len(x_labels) // 2, len(x_labels) - 1]))
        for number_, place in enumerate(places):
            anchor = "start" if place == 0 else "end" if place == len(x_labels) - 1 \
                else "middle"
            if len(places) == 1:
                anchor = "middle"
            x = left + (plot_w * (place + 0.5) / len(x_labels))
            out.append('<text class="tick" x="%s" y="%s" text-anchor="%s">%s</text>' % (
                _c(x), _c(height - 8), anchor, esc(time_label(x_labels[place], span))))
    out.append('<line class="axis" x1="%s" y1="%s" x2="%s" y2="%s"/>'
               % (_c(left), _c(top + plot_h), _c(WIDTH - right), _c(top + plot_h)))
    return out, left, top, plot_w, plot_h


def _thin(x_labels: Sequence[Any], series: Sequence[Any]) -> Tuple[List[Any], List[Any]]:
    """Keep at most MAX_POINTS buckets (every n-th), so a long range stays readable."""
    step = int(math.ceil(len(x_labels) / float(MAX_POINTS))) if x_labels else 1
    if step <= 1:
        return list(x_labels), list(series)
    return list(x_labels[::step]), [{"name": item["name"], "values": item["values"][::step]}
                                    for item in series]


def columns(x_labels: Sequence[Any], series: Sequence[Any], span: Optional[int] = None,
            label: str = "") -> str:
    """Columns over time: one series, or several stacked with a gap between segments."""
    x_labels, series = _thin(x_labels, list(series)[:MAX_SERIES])
    ticks = _ticks(_top(series, stacked=True))
    out, left, top, plot_w, plot_h = _frame(x_labels, ticks, span, label)
    count = max(len(x_labels), 1)
    slot = plot_w / count
    width = max(min(24.0, slot - 2.0), 1.0)
    for place, bucket in enumerate(x_labels):
        x = left + slot * place + (slot - width) / 2.0
        base = top + plot_h
        drawn = [(number_, item) for number_, item in enumerate(series)
                 if place < len(item["values"]) and is_number(item["values"][place])
                 and item["values"][place] > 0]
        for order, (number_, item) in enumerate(drawn):
            value = item["values"][place]
            size = (value / ticks[-1]) * plot_h
            gap = 2.0 if order > 0 and size > 3 else 0.0
            out.append('<path class="s%d" d="%s"><title>%s, %s: %s</title></path>' % (
                number_ + 1,
                _bar_up(x, base - size, width, max(size - gap, 0.5), order == len(drawn) - 1),
                esc(time_label(bucket, span)), esc(item["name"]), esc(number(value))))
            base -= size
    out.append("</svg>")
    return "".join(out)


def lines(x_labels: Sequence[Any], series: Sequence[Any], span: Optional[int] = None,
          label: str = "", area: bool = False) -> str:
    """One line per series; a missing value breaks the line. A single series drawn as
    an area gets a light wash under it. Each line ends in a dot carrying its value."""
    x_labels, series = _thin(x_labels, list(series)[:MAX_SERIES])
    ticks = _ticks(_top(series))
    out, left, top, plot_w, plot_h = _frame(x_labels, ticks, span, label)
    count = max(len(x_labels), 1)

    def point(place: int, value: float) -> Tuple[float, float]:
        return (left + plot_w * (place + 0.5) / count,
                top + plot_h - (value / ticks[-1]) * plot_h)

    for number_, item in enumerate(series):
        runs = []  # type: List[List[Tuple[float, float]]]
        run = []  # type: List[Tuple[float, float]]
        last = None  # type: Optional[Tuple[int, Any]]
        for place, value in enumerate(item["values"][:len(x_labels)]):
            if is_number(value):
                run.append(point(place, max(value, 0)))
                last = (place, value)
            elif run:
                runs.append(run)
                run = []
        if run:
            runs.append(run)
        for run in runs:
            path = " ".join("%s,%s" % (_c(x), _c(y)) for x, y in run)
            if area and len(series) == 1 and len(run) > 1:
                out.append('<polygon class="s%d wash" points="%s %s,%s %s,%s"/>' % (
                    number_ + 1, path, _c(run[-1][0]), _c(top + plot_h), _c(run[0][0]),
                    _c(top + plot_h)))
            if len(run) == 1:
                out.append('<circle class="s%d dot" cx="%s" cy="%s" r="3"/>'
                           % (number_ + 1, _c(run[0][0]), _c(run[0][1])))
            else:
                out.append('<polyline class="l%d" points="%s"/>' % (number_ + 1, path))
        if last is not None:
            x, y = point(last[0], max(last[1], 0))
            out.append('<circle class="s%d dot" cx="%s" cy="%s" r="4"><title>%s, %s: %s'
                       '</title></circle>' % (number_ + 1, _c(x), _c(y),
                                              esc(time_label(x_labels[last[0]], span)),
                                              esc(item["name"]), esc(number(last[1]))))
    out.append("</svg>")
    return "".join(out)


def legend(names: Sequence[Any]) -> str:
    """The legend for two or more series, as HTML that wraps with the page. Text keeps
    the text color; the swatch beside it carries the series color."""
    names = list(names)
    if len(names) < 2:
        return ""
    items = "".join('<li><span class="swatch s%d"></span>%s</li>' % (place + 1, esc(name))
                    for place, name in enumerate(names[:MAX_SERIES]))
    return '<ul class="legend">%s</ul>' % items

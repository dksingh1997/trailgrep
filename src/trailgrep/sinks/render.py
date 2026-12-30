"""From a detection (and optionally its rule) to the text a sink sends.

`render_alert` picks the template for each part of the alert, in this order: the rule's
per-sink override, the rule's shared `alert` block, what the detection already carries,
then the default. A template that fails does not lose the alert: the default is used
for that part and the error is reported in `Rendered.template_errors`.
"""

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import escape, kinds
from .errors import TemplateError
from .model import as_dict, normal_detection, normal_severity, severity_rank
from .richtext import RichText
from .template import render_json, render_plain, render_segments, render_url
from .tmpl_expr import Scope
from .tmpl_filters import parse_time

# Names that the rule or Trailgrep supplies. Event fields can never replace them, and only
# these may provide the host of a link.
RESERVED = ("rule", "count", "window", "severity", "status", "title", "fields", "tags", "group",
            "rows", "samples", "row", "event", "detection", "detection_id", "time",
            "window_start", "window_end", "link", "runbook", "sink", "test", "action",
            "alerts", "digest", "suppressed_count")
TRUSTED = ("rule", "count", "window", "severity", "status", "detection_id", "time",
           "window_start", "window_end", "link", "runbook", "sink", "test", "action", "digest",
           "suppressed_count")

DEFAULT_TITLE = "{{ title | default(rule.name) | default(rule.id) | default(\"Trailgrep alert\") }}"
DEFAULT_BODY = (
    "{% if rule.description %}{{ rule.description | trim }}\n\n{% endif %}"
    "{% if detection.partial %}At least {% endif %}"
    "{{ count | default(1) }} matching {% if count == 1 %}event{% else %}events{% endif %}"
    "{% if window %} in {{ window }}{% endif %}"
    "{% if group %} for {% for key, value in group %}`{{ key }}` = `{{ value }}`"
    "{% if not loop.last %}, {% endif %}{% endfor %}{% endif %}."
)
DIGEST_TITLE = ("{{ count }} Trailgrep {% if count == 1 %}alert{% else %}alerts{% endif %}, "
                "highest severity {{ severity }}")
DIGEST_BODY = (
    "{% for item in alerts | limit(25) %}"
    "- **{{ item.severity | upper }}** {{ item.title }} (`{{ item.rule_id }}`)\n"
    "{% endfor %}"
    "{% if count > 25 %}\nand {{ count - 25 }} more.{% endif %}"
)
SUMMARY_TITLE = ("{{ suppressed_count }} Trailgrep "
                 "{% if suppressed_count == 1 %}alert was{% else %}alerts were{% endif %} "
                 "held back by the rate limit")
SUMMARY_BODY = (
    "This sink allows a limited number of messages per minute. These alerts were recorded "
    "in Trailgrep but not sent one by one:\n\n" + DIGEST_BODY.replace("count", "suppressed_count")
)
COMMON_KEYS = ("title", "body", "fields", "actions", "runbook")
URL_KEYS = ("href", "url", "client_url")


@dataclass
class Rendered(object):
    """The parts of one alert, ready for a sink to lay out.

    `title`, field labels and values, and the strings in `overrides` are plain text with
    no markup meaning; a sink escapes them for its destination. `body` is a `RichText`.
    """

    title: str = ""
    body: Any = field(default_factory=RichText)
    fields: List[Dict[str, str]] = field(default_factory=list)
    actions: List[Dict[str, str]] = field(default_factory=list)
    link: Optional[str] = None
    runbook: Optional[str] = None
    severity: str = "info"
    action: str = "trigger"  # trigger | resolve
    overrides: Dict[str, Any] = field(default_factory=dict)
    payload: Optional[str] = None  # a rule's JSON body for webhook-style sinks, rendered
    template_errors: List[str] = field(default_factory=list)
    kind: str = kinds.ALERT  # alert | report | playbook: see `trailgrep.sinks.kinds`
    link_label: str = "View alert"  # the words on the button that opens `link`

    @property
    def rich(self) -> RichText:
        return RichText.coerce(self.body)


def _duration(start: Any, end: Any) -> str:
    try:
        seconds = int(round((parse_time(end) - parse_time(start)).total_seconds()))
    except (ValueError, TypeError, OverflowError):
        return ""
    if seconds <= 0:
        return ""
    for size, unit in ((86400, "d"), (3600, "h"), (60, "m")):
        if seconds % size == 0:
            return "%d%s" % (seconds // size, unit)
    return "%ds" % seconds


def alert_url(detection: Dict[str, Any], base_url: Optional[str] = None) -> Optional[str]:
    """The link back to the alert in the Trailgrep app, or None when no base URL is known."""
    direct = escape.safe_url(detection.get("url"))
    if direct:
        return direct
    if detection.get("digest") or detection.get("test"):
        # A digest, a rate-limit summary and a test alert stand for no single stored
        # alert, so a link built from their id would lead nowhere.
        return None
    base = base_url or os.environ.get("TRAILGREP_PUBLIC_URL") or ""
    detection_id = detection.get("detection_id")
    if not base or not detection_id:
        return None
    return escape.safe_url("%s/alerts/%s" % (base.rstrip("/"),
                                             escape.url_component(str(detection_id))))


def build_context(detection: Any, rule: Any = None, sink: Any = None,
                  base_url: Optional[str] = None, action: str = "trigger") -> Scope:
    """The names a template can use. See docs/site/detections/alert-formatting.md."""
    detection = normal_detection(detection)
    rule = as_dict(rule)
    sink = as_dict(sink)
    alert = as_dict(rule.get("alert") or detection.get("alert"))
    samples = [row for row in (detection.get("samples") or detection.get("rows") or [])
               if isinstance(row, dict)]
    first = samples[0] if samples else {}
    # The result row that fired the rule, when the detection carries one. Its columns
    # (for example the aggregates of a `stats` stage) win over the first event's fields.
    result_row = detection.get("row") if isinstance(detection.get("row"), dict) else {}
    rule_view = {
        "id": rule.get("id") or detection.get("rule_id") or "",
        "name": rule.get("name") or detection.get("rule_name") or "",
        "severity": normal_severity(rule.get("severity") or detection.get("severity")),
        "description": rule.get("description") or detection.get("description") or "",
        "tags": list(rule.get("tags") or detection.get("tags") or []),
        "query": rule.get("query") or "",
        "window": rule.get("window") or "",
        "author": rule.get("author") or "",
        "references": list(rule.get("references") or []),
    }
    window = rule_view["window"] or detection.get("window") or _duration(
        detection.get("window_start"), detection.get("window_end"))
    values = {key: item for key, item in first.items() if key not in RESERVED}
    values.update({key: item for key, item in result_row.items() if key not in RESERVED})
    values.update({
        "rule": rule_view,
        "count": detection.get("count", len(samples) or 1),
        "window": window,
        "severity": normal_severity(detection.get("severity") or rule_view["severity"]),
        "status": detection.get("status") or "",
        "title": detection.get("title") or "",
        "fields": list(detection.get("fields") or []),
        "tags": list(detection.get("tags") or rule_view["tags"]),
        "group": dict(detection.get("group") or {}),
        "rows": samples,
        "samples": samples,
        "row": result_row or first,
        "event": first,
        "detection": detection,
        "detection_id": detection.get("detection_id") or "",
        "time": detection.get("_time") or "",
        "window_start": detection.get("window_start") or "",
        "window_end": detection.get("window_end") or "",
        "link": alert_url(detection, base_url) or "",
        "sink": {"name": sink.get("name") or "", "type": sink.get("type") or ""},
        "test": bool(detection.get("test")),
        "action": action,
        "alerts": list(detection.get("alerts") or []),
        "digest": bool(detection.get("digest")),
        "suppressed_count": detection.get("suppressed_count", 0),
    })
    scope = Scope(values, trusted=TRUSTED)
    runbook = alert.get("runbook") or rule.get("runbook") or detection.get("runbook")
    values["runbook"] = ""
    if isinstance(runbook, str) and runbook.strip():
        try:
            values["runbook"] = render_url(runbook, scope, engine=None) or ""
        except TemplateError:
            pass
    return scope


def _plain_tree(value: Any, scope: Scope, engine: Any) -> Any:
    """Render every string inside a nested override as a plain-text template."""
    if isinstance(value, str):
        return render_plain(value, scope, engine)
    if isinstance(value, list):
        return [_plain_tree(item, scope, engine) for item in value]
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if str(key) in URL_KEYS and isinstance(item, str):
                # A link target: event data may fill in a path, never choose the host.
                out[str(key)] = render_url(item, scope, engine) or ""
            else:
                out[str(key)] = _plain_tree(item, scope, engine)
        return out
    return value


def sink_override(alert: Dict[str, Any], sink_type: str, sink_name: Optional[str]) -> Dict[str, Any]:
    """The rule's override for this sink: by sink name first, then by sink type."""
    overrides = as_dict(alert.get("sinks"))
    for key in (sink_name, sink_type):
        if key and isinstance(overrides.get(key), dict):
            return overrides[key]
    return {}


def render_alert(detection: Any, sink_type: str, rule: Any = None, sink: Any = None,
                 action: str = "trigger", base_url: Optional[str] = None,
                 default_title: Optional[str] = None, default_body: Optional[str] = None,
                 payload_template: Optional[str] = None, strict: bool = False,
                 engine: Any = "auto") -> Rendered:
    """Render one alert for one sink. With `strict`, a bad template raises TemplateError."""
    detection = normal_detection(detection)
    rule_dict = as_dict(rule)
    sink_dict = as_dict(sink)
    sink_dict = dict(sink_dict, type=sink_dict.get("type") or sink_type)
    alert = as_dict(rule_dict.get("alert") or detection.get("alert"))
    override = sink_override(alert, sink_type, sink_dict.get("name"))
    scope = build_context(detection, rule_dict, sink_dict, base_url, action)
    values = scope.frames[0]
    errors = []  # type: List[str]
    is_digest = bool(detection.get("digest"))
    is_summary = bool(detection.get("rate_limit_summary"))

    def attempt(what: str, render: Any, fallback: Any) -> Any:
        try:
            return render()
        except TemplateError as err:
            if strict:
                raise
            errors.append("%s: %s" % (what, err))
            return fallback() if callable(fallback) else fallback

    # Title
    base_title = default_title or DEFAULT_TITLE
    if is_summary:
        base_title = SUMMARY_TITLE
    elif is_digest:
        base_title = DIGEST_TITLE

    def builtin_title() -> str:
        return render_plain(base_title, scope, None)

    if isinstance(override.get("title"), str):
        title = attempt("title", lambda: render_plain(override["title"], scope, engine),
                        builtin_title)
    elif is_digest or is_summary or values["title"]:
        title = builtin_title()
    elif isinstance(alert.get("title"), str):
        title = attempt("title", lambda: render_plain(alert["title"], scope, engine),
                        builtin_title)
    else:
        title = builtin_title()
    title = escape.one_line(title) or "Trailgrep alert"
    if action == "resolve":
        title = "Resolved: " + title
    if detection.get("test"):
        title = "[TEST] " + title
    values["title"] = title

    # Fields
    def render_fields(items: Any) -> List[Dict[str, str]]:
        out = []
        for item in items or []:
            item = as_dict(item)
            label = render_plain(str(item.get("label", "")), scope, engine)
            value = item.get("value", "")
            value = render_plain(value, scope, engine) if isinstance(value, str) else \
                render_plain("{{ v }}", Scope({"v": value}), None)
            if label.strip() or value.strip():
                out.append({"label": escape.one_line(label), "value": value})
        return out

    def stored_fields() -> List[Dict[str, str]]:
        return [{"label": escape.one_line(str(as_dict(item).get("label", ""))),
                 "value": escape.plain(str(as_dict(item).get("value", "")))}
                for item in detection.get("fields") or []]

    if isinstance(override.get("fields"), list):
        fields = attempt("fields", lambda: render_fields(override["fields"]), stored_fields)
    elif detection.get("fields"):
        fields = stored_fields()
    elif isinstance(alert.get("fields"), list):
        fields = attempt("fields", lambda: render_fields(alert["fields"]), [])
    else:
        fields = []

    # Body
    base_body = default_body or DEFAULT_BODY
    if is_summary:
        base_body = SUMMARY_BODY
    elif is_digest:
        base_body = DIGEST_BODY

    def builtin_body() -> RichText:
        return RichText.from_segments(render_segments(base_body, scope, None))

    body_template = override.get("body") if isinstance(override.get("body"), str) else None
    if body_template is None and not (is_digest or is_summary) and isinstance(alert.get("body"), str):
        body_template = alert["body"]
    if body_template is not None:
        body = attempt("body", lambda: RichText.from_segments(
            render_segments(body_template, scope, engine)), builtin_body)
    else:
        body = builtin_body()
    if action == "resolve" and body_template is None:
        body = RichText.from_segments([("lit", "This alert is closed in Trailgrep.", None)])

    # Links
    def render_actions(items: Any) -> List[Dict[str, str]]:
        out = []
        for item in items or []:
            item = as_dict(item)
            label = escape.one_line(render_plain(str(item.get("label") or item.get("name") or ""),
                                                 scope, engine))
            url = render_url(str(item.get("url") or ""), scope, engine)
            if label and url:
                out.append({"label": label, "url": url})
        return out

    source = override.get("actions") if isinstance(override.get("actions"), list) \
        else alert.get("actions")
    actions = attempt("actions", lambda: render_actions(source), []) if source else []
    runbook = values["runbook"] or None
    if isinstance(override.get("runbook"), str):
        runbook = attempt("runbook", lambda: render_url(override["runbook"], scope, engine),
                          runbook)

    extra = {key: item for key, item in override.items() if key not in COMMON_KEYS
             and key != "payload"}
    overrides = attempt("overrides", lambda: _plain_tree(extra, scope, engine), {})
    payload = None
    template = override.get("payload") if isinstance(override.get("payload"), str) \
        else payload_template
    if template:
        payload = attempt("payload", lambda: render_json(template, scope, engine), None)

    link = values["link"] or None
    return Rendered(title=title, body=body, fields=fields, actions=actions,
                    link=link, runbook=runbook,
                    severity=values["severity"], action=action, overrides=overrides,
                    payload=payload, template_errors=errors,
                    kind=kinds.message_kind(detection),
                    link_label=kinds.link_label(detection, link))


def check_alert_templates(alert: Any) -> List[Dict[str, Any]]:
    """Parse every template in a rule's `alert` block. Returns one entry per mistake:
    `{"path": "alert.sinks.slack.title", "message": ..., "line": ..., "column": ...}`.
    Rule validation can call this without any event data."""
    from .template import validate_template

    problems = []  # type: List[Dict[str, Any]]

    def walk(value: Any, path: str, is_url: bool = False) -> None:
        if isinstance(value, str):
            try:
                validate_template(value)
                if is_url:
                    check_url_template(value)
            except TemplateError as err:
                problems.append({"path": path, "message": err.message, "line": err.line,
                                 "column": err.column})
        elif isinstance(value, list):
            for index, item in enumerate(value):
                walk(item, "%s[%d]" % (path, index), is_url)
        elif isinstance(value, dict):
            for key, item in value.items():
                walk(item, "%s.%s" % (path, key), str(key) in URL_KEYS or str(key) == "runbook")

    walk(as_dict(alert), "alert")
    return problems


def check_url_template(source: str) -> None:
    """Raise TemplateError when a link target lets event data choose its host.

    A placeholder is allowed once the text before it holds the scheme and the host,
    closed by `/`, `?` or `#`. A value that Trailgrep or the rule supplies, such as
    `{{ link }}` or `{{ rule.id }}`, is allowed anywhere.
    """
    from .template import compile_template
    from .tmpl_expr import is_path, parse_path

    written = ""
    for node in compile_template(source).nodes:
        if node[0] == "text":
            written += node[1]
            continue
        if escape.origin_is_fixed(written):
            return
        base = node[1].base if node[0] == "out" else ""
        if node[0] == "out" and not node[1].filters and is_path(base) \
                and str(parse_path(base)[0]) in TRUSTED:
            written += "https://trailgrep.invalid/" if not written.strip() else ""
            continue
        raise TemplateError(
            "event data may appear in a link only after the host; write the scheme and the "
            "host as plain text, for example https://example.com/users/{{ name }}",
            getattr(node[1], "line", None) if node[0] == "out" else None,
            getattr(node[1], "column", None) if node[0] == "out" else None)


def highest_severity(detections: List[Dict[str, Any]]) -> str:
    best = "info"
    for item in detections:
        if severity_rank(item.get("severity")) > severity_rank(best):
            best = normal_severity(item.get("severity"))
    return best

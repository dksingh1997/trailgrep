"""`render_preview`: show a rule author what a sink would send, without sending it."""

import json
from typing import Any, Dict, Optional

from .base import get_sink_type
from .errors import SinkError
from .model import as_dict, normal_detection, sample_detection
from .redact import Redactor
from .render import render_alert

_BODY_FORMAT = {"slack": "slack", "teams": "teams", "email": "html", "github": "markdown",
                "jira": "adf"}


def render_preview(rule: Any, sample: Any = None, sink_type: str = "slack",
                   config: Optional[Dict[str, Any]] = None, sink_name: Optional[str] = None,
                   base_url: Optional[str] = "https://trailgrep.example.com",
                   action: str = "trigger") -> Dict[str, Any]:
    """Render `rule`'s alert for `sink_type` against a sample detection.

    Returns a JSON-ready dict. On success: `ok`, `title`, `body` (in the destination's
    own format, named by `body_format`), `body_plain`, `fields`, `actions`, `link`,
    `runbook` and `request` (method, URL, headers and body exactly as they would be
    sent, with secrets hidden). On a template mistake: `ok: false` and `error` with the
    message, line and column. Nothing is sent and no clock is read.

    `sample` defaults to the built-in sample detection; `config` defaults to the sink
    type's example config, so a preview works before a sink exists.
    """
    try:
        kind = get_sink_type(sink_type)
        detection = normal_detection(sample if sample is not None else sample_detection())
        # A stored detection already carries the title and fields its rule rendered. A
        # preview is for the rule being edited, so its templates must win over those.
        alert = as_dict(as_dict(rule).get("alert"))
        if isinstance(alert.get("title"), str):
            detection.pop("title", None)
        if isinstance(alert.get("fields"), list):
            detection.pop("fields", None)
        settings = kind.validate(config if config is not None else kind.example_config(),
                                 allow_private=True, allow_http=True)
        template = settings.get(kind.payload_field) if kind.payload_field else None
        rendered = render_alert(detection, kind.name, rule=rule,
                                sink={"name": sink_name or kind.name, "type": kind.name},
                                action=action, base_url=base_url,
                                default_title=kind.default_title, default_body=kind.default_body,
                                payload_template=template, strict=True)
        request = kind.build_request(detection, settings, rendered)
    except SinkError as err:
        return {"ok": False, "sink_type": str(sink_type), "error": err.to_dict()}
    except TypeError:
        return {"ok": False, "sink_type": str(sink_type),
                "error": {"code": "invalid_argument",
                          "message": "the rule and the sample detection must be objects"}}
    redactor = Redactor(kind.secrets(settings))
    if kind.secret_url:
        redactor.add(request.url)
    body_format = _BODY_FORMAT.get(kind.name, "plain")
    rich = rendered.rich
    body = {"slack": rich.to_slack, "teams": rich.to_teams, "html": rich.to_html,
            "markdown": rich.to_markdown, "adf": rich.to_adf,
            "plain": rich.to_plain}[body_format]()
    text = request.body.decode("utf-8", "replace")
    try:
        sent = redactor.value(json.loads(text))  # type: Any
    except ValueError:
        sent = redactor.text(text)
    return {
        "ok": True,
        "sink_type": kind.name,
        "title": rendered.title,
        "body": body,
        "body_format": body_format,
        "body_plain": rich.to_plain(),
        "fields": rendered.fields,
        "actions": rendered.actions,
        "link": rendered.link,
        "runbook": rendered.runbook,
        "severity": rendered.severity,
        "request": {"method": request.method,
                    "url": redactor.url(request.url, secret=kind.secret_url),
                    "headers": redactor.headers(request.headers), "body": sent},
    }

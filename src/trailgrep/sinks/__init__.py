"""Alert delivery: sink types, alert templates and the delivery engine.

    from trailgrep.sinks import deliver, send_test, flush_due, get_sink_type, list_sink_types
    from trailgrep.sinks import render_preview, check_alert_templates

    result = deliver(detection, sink)            # never raises for a delivery problem
    result.status                                # delivered | failed | skipped | queued | ...

A sink is a dict (or any object with `to_dict()`):

    {"id": "snk_1", "name": "secops-slack", "type": "slack",
     "config": {"webhook_url": "https://hooks.slack.com/services/..."},
     "min_severity": "medium", "digest_seconds": 0, "rate_limit_per_minute": 30}

See docs/site/detections/sinks.md and docs/site/detections/alert-formatting.md.
Standard library only.
"""

from . import types_aws, types_chat, types_direct, types_incident, types_ticket, types_webhook
from .base import (SinkType, dedup_key, get_sink_type, list_sink_types, register,
                   sink_schemas)
from .delivery import (DeliveryResult, DeliveryState, deliver, flush_due, resolve, send_test,
                       validate_sink)
from .errors import (SinkConfigError, SinkError, TemplateError, TransportError, UnknownSinkType,
                     UrlNotAllowed)
from .model import Field, Request, Response, sample_detection, sample_rule
from .preview import render_preview
from .render import Rendered, build_context, check_alert_templates, render_alert
from .template import render_json, render_plain, render_url, validate_template
from .transport import DefaultTransport
from .types_webhook import sign_body, verify_signature

__all__ = [
    "DefaultTransport", "DeliveryResult", "DeliveryState", "Field", "Rendered", "Request",
    "Response", "SinkConfigError", "SinkError", "SinkType", "TemplateError", "TransportError",
    "UnknownSinkType", "UrlNotAllowed", "build_context", "check_alert_templates", "dedup_key",
    "deliver", "flush_due", "get_sink_type", "list_sink_types", "register", "render_alert",
    "render_json", "render_plain", "render_preview", "render_url", "resolve",
    "sample_detection", "sample_rule", "send_test", "sign_body", "sink_schemas",
    "validate_sink", "validate_template", "verify_signature",
]

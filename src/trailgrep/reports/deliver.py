"""Send a finished report through a sink: by email, into object storage, or as a
summary through any other sink.

    outcome = deliver(app, body, run, files, transport, now, document)
    outcome["status"]          # "delivered" or "failed", never raises for a delivery fault
    outcome["output"]          # attached | stored | linked | kept

A report's delivery names a stored sink by id or name. The sink supplies where to send
and the credentials; the report supplies what is sent. Every message goes through a
transport, the same callable the sinks package uses (`transport(request) -> response`),
so tests inject a fake and nothing leaves the machine.

- `email` (an email sink): one message with a short plain-text summary and every file
  attached.
- `objstore` (an object storage sink): one object per file under
  `<prefix>/<report name>/<generated time>/<file name>`.
- `sink` (any sink): an email sink gets the files attached and an object storage sink
  gets them stored, as above. Every other type (Slack, Teams, a webhook, a pager, a
  ticket) carries no file, so it gets a summary through `trailgrep.sinks.deliver`: the
  title, the period, one headline number per section, the file names, and a link to
  the download, or the place to download it when the server's public URL is not set.

One attempt is made. A failure is recorded on the run with its reason, with secrets
masked, and the output stays on the server for download.

A run that is sent can hold less than its report asks for: parts that kept their limit
of rows (`cut` on the run) and parts that were left out (`skipped`). Every message says
so where it is read first. An email says it in its subject and names the parts in its
text. A summary says it above its sections, in a fact of its own (`Not complete`), and
a machine gets it as data (`run` in a webhook's payload).
"""

import hashlib
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
from email.utils import formatdate, parseaddr
from typing import Any, Dict, List, Mapping, Optional, Sequence

from trailgrep.sinks import DeliveryState, get_sink_type
from trailgrep.sinks import deliver as send_alert
from trailgrep.sinks.errors import SinkError
from trailgrep.sinks.model import Request
from trailgrep.sinks.redact import Redactor

from . import summary
from .model import delivery_of, iso
from .render import slug, stamp

__all__ = ["deliver", "find_sink", "check_sink", "sink_reference", "DeliveryProblem",
           "MAX_EMAIL_BYTES"]

#: Larger output is not mailed; most mail servers refuse it anyway.
MAX_EMAIL_BYTES = 20 * 1024 * 1024
#: The most characters of an email's subject.
_SUBJECT_CHARS = 250
_TYPES = {"email": "email", "objstore": "objstore"}
#: The sink types that carry the files themselves; the others get a summary.
_CARRIES = {"email": "attached", "objstore": "stored"}


class DeliveryProblem(Exception):
    """The delivery cannot be made as configured. The message says what to change."""


def find_sink(store: Any, reference: str, reveal: bool = False) -> Any:
    """The sink a delivery names, by id or by name; None when there is none."""
    record = store.find("sinks", reference) or store.get_by_unique("sinks", reference)
    if record is not None and reveal:
        record = store.reveal("sinks", record.id)
    return record


def sink_reference(delivery: Mapping[str, Any]) -> Any:
    """The id or name of the sink a delivery names."""
    return delivery.get("sink_id") if delivery.get("type") == "sink" else delivery.get("sink")


def check_sink(store: Any, delivery: Optional[Mapping[str, Any]]) -> None:
    """Refuse a delivery whose sink is missing or of the wrong type. Used on save."""
    if not delivery:
        return
    reference = sink_reference(delivery)
    record = find_sink(store, reference)
    if delivery["type"] == "sink":
        if record is None:
            raise DeliveryProblem("There is no sink with the id or name %s. Create the "
                                  "sink first, or leave delivery out to keep the output "
                                  "for download." % reference)
        return
    if record is None:
        raise DeliveryProblem("There is no sink named %s. Create an %s sink first, or "
                              "leave delivery out to keep the output for download."
                              % (delivery["sink"], _TYPES[delivery["type"]]))
    if record.body.get("type") != _TYPES[delivery["type"]]:
        raise DeliveryProblem("The sink %s is a %s sink. A report delivered by %s needs a "
                              "sink of type %s." % (record.body.get("name"),
                                                    record.body.get("type"), delivery["type"],
                                                    _TYPES[delivery["type"]]))


def _address(value: str) -> str:
    return parseaddr(value)[1]


def _subject_note(run: Mapping[str, Any]) -> str:
    """What the subject of an email says after the report's name when the run holds
    less than the report asks for, else ""."""
    cut, skipped = bool(run.get("cut")), bool(run.get("skipped"))
    if cut and skipped:
        return ", rows and parts left out"
    return ", rows left out" if cut else ", parts left out" if skipped else ""


def _left_out(run: Mapping[str, Any]) -> List[str]:
    """The lines of a message that say which parts of a run do not hold every row their
    query returned, which were left out, and which did not read every matching event:
    nothing when the run is complete. Read from the run record, so the message and the
    record agree."""
    lines = []  # type: List[str]
    cut = [entry for entry in run.get("cut") or [] if isinstance(entry, Mapping)]
    if cut:
        lines.append("Not every row is in this report. These parts keep the rows up to "
                     "their limit:")
        lines += ["- %s: %s" % (" ".join(str(entry.get("title") or entry.get("id")).split()),
                                summary.rows_said(entry.get("kept"), entry.get("of"),
                                                  entry.get("at_least")))
                  for entry in cut]
        lines.append("")
    skipped = [entry for entry in run.get("skipped") or [] if isinstance(entry, Mapping)]
    if skipped:
        lines.append("Not every part is in this report. These parts were left out of this "
                     "run:")
        lines += ["- %s: %s" % (" ".join(str(entry.get("title") or entry.get("id")).split()),
                                " ".join(str(entry.get("note") or "no reason given").split()))
                  for entry in skipped]
        lines.append("")
    partial = [entry for entry in run.get("incomplete") or [] if isinstance(entry, Mapping)]
    if partial:
        lines.append("This report is incomplete. These parts do not cover every matching "
                     "event:")
        lines += ["- %s: %s" % (" ".join(str(entry.get("title") or entry.get("id")).split()),
                                " ".join(str(entry.get("message") or "").split()))
                  for entry in partial]
        lines.append("")
    return lines


def _email(config: Mapping[str, Any], body: Mapping[str, Any], run: Mapping[str, Any],
           files: Sequence[Mapping[str, Any]], subject: Optional[str], now: float) -> Request:
    total = sum(len(item["data"]) for item in files)
    if total > MAX_EMAIL_BYTES:
        raise DeliveryProblem("The output is %d MB, more than the %d MB that is sent by "
                              "email. Deliver this report to object storage instead."
                              % (total // (1024 * 1024), MAX_EMAIL_BYTES // (1024 * 1024)))
    period = run.get("period") or {}
    title = subject or body.get("name") or "Report"
    prefix = config.get("subject_prefix", "[Trailgrep]")
    line = " ".join(("%s %s (%s)" % (prefix, title, str(period.get("end") or "")[:10])).split())
    # A long subject is shortened before the words that say rows or parts were left out.
    note = _subject_note(run)
    line = line[:_SUBJECT_CHARS - len(note)] + note
    sender = _address(config["from"])
    recipients = [_address(value) for value in config["to"]]
    copies = [_address(value) for value in config.get("cc") or []]
    message = EmailMessage(policy=SMTP_POLICY)
    message["Subject"] = line
    message["From"] = config["from"]
    message["To"] = ", ".join(recipients)
    if copies:
        message["Cc"] = ", ".join(copies)
    if config.get("reply_to"):
        message["Reply-To"] = config["reply_to"]
    unique = hashlib.sha256(("report/%s" % run.get("id")).encode("utf-8")).hexdigest()
    message["Message-ID"] = "<%s@%s>" % (unique[:32], sender.rsplit("@", 1)[-1])
    message["Date"] = formatdate(now, usegmt=True)
    message["Auto-Submitted"] = "auto-generated"
    text = ["Report: %s" % (body.get("name") or ""),
            "Period: %s to %s (UTC)" % (period.get("start"), period.get("end")),
            "Run as: %s" % (run.get("ran_as") or "system"), ""]
    if body.get("description"):
        text[1:1] = [str(body["description"])]
    text.extend(_left_out(run))
    text.append("Attached: %s" % ", ".join(item["name"] for item in files))
    message.set_content("\n".join(text) + "\n")
    for item in files:
        main, _, sub = item["content_type"].split(";")[0].strip().partition("/")
        message.add_attachment(bytes(item["data"]), maintype=main or "application",
                               subtype=sub or "octet-stream", filename=item["name"])
    message.set_boundary("trailgrep-%s" % unique[32:56])
    port = config.get("smtp_port", 587)
    return Request(
        method="SMTP", kind="smtp",
        url="%s://%s:%d" % ("smtps" if config.get("security") == "tls" else "smtp",
                            config["smtp_host"], port),
        headers={"Subject": message["Subject"], "From": config["from"], "To": message["To"]},
        body=message.as_bytes(),
        meta={"host": config["smtp_host"], "port": port,
              "security": config.get("security") or "starttls",
              "username": config.get("username"), "password": config.get("password"),
              "envelope_from": sender, "recipients": recipients + copies})


def _objects(app: Any, config: Mapping[str, Any], delivery: Mapping[str, Any],
             folder: str, body: Mapping[str, Any],
             files: Sequence[Mapping[str, Any]]) -> List[Request]:
    prefix = (delivery.get("prefix") or "reports").strip("/")
    store_url = config.get("url") or app.config.get("objstore_url")
    out = []
    for item in files:
        key = "%s/%s/%s/%s" % (prefix, slug(body.get("name")), folder, item["name"])
        out.append(Request(method="PUT", kind="objstore", url="objstore://%s" % key,
                           headers={"Content-Type": item["content_type"]},
                           body=bytes(item["data"]),
                           meta={"store_url": store_url, "key": key, "append": False}))
    return out


def _summary(app: Any, sink: Mapping[str, Any], sink_id: str, body: Mapping[str, Any],
             run: Mapping[str, Any], files: Sequence[Mapping[str, Any]], transport: Any,
             now: float, document: Optional[Mapping[str, Any]],
             out: Dict[str, Any]) -> None:
    """Send the summary of a run through a sink that carries no file."""
    where = summary.links(app, run)
    period = run.get("period") or {}
    name = str(body.get("name") or "Report")
    moment = iso(now)
    fields = [{"label": "Period", "value": "%s to %s (UTC)" % (period.get("start"),
                                                                period.get("end"))},
              {"label": "Run as", "value": run.get("ran_as") or "system"},
              {"label": "Run", "value": run.get("id") or ""}]
    if summary.not_complete(run):
        fields.append({"label": "Not complete", "value": summary.not_complete(run)})
    detection = {
        "_time": moment, "detection_id": "report_%s" % run.get("id"),
        "rule_id": "trailgrep.report", "rule_name": name, "severity": "info",
        "tags": ["trailgrep.report"], "group": {},
        "window_start": period.get("start") or moment,
        "window_end": period.get("end") or moment, "count": 1,
        "title": "Report: %s" % name, "fields": fields, "samples": [],
        # The summary is carried as data, so a sink escapes it for its own markup.
        "report_message": summary.message(body, run, document, files, where),
        # What a machine reads to tell a run that holds everything from one that does
        # not: the same lists as on the run record.
        "report_run": {
            "id": run.get("id"), "report_id": run.get("report_id"),
            "complete": run.get("complete"),
            "cut": [dict(entry) for entry in run.get("cut") or []
                    if isinstance(entry, Mapping)],
            "skipped": [dict(entry) for entry in run.get("skipped") or []
                        if isinstance(entry, Mapping)]},
    }
    if where.get("page"):
        detection["url"] = where["page"]
    rule = {"id": "trailgrep.report", "name": name,
            "alert": {"body": "{{ detection.report_message }}"}}  # type: Dict[str, Any]
    if where.get("download"):
        rule["alert"]["actions"] = [{"label": "Download the output",
                                     "url": where["download"]}]
    # One attempt: a summary that may have arrived is not sent a second time.
    target = dict(sink)
    target.update({"id": sink_id, "max_retries": 0})
    result = send_alert(detection, target, transport, lambda seconds: None, now, rule=rule,
                        state=DeliveryState(), force=True)
    if not result.ok:
        raise DeliveryProblem("The sink %s did not accept the summary: %s."
                              % (out["sink"], result.error or result.reason or result.status))
    out["sent"] = 1
    out["output"] = "linked" if where.get("download") else "kept"
    out["detail"] = "Sent a summary to the %s sink %s. %s" % (
        sink.get("type"), out["sink"],
        "It links to the download." if where.get("download") else
        "It says where to download the output, because the server's public URL is not set.")


def deliver(app: Any, body: Mapping[str, Any], run: Mapping[str, Any],
            files: Sequence[Mapping[str, Any]], transport: Any, now: float,
            document: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Send `files` as the report's delivery says. Returns what happened:
    `{"type", "sink", "sink_type", "output", "status", "detail", "sent"}`. Never raises
    for a delivery fault."""
    delivery = delivery_of(body) or {}
    reference = sink_reference(delivery)
    out = {"type": delivery.get("type"), "sink": reference, "sink_type": None,
           "output": None, "status": "failed", "detail": None,
           "sent": 0}  # type: Dict[str, Any]
    redactor = Redactor(())
    try:
        record = find_sink(app.store, reference, reveal=True)
        if record is None:
            raise DeliveryProblem("The sink %s no longer exists." % reference)
        sink = record.body
        out["sink"] = sink.get("name") or record.id
        out["sink_type"] = sink.get("type")
        by_sink = delivery.get("type") == "sink"
        if not by_sink and sink.get("type") != _TYPES.get(delivery.get("type")):
            raise DeliveryProblem("The sink %s is a %s sink, not %s."
                                  % (out["sink"], sink.get("type"), delivery.get("type")))
        if sink.get("enabled") is False:
            raise DeliveryProblem("The sink %s is disabled." % out["sink"])
        sink_type = get_sink_type(sink["type"])
        redactor = Redactor(sink_type.secrets(sink.get("config") or {}))
        carried = _CARRIES.get(sink.get("type"))
        if carried is None:
            _summary(app, sink, record.id, body, run, files, transport, now, document, out)
            out["status"] = "delivered"
            return out
        private, plain = sink.get("allow_private") is True, sink.get("allow_http") is True
        config = sink_type.validate(sink.get("config") or {}, private, plain)
        redactor = Redactor(sink_type.secrets(config))
        if carried == "attached":
            requests = [_email(config, body, run, files, delivery.get("subject"), now)]
        else:
            folder = (stamp(document) if document is not None else "") or "undated"
            requests = _objects(app, config, delivery, folder, body, files)
        for request in requests:
            request.timeout = float(sink.get("timeout_seconds") or 30)
            request.meta["allow_private"] = private
            response = transport(request)
            outcome = sink_type.interpret(response)
            if not outcome.ok:
                raise DeliveryProblem("The %s refused the report: %s."
                                      % ("mail server" if carried == "attached"
                                         else "object store", outcome.error or "error"))
            out["sent"] += 1
        out["status"] = "delivered"
        out["output"] = carried
        out["detail"] = "Sent to %d recipient%s." % (
            len(requests[0].meta["recipients"]),
            "" if len(requests[0].meta["recipients"]) == 1 else "s") \
            if carried == "attached" else \
            "Stored %d object%s under %s." % (
                out["sent"], "" if out["sent"] == 1 else "s",
                requests[0].meta["key"].rsplit("/", 1)[0] if requests else "")
    except DeliveryProblem as err:
        out["detail"] = redactor.text(str(err))
    except SinkError as err:
        out["detail"] = redactor.text("The report could not be sent: %s." % err)
    except Exception as err:  # noqa: BLE001 - a delivery fault never stops the service
        out["detail"] = redactor.text("The report could not be sent (%s)."
                                      % type(err).__name__)
        log = getattr(app, "log", None)
        if callable(log):
            log("reports: delivery failed: %s: %s" % (type(err).__name__,
                                                      redactor.text(str(err))))
    return out

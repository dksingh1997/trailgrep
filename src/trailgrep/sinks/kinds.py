"""What a message is about: an alert, a report that is ready, a playbook's message or
a change to a case.

Almost every message a sink sends is an alert. Three other things travel through the
same sinks: the summary of a finished report (`trailgrep.reports.deliver`), the message a
playbook step sends (`trailgrep.respond.builtin`) and what happened to a case
(`trailgrep.sinks.cases`). All arrive shaped like a detection, because that is what a sink
lays out. They are told apart here, so that a sink does not call a report an alert,
link it as "View alert", or tell a machine `alert.triggered`.

    kind = message_kind(detection)        # "alert", "report", "playbook" or "case"
    link_label(detection, link)           # "View alert", "View report", "View case", ...
    event_name(detection, action)         # "alert.triggered", "case.created", ...
    record_view(detection)                # what a machine destination receives

An alert goes through none of the branches below that change anything: what a sink
sends for an alert is the same bytes as before this module existed.

How the others are recognised: by the reserved rule id and the key their text is
carried under, both of which only those packages write (`trailgrep.report` with
`report_message`, `trailgrep.playbook` with `playbook_message`, `trailgrep.case` with
`case_message`). A detection may also say `message_kind` itself. A rule a person wrote
cannot produce any of them: a detection never carries those keys.

A case message says which of three things happened under `case_event`: `case.created`,
`case.status_changed` or `case.assigned`. That is the event name a machine receives.
"""

from typing import Any, Dict, List, Optional

from .model import SEVERITY_LABEL, as_dict

__all__ = ["ALERT", "REPORT", "PLAYBOOK", "CASE", "KINDS", "CASE_EVENTS", "CASE_CREATED",
           "CASE_STATUS_CHANGED", "CASE_ASSIGNED", "message_kind", "event_name",
           "link_label", "link_text", "link_noun", "link_key", "record_view", "facts",
           "headline", "badge", "details", "syslog_id", "name_label"]

ALERT, REPORT, PLAYBOOK, CASE = "alert", "report", "playbook", "case"
KINDS = (ALERT, REPORT, PLAYBOOK, CASE)
CASE_CREATED, CASE_STATUS_CHANGED, CASE_ASSIGNED = \
    "case.created", "case.status_changed", "case.assigned"
CASE_EVENTS = (CASE_CREATED, CASE_STATUS_CHANGED, CASE_ASSIGNED)
#: kind: (reserved rule id, the key that carries the text).
_CARRIED = {REPORT: ("trailgrep.report", "report_message"),
            PLAYBOOK: ("trailgrep.playbook", "playbook_message"),
            CASE: ("trailgrep.case", "case_message")}
#: The path of a playbook run's page. A playbook message links to it when no alert
#: started the run; otherwise it links to the alert.
_RUN_PATH = "/alerts/playbooks/runs/"


def message_kind(detection: Any) -> str:
    """`alert`, `report` or `playbook`."""
    record = as_dict(detection)
    said = record.get("message_kind")
    if said in _CARRIED:
        return str(said)
    for kind, (rule_id, key) in _CARRIED.items():
        if record.get("rule_id") == rule_id and key in record:
            return kind
    return ALERT


def _links_to_run(link: Optional[str]) -> bool:
    return bool(link) and _RUN_PATH in str(link)


def link_label(detection: Any, link: Optional[str] = None) -> str:
    """The words on the button that opens the message's page in Trailgrep."""
    kind = message_kind(detection)
    if kind == REPORT:
        return "View report"
    if kind == CASE:
        return "View case"
    if kind == PLAYBOOK and _links_to_run(link):
        return "View run"
    return "View alert"


def link_text(detection: Any, link: Optional[str] = None) -> str:
    """The same as a phrase for a destination that shows a plain link."""
    return link_label(detection, link) + " in Trailgrep"


def link_noun(detection: Any, link: Optional[str] = None) -> str:
    """The one word written before the address in a text message: `Alert: https://...`."""
    return link_label(detection, link).split(" ", 1)[1].capitalize()


def link_key(detection: Any, link: Optional[str] = None) -> str:
    """The name of the link in a machine payload: `alert_url`, `report_url`, `run_url`,
    `case_url`."""
    return link_noun(detection, link).lower() + "_url"


def event_name(detection: Any, action: str = "trigger") -> str:
    """What a machine destination is told happened."""
    record = as_dict(detection)
    kind = message_kind(record)
    if kind == REPORT:
        return "report.ready"
    if kind == PLAYBOOK:
        return "playbook.message"
    if kind == CASE:
        said = record.get("case_event")
        return str(said) if said in CASE_EVENTS else CASE_STATUS_CHANGED
    if record.get("test"):
        return "alert.test"
    if action == "resolve":
        return "alert.resolved"
    if record.get("rate_limit_summary"):
        return "alert.rate_limit_summary"
    if record.get("digest"):
        return "alert.digest"
    return "alert.triggered"


def record_view(detection: Any) -> Optional[Dict[str, Any]]:
    """What a machine destination receives for a report, a playbook message or a case
    message; None for an alert, whose record is sent as it is.

    Nothing in it describes a rule, a group, a count of events or a window, because
    there is none: `kind`, `id`, `name` (the report's or the playbook's, or the title
    of the case), `title`, `fields`, `message`, and for a report its `period` and its
    `run` (the run's id, whether it is `complete`, and the parts that were `cut` or
    `skipped`, as the run records them), for a
    playbook its `severity`. A case message has `event` (one of `CASE_EVENTS`), `id`
    (the id of the case), `severity` and `case`: its status, owner, tags, who made the
    change, and what the changed value was before.
    """
    record = as_dict(detection)
    kind = message_kind(record)
    if kind == ALERT:
        return None
    out = {"_time": record.get("_time"), "kind": kind,
           "id": record.get("detection_id"), "name": record.get("rule_name"),
           "title": record.get("title"), "fields": list(record.get("fields") or []),
           "message": record.get(_CARRIED[kind][1])}  # type: Dict[str, Any]
    if kind == REPORT:
        out["period"] = {"start": record.get("window_start"), "end": record.get("window_end")}
        if isinstance(record.get("report_run"), dict):
            # Whether the run holds all of what its report asks for, as data.
            out["run"] = dict(record["report_run"])
    else:
        out["severity"] = record.get("severity")
    if kind == CASE:
        case = as_dict(record.get("case"))
        out["event"] = event_name(record)
        out["id"] = case.get("id") or record.get("detection_id")
        out["message_id"] = record.get("detection_id")
        out["case"] = case
    if record.get("url"):
        out["url"] = record["url"]
    return out


def name_label(detection: Any) -> str:
    """The label of the name in a flat list of facts: `ruleName` for an alert."""
    return {ALERT: "ruleName", REPORT: "reportName", PLAYBOOK: "playbookName",
            CASE: "caseTitle"}[message_kind(detection)]


def syslog_id(detection: Any, action: str = "trigger") -> str:
    """The message id of a syslog line."""
    kind = message_kind(detection)
    if kind != ALERT:
        return kind
    return "resolve" if action == "resolve" else "alert"


def facts(detection: Any, severity: str, when: Optional[str]) -> Optional[List[str]]:
    """The short facts under a chat card for a report or a playbook message; None for an
    alert. No rule id and no event count: neither exists. A report has no severity.

    Every entry is `Label: value` except the time, which is how the sinks that draw a
    table from these facts tell the time apart. The list is never empty."""
    kind = message_kind(detection)
    if kind == ALERT:
        return None
    parts = [] if kind == REPORT else ["Severity: %s" % SEVERITY_LABEL[severity]]
    if kind == CASE:
        case = as_dict(as_dict(detection).get("case"))
        if case.get("status"):
            parts.append("Status: %s" % str(case["status"]).replace("_", " "))
        if case.get("owner"):
            parts.append("Owner: %s" % case["owner"])
    if when:
        parts.append(when)
    return parts or ["Kind: Report"]


def headline(detection: Any, severity: str, title: str) -> str:
    """The one-line subject of a ticket, a page or a mail: `[HIGH] title`. A report has
    no severity, so its headline is its title."""
    if message_kind(detection) == REPORT:
        return title
    return "[%s] %s" % (SEVERITY_LABEL[severity].upper(), title)


def badge(detection: Any, severity: str) -> str:
    """The word in capitals above the title of a card: the severity, or `REPORT`."""
    if message_kind(detection) == REPORT:
        return "REPORT"
    return SEVERITY_LABEL[severity].upper()


def details(detection: Any, severity: str, text: Optional[str], link: Optional[str],
            runbook: Optional[str]) -> Optional[Dict[str, Any]]:
    """The flat facts of a report or a playbook message for a destination with a details
    table; None for an alert."""
    record = as_dict(detection)
    kind = message_kind(record)
    if kind == ALERT:
        return None
    found = {"kind": kind, "name": record.get("rule_name"), "id": record.get("detection_id"),
             "description": text, link_key(record, link): link,
             "runbook": runbook}  # type: Dict[str, Any]
    if kind == REPORT:
        found["period_start"] = record.get("window_start")
        found["period_end"] = record.get("window_end")
    else:
        found["severity"] = severity
    if kind == CASE:
        case = as_dict(record.get("case"))
        found["event"] = event_name(record)
        found["id"] = case.get("id") or record.get("detection_id")
        found["status"] = case.get("status")
        found["owner"] = case.get("owner")
        found["changed_by"] = case.get("changed_by")
    return found

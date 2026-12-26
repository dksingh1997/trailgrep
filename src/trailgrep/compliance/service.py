"""The compliance service: list packs, build evidence, install a pack as a report.

    compliance = app.services.get("compliance") or create(app)
    compliance.packs()                                   # the list, broken files included
    evidence = compliance.evidence(request, "soc2", {"start": "-30d", "end": "now"})
    name, content_type, data = compliance.export(evidence, "html")
    record = compliance.install(request, "soc2", {"schedule": "monthly 1 06:00"})

The service keeps nothing of its own: packs are files, and evidence is built when asked
for, as the account that asks. A scheduled report that includes a pack calls `build`
with the request of the report's owner, so the owner's permissions and data scope
decide what the report holds.

A pack file that is wrong is listed with `status: "invalid"` and the reason. It cannot
be shown in full, built or installed until the file is fixed; the other packs work.

What an evidence report is: material an auditor can read next to your own records. It
never says a control is met, and nothing here computes a score. The list of packs, each
pack and each evidence report carry a `statement` that says so, so that no page has to
word it for itself.
"""

from typing import Any, Dict, List, Mapping, Optional, Tuple

from trailgrep.api import ApiError
from trailgrep.dashboards.model import clean_range, resolve_range

from . import evidence as builder
from . import packs as files
from . import render

__all__ = ["NAME", "ComplianceService", "create", "MAX_PERIOD_DAYS", "FORMATS"]

NAME = "compliance"
MAX_PERIOD_DAYS = 400
FORMATS = ("json", "html")
_INSTALL_KEYS = ("name", "description", "schedule", "timezone", "range", "format", "delivery",
                 "enabled")


class ComplianceService(object):
    """Compliance packs for one app."""

    def __init__(self, app: Any, folder: Optional[str] = None):
        self.app = app
        self.folder = folder

    # -- packs ------------------------------------------------------------------------------

    def packs(self) -> List[Dict[str, Any]]:
        """Every pack file, ordered by id: the ones that can be used with `status: "ok"`,
        and the ones that are wrong with `status: "invalid"` and the `reason`."""
        found = files.load_packs(self.folder)
        rows = [files.brief(found[name]) for name in found]
        rows += [files.invalid_brief(entry) for entry in files.invalid_packs(self.folder)]
        return sorted(rows, key=lambda row: (row["id"], row["status"] != "ok", row["file"] or ""))

    def pack(self, pack_id: str) -> Dict[str, Any]:
        """One pack in full. A pack whose file is wrong comes back with
        `status: "invalid"`, the reason and no controls, so a page can show why."""
        for entry in files.invalid_packs(self.folder):
            if entry["id"] == pack_id and pack_id not in files.load_packs(self.folder):
                out = files.invalid_brief(entry)
                out["control_count"] = out.pop("controls")
                out["controls"] = []
                out["statement"] = builder.pack_statement(None)
                return out
        out = files.view(files.get_pack(pack_id, self.folder))
        out["statement"] = builder.pack_statement(out.get("framework"))
        return out

    @staticmethod
    def statement() -> str:
        """What the packs are and are not, for the page that lists them."""
        return builder.LIST_STATEMENT

    # -- evidence ---------------------------------------------------------------------------

    def build(self, request: Any, pack_id: str, start: int, end: int,
              as_of: Optional[float] = None,
              controls: Optional[List[str]] = None) -> Dict[str, Any]:
        """The evidence for a pack between two epoch times, collected as `request`'s
        account. See `trailgrep.compliance.evidence.build` for the shape."""
        pack = files.get_pack(pack_id, self.folder)
        if controls:
            known = [control["id"] for control in pack["controls"]]
            unknown = [name for name in controls if name not in known]
            if unknown:
                raise ApiError.bad_request(
                    "The pack %s has no control %s. Its controls are: %s."
                    % (pack_id, unknown[0], ", ".join(known)), field="controls")
        return builder.build(self.app, request, pack, int(start), int(end), as_of, controls)

    def evidence(self, request: Any, pack_id: str, time_range: Any = None,
                 controls: Optional[List[str]] = None) -> Dict[str, Any]:
        """Like `build`, for a period given as `{"start", "end"}` with RFC 3339 or
        relative times. Without a period, the last 30 days."""
        files.get_pack(pack_id, self.folder)
        now = float(self.app.now())
        cleaned = clean_range(time_range) or {"start": "-30d", "end": "now"}
        start, end, _ = resolve_range(cleaned, now)
        if end <= start:
            raise ApiError.bad_request("The period is empty: start must be before end.",
                                       field="range")
        if end - start > MAX_PERIOD_DAYS * 86400:
            raise ApiError.bad_request(
                "The period is longer than %d days. Build one report per year, or per "
                "quarter." % MAX_PERIOD_DAYS, field="range")
        return self.build(request, pack_id, start, end, as_of=min(now, end) if end <= now
                          else now, controls=controls)

    def export(self, evidence: Mapping[str, Any], fmt: str) -> Tuple[str, str, bytes]:
        """(file name, content type, bytes) of evidence as `html` or `json`."""
        pack = evidence.get("pack") or {}
        period = evidence.get("period") or {}
        base = "%s-evidence-%s-to-%s" % (pack.get("id"), str(period.get("start"))[:10],
                                         str(period.get("end"))[:10])
        if fmt == "html":
            return base + ".html", "text/html; charset=utf-8", render.page(evidence)
        if fmt == "json":
            return base + ".json", "application/json", render.to_json(evidence)
        raise ApiError.bad_request("format must be one of: %s." % ", ".join(FORMATS),
                                   field="format")

    # -- as a scheduled report --------------------------------------------------------------

    def install(self, request: Any, pack_id: str,
                options: Optional[Mapping[str, Any]] = None) -> Any:
        """Create a scheduled report that builds this pack's evidence. The report is
        owned by the caller, so it holds what the caller may read. Returns the report
        record."""
        pack = files.get_pack(pack_id, self.folder)
        reports = self.app.services.get("reports")
        if reports is None:
            raise ApiError.unavailable("The reports service is not running, so a pack "
                                       "cannot be installed as a scheduled report.",
                                       "service_unavailable")
        options = dict(options or {})
        unknown = sorted(set(options) - set(_INSTALL_KEYS))
        if unknown:
            raise ApiError.bad_request("%s is not a field of this request; installing a "
                                       "pack accepts: %s."
                                       % (unknown[0], ", ".join(_INSTALL_KEYS)),
                                       field=unknown[0], accepted=list(_INSTALL_KEYS))
        body = {"name": "%s evidence" % pack["title"],
                "description": "Evidence to support an audit against %s. Not a statement "
                               "of compliance." % pack["framework"],
                "schedule": "monthly 1 06:00", "timezone": "UTC", "format": "html",
                "range": {"start": "-30d", "end": "now"}}  # type: Dict[str, Any]
        body.update({key: value for key, value in options.items() if value is not None})
        body["sections"] = [{"title": pack["title"], "pack": pack["id"]}]
        return reports.create(body, actor=getattr(request, "principal", request))


def create(app: Any) -> ComplianceService:
    return ComplianceService(app)

"""The dashboards service: stored dashboards, the built-in ones, and running them.

    dashboards = app.services["dashboards"]
    record = dashboards.create({"name": "AWS activity", "panels": [...]}, actor=principal)
    dashboards.run(request, record.id, variables={"account": "111122223333"})

Dashboards are stored in the kind `dashboards` (see `model` for the document). The
built-in dashboards are JSON files in `trailgrep/dashboards/builtin/`; installing one
copies it into the store, where it can be changed like any other.

Who may see and change a dashboard is in `sharing`. Every method that reads or changes
one takes `viewer`: the request (or principal) of whoever is asking. With a viewer, a
dashboard they may not see does not exist (404), and a change by someone who is neither
the owner nor an editor is refused (403) until they take ownership. Without a viewer
nothing is checked: that is for the server's own work, never for a request.

Running a dashboard runs every panel through `app.query(request, ...)`, so each viewer
gets the data their own roles allow, whoever made the dashboard.
"""

import json
import os
import threading
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from trailgrep.store import NotFoundError, StoreError, ValidationError

from . import model, sharing
from .runner import Runner
from .sharing import NotOwner

__all__ = ["NAME", "BUILTIN_DIRECTORY", "DashboardConflict", "DashboardService", "NotOwner",
           "create", "load_builtins"]

NAME = "dashboards"
BUILTIN_DIRECTORY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "builtin")
SORTS = ("name", "updated_at", "created_at")

_builtin_lock = threading.Lock()
_builtin_cache = {}  # type: Dict[str, Dict[str, Dict[str, Any]]]


class DashboardConflict(StoreError):
    """The change contradicts what is stored."""

    code = "conflict"
    status = 409


def who(actor: Any) -> Optional[str]:
    """The name shown as a dashboard's owner."""
    if actor is None:
        return None
    if isinstance(actor, str):
        return actor
    return getattr(actor, "username", None) or getattr(actor, "id", None)


def load_builtins(directory: str = BUILTIN_DIRECTORY) -> Dict[str, Dict[str, Any]]:
    """The built-in dashboards: file name without `.json` -> checked dashboard body.
    A file that is not a valid dashboard raises; the tests load every one."""
    with _builtin_lock:
        found = _builtin_cache.get(directory)
        if found is None:
            found = {}
            for entry in sorted(os.listdir(directory)):
                if not entry.endswith(".json"):
                    continue
                with open(os.path.join(directory, entry), encoding="utf-8") as handle:
                    document = json.load(handle)
                found[entry[:-len(".json")]] = model.import_document(document)
            _builtin_cache[directory] = found
        return found


class DashboardService(object):
    """Dashboards for one app."""

    def __init__(self, app: Any, runner: Optional[Runner] = None):
        self.app = app
        self.store = app.store
        self.runner = runner or Runner(app)

    # -- who is asking -----------------------------------------------------------------

    def viewer(self, caller: Any) -> Optional[sharing.Viewer]:
        """The viewer behind a request or a principal; None stays None (no check)."""
        return None if caller is None else sharing.viewer_of(caller, self.app)

    def can_view(self, record: Any, viewer: Any) -> bool:
        return sharing.can_view(record.body, self.viewer(viewer), self.store)

    def can_edit(self, record: Any, viewer: Any) -> bool:
        return sharing.can_edit(record.body, self.viewer(viewer), self.store)

    def view(self, record: Any, viewer: Any = None) -> Dict[str, Any]:
        return model.view(record, self.viewer(viewer), self.store)

    def brief(self, record: Any, viewer: Any = None) -> Dict[str, Any]:
        return model.brief(record, self.viewer(viewer), self.store)

    def _editable(self, dashboard_id: str, viewer: Any, action: str = "change") -> Any:
        """The record when the viewer may change (or delete) it. 404 when they may not
        even see it, 403 when they may see it and not change it."""
        record = self.get(dashboard_id, viewer)
        if viewer is None:
            return record
        who_asks = self.viewer(viewer)
        allowed = sharing.is_owner(record.body, who_asks, self.store) if action == "delete" \
            else sharing.can_edit(record.body, who_asks, self.store)
        if not allowed:
            raise sharing.refuse_edit("dashboard", record.body, action)
        return record

    # -- stored dashboards --------------------------------------------------------------

    def get(self, dashboard_id: str, viewer: Any = None) -> Any:
        """One dashboard. With `viewer`, one they may not see does not exist."""
        record = self.store.get("dashboards", dashboard_id)
        if viewer is not None and not self.can_view(record, viewer):
            # word for word what the store says about an id that is not there
            raise NotFoundError("no dashboard with id %r" % dashboard_id,
                                kind="dashboards", id=dashboard_id)
        return record

    def list(self, q: str = "", tag: Optional[str] = None, owner: Optional[str] = None,
             sort: str = "-updated_at", limit: int = 50, offset: int = 0,
             viewer: Any = None, mine: bool = False) -> Tuple[List[Any], int]:
        """(one page of records, how many match). With `viewer`, only what they may see;
        `mine` keeps only what they own."""
        descending = sort.startswith("-")
        key = sort[1:] if descending else sort
        if key not in SORTS:
            raise ValidationError("sort must be one of: %s (put - in front for descending)"
                                  % ", ".join(SORTS), field="sort")
        needle = (q or "").strip().lower()
        who_asks = self.viewer(viewer)
        found = []
        for record in self.store.list_all("dashboards"):
            body = record.body
            if who_asks is not None and not sharing.can_view(body, who_asks, self.store):
                continue
            if mine and who_asks is not None \
                    and not sharing.is_owner(body, who_asks, self.store):
                continue
            if needle and needle not in str(body.get("name") or "").lower() \
                    and needle not in str(body.get("description") or "").lower():
                continue
            if tag and tag not in (body.get("tags") or []):
                continue
            if owner and body.get("owner") != owner:
                continue
            found.append(record)

        def order(record: Any) -> Any:
            if key == "name":
                return (str(record.body.get("name") or "").lower(), record.id)
            return (getattr(record, key), record.id)
        found.sort(key=order, reverse=descending)
        return found[offset:offset + limit], len(found)

    def create(self, body: Any, actor: Any = None, builtin: Optional[str] = None) -> Any:
        cleaned = model.clean(body, store=self.store)
        cleaned.update(sharing.owner_fields(actor))
        cleaned["builtin"] = builtin
        return self.store.create("dashboards", cleaned, actor=actor)

    def update(self, dashboard_id: str, body: Any, actor: Any = None,
               version: Optional[int] = None, partial: bool = False,
               viewer: Any = None) -> Any:
        """Replace a dashboard, or with `partial` change only the keys that were sent.
        The owner and the built-in it came from never change here; `take_ownership`
        changes the owner. Only the owner changes who may see or change it."""
        record = self._editable(dashboard_id, viewer)
        stored = record.body
        kept = dict(stored) if partial else {
            key: stored.get(key) for key in ("owner", "owner_id", "builtin")}
        if not partial:
            # a replace that says nothing about sharing leaves the sharing as it is
            for key in sharing.FIELDS:
                if not (isinstance(body, Mapping) and body.get(key) is not None):
                    kept[key] = stored.get(key)
            kept["visibility"] = kept.get("visibility") or sharing.visibility_of(stored)
        cleaned = model.clean(body, partial_from=kept, store=self.store)
        if viewer is not None and sharing.changed(stored, cleaned) \
                and not sharing.is_owner(stored, self.viewer(viewer), self.store):
            raise NotOwner("Only the owner of this dashboard can change who may see or "
                           "change it. Take ownership of it first.")
        return self.store.update("dashboards", dashboard_id, cleaned,
                                 version=record.version if version is None else version,
                                 actor=actor)

    def take_ownership(self, dashboard_id: str, actor: Any, viewer: Any = None) -> Any:
        """Make `actor` the owner. They must be able to see the dashboard. The audit log
        keeps who took it and from whom.

        One transaction, which holds the store's write lock from the look at the
        dashboard to the write: the caller sees the dashboard as it is stored at that
        moment, and the owner before is the one it is taken from. Read before the
        write, both could be a moment old: of two people who took it at the same
        moment the audit log said that each took it from the first owner, and one
        that had just been made private could still be taken."""
        def change(body: Dict[str, Any]) -> None:
            body.update(sharing.owner_fields(actor))
            body.setdefault("visibility", sharing.visibility_of(body))

        with self.store.transaction():
            record = self.get(dashboard_id, actor if viewer is None else viewer)
            return self.store.mutate(
                "dashboards", dashboard_id, change, actor=actor,
                detail={"reason": "ownership taken",
                        "previous_owner": record.body.get("owner"),
                        "previous_owner_id": record.body.get("owner_id")})

    def delete(self, dashboard_id: str, actor: Any = None, viewer: Any = None) -> None:
        # One transaction: the viewer may delete the dashboard as it is stored now, not
        # as it was before someone else took ownership of it.
        with self.store.transaction():
            self._editable(dashboard_id, viewer, "delete")
            self.store.delete("dashboards", dashboard_id, actor=actor)

    def clone(self, dashboard_id: str, name: Optional[str] = None, actor: Any = None,
              viewer: Any = None) -> Any:
        """A copy owned by whoever makes it. The copy is private: copying something that
        was shared with a few roles must not show it to everyone."""
        record = self.get(dashboard_id, viewer)
        body = model.export_document(record.body)["dashboard"]
        body["name"] = name if name else "Copy of %s" % record.body.get("name")
        body["visibility"] = "private"
        return self.create(body, actor)

    def export(self, dashboard_id: str, viewer: Any = None) -> Dict[str, Any]:
        """The definition as a file. It holds queries, never data."""
        return model.export_document(self.get(dashboard_id, viewer).body)

    def import_document(self, document: Any, actor: Any = None) -> Any:
        """Create a dashboard from an exported file. Always a new dashboard."""
        cleaned = model.import_document(document)
        cleaned.update(sharing.owner_fields(actor))
        cleaned["builtin"] = None
        return self.store.create("dashboards", cleaned, actor=actor)

    # -- built-in dashboards ------------------------------------------------------------

    def _installed(self, viewer: Any = None) -> Dict[str, List[str]]:
        """Built-in name -> ids of its installed copies (those the viewer may see)."""
        found = {}  # type: Dict[str, List[str]]
        who_asks = self.viewer(viewer)
        for record in self.store.list_all("dashboards"):
            name = record.body.get("builtin")
            if name and (who_asks is None
                         or sharing.can_view(record.body, who_asks, self.store)):
                found.setdefault(name, []).append(record.id)
        return found

    def builtins(self, viewer: Any = None) -> List[Dict[str, Any]]:
        installed = self._installed(viewer)
        out = []
        for name, body in load_builtins().items():
            out.append({"name": name, "title": body["name"],
                        "description": body.get("description") or "",
                        "tags": list(body.get("tags") or []),
                        "panel_count": len(body.get("panels") or []),
                        "variables": [variable["name"] for variable in body["variables"]],
                        "installed": installed.get(name, [])})
        return out

    def builtin(self, name: str) -> Dict[str, Any]:
        found = load_builtins().get(name)
        if found is None:
            raise ValidationError(
                "There is no built-in dashboard named %s. The built-in dashboards are: %s."
                % (name, ", ".join(sorted(load_builtins()))), field="name")
        return found

    def install(self, name: str, actor: Any = None, replace: bool = False,
                viewer: Any = None) -> Any:
        """Copy a built-in dashboard into the store. A second install is refused unless
        `replace` is set, which puts the shipped version back over the installed copy;
        that is a change to the copy, so it needs the right to change it."""
        body = self.builtin(name)
        existing = self._installed(viewer).get(name) or []
        if existing and not replace:
            raise DashboardConflict(
                "The built-in dashboard %s is already installed as %s. Open that one, "
                "clone it, or install again with replace set to put the shipped version "
                "back." % (name, existing[0]), id=existing[0])
        document = model.export_document(body)["dashboard"]
        if existing:
            record = self._editable(existing[0], viewer)
            kept = {key: record.body.get(key) for key in
                    ("owner", "owner_id") + sharing.FIELDS}
            kept["builtin"] = name
            cleaned = model.clean(document, partial_from=kept)
            return self.store.update("dashboards", record.id, cleaned,
                                     version=record.version, actor=actor)
        return self.create(document, actor, builtin=name)

    # -- running ------------------------------------------------------------------------

    def run(self, request: Any, dashboard_id: str,
            variables: Optional[Mapping[str, Any]] = None,
            time_range: Optional[Mapping[str, Any]] = None,
            panel_ids: Optional[Sequence[str]] = None, refresh: bool = False) -> Dict[str, Any]:
        """Run a stored dashboard for the caller of `request`: they must be able to see
        it, and every panel runs inside their own data scope."""
        record = self.get(dashboard_id, request)
        out = self.runner.run(request, record.body, variables, time_range, panel_ids, refresh)
        out.update({"id": record.id, "name": record.body.get("name"),
                    "version": record.version})
        return out

    def preview(self, request: Any, body: Any,
                variables: Optional[Mapping[str, Any]] = None,
                time_range: Optional[Mapping[str, Any]] = None,
                refresh: bool = False) -> Dict[str, Any]:
        """Run a dashboard that is not stored (the editor's preview)."""
        return self.runner.run(request, model.clean(body, store=self.store), variables,
                               time_range, None, refresh)


def create(app: Any) -> DashboardService:
    return DashboardService(app)

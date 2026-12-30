"""Saved queries with the same sharing as dashboards.

`trailgrep.queryapi.saved.SavedQueries` knows two states, `private` and `workspace`. This
adds the third, `roles`, and editors, on the rules in `trailgrep.dashboards.sharing`:

    {"visibility": "roles", "shared_with_roles": ["analyst"], "editors": ["detection-eng"]}

What stays as it was, because people and the documentation rely on it:

- A request may still send `sharing` (`private` or `workspace`) or `shared` (true or
  false); the answer still carries both. `sharing` reads `private` for a query shared
  with roles, so anything that only knows the two states treats it as not public.
- A private query does not exist for anyone but its owner, administrators included.
- A caller who may change workspace settings may change or delete a query that is
  shared with the whole workspace without taking it over. The change is in the audit
  log under their name, like every change.

What is new: holders of a role in `editors` may change a query; anyone else who can see
it and may write saved queries takes ownership first (`take_ownership`), which the audit
log records with the previous owner; only the owner changes who may see or change it;
an update that says nothing about sharing leaves the sharing as it is.
"""

from typing import Any, Dict, List, Optional

from trailgrep.queryapi.errors import bad_request, forbidden, not_found
from trailgrep.queryapi.saved import SAVED, SORTABLE, SavedQueries, owner_of

from . import sharing

__all__ = ["SharedSavedQueries", "shared_saved_queries"]

_KEYS = {"owner_key": "owner", "name_key": "owner_name"}
_SHARING_KEYS = ("visibility", "sharing", "shared", "shared_with_roles", "editors")


def _effective(body: Dict[str, Any]) -> Dict[str, Any]:
    """The stored body with `visibility` filled in for a query saved before it existed."""
    if body.get("visibility") in sharing.VISIBILITIES:
        return body
    return dict(body, visibility="workspace" if body.get("sharing") == "workspace"
                else "private")


class SharedSavedQueries(SavedQueries):
    """`SavedQueries` with `visibility`, `shared_with_roles`, `editors` and ownership."""

    # -- who is asking -------------------------------------------------------------------

    def _viewer(self, caller: Any) -> sharing.Viewer:
        found = sharing.viewer_of(caller, self.app)
        # A private saved query is private from administrators too (see the module text).
        return sharing.Viewer(found.ident, found.roles, False, found.system, found.name)

    def _sees(self, viewer: sharing.Viewer, record: Any) -> bool:
        return sharing.can_view(_effective(record.body), viewer, None, **_KEYS)

    def _visible(self, principal: Any, record: Any) -> bool:
        return self._sees(self._viewer(principal), record)

    # -- the document --------------------------------------------------------------------

    def _clean(self, body: Dict[str, Any], stored: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if not isinstance(body, dict):
            raise bad_request("The request body must be a JSON object.")
        base = _effective(stored) if stored else {}
        sent = dict(body)
        visibility = sent.get("visibility")
        if visibility is not None:
            if visibility not in sharing.VISIBILITIES:
                raise bad_request("`visibility` must be private, workspace or roles.",
                                  "visibility")
            # the two-state field follows; whatever the body said about it is dropped
            sent["sharing"] = "workspace" if visibility == "workspace" else "private"
            sent.pop("shared", None)
        elif stored and "sharing" not in sent and "shared" not in sent:
            sent["sharing"] = "workspace" if base["visibility"] == "workspace" else "private"
            visibility = base["visibility"]
        clean = super(SharedSavedQueries, self)._clean(sent)
        if visibility is None:
            visibility = clean["sharing"]
        fields = sharing.clean(
            {"visibility": visibility, "shared_with_roles": body.get("shared_with_roles"),
             "editors": body.get("editors")},
            base, self.app.store, default="private")
        clean.update(fields)
        clean["sharing"] = "workspace" if fields["visibility"] == "workspace" else "private"
        return clean

    def _shown(self, record: Any, viewer: Optional[sharing.Viewer] = None) -> Dict[str, Any]:
        out = self._view(record)
        body = _effective(record.body)
        out.update(sharing.shown(body, viewer, None, **_KEYS))
        out["shared"] = out["visibility"] == "workspace"
        out["sharing"] = "workspace" if out["shared"] else "private"
        return out

    # -- reading -------------------------------------------------------------------------

    def get(self, request: Any, record_id: str) -> Dict[str, Any]:
        viewer = self._viewer(request)
        record = self.app.store.find(SAVED, record_id)
        if record is None or not self._sees(viewer, record):
            raise not_found("saved query")
        return self._shown(record, viewer)

    def list(self, request: Any, limit: int = 50, offset: int = 0, mine: bool = False,
             q: Optional[str] = None, sort: Optional[str] = None) -> Dict[str, Any]:
        """The caller's own queries and those shared with them: `{"items", "total",
        "next"}`. See `SavedQueries.list` for `mine`, `q` and `sort`."""
        viewer = self._viewer(request)
        me = owner_of(request.principal)
        wanted = q.strip().lower() if isinstance(q, str) else ""
        found = []  # type: List[Dict[str, Any]]
        for record in self.app.store.list_all(SAVED):
            if record.body.get("owner") != me and (mine or not self._sees(viewer, record)):
                continue
            view = self._shown(record, viewer)
            if wanted and wanted not in " ".join(
                    [view["name"] or "", view["description"], view["query"] or ""]
                    + view["tags"]).lower():
                continue
            found.append(view)
        if sort:
            key = sort[1:] if sort.startswith("-") else sort
            if key not in SORTABLE:
                raise bad_request("`sort` must be one of %s, with a leading - for descending."
                                  % ", ".join(SORTABLE), "sort")
            found.sort(key=lambda view: (str(view[key] or "").lower(), view["id"]),
                       reverse=sort.startswith("-"))
        page = found[offset:offset + limit]
        more = offset + limit < len(found)
        return {"items": page, "total": len(found),
                "next": str(offset + limit) if more else None}

    # -- changing ------------------------------------------------------------------------

    def _editable(self, request: Any, record_id: str, action: str = "change") -> Any:
        """The record when the caller may change (or delete) it. Raises 404 or 403."""
        viewer = self._viewer(request)
        record = self.app.store.find(SAVED, record_id)
        if record is None or not self._sees(viewer, record):
            raise not_found("saved query")
        body = _effective(record.body)
        if sharing.is_owner(body, viewer, None, **_KEYS):
            return record
        if action == "change" and sharing.can_edit(body, viewer, None, **_KEYS):
            return record
        if body["visibility"] == "workspace" and request.access.allowed("settings:write"):
            return record  # shared with everyone, and the caller administers the workspace
        raise forbidden(
            "Only %s, who saved this query%s, can %s it. Take ownership of it first, or "
            "save your own copy."
            % (record.body.get("owner_name") or "its owner",
               " (and holders of a role listed as its editors)" if action == "change" else "",
               action))

    def create(self, request: Any, body: Dict[str, Any]) -> Dict[str, Any]:
        principal = request.principal
        clean = self._clean(body)
        clean["owner"] = owner_of(principal)
        clean["owner_name"] = getattr(principal, "username", None)
        return self._shown(self.app.store.create(SAVED, clean, actor=principal),
                           self._viewer(request))

    def update(self, request: Any, record_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        """Replace a saved query with what is sent, keeping its owner and the sharing
        the request does not name.

        One transaction, which holds the store's write lock from the look at the stored
        query to the write: who may change it, who owns it and the sharing that is kept
        are those of the query as it is stored at that moment. Read before the write,
        they could be a moment old. An update that said nothing about sharing then put
        back the sharing it had read, so a query its owner had just made private was
        shared again; an editor whose role had just been taken off the query still
        wrote it; and the owner it had read was written over the one who had just taken
        ownership. None of these gave an error."""
        with self.app.store.transaction():
            record = self._editable(request, record_id)
            viewer = self._viewer(request)
            stored = _effective(record.body)
            clean = self._clean(body, record.body)
            if not sharing.is_owner(stored, viewer, None, **_KEYS) \
                    and sharing.changed(stored, clean):
                raise forbidden("Only its owner can change who may see or change a saved "
                                "query. Take ownership of it first.")
            clean["owner"] = record.body.get("owner")
            clean["owner_name"] = record.body.get("owner_name")
            version = body.get("version")
            if isinstance(version, bool) or not isinstance(version, int):
                version = None
            return self._shown(self.app.store.update(SAVED, record_id, clean, version=version,
                                                     actor=request.principal), viewer)

    def delete(self, request: Any, record_id: str) -> Dict[str, Any]:
        # One transaction: the caller may delete the query as it is stored now.
        with self.app.store.transaction():
            self._editable(request, record_id, "delete")
            self.app.store.delete(SAVED, record_id, actor=request.principal)
        return {"deleted": True, "id": record_id}

    def take_ownership(self, request: Any, record_id: str) -> Dict[str, Any]:
        """Make the caller the owner of a saved query they can see. The audit log keeps
        who took it and who owned it before."""
        viewer = self._viewer(request)
        principal = request.principal

        def change(body: Dict[str, Any]) -> None:
            effective = _effective(body)
            body["visibility"] = effective["visibility"]
            body["owner"] = owner_of(principal)
            body["owner_name"] = getattr(principal, "username", None)

        # One transaction: the caller sees the query as it is stored now, and the owner
        # before is the one this change takes it from, not one read a moment earlier.
        with self.app.store.transaction():
            record = self.app.store.find(SAVED, record_id)
            if record is None or not self._sees(viewer, record):
                raise not_found("saved query")
            previous = (record.body.get("owner"), record.body.get("owner_name"))
            changed = self.app.store.mutate(
                SAVED, record_id, change, actor=principal,
                detail={"reason": "ownership taken", "previous_owner_id": previous[0],
                        "previous_owner": previous[1]})
        audit = getattr(self.app, "audit", None)
        if callable(audit):      # the one event to search for: who took it, and from whom
            audit(request, "saved_query.take_ownership",
                  {"kind": SAVED, "id": record_id, "name": record.body.get("name")},
                  {"previous_owner_id": previous[0], "previous_owner": previous[1]})
        return self._shown(changed, viewer)


def shared_saved_queries(app: Any) -> SharedSavedQueries:
    """The saved queries of an app, with sharing. It keeps no state of its own, so one
    is made per use."""
    return SharedSavedQueries(app)

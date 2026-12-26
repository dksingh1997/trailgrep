"""Who may see what is pinned to a case.

A case is read by everyone who holds `cases:read` and whose data scope lets them see it.
A pin can point at something that has a rule of its own about who may see it. Each kind
of pin, when it is pinned and when it is read:

- **An event.** Pinned by id, the event is looked up as the caller, so their data scope
  applies (the pins route). Read, `trailgrep.server.visibility` decides for the whole case:
  a caller who may not see a pinned event in full does not see the case at all.
- **A saved query.** The sharing of the saved query decides, as the saved-query routes
  apply it (`trailgrep.dashboards.savedsharing`, read with the permission of saved queries).
  It can be pinned only by someone who may see it. Read, the pin is shown with its name
  and text only to someone who may see the saved query now; anyone else is told that a
  saved query is pinned, when and by whom, and nothing of it (`hidden`). A saved query
  that was deleted since can be checked for nobody, so its pin is hidden from everyone.
- **A query.** Text typed by the person who pinned it, like a note. `cases:read` grants it.

Linked alerts are not pins. They follow `trailgrep.server.visibility` in the routes: linked
only by someone who sees the alert in full, and a case with an alert the reader may not
see in full is not shown to them.

    hidden = hidden_pins(app, request)          # a test over stored pins
    cases.view(record, hidden=hidden)           # the page, with those pins withheld
    saved_query_for(app, request, "sq_...")     # None: answer as if there were none

Anything that shows the pins of a case to a caller goes through `hidden_pins`.
"""

from typing import Any, Callable, Dict, Optional

__all__ = ["HIDDEN_NOTE", "hidden_pin", "hidden_pins", "saved_query_for"]

HIDDEN_NOTE = ("Hidden by your role: this pin is a saved query that is not shared with "
               "you, or that no longer exists.")

#: What may be said of a pin the reader may not see: that it is there, and who pinned it.
_KEPT = ("id", "kind", "pinned_at", "pinned_by", "from_case")


def saved_query_for(app: Any, caller: Any, saved_id: Any) -> Optional[Dict[str, Any]]:
    """The saved query `saved_id` as `caller` (a request) may see it, with `name` and
    `query`, or None when there is none they may see. It fails closed: a caller whose
    permissions cannot be told sees none."""
    if not isinstance(saved_id, str) or not saved_id:
        return None
    from trailgrep.auth import KIND_PERMISSIONS
    from trailgrep.dashboards.savedsharing import shared_saved_queries
    from trailgrep.queryapi.errors import QueryApiError
    allowed = getattr(getattr(caller, "access", None), "allowed", None)
    if not callable(allowed) or not allowed(KIND_PERMISSIONS["saved_queries"][0]):
        return None
    try:
        return shared_saved_queries(app).get(caller, saved_id)
    except QueryApiError as error:
        if error.status in (403, 404):
            return None
        raise


def hidden_pins(app: Any, caller: Any) -> Callable[[Dict[str, Any]], bool]:
    """A test over the stored pins of a case: true for a pin `caller` may not see."""
    seen = {}  # type: Dict[Any, bool]

    def hidden(pin: Dict[str, Any]) -> bool:
        if not isinstance(pin, dict) or pin.get("kind") != "saved_query":
            return False
        saved_id = pin.get("saved_query_id")
        key = saved_id if isinstance(saved_id, str) else None
        if key not in seen:
            seen[key] = saved_query_for(app, caller, key) is None
        return seen[key]

    return hidden


def hidden_pin(pin: Dict[str, Any]) -> Dict[str, Any]:
    """The stored pin with everything a reader who may not see it must not learn left
    out: its title, its text, its note and the id of what it points at."""
    out = {key: pin[key] for key in _KEPT if pin.get(key) is not None}
    out["hidden"] = True
    return out

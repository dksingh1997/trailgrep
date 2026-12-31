"""Every alert in the case it names and in no other: the check of what is stored.

    check = LinkCheck(manager, log=app.log)
    check.work()            # what one tick does: a few pages of cases, or of alerts
    settle(manager, "alr_...")

An alert's `case_id` and a case's list of alerts are one fact, and every change writes
the two in one store transaction (`manager.py`). An earlier release wrote a change of
`case_id` on an alert on the alert alone, so a database it worked on can hold

- an alert that names a case which does not list it, or which is gone,
- a case that lists an alert which names no case, or another one,
- an alert that two cases list.

Nothing that changes a case or an alert today leaves one so, and nothing puts one right
on its way. The check does: after every start of the server it walks once through the
cases and through the alerts that name a case, a few pages at each tick of the cases
service, and settles each alert it finds so. The walk reads without a lock. Each alert
is settled in a store transaction of its own, which reads the alert and its cases
again: a change that came in since the walk read them is seen, and nothing is written
from the copy the walk held. A database that holds no such alert is read and nothing
in it is written.

How an alert is settled (`settle`). No link that either side recorded is dropped as
long as the alert ends in one case:

- The case it names lists it and other cases list it too: it stays in the case it
  names, and the others no longer list it.
- One case lists it, and it names none or another that does not list it: it is in the
  case that lists it, and names that one.
- Several cases list it and it names none of them: it is in the one that linked it
  last, and the others no longer list it.
- No case lists it and it names a case: that case lists it now, which is what the
  change of `case_id` asked for.
- No case lists it and the case it names is gone, or holds as many alerts as a case
  may: it names no case.
- The case that would hold it by these rules was merged away: the case it was merged
  into holds it, as the merge did with the alerts that case listed then. That is so
  for an alert that names a merged case, and for one that such a case lists, which an
  earlier release allowed. Where the case it was merged into is gone or full, an
  alert that the merged case lists stays there.

A case that gains or loses an alert this way says so in its activity, as it does for any
link, with the reason. No message goes to a destination for it.
"""

import copy
from typing import Any, Callable, Dict, List, Optional

__all__ = ["LinkCheck", "settle", "PAGE", "PAGES", "ACTOR"]

#: How many cases, or alerts that name a case, one step of the walk reads, and how
#: many steps one tick takes. Fixed: the walk is a few reads in the background after a
#: start, some thousand records a minute, and then it is over.
PAGE = 500
PAGES = 10
#: The alerts of one case are looked up this many at a time.
_CHUNK = 500
#: Who a case's activity and the audit trail name for what the check changes.
ACTOR = "system"


def _live(store: Any, case_id: Any) -> Any:
    """The case that `case_id` stands for today: that case, or the one it was merged
    into, followed to a case that was not merged away. None when there is none."""
    seen = set()  # type: set
    while isinstance(case_id, str) and case_id and case_id not in seen:
        seen.add(case_id)
        record = store.find("cases", case_id)
        if record is None:
            return None
        if not record.body.get("merged_into"):
            return record
        case_id = record.body.get("merged_into")
    return None


def _linked_at(record: Any, alert_id: str) -> str:
    """When the case linked the alert the last time, as its activity says; "" when it
    does not say."""
    found = ""
    for entry in record.body.get("activity") or []:
        detail = entry.get("detail") if isinstance(entry, dict) else None
        if isinstance(detail, dict) and entry.get("kind") == "alert_linked" \
                and detail.get("alert_id") == alert_id:
            found = max(found, str(entry.get("time") or ""))
    return found


def _write(manager: Any, record: Any, alerts: List[str], kind: str, alert_id: str,
           reason: str, actor: Any) -> None:
    """The case with this list of alerts and the entry of its activity that says why.
    Called inside the transaction that read `record`."""
    body = copy.deepcopy(record.body)
    body["alerts"] = alerts
    manager._act(body, kind, actor, {"alert_id": alert_id, "reason": reason})
    manager.store.update("cases", record.id, body, actor=actor)


def settle(manager: Any, alert_id: Any, actor: Any = ACTOR) -> Optional[str]:
    """Make the alert and the cases agree on the case the alert is in (the module text
    says how). One store transaction. Returns what was changed, in a sentence, or None
    when the two sides agreed already or there is no such alert."""
    from .manager import MAX_ALERTS
    store = manager.store
    with store.transaction():
        alert = store.find("alerts", alert_id) if isinstance(alert_id, str) else None
        if alert is None:
            return None         # a case may list an alert that is gone; its page says so
        named = alert.body.get("case_id")
        listers = store.list_all("cases", {"alerts": {"contains": alert_id}})
        ids = [record.id for record in listers]
        if named is None and not ids:
            return None
        # The case that holds it, of those that say so.
        holder, how = named, "which it names"
        if not (isinstance(named, str) and named in ids) and len(ids) == 1:
            holder, how = ids[0], "which lists it"
        elif not (isinstance(named, str) and named in ids) and ids:
            last = max(range(len(listers)),
                       key=lambda at: (_linked_at(listers[at], alert_id), at))
            holder, how = ids[last], "which linked it last"
        # A case that was merged away holds nothing: what it held is in the case it was
        # merged into. That one takes the alert, unless it is gone or full.
        home = _live(store, holder)
        full = home is not None and home.id not in ids \
            and len(home.body.get("alerts") or []) >= MAX_ALERTS
        if (home is None or full) and holder in ids:
            home, full = listers[ids.index(holder)], False      # it stays where it is
        if home is None or full:
            manager._set_alert_case(alert_id, None, actor)
            why = "holds as many alerts as a case may"
            if full and home.id != holder:
                why = "was merged into case %s, which %s" % (home.id, why)
            elif not full:
                why = "is gone" if not isinstance(named, str) or not named \
                    or store.find("cases", named) is None \
                    else "was merged into a case that is gone"
            return "alert %s named case %s, which %s; it names no case now" % (
                alert_id, named, why)
        if ids == [home.id] and named == home.id:
            return None                                         # the two sides agree
        if home.id not in ids:
            reason = "The alert named this case, and the case did not list it."
            if home.id != holder:
                reason = "The alert %s case %s, which was merged into this case." % (
                    "was in" if ids else "named", holder)
            _write(manager, home, list(home.body.get("alerts") or []) + [alert_id],
                   "alert_linked", alert_id, reason, actor)
        for record in listers:
            if record.id != home.id:
                reason = "The alert is in case %s. An alert is in one case." % home.id
                if record.id == holder:
                    reason = "This case was merged into case %s, and the alert is there." \
                        % home.id
                _write(manager, record,
                       [item for item in record.body.get("alerts") or [] if item != alert_id],
                       "alert_unlinked", alert_id, reason, actor)
        if named != home.id:
            manager._set_alert_case(alert_id, home.id, actor)
        if not ids:
            return "alert %s named case %s, which %s; case %s lists it now" % (
                alert_id, named, "did not list it" if home.id == named
                else "was merged into case %s" % home.id, home.id)
        done = "alert %s named %s and was listed by case%s %s; it is in case %s, %s" % (
            alert_id, "case %s" % named if named else "no case",
            "s" if len(ids) > 1 else "", ", ".join(ids), home.id,
            how if home.id == holder else "into which case %s was merged" % holder)
        others = [case_id for case_id in ids if case_id != home.id]
        if others:
            done += ", and %s no longer list%s it" % (", ".join(others),
                                                      "" if len(others) > 1 else "s")
        return done


class LinkCheck(object):
    """One walk through the cases and the alerts that name a case. `step()` reads one
    page and settles what it finds, `work()` takes the steps of one tick; both return
    True when the walk is done. A walk belongs to one process: it begins when the
    process does and is not begun again."""

    def __init__(self, manager: Any, log: Optional[Callable[[str], Any]] = None):
        self.manager = manager
        self.log = log
        self.done = False
        self._phase = "cases"                   # then "alerts"
        self._cursor = None  # type: Optional[str]
        #: The cases and the alerts read so far, the alerts settled and the ones that
        #: could not be.
        self.cases = self.alerts = self.settled = self.failed = 0

    def status(self) -> Dict[str, Any]:
        return {"done": self.done, "cases": self.cases, "alerts": self.alerts,
                "settled": self.settled, "failed": self.failed}

    def _say(self, text: str) -> None:
        if callable(self.log):
            try:
                self.log(text)
            except Exception:  # noqa: BLE001 - a log that fails does not stop the walk
                pass

    def _settle(self, alert_id: str) -> None:
        try:
            changed = settle(self.manager, alert_id)
        except Exception as err:  # noqa: BLE001 - the other alerts are still looked at
            self.failed += 1
            self._say("cases: alert %s and the cases disagree about the case it is in, "
                      "and that could not be put right; it is tried again after the next "
                      "start: %s: %s" % (alert_id, type(err).__name__, err))
            return
        if changed:
            self.settled += 1
            self._say("cases: %s" % changed)

    def _case(self, record: Any) -> None:
        """Every alert the case lists names the case, or is settled."""
        store = self.manager.store
        listed = record.body.get("alerts")
        if not isinstance(listed, list):
            return
        listed = [item for item in dict.fromkeys(listed) if isinstance(item, str) and item]
        if record.body.get("merged_into"):
            for alert_id in listed:         # a case that was merged away holds nothing
                self._settle(alert_id)
            return
        for start in range(0, len(listed), _CHUNK):
            chunk = listed[start:start + _CHUNK]
            if store.count("alerts", {"id": chunk, "case_id": record.id}) == len(chunk):
                continue
            named = {alert.id: alert.body.get("case_id")
                     for alert in store.list("alerts", {"id": chunk}, len(chunk)).items}
            for alert_id in chunk:
                if alert_id in named and named[alert_id] != record.id:
                    self._settle(alert_id)

    def _alerts(self, records: List[Any]) -> None:
        """Every one of these alerts is listed by the case it names, or is settled."""
        store = self.manager.store
        lists = {}  # type: Dict[str, Any]
        for alert in records:
            named = alert.body.get("case_id")
            if isinstance(named, str) and named and named not in lists:
                found = store.find("cases", named)
                listed = found.body.get("alerts") if found is not None else None
                lists[named] = set(item for item in listed if isinstance(item, str)) \
                    if isinstance(listed, list) else None
            holds = lists.get(named) if isinstance(named, str) else None
            if holds is None or alert.id not in holds:
                self._settle(alert.id)
                if isinstance(named, str):
                    lists.pop(named, None)      # it may list the alert now

    def work(self, steps: Optional[int] = None) -> bool:
        """What one tick does: at most `steps` steps (`PAGES` when left out). True when
        the walk is done."""
        for _ in range(PAGES if steps is None else max(1, int(steps))):
            if self.step():
                break
        return self.done

    def step(self, limit: Optional[int] = None) -> bool:
        """Read the next page, of at most `limit` records (`PAGE` when left out), and
        settle what it shows. True when the walk has been through everything. A step
        that fails has moved nothing on: the next one reads the same page."""
        if self.done:
            return True
        store = self.manager.store
        limit = PAGE if limit is None else max(1, int(limit))
        if self._phase == "cases":
            page = store.list("cases", None, limit, self._cursor)
            for record in page.items:
                self._case(record)
            self.cases += len(page.items)
        else:
            page = store.list("alerts", {"case_id": {"exists": True}}, limit, self._cursor)
            self._alerts(page.items)
            self.alerts += len(page.items)
        self._cursor = page.next_cursor
        if self._cursor is None and self._phase == "cases":
            self._phase = "alerts"
        elif self._cursor is None:
            self.done = True
            if self.settled or self.failed:
                self._say("cases: the check of the alerts in cases is done. Cases read: "
                          "%d. Alerts that name a case read: %d. Alerts put right: %d. "
                          "Alerts that could not be put right: %d."
                          % (self.cases, self.alerts, self.settled, self.failed))
        return self.done

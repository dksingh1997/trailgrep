"""The stored rule set: reading, checking and changing rules and their exceptions.

Rules live in the metadata store (kind `rules`, id = the rule id). This module is what
the API routes, the sync and the detect service use to read and change them, so that the
staging rules of docs/spec/product.md section 6 hold whoever makes the change:

- A caller who may not promote (`rules:promote`) can create rules and change them, but
  a rule they create is saved as `staging` (or `paused`), never `active`.
- When such a caller changes what an active rule detects or where it alerts (`query`,
  `window`, `every`, `dedup`, `group_by`, `severity`, `sinks`, `alert`, or the parts of a
  correlation rule), the rule goes back to `staging`: it keeps recording detections but
  alerts nobody until someone promotes it again.
- Pausing an active rule, and deleting a rule that is not in staging, need promotion
  rights.
- Promoting runs the rule's inline tests first and refuses when one fails.

Every write is also kept as a version of the rule (`trailgrep.detect.history`), and
`revert` brings an earlier version back. A revert is an ordinary change: it goes through
the same rules as an update, and it keeps the status the rule has now, so reverting never
promotes or pauses a rule by itself.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple

from trailgrep.api.http import ApiError

from .alerting import iso
from .exceptions import compile_exception
from .history import RuleHistory, document_of
from .plan import plan_rule
from .rules import (Rule, RuleError, _plain, format_span, rule_problems, storage_doc,
                    validate_rule)
from .store import _actor_name
from .testing import run_rule_tests
from .views import is_test_summary, strip_view_keys

__all__ = ["RuleBook", "LOGIC_KEYS", "rule_error"]

#: Changing one of these changes what a rule raises or who hears about it.
LOGIC_KEYS = ("query", "window", "every", "dedup", "group_by", "severity", "sinks", "alert",
              "type", "entity", "within", "sequence", "all_of", "any_of")
_KEPT_SERVER_KEYS = ("managed_by", "sync_path", "promoted_at", "promoted_by", "pack_id")
STAGING_NOTE = "Saved in staging. Making a rule active needs the permission rules:promote."
DEMOTED_NOTE = ("The rule was active and what it detects changed, so it went back to staging. "
                "It keeps recording detections but raises no alerts until it is promoted.")


def rule_error(err: RuleError, status: int = 400) -> ApiError:
    """A `RuleError` as the API error: every problem with its field."""
    problems = [{"field": name, "message": text} for name, text in (err.problems or [])] \
        or [{"field": err.field, "message": err.message}]
    first = problems[0]
    message = "`%s` %s" % (first["field"], first["message"]) if first["field"] \
        else str(first["message"])
    return ApiError(status, "invalid_rule", "The rule is not valid: %s." % message.rstrip("."),
                    field=first["field"], errors=problems, position=err.position)


def _whole(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


class RuleBook(object):
    """store: `trailgrep.store.Store`. now: clock. on_change: called after every write, so
    the service can reload. lookups: lookup tables, for inline tests. state: a
    `DetectState`; with one, every write is kept as a version of the rule."""

    def __init__(self, store: Any, now: Optional[Callable[[], float]] = None,
                 on_change: Optional[Callable[[], Any]] = None, lookups: Any = None,
                 state: Any = None) -> None:
        import time
        self.store = store
        self.now = now or time.time
        self.on_change = on_change
        self.lookups = lookups
        self.state = state
        self.history: Optional[RuleHistory] = RuleHistory(state) if state is not None else None
        self._cache: Dict[str, Tuple[int, Optional[Rule], Optional[str]]] = {}

    # -- reading -----------------------------------------------------------------

    def _rule_of(self, record: Any) -> Tuple[Optional[Rule], Optional[str]]:
        cached = self._cache.get(record.id)
        if cached is not None and cached[0] == record.version:
            return cached[1], cached[2]
        try:
            rule, problem = validate_rule(dict(record.body)), None
        except RuleError as err:
            rule, problem = None, str(err)
        self._cache[record.id] = (record.version, rule, problem)
        return rule, problem

    def load(self) -> Tuple[List[Tuple[Rule, Any]], Dict[str, str]]:
        """`([(rule, record)], {rule id: why it does not load})` for every stored rule."""
        loaded: List[Tuple[Rule, Any]] = []
        problems: Dict[str, str] = {}
        seen = set()
        for record in self.store.list_all("rules"):
            seen.add(record.id)
            rule, problem = self._rule_of(record)
            if rule is None:
                problems[record.id] = problem or "does not load"
            else:
                loaded.append((rule, record))
        for rule_id in [rule_id for rule_id in self._cache if rule_id not in seen]:
            del self._cache[rule_id]
        return loaded, problems

    def rules(self) -> List[Rule]:
        return [rule for rule, _ in self.load()[0]]

    def get(self, rule_id: str) -> Tuple[Rule, Any]:
        """`(rule, record)`. Raises 404 when there is none, 409 when the stored rule does
        not load (it can be replaced with PUT or deleted)."""
        record = self.store.find("rules", rule_id)
        if record is None:
            raise ApiError.not_found("rule")
        rule, problem = self._rule_of(record)
        if rule is None:
            raise ApiError.conflict("The stored rule %s does not load: %s" % (rule_id, problem),
                                    "rule_broken")
        return rule, record

    def exceptions(self, rule_id: Optional[str] = None) -> List[Any]:
        filters = {"rule_id": rule_id} if rule_id is not None else None
        return list(self.store.list_all("rule_exceptions", filters))

    # -- checking ----------------------------------------------------------------

    def _whole_tests(self, doc: Dict[str, Any]) -> None:
        """A rule is returned with its tests listed by name and outcome. When such a
        list comes back, each entry stands for the stored test of that name."""
        tests = doc.get("tests")
        if not isinstance(tests, list) or not any(is_test_summary(test) for test in tests):
            return
        stored = self.store.find("rules", doc.get("id")) if isinstance(doc.get("id"), str) \
            else None
        by_name = {}
        for number, test in enumerate((stored.body.get("tests") or []) if stored else []):
            if isinstance(test, dict):
                by_name.setdefault(str(test.get("name", number + 1)), test)
        doc["tests"] = [by_name.get(str(test.get("name")), test) if is_test_summary(test)
                        else test for test in tests]

    def document(self, raw: Any) -> Dict[str, Any]:
        """The rule document in a request body: a mapping, YAML text, or `{"yaml": text}`
        (optionally with `status`)."""
        if isinstance(raw, (bytes, bytearray)):
            raw = bytes(raw).decode("utf-8", "replace")
        if isinstance(raw, dict) and isinstance(raw.get("yaml"), str) \
                and not any(key in raw for key in ("query", "name", "sequence", "all_of", "any_of")):
            extra = {key: raw[key] for key in ("status",) if key in raw}
            raw = raw["yaml"]
        else:
            extra = {}
        if isinstance(raw, str):
            import yaml
            try:
                raw = yaml.safe_load(raw)
            except yaml.YAMLError as err:
                raise ApiError.bad_request("The rule is not valid YAML: %s"
                                           % " ".join(str(err).split()), "invalid_rule")
        if not isinstance(raw, dict):
            raise ApiError.bad_request("Send one rule as a JSON or YAML mapping.", "invalid_rule")
        doc = strip_view_keys(raw)
        doc.update(extra)
        self._whole_tests(doc)
        if isinstance(doc.get("tests"), list):
            doc["tests"] = _plain(doc["tests"])       # YAML reads bare timestamps as dates
        return doc

    def parse(self, raw: Any) -> Rule:
        try:
            return validate_rule(self.document(raw))
        except RuleError as err:
            raise rule_error(err)

    def _warnings(self, rule: Rule) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        known = set(record.id for record in self.store.list_all("rules")) | {rule.id}
        if rule.sinks:
            names = set()
            for record in self.store.list_all("sinks"):
                names.update((record.id, record.body.get("name")))
            for name in rule.sinks:
                if name not in names:
                    out.append({"field": "sinks", "message": "There is no sink named %s; "
                                "alerts of this rule would fail to deliver there." % name})
        for member in rule.members:
            if member not in known:
                out.append({"field": rule.correlation_kind or "sequence",
                            "message": "There is no rule %s yet; this rule cannot fire until "
                                       "there is." % member})
        if not rule.tests:
            out.append({"field": "tests", "message": "The rule has no inline tests. Add one "
                        "that fires and one that stays quiet."})
        if not rule.is_correlation:
            plan = plan_rule(rule)
            reads = rule.window // max(1, rule.every)
            if plan.mode == "scheduled" and reads >= 10:
                out.append({"field": "window", "message":
                            "A %s window evaluated every %s re-reads each event up to %d times."
                            % (format_span(rule.window), format_span(rule.every), reads)})
            if plan.stats is not None and rule.group_by:
                columns = set(plan.stats.by or ()) | set(agg.alias for agg in plan.stats.aggs)
                for name in rule.group_by:
                    if name not in columns:
                        out.append({"field": "group_by", "message":
                                    "`%s` is not a column of the query's result, so every row "
                                    "would fall into one group." % name})
        return out

    def check(self, raw: Any) -> Dict[str, Any]:
        """Validate without saving: `{"valid", "errors", "warnings", "plan", "rule"}`."""
        try:
            doc = self.document(raw)
        except ApiError as err:
            return {"valid": False, "errors": [{"field": None, "message": err.message}],
                    "warnings": [], "plan": None, "rule": None}
        rule, problems, position = rule_problems(doc)
        if rule is None:
            errors = [{"field": name, "message": text} for name, text in problems]
            if position is not None and errors:
                errors[0]["position"] = position
            return {"valid": False, "errors": errors, "warnings": [], "plan": None, "rule": None}
        plan = plan_rule(rule)
        return {"valid": True, "errors": [], "warnings": self._warnings(rule),
                "plan": {"mode": plan.mode, "reason": plan.reason, "exact": True,
                         "streaming": plan.is_stream, "pushdown": plan.mode == "scheduled",
                         "source_types": list(rule.source_types)},
                "rule": rule.to_dict()}

    def run_tests(self, rule: Rule) -> Any:
        """The test report of one rule; other stored rules stand in as members."""
        others = [other for other in self.rules() if other.id != rule.id]
        report = run_rule_tests([rule] + others, self.lookups)
        report.results = [result for result in report.results if result.rule_id == rule.id]
        return report

    # -- writing -----------------------------------------------------------------

    def _changed(self) -> None:
        if self.on_change is not None:
            self.on_change()

    def _keep(self, record: Any, actor: Any, change: str) -> None:
        """Keep the rule as it is now as a version. History is extra: a failure to write
        it never undoes the change that was made."""
        if self.history is not None:
            try:
                self.history.record(record, actor, change, by=_actor_name(actor))
            except Exception:  # noqa: BLE001
                pass

    def _body(self, rule: Rule, actor: Any, old: Optional[Dict[str, Any]] = None,
              **more: Any) -> Dict[str, Any]:
        kept = {key: (old or {}).get(key) for key in _KEPT_SERVER_KEYS}
        kept.update(more)
        return storage_doc(rule, updated_by=_actor_name(actor), **kept)

    def create(self, raw: Any, actor: Any = None, can_promote: bool = False
               ) -> Tuple[Rule, Any, List[str]]:
        rule = self.parse(raw)
        notes: List[str] = []
        if rule.status == "active" and not can_promote:
            rule = validate_rule(dict(rule.to_dict(), status="staging"))
            notes.append(STAGING_NOTE)
        more = {}
        if rule.status == "active":
            more = {"promoted_at": iso(self.now()), "promoted_by": _actor_name(actor)}
        record = self.store.create("rules", self._body(rule, actor, **more), actor=actor,
                                   id=rule.id)
        self._keep(record, actor, "create")
        self._changed()
        return rule, record, notes

    def update(self, rule_id: str, raw: Any, actor: Any = None, can_promote: bool = False,
               change: str = "update") -> Tuple[Rule, Any, List[str]]:
        old = self.store.find("rules", rule_id)
        if old is None:
            raise ApiError.not_found("rule")
        if isinstance(raw, dict) and "id" not in raw:
            raw = dict(raw, id=rule_id)
        doc = self.document(raw)
        doc.setdefault("id", rule_id)
        if doc["id"] != rule_id:
            raise ApiError.bad_request("The rule id cannot be changed; create a new rule "
                                       "instead.", "invalid_rule", field="id")
        if "status" not in doc and old.body.get("status"):
            doc["status"] = old.body["status"]          # a change that says nothing keeps it
        rule = self.parse(doc)
        before, _ = self._rule_of(old)
        was = old.body.get("status") or "active"
        notes: List[str] = []
        more: Dict[str, Any] = {}
        if not can_promote:
            new_doc, old_doc = rule.to_dict(), before.to_dict() if before is not None else {}
            logic = before is None or any(new_doc.get(key) != old_doc.get(key)
                                          for key in LOGIC_KEYS)
            if was == "active" and rule.status == "paused":
                raise ApiError.forbidden("Pausing an active rule needs the permission "
                                         "rules:promote.", needs=["rules:promote"])
            if rule.status == "active" and (was != "active" or logic):
                rule = validate_rule(dict(rule.to_dict(), status="staging"))
                notes.append(DEMOTED_NOTE if was == "active" else STAGING_NOTE)
        if rule.status == "active" and was != "active":
            more = {"promoted_at": iso(self.now()), "promoted_by": _actor_name(actor)}
        record = self.store.update("rules", rule_id, self._body(rule, actor, old.body, **more),
                                   actor=actor)
        if old.body.get("managed_by") == "sync":
            notes.append("This rule comes from rule sync; the next sync replaces this change.")
        if self.history is not None:
            # The rule as it was, in case nothing had kept it yet (a rule that was stored
            # before history was), then the rule as it is now.
            try:
                self.history.snapshot([old])
            except Exception:  # noqa: BLE001
                pass
        self._keep(record, actor, change)
        self._changed()
        return rule, record, notes

    def delete(self, rule_id: str, actor: Any = None, can_promote: bool = False) -> None:
        old = self.store.find("rules", rule_id)
        if old is None:
            raise ApiError.not_found("rule")
        if not can_promote and (old.body.get("status") or "active") != "staging":
            raise ApiError.forbidden("Deleting a rule that is not in staging needs the "
                                     "permission rules:promote.", needs=["rules:promote"])
        with self.store.transaction():
            for record in self.exceptions(rule_id):
                self.store.delete("rule_exceptions", record.id, actor=actor)
            self.store.delete("rules", rule_id, actor=actor)
        if self.state is not None:
            try:
                self.state.forget(rule_id)       # run state, versions, overrides, windows
                if self.history is not None:
                    self.history.forget(rule_id)
            except Exception:  # noqa: BLE001 - the rule is gone; the service forgets the rest
                pass
        self._changed()

    def promote(self, rule_id: str, actor: Any = None, run_tests: bool = True
                ) -> Tuple[Rule, Any, Any]:
        """Make a rule active. Returns `(rule, record, test report)`. Raises 409 when an
        inline test fails."""
        rule, old = self.get(rule_id)
        report = self.run_tests(rule) if run_tests else None
        if report is not None and report.failed:
            failures = [{"name": result.name, "message": result.message}
                        for result in report.failures()]
            raise ApiError.conflict("%d inline test(s) of this rule fail, so it was not "
                                    "promoted." % report.failed, "tests_failed", tests=failures)
        if rule.status != "active":
            rule = validate_rule(dict(rule.to_dict(), status="active"))
            old = self.store.update("rules", rule_id, self._body(
                rule, actor, old.body, promoted_at=iso(self.now()),
                promoted_by=_actor_name(actor)), actor=actor)
            self._keep(old, actor, "promote")
            self._changed()
        return rule, old, report

    # -- versions ----------------------------------------------------------------

    def _history(self) -> RuleHistory:
        if self.history is None:
            raise ApiError.unavailable("Rule versions are not kept on this server.",
                                       "service_unavailable")
        return self.history

    def versions(self, rule_id: str) -> List[Dict[str, Any]]:
        """The kept versions of a stored rule, newest first."""
        record = self.store.find("rules", rule_id)
        if record is None:
            raise ApiError.not_found("rule")
        history = self._history()
        history.snapshot([record])                # a rule nobody has changed yet has one
        return history.list(rule_id)

    def version(self, rule_id: str, number: Any) -> Dict[str, Any]:
        if not self.store.exists("rules", rule_id):
            raise ApiError.not_found("rule")
        found = self._history().get(rule_id, number) if _whole(number) else None
        if found is None:
            raise ApiError.not_found("rule version")
        return found

    def revert(self, rule_id: str, number: Any, actor: Any = None, can_promote: bool = False
               ) -> Tuple[Rule, Any, List[str]]:
        """Make the rule what it was in version `number`. The status stays what it is
        now. Returns what `update` returns; the notes say which version came back."""
        old = self.store.find("rules", rule_id)
        if old is None:
            raise ApiError.not_found("rule")
        if not _whole(number):
            raise ApiError.bad_request("`version` must be the number of a kept version; "
                                       "GET /v1/rules/%s/versions lists them." % rule_id,
                                       field="version")
        history = self._history()
        history.snapshot([old])
        body = history.body(rule_id, int(number))
        if body is None:
            raise ApiError.not_found("rule version")
        document = document_of(body)
        document["id"] = rule_id
        document["status"] = old.body.get("status") or "active"
        if document_of(old.body) == document:
            raise ApiError.conflict("The rule is already what it was in version %d."
                                    % int(number), "nothing_to_revert")
        rule, record, notes = self.update(rule_id, document, actor, can_promote,
                                          change="revert to version %d" % int(number))
        return rule, record, ["Reverted to version %d. The status was kept." % int(number)] + notes

    # -- exceptions --------------------------------------------------------------

    def add_exception(self, rule_id: str, raw: Any, actor: Any = None,
                      can_promote: bool = False) -> Any:
        """Add an exception to a rule. The author is the caller unless given.

        An exception on an active rule takes alerts away, as a mute does, so it needs
        `can_promote` (the permission `rules:promote`). On a rule in staging or paused
        nobody is alerted yet and `rules:write` is enough; whoever promotes the rule
        later sees its exceptions and answers for them."""
        found = self.store.find("rules", rule_id)
        if found is None:
            raise ApiError.not_found("rule")
        if (found.body.get("status") or "active") == "active" and not can_promote:
            raise ApiError.forbidden(
                "An exception on an active rule silences alerts, so it needs the permission "
                "rules:promote. Ask someone who has it, or add the exception while the rule "
                "is in staging.", needs=["rules:promote"])
        if not isinstance(raw, dict):
            raise ApiError.bad_request("Send the exception as an object with `filter` and "
                                       "`reason`.")
        body = {key: raw[key] for key in ("filter", "reason", "expires_at", "enabled", "author")
                if raw.get(key) is not None}
        body["rule_id"] = rule_id
        if not isinstance(body.get("reason"), str) or not body["reason"].strip():
            raise ApiError.bad_request("`reason` is required: say why these matches are "
                                       "expected.", "invalid_exception", field="reason")
        body.setdefault("author", _actor_name(actor))
        try:
            compiled = compile_exception(body)
        except RuleError as err:
            raise ApiError.bad_request("The exception is not valid: `%s` %s." % (
                err.field, err.message), "invalid_exception", field=err.field,
                position=err.position)
        if compiled.expires is not None:
            body["expires_at"] = iso(compiled.expires)
            if compiled.expires <= self.now():
                raise ApiError.bad_request("`expires_at` is in the past.", "invalid_exception",
                                           field="expires_at")
        record = self.store.create("rule_exceptions", body, actor=actor)
        self._changed()
        return record

    def delete_exception(self, rule_id: str, exception_id: str, actor: Any = None) -> None:
        record = self.store.find("rule_exceptions", exception_id)
        if record is None or record.body.get("rule_id") != rule_id:
            raise ApiError.not_found("exception")
        self.store.delete("rule_exceptions", exception_id, actor=actor)
        self._changed()

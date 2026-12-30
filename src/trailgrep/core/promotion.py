"""Who may take a detection rule into service and out of it: one check for every writer.

A rule that is `active` or `paused` is one that someone with `rules:promote` decided on
(docs/spec/product.md, section 6). Whoever writes a rule asks `settle`, with the rule as
it is stored and the status the write is about to give it, inside the transaction that
writes, and writes what it is told. The writers are the rule book (the API routes), a
pack install or upgrade, the status of a whole pack, a sync and the MCP tool. None of
them decides this on its own, so a new way to write a rule cannot leave the check out.

What `settle` holds for a caller without `rules:promote`:

- A rule is not made active: a wish for `active` is written as staging.
- An active rule is not paused, and an active or a paused rule is not sent back to
  staging by asking for that status.
- An active rule is not moved to another pack and its tags are not changed (`ROUTING_KEYS`):
  a maintenance window on a pack mutes the rules that name the pack, and a destination or
  a playbook chooses alerts by their tags. The write is refused and the rule stays as it
  is.
- A change to what an active rule detects is not put into service: the rule is written
  with the change and goes back to staging, where it records detections and alerts
  nobody until someone promotes it again. This is the one thing such a caller can do
  to an active rule, and the rule says so afterwards: it carries a mark (`demoted_at`,
  `demoted_by`).
- A rule is deleted only when it is in staging.

The mark is set whenever an active rule stops being active, whoever does it, and taken
off when the rule is made active again. The stamps and the mark are kept through every
rewrite of a rule: they are not part of the document a caller sends. Nothing is decided
by the mark yet; it says who took a rule out of service and when.

This module imports nothing, so the packs (`trailgrep.rulepacks`), which may not import
the detection package, ask the same function as the rule book does.
"""

from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

__all__ = ["ACTIVE", "STAGING", "PAUSED", "STANDING_KEYS", "ROUTING_KEYS", "Refused",
           "status_of", "was_active", "same_value", "settle"]

ACTIVE, STAGING, PAUSED = "active", "staging", "paused"
PERMISSION = "rules:promote"
#: The keys of a stored rule that say what was decided about it: when and by whom it was
#: made active, and when and by whom it stopped being active without having been made
#: active again. The server writes them; a rule document cannot.
STANDING_KEYS = ("promoted_at", "promoted_by", "demoted_at", "demoted_by")
#: Rule keys that say nothing about what a rule detects and still decide what happens to
#: its alerts: the maintenance windows of `pack` mute the rule (`detect.tuning.MuteSet`),
#: and destinations and playbooks choose alerts by `tags` (`sinks.delivery.routing_reason`,
#: `respond.model.matches`).
ROUTING_KEYS = ("pack", "tags")
_ROUTING_REFUSALS = {
    "pack": "Moving an active rule to another pack needs the permission rules:promote, "
            "because a maintenance window on a pack mutes the rules of the pack.",
    "tags": "Changing the tags of an active rule needs the permission rules:promote, "
            "because destinations and playbooks choose alerts by their tags.",
}


class Refused(PermissionError):
    """The write needs `rules:promote` and the caller does not have it. Nothing may be
    written. `message` is a sentence for the caller; `needs` names the permission."""

    def __init__(self, message: str) -> None:
        PermissionError.__init__(self, message)
        self.message = message
        self.needs = [PERMISSION]


def status_of(body: Optional[Mapping[str, Any]]) -> str:
    """The status of a stored rule. One that was stored without a status is active."""
    return (body or {}).get("status") or ACTIVE


def was_active(body: Optional[Mapping[str, Any]]) -> bool:
    """Whether the stored rule is active, or was at some time: it carries the stamp of
    a promotion or the mark of having gone back."""
    body = body or {}
    return status_of(body) == ACTIVE or bool(body.get("promoted_at")) \
        or bool(body.get("demoted_at"))


def same_value(key: str, old: Any, new: Any) -> bool:
    """Whether a rule key says the same in two documents. A key that is left out and one
    that is there with nothing in it are the same, and tags are the same in any order."""
    old = None if old in (None, "", [], {}) else old
    new = None if new in (None, "", [], {}) else new
    if key == "tags" and isinstance(old, list) and isinstance(new, list):
        return sorted(set(map(str, old))) == sorted(set(map(str, new)))
    return old == new


def settle(old: Optional[Mapping[str, Any]], wanted: Optional[str], can_promote: bool,
           who: Optional[str] = None, when: Optional[str] = None, changed: bool = False,
           rerouted: Sequence[str] = ()) -> Tuple[Optional[str], Dict[str, Any]]:
    """What a write may do to a rule: `(status, keys)`. Raises `Refused`.

    old: the body of the rule as it is stored; None when the write creates the rule.
    wanted: the status the write asks for; None when the write deletes the rule.
    can_promote: whether the caller has `rules:promote`.
    who, when: the caller's name and the time (RFC 3339), for the stamp and the mark.
    changed: the write changes what the rule detects or where its alerts go.
    rerouted: the keys of `ROUTING_KEYS` whose value the write changes.

    status: the status to write, None for a deletion. It is `wanted`, except where the
    module text says what a caller without `rules:promote` gets instead: `staging` for
    a change to an active rule, `staging` for a wish for `active`.
    keys: every key of `STANDING_KEYS` as the written rule has to carry it, None for
    one it does not carry. A write of the whole body sets the ones that are not None;
    a merge patch sends all four, so that None takes a key off.
    """
    was = status_of(old) if old is not None else None
    status = wanted
    if not can_promote:
        if wanted is None:
            if was != STAGING:
                raise Refused("Deleting a rule that is not in staging needs the permission "
                              "rules:promote.")
        elif was == ACTIVE:
            if wanted == PAUSED:
                raise Refused("Pausing an active rule needs the permission rules:promote.")
            if changed:
                status = STAGING
            elif wanted == STAGING:
                raise Refused("Sending a rule that is active back to staging needs the "
                              "permission rules:promote.")
            else:
                for key in rerouted:
                    raise Refused(_ROUTING_REFUSALS[key])
        elif was == PAUSED and wanted == STAGING:
            raise Refused("Sending a rule that is paused back to staging needs the "
                          "permission rules:promote.")
        elif wanted == ACTIVE:
            status = STAGING
    keys: Dict[str, Any] = dict((key, (old or {}).get(key)) for key in STANDING_KEYS)
    if status is not None and (status == ACTIVE) != (was == ACTIVE) and not when:
        raise ValueError("a write that makes a rule active, or ends that, needs `when`")
    if status == ACTIVE:
        if was != ACTIVE:
            keys["promoted_at"], keys["promoted_by"] = when, who
        keys["demoted_at"] = keys["demoted_by"] = None
    elif status is not None and was == ACTIVE:
        keys["demoted_at"], keys["demoted_by"] = when, who
    return status, keys

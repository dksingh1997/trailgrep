"""The mark of a legal hold, kept in the settings of the index.

A legal hold is placed in the server and recorded in its store. The events are here,
with the engine, and the two can come apart: the store is restored from a backup that
was written before the hold, or is replaced or lost, and the record of the index it
then holds knows of no hold. A server that goes by that record alone sets a retention
period again and removes the events the hold was placed for.

So a hold is written down with the index itself as well: in its settings
(`index.json`, in a folder and in a bucket alike), where it stays until the hold is
released, whatever happens to the store. The settings are changed by reading them and
writing them back with the lock of the index held, so the mark is kept by every other
change of them.

While the settings carry the mark, the engine removes nothing from the index, by
itself or for a caller (`ChunkEngine`): it takes no retention period and expires
nothing, deletes no matching events, removes no segment that has no receipt, applies
no retention period to one it takes in, and does not delete the index. The server
reads the mark back (`legal_hold`) and puts a hold that its store does not know into
the store again (`trailgrep.lifecycle.holds`).

The mark is what the hold of the record says, `reason`, `reference`, `by`, `at` and
`until`, and `retention_days`: the period the record asked for when the hold was
placed, for a store that no longer says.
"""

from typing import Any, Dict, Optional

from .. import EngineError

__all__ = ["KEY", "TEXTS", "MAX_TEXT", "of", "clean", "refuse"]

#: The key of the mark in the settings of an index.
KEY = "legal_hold"
#: The parts of a mark that are text, or absent.
TEXTS = ("reason", "reference", "by", "at", "until")
#: How long one of them may be. The server allows a reason of 500 characters.
MAX_TEXT = 2000


def of(meta: Any) -> Optional[Dict[str, Any]]:
    """The mark in the settings `meta` of an index, or None when it carries none."""
    mark = meta.get(KEY) if isinstance(meta, dict) else None
    return dict(mark) if isinstance(mark, dict) and mark else None


def clean(mark: Any) -> Dict[str, Any]:
    """`mark` as it is written into the settings: its texts and its period, and
    nothing else. A 400 `EngineError` for what is no mark: it has to say when the
    hold was placed, so that a hold can be told from the one before it."""
    if not isinstance(mark, dict):
        raise EngineError("chunk engine: the mark of a legal hold must be an object",
                          status=400)
    kept = {"v": 1}  # type: Dict[str, Any]
    for name in TEXTS:
        value = mark.get(name)
        if value is None:
            continue
        if not isinstance(value, str) or len(value) > MAX_TEXT:
            raise EngineError("chunk engine: `%s` of the mark of a legal hold must be text "
                              "of at most %d characters" % (name, MAX_TEXT), status=400)
        kept[name] = value
    if not kept.get("at"):
        raise EngineError("chunk engine: the mark of a legal hold must say when the hold "
                          "was placed (`at`)", status=400)
    days = mark.get("retention_days")
    if isinstance(days, int) and not isinstance(days, bool) and days >= 1:
        kept["retention_days"] = days
    return kept


def refuse(meta: Any, name: str, what: str) -> None:
    """Raise a 409 `EngineError` when the settings `meta` of the index `name` carry
    the mark. `what` ends the sentence "The index x is under legal hold, so ..."."""
    mark = of(meta)
    if mark is None:
        return
    since = " since %s" % mark["at"] if mark.get("at") else ""
    raise EngineError("chunk engine: the index %s is under legal hold%s, so %s. Nothing "
                      "was changed. Release the hold first if it no longer applies."
                      % (name, since, what), status=409)

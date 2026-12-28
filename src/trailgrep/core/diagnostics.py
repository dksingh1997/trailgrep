"""Bounded exception locations for operational logs, without payloads or source."""

from collections import deque


def failure_trace(err: BaseException) -> str:
    """Do not format exception values, chained causes, arguments, locals or source lines."""
    frames = deque(maxlen=12)
    current = err.__traceback__
    while current is not None:
        code = current.tb_frame.f_code
        name = code.co_name if code.co_name.isidentifier() else "anonymous"
        frames.append("%s:%d" % (name[:64], current.tb_lineno))
        current = current.tb_next
    return "%s. Traceback: %s" % (type(err).__name__, " > ".join(frames) or "unavailable")

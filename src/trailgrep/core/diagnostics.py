"""Bounded exception locations for operational logs, without payloads or source."""

import os
from collections import deque

_PACKAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + os.sep


def failure_trace(err: BaseException) -> str:
    """Do not format exception values, chained causes, arguments, locals or source lines."""
    frames = deque(maxlen=12)
    current = err.__traceback__
    while current is not None:
        code = current.tb_frame.f_code
        name = code.co_name if code.co_name.isidentifier() else "anonymous"
        # Only name application modules. A path outside the installed package
        # can contain a customer or user name, or a synthetic request payload.
        source = os.path.abspath(code.co_filename)
        module = os.path.basename(source) if source.startswith(_PACKAGE) else ""
        if not module.endswith(".py") or not module[:-3].isidentifier():
            module = ""
        where = (module + "/" if module else "") + name[:64]
        frames.append("%s:%d" % (where, current.tb_lineno))
        current = current.tb_next
    # Never interpolate arbitrary exception text. OS error descriptions are
    # controlled by the platform, unlike a filename or third-party error string.
    detail = ""
    if isinstance(err, OSError) and isinstance(err.errno, int) and 0 < err.errno < 256:
        detail = " (%s)" % os.strerror(err.errno)
    return "%s%s. Traceback: %s" % (type(err).__name__, detail, " > ".join(frames) or "unavailable")

"""An operator assigns one immutable customer ID to a dedicated Trailgrep process."""

import re
from typing import Mapping, Optional

TENANT_ID = "TRAILGREP_TENANT_ID"
_SLUG = re.compile(r"[a-z][a-z0-9-]{0,23}")


def tenant_id(env: Mapping[str, str]) -> Optional[str]:
    """An absent setting keeps a standalone installation. Never accept an empty ID."""
    if TENANT_ID not in env:
        return None
    value = env[TENANT_ID]
    if not isinstance(value, str) or not _SLUG.fullmatch(value) or value.endswith("-"):
        raise ValueError("%s must be 1 to 24 lowercase letters, digits or hyphens, "
                         "starting with a letter and ending with a letter or digit" % TENANT_ID)
    return value

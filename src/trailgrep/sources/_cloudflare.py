"""Object-key patterns shared by the Cloudflare Logpush sources.

The leading underscore keeps `load_builtin` from treating this module as a source.
"""

from __future__ import annotations

import re

# Logpush names files <start>_<end>_<id>.log.gz inside a folder per day, for example
# 20261220/20261220T102000Z_20261220T102100Z_a1b2c3d4.log.gz. The name is the same for
# every dataset.
LOGPUSH_FILE = r"(^|/)\d{8}T\d{6}Z_\d{8}T\d{6}Z_[0-9a-f]+\.log\.gz$"


def not_under(*datasets: str) -> str:
    """A pattern prefix that refuses a key with a folder named after one of `datasets`.

    The folder name is compared as a whole and without regard to case, with `-` and `_`
    treated alike, so `gateway_dns/` and `Gateway-DNS/` are refused but `dnsimple/` is
    not. Put the result in front of a pattern that is to be searched in the key.
    """
    names = "|".join(re.escape(name).replace("_", "[-_]") for name in datasets)
    return r"^(?!(?:.*/)?(?i:%s)/)(?:.*)" % names

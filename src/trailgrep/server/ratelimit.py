"""Rate limits: a token bucket per caller, kept in memory.

    limiter = RateLimiter(parse_rates("api=1200,anonymous=120,ingest=6000"), clock=app.now)
    verdict = limiter.check("api", "key:key_01...")
    verdict.allowed, verdict.limit, verdict.remaining, verdict.reset, verdict.retry_after
    verdict.headers()        # X-RateLimit-Limit, -Remaining, -Reset and Retry-After

Three buckets:

- `api`: every request made with a credential, counted per credential (an API key or a
  browser session);
- `anonymous`: every request made without one (the sign-in page, a wrong key), counted
  per source address;
- `ingest`: the push receivers, counted per source address, with a higher limit because
  a sender batches often.

A rate is "this many requests per minute". The bucket holds one minute's worth, so a
caller may send that many at once and is then held to the rate. `0` or `off` turns a
bucket off. The sign-in lockout of `trailgrep.auth` is separate and stays as it is.

State is in this process only: it starts again when the server restarts, and two servers
behind one load balancer each count on their own.
"""

import collections
import math
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

__all__ = ["RateLimiter", "Verdict", "parse_rates", "format_rates", "bucket_for",
           "caller_key", "BUCKETS", "DEFAULT_RATES", "WINDOW_SECONDS", "PUSH_PREFIXES",
           "EXEMPT_PATHS"]

BUCKETS = ("api", "anonymous", "ingest")
DEFAULT_RATES = "api=1200,anonymous=120,ingest=6000"
WINDOW_SECONDS = 60.0
#: The most callers remembered. The least recently seen one is forgotten first; a caller
#: that was forgotten starts again with a full bucket.
MAX_CALLERS = 50000
#: Paths the push receivers answer (docs/spec/server.md, section 3).
PUSH_PREFIXES = ("/v1/collect/", "/services/collector")
#: Never limited: a load balancer's probe must not be able to lock people out.
EXEMPT_PATHS = ("/healthz", "/readyz")
_OFF = ("off", "none", "false", "no", "0")


def parse_rates(value: Any) -> Dict[str, int]:
    """`api=1200,anonymous=120,ingest=6000` (or a mapping, or `off`) to requests per
    minute for every bucket. A bucket that is not named keeps its default; 0 turns it
    off. Raises ValueError with a sentence that says what to write."""
    rates = _defaults()
    if value is None:
        return rates
    if isinstance(value, bool):
        if value:
            return rates
        return {name: 0 for name in BUCKETS}
    if isinstance(value, Mapping):
        pairs = [(str(name), amount) for name, amount in value.items()]
    else:
        text = str(value).strip().lower()
        if not text:
            return rates
        if text in _OFF:
            return {name: 0 for name in BUCKETS}
        pairs = []
        for part in text.replace(";", ",").replace(" ", ",").split(","):
            if not part:
                continue
            name, sep, amount = part.partition("=")
            if not sep:
                raise ValueError("write each rate as name=requests per minute, for example "
                                 "%s; %r has no =" % (DEFAULT_RATES, part))
            pairs.append((name.strip(), amount.strip()))
    for name, amount in pairs:
        name = name.strip().lower()
        if name not in BUCKETS:
            raise ValueError("unknown bucket %r; the buckets are %s" % (name, ", ".join(BUCKETS)))
        if isinstance(amount, str) and amount.strip().lower() in _OFF:
            rates[name] = 0
            continue
        if isinstance(amount, bool) or not str(amount).strip().isdigit():
            raise ValueError("the rate of %s must be a whole number of requests per minute "
                             "(0 turns it off), not %r" % (name, amount))
        rates[name] = int(str(amount).strip())
    return rates


def _defaults() -> Dict[str, int]:
    found = {}  # type: Dict[str, int]
    for part in DEFAULT_RATES.split(","):
        name, _, amount = part.partition("=")
        found[name] = int(amount)
    return found


def format_rates(rates: Mapping[str, int]) -> str:
    return ",".join("%s=%d" % (name, int(rates.get(name, 0))) for name in BUCKETS)


class Verdict(object):
    """The answer for one request."""

    __slots__ = ("allowed", "bucket", "limit", "remaining", "reset", "retry_after", "audit")

    def __init__(self, allowed: bool, bucket: str, limit: int, remaining: int, reset: int,
                 retry_after: int = 0, audit: bool = False):
        self.allowed = allowed
        self.bucket = bucket
        self.limit = limit              # requests per minute; 0 when the bucket is off
        self.remaining = remaining      # requests left right now
        self.reset = reset              # seconds until the bucket is full again
        self.retry_after = retry_after  # seconds until one more request is allowed
        self.audit = audit              # the first refusal of this caller in this window

    def headers(self) -> List[Tuple[str, str]]:
        if not self.limit:
            return []
        found = [("X-RateLimit-Limit", str(self.limit)),
                 ("X-RateLimit-Remaining", str(self.remaining)),
                 ("X-RateLimit-Reset", str(self.reset))]
        if not self.allowed:
            found.append(("Retry-After", str(self.retry_after)))
        return found


class RateLimiter(object):
    """Token buckets by `(bucket, caller)`. Safe to call from many threads."""

    def __init__(self, rates: Optional[Mapping[str, int]] = None,
                 clock: Optional[Callable[[], float]] = None,
                 window: float = WINDOW_SECONDS, max_callers: int = MAX_CALLERS):
        import time
        self.rates = dict(_defaults(), **{name: int(amount)
                                          for name, amount in (rates or {}).items()})
        self.clock = clock or time.time
        self.window = float(window)
        self.max_callers = int(max_callers)
        self._lock = threading.Lock()
        # (bucket, caller) -> [tokens, last refill, last audited refusal, refusals]
        self._state = collections.OrderedDict()  # type: Any

    @property
    def enabled(self) -> bool:
        return any(amount > 0 for amount in self.rates.values())

    def check(self, bucket: str, caller: str, cost: float = 1.0) -> Verdict:
        """Take `cost` tokens for one request of `caller`, or refuse it."""
        limit = int(self.rates.get(bucket, 0))
        if limit <= 0 or not caller:
            return Verdict(True, bucket, 0, 0, 0)
        rate = limit / self.window  # tokens per second
        now = float(self.clock())
        key = (bucket, caller)
        with self._lock:
            entry = self._state.get(key)
            if entry is None:
                entry = self._state[key] = [float(limit), now, None, 0]
                while len(self._state) > self.max_callers:
                    self._state.popitem(last=False)
            else:
                self._state.move_to_end(key)
                elapsed = max(0.0, now - entry[1])  # a clock that goes back adds nothing
                entry[0] = min(float(limit), entry[0] + elapsed * rate)
            entry[1] = now
            if entry[0] >= cost:
                entry[0] -= cost
                reset = int(math.ceil((limit - entry[0]) / rate))
                return Verdict(True, bucket, limit, int(entry[0]), reset)
            wait = int(math.ceil((cost - entry[0]) / rate))
            reset = int(math.ceil((limit - entry[0]) / rate))
            entry[3] += 1
            audit = entry[2] is None or now - entry[2] >= self.window or now < entry[2]
            if audit:
                entry[2] = now
            return Verdict(False, bucket, limit, 0, reset, max(1, wait), audit)

    def refusals(self, bucket: str, caller: str) -> int:
        """How many requests of a caller were refused since it was first seen."""
        with self._lock:
            entry = self._state.get((bucket, caller))
            return int(entry[3]) if entry else 0

    def callers(self) -> int:
        with self._lock:
            return len(self._state)


def bucket_for(path: str, authenticated: bool) -> str:
    """Which bucket a request counts against."""
    if path.startswith(PUSH_PREFIXES):
        return "ingest"
    return "api" if authenticated else "anonymous"


def caller_key(principal: Any, remote_ip: Optional[str]) -> str:
    """Who a request is counted as: the API key, the browser session, or the address."""
    if principal is not None and getattr(principal, "kind", None) != "system":
        key_id = getattr(principal, "key_id", None)
        if key_id:
            return "key:%s" % key_id
        session_id = getattr(principal, "session_id", None)
        if session_id:
            return "session:%s" % session_id
        user_id = getattr(principal, "user_id", None)
        if user_id:
            return "user:%s" % user_id
    return "ip:%s" % (remote_ip or "unknown")

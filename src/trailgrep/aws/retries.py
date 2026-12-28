"""How often a request to a bucket is sent, and how long a client waits in between.

The clients of a bucket (S3, Google Cloud Storage through its S3 interface, Azure Blob
Storage) send a request again when the connection failed or the store answered that it
is busy or broken. Until 28 December 2026 the numbers of that were fixed in the code:
five attempts with waits of at most 0.5, 1, 2 and 4 seconds, 7.5 seconds in all. A store
that was away for longer failed every call that was under way.

They are settings now, read from the environment when a client is made:

    TRAILGREP_BUCKET_ATTEMPTS           how often a request is sent before the call
                                        fails. 5; 1 sends it once and never again
    TRAILGREP_BUCKET_RETRY_SECONDS      the longest wait before the second attempt. It
                                        doubles with each attempt after that. 0.5
    TRAILGREP_BUCKET_RETRY_MAX_SECONDS  the longest single wait, however many attempts
                                        came before, and the most that is taken from a
                                        `Retry-After` of the store. 20
    TRAILGREP_BUCKET_REQUEST_SECONDS    how long one attempt may wait for the store: to
                                        connect, to take the request, and for each piece
                                        of the answer. 60
    TRAILGREP_BUCKET_BODY_RESUMES       how often the rest of an object is asked for
                                        when its body broke off while it was read. 3

Each wait is drawn between half of its longest and the whole of it, so that clients
that failed together do not come back together. The waits of a call add up to at least
`Retries.span()[0]` seconds and at most `Retries.span()[1]`: with the defaults 3.75 and
7.5. A store that is away for longer than the first of the two can fail a call, one that
is away for less than that cannot, as long as it then answers.

The time of one attempt is not the time of a whole request. An answer may take as long
as it likes while pieces of it keep coming. A body that is written from memory has to
leave within the time as a whole, though: with 5 seconds an object of 64 MiB needs a
link that takes 12.8 MiB a second. A body from a stream is written in pieces of 8 KiB,
each with the time to itself. A request that was under way when the store vanished
without a word waits this long before it is sent again.

A value that is not a number counts as the default, one outside its range as the nearest
end of the range. The defaults are the numbers that were in the code, so a deployment
that sets nothing behaves as before.

What these settings do not cover: the requests to other services (STS, SQS, Kinesis:
`trailgrep.aws.jsonapi`), the one repeat of a read on a kept connection that turned out
to be closed (`trailgrep.aws.pool`), and the repeats above the clients, such as the
re-read of a control object that changed while it was read (`trailgrep.objstore`).
"""

from __future__ import annotations

import os
from typing import Mapping, NamedTuple, Optional, Tuple

__all__ = ["Retries", "settings", "ATTEMPTS_VARIABLE", "RETRY_SECONDS_VARIABLE",
           "RETRY_MAX_SECONDS_VARIABLE", "REQUEST_SECONDS_VARIABLE", "BODY_RESUMES_VARIABLE",
           "DEFAULT_ATTEMPTS", "LEAST_ATTEMPTS", "MOST_ATTEMPTS", "DEFAULT_RETRY_SECONDS",
           "LEAST_RETRY_SECONDS", "MOST_RETRY_SECONDS", "DEFAULT_RETRY_MAX_SECONDS",
           "LEAST_RETRY_MAX_SECONDS", "MOST_RETRY_MAX_SECONDS", "DEFAULT_REQUEST_SECONDS",
           "LEAST_REQUEST_SECONDS", "MOST_REQUEST_SECONDS", "DEFAULT_BODY_RESUMES",
           "MOST_BODY_RESUMES"]

#: How often a request is sent before the call fails.
ATTEMPTS_VARIABLE = "TRAILGREP_BUCKET_ATTEMPTS"
DEFAULT_ATTEMPTS = 5
LEAST_ATTEMPTS = 1
MOST_ATTEMPTS = 20
#: The longest wait before the second attempt, in seconds.
RETRY_SECONDS_VARIABLE = "TRAILGREP_BUCKET_RETRY_SECONDS"
DEFAULT_RETRY_SECONDS = 0.5
LEAST_RETRY_SECONDS = 0.01
MOST_RETRY_SECONDS = 60.0
#: The longest single wait, in seconds.
RETRY_MAX_SECONDS_VARIABLE = "TRAILGREP_BUCKET_RETRY_MAX_SECONDS"
DEFAULT_RETRY_MAX_SECONDS = 20.0
LEAST_RETRY_MAX_SECONDS = 0.01
MOST_RETRY_MAX_SECONDS = 600.0
#: How long one attempt may wait for the store, in seconds.
REQUEST_SECONDS_VARIABLE = "TRAILGREP_BUCKET_REQUEST_SECONDS"
DEFAULT_REQUEST_SECONDS = 60.0
LEAST_REQUEST_SECONDS = 1.0
MOST_REQUEST_SECONDS = 3600.0
#: How often the rest of a body that broke off is asked for. 0: never.
BODY_RESUMES_VARIABLE = "TRAILGREP_BUCKET_BODY_RESUMES"
DEFAULT_BODY_RESUMES = 3
MOST_BODY_RESUMES = 20


class Retries(NamedTuple):
    """The numbers one client of a bucket retries with."""

    attempts: int = DEFAULT_ATTEMPTS
    retry_seconds: float = DEFAULT_RETRY_SECONDS
    retry_max_seconds: float = DEFAULT_RETRY_MAX_SECONDS
    request_seconds: float = DEFAULT_REQUEST_SECONDS
    body_resumes: int = DEFAULT_BODY_RESUMES

    def longest(self, retry: int) -> float:
        """The longest wait before retry number `retry`; 0 is the one before the second
        attempt."""
        # Past sixty doublings the answer is the cap anyway, and the power stays small.
        return min(self.retry_max_seconds, self.retry_seconds * (2 ** min(retry, 60)))

    def delay(self, retry: int, rand: float) -> float:
        """The wait before retry number `retry`. rand: a number from 0 up to 1; the wait
        is between half of the longest and the whole of it."""
        return self.longest(retry) * (0.5 + rand / 2)

    def asked(self, delay: float, retry_after: Optional[str]) -> float:
        """`delay`, or what the store asked for in `Retry-After` when that is longer. No
        more than the longest single wait is taken from the store; a value that is not a
        number of seconds is not taken at all."""
        try:
            seconds = float(retry_after or "")
        except ValueError:
            return delay
        if seconds != seconds:      # not a number
            return delay
        return max(delay, min(self.retry_max_seconds, seconds))

    def span(self) -> Tuple[float, float]:
        """`(least, most)`: what the waits of one call add up to when every attempt
        fails, without a `Retry-After`. Not counted: the time the attempts take."""
        most = sum(self.longest(retry) for retry in range(self.attempts - 1))
        return most / 2, most


def _whole(environ: Mapping[str, str], name: str, default: int, least: int, most: int) -> int:
    text = str(environ.get(name, "")).strip()
    try:
        number = int(text) if text else default
    except ValueError:
        number = default
    return max(least, min(most, number))


def _seconds(environ: Mapping[str, str], name: str, default: float, least: float,
             most: float) -> float:
    text = str(environ.get(name, "")).strip()
    try:
        seconds = float(text) if text else default
    except ValueError:
        seconds = default
    if seconds != seconds:      # not a number
        seconds = default
    return max(least, min(most, seconds))


def settings(environ: Optional[Mapping[str, str]] = None) -> Retries:
    """The numbers from the environment. Not a number: the default; outside its range:
    the nearest end."""
    environ = os.environ if environ is None else environ
    return Retries(
        _whole(environ, ATTEMPTS_VARIABLE, DEFAULT_ATTEMPTS, LEAST_ATTEMPTS, MOST_ATTEMPTS),
        _seconds(environ, RETRY_SECONDS_VARIABLE, DEFAULT_RETRY_SECONDS,
                 LEAST_RETRY_SECONDS, MOST_RETRY_SECONDS),
        _seconds(environ, RETRY_MAX_SECONDS_VARIABLE, DEFAULT_RETRY_MAX_SECONDS,
                 LEAST_RETRY_MAX_SECONDS, MOST_RETRY_MAX_SECONDS),
        _seconds(environ, REQUEST_SECONDS_VARIABLE, DEFAULT_REQUEST_SECONDS,
                 LEAST_REQUEST_SECONDS, MOST_REQUEST_SECONDS),
        _whole(environ, BODY_RESUMES_VARIABLE, DEFAULT_BODY_RESUMES, 0, MOST_BODY_RESUMES))

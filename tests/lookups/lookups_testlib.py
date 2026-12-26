"""Shared pieces of the lookup table tests. All data here is made up."""

import os
from typing import Any, Dict, List, Optional

from trailgrep.lookups.refresh import Response
from trailgrep.lookups.service import LookupService
from trailgrep.store import Store

T0 = 1798106700.0   # 2026-12-24T10:05:00Z

ASSETS = (b"ip,owner,team\n"
          b"198.51.100.7,ana,web\n"
          b"198.51.100.0/24,ben,platform\n"
          b"203.0.113.0/24,chi,data\n")
ASSETS_V2 = (b"ip,owner,team\n"
             b"198.51.100.7,dee,web\n"
             b"203.0.113.0/25,eli,data\n")
USERS = (b"user,department\n"
         b"Ana@Example.com,finance\n"
         b"ben@example.com,security\n")


class Clock(object):
    """A clock the test moves by hand."""

    def __init__(self, start: float = T0) -> None:
        self.time = float(start)

    def __call__(self) -> float:
        return self.time

    def advance(self, seconds: float) -> float:
        self.time += seconds
        return self.time


class FakeTransport(object):
    """Answers refresh requests from a list of prepared replies; records every request.

    A reply is a `Response`, or an exception to raise. The last reply repeats.
    """

    def __init__(self, *replies: Any) -> None:
        self.replies = list(replies)  # type: List[Any]
        self.requests = []  # type: List[Any]

    def __call__(self, request: Any) -> Any:
        self.requests.append(request)
        reply = self.replies[0] if len(self.replies) == 1 else self.replies.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        return reply


def csv_reply(body: bytes, etag: Optional[str] = None, status: int = 200) -> Response:
    headers = {"Content-Type": "text/csv"}  # type: Dict[str, str]
    if etag:
        headers["ETag"] = etag
    return Response(status, body, headers)


def make_service(tmp_path: Any, clock: Optional[Clock] = None, **options: Any) -> LookupService:
    """A service over a new store and data directory below `tmp_path`."""
    store = Store(os.path.join(str(tmp_path), "trailgrep.db"),
                  secret_key="test-secret-key-for-lookups-0001")
    return LookupService(store, str(tmp_path), now=clock or Clock(), **options)


def table_files(service: LookupService, name: str) -> List[str]:
    """The file names in a table's folder, sorted."""
    return sorted(os.listdir(os.path.join(service.root, name)))


def many_rows(count: int, start: int = 0) -> bytes:
    """A CSV table `host,owner` with `count` rows."""
    lines = ["host,owner"]
    lines.extend("host-%06d,owner-%d" % (number, number % 7)
                 for number in range(start, start + count))
    return ("\n".join(lines) + "\n").encode("utf-8")

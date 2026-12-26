"""Fakes of Google Cloud Storage and Azure Blob Storage, as one transport.

`FakeCloud` is handed to `Clients` as `aws_transport`, the transport of every object
store. It answers the two services the way their documentation describes, checks each
request's credential, and never opens a connection:

    Google Cloud Storage   the S3-compatible XML API on storage.googleapis.com, path
                           style. The SigV4 signature is computed again with the HMAC
                           key the fake knows; another key, region or service fails.
    Azure Blob Storage     <account>.blob.core.windows.net. A Shared Key signature is
                           computed again with the account key the fake knows; a SAS
                           token must be the one the fake knows, unexpired, and allow
                           the operation.

Both refuse a signed request whose time is more than 15 minutes from the fake's own
clock (`skew` seconds off the real one), and put that clock in the `Date` header of
every answer. These are constructed answers, not recordings of the real services.

The `cloud` fixture puts one fake behind the connections service with one Cloud Audit
Logs object and one Azure activity-log blob. `conftest.py` hands it to pytest.
"""

import base64
import calendar
import hashlib
import json
import time
from email.utils import formatdate, parsedate_to_datetime
from urllib.parse import parse_qsl, unquote, urlsplit
from xml.sax.saxutils import escape

import pytest

from trailgrep.aws.http import Response, TransportError
from trailgrep.aws.sigv4 import Credentials, sign_headers
from trailgrep.objstore.azure import shared_key_signature, string_to_sign
from trailgrep.sources import get_source

# 2026-12-20T11:50:00Z: ten minutes before the clock of the connections fixtures.
MODIFIED = 1797768000.0 - 600
GCS_HOST = "storage.googleapis.com"
HMAC_ID = "GOOG1EXAMPLEACCESSIDEXAMPLEACCESSIDEXAMPLEACCESSIDEXAMPLE0001"
HMAC_SECRET = "exampleHmacSecretExampleHmacSecret0001=="
AZURE_ACCOUNT = "exampleorglogs"
AZURE_KEY = base64.b64encode(b"example-account-key-" * 3).decode("ascii")
# The expiry is far away on purpose: the fake compares it with the real clock.
SAS_TOKEN = ("sv=2022-11-02&sr=c&sp=rl&se=2036-12-31T00%3A00%3A00Z&spr=https"
             "&sig=ExampleSignatureExampleSignatureExampleSig0%3D")
AUDIT_KEY = "cloudaudit.googleapis.com/activity/2026/12/20/11:00:00_11:59:59_S0.json"
ACTIVITY_KEY = ("resourceId=/SUBSCRIPTIONS/11111111-2222-3333-4444-555555555555"
                "/y=2026/m=12/d=20/h=11/m=00/PT1H.json")
#: What must never be in a reply or a log line.
SECRETS = (HMAC_SECRET, AZURE_KEY, SAS_TOKEN, SAS_TOKEN.split("sig=")[1])


def gcs_account(bucket="example-org-audit-logs", **more):
    return dict({"type": "gcs", "bucket": bucket, "access_key_id": HMAC_ID,
                 "secret_access_key": HMAC_SECRET}, **more)


def azure_account(container="insights-activity-logs", key=False, **more):
    account = {"type": "azure", "account": AZURE_ACCOUNT, "container": container}
    account["account_key" if key else "sas_token"] = AZURE_KEY if key else SAS_TOKEN
    return dict(account, **more)


def sas(**changes):
    """The fake's SAS token with some parts changed; None removes a part."""
    parts = dict(parse_qsl(SAS_TOKEN))
    for name, value in changes.items():
        if value is None:
            parts.pop(name, None)
        else:
            parts[name] = value
    return "&".join("%s=%s" % (name, value.replace(":", "%3A").replace("=", "%3D"))
                    for name, value in parts.items())


def lines(source_type, count=3, start=0):
    """`count` events of a source type's reference sample, one JSON object per line,
    told apart by `sequence`, which counts from `start`."""
    sample = get_source(source_type).samples[0]
    return "".join(json.dumps(dict(sample, sequence=number)) + "\n"
                   for number in range(start, start + count)).encode("utf-8")


def gcs_draft(**account):
    return {"source_type": "gcp:audit", "method": "s3",
            "storage_account": gcs_account(**account), "prefix": "cloudaudit.googleapis.com/"}


def azure_draft(key=False, **account):
    return {"source_type": "azure:activity", "method": "s3",
            "storage_account": azure_account(key=key, **account)}


def no_secret(found):
    """`found` (a reply body, a record, a log) as it is, after checking that it holds
    none of the fake credentials."""
    text = found if isinstance(found, str) else json.dumps(found, default=str)
    for secret in SECRETS:
        assert secret not in text, "a secret left in a reply"
    return found


def checked(api, draft):
    """The body of "Test connection" for a draft. It always answers 200."""
    reply = api("POST", "/v1/connections/test", draft)
    assert reply.status == 200, reply.json_body()
    return no_secret(reply.json_body())


def by_id(found):
    return {check["id"]: check for check in found["checks"]}


@pytest.fixture
def cloud(svc):
    fake = FakeCloud()
    fake.put("gcs", "example-org-audit-logs", AUDIT_KEY, lines("gcp:audit"))
    fake.put("azure", "insights-activity-logs", ACTIVITY_KEY, lines("azure:activity"))
    svc.clients.aws_transport = fake
    return fake


class FakeCloud(object):
    """See the module text. `gcs` maps a bucket to its objects and `azure` a container
    of the one storage account to its blobs; each object is `key -> (bytes, modified)`.

    fail: maps a step (`gcs_list`, `gcs_get`, `azure_list`, `azure_get`) to a response
    or an exception handed out in place of the real answer.
    """

    def __init__(self):
        self.requests = []
        self.gcs = {}
        self.azure = {}
        self.hmac = (HMAC_ID, HMAC_SECRET)
        self.account_key = AZURE_KEY
        self.sas_token = SAS_TOKEN
        self.policy_permissions = "rl"
        self.skew = 0.0
        self.gcs_skew_code = "RequestTimeTooSkewed"
        self.fail = {}

    # -- content -------------------------------------------------------------------------

    def put(self, service, place, key, data, modified=MODIFIED):
        getattr(self, service).setdefault(place, {})[key] = (bytes(data), float(modified))

    def now(self):
        return time.time() + self.skew

    def _date(self):
        return {"date": formatdate(self.now(), usegmt=True)}

    def __call__(self, request):
        self.requests.append(request)
        parts = urlsplit(request.url)
        if parts.netloc == GCS_HOST:
            return self._gcs(request, parts)
        if parts.netloc == "%s.blob.core.windows.net" % (AZURE_ACCOUNT,):
            return self._azure(request, parts)
        raise TransportError("%s %s://%s failed: [Errno 8] nodename nor servname provided, "
                             "or not known" % (request.method, parts.scheme, parts.netloc))

    def _answer(self, step, real):
        failure = self.fail.get(step)
        if isinstance(failure, Exception):
            raise failure
        return failure if failure is not None else real()

    # -- Google Cloud Storage --------------------------------------------------------------

    def gcs_error(self, status, code, message):
        body = ("<?xml version='1.0' encoding='UTF-8'?><Error><Code>%s</Code><Message>%s"
                "</Message></Error>" % (code, escape(message)))
        return Response(status, dict(self._date(), **{"content-type": "application/xml"}),
                        body.encode("utf-8"))

    def _gcs_refused(self, request):
        """None when the request is signed with the HMAC key, at about the right time."""
        headers = {name.lower(): value for name, value in request.headers.items()}
        sent = headers.get("authorization")
        if not sent:
            return self.gcs_error(403, "AccessDenied", "Access denied.")
        if "Credential=%s/" % (self.hmac[0],) not in sent:
            return self.gcs_error(403, "InvalidAccessKeyId", "The Google Cloud Storage "
                                  "access key you provided does not exist in our records.")
        stamp = calendar.timegm(time.strptime(headers["x-amz-date"], "%Y%m%dT%H%M%SZ"))
        if abs(stamp - self.now()) > 900:
            return self.gcs_error(403, self.gcs_skew_code, "The request signature we "
                                  "calculated does not match the signature you provided. "
                                  "Check your Google secret key and signing method."
                                  if self.gcs_skew_code == "SignatureDoesNotMatch" else
                                  "The difference between the request time and the "
                                  "current time is too large.")
        unsigned = {name: value for name, value in request.headers.items()
                    if name.lower() != "authorization"}
        again = sign_headers(request.method, request.url, unsigned,
                             Credentials(*self.hmac), "auto", "s3",
                             payload_hash=headers.get("x-amz-content-sha256"), s3=True)
        if again["Authorization"] != sent:
            return self.gcs_error(403, "SignatureDoesNotMatch", "The request signature we "
                                  "calculated does not match the signature you provided. "
                                  "Check your Google secret key and signing method.")
        return None

    def _gcs(self, request, parts):
        path = unquote(parts.path).lstrip("/")
        if not path:        # the service root: what `clock_offset` asks for the time
            return self.gcs_error(400, "MissingSecurityHeader", "Your request was missing "
                                  "a required header.")
        refused = self._gcs_refused(request)
        if refused is not None:
            return refused
        bucket, _, key = path.partition("/")
        if bucket not in self.gcs:
            return self.gcs_error(404, "NoSuchBucket", "The specified bucket does not exist.")
        if not key:
            query = dict(parse_qsl(parts.query))
            return self._answer("gcs_list", lambda: self._gcs_list(bucket, query))
        return self._answer("gcs_get", lambda: self._gcs_get(request, bucket, key))

    def _gcs_list(self, bucket, query):
        prefix, delimiter = query.get("prefix", ""), query.get("delimiter")
        contents, folders = [], []
        for key in sorted(self.gcs[bucket]):
            if not key.startswith(prefix):
                continue
            rest = key[len(prefix):]
            if delimiter and delimiter in rest:
                folder = prefix + rest.split(delimiter, 1)[0] + delimiter
                if folder not in folders:
                    folders.append(folder)
                continue
            data, modified = self.gcs[bucket][key]
            contents.append(
                "<Contents><Key>%s</Key><LastModified>%s</LastModified><ETag>&quot;%s&quot;"
                "</ETag><Size>%d</Size></Contents>"
                % (escape(key), time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(modified)),
                   hashlib.md5(data).hexdigest(), len(data)))
        body = ("<ListBucketResult xmlns='http://doc.s3.amazonaws.com/2006-03-01'>"
                "<Name>%s</Name><IsTruncated>false</IsTruncated>%s%s</ListBucketResult>"
                % (bucket, "".join(contents), "".join(
                    "<CommonPrefixes><Prefix>%s</Prefix></CommonPrefixes>" % (escape(folder),)
                    for folder in folders)))
        return Response(200, self._date(), body.encode("utf-8"))

    def _gcs_get(self, request, bucket, key):
        if key not in self.gcs[bucket]:
            return self.gcs_error(404, "NoSuchKey", "The specified key does not exist.")
        data, modified = self.gcs[bucket][key]
        return self._ranged(request.headers.get("Range"), data, modified,
                            request.method == "HEAD")

    def _ranged(self, wanted, data, modified, head=False):
        headers = dict(self._date(), etag="\"%s\"" % (hashlib.md5(data).hexdigest(),))
        headers["last-modified"] = formatdate(modified, usegmt=True)
        status = 200
        if wanted:
            first, _, last = wanted.split("=", 1)[1].partition("-")
            end = int(last) + 1 if last else len(data)
            headers["content-range"] = "bytes %s-%d/%d" % (first, end - 1, len(data))
            data, status = data[int(first):end], 206
        headers["content-length"] = str(len(data))
        return Response(status, headers, b"" if head else data)

    # -- Azure Blob Storage ----------------------------------------------------------------

    def azure_error(self, status, code, message):
        body = ("<?xml version=\"1.0\" encoding=\"utf-8\"?><Error><Code>%s</Code><Message>"
                "%s\nRequestId:1a2b3c4d-example\nTime:2026-12-20T12:00:00.0000000Z</Message>"
                "</Error>" % (code, escape(message)))
        headers = dict(self._date(), **{"x-ms-error-code": code,
                                        "content-type": "application/xml"})
        return Response(status, headers, body.encode("utf-8"))

    def _azure_refused(self, request, parts, listing):
        """None when the request carries the account key's signature or the SAS token."""
        failed = ("Server failed to authenticate the request. Make sure the value of "
                  "Authorization header is formed correctly including the signature.")
        query = dict(parse_qsl(parts.query))
        if "sig" in query:
            known = dict(parse_qsl(self.sas_token))
            if any(query.get(name) != value for name, value in known.items()):
                return self.azure_error(403, "AuthenticationFailed", failed)
            ends = known.get("se")
            if ends and time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.now())) > ends:
                return self.azure_error(403, "AuthenticationFailed", failed)
            # A token from a stored access policy carries no `sp`: the policy holds it.
            allowed = self.policy_permissions if "si" in known else known.get("sp", "")
            if ("l" if listing else "r") not in allowed:
                return self.azure_error(
                    403, "AuthorizationPermissionMismatch", "This request is not "
                    "authorized to perform this operation using this permission.")
            return None
        headers = {name.lower(): value for name, value in request.headers.items()}
        sent = headers.get("authorization")
        if not sent:
            return self.azure_error(
                401, "NoAuthenticationInformation", "Server failed to authenticate the "
                "request. Please refer to the information in the www-authenticate header.")
        stamp = parsedate_to_datetime(headers["x-ms-date"]).timestamp()
        unsigned = {name: value for name, value in request.headers.items()
                    if name.lower() != "authorization"}
        expected = "SharedKey %s:%s" % (AZURE_ACCOUNT, shared_key_signature(
            self.account_key, string_to_sign(request.method, request.url, unsigned,
                                             AZURE_ACCOUNT)))
        if sent != expected or abs(stamp - self.now()) > 900:
            return self.azure_error(403, "AuthenticationFailed", failed)
        return None

    def _azure(self, request, parts):
        path = unquote(parts.path).lstrip("/")
        if not path:        # the service root: what `clock_offset` asks for the time
            return self.azure_error(400, "InvalidQueryParameterValue", "Value for one of "
                                    "the query parameters specified in the request URI is "
                                    "invalid.")
        container, _, blob = path.partition("/")
        refused = self._azure_refused(request, parts, listing=not blob)
        if refused is not None:
            return refused
        if container not in self.azure:
            return self.azure_error(404, "ContainerNotFound",
                                    "The specified container does not exist.")
        if not blob:
            query = dict(parse_qsl(parts.query))
            return self._answer("azure_list", lambda: self._azure_list(container, query))
        return self._answer("azure_get", lambda: self._azure_get(request, container, blob))

    def _azure_list(self, container, query):
        prefix = query.get("prefix", "")
        blobs = "".join(
            "<Blob><Name>%s</Name><Properties><Last-Modified>%s</Last-Modified><Etag>0x%s"
            "</Etag><Content-Length>%d</Content-Length><BlobType>AppendBlob</BlobType>"
            "</Properties></Blob>"
            % (escape(name), formatdate(modified, usegmt=True),
               hashlib.md5(data).hexdigest()[:15].upper(), len(data))
            for name, (data, modified) in sorted(self.azure[container].items())
            if name.startswith(prefix))
        body = ("<?xml version=\"1.0\" encoding=\"utf-8\"?><EnumerationResults "
                "ServiceEndpoint=\"https://%s.blob.core.windows.net/\" ContainerName=\"%s\">"
                "<Blobs>%s</Blobs><NextMarker /></EnumerationResults>"
                % (AZURE_ACCOUNT, container, blobs))
        return Response(200, self._date(), body.encode("utf-8"))

    def _azure_get(self, request, container, blob):
        if blob not in self.azure[container]:
            return self.azure_error(404, "BlobNotFound", "The specified blob does not exist.")
        data, modified = self.azure[container][blob]
        wanted = {name.lower(): value for name, value in request.headers.items()}.get(
            "x-ms-range")
        answer = self._ranged(wanted, data, modified, request.method == "HEAD")
        answer.headers["etag"] = "\"0x%s\"" % (hashlib.md5(data).hexdigest()[:15].upper(),)
        return answer


__all__ = ["ACTIVITY_KEY", "AUDIT_KEY", "AZURE_ACCOUNT", "AZURE_KEY", "FakeCloud", "GCS_HOST",
           "HMAC_ID", "HMAC_SECRET", "MODIFIED", "SAS_TOKEN", "SECRETS", "azure_account",
           "azure_draft", "by_id", "checked", "cloud", "gcs_account", "gcs_draft", "lines",
           "no_secret", "sas"]

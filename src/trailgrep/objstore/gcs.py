"""Google Cloud Storage, through its S3-compatible XML API and HMAC keys.

Google Cloud Storage accepts Signature Version 4 requests signed with an HMAC key (an
access ID and a secret that you create for a service account under "Interoperability").
That is the only way this store authenticates. Signing in with a service-account JSON
key file, workload identity or the metadata server is not built.
"""

from __future__ import annotations

import os
from typing import Any, Optional

from . import ObjectChanged, ObjectStoreError, S3Store, _plain_etag

GCS_ENDPOINT = "https://storage.googleapis.com"
ENV_ACCESS_ID = "TRAILGREP_GCS_HMAC_ACCESS_ID"
ENV_SECRET = "TRAILGREP_GCS_HMAC_SECRET"
ENV_ENDPOINT = "TRAILGREP_GCS_ENDPOINT"


class GcsStore(S3Store):
    """Objects in one Google Cloud Storage bucket, under an optional key prefix.

    access_id, secret: an HMAC key. When omitted they are read from
        `TRAILGREP_GCS_HMAC_ACCESS_ID` and `TRAILGREP_GCS_HMAC_SECRET`.
    endpoint: defaults to `https://storage.googleapis.com` (`TRAILGREP_GCS_ENDPOINT`).

    A key given as an argument is not copied to worker processes; workers read the
    environment variables.
    """

    scheme = "gs"
    env_prefix = "TRAILGREP_GCS_"

    def __init__(self, bucket: str, prefix: str = "", client: Any = None,
                 endpoint: Optional[str] = None, access_id: Optional[str] = None,
                 secret: Optional[str] = None):
        if not bucket:
            raise ObjectStoreError("a GCS store needs a bucket name")
        S3Store.__init__(self, bucket, prefix, client=client, region="auto",
                         endpoint=endpoint or os.environ.get(ENV_ENDPOINT) or GCS_ENDPOINT,
                         addressing_style="path")
        self.role_arn = None
        self.external_id = None
        self._hmac = None
        if access_id or secret:
            self._hmac = self._credentials(access_id, secret)
        elif client is None:
            self._hmac_from_environ()  # fail now, with a clear message, not at first use

    def __getstate__(self) -> dict:
        state = S3Store.__getstate__(self)
        state["_hmac"] = None
        return state

    @staticmethod
    def _credentials(access_id: Optional[str], secret: Optional[str]) -> Any:
        from trailgrep.aws.sigv4 import Credentials
        if not access_id or not secret:
            raise ObjectStoreError(
                "Google Cloud Storage needs an HMAC key: set %s and %s (service-account "
                "JSON keys are not supported)" % (ENV_ACCESS_ID, ENV_SECRET))
        return Credentials(access_id, secret)

    def _hmac_from_environ(self) -> Any:
        return self._credentials(os.environ.get(ENV_ACCESS_ID), os.environ.get(ENV_SECRET))

    def _put_absent(self, key: str, data: bytes) -> None:
        # Cloud Storage names the condition by the generation of the object: 0 is
        # "no object".
        self.client.put_object(Bucket=self.bucket, Key=self._full(key), Body=data,
                               Headers={"x-goog-if-generation-match": "0"})

    def _put_match(self, key: str, data: bytes, etag: str) -> None:
        # Cloud Storage does not take an etag as the condition of a write: it takes the
        # generation of the object. So the object is looked at first: when it is still
        # the one with this etag, its generation is the condition, and the service
        # refuses the write when the object was replaced after that look.
        found = self.client.head_object(Bucket=self.bucket, Key=self._full(key))
        if _plain_etag(found.get("ETag")) != _plain_etag(etag):
            raise ObjectChanged(key, etag, _plain_etag(found.get("ETag")))
        headers = (found.get("ResponseMetadata") or {}).get("HTTPHeaders") or {}
        generation = str(found.get("Generation") or headers.get("x-goog-generation") or "")
        if not generation.isdigit():
            raise NotImplementedError("the answer does not name the generation")
        self.client.put_object(Bucket=self.bucket, Key=self._full(key), Body=data,
                               Headers={"x-goog-if-generation-match": generation})

    def _make_client(self) -> Any:
        from trailgrep.aws.s3 import S3Client
        try:
            return S3Client(region="auto", credentials=self._hmac or self._hmac_from_environ(),
                            endpoint=self.endpoint, addressing_style="path")
        except ValueError as err:
            raise ObjectStoreError(str(err))


__all__ = ["ENV_ACCESS_ID", "ENV_ENDPOINT", "ENV_SECRET", "GCS_ENDPOINT", "GcsStore"]

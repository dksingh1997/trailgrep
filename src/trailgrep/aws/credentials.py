"""Find AWS credentials the way the AWS SDKs do, and keep them fresh.

The default chain tries, in order: keys given explicitly, environment variables, a web
identity token file (EKS service accounts), the shared credentials and config files, ECS
container credentials, and EC2 instance metadata (version 2 only). `AssumeRoleProvider`
puts an STS role, optionally with an external id, on top of any of them.

Secrets stay inside `Credentials` objects. They are never logged, never placed in an
exception message and never shown by `repr()`.
"""

from __future__ import annotations

import configparser
import json
import logging
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence
from urllib.parse import urlencode, urlsplit

from .http import Request, Transport, TransportError, direct_transport, urllib_transport
from .sigv4 import Credentials, sha256_hex, sign_headers
from .xmlutil import XmlError, parse_xml, text

log = logging.getLogger("trailgrep.aws")

REFRESH_WINDOW = 300.0      # refresh this many seconds before the credentials expire
RETRY_INTERVAL = 15.0       # after a failed refresh, wait this long before trying again
METADATA_TIMEOUT = 2.0
IMDS_ENDPOINT = "http://169.254.169.254"
ECS_ENDPOINT = "http://169.254.170.2"
_ECS_HOSTS = ("169.254.170.2", "169.254.170.23", "fd00:ec2::23", "localhost", "::1")
STS_VERSION = "2011-06-15"

Clock = Callable[[], float]


class CredentialsError(Exception):
    """No credentials were found, or a credential source refused to hand them out."""


def scrub(message: str, secrets: Sequence[Optional[str]]) -> str:
    """Replace every secret that appears in `message`."""
    for secret in secrets:
        if secret:
            message = message.replace(secret, "<hidden>")
    return message


def parse_time(value: Any) -> Optional[float]:
    """An ISO 8601 time such as `2026-12-24T13:00:00Z` as epoch seconds, or None."""
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip().replace("Z", "+00:00")
    if "." in cleaned:  # Python 3.9 accepts only 3 or 6 fractional digits
        head, _, tail = cleaned.partition(".")
        zone = ""
        for sign in ("+", "-"):
            if sign in tail:
                zone = tail[tail.index(sign):]
                break
        cleaned = head + zone
    try:
        when = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.timestamp()


def aws_host(service: str, region: str) -> str:
    """The regional endpoint host of a service, in the commercial or China partition."""
    suffix = "amazonaws.com.cn" if region.startswith("cn-") else "amazonaws.com"
    return "%s.%s.%s" % (service, region, suffix)


class StaticProvider(object):
    """Keys given directly in configuration."""

    def __init__(self, access_key: str, secret_key: str, token: Optional[str] = None):
        self._credentials = Credentials(access_key, secret_key, token)

    def __repr__(self) -> str:
        return "StaticProvider()"

    def load(self) -> Optional[Credentials]:
        return self._credentials


class EnvProvider(object):
    """`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`."""

    def __init__(self, environ: Optional[Mapping[str, str]] = None):
        self._environ = os.environ if environ is None else environ

    def load(self) -> Optional[Credentials]:
        access = self._environ.get("AWS_ACCESS_KEY_ID")
        secret = self._environ.get("AWS_SECRET_ACCESS_KEY")
        if not access or not secret:
            return None
        return Credentials(access, secret, self._environ.get("AWS_SESSION_TOKEN"))


def _read_ini(path: str) -> Dict[str, Dict[str, str]]:
    """Read an INI file into {section: {key: value}}. A file that cannot be read or
    parsed counts as empty; that is normal on a machine without AWS configuration."""
    parser = configparser.RawConfigParser(strict=False)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            parser.read_file(handle)
    except (OSError, UnicodeError, configparser.Error) as err:
        log.debug("AWS file %s not used: %s", path, type(err).__name__)
        return {}
    return {name: dict(parser.items(name)) for name in parser.sections()}


class SharedFiles(object):
    """The shared credentials file and config file (`~/.aws/credentials`, `~/.aws/config`).

    Honours `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE` and `AWS_PROFILE`.
    """

    def __init__(self, environ: Optional[Mapping[str, str]] = None,
                 profile: Optional[str] = None, home: Optional[str] = None):
        environ = os.environ if environ is None else environ
        home = home or environ.get("HOME") or os.path.expanduser("~")
        self.profile = profile or environ.get("AWS_PROFILE") or "default"
        self.credentials_path = (environ.get("AWS_SHARED_CREDENTIALS_FILE")
                                 or os.path.join(home, ".aws", "credentials"))
        self.config_path = (environ.get("AWS_CONFIG_FILE")
                            or os.path.join(home, ".aws", "config"))

    def section(self, profile: Optional[str] = None) -> Dict[str, str]:
        """The settings of one profile, the credentials file winning over the config file."""
        profile = profile or self.profile
        config = _read_ini(self.config_path)
        merged = dict(config.get(profile if profile == "default" else "profile " + profile)
                      or config.get(profile) or {})
        merged.update(_read_ini(self.credentials_path).get(profile) or {})
        return merged

    def region(self) -> Optional[str]:
        """The region the profile names, if any."""
        return self.section().get("region") or None


class SharedFileProvider(object):
    """Keys from a profile, or a role the profile says to assume.

    Understands `aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`, and
    `role_arn` with either `source_profile` (plus `external_id`, `role_session_name`) or
    `web_identity_token_file`. `credential_process`, `credential_source` and SSO profiles
    are not supported.
    """

    def __init__(self, files: Optional[SharedFiles] = None, region: Optional[str] = None,
                 transport: Optional[Transport] = None, clock: Clock = time.time):
        self._files = files or SharedFiles()
        self._region = region
        self._transport = transport
        self._clock = clock

    def load(self) -> Optional[Credentials]:
        return self._load(self._files.profile, [])

    def _load(self, profile: str, seen: List[str]) -> Optional[Credentials]:
        if profile in seen:
            raise CredentialsError("AWS profiles refer to each other in a loop: %s"
                                   % " -> ".join(seen + [profile]))
        section = self._files.section(profile)
        role = section.get("role_arn")
        region = self._region or section.get("region") or "us-east-1"
        if role and section.get("web_identity_token_file"):
            return WebIdentityProvider(
                role, section["web_identity_token_file"], section.get("role_session_name"),
                region, self._transport, self._clock).load()
        if role and section.get("source_profile"):
            base = self._load(section["source_profile"], seen + [profile])
            if base is None:
                raise CredentialsError("AWS profile %r has no usable source profile %r"
                                       % (profile, section["source_profile"]))
            return AssumeRoleProvider(
                StaticHolder(base), role, section.get("external_id"),
                section.get("role_session_name"), region=region,
                transport=self._transport, clock=self._clock).load()
        access = section.get("aws_access_key_id")
        secret = section.get("aws_secret_access_key")
        if not access or not secret:
            return None
        return Credentials(access, secret, section.get("aws_session_token"))


class StaticHolder(object):
    """Wraps finished credentials so they can stand where a provider is expected."""

    def __init__(self, credentials: Credentials):
        self._credentials = credentials

    def load(self) -> Optional[Credentials]:
        return self._credentials

    def get(self) -> Credentials:
        return self._credentials


def _from_json(body: bytes, source: str) -> Credentials:
    """Credentials from the JSON that the metadata services return."""
    try:
        data = json.loads(body.decode("utf-8"))
        return Credentials(data["AccessKeyId"], data["SecretAccessKey"], data.get("Token"),
                           parse_time(data.get("Expiration")))
    except (ValueError, KeyError, TypeError, AttributeError):
        # The body may hold secrets, so it is not quoted.
        raise CredentialsError("%s returned a reply that is not credentials" % (source,))


class ContainerProvider(object):
    """ECS and EKS Pod Identity: `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` or `..._FULL_URI`."""

    def __init__(self, environ: Optional[Mapping[str, str]] = None,
                 transport: Optional[Transport] = None):
        self._environ = os.environ if environ is None else environ
        self._transport = transport or direct_transport

    def load(self) -> Optional[Credentials]:
        relative = self._environ.get("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")
        full = self._environ.get("AWS_CONTAINER_CREDENTIALS_FULL_URI")
        if relative:
            url = ECS_ENDPOINT + relative
        elif full:
            parts = urlsplit(full)
            if parts.scheme != "https" and not (
                    parts.scheme == "http" and (parts.hostname in _ECS_HOSTS
                                                or (parts.hostname or "").startswith("127."))):
                raise CredentialsError(
                    "AWS_CONTAINER_CREDENTIALS_FULL_URI must be https, or http to a "
                    "loopback or container metadata address")
            url = full
        else:
            return None
        headers = {}
        token = self._environ.get("AWS_CONTAINER_AUTHORIZATION_TOKEN")
        token_file = self._environ.get("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
        if token_file:
            try:
                with open(token_file, "r", encoding="utf-8") as handle:
                    token = handle.read().strip()
            except OSError as err:
                raise CredentialsError("cannot read the container authorization token "
                                       "file: %s" % (type(err).__name__,))
        if token:
            headers["Authorization"] = token
        try:
            response = self._transport(Request("GET", url, headers,
                                               timeout=METADATA_TIMEOUT))
            body = response.read(1 << 20)
        except TransportError as err:
            raise CredentialsError("container credentials endpoint failed: %s" % (err,))
        if response.status != 200:
            raise CredentialsError("container credentials endpoint returned HTTP %d"
                                   % (response.status,))
        return _from_json(body, "the container credentials endpoint")


class InstanceMetadataProvider(object):
    """The role attached to an EC2 instance, read through instance metadata version 2.

    Version 1 (no session token) is not used. Off EC2 the endpoint does not answer, and
    this provider then reports that it has nothing, after a short timeout.
    """

    def __init__(self, environ: Optional[Mapping[str, str]] = None,
                 transport: Optional[Transport] = None):
        self._environ = os.environ if environ is None else environ
        self._transport = transport or direct_transport
        self._endpoint = (self._environ.get("AWS_EC2_METADATA_SERVICE_ENDPOINT")
                          or IMDS_ENDPOINT).rstrip("/")

    def _call(self, method: str, path: str, headers: Dict[str, str]) -> Optional[bytes]:
        try:
            response = self._transport(Request(method, self._endpoint + path, headers,
                                               timeout=METADATA_TIMEOUT))
            body = response.read(1 << 20)
        except TransportError:
            return None
        return body if response.status == 200 else None

    def load(self) -> Optional[Credentials]:
        if (self._environ.get("AWS_EC2_METADATA_DISABLED") or "").lower() == "true":
            return None
        token = self._call("PUT", "/latest/api/token",
                           {"X-aws-ec2-metadata-token-ttl-seconds": "21600"})
        if not token:
            return None
        session = {"X-aws-ec2-metadata-token": token.decode("ascii", "replace").strip()}
        base = "/latest/meta-data/iam/security-credentials/"
        roles = self._call("GET", base, session)
        if not roles or not roles.strip():
            return None
        role = roles.decode("utf-8", "replace").split()[0]
        body = self._call("GET", base + role, session)
        if body is None:
            raise CredentialsError("instance metadata did not return credentials for "
                                   "the instance role")
        return _from_json(body, "instance metadata")


def _sts_call(action: str, params: Dict[str, str], region: str,
              transport: Optional[Transport], signer: Optional[Credentials],
              secrets: Sequence[Optional[str]], clock: Clock) -> Credentials:
    """POST one STS action and return the credentials in its reply."""
    form = {"Action": action, "Version": STS_VERSION}
    form.update(params)
    body = urlencode(sorted(form.items())).encode("ascii")
    url = "https://%s/" % (aws_host("sts", region),)
    headers = {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}
    if signer is not None:
        now = datetime.fromtimestamp(clock(), timezone.utc)
        headers = sign_headers("POST", url, headers, signer, region, "sts",
                               sha256_hex(body), now)
        secrets = list(secrets) + [signer.secret_key, signer.token]
    try:
        response = (transport or urllib_transport)(Request("POST", url, headers, body,
                                                           timeout=30.0))
        reply = response.read(1 << 20)
    except TransportError as err:
        raise CredentialsError("STS %s failed: %s" % (action, scrub(str(err), secrets)))
    try:
        root = parse_xml(reply)
    except XmlError:
        raise CredentialsError("STS %s returned HTTP %d with a reply that is not XML"
                               % (action, response.status))
    if response.status != 200:
        code = text(root, "Error/Code") or "HTTP %d" % (response.status,)
        message = text(root, "Error/Message") or ""
        raise CredentialsError(scrub("STS %s was refused: %s: %s" % (action, code, message),
                                     secrets))
    found = root.find("%sResult/Credentials" % (action,))
    try:
        return Credentials(text(found, "AccessKeyId") or "",
                           text(found, "SecretAccessKey") or "",
                           text(found, "SessionToken"),
                           parse_time(text(found, "Expiration")))
    except ValueError:
        raise CredentialsError("STS %s returned a reply without credentials" % (action,))


class WebIdentityProvider(object):
    """Exchange a web identity token file for role credentials (EKS service accounts).

    The token file is read again at every refresh, because the platform rotates it.
    """

    def __init__(self, role_arn: str, token_file: str, session_name: Optional[str] = None,
                 region: Optional[str] = None, transport: Optional[Transport] = None,
                 clock: Clock = time.time):
        self.role_arn = role_arn
        self.token_file = token_file
        self.session_name = session_name
        self.region = region or "us-east-1"
        self._transport = transport
        self._clock = clock

    @classmethod
    def from_environ(cls, environ: Mapping[str, str], region: Optional[str] = None,
                     transport: Optional[Transport] = None, clock: Clock = time.time
                     ) -> Optional["WebIdentityProvider"]:
        """A provider when `AWS_WEB_IDENTITY_TOKEN_FILE` and `AWS_ROLE_ARN` are set."""
        token_file = environ.get("AWS_WEB_IDENTITY_TOKEN_FILE")
        role = environ.get("AWS_ROLE_ARN")
        if not token_file or not role:
            return None
        return cls(role, token_file, environ.get("AWS_ROLE_SESSION_NAME"), region,
                   transport, clock)

    def load(self) -> Optional[Credentials]:
        try:
            with open(self.token_file, "r", encoding="utf-8") as handle:
                token = handle.read().strip()
        except OSError as err:
            raise CredentialsError("cannot read the web identity token file: %s"
                                   % (type(err).__name__,))
        params = {"RoleArn": self.role_arn, "WebIdentityToken": token,
                  "RoleSessionName": self.session_name or "trailgrep-%d" % int(self._clock())}
        return _sts_call("AssumeRoleWithWebIdentity", params, self.region, self._transport,
                         None, [token], self._clock)


class AssumeRoleProvider(object):
    """Assume an IAM role with STS, signing the call with credentials from `base`.

    base: anything with `get()` (a `RefreshingCredentials`) or `load()` (a provider).
    external_id: the shared secret a cross-account role's trust policy can require.
    duration: how long the role credentials last, in seconds (900 to 43200).
    """

    def __init__(self, base: Any, role_arn: str, external_id: Optional[str] = None,
                 session_name: Optional[str] = None, duration: int = 3600,
                 region: Optional[str] = None, transport: Optional[Transport] = None,
                 clock: Clock = time.time):
        self._base = base
        self.role_arn = role_arn
        self._external_id = external_id
        self.session_name = session_name
        self.duration = duration
        self.region = region or "us-east-1"
        self._transport = transport
        self._clock = clock

    def __repr__(self) -> str:
        return "AssumeRoleProvider(%r)" % (self.role_arn,)

    def load(self) -> Optional[Credentials]:
        signer = self._base.get() if hasattr(self._base, "get") else self._base.load()
        if signer is None:
            raise CredentialsError("no base credentials to assume %s with" % (self.role_arn,))
        params = {"RoleArn": self.role_arn, "DurationSeconds": str(int(self.duration)),
                  "RoleSessionName": self.session_name or "trailgrep-%d" % int(self._clock())}
        if self._external_id:
            params["ExternalId"] = self._external_id
        return _sts_call("AssumeRole", params, self.region, self._transport, signer,
                         [self._external_id], self._clock)


class ChainProvider(object):
    """Ask each provider in turn and use the first that has credentials."""

    def __init__(self, providers: Sequence[Any]):
        self.providers = [provider for provider in providers if provider is not None]

    def load(self) -> Optional[Credentials]:
        for provider in self.providers:
            found = provider.load()
            if found is not None:
                log.debug("AWS credentials come from %s", type(provider).__name__)
                return found
        return None


class RefreshingCredentials(object):
    """Hands out credentials from a provider and replaces them before they expire.

    refresh_window: reload once the credentials are within this many seconds of expiry.
    A failed reload is tolerated while the old credentials still work; it is tried again
    after `RETRY_INTERVAL`. Safe to share between threads.
    """

    def __init__(self, provider: Any, clock: Clock = time.time,
                 refresh_window: float = REFRESH_WINDOW):
        self._provider = provider
        self._clock = clock
        self._window = refresh_window
        self._lock = threading.Lock()
        self._current: Optional[Credentials] = None
        self._retry_at = 0.0

    def __repr__(self) -> str:
        return "RefreshingCredentials(%s)" % (type(self._provider).__name__,)

    def __getstate__(self) -> dict:
        raise TypeError("credentials cannot be pickled")

    def _fresh(self, now: float) -> bool:
        current = self._current
        return current is not None and (current.expiration is None
                                        or current.expiration - now > self._window)

    def get(self) -> Credentials:
        """Return usable credentials, reloading them first when they are about to expire."""
        with self._lock:
            now = self._clock()
            if self._fresh(now):
                return self._current  # type: ignore[return-value]
            current = self._current
            usable = current is not None and (current.expiration is None
                                              or current.expiration > now)
            if usable and now < self._retry_at:
                return current  # type: ignore[return-value]
            try:
                loaded = self._provider.load()
                if loaded is None:
                    raise CredentialsError(
                        "no AWS credentials found: set AWS_ACCESS_KEY_ID and "
                        "AWS_SECRET_ACCESS_KEY, configure a profile, or run with an "
                        "instance, task or service-account role")
            except CredentialsError as err:
                if usable:
                    log.warning("AWS credential refresh failed, keeping the current "
                                "credentials until they expire: %s", err)
                    self._retry_at = now + RETRY_INTERVAL
                    return current  # type: ignore[return-value]
                raise
            self._current = loaded
            self._retry_at = 0.0
            return loaded

    def invalidate(self) -> None:
        """Forget the current credentials, so the next `get()` reloads them."""
        with self._lock:
            self._current = None
            self._retry_at = 0.0


def resolve_region(region: Optional[str] = None,
                   environ: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """The region to use: the argument, `AWS_REGION`, `AWS_DEFAULT_REGION`, then the profile."""
    environ = os.environ if environ is None else environ
    return (region or environ.get("AWS_REGION") or environ.get("AWS_DEFAULT_REGION")
            or SharedFiles(environ).region())


def default_credentials(access_key: Optional[str] = None, secret_key: Optional[str] = None,
                        token: Optional[str] = None, role_arn: Optional[str] = None,
                        external_id: Optional[str] = None, profile: Optional[str] = None,
                        region: Optional[str] = None,
                        environ: Optional[Mapping[str, str]] = None,
                        transport: Optional[Transport] = None,
                        metadata_transport: Optional[Transport] = None,
                        clock: Clock = time.time) -> RefreshingCredentials:
    """Build the default credential chain. Nothing is contacted until `get()` is called.

    access_key, secret_key, token: explicit keys; when given, nothing else is tried.
    role_arn, external_id: assume this role with whatever the chain finds.
    transport: used for STS. metadata_transport: used for the container and instance
        metadata endpoints. Both default to the standard library; tests pass fakes.
    """
    environ = os.environ if environ is None else environ
    region = resolve_region(region, environ)
    if access_key and secret_key:
        chain: Any = StaticProvider(access_key, secret_key, token)
    else:
        files = SharedFiles(environ, profile)
        chain = ChainProvider([
            EnvProvider(environ),
            WebIdentityProvider.from_environ(environ, region, transport, clock),
            SharedFileProvider(files, region, transport, clock),
            ContainerProvider(environ, metadata_transport),
            InstanceMetadataProvider(environ, metadata_transport),
        ])
    base = RefreshingCredentials(chain, clock)
    if role_arn:
        return RefreshingCredentials(
            AssumeRoleProvider(base, role_arn, external_id, region=region,
                               transport=transport, clock=clock), clock)
    return base


def as_source(credentials: Any) -> Any:
    """Accept `Credentials` or anything with `get()`, and return something with `get()`."""
    if credentials is None:
        return default_credentials()
    if isinstance(credentials, Credentials):
        return StaticHolder(credentials)
    if hasattr(credentials, "get"):
        return credentials
    raise TypeError("credentials must be Credentials or have a get() method")


__all__ = [
    "AssumeRoleProvider", "ChainProvider", "ContainerProvider", "CredentialsError",
    "EnvProvider", "InstanceMetadataProvider", "RefreshingCredentials", "SharedFileProvider",
    "SharedFiles", "StaticHolder", "StaticProvider", "WebIdentityProvider", "as_source",
    "aws_host", "default_credentials", "parse_time", "resolve_region", "scrub",
]

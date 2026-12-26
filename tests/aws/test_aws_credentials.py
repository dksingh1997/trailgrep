"""The credential chain, against fake transports, a temporary home folder and a fake clock.

Nothing here reads the real `~/.aws` or opens a connection.
"""

import json
import logging
import os
from urllib.parse import parse_qs

import pytest

from trailgrep.aws.credentials import (
    AssumeRoleProvider,
    ChainProvider,
    ContainerProvider,
    CredentialsError,
    EnvProvider,
    InstanceMetadataProvider,
    RefreshingCredentials,
    SharedFileProvider,
    SharedFiles,
    StaticProvider,
    WebIdentityProvider,
    as_source,
    default_credentials,
    parse_time,
    resolve_region,
)
from trailgrep.aws.http import Response, TransportError
from trailgrep.aws.sigv4 import Credentials

T0 = 1798113600.0  # 2026-12-24T12:00:00Z
SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


class Clock(object):
    def __init__(self, now=T0):
        self.now = now

    def __call__(self):
        return self.now


class Recorder(object):
    """A fake transport: answers from a list of handlers and remembers every request."""

    def __init__(self, handler):
        self.handler = handler
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return self.handler(request)


def sts_reply(action, access="ASIAROLEEXAMPLE", secret="role-secret-key",
              token="role-session-token", expiration="2026-12-24T13:00:00Z"):
    return Response(200, {"content-type": "text/xml"}, (
        '<%sResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><%sResult>'
        "<Credentials><AccessKeyId>%s</AccessKeyId><SecretAccessKey>%s</SecretAccessKey>"
        "<SessionToken>%s</SessionToken><Expiration>%s</Expiration></Credentials>"
        "<AssumedRoleUser><Arn>arn:aws:sts::111122223333:assumed-role/trailgrep-read/s</Arn>"
        "<AssumedRoleId>AROAEXAMPLE:s</AssumedRoleId></AssumedRoleUser></%sResult>"
        "<ResponseMetadata><RequestId>c6104cbe-af31-11e0-8154-cbc7ccf896c7</RequestId>"
        "</ResponseMetadata></%sResponse>"
        % (action, action, access, secret, token, expiration, action, action)).encode())


def sts_error(code, message, status=403):
    return Response(status, {}, (
        '<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error>'
        "<Type>Sender</Type><Code>%s</Code><Message>%s</Message></Error>"
        "<RequestId>4c3b0f0e-example</RequestId></ErrorResponse>" % (code, message)).encode())


def home_with(tmp_path, credentials=None, config=None):
    aws = tmp_path / ".aws"
    aws.mkdir(exist_ok=True)
    if credentials is not None:
        (aws / "credentials").write_text(credentials)
    if config is not None:
        (aws / "config").write_text(config)
    return {"HOME": str(tmp_path)}


# -- simple providers --------------------------------------------------------------------


def test_static_and_environment_providers():
    assert StaticProvider("AKIAEXAMPLE", SECRET).load() == Credentials("AKIAEXAMPLE", SECRET)
    assert EnvProvider({}).load() is None
    assert EnvProvider({"AWS_ACCESS_KEY_ID": "AKIAEXAMPLE"}).load() is None
    found = EnvProvider({"AWS_ACCESS_KEY_ID": "AKIAEXAMPLE", "AWS_SECRET_ACCESS_KEY": SECRET,
                         "AWS_SESSION_TOKEN": "tok"}).load()
    assert (found.access_key, found.secret_key, found.token) == ("AKIAEXAMPLE", SECRET, "tok")


def test_parse_time_accepts_the_shapes_aws_returns():
    assert parse_time("2026-12-24T12:00:00Z") == T0
    assert parse_time("2026-12-24T12:00:00.123456789Z") == T0
    assert parse_time("2026-12-24T13:00:00+01:00") == T0
    assert parse_time("2026-12-24T12:00:00") == T0
    assert parse_time("not a time") is None and parse_time(None) is None


# -- shared files ------------------------------------------------------------------------


def test_shared_credentials_file_default_and_named_profiles(tmp_path):
    environ = home_with(tmp_path, credentials=(
        "[default]\naws_access_key_id = AKIADEFAULT\naws_secret_access_key = %s\n\n"
        "[audit]\naws_access_key_id=AKIAAUDIT\naws_secret_access_key=other-secret\n"
        "aws_session_token=audit-token\n" % SECRET),
        config="[default]\nregion = eu-west-1\n[profile audit]\nregion = ap-southeast-2\n")
    assert SharedFileProvider(SharedFiles(environ)).load() == Credentials("AKIADEFAULT", SECRET)
    audit = SharedFileProvider(SharedFiles(dict(environ, AWS_PROFILE="audit"))).load()
    assert audit == Credentials("AKIAAUDIT", "other-secret", "audit-token")
    assert SharedFileProvider(SharedFiles(environ, profile="missing")).load() is None
    assert resolve_region(None, environ) == "eu-west-1"
    assert resolve_region(None, dict(environ, AWS_PROFILE="audit")) == "ap-southeast-2"
    assert resolve_region(None, dict(environ, AWS_DEFAULT_REGION="us-west-2")) == "us-west-2"
    assert resolve_region(None, dict(environ, AWS_DEFAULT_REGION="us-west-2",
                                     AWS_REGION="us-east-2")) == "us-east-2"
    assert resolve_region("sa-east-1", environ) == "sa-east-1"


def test_keys_in_the_config_file_and_file_path_overrides(tmp_path):
    (tmp_path / "elsewhere.ini").write_text(
        "[profile ops]\naws_access_key_id = AKIAOPS\naws_secret_access_key = ops-secret\n")
    environ = {"HOME": str(tmp_path / "no-such-home"), "AWS_PROFILE": "ops",
               "AWS_CONFIG_FILE": str(tmp_path / "elsewhere.ini")}
    assert SharedFileProvider(SharedFiles(environ)).load() == Credentials("AKIAOPS", "ops-secret")


def test_unreadable_missing_and_malformed_files_are_quiet(tmp_path, caplog):
    caplog.set_level(logging.DEBUG, logger="trailgrep.aws")
    environ = {"HOME": str(tmp_path)}
    assert SharedFileProvider(SharedFiles(environ)).load() is None  # no ~/.aws at all
    aws = tmp_path / ".aws"
    aws.mkdir()
    (aws / "config").mkdir()  # a folder where a file should be: open() fails
    (aws / "credentials").write_text("this is not an ini file\nsecret-looking-text\n")
    assert SharedFileProvider(SharedFiles(environ)).load() is None
    assert resolve_region(None, environ) is None
    (aws / "credentials").write_text("[default]\naws_access_key_id = AKIADEFAULT\n"
                                     "aws_secret_access_key = %s\n" % SECRET)
    os.chmod(str(aws / "credentials"), 0)
    try:
        if os.geteuid() != 0:
            assert SharedFileProvider(SharedFiles(environ)).load() is None
    finally:
        os.chmod(str(aws / "credentials"), 0o600)
    assert all(record.levelno <= logging.DEBUG for record in caplog.records)
    assert "secret-looking-text" not in caplog.text and SECRET not in caplog.text


def test_profile_with_role_arn_and_source_profile_assumes_the_role(tmp_path):
    environ = home_with(
        tmp_path,
        credentials="[base]\naws_access_key_id=AKIABASE\naws_secret_access_key=%s\n" % SECRET,
        config=("[profile reader]\nrole_arn = arn:aws:iam::111122223333:role/trailgrep-read\n"
                "source_profile = base\nexternal_id = ext-7421\nregion = eu-central-1\n"))
    transport = Recorder(lambda request: sts_reply("AssumeRole"))
    provider = SharedFileProvider(SharedFiles(environ, profile="reader"), transport=transport,
                                  clock=Clock())
    assert provider.load().access_key == "ASIAROLEEXAMPLE"
    request = transport.requests[0]
    assert request.url == "https://sts.eu-central-1.amazonaws.com/"
    form = parse_qs(request.body.decode())
    assert form["ExternalId"] == ["ext-7421"]
    assert "Credential=AKIABASE/20261224/eu-central-1/sts/aws4_request" in (
        request.headers["Authorization"])


def test_profiles_that_refer_to_each_other_are_reported(tmp_path):
    environ = home_with(tmp_path, config=(
        "[profile a]\nrole_arn=arn:aws:iam::111122223333:role/a\nsource_profile=b\n"
        "[profile b]\nrole_arn=arn:aws:iam::111122223333:role/b\nsource_profile=a\n"))
    with pytest.raises(CredentialsError, match="loop"):
        SharedFileProvider(SharedFiles(environ, profile="a")).load()


# -- container and instance metadata -----------------------------------------------------


def metadata_json(expiration="2026-12-24T18:00:00Z"):
    return json.dumps({"Code": "Success", "Type": "AWS-HMAC", "AccessKeyId": "ASIAMETADATA",
                       "SecretAccessKey": "metadata-secret", "Token": "metadata-token",
                       "Expiration": expiration, "LastUpdated": "2026-12-24T11:58:00Z"}).encode()


def test_ecs_container_credentials_relative_uri():
    transport = Recorder(lambda request: Response(200, {}, metadata_json()))
    provider = ContainerProvider(
        {"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/9d3a-example"}, transport)
    found = provider.load()
    assert (found.access_key, found.token, found.expiration) == (
        "ASIAMETADATA", "metadata-token", T0 + 6 * 3600)
    assert transport.requests[0].url == "http://169.254.170.2/v2/credentials/9d3a-example"
    assert ContainerProvider({}, transport).load() is None


def test_container_full_uri_with_token_file_and_host_check(tmp_path):
    token_file = tmp_path / "token"
    token_file.write_text("pod-identity-token\n")
    transport = Recorder(lambda request: Response(200, {}, metadata_json()))
    environ = {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.23/v1/credentials",
               "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": str(token_file)}
    assert ContainerProvider(environ, transport).load().access_key == "ASIAMETADATA"
    assert transport.requests[0].headers["Authorization"] == "pod-identity-token"
    for bad in ("http://example.com/creds", "ftp://169.254.170.2/x"):
        with pytest.raises(CredentialsError, match="must be https"):
            ContainerProvider({"AWS_CONTAINER_CREDENTIALS_FULL_URI": bad}, transport).load()
    with pytest.raises(CredentialsError, match="HTTP 500"):
        ContainerProvider(environ, lambda request: Response(500, {}, b"boom")).load()
    with pytest.raises(CredentialsError) as caught:
        ContainerProvider(environ, lambda request: Response(
            200, {}, b'{"SecretAccessKey": "leaky-secret"}')).load()
    assert "leaky-secret" not in str(caught.value)


def imds(role="trailgrep-instance-role", token_status=200, creds_status=200):
    def handler(request):
        if request.url.startswith("http://169.254.170.2/"):  # the container endpoint
            return Response(200, {}, metadata_json())
        if request.url.endswith("/latest/api/token"):
            assert request.method == "PUT"
            assert request.headers["X-aws-ec2-metadata-token-ttl-seconds"] == "21600"
            return Response(token_status, {}, b"imds-session-token")
        assert request.headers["X-aws-ec2-metadata-token"] == "imds-session-token"
        if request.url.endswith("/security-credentials/"):
            return Response(200, {}, role.encode())
        assert request.url.endswith("/security-credentials/" + role)
        return Response(creds_status, {}, metadata_json())
    return Recorder(handler)


def test_instance_metadata_v2_token_then_role_then_credentials():
    transport = imds()
    found = InstanceMetadataProvider({}, transport).load()
    assert (found.access_key, found.secret_key) == ("ASIAMETADATA", "metadata-secret")
    assert [request.method for request in transport.requests] == ["PUT", "GET", "GET"]
    assert transport.requests[0].url == "http://169.254.169.254/latest/api/token"


def test_instance_metadata_absent_disabled_or_without_a_role():
    def unreachable(request):
        raise TransportError("PUT http://169.254.169.254/latest/api/token failed: timed out")

    assert InstanceMetadataProvider({}, unreachable).load() is None
    assert InstanceMetadataProvider({}, imds(token_status=403)).load() is None
    assert InstanceMetadataProvider({}, imds(role="")).load() is None
    disabled = imds()
    assert InstanceMetadataProvider({"AWS_EC2_METADATA_DISABLED": "TRUE"}, disabled).load() is None
    assert disabled.requests == []
    with pytest.raises(CredentialsError, match="instance role"):
        InstanceMetadataProvider({}, imds(creds_status=404)).load()


# -- STS ---------------------------------------------------------------------------------


def test_web_identity_token_file_is_exchanged_without_signing(tmp_path):
    token_file = tmp_path / "token"
    token_file.write_text("eyJhbGciOi.first-token\n")
    transport = Recorder(lambda request: sts_reply("AssumeRoleWithWebIdentity"))
    provider = WebIdentityProvider.from_environ(
        {"AWS_WEB_IDENTITY_TOKEN_FILE": str(token_file),
         "AWS_ROLE_ARN": "arn:aws:iam::111122223333:role/trailgrep-eks",
         "AWS_ROLE_SESSION_NAME": "trailgrep-pod"}, "us-west-2", transport, Clock())
    found = provider.load()
    assert (found.access_key, found.token, found.expiration) == (
        "ASIAROLEEXAMPLE", "role-session-token", T0 + 3600)
    request = transport.requests[0]
    assert request.method == "POST" and request.url == "https://sts.us-west-2.amazonaws.com/"
    assert "Authorization" not in request.headers
    form = parse_qs(request.body.decode())
    assert form == {"Action": ["AssumeRoleWithWebIdentity"], "Version": ["2011-06-15"],
                    "RoleArn": ["arn:aws:iam::111122223333:role/trailgrep-eks"],
                    "RoleSessionName": ["trailgrep-pod"],
                    "WebIdentityToken": ["eyJhbGciOi.first-token"]}
    token_file.write_text("eyJhbGciOi.rotated-token")  # the platform rotates the file
    provider.load()
    assert parse_qs(transport.requests[1].body.decode())["WebIdentityToken"] == [
        "eyJhbGciOi.rotated-token"]
    assert WebIdentityProvider.from_environ({"AWS_ROLE_ARN": "x"}) is None


def test_web_identity_errors_never_show_the_token(tmp_path):
    token_file = tmp_path / "token"
    token_file.write_text("super-secret-jwt")
    provider = WebIdentityProvider(
        "arn:aws:iam::111122223333:role/r", str(token_file), transport=lambda request: sts_error(
            "InvalidIdentityToken", "token super-secret-jwt is not valid"))
    with pytest.raises(CredentialsError) as caught:
        provider.load()
    assert "InvalidIdentityToken" in str(caught.value)
    assert "super-secret-jwt" not in str(caught.value)
    missing = WebIdentityProvider("arn:aws:iam::111122223333:role/r", str(tmp_path / "absent"))
    with pytest.raises(CredentialsError, match="cannot read the web identity token file"):
        missing.load()


def test_assume_role_with_external_id_is_signed_by_the_base_credentials():
    transport = Recorder(lambda request: sts_reply("AssumeRole"))
    base = RefreshingCredentials(StaticProvider("AKIABASE", SECRET, "base-token"), Clock())
    provider = AssumeRoleProvider(base, "arn:aws:iam::111122223333:role/trailgrep-read",
                                  external_id="ext-7421", session_name="trailgrep",
                                  region="us-east-2", transport=transport, clock=Clock())
    found = provider.load()
    assert (found.access_key, found.secret_key, found.token) == (
        "ASIAROLEEXAMPLE", "role-secret-key", "role-session-token")
    request = transport.requests[0]
    assert parse_qs(request.body.decode()) == {
        "Action": ["AssumeRole"], "Version": ["2011-06-15"], "DurationSeconds": ["3600"],
        "RoleArn": ["arn:aws:iam::111122223333:role/trailgrep-read"],
        "RoleSessionName": ["trailgrep"], "ExternalId": ["ext-7421"]}
    assert request.headers["X-Amz-Security-Token"] == "base-token"
    assert request.headers["X-Amz-Date"] == "20261224T120000Z"
    assert request.headers["Authorization"].startswith(
        "AWS4-HMAC-SHA256 Credential=AKIABASE/20261224/us-east-2/sts/aws4_request, "
        "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, Signature=")
    assert "ext-7421" not in repr(provider) and SECRET not in repr(base)


def test_assume_role_refusal_is_reported_without_secrets():
    def refuse(request):
        return sts_error("AccessDenied", "User is not authorized to perform sts:AssumeRole "
                         "with ext-7421 using %s" % SECRET)

    provider = AssumeRoleProvider(StaticProvider("AKIABASE", SECRET), "arn:aws:iam::1:role/r",
                                  external_id="ext-7421", transport=refuse, clock=Clock())
    with pytest.raises(CredentialsError) as caught:
        provider.load()
    message = str(caught.value)
    assert "AccessDenied" in message and "not authorized" in message
    assert SECRET not in message and "ext-7421" not in message

    def broken(request):
        raise TransportError("POST https://sts.us-east-1.amazonaws.com/ failed: timed out")

    provider = AssumeRoleProvider(StaticProvider("AKIABASE", SECRET), "arn:aws:iam::1:role/r",
                                  transport=broken, clock=Clock())
    with pytest.raises(CredentialsError, match="timed out"):
        provider.load()
    html = AssumeRoleProvider(StaticProvider("AKIABASE", SECRET), "arn:aws:iam::1:role/r",
                              transport=lambda r: Response(502, {}, b"<html>bad gateway"),
                              clock=Clock())
    with pytest.raises(CredentialsError, match="HTTP 502"):
        html.load()


# -- refresh and the chain ---------------------------------------------------------------


class Counting(object):
    """A provider that hands out numbered credentials lasting an hour."""

    def __init__(self, clock, lifetime=3600.0):
        self.clock = clock
        self.lifetime = lifetime
        self.calls = 0
        self.fail = False

    def load(self):
        self.calls += 1
        if self.fail:
            raise CredentialsError("the source is down")
        return Credentials("ASIA%d" % self.calls, "secret-%d" % self.calls, "token",
                           self.clock() + self.lifetime)


def test_credentials_are_reused_until_five_minutes_before_expiry():
    clock = Clock()
    provider = Counting(clock)
    credentials = RefreshingCredentials(provider, clock)
    assert provider.calls == 0  # nothing is fetched until first use
    assert credentials.get().access_key == "ASIA1"
    clock.now += 3299  # 5 minutes and 1 second of life left
    assert credentials.get().access_key == "ASIA1"
    assert provider.calls == 1
    clock.now += 2  # inside the refresh window
    assert credentials.get().access_key == "ASIA2"
    assert credentials.get().access_key == "ASIA2"
    assert provider.calls == 2
    credentials.invalidate()
    assert credentials.get().access_key == "ASIA3"


def test_long_lived_keys_are_loaded_once():
    clock = Clock()

    class Once(Counting):
        def load(self):
            self.calls += 1
            return Credentials("AKIAEXAMPLE", SECRET)

    provider = Once(clock)
    credentials = RefreshingCredentials(provider, clock)
    for _ in range(3):
        clock.now += 10 * 365 * 86400
        assert credentials.get().access_key == "AKIAEXAMPLE"
    assert provider.calls == 1


def test_a_failed_refresh_keeps_working_credentials_then_fails_once_they_expire(caplog):
    clock = Clock()
    provider = Counting(clock)
    credentials = RefreshingCredentials(provider, clock)
    credentials.get()
    clock.now += 3400  # 200 seconds left: refresh is due
    provider.fail = True
    assert credentials.get().access_key == "ASIA1"  # still valid, so still used
    assert provider.calls == 2
    assert credentials.get().access_key == "ASIA1"
    assert provider.calls == 2  # no retry storm: waits RETRY_INTERVAL
    clock.now += 16
    assert credentials.get().access_key == "ASIA1"
    assert provider.calls == 3
    assert "secret-1" not in caplog.text
    clock.now += 200  # now expired
    with pytest.raises(CredentialsError, match="the source is down"):
        credentials.get()
    provider.fail = False
    assert credentials.get().access_key == "ASIA5"


def test_no_credentials_anywhere_is_a_clear_error(tmp_path):
    def unreachable(request):
        raise TransportError("unreachable")

    credentials = default_credentials(environ={"HOME": str(tmp_path)},
                                      metadata_transport=unreachable)
    with pytest.raises(CredentialsError, match="no AWS credentials found"):
        credentials.get()


def test_chain_order_environment_then_web_identity_then_files_then_metadata(tmp_path):
    token_file = tmp_path / "token"
    token_file.write_text("jwt")
    environ = home_with(tmp_path, credentials=(
        "[default]\naws_access_key_id=AKIAFILE\naws_secret_access_key=file-secret\n"))
    sts = Recorder(lambda request: sts_reply("AssumeRoleWithWebIdentity", access="ASIAWEB"))
    metadata = imds()

    def chain(**extra):
        return default_credentials(environ=dict(environ, **extra), transport=sts,
                                   metadata_transport=metadata, clock=Clock()).get().access_key

    everything = {"AWS_ACCESS_KEY_ID": "AKIAENV", "AWS_SECRET_ACCESS_KEY": "env-secret",
                  "AWS_WEB_IDENTITY_TOKEN_FILE": str(token_file),
                  "AWS_ROLE_ARN": "arn:aws:iam::111122223333:role/r",
                  "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/creds"}
    assert chain(**everything) == "AKIAENV"
    del everything["AWS_ACCESS_KEY_ID"]
    assert chain(**everything) == "ASIAWEB"
    del everything["AWS_ROLE_ARN"]
    assert chain(**everything) == "AKIAFILE"
    assert metadata.requests == []  # never reached while an earlier source answers
    assert chain(AWS_PROFILE="absent", **everything) == "ASIAMETADATA"  # container
    assert metadata.requests[-1].url == "http://169.254.170.2/creds"
    assert chain(AWS_PROFILE="absent") == "ASIAMETADATA"  # instance metadata
    assert metadata.requests[-1].url.startswith("http://169.254.169.254/")
    explicit = default_credentials("AKIAEXPLICIT", "explicit-secret", environ=everything,
                                   metadata_transport=metadata)
    assert explicit.get().access_key == "AKIAEXPLICIT"


def test_assumed_role_on_top_of_the_chain_refreshes_itself_and_its_base(tmp_path):
    clock = Clock()
    calls = []

    def sts(request):
        calls.append(request.headers["Authorization"].split("Credential=")[1].split("/")[0])
        expires = clock.now + 3600
        from datetime import datetime, timezone
        stamp = datetime.fromtimestamp(expires, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return sts_reply("AssumeRole", access="ASIAROLE%d" % len(calls), expiration=stamp)

    metadata = Recorder(lambda request: (
        Response(200, {}, b"tok") if request.method == "PUT"
        else Response(200, {}, b"role") if request.url.endswith("/")
        else Response(200, {}, metadata_json("2026-12-24T12:30:00Z"))))
    credentials = default_credentials(
        role_arn="arn:aws:iam::111122223333:role/trailgrep-read", external_id="ext-7421",
        environ={"HOME": str(tmp_path), "AWS_REGION": "us-west-2"}, transport=sts,
        metadata_transport=metadata, clock=clock)
    assert credentials.get().access_key == "ASIAROLE1"
    assert credentials.get().access_key == "ASIAROLE1"
    assert calls == ["ASIAMETADATA"] and len(metadata.requests) == 3
    clock.now += 3400  # role credentials are due; the instance credentials expired too
    assert credentials.get().access_key == "ASIAROLE2"
    assert len(calls) == 2 and len(metadata.requests) == 6
    assert "ext-7421" not in repr(credentials)


def test_as_source_accepts_credentials_or_anything_with_get():
    plain = Credentials("AKIAEXAMPLE", SECRET)
    assert as_source(plain).get() is plain
    refreshing = RefreshingCredentials(StaticProvider("AKIAEXAMPLE", SECRET))
    assert as_source(refreshing) is refreshing
    with pytest.raises(TypeError):
        as_source("AKIAEXAMPLE")
    assert ChainProvider([None, EnvProvider({})]).load() is None

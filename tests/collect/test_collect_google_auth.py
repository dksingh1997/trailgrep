"""Google service-account tokens: the key is read, the request is signed with RS256, the
token is cached, and every refusal of the token endpoint is said in words. The key is
generated in `collect_rsa_keys.py`; nothing here talks to Google."""

import base64
import hashlib
import json
from urllib.parse import parse_qs

import pytest

from collect_rsa_keys import private_key_pem, rsa_numbers, service_account_key
from trailgrep.collect import AuthError, ConfigError
from trailgrep.collect.google_alerts import GoogleAlertCenterCollector
from trailgrep.collect.google_auth import (GRANT_TYPE, ServiceAccountTokens, parse_private_key,
                                        read_key_file)
from trailgrep.collect.google_workspace import SCOPE, GoogleWorkspaceCollector

ADMIN = "security-reader@example.com"


def _decode(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _verify(assertion):
    """Check an RS256 signature with the public numbers of the test key; return the
    header and the claims."""
    modulus, exponent = rsa_numbers()[:2]
    head, claims, signature = assertion.split(".")
    size = (modulus.bit_length() + 7) // 8
    opened = pow(int.from_bytes(_decode(signature), "big"), exponent, modulus).to_bytes(size, "big")
    digest = hashlib.sha256(("%s.%s" % (head, claims)).encode("ascii")).digest()
    assert opened.startswith(b"\x00\x01\xff\xff") and opened.endswith(
        bytes.fromhex("3031300d060960864801650304020105000420") + digest)
    assert set(opened[2:size - 52]) == {0xFF} and opened[size - 52] == 0
    return json.loads(_decode(head)), json.loads(_decode(claims))


def config(**more):
    values = {"service_account_json": json.dumps(service_account_key()), "admin_email": ADMIN,
              "applications": "login"}
    values.update(more)
    return values


def test_the_key_is_read_from_both_pem_forms():
    numbers = rsa_numbers()
    for pkcs1 in (False, True):
        key = parse_private_key(private_key_pem(pkcs1=pkcs1))
        assert (key.n, key.e, key.d) == numbers[:3] and key.size == 128


def test_the_assertion_is_signed_and_names_the_scope_and_the_admin(clock):
    tokens = ServiceAccountTokens(service_account_key(), [SCOPE], subject=ADMIN, clock=clock)
    header, claims = _verify(tokens.assertion())
    assert header == {"alg": "RS256", "typ": "JWT",
                      "kid": "0123456789abcdef0123456789abcdef01234567"}
    assert claims == {"iss": "trailgrep-reader@example-project.iam.gserviceaccount.com",
                      "scope": SCOPE, "aud": "https://oauth2.googleapis.com/token",
                      "iat": int(clock.now), "exp": int(clock.now) + 3600, "sub": ADMIN}


def test_workspace_collector_signs_in_with_the_key_and_caches_the_token(build, transport, clock):
    transport.add(200, {"access_token": "ya29.example-token", "expires_in": 3599})
    transport.add(200, {"items": []})
    collector = build(GoogleWorkspaceCollector, config())
    collector.poll(None)
    asked = transport.requests[0]
    assert (asked.method, asked.url) == ("POST", "https://oauth2.googleapis.com/token")
    form = parse_qs(asked.body.decode("ascii"))
    assert form["grant_type"] == [GRANT_TYPE]
    assert _verify(form["assertion"][0])[1]["sub"] == ADMIN
    assert transport.requests[1].headers["Authorization"] == "Bearer ya29.example-token"
    # The next poll reuses the token until two minutes before it expires.
    transport.add(200, {"items": []})
    collector.poll(None)
    assert len(transport.requests) == 3
    clock.now += 3599 - 60
    transport.add(200, {"access_token": "ya29.second", "expires_in": 3599})
    transport.add(200, {"items": []})
    collector.poll(None)
    assert transport.requests[-1].headers["Authorization"] == "Bearer ya29.second"
    assert GoogleWorkspaceCollector.secret_fields() == ["service_account_json"]


def test_alert_center_collector_signs_in_with_its_own_scope(build, transport):
    transport.add(200, {"access_token": "ya29.alerts", "expires_in": 3599})
    transport.add(200, {"alerts": []})
    build(GoogleAlertCenterCollector, config()).poll(None)
    claims = _verify(parse_qs(transport.requests[0].body.decode("ascii"))["assertion"][0])[1]
    assert claims["scope"] == "https://www.googleapis.com/auth/apps.alerts"
    assert transport.requests[1].headers["Authorization"] == "Bearer ya29.alerts"


@pytest.mark.parametrize("answer, said", [
    ({"error": "invalid_grant", "error_description": "Invalid JWT: Token must be a "
      "short-lived token (60 minutes) and in a reasonable timeframe. Check your iat and exp "
      "values in the JWT claim."}, "clock skew"),
    ({"error": "invalid_grant", "error_description": "Invalid email or User ID"},
     "does not know the administrator security-reader@example.com"),
    ({"error": "unauthorized_client", "error_description": "Client is unauthorized to "
      "retrieve access tokens using this method, or client not authorized for any of the "
      "scopes requested."}, "domain-wide delegation is missing"),
    ({"error": "invalid_grant", "error_description": "Invalid JWT Signature."},
     "Create a new JSON key"),
], ids=["clock-skew", "unknown-admin", "no-delegation", "deleted-key"])
def test_each_refusal_of_the_token_endpoint_says_what_to_change(build, transport, answer, said):
    transport.add(400, answer)
    with pytest.raises(AuthError) as err:
        build(GoogleWorkspaceCollector, config()).poll(None)
    assert said in str(err.value)
    assert "PRIVATE KEY" not in str(err.value)


@pytest.mark.parametrize("change, said", [
    ({"service_account_json": None}, "missing config field(s): service_account_json"),
    ({"admin_email": None}, "missing config field(s): admin_email"),
    ({"admin_email": "not an address"}, "admin_email must be the email address"),
    ({"service_account_json": "ya29.token-pasted-by-mistake"}, "is not JSON"),
    ({"service_account_json": json.dumps({"installed": {"client_id": "x"}})},
     "an OAuth client file, not a service-account key"),
    ({"service_account_json": json.dumps(dict(service_account_key(), private_key="nope"))},
     "not a PEM private key"),
    ({"service_account_json": json.dumps(dict(
        service_account_key(),
        private_key="-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"))},
     "cut off or was changed"),
], ids=["no-key", "no-admin", "bad-admin", "not-json", "wrong-file", "no-pem", "cut-off"])
def test_a_bad_key_or_admin_is_refused_before_any_request(build, transport, change, said):
    with pytest.raises(ConfigError) as err:
        build(GoogleWorkspaceCollector, config(**change))
    assert said in str(err.value)
    assert transport.requests == []


def test_the_key_file_may_be_given_parsed():
    assert read_key_file(service_account_key())["client_email"].endswith(
        "@example-project.iam.gserviceaccount.com")

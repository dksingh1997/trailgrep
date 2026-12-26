"""ID token verification: valid tokens, forged tokens, expired tokens, bad keys.

Tokens are signed here with test-only RSA keys (see auth_testkeys.py). The product code
under test only verifies.
"""

import hashlib
import json

import auth_testkeys as keys
import pytest
from auth_testkey_data import KEY_D, KEY_E, KEY_N, OTHER_D, OTHER_E, OTHER_N
from auth_testlib import CLIENT_ID, CLIENT_SECRET, ISSUER, NOW, claims

from trailgrep.auth import jwt
from trailgrep.auth.errors import TokenError

JWKS = [keys.jwk(KEY_N, KEY_E)]
SECRET = CLIENT_SECRET.encode()
NONCE = "nonce-1"
SIZE = (KEY_N.bit_length() + 7) // 8


def good_claims(**changes):
    merged = {"nonce": NONCE}
    merged.update(changes)
    return claims(**merged)


def verify(token, **options):
    settings = {"issuer": ISSUER, "audience": CLIENT_ID, "nonce": NONCE, "now": NOW,
                "alg": "RS256", "jwks": JWKS}
    settings.update(options)
    return jwt.verify_id_token(token, **settings)


def rejected(token, reason, **options):
    with pytest.raises(TokenError) as caught:
        verify(token, **options)
    assert caught.value.reason == reason, caught.value.message
    assert caught.value.status == 401
    return caught.value


def sign_block(block, body):
    """Sign an arbitrary encoded-message block with the test key (to build bad tokens)."""
    signature = pow(int.from_bytes(block, "big"), KEY_D, KEY_N).to_bytes(SIZE, "big")
    return "%s.%s" % (body, keys.b64url(signature))


# --- valid tokens ------------------------------------------------------------------------------

def test_valid_rs256_token_returns_its_claims():
    token = keys.make_rs256(good_claims(), KEY_N, KEY_D)
    got = verify(token)
    assert got["sub"] == "idp-user-1" and got["email"] == "alice@example.com"


def test_test_signer_matches_the_textbook_check():
    token = keys.make_rs256(good_claims(), KEY_N, KEY_D)
    body, _, signature = token.rpartition(".")
    number = int.from_bytes(jwt.b64url_decode(signature), "big")
    recovered = pow(number, KEY_E, KEY_N).to_bytes(SIZE, "big")
    assert recovered == keys.encoded_message(body.encode(), SIZE)
    assert recovered.startswith(b"\x00\x01\xff\xff") and recovered.endswith(
        hashlib.sha256(body.encode()).digest())


def test_key_generated_inside_the_test_signs_and_verifies():
    n, e, d = keys.generate(2048)
    token = keys.make_rs256(good_claims(), n, d, kid="fresh")
    assert verify(token, jwks=[keys.jwk(n, e, kid="fresh")])["sub"] == "idp-user-1"
    rejected(token, "unknown_key")                                    # not in the usual JWKS
    rejected(token, "bad_signature", jwks=[keys.jwk(KEY_N, KEY_E, kid="fresh")])


def test_valid_hs256_token():
    token = keys.make_hs256(good_claims(), SECRET)
    assert verify(token, alg="HS256", secret=SECRET, jwks=None)["sub"] == "idp-user-1"


# --- forged signatures -----------------------------------------------------------------------

def test_token_signed_by_another_key_is_rejected():
    token = keys.make_rs256(good_claims(), OTHER_N, OTHER_D)   # same kid, wrong key
    rejected(token, "bad_signature")
    assert verify(token, jwks=[keys.jwk(OTHER_N, OTHER_E)])


def test_changed_payload_with_the_old_signature_is_rejected():
    token = keys.make_rs256(good_claims(), KEY_N, KEY_D)
    header, _, signature = token.split(".")
    forged_payload = keys.b64url(json.dumps(good_claims(sub="admin")).encode())
    rejected("%s.%s.%s" % (header, forged_payload, signature), "bad_signature")


def test_changed_header_with_the_old_signature_is_rejected():
    token = keys.make_rs256(good_claims(), KEY_N, KEY_D)
    _, payload, signature = token.split(".")
    header = keys.b64url(json.dumps({"alg": "RS256", "kid": "test-key-1", "x": 1}).encode())
    rejected("%s.%s.%s" % (header, payload, signature), "bad_signature")


@pytest.mark.parametrize("position", [0, 1, 100, SIZE - 1])
def test_any_flipped_signature_byte_is_rejected(position):
    token = keys.make_rs256(good_claims(), KEY_N, KEY_D)
    body, _, signature = token.rpartition(".")
    raw = bytearray(jwt.b64url_decode(signature))
    raw[position] ^= 0x01
    rejected("%s.%s" % (body, keys.b64url(bytes(raw))), "bad_signature")


@pytest.mark.parametrize("alg", ["none", "None", "NONE", "nOnE"])
def test_alg_none_is_rejected(alg):
    body = keys.segments({"alg": alg, "typ": "JWT"}, good_claims(sub="admin"))
    rejected(body + ".", "alg_none")
    rejected(body + ".AAAA", "alg_none")
    rejected(body + ".", "alg_none", alg="HS256", secret=SECRET)


@pytest.mark.parametrize("header", [{"typ": "JWT"}, {"alg": None}, {"alg": 5},
                                    {"alg": ["RS256"]}, {"alg": ""}])
def test_missing_or_malformed_alg_is_rejected(header):
    body = keys.segments(header, good_claims())
    with pytest.raises(TokenError) as caught:
        verify(body + "." + keys.b64url(b"x" * SIZE))
    assert caught.value.reason in ("alg_none", "alg_mismatch")


def test_empty_signature_is_rejected_even_with_a_real_alg():
    body = keys.segments({"alg": "RS256", "kid": "test-key-1"}, good_claims())
    rejected(body + ".", "alg_none")


@pytest.mark.parametrize("public_form", ["jwk_json", "modulus", "pem_like"])
def test_algorithm_confusion_hs256_signed_with_the_public_key_is_rejected(public_form):
    """An attacker knows the public key and uses it as an HMAC secret."""
    public = {"jwk_json": json.dumps(JWKS[0]).encode(),
              "modulus": KEY_N.to_bytes(SIZE, "big"),
              "pem_like": b"-----BEGIN PUBLIC KEY-----\n" + keys.int_b64url(KEY_N).encode()}
    token = keys.make_hs256(good_claims(sub="admin"), public[public_form],
                            header={"kid": "test-key-1"})
    rejected(token, "alg_mismatch")
    # Even if a caller passed the public key as the secret, an RS256 connection never
    # runs an HMAC check.
    rejected(token, "alg_mismatch", secret=public[public_form])


def test_rs256_token_on_an_hs256_connection_is_rejected():
    token = keys.make_rs256(good_claims(), KEY_N, KEY_D)
    rejected(token, "alg_mismatch", alg="HS256", secret=SECRET)


@pytest.mark.parametrize("alg", ["RS384", "RS512", "PS256", "ES256", "HS512", "rs256"])
def test_other_algorithms_are_rejected(alg):
    token = keys.make_rs256(good_claims(), KEY_N, KEY_D, header={"alg": alg})
    rejected(token, "alg_mismatch")
    rejected(token, "bad_alg", alg=alg)   # a connection cannot be configured for them either


def test_crit_header_is_rejected():
    token = keys.make_rs256(good_claims(), KEY_N, KEY_D, header={"crit": ["exp"]})
    rejected(token, "crit")


def test_embedded_key_in_the_header_is_ignored():
    """`jwk` and `jku` headers must not choose the verification key."""
    header = {"jwk": keys.jwk(OTHER_N, OTHER_E), "jku": "https://evil.example.com/keys"}
    token = keys.make_rs256(good_claims(sub="admin"), OTHER_N, OTHER_D, header=header)
    rejected(token, "bad_signature")


# --- RSA padding and encoding forgeries -----------------------------------------------------

def body_and_hash():
    body = keys.segments({"alg": "RS256", "kid": "test-key-1"}, good_claims(sub="admin"))
    return body, hashlib.sha256(body.encode()).digest()


def test_correctly_padded_block_verifies_through_the_low_level_helper():
    body, _ = body_and_hash()
    assert verify(sign_block(keys.encoded_message(body.encode(), SIZE), body))["sub"] == "admin"


@pytest.mark.parametrize("variant", [
    "short_padding_with_garbage", "block_type_2", "block_type_0", "ff_replaced",
    "no_null_parameters", "wrong_hash_oid", "missing_separator", "hash_only",
    "extra_leading_ff", "sha1_digest_info",
])
def test_badly_encoded_blocks_are_rejected_even_when_signed_by_the_real_key(variant):
    body, digest = body_and_hash()
    tail = keys.DIGEST_INFO + digest
    pad = SIZE - len(tail) - 3
    blocks = {
        "short_padding_with_garbage":
            b"\x00\x01" + b"\xff" * 8 + b"\x00" + tail + b"\x00" * (pad - 8),
        "block_type_2": b"\x00\x02" + b"\xff" * pad + b"\x00" + tail,
        "block_type_0": b"\x00\x00" + b"\xff" * pad + b"\x00" + tail,
        "ff_replaced": b"\x00\x01" + b"\xff" * (pad - 1) + b"\xfe" + b"\x00" + tail,
        "no_null_parameters":
            b"\x00\x01" + b"\xff" * (pad + 2) + b"\x00"
            + bytes.fromhex("302f300b06096086480165030402010420") + digest,
        "wrong_hash_oid":
            b"\x00\x01" + b"\xff" * pad + b"\x00"
            + bytes.fromhex("3031300d060960864801650304020205000420") + digest,
        "missing_separator": b"\x00\x01" + b"\xff" * (pad + 1) + tail,
        "hash_only": b"\x00\x01" + b"\xff" * (SIZE - 35) + b"\x00" + digest,
        "extra_leading_ff": b"\x00\xff" + b"\xff" * pad + b"\x00" + tail,
        "sha1_digest_info":
            b"\x00\x01" + b"\xff" * (SIZE - 38) + b"\x00"
            + bytes.fromhex("3021300906052b0e03021a05000414") + hashlib.sha1(body.encode()).digest(),
    }
    block = blocks[variant]
    assert len(block) == SIZE
    rejected(sign_block(block, body), "bad_signature")


def integer_cube_root_ceiling(number):
    low, high = 0, 1 << ((number.bit_length() + 2) // 3 + 1)
    while low < high:
        middle = (low + high) // 2
        if middle ** 3 < number:
            low = middle + 1
        else:
            high = middle
    return low


def test_cube_root_forgery_against_an_exponent_three_key_is_rejected():
    """The classic forgery against verifiers that parse the block instead of comparing
    it: with e=3, build a number whose cube starts with a valid-looking prefix."""
    body, digest = body_and_hash()
    prefix = b"\x00\x01\xff\x00" + keys.DIGEST_INFO + digest
    target = int.from_bytes(prefix + b"\x00" * (SIZE - len(prefix)), "big")
    forged = integer_cube_root_ceiling(target)
    cube = (forged ** 3).to_bytes(SIZE, "big")
    assert forged ** 3 < KEY_N and cube.startswith(prefix)   # a lenient parser would accept it
    weak_jwks = [keys.jwk(KEY_N, 3)]
    token = "%s.%s" % (body, keys.b64url(forged.to_bytes(SIZE, "big")))
    rejected(token, "bad_signature", jwks=weak_jwks)


def test_signature_of_the_wrong_length_or_range_is_rejected():
    token = keys.make_rs256(good_claims(), KEY_N, KEY_D)
    body, _, signature = token.rpartition(".")
    raw = jwt.b64url_decode(signature)
    number = int.from_bytes(raw, "big")
    for bad in (b"\x00" + raw, raw + b"\x00", raw[1:], raw[:-1], b"\x01", raw * 2):
        rejected("%s.%s" % (body, keys.b64url(bad)), "bad_signature")
    # signature + n is the same number modulo n; it must not be accepted as an alias.
    alias = number + KEY_N
    if alias.bit_length() <= SIZE * 8:
        rejected("%s.%s" % (body, keys.b64url(alias.to_bytes(SIZE, "big"))), "bad_signature")
    assert not jwt.verify_rs256(body.encode(), (KEY_N + 1).to_bytes(SIZE, "big"), KEY_N, KEY_E)
    assert not jwt.verify_rs256(body.encode(), b"\x00" * SIZE, KEY_N, KEY_E)
    assert not jwt.verify_rs256(body.encode(), b"\x00" * (SIZE - 1) + b"\x01", KEY_N, KEY_E)


# --- keys ---------------------------------------------------------------------------------------

def test_small_rsa_key_is_refused():
    n, e, d = keys.generate(1024)
    token = keys.make_rs256(good_claims(), n, d, kid="small")
    error = rejected(token, "bad_key", jwks=[keys.jwk(n, e, kid="small")])
    assert "1024" in error.message


@pytest.mark.parametrize("e", [1, 2, 65536, 2 ** 33 + 1])
def test_unusable_exponents_are_refused(e):
    token = keys.make_rs256(good_claims(), KEY_N, KEY_D)
    rejected(token, "bad_key", jwks=[keys.jwk(KEY_N, e)])


def test_exponent_one_would_otherwise_accept_a_trivial_forgery():
    body, _ = body_and_hash()
    trivial = "%s.%s" % (body, keys.b64url(keys.encoded_message(body.encode(), SIZE)))
    rejected(trivial, "bad_key", jwks=[keys.jwk(KEY_N, 1)])


@pytest.mark.parametrize("bad_jwk", [
    {"kty": "RSA", "n": "!!!", "e": "AQAB", "kid": "test-key-1"},
    {"kty": "RSA", "e": "AQAB", "kid": "test-key-1"},
    {"kty": "RSA", "n": keys.int_b64url(KEY_N + 1), "e": "AQAB", "kid": "test-key-1"},
])
def test_malformed_keys_are_refused(bad_jwk):
    rejected(keys.make_rs256(good_claims(), KEY_N, KEY_D), "bad_key", jwks=[bad_jwk])


def test_key_selection_by_kid():
    jwks = [keys.jwk(OTHER_N, OTHER_E, kid="old"), keys.jwk(KEY_N, KEY_E, kid="new")]
    assert verify(keys.make_rs256(good_claims(), KEY_N, KEY_D, kid="new"), jwks=jwks)
    assert verify(keys.make_rs256(good_claims(), OTHER_N, OTHER_D, kid="old"), jwks=jwks)
    rejected(keys.make_rs256(good_claims(), KEY_N, KEY_D, kid="old"), "bad_signature", jwks=jwks)
    rejected(keys.make_rs256(good_claims(), KEY_N, KEY_D, kid="gone"), "unknown_key", jwks=jwks)
    assert verify(keys.make_rs256(good_claims(), KEY_N, KEY_D, kid=None), jwks=jwks)  # tries all
    rejected(keys.make_rs256(good_claims(), KEY_N, KEY_D, header={"kid": 7}), "malformed",
             jwks=jwks)


@pytest.mark.parametrize("jwks", [
    [], None, [keys.jwk(KEY_N, KEY_E, use="enc")], [keys.jwk(KEY_N, KEY_E, alg="RS512")],
    [keys.jwk(KEY_N, KEY_E, key_ops=["encrypt"])], [{"kty": "EC", "kid": "test-key-1"}],
    [{"kty": "oct", "k": "c2VjcmV0", "kid": "test-key-1"}], ["not-a-key"],
])
def test_keys_not_meant_for_rs256_signatures_are_not_used(jwks):
    rejected(keys.make_rs256(good_claims(), KEY_N, KEY_D), "unknown_key", jwks=jwks)


# --- HS256 ---------------------------------------------------------------------------------------

def test_hs256_wrong_secret_short_secret_and_tampering():
    token = keys.make_hs256(good_claims(), SECRET)
    rejected(token, "bad_signature", alg="HS256", secret=b"x" * 40)
    rejected(keys.make_hs256(good_claims(), b"short"), "bad_key", alg="HS256", secret=b"short")
    rejected(token, "bad_key", alg="HS256", secret=None)
    rejected(token, "bad_key", alg="HS256", secret=b"")
    header, _, signature = token.split(".")
    payload = keys.b64url(json.dumps(good_claims(sub="admin")).encode())
    rejected("%s.%s.%s" % (header, payload, signature), "bad_signature", alg="HS256",
             secret=SECRET)
    rejected(token[:-4], "bad_signature", alg="HS256", secret=SECRET)   # truncated tag


# --- claims -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("changes, reason", [
    ({"exp": NOW - 61}, "expired"),
    ({"exp": NOW - 3600, "iat": NOW - 7200}, "expired"),
    ({"exp": None}, "missing_exp"),
    ({"exp": "tomorrow"}, "malformed"),
    ({"exp": True}, "malformed"),
    ({"iat": NOW + 600}, "bad_iat"),
    ({"iat": None}, "missing_iat"),
    ({"nbf": NOW + 600}, "not_yet_valid"),
    ({"iss": "https://evil.example.com"}, "bad_issuer"),
    ({"iss": ISSUER + "/"}, "bad_issuer"),
    ({"iss": ISSUER.upper()}, "bad_issuer"),
    ({"iss": None}, "bad_issuer"),
    ({"iss": [ISSUER]}, "bad_issuer"),
    ({"aud": "another-client"}, "bad_audience"),
    ({"aud": None}, "bad_audience"),
    ({"aud": []}, "bad_audience"),
    ({"aud": [CLIENT_ID, 5]}, "bad_audience"),
    ({"aud": CLIENT_ID + "x"}, "bad_audience"),
    ({"aud": [CLIENT_ID, "another-client"]}, "bad_audience"),              # no azp
    ({"aud": [CLIENT_ID, "another-client"], "azp": "another-client"}, "bad_audience"),
    ({"azp": "another-client"}, "bad_audience"),
    ({"nonce": "another-nonce"}, "bad_nonce"),
    ({"nonce": None}, "bad_nonce"),
    ({"nonce": 5}, "bad_nonce"),
    ({"sub": None}, "bad_subject"),
    ({"sub": ""}, "bad_subject"),
    ({"sub": 12345}, "bad_subject"),
    ({"sub": "x" * 256}, "bad_subject"),
])
def test_claims_that_do_not_fit_this_login_are_rejected(changes, reason):
    token = keys.make_rs256(good_claims(**changes), KEY_N, KEY_D)
    rejected(token, reason)


@pytest.mark.parametrize("changes", [
    {"exp": NOW - 30},                                   # inside the 60 second leeway
    {"iat": NOW + 30},
    {"nbf": NOW + 30},
    {"aud": [CLIENT_ID]},
    {"aud": [CLIENT_ID, "another-client"], "azp": CLIENT_ID},
    {"azp": CLIENT_ID},
    {"exp": NOW + 0.5},
])
def test_claims_inside_the_tolerances_are_accepted(changes):
    assert verify(keys.make_rs256(good_claims(**changes), KEY_N, KEY_D))


def test_leeway_can_be_set_to_zero():
    token = keys.make_rs256(good_claims(exp=NOW - 1), KEY_N, KEY_D)
    assert verify(token)
    rejected(token, "expired", leeway=0)
    rejected(keys.make_rs256(good_claims(exp=NOW), KEY_N, KEY_D), "expired", leeway=0)


def test_signature_is_checked_before_claims():
    """A forged token must not reveal, through the error, which claim was wrong."""
    token = keys.make_rs256(good_claims(exp=NOW - 9999), OTHER_N, OTHER_D)
    rejected(token, "bad_signature")


def test_at_hash_must_match_the_access_token_when_present():
    half = hashlib.sha256(b"at-123").digest()[:16]
    token = keys.make_rs256(good_claims(at_hash=keys.b64url(half)), KEY_N, KEY_D)
    assert verify(token, access_token="at-123")
    assert verify(token)                                    # no access token to compare
    rejected(token, "bad_at_hash", access_token="another-token")
    rejected(keys.make_rs256(good_claims(at_hash=7), KEY_N, KEY_D), "bad_at_hash",
             access_token="at-123")


# --- malformed tokens ------------------------------------------------------------------------------

@pytest.mark.parametrize("token", [
    None, 5, b"a.b.c", "", "a", "a.b", "a.b.c.d", "....", "a b.c.d", "é.b.c",
    "e30=.e30=.AAAA",                                              # padded base64
    "e30.e30.A",                                                   # impossible length
    keys.b64url(b"not json") + ".e30.AAAA",
    "e30." + keys.b64url(b"[1,2]") + ".AAAA",
    keys.b64url(b'"RS256"') + ".e30.AAAA",
    "e30." + keys.b64url(b"\xff\xfe") + ".AAAA",
    "e30.e30." + "A" * (jwt.MAX_TOKEN_CHARS + 1),
])
def test_malformed_tokens_are_rejected(token):
    rejected(token, "malformed")


def test_base64url_helpers_are_strict():
    assert jwt.b64url_decode(jwt.b64url_encode(b"\x00\xff\xfe hello")) == b"\x00\xff\xfe hello"
    for bad in ("a+b/", "ab==", "a", "a\n", " ab", 5, None):
        with pytest.raises(TokenError):
            jwt.b64url_decode(bad)

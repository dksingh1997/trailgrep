"""Signature Version 4 against the vectors AWS publishes.

Two sources:

- The Signature Version 4 test suite (credentials `AKIDEXAMPLE`, region `us-east-1`,
  service `service`, time 20150830T123600Z). The expected signatures are the ones in the
  suite's `header-signature.txt` / `.authz` files.
- The worked examples in the Amazon S3 API reference, "Authenticating Requests: Using the
  Authorization Header" and "Using Query Parameters" (bucket `examplebucket`,
  20130524T000000Z).
"""

import pickle
from datetime import datetime, timezone

import pytest

from trailgrep.aws.sigv4 import (
    UNSIGNED_PAYLOAD,
    Credentials,
    canonical_query,
    canonical_request,
    canonical_uri,
    host_header,
    presign_url,
    sha256_hex,
    sign_headers,
    signing_key,
    string_to_sign,
)

SUITE = Credentials("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
SUITE_TIME = datetime(2015, 8, 30, 12, 36, 0, tzinfo=timezone.utc)
HOST = "https://example.amazonaws.com"

S3_KEYS = Credentials("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
S3_TIME = datetime(2013, 5, 24, tzinfo=timezone.utc)
BUCKET = "https://examplebucket.s3.amazonaws.com"


def suite_signature(method, path, headers=None, body=b""):
    signed = sign_headers(method, HOST + path, headers or {}, SUITE, "us-east-1", "service",
                          sha256_hex(body), SUITE_TIME)
    return signed["Authorization"].rsplit("Signature=", 1)[1]


@pytest.mark.parametrize("name, method, path, headers, body, expected", [
    ("get-vanilla", "GET", "/", None, b"",
     "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"),
    ("post-vanilla", "POST", "/", None, b"",
     "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"),
    ("get-vanilla-query-order-key-case", "GET", "/?Param2=value2&Param1=value1", None, b"",
     "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"),
    ("get-vanilla-query-unreserved", "GET",
     "/?-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz="
     "-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", None, b"",
     "9c3e54bfcdf0b19771a7f523ee5669cdf59bc7cc0884027167c21bb143a40197"),
    ("get-utf8", "GET", "/\u1234", None, b"",
     "8318018e0b0f223aa2bbf98705b62bb787dc9c0e678f255a891fd03141be5d85"),
    ("get-space-normalized", "GET", "/example space/", None, b"",
     "652487583200325589f1fba4c7e578f72c47cb61beeca81406b39ddec1366741"),
    ("get-relative-normalized", "GET", "/example/..", None, b"",
     "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"),
    ("get-slash-pointless-dot-normalized", "GET", "/./example", None, b"",
     "ef75d96142cf21edca26f06005da7988e4f8dc83a165a80865db7089db637ec5"),
    ("get-header-value-trim", "GET", "/",
     {"My-Header1": " value1", "My-Header2": ' "a   b   c"'}, b"",
     "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736"),
    ("post-x-www-form-urlencoded", "POST", "/",
     {"Content-Type": "application/x-www-form-urlencoded"}, b"Param1=value1",
     "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"),
])
def test_sigv4_test_suite(name, method, path, headers, body, expected):
    assert suite_signature(method, path, headers, body) == expected, name


def test_suite_get_vanilla_intermediate_values():
    headers = {"Host": "example.amazonaws.com", "X-Amz-Date": "20150830T123600Z"}
    text, signed = canonical_request("GET", HOST + "/", headers, sha256_hex(b""))
    assert text == ("GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\n"
                    "host;x-amz-date\n"
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert signed == "host;x-amz-date"
    assert string_to_sign("20150830T123600Z", "20150830/us-east-1/service/aws4_request",
                          text) == (
        "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n"
        "bb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63")


def test_signing_key_matches_the_documented_derivation_example():
    # "Examples of how to derive a signing key for Signature Version 4", AWS General Reference.
    key = signing_key("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20120215", "us-east-1", "iam")
    assert key.hex() == "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"


def s3_signature(method, path, headers, body=b""):
    signed = sign_headers(method, BUCKET + path, headers, S3_KEYS, "us-east-1", "s3",
                          sha256_hex(body), S3_TIME, s3=True)
    return signed, signed["Authorization"].rsplit("Signature=", 1)[1]


def test_s3_example_get_object_with_range():
    signed, signature = s3_signature("GET", "/test.txt", {"Range": "bytes=0-9"})
    assert signature == "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    assert signed["Authorization"] == (
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
        "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=" + signature)
    assert signed["x-amz-content-sha256"] == sha256_hex(b"")
    assert signed["Host"] == "examplebucket.s3.amazonaws.com"


def test_s3_example_put_object_encodes_the_dollar_sign_once():
    headers = {"Date": "Fri, 24 May 2013 00:00:00 GMT",
               "x-amz-storage-class": "REDUCED_REDUNDANCY"}
    for path in ("/test$file.text", "/test%24file.text"):
        _, signature = s3_signature("PUT", path, headers, b"Welcome to Amazon S3.")
        assert signature == "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"


def test_s3_example_get_bucket_lifecycle_and_list_objects():
    assert s3_signature("GET", "/?lifecycle", {})[1] == (
        "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543")
    assert s3_signature("GET", "/?max-keys=2&prefix=J", {})[1] == (
        "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7")


def test_s3_example_presigned_url():
    url = presign_url("GET", BUCKET + "/test.txt", S3_KEYS, "us-east-1", "s3", 86400, S3_TIME,
                      s3=True)
    assert url == (
        "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256"
        "&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request"
        "&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host"
        "&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404")


def test_presigned_url_keeps_existing_query_and_adds_the_session_token():
    temporary = Credentials("ASIAEXAMPLE", "secret/with+chars", "token/with+chars==")
    url = presign_url("GET", "https://kafka.us-east-1.amazonaws.com/?Action=kafka-cluster%3AConnect",
                      temporary, "us-east-1", "kafka-cluster", 900, SUITE_TIME)
    assert url.startswith("https://kafka.us-east-1.amazonaws.com/?Action=kafka-cluster%3AConnect&")
    assert "X-Amz-Security-Token=token%2Fwith%2Bchars%3D%3D" in url
    assert "X-Amz-Expires=900" in url and "X-Amz-SignedHeaders=host" in url
    assert "secret" not in url
    # The signature changes with the signing time, so it really covers the date.
    later = presign_url("GET", "https://kafka.us-east-1.amazonaws.com/?Action=kafka-cluster%3AConnect",
                        temporary, "us-east-1", "kafka-cluster", 900,
                        datetime(2015, 8, 30, 12, 36, 1, tzinfo=timezone.utc))
    assert later.rsplit("=", 1)[1] != url.rsplit("=", 1)[1]


def test_temporary_credentials_add_and_sign_the_token_header():
    temporary = Credentials("ASIAEXAMPLE", "secret", "the-session-token")
    signed = sign_headers("GET", HOST + "/", {}, temporary, "us-east-1", "service",
                          now=SUITE_TIME)
    assert signed["X-Amz-Security-Token"] == "the-session-token"
    assert "SignedHeaders=host;x-amz-date;x-amz-security-token," in signed["Authorization"]


def test_unsigned_payload_and_headers_that_are_never_signed():
    signed = sign_headers("PUT", BUCKET + "/big", {"Content-Length": "5", "User-Agent": "x",
                                                   "Content-Type": "text/plain"},
                          S3_KEYS, "us-east-1", "s3", UNSIGNED_PAYLOAD, S3_TIME, s3=True)
    assert signed["x-amz-content-sha256"] == "UNSIGNED-PAYLOAD"
    assert "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date," in (
        signed["Authorization"])


def test_path_and_query_canonical_forms():
    # A path is signed as sent for S3, and encoded once more for every other service.
    assert canonical_uri("/a%20b/c%2Fd") == "/a%2520b/c%252Fd"
    assert canonical_uri("/a%20b/c+d/%E2%98%83", s3=True) == "/a%20b/c%2Bd/%E2%98%83"
    assert canonical_uri("/a/../b/./c//d/", s3=True) == "/a/../b/./c//d/"
    assert canonical_uri("/a/../b/./c//d/") == "/b/c/d/"
    assert canonical_uri("") == "/"
    assert canonical_query("b=2&a=1&a=0&c") == "a=0&a=1&b=2&c="
    assert canonical_query("k=a+b&k2=a%2Bb&k3=%7e*") == "k=a%20b&k2=a%2Bb&k3=~%2A"
    assert canonical_query("") == ""


def test_host_header_keeps_only_unusual_ports():
    assert host_header("https://minio.example.com:9000/bucket") == "minio.example.com:9000"
    assert host_header("https://example.com:443/") == "example.com"
    assert host_header("http://example.com:80/") == "example.com"
    assert host_header("http://[fd00:ec2::23]:8080/") == "[fd00:ec2::23]:8080"


def test_credentials_hide_their_secrets():
    credentials = Credentials("AKIAIOSFODNN7EXAMPLE", "very-secret-key", "very-secret-token")
    for shown in (repr(credentials), str(credentials), "%s" % (credentials,),
                  repr([credentials]), repr({"c": credentials})):
        assert "very-secret" not in shown
        assert "AKIAIOSFODNN7EXAMPLE" not in shown
    assert "AKIA..." in repr(credentials)
    with pytest.raises(TypeError):
        pickle.dumps(credentials)
    with pytest.raises(ValueError):
        Credentials("", "secret")

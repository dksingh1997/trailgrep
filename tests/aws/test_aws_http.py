"""The standard-library transport, driven through a fake urllib opener. No network."""

import io
import socket
import urllib.error

import pytest

from trailgrep.aws import http
from trailgrep.aws.http import Request, Response, TransportError
from trailgrep.aws.xmlutil import XmlError, parse_xml, text


class FakeReply(io.BytesIO):
    def __init__(self, status, headers, body):
        io.BytesIO.__init__(self, body)
        self.status, self.headers = status, headers


class FakeOpener(object):
    def __init__(self, outcome):
        self.outcome = outcome
        self.seen = None

    def open(self, request, timeout):
        self.seen = (request, timeout)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def test_request_is_passed_to_urllib_and_the_reply_is_streamed():
    opener = FakeOpener(FakeReply(206, {"Content-Range": "bytes 0-3/10", "ETag": '"abc"'}, b"0123"))
    response = http._send(opener, Request("GET", "https://example.com/k?x=1",
                                          {"Range": "bytes=0-3"}, timeout=7.5))
    outgoing, timeout = opener.seen
    assert (outgoing.get_method(), outgoing.full_url, timeout) == (
        "GET", "https://example.com/k?x=1", 7.5)
    assert outgoing.get_header("Range") == "bytes=0-3" and outgoing.data is None
    assert response.status == 206 and response.header("ETAG") == '"abc"'
    assert response.header("missing", "fallback") == "fallback"
    assert response.stream.read(2) == b"01" and response.stream.read() == b"23"
    response.close()
    response.close()


def test_stream_bodies_carry_their_length_and_bytes_bodies_are_sent_as_given():
    opener = FakeOpener(FakeReply(200, {}, b""))
    body = io.BytesIO(b"streamed")
    http._send(opener, Request("PUT", "https://example.com/k", {"Content-Type": "text/plain"},
                               body, content_length=8))
    outgoing = opener.seen[0]
    assert outgoing.data is body and outgoing.get_header("Content-length") == "8"
    http._send(opener, Request("POST", "https://example.com/", {}, b"abc"))
    assert opener.seen[0].data == b"abc"
    with pytest.raises(TransportError, match="content_length"):
        http._send(opener, Request("PUT", "https://example.com/k", {}, io.BytesIO(b"x")))


def test_error_statuses_come_back_as_responses():
    error = urllib.error.HTTPError("https://example.com/k", 404, "Not Found",
                                   {"x-amz-request-id": "REQ1"}, io.BytesIO(b"<Error/>"))
    response = http._send(FakeOpener(error), Request("GET", "https://example.com/k"))
    assert (response.status, response.header("x-amz-request-id")) == (404, "REQ1")
    assert response.read() == b"<Error/>" and response.read() == b"<Error/>"  # remembered


@pytest.mark.parametrize("failure", [
    urllib.error.URLError("Name or service not known"), socket.timeout("timed out"),
    ConnectionResetError("connection reset by peer"), TimeoutError("timed out")])
def test_no_reply_is_a_transport_error_without_the_query_string(failure):
    url = "https://example.com/k?X-Amz-Signature=secret-signature&sig=sas-secret"
    with pytest.raises(TransportError) as caught:
        http._send(FakeOpener(failure), Request("GET", url))
    assert "GET https://example.com/k failed" in str(caught.value)
    assert "secret" not in str(caught.value)


def test_requests_and_responses_do_not_show_headers_or_queries():
    request = Request("GET", "https://example.com/k?sig=sas-secret",
                      {"Authorization": "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/..."})
    assert repr(request) == "Request(GET https://example.com/k)"
    assert repr(Response(200, {"Set-Cookie": "secret"}, b"")) == "Response(200)"
    assert http.strip_query("https://example.com/a?b=c") == "https://example.com/a"


def test_response_read_is_bounded():
    response = Response(200, {}, stream=io.BytesIO(b"x" * 100))
    with pytest.raises(TransportError, match="larger than 10 bytes"):
        response.read(limit=10)


def test_redirects_are_refused_and_metadata_calls_bypass_proxies():
    assert http._NoRedirect().redirect_request(None, None, 301, "Moved", {}, "https://x") is None
    handlers = [type(h).__name__ for h in http._DIRECT_OPENER.handlers]
    assert "_NoRedirect" in handlers
    proxies = [h for h in http._DIRECT_OPENER.handlers if type(h).__name__ == "ProxyHandler"]
    assert all(not h.proxies for h in proxies)
    assert "_NoRedirect" in [type(h).__name__ for h in http._OPENER.handlers]


def test_xml_parser_accepts_plain_documents_and_strips_prefixes():
    root = parse_xml(b'<?xml version="1.0"?><a xmlns="urn:x" xmlns:s="urn:s"><s:b>1</s:b>'
                     b"<c>&amp;&lt;&#233;</c><d/></a>")
    assert root.tag == "a" and text(root, "b") == "1" and text(root, "c") == "&<\u00e9"
    assert text(root, "d") is None and text(root, "zzz", "default") == "default"
    assert text(None, "b") is None
    with pytest.raises(XmlError, match="larger than"):
        parse_xml(b"<a>" + b"x" * 100 + b"</a>", max_bytes=50)
    with pytest.raises(XmlError):
        parse_xml(b"")
    with pytest.raises(XmlError, match="declarations are not accepted"):
        parse_xml(b'<!DOCTYPE a SYSTEM "http://example.com/a.dtd"><a/>')

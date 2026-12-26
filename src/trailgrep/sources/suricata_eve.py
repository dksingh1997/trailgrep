"""Suricata EVE JSON events (`suricata:eve`).

Suricata writes every alert, flow and protocol transaction as one JSON object per line
to `eve.json`. `event_type` says what the record is, and an object of the same name
(`alert`, `dns`, `http`, `tls`, `flow`) holds the detail.
Format: https://docs.suricata.io/en/latest/output/eve/eve-json-format.html
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import (FAILURE, SUCCESS, as_dict, dig, dns_name, ecs, first, integer, ip, safe,
                      status_outcome, text, url_parts)


def _dns(event: Dict[str, Any]) -> Dict[str, Any]:
    dns = as_dict(event.get("dns"))
    # Version 3 records list the questions under `queries`; earlier ones are flat.
    question = as_dict(dig(dns, "queries", 0)) or as_dict(dig(dns, "query", 0)) or dns
    name = dns_name(question.get("rrname"))
    rcode = text(dns.get("rcode"))
    outcome = None
    if rcode:
        outcome = SUCCESS if rcode.upper() == "NOERROR" else FAILURE
    return {
        # Queries and answers share one action, as in the other DNS sources. The record's
        # own `dns.type` field tells them apart.
        "event.action": "dns.query",
        "event.outcome": outcome,
        "dns.question.name": name,
        "dns.question.type": text(question.get("rrtype")),
        "dns.response_code": rcode.upper() if rcode else None,
        "resource.name": name,
        "resource.type": "domain" if name else None,
        "error.code": rcode.upper() if outcome == FAILURE else None,
    }


def _http(event: Dict[str, Any]) -> Dict[str, Any]:
    http = as_dict(event.get("http"))
    status = integer(http.get("status"))
    outcome = status_outcome(status)
    method = text(http.get("http_method"))
    host = text(http.get("hostname"))
    return {
        "event.action": method,
        "event.outcome": outcome,
        "user_agent.original": text(http.get("http_user_agent")),
        "url.domain": host,
        "url.path": url_parts(http.get("url"))[1],
        "http.request.method": method,
        "http.response.status_code": status,
        "resource.name": host,
        "resource.type": "host" if host else None,
        "error.code": text(status) if outcome == FAILURE else None,
    }


def _alert(event: Dict[str, Any]) -> Dict[str, Any]:
    alert = as_dict(event.get("alert"))
    action = (text(alert.get("action")) or "").lower()
    fields = _http(event) if isinstance(event.get("http"), dict) else {}
    fields.update({
        "event.action": first(alert.get("signature"), alert.get("signature_id")),
        # `allowed` traffic went through; `blocked` traffic was dropped in IPS mode.
        "event.outcome": {"allowed": SUCCESS, "blocked": FAILURE}.get(action),
        "error.code": None,
    })
    return fields


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one EVE record to the `ecs` object."""
    kind = text(event.get("event_type"))
    if kind is None:
        return {}
    fields: Dict[str, Optional[Any]] = {"event.action": kind}
    if kind == "alert":
        fields = _alert(event)
    elif kind == "dns":
        fields = _dns(event)
    elif kind == "http":
        fields = _http(event)
    elif kind == "tls":
        name = text(dig(event, "tls", "sni"))
        fields.update({"url.domain": name, "resource.name": name,
                       "resource.type": "host" if name else None})
    protocol = text(event.get("proto"))
    fields.update({
        "event.provider": "suricata",
        "source.ip": ip(event.get("src_ip")),
        "source.port": integer(event.get("src_port")),
        "destination.ip": ip(event.get("dest_ip")),
        "destination.port": integer(event.get("dest_port")),
        "network.transport": protocol.lower() if protocol else None,
    })
    return ecs(fields)


SETUP = """\
1. In `suricata.yaml` enable the `eve-log` output with `filetype: regular` and list
   the event types you want under `types` (at least `alert`, `dns`, `http`, `tls` and
   `flow`). Suricata writes them to `/var/log/suricata/eve.json`, one JSON object per
   line.
2. Ship that file to S3 with the log forwarder you already run.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `suricata:eve` with the bucket and the prefix.
5. Flow and protocol records are far more numerous than alerts. If volume matters,
   start with `alert` only and add the other types once you know the daily size.
"""

# The alert, HTTP and flow records are examples from the Suricata page above, shortened
# (the long header lists are left out) and with the public addresses replaced. The DNS
# record uses the fields of the same page's DNS section.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "timestamp": "2017-04-07T22:24:37.251547+0100",
        "flow_id": 586497171462735,
        "pcap_cnt": 53381,
        "event_type": "alert",
        "src_ip": "192.168.2.14",
        "src_port": 50096,
        "dest_ip": "203.0.113.5",
        "dest_port": 80,
        "proto": "TCP",
        "metadata": {"flowbits": ["http.dottedquadhost"]},
        "tx_id": 4,
        "alert": {
            "action": "allowed", "gid": 1, "signature_id": 2018358, "rev": 10,
            "signature": "ET HUNTING GENERIC SUSPICIOUS POST to Dotted Quad with Fake Browser 1",
            "category": "Potentially Bad Traffic", "severity": 2,
        },
        "app_proto": "http",
    },
    {
        "timestamp": "2023-09-18T06:13:33.903924+0000",
        "flow_id": 1676750115612680,
        "pcap_cnt": 70,
        "event_type": "http",
        "src_ip": "192.168.100.237",
        "src_port": 49175,
        "dest_ip": "203.0.113.191",
        "dest_port": 35361,
        "proto": "TCP",
        "pkt_src": "wire/pcap",
        "ether": {"src_mac": "12:a9:86:6c:77:de", "dest_mac": "52:54:00:36:3e:ff"},
        "tx_id": 0,
        "http": {
            "hostname": "203.0.113.191", "http_port": 35361, "url": "/",
            "http_content_type": "text/xml", "http_method": "POST", "protocol": "HTTP/1.1",
            "status": 200, "length": 212,
        },
    },
    {
        "timestamp": "2023-09-18T06:13:21.216460+0000",
        "flow_id": 1676750115612680,
        "event_type": "flow",
        "src_ip": "192.168.100.237",
        "src_port": 49175,
        "dest_ip": "203.0.113.191",
        "dest_port": 35361,
        "proto": "TCP",
        "app_proto": "http",
        "flow": {
            "pkts_toserver": 3869, "pkts_toclient": 1523, "bytes_toserver": 3536402,
            "bytes_toclient": 94102, "start": "2023-09-18T06:13:33.324862+0000",
            "end": "2023-09-18T06:14:13.752399+0000", "age": 40, "state": "closed",
            "reason": "shutdown", "alerted": True,
        },
        "tcp": {"tcp_flags": "1e", "tcp_flags_ts": "1e", "tcp_flags_tc": "1a", "syn": True,
                "rst": True, "psh": True, "ack": True, "state": "closed"},
    },
    {
        "timestamp": "2026-12-20T11:35:10.118204+0000",
        "flow_id": 1418219531573611,
        "event_type": "dns",
        "src_ip": "10.0.1.25",
        "src_port": 53211,
        "dest_ip": "10.0.0.2",
        "dest_port": 53,
        "proto": "UDP",
        "dns": {
            "version": 2, "type": "answer", "id": 16000, "flags": "8183", "qr": True,
            "rd": True, "ra": True, "rrname": "x7f3k2q9.tunnel.example.com", "rrtype": "TXT",
            "rcode": "NXDOMAIN",
        },
    },
)

SOURCE = register(SourceType(
    id="suricata:eve",
    title="Suricata EVE",
    category="network",
    connection=("s3", "push"),
    default_format="jsonl",
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))

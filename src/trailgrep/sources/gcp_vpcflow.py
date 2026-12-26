"""Google Cloud VPC Flow Logs, exported by a Logging sink (`gcp:vpcflow`).

Each record is a Cloud Logging `LogEntry` whose `jsonPayload` describes a sample of one
connection as seen from one side (`reporter` is `SRC` or `DEST`): the five-tuple, byte
and packet counts, and details of the VM, VPC and location at each end.
Record format: https://cloud.google.com/vpc/docs/about-flow-logs-records
"""

from __future__ import annotations

import re
from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import (as_dict, country_code, dig, ecs, first, integer, ip, protocol_name, safe,
                      text)

_PROJECT = re.compile(r"^projects/([^/]+)/")


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one flow record to the `ecs` object."""
    payload = as_dict(event.get("jsonPayload")) or event
    connection = as_dict(payload.get("connection"))
    if not connection:
        return {}
    labels = as_dict(dig(event, "resource", "labels"))
    project = text(labels.get("project_id"))
    if project is None:
        match = _PROJECT.match(text(event.get("logName")) or "")
        project = match.group(1) if match else None
    # The reporting side is the VM whose subnet has flow logs turned on.
    side = "dest" if (text(payload.get("reporter")) or "").startswith("DEST") else "src"
    instance = as_dict(payload.get("%s_instance" % side))
    machine = text(instance.get("vm_name"))
    subnet = first(labels.get("subnetwork_name"),
                   dig(payload, "%s_vpc" % side, "subnetwork_name"))
    return ecs({
        # Only traffic that was let through is sampled; denied traffic is in the
        # firewall rules log, so there is no outcome to report.
        "event.action": "flow",
        "event.provider": "compute.googleapis.com",
        "source.ip": ip(connection.get("src_ip")),
        # Google names the country of a public address with three letters.
        "source.geo.country_iso_code": country_code(dig(payload, "src_location", "country")),
        "source.port": integer(connection.get("src_port")),
        "destination.ip": ip(connection.get("dest_ip")),
        "destination.port": integer(connection.get("dest_port")),
        "network.transport": protocol_name(connection.get("protocol")),
        "cloud.provider": "gcp",
        "cloud.account.id": first(project, instance.get("project_id")),
        "cloud.region": first(labels.get("location"), instance.get("region")),
        "resource.name": machine or subnet,
        "resource.type": "gce_instance" if machine else ("gce_subnetwork" if subnet else None),
    })


SETUP = """\
1. Turn on flow logs for each subnet you want covered: **VPC network > VPC networks >
   (subnet) > Edit > Flow logs: On**. Choose the aggregation interval and the sample
   rate there. A rate of 0.5 logs half of the flows.
2. In **Logging > Log router** create a sink with the inclusion filter
   `log_id("compute.googleapis.com/vpc_flows")`.
3. Choose where the sink writes. Either a Cloud Storage bucket, which Trailgrep reads
   directly, or a Pub/Sub topic with a push subscription that points at a Trailgrep push
   receiver.
4. Grant the sink's writer identity permission on the destination (Storage Object
   Creator on the bucket, or Pub/Sub Publisher on the topic).
5. In Trailgrep add a connection of type `gcp:vpcflow`. For the bucket, choose Google
   Cloud Storage and enter the bucket and an HMAC key of a service account that may
   read it (Storage Object Viewer). For Pub/Sub, choose HTTP push.
6. Flow logs are samples, and they hold allowed traffic only. Connections that a
   firewall rule denied are in the firewall rules log, which this source does not
   read.
"""

# Google's page lists the fields of a record but prints no complete one, so these
# samples are written from its field tables. Counters are strings, as Cloud Logging
# writes 64-bit integers.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "insertId": "1b2c3d4e5f6a7",
        "jsonPayload": {
            "connection": {"src_ip": "10.128.0.12", "src_port": 51022,
                           "dest_ip": "203.0.113.80", "dest_port": 443, "protocol": 6},
            "reporter": "SRC",
            "start_time": "2026-12-20T12:15:02.118204551Z",
            "end_time": "2026-12-20T12:15:02.911307442Z",
            "bytes_sent": "18422",
            "packets_sent": "31",
            "src_instance": {"project_id": "example-prod", "region": "us-central1",
                             "vm_name": "web-01", "zone": "us-central1-a"},
            "src_vpc": {"project_id": "example-prod", "subnetwork_name": "prod-subnet",
                        "vpc_name": "prod-vpc"},
            "dest_location": {"asn": 64496, "continent": "Europe", "country": "nld"},
        },
        "logName": "projects/example-prod/logs/compute.googleapis.com%2Fvpc_flows",
        "receiveTimestamp": "2026-12-20T12:15:11.330Z",
        "resource": {
            "type": "gce_subnetwork",
            "labels": {"location": "us-central1-a", "project_id": "example-prod",
                       "subnetwork_id": "4821903355577788991",
                       "subnetwork_name": "prod-subnet"},
        },
        "timestamp": "2026-12-20T12:15:11.330Z",
    },
    {
        "insertId": "1b2c3d4e5f6a8",
        "jsonPayload": {
            "connection": {"src_ip": "198.51.100.24", "src_port": 40112,
                           "dest_ip": "10.128.0.12", "dest_port": 22, "protocol": 6},
            "reporter": "DEST",
            "start_time": "2026-12-20T12:16:40.004118220Z",
            "end_time": "2026-12-20T12:16:44.730914007Z",
            "bytes_sent": "5120",
            "packets_sent": "44",
            "rtt_msec": "38",
            "dest_instance": {"project_id": "example-prod", "region": "us-central1",
                              "vm_name": "web-01", "zone": "us-central1-a"},
            "dest_vpc": {"project_id": "example-prod", "subnetwork_name": "prod-subnet",
                         "vpc_name": "prod-vpc"},
            "src_location": {"asn": 64511, "continent": "America", "country": "usa"},
        },
        "logName": "projects/example-prod/logs/compute.googleapis.com%2Fvpc_flows",
        "receiveTimestamp": "2026-12-20T12:16:51.902Z",
        "resource": {
            "type": "gce_subnetwork",
            "labels": {"location": "us-central1-a", "project_id": "example-prod",
                       "subnetwork_id": "4821903355577788991",
                       "subnetwork_name": "prod-subnet"},
        },
        "timestamp": "2026-12-20T12:16:51.902Z",
    },
    {
        "insertId": "1b2c3d4e5f6a9",
        "jsonPayload": {
            "connection": {"src_ip": "10.128.0.12", "src_port": 53211,
                           "dest_ip": "10.128.0.2", "dest_port": 53, "protocol": 17},
            "reporter": "SRC",
            "start_time": "2026-12-20T12:17:05.552019001Z",
            "end_time": "2026-12-20T12:17:05.552019001Z",
            "bytes_sent": "86",
            "packets_sent": "1",
            "src_instance": {"project_id": "example-prod", "region": "us-central1",
                             "vm_name": "web-01", "zone": "us-central1-a"},
            "src_vpc": {"project_id": "example-prod", "subnetwork_name": "prod-subnet",
                        "vpc_name": "prod-vpc"},
            "dest_vpc": {"project_id": "example-prod", "subnetwork_name": "prod-subnet",
                         "vpc_name": "prod-vpc"},
        },
        "logName": "projects/example-prod/logs/compute.googleapis.com%2Fvpc_flows",
        "receiveTimestamp": "2026-12-20T12:17:12.118Z",
        "resource": {
            "type": "gce_subnetwork",
            "labels": {"location": "us-central1-a", "project_id": "example-prod",
                       "subnetwork_id": "4821903355577788991",
                       "subnetwork_name": "prod-subnet"},
        },
        "timestamp": "2026-12-20T12:17:12.118Z",
    },
)

SOURCE = register(SourceType(
    id="gcp:vpcflow",
    title="Google Cloud VPC Flow Logs",
    category="network",
    connection=("s3", "push"),
    default_format="jsonl",
    key_regex=r"compute\.googleapis\.com/vpc_flows/\d{4}/\d{2}/\d{2}/[^/]+\.json$",
    timestamp_paths=("jsonPayload.start_time", "timestamp", "receiveTimestamp"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))

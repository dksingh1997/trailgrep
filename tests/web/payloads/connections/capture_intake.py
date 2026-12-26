"""Capture what the server answers for the other ways in, for the web page tests.

    /usr/bin/python3 tests/web/payloads/connections/capture_intake.py

Like capture.py beside it, with the intake service (scripted sockets, no threads) and
the fake of Cloud Storage and Azure Blob Storage that tests/connections uses. It calls
the route handlers and writes their JSON next to this file; nothing opens a socket.
It writes only the files it lists at the end and leaves those of capture.py alone:

    intake_*      GET /v1/intake/endpoints, /v1/intake/listeners and their refusals
    rejects*      GET and DELETE /v1/connections/{id}/rejects, and a connection with some
    cloud_*       a bucket connection of the types gcs and azure, from link to rotate

The page tests in tests/web/web_pages_connections_*.test.mjs load these files. Run it
again after the server changes.
"""

import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "tests", "connections"))
sys.path.insert(0, os.path.join(ROOT, "tests", "intake"))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = _load("trailgrep_capture_connections", os.path.join(HERE, "capture.py"))
CLOUD = _load("connections_cloud_fakes",
              os.path.join(ROOT, "tests", "connections", "connections_cloud_fakes.py"))
INTAKE = _load("intake_testlib", os.path.join(ROOT, "tests", "intake", "intake_testlib.py"))

from trailgrep.api.routes import intake as intake_routes  # noqa: E402
from trailgrep.intake.service import IntakeService  # noqa: E402

SYSLOG = {"source_type": "syslog:rfc5424", "method": "push", "name": "Firewall syslog"}
APP = {"source_type": "custom:json", "method": "push", "name": "App logs"}
GOOD = '{"timestamp": "2026-12-20T11:00:01Z", "user": "alice@example.com", "n": 1}'
BAD = '{"timestamp": "2026-12-20T11:00:02Z", "user": "carol@example.com", "n": 2'


def capture_intake(c):
    syslog = c.save("intake_create_push_syslog", c.call("POST", "/v1/connections", SYSLOG), 201)
    receiver = syslog["receiver"]["id"]
    c.save("intake_endpoints", c.call("GET", "/v1/intake/endpoints"), 200)
    c.save("intake_endpoints_receiver",
           c.call("GET", "/v1/intake/endpoints?receiver_id=%s" % receiver), 200)
    c.save("intake_listeners_empty", c.call("GET", "/v1/intake/listeners"), 200)

    listener = {"name": "Firewall syslog", "protocol": "udp", "port": 5514,
                "receiver_id": receiver, "allow": ["10.0.0.0/8"]}
    made = c.save("intake_listener_create", c.call("POST", "/v1/intake/listeners", listener), 201)
    c.save("error_listener_port_in_use", c.call("POST", "/v1/intake/listeners", dict(
        listener, name="Second listener")), 409)
    c.save("error_listener_name_taken", c.call("POST", "/v1/intake/listeners", dict(
        listener, port=5515)), 409)
    c.save("error_listener_port", c.call("POST", "/v1/intake/listeners", dict(
        listener, name="Bad port", port=70000)), 400)
    c.save("error_listener_allow", c.call("POST", "/v1/intake/listeners", dict(
        listener, name="Bad network", port=5516, allow=["ten dot zero"])), 400)
    c.save("error_listener_tls", c.call("POST", "/v1/intake/listeners", dict(
        listener, name="No certificate", port=6514, protocol="tls")), 400)
    c.save("error_listener_receiver", c.call("POST", "/v1/intake/listeners", dict(
        listener, name="No receiver", port=5517, receiver_id="rcv_missing")))

    # A port the machine refuses is said when it is asked for ...
    c.intake_layer.fail[("tcp", 6010)] = OSError(13, "Permission denied")
    second = {"name": "Switches", "protocol": "tcp", "port": 6010, "receiver_id": receiver}
    c.save("error_listener_cannot_listen", c.call("POST", "/v1/intake/listeners", second), 400)
    # ... and one that is refused only when the listener starts shows as failed, with why.
    del c.intake_layer.fail[("tcp", 6010)]
    c.save("intake_listener_second", c.call("POST", "/v1/intake/listeners", second), 201)
    c.intake_layer.fail[("tcp", 6010)] = OSError(13, "Permission denied")
    c.intake.start()
    c.intake.tick(c.clock.now)
    c.save("intake_listeners", c.call("GET", "/v1/intake/listeners"), 200)
    c.save("intake_endpoints_listener", c.call(
        "GET", "/v1/intake/endpoints?receiver_id=%s&listener_id=%s" % (receiver, made["id"])), 200)
    c.save("intake_listener_disabled", c.call("PUT", "/v1/intake/listeners/%s" % made["id"], dict(
        listener, enabled=False)), 200)
    c.save("intake_connection_syslog", c.call("GET", "/v1/connections/%s" % syslog["id"]), 200)


def capture_rejects(c):
    push = c.call("POST", "/v1/connections", APP).json_body()
    url = "/v1/collect/http/%s" % push["receiver"]["id"]
    headers = {"Authorization": "Bearer %s" % push["receiver"]["token"]}
    for body in ("\n".join([GOOD, BAD, "[1, 2]"]), "\n".join([BAD, GOOD]), "not json at all"):
        reply = BASE.call(c.app, c.router, "POST", url, None, body=body.encode("utf-8"),
                          headers=headers)
        if reply.status >= 500:
            raise SystemExit("push: %s %s" % (reply.status, reply.json_body()))
    c.clock.advance(60)
    c.svc.tick(c.clock.now)
    base = "/v1/connections/%s" % push["id"]
    c.save("rejects_connection", c.call("GET", base), 200)
    c.save("rejects", c.call("GET", base + "/rejects"), 200)
    c.save("rejects_page", c.call("GET", base + "/rejects?limit=2"), 200)
    c.save("rejects_reason", c.call("GET", base + "/rejects?reason=not_an_object"), 200)
    c.save("error_rejects_reason", c.call("GET", base + "/rejects?reason=no_such_reason"), 400)
    c.save("rejects_connections", c.call("GET", "/v1/connections"), 200)
    c.save("rejects_preview", c.call("POST", "/v1/connections/preview", {
        "source_type": "custom:json", "method": "push", "samples": [GOOD, BAD, "[1, 2]"]}), 200)
    c.save("rejects_first_event", c.call("POST", "/v1/connections/preview", {
        "connection_id": push["id"], "limit": 1}))
    c.save("error_rejects_clear_name", c.call("DELETE", base + "/rejects"), 400)
    c.save("error_rejects_clear_wrong_name", c.call("DELETE", base + "/rejects",
                                                    {"name": "Another one"}), 400)
    c.save("rejects_clear", c.call("DELETE", base + "/rejects", {"name": "App logs"}), 200)
    c.save("rejects_none", c.call("GET", base + "/rejects"), 200)


def capture_cloud(c):
    fake = CLOUD.FakeCloud()
    fake.put("gcs", "example-org-audit-logs", CLOUD.AUDIT_KEY, CLOUD.lines("gcp:audit"))
    fake.put("azure", "insights-activity-logs", CLOUD.ACTIVITY_KEY, CLOUD.lines("azure:activity"))
    c.svc.clients.aws_transport = fake

    c.save("cloud_sources", c.call("GET", "/v1/sources"), 200)
    link = "/v1/storage-accounts/link"
    c.save("cloud_link_gcs_blank", c.call("POST", link, {"type": "gcs"}), 200)
    c.save("cloud_link_gcs", c.call("POST", link, {
        "type": "gcs", "bucket": "example-org-audit-logs", "prefix": "cloudaudit.googleapis.com/",
        "project": "example-project"}), 200)
    c.save("cloud_link_azure", c.call("POST", link, {
        "type": "azure", "account": CLOUD.AZURE_ACCOUNT, "container": "insights-activity-logs",
        "resource_group": "logs-rg"}), 200)
    c.save("error_cloud_link_bucket", c.call("POST", link, {
        "type": "gcs", "bucket": "gs://example-org-audit-logs"}))
    c.save("error_cloud_link_account", c.call("POST", link, {
        "type": "azure", "account": "Not A Name", "container": "insights-activity-logs"}))

    gcs = CLOUD.gcs_draft()
    azure = CLOUD.azure_draft()
    c.save("cloud_test_gcs_pass", c.call("POST", "/v1/connections/test", gcs), 200)
    c.save("cloud_test_gcs_fail", c.call("POST", "/v1/connections/test", dict(
        gcs, storage_account=CLOUD.gcs_account(secret_access_key="wrongSecretWrongSecret=="))), 200)
    c.save("error_cloud_test_gcs_key", c.call("POST", "/v1/connections/test", dict(
        gcs, storage_account={"type": "gcs", "bucket": "example-org-audit-logs"})))
    c.save("cloud_test_azure_pass", c.call("POST", "/v1/connections/test", azure), 200)
    c.save("error_cloud_test_azure_both", c.call("POST", "/v1/connections/test", dict(
        azure, storage_account=CLOUD.azure_account(account_key=CLOUD.AZURE_KEY))))
    c.save("error_cloud_test_azure_none", c.call("POST", "/v1/connections/test", dict(
        azure, storage_account={"type": "azure", "account": CLOUD.AZURE_ACCOUNT,
                                "container": "insights-activity-logs"})))
    c.save("cloud_discover_gcs", c.call("POST", "/v1/connections/discover", {
        "storage_account": gcs["storage_account"], "source_type": "gcp:audit"}), 200)
    c.save("cloud_preview_gcs", c.call("POST", "/v1/connections/preview", dict(gcs, limit=2)), 200)

    made = c.call("POST", "/v1/connections", dict(gcs, name="Cloud audit logs"))
    if made.status == 201:
        created = c.save("cloud_create_gcs", made)
        c.save("cloud_connection_gcs", c.call("GET", "/v1/connections/%s" % created["id"]), 200)
    else:
        c.save("error_cloud_create_gcs", made)
    made = c.call("POST", "/v1/connections", dict(azure, name="Azure activity"))
    if made.status == 201:
        created = c.save("cloud_create_azure", made)
        base = "/v1/connections/%s" % created["id"]
        c.save("cloud_connection_azure", c.call("GET", base), 200)
        c.save("error_cloud_rotate_azure_empty", c.call("POST", base + "/rotate", {}))
        c.save("cloud_rotate_azure", c.call("POST", base + "/rotate", {
            "account_key": CLOUD.AZURE_KEY}))
    else:
        c.save("error_cloud_create_azure", made)
    c.save("cloud_storage_accounts", c.call("GET", "/v1/storage-accounts"), 200)
    c.save("cloud_connections", c.call("GET", "/v1/connections"), 200)


def scrub(c):
    """No file may hold a fake credential: the page tests assert on what is shown."""
    for name in c.written:
        with open(os.path.join(HERE, name + ".json"), encoding="utf-8") as handle:
            text = handle.read()
        for secret in CLOUD.SECRETS:
            if secret in text:
                raise SystemExit("%s.json holds a secret the server should not answer" % name)
        json.loads(text)


def main():
    c = BASE.Capture()
    c.intake_layer = INTAKE.FakeLayer()
    c.intake = IntakeService(c.app, layer=c.intake_layer, spawn=INTAKE.no_threads, flusher=False)
    c.app.services["intake"] = c.intake
    intake_routes.register(c.router)
    try:
        capture_intake(c)
        capture_rejects(c)
        capture_cloud(c)
        scrub(c)
    finally:
        c.intake.stop()
    print("wrote %d files to %s" % (len(c.written), HERE))
    for name in c.written:
        print("  " + name + ".json")


if __name__ == "__main__":
    main()

"""`GET /v1/openapi.json` and the page docgen writes about it.

The document is built from the router. A handler without a docstring gets its summary
from the docstring of its module, and this module has such a table for the made-up
routes below, read the way a route module's table is read:

    GET /v1/gadgets                list the gadgets of the workshop
    POST /v1/gadgets/{id}/polish   polish one gadget until it shines
"""

import json
import os

import pytest
from server_testlib import Client, header, make_app

from trailgrep.api import docgen
from trailgrep.api.router import Router
from trailgrep.server import openapi
from trailgrep.server.config import load_config

METHODS = ("get", "post", "put", "patch", "delete")


def read_gadget(app, request):
    """Read one gadget.

    The second paragraph stays out of the summary.
    """


def list_gadgets(app, request):
    return {"items": [], "deep": request.bool_query("deep", False),
            "limit": request.int_query("limit", 50)}


def polish_gadget(app, request):
    body = request.json_object()
    return {"name": body.get("name"), "grit": body["grit"]}


def remove_gadget(app, request):
    return None


def push(app, request):
    """Take a batch of events from a sender that holds the receiver's token."""


def small_router():
    router = Router()
    router.get("/v1/gadgets/{id}", read_gadget, permission="gadgets:read")
    router.get("/v1/gadgets", list_gadgets, permission=("gadgets:read", "gadgets:write"))
    router.post("/v1/gadgets/{id}/polish", polish_gadget, permission="gadgets:write",
                audit="gadget.polish", max_body=4096)
    router.delete("/v1/gadgets/{id}", remove_gadget)
    router.post("/v1/collect/hec/{rest:path}", push, auth=False, csrf=False)
    return router


def operations(document):
    for path, item in document["paths"].items():
        for method, operation in item.items():
            yield method.upper(), path, operation


# -- built from a router -------------------------------------------------------------------

def test_paths_methods_and_permissions_come_from_the_routes():
    document = openapi.build(small_router(), version="1.2.3",
                             server_url="https://trailgrep.example.com")
    assert document["openapi"] == "3.0.3"
    assert document["info"]["title"] == "Trailgrep API" and document["info"]["version"] == "1.2.3"
    assert document["servers"] == [{"url": "https://trailgrep.example.com"}]
    assert sorted(document["paths"]) == [
        "/v1/collect/hec/{rest}", "/v1/gadgets", "/v1/gadgets/{id}", "/v1/gadgets/{id}/polish"]
    assert sorted(document["paths"]["/v1/gadgets/{id}"]) == ["delete", "get"]

    read = document["paths"]["/v1/gadgets/{id}"]["get"]
    assert read["x-permission"] == ["gadgets:read"] and read["x-public"] is False
    assert read["summary"] == "Read one gadget." and read["x-summary-source"] == "handler"
    assert "second paragraph" not in json.dumps(read)
    assert read["parameters"] == [
        {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}]
    assert read["security"] == [{"apiKey": []}, {"session": []}]
    assert "401" in read["responses"] and "403" in read["responses"]

    listed = document["paths"]["/v1/gadgets"]["get"]
    assert listed["x-permission"] == ["gadgets:read", "gadgets:write"]
    by_name = {item["name"]: item for item in listed["parameters"]}
    assert by_name["deep"]["schema"] == {"type": "boolean"}
    assert by_name["limit"]["schema"] == {"type": "integer", "default": 50}
    assert by_name["limit"]["in"] == "query" and by_name["limit"]["required"] is False

    removed = document["paths"]["/v1/gadgets/{id}"]["delete"]
    assert removed["x-permission"] == [] and removed["x-public"] is False


def test_writes_carry_their_audit_action_body_limit_and_idempotency_header():
    document = openapi.build(small_router())
    polish = document["paths"]["/v1/gadgets/{id}/polish"]["post"]
    assert polish["x-audit-action"] == "gadget.polish"
    assert polish["x-max-body-bytes"] == 4096
    assert {"$ref": "#/components/parameters/IdempotencyKey"} in polish["parameters"]
    schema = polish["requestBody"]["content"]["application/json"]["schema"]
    assert schema["type"] == "object" and sorted(schema["properties"]) == ["grit", "name"]
    assert "201" in polish["responses"] and "413" in polish["responses"]
    assert document["components"]["parameters"]["IdempotencyKey"]["name"] == "Idempotency-Key"
    assert "x-csrf-exempt" not in polish


def test_a_public_route_is_marked_and_names_its_own_token():
    document = openapi.build(small_router())
    pushed = document["paths"]["/v1/collect/hec/{rest}"]["post"]
    assert pushed["x-public"] is True and pushed["x-permission"] == []
    assert pushed["x-csrf-exempt"] is True
    assert pushed["security"] == [{"receiverToken": []}]
    assert "401" not in pushed["responses"] and "403" not in pushed["responses"]
    assert {"$ref": "#/components/parameters/IdempotencyKey"} not in pushed["parameters"]
    assert pushed["parameters"][0]["name"] == "rest"


def test_a_handler_without_a_docstring_falls_back_to_the_module_table_then_the_path():
    document = openapi.build(small_router())
    listed = document["paths"]["/v1/gadgets"]["get"]
    assert listed["summary"] == "List the gadgets of the workshop."
    assert listed["x-summary-source"] == "module"
    polish = document["paths"]["/v1/gadgets/{id}/polish"]["post"]
    assert polish["summary"] == "Polish one gadget until it shines."
    assert polish["x-summary-source"] == "module"
    removed = document["paths"]["/v1/gadgets/{id}"]["delete"]
    assert removed["x-summary-source"] == "path"          # written nowhere
    assert removed["summary"].endswith(".") and "gadget" in removed["summary"].lower()

    counts = document["x-trailgrep-summaries"]
    assert counts == {"operations": 5, "from": {"handler": 2, "table": 0, "module": 2, "path": 1},
                      "without_handler_docstring": 3, "written_nowhere": 1}


def test_operation_ids_are_unique_and_names_are_safe():
    assert openapi.operation_id("GET", "/v1/cases/{id}") == "get_v1_cases_id"
    assert openapi.openapi_path("/scim/v2/{rest:path}") == "/scim/v2/{rest}"
    document = openapi.build(small_router())
    ids = [operation["operationId"] for _, _, operation in operations(document)]
    assert len(ids) == len(set(ids)) == 5


# -- the whole API -------------------------------------------------------------------------

@pytest.fixture(scope="module")
def whole():
    router = docgen.load_router()
    return router, openapi.build(router)


def test_every_registered_route_is_in_the_document(whole):
    router, document = whole
    registered = sorted((route.method, openapi.openapi_path(route.pattern))
                        for route in router.routes())
    described = sorted((method, path) for method, path, _ in operations(document))
    assert described == registered and len(described) >= 250
    for path, item in document["paths"].items():
        assert set(item) <= set(METHODS), path
    json.dumps(document)                                    # it can be sent as JSON


def test_every_operation_has_its_permission_and_a_summary(whole):
    router, document = whole
    by_key = {(route.method, openapi.openapi_path(route.pattern)): route
              for route in router.routes()}
    ids = set()
    for method, path, operation in operations(document):
        route = by_key[(method, path)]
        assert operation["x-permission"] == list(route.permission), (method, path)
        assert operation["x-public"] is (not route.auth)
        assert operation["summary"].strip().endswith("."), (method, path)
        assert len(operation["summary"]) <= 120
        assert operation["x-summary-source"] in ("handler", "table", "module", "path")
        assert operation["tags"] and operation["responses"]["200"]
        ids.add(operation["operationId"])
        for parameter in operation.get("parameters", []):
            if "$ref" not in parameter and parameter["in"] == "path":
                assert "{%s}" % parameter["name"] in path
    assert len(ids) == len(by_key)
    assert {tag["name"] for tag in document["tags"]} >= {
        operation["tags"][0] for _, _, operation in operations(document)}


def test_the_count_of_summaries_still_missing_is_in_the_document(whole):
    router, document = whole
    counts = document["x-trailgrep-summaries"]
    total = len(router.routes())
    assert counts["operations"] == total == sum(counts["from"].values())
    without = sum(1 for route in router.routes() if not (route.handler.__doc__ or "").strip())
    assert counts["without_handler_docstring"] == without == total - counts["from"]["handler"]
    assert counts["written_nowhere"] == counts["from"]["path"]
    marked = sum(1 for _, _, operation in operations(document)
                 if operation["x-summary-source"] == "path")
    assert marked == counts["written_nowhere"]
    # Most handlers of other packages have no docstring; the fallbacks cover most of them.
    assert counts["from"]["table"] + counts["from"]["module"] > counts["from"]["path"]


def test_the_metrics_route_names_its_permission_and_the_token(whole):
    _, document = whole
    metrics = document["paths"]["/metrics"]["get"]
    assert metrics["x-permission"] == ["settings:read"] and metrics["x-public"] is False
    assert metrics["security"][0] == {"metricsToken": []}
    assert metrics["x-summary-source"] == "handler"
    assert "metricsToken" in document["components"]["securitySchemes"]
    described = document["paths"]["/v1/openapi.json"]["get"]
    assert described["x-permission"] == [] and described["x-public"] is False
    assert described["x-summary-source"] == "handler"
    assert document["paths"]["/healthz"]["get"]["x-public"] is True


def test_lookup_uploads_show_no_declared_limit_until_their_routes_declare_one(whole):
    """The 200 MB limit of lookup uploads is kept in the server's own table until the
    lookup routes declare `max_body`; then it shows here as `x-max-body-bytes`."""
    _, document = whole
    upload = document["paths"]["/v1/lookup-tables"]["post"]
    assert upload.get("x-max-body-bytes") in (None, 200 * 1024 * 1024)


# -- the endpoint --------------------------------------------------------------------------

def test_any_signed_in_caller_reads_the_document_and_nobody_else(app, admin, member):
    refused = Client(app).get("/v1/openapi.json")
    assert refused.status == 401

    answer = admin.get("/v1/openapi.json")
    assert answer.status == 200 and answer.content_type.startswith("application/json")
    document = answer.json_body()
    assert document["openapi"] == "3.0.3"
    assert document["servers"] == [{"url": app.config["public_url"]}]
    registered = {(route.method, openapi.openapi_path(route.pattern))
                  for route in app.router.routes()}
    assert {(method, path) for method, path, _ in operations(document)} == registered
    assert document["paths"]["/v1/users"]["post"]["x-permission"] == ["users:manage"]
    assert document["paths"]["/v1/auth/login"]["post"]["x-public"] is True

    admin.post("/v1/roles", {"name": "searcher", "permissions": ["query:run"]})
    ann = member("ann@example.com", "searcher")
    assert ann.get("/v1/openapi.json").status == 200


def test_the_document_is_kept_until_the_routes_change(app, admin):
    first = openapi.document_for(app)
    assert openapi.document_for(app) is first
    app.router.get("/v1/gadgets/{id}", read_gadget, permission="gadgets:read")
    second = openapi.document_for(app)
    assert second is not first and "/v1/gadgets/{id}" in second["paths"]
    assert admin.get("/v1/openapi.json").json_body()["paths"]["/v1/gadgets/{id}"]["get"][
        "x-permission"] == ["gadgets:read"]


def test_the_document_names_the_public_url(tmp_path):
    config = load_config({"TRAILGREP_DATA_DIR": str(tmp_path / "data"),
                          "TRAILGREP_PUBLIC_URL": "https://trailgrep.example.com"})
    app = make_app(tmp_path, config={"public_url": config["public_url"]})
    try:
        client = Client(app)
        client.setup()
        answer = client.get("/v1/openapi.json")
        assert answer.json_body()["servers"] == [{"url": "https://trailgrep.example.com"}]
        assert header(answer, "strict-transport-security")
    finally:
        app.close()


# -- the page docgen writes ----------------------------------------------------------------

def test_the_page_counts_summaries_by_source_and_lists_the_unwritten_ones():
    rel, text = docgen.openapi_page(small_router())
    assert rel == "operations/openapi.md" == docgen.OPENAPI_PAGE
    lines = text.splitlines()
    assert lines[0] == "---" and lines[1] == 'title: "OpenAPI document"'
    assert "# OpenAPI document" in lines
    sections = [line for line in lines if line.startswith("## ")]
    assert sections[0] == "## The shortest example" and sections[-1] == "## Limits"
    assert "The document has 5 operations in 1 groups." in text
    assert ("2 of the 5 handlers have a docstring of their own. The other 3 fall back to a "
            "line written elsewhere, and 1 of those have no written line at all") in text
    assert "| Total | 5 | 2 | 0 | 2 | 1 |" in text
    assert "These 1 endpoints have no docstring and no line in a table." in text
    assert "| `DELETE` | `/v1/gadgets/{id}` | `test_server_platform_openapi` |" in text
    assert "`GET /v1/openapi.json`" in text


def test_the_page_for_the_whole_api_agrees_with_the_document(whole):
    router, document = whole
    _, text = docgen.openapi_page(router)
    counts = document["x-trailgrep-summaries"]
    assert "%d of the %d handlers have a docstring of their own. The other %d" % (
        counts["from"]["handler"], counts["operations"],
        counts["without_handler_docstring"]) in text
    assert "| Total | %d | %d | %d | %d | %d |" % (
        counts["operations"], counts["from"]["handler"], counts["from"]["table"],
        counts["from"]["module"], counts["from"]["path"]) in text
    rows = [line for line in text.splitlines() if line.startswith("| `")
            and "| `x-" not in line and line.count("|") == 5]
    assert len(rows) == counts["written_nowhere"]


def test_docgen_writes_and_checks_the_page(tmp_path, capsys):
    site = str(tmp_path)
    router = small_router()
    assert docgen.openapi_stale(site, router) == ["operations/openapi.md"]
    assert docgen.write_openapi(site, router) == ["operations/openapi.md"]
    assert docgen.openapi_stale(site, router) == []
    assert docgen.write_openapi(site, router) == []          # nothing changed
    router.get("/v1/gadgets/{id}/history", remove_gadget)
    assert docgen.openapi_stale(site, router) == ["operations/openapi.md"]

    out = str(tmp_path / "all")
    assert docgen.main(["--out", out]) == 0
    written = capsys.readouterr().out
    assert "wrote docs/site/operations/openapi.md" in written
    assert os.path.isfile(os.path.join(out, "operations", "openapi.md"))
    assert docgen.main(["--check", "--out", out]) == 0
    with open(os.path.join(out, "operations", "openapi.md"), "a", encoding="utf-8") as handle:
        handle.write("\nedited by hand\n")
    assert docgen.main(["--check", "--out", out]) == 1
    assert "stale: docs/site/operations/openapi.md" in capsys.readouterr().out
    # A folder that only `write()` filled has no OpenAPI page; the check then covers the
    # reference pages alone. In the documentation tree itself the page is required.
    only_reference = str(tmp_path / "reference-only")
    docgen.write(only_reference)
    assert docgen.main(["--check", "--out", only_reference]) == 0


def test_the_reference_pages_are_not_changed_by_the_new_page():
    pages = docgen.build_pages(small_router())
    assert sorted(pages) == ["api/reference/index.md",
                             "api/reference/test_server_platform_openapi.md"]


def test_the_page_is_in_the_documentation():
    path = os.path.join(docgen.default_site(), *docgen.OPENAPI_PAGE.split("/"))
    assert os.path.isfile(path), "run: /usr/bin/python3 -m trailgrep.api.docgen"
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    assert text.startswith('---\ntitle: "OpenAPI document"\n')
    assert "## Summaries by source" in text and text.rstrip().endswith("say the same in prose.")

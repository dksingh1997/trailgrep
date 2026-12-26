"""Static SCIM 2.0 documents: ServiceProviderConfig, Schemas and ResourceTypes."""

from typing import Any, Dict, List, Optional

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
CONFIG_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
SCHEMA_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Schema"
TYPE_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"

MAX_RESULTS = 200
DEFAULT_COUNT = 100


def _attr(name: str, kind: str = "string", multi: bool = False, required: bool = False,
          mutability: str = "readWrite", uniqueness: str = "none", description: str = "",
          sub: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    attribute = {"name": name, "type": kind, "multiValued": multi, "required": required,
                 "caseExact": False, "mutability": mutability, "returned": "default",
                 "uniqueness": uniqueness, "description": description}
    if sub is not None:
        attribute["subAttributes"] = sub
    return attribute


def _valued(description: str, extra: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    return [_attr("value", description=description)] + (extra or [])


def service_provider_config(base: str) -> Dict[str, Any]:
    return {
        "schemas": [CONFIG_SCHEMA],
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": MAX_RESULTS},
        "changePassword": {"supported": False},
        "sort": {"supported": False},
        "etag": {"supported": False},
        "authenticationSchemes": [{
            "type": "oauthbearertoken", "name": "Bearer token",
            "description": "A SCIM token created in Trailgrep, sent as Authorization: Bearer",
            "primary": True}],
        "meta": {"resourceType": "ServiceProviderConfig",
                 "location": base + "/ServiceProviderConfig"},
    }


def schemas(base: str) -> List[Dict[str, Any]]:
    user = {
        "schemas": [SCHEMA_SCHEMA], "id": USER_SCHEMA, "name": "User",
        "description": "A Trailgrep user",
        "attributes": [
            _attr("userName", required=True, uniqueness="server",
                  description="Sign-in name; unique, compared without regard to case"),
            _attr("externalId", description="The identity provider's id for the user"),
            _attr("displayName", description="Name shown in the web app"),
            _attr("name", "complex", description="Parts of the name", sub=[
                _attr("formatted"), _attr("givenName"), _attr("familyName")]),
            _attr("emails", "complex", multi=True, description="Email addresses; the "
                  "primary one (or the first) is stored", sub=_valued(
                      "Email address", [_attr("type"), _attr("primary", "boolean")])),
            _attr("active", "boolean", description="false deprovisions the user: sessions "
                  "and API keys are revoked"),
            _attr("roles", "complex", multi=True, description="Role names from the "
                  "identity provider; each item is an object with a value",
                  sub=_valued("Role name as the identity provider sends it")),
            _attr("groups", "complex", multi=True, mutability="readOnly",
                  description="Groups the user belongs to", sub=_valued(
                      "Group id", [_attr("display", mutability="readOnly")])),
        ],
        "meta": {"resourceType": "Schema", "location": "%s/Schemas/%s" % (base, USER_SCHEMA)},
    }
    group = {
        "schemas": [SCHEMA_SCHEMA], "id": GROUP_SCHEMA, "name": "Group",
        "description": "A Trailgrep group; roles are assigned to it in Trailgrep",
        "attributes": [
            _attr("displayName", required=True, uniqueness="server",
                  description="Group name; unique"),
            _attr("externalId", description="The identity provider's id for the group"),
            _attr("members", "complex", multi=True, description="Users in the group",
                  sub=_valued("User id", [_attr("display", mutability="readOnly"),
                                          _attr("type", mutability="readOnly")])),
        ],
        "meta": {"resourceType": "Schema", "location": "%s/Schemas/%s" % (base, GROUP_SCHEMA)},
    }
    return [user, group]


def resource_types(base: str) -> List[Dict[str, Any]]:
    return [
        {"schemas": [TYPE_SCHEMA], "id": "User", "name": "User", "endpoint": "/Users",
         "description": "User account", "schema": USER_SCHEMA, "schemaExtensions": [],
         "meta": {"resourceType": "ResourceType", "location": base + "/ResourceTypes/User"}},
        {"schemas": [TYPE_SCHEMA], "id": "Group", "name": "Group", "endpoint": "/Groups",
         "description": "Group", "schema": GROUP_SCHEMA, "schemaExtensions": [],
         "meta": {"resourceType": "ResourceType", "location": base + "/ResourceTypes/Group"}},
    ]


def list_response(resources: List[Dict[str, Any]], total: int, start: int) -> Dict[str, Any]:
    return {"schemas": [LIST_SCHEMA], "totalResults": total, "startIndex": start,
            "itemsPerPage": len(resources), "Resources": resources}


def error(status: int, detail: str, scim_type: Optional[str] = None) -> Dict[str, Any]:
    body = {"schemas": [ERROR_SCHEMA], "status": str(status), "detail": detail}
    if scim_type:
        body["scimType"] = scim_type
    return body

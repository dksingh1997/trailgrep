"""A pull connection whose URL a user typed in: where it may connect, and who may let
it reach the server's own network (`allow_private`, `allow_http`)."""

from trailgrep.auth import Principal

from connections_conftest import *  # noqa: F401,F403 - the fixtures

SELF_MANAGED = {"source_type": "gitlab:audit", "method": "pull", "name": "GitLab",
                "config": {"token": "glpat-secret-token", "base_url": "https://10.1.2.3"}}


class Editor(object):
    """May do everything to connections, but may not change workspace settings."""

    scope = None
    role_names = ["connections_editor"]

    def allowed(self, permission, resource=None):
        return permission != "settings:write"

    def explain(self, permission, resource=None):
        return self.allowed(permission), "stand-in"


def as_editor(api, method, url, body=None):
    return api(method, url, body, principal=Principal("user", user_id="u-editor",
                                                      username="editor"), access=Editor())


def with_config(**more):
    return dict(SELF_MANAGED, config=dict(SELF_MANAGED["config"], **more))


def test_a_private_address_fails_the_test_with_its_own_cause(api, transport):
    tested = api("POST", "/v1/connections/test", SELF_MANAGED).json_body()
    assert tested["ok"] is False and transport.requests == []
    read = [check for check in tested["checks"] if check["id"] == "read"][0]
    assert read["cause"] == "address_not_allowed"
    assert "private" in read["detail"] and "allow_private" in read["fix"]
    assert "glpat-secret-token" not in str(tested)
    for url, words in (("https://169.254.169.254", "cloud metadata"),
                       ("http://gitlab.example.com", "https"),
                       ("https://gitlab.internal", "local")):
        tested = api("POST", "/v1/connections/test", with_config(base_url=url)).json_body()
        read = [check for check in tested["checks"] if check["id"] == "read"][0]
        assert read["cause"] == "address_not_allowed" and words in read["detail"], read
    assert transport.requests == []


def test_an_administrator_can_let_one_connection_reach_the_private_network(api, transport):
    transport.quiet()
    body = with_config(allow_private=True)
    assert api("POST", "/v1/connections/test", body).json_body()["ok"] is True
    sent = transport.requests[-1]
    assert sent.url.startswith("https://10.1.2.3/api/v4/audit_events")
    assert sent.allow_private is True and sent.allow_http is False
    created = api("POST", "/v1/connections", body)
    assert created.status == 201, created.json_body()
    made = created.json_body()
    assert made["config"]["allow_private"] is True          # shown, so it can be reviewed
    # Even then a cloud metadata address stays closed.
    tested = api("POST", "/v1/connections/test",
                 with_config(allow_private=True, base_url="https://169.254.169.254")).json_body()
    assert tested["ok"] is False


def test_only_someone_who_may_change_settings_can_turn_the_two_settings_on(api, transport):
    transport.quiet()
    for flag in ("allow_private", "allow_http"):
        for url in ("/v1/connections/test", "/v1/connections/preview", "/v1/connections"):
            refused = as_editor(api, "POST", url, with_config(**{flag: True}))
            assert refused.status == 403, (flag, url, refused.json_body())
            error = refused.json_body()["error"]
            assert "settings:write" in error["message"] and flag in error["message"]
    assert transport.requests == []
    # Without the settings an editor works as before.
    public = with_config(base_url="https://gitlab.example.com")
    assert as_editor(api, "POST", "/v1/connections/test", public).json_body()["ok"] is True
    assert as_editor(api, "POST", "/v1/connections",
                     with_config(base_url="https://gitlab.example.com",
                                 allow_private=False)).status == 201


def test_an_editor_cannot_repoint_a_connection_that_may_reach_the_private_network(
        api, transport):
    transport.quiet()
    made = api("POST", "/v1/connections", with_config(allow_private=True)).json_body()
    sent = len(transport.requests)
    elsewhere = {"config": {"base_url": "https://10.9.9.9"}}
    refused = as_editor(api, "PUT", "/v1/connections/%s" % made["id"], elsewhere)
    assert refused.status == 403 and "allow_private" in refused.json_body()["error"]["message"]
    refused = as_editor(api, "POST", "/v1/connections/test",
                        dict(elsewhere, connection_id=made["id"]))
    assert refused.status == 403
    refused = as_editor(api, "PUT", "/v1/collect-rules/%s" % made["collect_rule_id"], elsewhere)
    assert refused.status == 403
    assert len(transport.requests) == sent
    # Testing it as saved, renaming it and pausing it stay open to the editor.
    assert as_editor(api, "POST", "/v1/connections/test",
                     {"connection_id": made["id"]}).status == 200
    assert as_editor(api, "PUT", "/v1/connections/%s" % made["id"],
                     {"name": "GitLab (self-managed)"}).status == 200
    assert as_editor(api, "POST", "/v1/connections/%s/pause" % made["id"]).status == 200
    # An administrator can change it.
    assert api("PUT", "/v1/connections/%s" % made["id"], elsewhere).status == 200

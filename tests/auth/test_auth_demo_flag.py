"""`GET /v1/auth/status` tells the sign-in page whether demo data can be loaded here and
whether it is loaded. The answer comes from the demo, not from a constant."""

import auth_flowlib as flow
import pytest
from auth_flowlib import Client

WITH_DEMO = ("core", "auth", "admin", "demo")


def status(app):
    answer = Client(app).get("/v1/auth/status")          # a visitor: nobody is signed in
    assert answer.status == 200, answer.data()
    return answer.json_body()


@pytest.fixture
def demo_app(tmp_path, clock):
    made = flow.make_app(tmp_path, clock=clock, route_modules=WITH_DEMO)
    yield made
    made.close()


def test_without_the_demo_routes_no_demo_is_offered(app):
    found = status(app)
    assert found["demo_data_available"] is False and found["demo_data_loaded"] is False


def test_with_the_demo_routes_the_page_may_offer_it(demo_app):
    found = status(demo_app)
    assert found["demo_data_available"] is True and found["demo_data_loaded"] is False
    assert found["setup_required"] is True               # offered on the first-run page too


def test_loaded_follows_what_the_demo_says(demo_app):
    demo_app.store.set_setting("demo", {"state": "seeding"}, actor=None)
    assert status(demo_app)["demo_data_loaded"] is False          # half way is not loaded
    demo_app.store.set_setting("demo", {"state": "ready", "summary": {"events": 5}}, actor=None)
    found = status(demo_app)
    assert found["demo_data_available"] is True and found["demo_data_loaded"] is True
    # two flags and no more: a visitor learns nothing about what was loaded
    assert "summary" not in str(found) and "seeding" not in str(found)
    demo_app.store.set_setting("demo", None, actor=None)
    assert status(demo_app)["demo_data_loaded"] is False


def test_the_demo_cannot_be_offered_without_somewhere_to_write(demo_app, monkeypatch):
    from trailgrep import demo
    from trailgrep.demo.workspace import DemoError

    def nowhere(app):
        raise DemoError("The demo needs a data directory.", "no_data_dir")
    monkeypatch.setattr(demo, "data_dir", nowhere)
    found = status(demo_app)
    assert found["demo_data_available"] is False and found["demo_data_loaded"] is False


class Demo(object):
    """A demo service as the app may carry one in `services["demo"]`."""

    def __init__(self, present, available=True, broken=False):
        self.present, self.available, self.broken = present, available, broken
        self.asked = 0

    def status(self):
        self.asked += 1
        if self.broken:
            raise RuntimeError("the demo service is down")
        return {"present": self.present, "state": "ready" if self.present else "absent",
                "summary": {"events": 200000}}


@pytest.mark.parametrize("present,available", [(True, True), (False, True), (False, False)])
def test_a_demo_service_is_asked_when_the_server_has_one(app, present, available):
    service = app.services["demo"] = Demo(present, available)
    found = status(app)
    assert service.asked == 1
    assert found["demo_data_available"] is available and found["demo_data_loaded"] is present
    assert "200000" not in str(found)


def test_a_service_that_says_available_with_a_method_is_understood(app):
    class Asked(object):
        def status(self):
            return {"present": True, "state": "ready"}

        def available(self):       # a method here, an attribute above
            return False
    app.services["demo"] = Asked()
    found = status(app)
    assert found["demo_data_available"] is False and found["demo_data_loaded"] is True


def test_the_sign_in_page_still_loads_when_the_demo_cannot_answer(app):
    app.services["demo"] = Demo(True, broken=True)
    found = status(app)
    assert found["demo_data_available"] is False and found["demo_data_loaded"] is False
    assert found["password"] is True and "sso" in found

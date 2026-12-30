"""The wallboard screens (/wall-cases, /wall-detections), with made-up data."""
import datetime as dt
import ipaddress

from streamlit.testing.v1 import AppTest

from app import access, config, display, views, wallboard
from tests.conftest import NOW
from tests.test_pages import app_env  # noqa: F401  (fixture)

LABELS = {"Customer": "Customer", "Group": "Group"}


def test_cases_wall_counts_open_cases_handled_by_sophos(filled):
    w = views.wall(filled, "cases", now=NOW)
    # open, handled by Sophos: c1 high, c2 critical (new), c5 medium, c6 informational (new)
    assert w["totals"] == {"critical": 1, "high": 1, "medium": 1, "low": 0, "informational": 1}
    assert w["total"] == 4 and w["new"] == 2 and w["closed"] == 1        # c3 closed 3 days ago
    names = [ln["customer"] for ln in w["lines"]]
    assert names[0] == "Flex MDR Co"                     # the critical one first
    assert "Flex EDR Co" not in names                    # no XDR or MDR: never counted
    assert w["quiet"] == 1                                # Blocked Access Co: XDR, nothing open


def test_cases_wall_follows_the_cases_page_default(filled):
    filled.execute("UPDATE cases SET managed_by='self' WHERE id='c2'")
    filled.commit()
    assert views.wall(filled, "cases", now=NOW)["totals"]["critical"] == 0
    words = display.words(filled)
    words["cases_default_handled"] = "all"
    display.save_words(filled, words, "pat")
    assert views.wall(filled, "cases", now=NOW)["totals"]["critical"] == 1


def test_detections_wall_and_row_limit(filled):
    w = views.wall(filled, "detections", now=NOW)
    assert w["total"] == 5 and w["totals"]["critical"] == 2     # d5 is 3 days old: left out
    assert all(ln["latest"] for ln in w["lines"])
    short = views.wall(filled, "detections", now=NOW, rows=1)
    assert len(short["lines"]) == 1 and short["more_busy"] == 1


def test_page_escapes_everything_and_warns_when_late(filled):
    filled.execute("UPDATE tenants SET show_as='<img src=x onerror=alert(1)>' WHERE id='t-flex-mdr'")
    filled.commit()
    data = views.wall(filled, "cases", now=NOW)
    out = wallboard.page(data, {"Customer": "<script>", "Group": "Group"}, "https://x/wall-cases\"><b>")
    assert "<img" not in out and "&lt;img src=x" in out
    assert "<script>" not in out and "&lt;script&gt;" in out
    assert "&quot;&gt;&lt;b&gt;" in out
    assert "Not up to date" in out                       # no pull recorded in this test data
    data["overdue"] = data["new_overdue"] = False
    assert "Not up to date" not in wallboard.page(data, LABELS)


def test_page_with_nothing_open(con):
    data = views.wall(con, "detections")
    assert data["lines"] == [] and "Nothing detected right now" in wallboard.page(data, LABELS)


def test_bad_brand_colour_is_not_used(filled, monkeypatch):
    monkeypatch.setattr(config, "BRAND_COLOR", "red;background:url(x)")
    out = wallboard.page(views.wall(filled, "cases", now=NOW), LABELS)
    assert "url(x)" not in out and "--brand:#2563eb" in out


WALL = """
import importlib, app.dashboard as d
d = importlib.reload(d)
d.{page}()
"""


def html_of(at):
    return " ".join(h.proto.body for h in at.get("html"))


def test_wall_pages_render_for_viewer_network(app_env, monkeypatch):
    monkeypatch.setattr(access, "client_ip", lambda headers: "10.0.20.15")
    monkeypatch.setattr(config, "VIEWER_NETWORKS", [ipaddress.ip_network("10.0.20.0/24")])
    for page, text in (("page_wall_cases", "Open cases"), ("page_wall_detections", "Detections, last 24 hours")):
        at = AppTest.from_string(WALL.format(page=page), default_timeout=90)
        at.run()
        assert not at.exception, at.exception
        body = html_of(at)
        assert text in body and "stSidebar" in body                             # chrome hidden
        assert "Flex MDR Co" in body or page == "page_wall_detections"           # test data is from NOW
        assert len(at.button) == 0 and len(at.text_input) == 0                  # nothing to click


def test_wall_pages_listed_only_for_viewers(app_env, monkeypatch):
    from tests.test_pages import run
    at = run(monkeypatch=monkeypatch)
    assert not at.exception
    at = run(ip="192.168.1.5", monkeypatch=monkeypatch)       # another network: sign-in page only
    assert "Flex MDR Co" not in html_of(at)
    assert any(t.label.startswith("User name") for t in at.text_input)


def test_refresh_setting_is_bounded():
    assert 10 <= config.WALL_REFRESH_SECONDS <= 600 and 3 <= config.WALL_ROWS <= 50


def test_shared_addresses_are_not_offered_for_the_viewer_list():
    assert access.single_client("10.0.20.15") and access.single_client("192.168.1.5")
    for ip in ("172.18.0.1", "127.0.0.1", "unknown", "::1", "fe80::1"):
        assert not access.single_client(ip)

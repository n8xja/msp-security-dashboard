"""Roles (tick boxes per account) and the settings kept in the database. Made-up data only."""
import pytest
from streamlit.testing.v1 import AppTest

from app import access, audit, collector, config, settings, users
from tests.test_pages import app_env  # noqa: F401  (fixture)
from tests.test_users_audit import make_user

AS = """
import importlib, time
import streamlit as st
st.session_state.setdefault("account_id", "id-{who}")
st.session_state.setdefault("username", "{who}")
st.session_state.setdefault("last_seen", time.time())
import app.dashboard as d
d = importlib.reload(d)
d.{page}()
"""


def as_user(who, page):
    at = AppTest.from_string(AS.format(who=who, page=page), default_timeout=90)
    at.run()
    assert not at.exception, at.exception
    return at


def boss():
    return users.public(users.load()["boss"])


# ------------------------------------------------------------------- roles --
def test_old_admin_role_means_every_role_and_unknown_roles_are_dropped():
    assert users.roles_of({"roles": ["viewer", "admin"]}) == list(users.ROLES)
    assert users.roles_of({"roles": ["data_operator", "wizard", "viewer"]}) == ["viewer", "data_operator"]
    assert users.roles_of({"roles": "super_admin"}) == []
    assert users.roles_of({}) == []


def test_super_admin_sets_roles_and_it_is_audited(data_dir):
    make_user("boss", roles=("viewer", "super_admin"))
    make_user("sam", roles=("viewer",))
    before, after = users.set_roles("sam", ["firewall_manager", "viewer"], boss(), "10.0.0.1")
    assert before == ["viewer"] and after == ["viewer", "firewall_manager"]
    assert users.roles_of(users.load()["sam"]) == ["viewer", "firewall_manager"]
    e = [x for x in audit.read(10) if x["event"] == "roles changed"][0]
    assert e["actor"] == "boss" and e["details"]["was"] == "viewer" and e["details"]["now"] == "viewer,firewall_manager"


def test_role_rules_are_checked_where_roles_are_saved(data_dir):
    make_user("boss", roles=("viewer", "super_admin"))
    make_user("sam", roles=("viewer", "settings_admin"))
    sam = users.public(users.load()["sam"])
    with pytest.raises(users.RoleError, match="Only a super admin"):
        users.set_roles("boss", ["viewer"], sam)
    with pytest.raises(users.RoleError, match="your own roles"):
        users.set_roles("boss", ["viewer"], boss())
    with pytest.raises(users.RoleError, match="Unknown role"):
        users.set_roles("sam", ["root"], boss())
    with pytest.raises(users.RoleError, match="no user"):
        users.set_roles("nobody", ["viewer"], boss())
    # a disabled super admin can't act, even with a session still open
    with users.update() as u:
        u["boss"]["disabled"] = True
    with pytest.raises(users.RoleError, match="Only a super admin"):
        users.set_roles("sam", ["viewer"], boss())


def test_last_super_admin_cannot_be_removed(data_dir):
    make_user("boss", roles=("viewer", "super_admin"))
    make_user("ann", roles=("viewer", "super_admin"))
    make_user("old", roles=("viewer", "super_admin"))
    with users.update() as u:
        u["old"]["disabled"] = True              # disabled accounts don't count
    ann = users.public(users.load()["ann"])
    users.set_roles("boss", ["viewer"], ann)     # fine: ann is still a super admin
    with pytest.raises(users.RoleError):
        users.set_roles("ann", ["viewer"], ann)  # own roles
    make_user("boss", roles=("viewer", "super_admin"))
    users.set_roles("ann", ["viewer"], boss())
    assert users.roles_of(users.load()["ann"]) == ["viewer"]


def test_account_with_no_roles_sees_only_what_the_viewer_network_allows(data_dir, monkeypatch):
    make_user("nora", roles=())
    monkeypatch.setattr(config, "VIEWER_NETWORKS", [])
    s = access.Session({"account_id": "id-nora", "username": "nora", "last_seen": __import__("time").time()},
                       "10.9.9.9")
    assert s.account() is not None and not s.can_view() and not s.is_admin()
    make_user("nora", roles=("viewer",))
    assert s.can_view() and not s.is_admin() and not s.has("data_operator")


@pytest.mark.parametrize("page,roles,allowed", [
    ("page_tenants", ("viewer", "firewall_manager", "data_operator", "settings_admin"), False),
    ("page_tenants", ("customer_manager",), True),
    ("page_tenants", ("super_admin",), True),
    ("page_setup", ("customer_manager", "super_admin", "data_operator"), False),
    ("page_setup", ("settings_admin",), True),
    ("page_display", ("settings_admin",), True),
    ("page_display", ("super_admin",), False),
    ("page_users", ("settings_admin", "customer_manager", "data_operator", "firewall_manager"), False),
    ("page_users", ("super_admin",), True),
])
def test_each_admin_page_needs_its_role(app_env, monkeypatch, page, roles, allowed):
    make_user("pat", roles=roles)
    monkeypatch.setattr(access, "client_ip", lambda headers: "10.9.9.9")
    at = as_user("pat", page)
    refused = any("Administrators only" in e.value for e in at.error)
    assert refused != allowed


def test_pull_now_buttons_only_for_data_operator(app_env, monkeypatch):
    monkeypatch.setattr(access, "client_ip", lambda headers: "10.9.9.9")
    make_user("pat", roles=("viewer", "settings_admin"))
    assert not as_user("pat", "page_status").button
    make_user("pat", roles=("viewer", "data_operator"))
    assert len(as_user("pat", "page_status").button) == 4


def test_customer_manager_cannot_hide_and_super_admin_cannot_override(app_env, monkeypatch):
    monkeypatch.setattr(access, "client_ip", lambda headers: "10.9.9.9")
    make_user("pat", roles=("viewer", "customer_manager"))
    at = as_user("pat", "page_tenants")
    assert any("Only a super admin can hide" in c.value for c in at.caption)
    make_user("pat", roles=("viewer", "super_admin"))
    at = as_user("pat", "page_tenants")
    assert any("Only a customer manager" in c.value for c in at.caption)


def test_users_page_lists_roles_and_menu_follows_roles(app_env, monkeypatch):
    monkeypatch.setattr(access, "client_ip", lambda headers: "10.9.9.9")
    make_user("boss", roles=("viewer", "super_admin"))
    make_user("sam", roles=("viewer",))
    at = as_user("boss", "page_users")
    assert any("About this page" in e.label for e in at.expander)
    assert at.button[0].label == "Save roles"
    at.button[0].click().run()
    assert not at.exception and any("Nothing had changed" in i.value for i in at.info)


# ---------------------------------------------------------------- settings --
def test_settings_check_values_and_report_problems():
    s = settings.BY_NAME
    assert settings.parse(s["CASES_EVERY_MINUTES"], " 10 ") == (10, None)
    assert settings.parse(s["CASES_EVERY_MINUTES"], "0")[1]
    assert settings.parse(s["CASES_EVERY_MINUTES"], "ten")[1]
    assert settings.parse(s["MANAGED_PRODUCT_CODES"], "xdr-msp, XDR-MSP,mdr-bundle-msp") == (
        ["XDR-MSP", "MDR-BUNDLE-MSP"], None)
    assert settings.parse(s["MANAGED_PRODUCT_CODES"], "")[1]
    assert settings.parse(s["MANAGED_PRODUCT_CODES"], "XDR MSP; DROP")[1]
    assert settings.parse(s["COLLECT_PRODUCT_CODES"], "") == ([], None)
    assert settings.parse(s["DETECTIONS_DEFAULT_SEVERITIES"], "High, critical") == (["high", "critical"], None)
    assert settings.parse(s["DETECTIONS_DEFAULT_SEVERITIES"], "urgent")[1]
    assert settings.parse(s["CASE_CLOSED_STATUSES"], "<b>x</b>")[1]
    bands, problem = settings.parse(s["DETECTION_SEVERITY_BANDS"], "low=0-4,high=5-10")
    assert problem is None and settings.text(s["DETECTION_SEVERITY_BANDS"], bands) == "low=0-4,high=5-10"
    assert settings.parse(s["DETECTION_SEVERITY_BANDS"], "nope")[1]
    assert settings.parse(s["WALL_ROWS"], ",".join(["1"] * 60))[1]


def test_saving_settings_takes_effect_and_is_audited(con):
    actor = {"id": "id-x", "username": "x", "roles": ["settings_admin", "super_admin"]}
    assert settings.values(con)["CASES_EVERY_MINUTES"][1] == "default"
    problems = settings.save(con, {"CASES_EVERY_MINUTES": "10", "WALL_ROWS": "999"}, actor, "10.0.0.1")
    assert problems and config.CASES_EVERY_MINUTES == 5             # nothing saved when one is wrong
    assert settings.save(con, {"CASES_EVERY_MINUTES": "10", "MANAGED_PRODUCT_CODES": "XDR-MSP"}, actor) == []
    assert config.CASES_EVERY_MINUTES == 10 and config.MANAGED_PRODUCT_CODES == ["XDR-MSP"]
    assert config.COLLECT_PRODUCT_CODES == ["XDR-MSP"]                 # empty = same as Managed
    assert settings.values(con)["CASES_EVERY_MINUTES"] == (10, "saved")
    ev = [e for e in audit.read(10) if e["event"] == "setting changed"]
    assert {e["details"]["setting"] for e in ev} == {"CASES_EVERY_MINUTES", "MANAGED_PRODUCT_CODES"}
    assert settings.save(con, {"CASES_EVERY_MINUTES": "10"}, actor) == []   # unchanged: no new audit line
    assert len([e for e in audit.read(20) if e["event"] == "setting changed"]) == 2
    assert settings.save(con, {"NOT_A_SETTING": "1"}, actor)
    settings.reset(con, "CASES_EVERY_MINUTES", actor)
    assert config.CASES_EVERY_MINUTES == 5


def test_env_values_are_copied_once_and_bad_saved_values_fall_back(con, monkeypatch):
    monkeypatch.setenv("DETECTIONS_EVERY_MINUTES", "30")
    monkeypatch.setitem(settings._BASE, "DETECTIONS_EVERY_MINUTES", 30)
    assert settings.import_env(con) == ["DETECTIONS_EVERY_MINUTES"]
    assert settings.import_env(con) == []
    assert settings.env_leftovers(con) == ["DETECTIONS_EVERY_MINUTES"]
    assert any(e["event"] == "settings copied from .env" for e in audit.read(5))
    settings.save(con, {"DETECTIONS_EVERY_MINUTES": "45"}, {"id": "a", "username": "a"})
    assert config.DETECTIONS_EVERY_MINUTES == 45                       # the database wins over .env
    con.execute("UPDATE settings SET value='\"oops\"' WHERE name='DETECTIONS_EVERY_MINUTES'")
    con.commit()
    assert settings.values(con)["DETECTIONS_EVERY_MINUTES"] == (30, ".env")


def test_collector_picks_up_saved_settings_each_pass(con, monkeypatch):
    settings.save(con, {"TENANTS_EVERY_HOURS": "48"}, {"id": "a", "username": "a"})
    monkeypatch.setattr(config, "TENANTS_EVERY_HOURS", 24)           # as if the collector started earlier
    monkeypatch.setattr(collector, "run_job", lambda *a, **k: None)
    collector.tick(object(), con)
    assert config.TENANTS_EVERY_HOURS == 48


def test_settings_page_saves_for_settings_admin(app_env, monkeypatch):
    monkeypatch.setattr(access, "client_ip", lambda headers: "10.9.9.9")
    make_user("pat", roles=("viewer", "settings_admin"))
    at = as_user("pat", "page_setup")
    at.text_input(key="set_WALL_ROWS").input("20")
    at.button[0].click().run()                    # Save settings
    assert not at.exception and not at.error
    assert settings.values(app_env)["WALL_ROWS"] == (20, "saved")
    at.text_input(key="set_WALL_ROWS").input("2")
    at.button[0].click().run()
    assert any("WALL_ROWS" in e.value or "Customers listed" in e.value for e in at.error)


def test_review_fixes_settings(con):
    s = settings.BY_NAME
    assert settings.parse(s["CASE_CLOSED_STATUSES"], "resolved, new")[1]           # open statuses refused
    assert settings.parse(s["CASE_CLOSED_STATUSES"], "in-progress")[1]
    assert settings.parse(s["DETECTION_SEVERITY_BANDS"], "low=5-1")[1]
    assert settings.parse(s["DETECTION_SEVERITY_BANDS"], "low=0-11")[1]
    assert settings.parse(s["DETECTION_SEVERITY_BANDS"], "low=0-5,high=5-10")[1]     # overlap
    assert settings.parse(s["DETECTION_SEVERITY_BANDS"], "low=0-3,low=4-10")[1]      # name twice
    assert settings.parse(s["WALL_ROWS"], "1" * 700)[1]
    admin = {"id": "a", "username": "a", "roles": ["viewer", "settings_admin"]}
    assert settings.save(con, {"COLLECT_PRODUCT_CODES": "BOGUS"}, admin)              # super admin only
    assert settings.save(con, {"COLLECT_PRODUCT_CODES": "", "WALL_ROWS": "9"}, admin) == []  # unchanged is fine
    assert settings.save(con, {"COLLECT_PRODUCT_CODES": "XDR-MSP"},
                         {"id": "b", "username": "b", "roles": ["super_admin"]}) == []
    # a saved value that later goes bad is no longer used
    assert config.WALL_ROWS == 9
    con.execute("DELETE FROM settings WHERE name='WALL_ROWS'")
    con.commit()
    settings.apply(con)
    assert config.WALL_ROWS == settings._base("WALL_ROWS")


def test_roles_need_mfa_and_stale_edits_are_refused(data_dir):
    make_user("boss", roles=("viewer", "super_admin"))
    make_user("sam", roles=("viewer",))
    with users.update() as u:
        u["sam"]["totp_secret"] = ""
    with pytest.raises(users.RoleError, match="authenticator"):
        users.set_roles("sam", ["viewer", "data_operator"], boss())
    users.set_roles("sam", [], boss())                                  # taking roles away is fine
    assert not users.check_code("sam", "123456")                        # no secret: no code works
    make_user("sam", roles=("viewer",))
    with pytest.raises(users.RoleError, match="meanwhile"):
        users.set_roles("sam", ["viewer", "data_operator"], boss(), expect=["viewer", "settings_admin"])

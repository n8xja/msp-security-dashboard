"""The Firewalls page rules and pages, with made-up firewalls."""
import datetime as dt

import pytest

from app import access, config, db, fwcollector as fc, fwrules
from tests.test_fwcollector import T1, T2, T3, FakeFw, add_tenant, fid, fw, lic
from tests.test_pages import app_env  # noqa: F401  (fixture)
from tests.test_roles_settings import as_user
from tests.test_users_audit import make_user

NOW = dt.datetime(2026, 12, 15, 12, 0, tzinfo=dt.timezone.utc)


def fill(con, monkeypatch):
    """T1: Flex + Term firewalls, one disconnected HA pair with a fault; T2: Term only, update available."""
    monkeypatch.setattr(fc.time, "sleep", lambda s: None)
    for tid, name in ((T1, "Contoso"), (T2, "Fabrikam"), (T3, "Hidden Co")):
        if not con.execute("SELECT 1 FROM tenants WHERE id=?", (tid,)).fetchone():
            add_tenant(con, tid, name, hidden=1 if tid == T3 else 0)
    api = FakeFw()
    api.refuse = set()
    api.licence_pages = [[lic("S1", T1, ("usage", None, "X")), lic("S2", T1, ("term", "2027-01-05", "Y")),
                          lic("S9", T1, ("term", "2027-01-05", "Y")), lic("S3", T2, ("term", "2027-03-01", "Y")),
                          lic("S4", T2, ("term", "2026-12-01", "Y")), lic("S5", T3, ("usage", None, "X")),
                          lic("S6", "99999999-0000-0000-0000-000000000000", ("usage", None, "X"))]]
    pair = {"id": "c1", "mode": "activePassive", "status": "fault"}
    a, b = fw(2, "S2", connected=False, cluster=dict(pair)), fw(9, "S9", cluster=dict(pair, status="primary"))
    api.fws = {T1: [fw(1, "S1", version="22.0.3.576"), a, b],
               T2: [fw(3, "S3"), fw(4, "S4", version="22.0.3.576")]}
    fc.pull_licences(api, con)
    fc.pull_firewalls(api, con)
    api.firmware = lambda tid, host, ids: {"firewalls": [
        {"id": i, "firmwareVersion": "x", "upgradeToVersion": ["21.5.1.261", "22.0.3.576"] if i == fid(3) else []}
        for i in ids]}
    fc.pull_firmware(api, con)
    return con


def test_rows_folded_ordered_and_classified(con, monkeypatch):
    fill(con, monkeypatch)
    df = fwrules.firewalls(con, now=NOW)
    assert list(df["Firewall"]) == ["FW 9 (pair)", "FW 3", "FW 4", "FW 1"]
    pair = df.iloc[0]
    assert pair["Connection"].startswith("1 of 2 disconnected") and pair["HA"] == "Fault"
    assert pair["Model"].endswith("×2") and pair["Serial"] == "S9, S2" and pair["Licence"] == "Term"
    assert pair["Term ends"] == "21 days" and pair["Group"] == "Managed"            # T1 has a Flex firewall
    fab = df[df["Customer"] == "Fabrikam"]
    assert list(fab["Update to"]) == ["22.0.3.576", ""]                              # newest offered
    assert list(fab["Term ends"]) == ["76 days", "Ended 14 days ago"]
    assert set(fab["Group"]) == {"Monitor only"} and list(fab["_attention"]) == [2, 2]
    assert "Hidden Co" not in set(df["Customer"])
    t = fwrules.tiles(df)
    assert t["Disconnected"] == 1 and t["HA fault"] == 1 and t["Update available"] == 1
    assert t["Term ends within 30 days"] == 1 and t["Flex / Term / Trial"] == "1 / 3 / 0"
    off = fwrules.left_off(con)
    assert off["hidden"] == 1 and off["not_listed"] == 1


def test_firewall_flag_overrides_only_firewalls(con, monkeypatch):
    fill(con, monkeypatch)
    db.save_tenant_setting(con, T2, False, "managed", "x")        # the Cases/Detections flag: no effect here
    assert set(fwrules.firewalls(con, now=NOW).query("Customer == 'Fabrikam'")["Group"]) == {"Monitor only"}
    db.save_fw_override(con, T2, "managed", "x")
    db.save_fw_override(con, T1, "monitor", "x")
    df = fwrules.firewalls(con, now=NOW)
    assert set(df[df["Customer"] == "Fabrikam"]["Group"]) == {"Managed"}
    assert set(df[df["Customer"] == "Contoso"]["Group"]) == {"Monitor only"}
    assert db.tenant_setting(con, T2)["managed_override"] == "managed"             # untouched
    db.save_tenant_setting(con, T2, False, "auto", "x")
    assert db.tenant_setting(con, T2)["fw_override"] == "managed"                  # and the other way round
    adm = fwrules.admin_table(con).set_index("Customer")
    assert adm.loc["Contoso", "Firewall licences"] == "Flex + Term" and adm.loc["Contoso", "Rule says"] == "Managed"
    assert adm.loc["Contoso", "Shown as"] == "Monitor only" and "Hidden Co" not in adm.index
    with pytest.raises(ValueError):
        db.save_fw_override(con, T1, "yes", "x")


def test_versions_sorted_as_numbers():
    assert fwrules.newest("21.5.1.261,22.0.3.576,9.9") == "22.0.3.576"
    assert fwrules.newest("20.0.10.1,20.0.9.5") == "20.0.10.1"
    assert fwrules.newest("") == ""


# ------------------------------------------------------------------ pages --
def test_firewalls_page_for_viewers(app_env, monkeypatch):
    fill(app_env, monkeypatch)
    monkeypatch.setattr(config, "FIREWALLS_ENABLED", True)
    monkeypatch.setattr(access, "client_ip", lambda headers: "10.9.9.9")
    make_user("viv", roles=("viewer",))
    at = as_user("viv", "page_firewalls")
    assert at.title[0].value.startswith("Firewalls")
    assert any("About this page" in e.label for e in at.expander)
    assert any(e.label.startswith("What was left off") for e in at.expander)
    df = at.dataframe[0].value
    assert "Serial" in df.columns and "_attention" not in df.columns and len(df) == 4
    at.checkbox(key="fw_attention").check().run()
    at.multiselect(key="fw_licence").set_value(["flex"]).run()
    assert not at.exception and not at.dataframe                  # the Flex firewall needs no attention


def test_admin_firewalls_needs_firewall_manager_and_saves(app_env, monkeypatch):
    fill(app_env, monkeypatch)
    monkeypatch.setattr(config, "FIREWALLS_ENABLED", True)
    monkeypatch.setattr(access, "client_ip", lambda headers: "10.9.9.9")
    monkeypatch.setattr("time.sleep", lambda s: None)
    make_user("cam", roles=("viewer", "customer_manager", "super_admin"))
    at = as_user("cam", "page_admin_firewalls")
    assert any("Firewall manager" in e.value for e in at.error)
    make_user("fred", roles=("viewer", "firewall_manager"))
    at = as_user("fred", "page_admin_firewalls")
    assert any("About this page" in e.label for e in at.expander)
    assert at.button(key="fw_admin_save")
    db.save_fw_override(app_env, T2, "auto", "x")
    from app import fwrules as r
    assert r.admin_table(app_env).set_index("Customer").loc["Fabrikam", "Override"] == "auto"
    at.button(key="fw_admin_save").click().run()
    assert not at.exception and any("Nothing had changed" in s.value for s in at.success)


def test_whole_app_renders_with_firewalls_on_and_off(app_env, monkeypatch):
    from tests.test_pages import run
    monkeypatch.setattr(config, "FIREWALLS_ENABLED", False)
    at = run(monkeypatch=monkeypatch)
    assert not at.exception
    monkeypatch.setattr(config, "FIREWALLS_ENABLED", True)
    at = run(monkeypatch=monkeypatch)
    assert not at.exception



# -------------------------------------------------------------- wallboard --
def test_firewall_wallboard_lists_attention_and_hides_serials_and_addresses(con, monkeypatch):
    from app import views, wallboard
    monkeypatch.setattr(config, "FIREWALLS_ENABLED", True)
    fill(con, monkeypatch)
    con.execute("UPDATE firewalls SET name='<script>alert(1)</script>' WHERE id=?", (fid(3),))
    con.commit()
    df = fwrules.firewalls(con, now=NOW)
    page = wallboard.firewall_page(df, views.pull_status(con), "https://dash.example.test/wall-firewalls",
                                   now=NOW, rows=2)
    assert "&lt;script&gt;" in page and "<script>" not in page
    assert "S9" not in page and "192.0.2.10" not in page                      # no serials or IP addresses
    assert "and 1 more needing attention" in page and "1 firewall(s) connected, up to date" in page
    assert "<b>1</b>Disconnected" in page and "<b>4</b>Total firewalls" in page
    empty = wallboard.firewall_page(df.iloc[0:0], views.pull_status(con), now=NOW)
    assert "Every firewall is connected and up to date" in empty


def test_firewall_wallboard_renders_for_the_viewer_network(app_env, monkeypatch):
    from streamlit.testing.v1 import AppTest
    import ipaddress
    fill(app_env, monkeypatch)
    monkeypatch.setattr(config, "FIREWALLS_ENABLED", True)
    monkeypatch.setattr(access, "client_ip", lambda headers: "10.0.20.15")
    monkeypatch.setattr(config, "VIEWER_NETWORKS", [ipaddress.ip_network("10.0.20.0/24")])
    at = AppTest.from_string("import importlib, app.dashboard as d\nd = importlib.reload(d)\nd.page_wall_firewalls()",
                             default_timeout=90)
    at.run()
    assert not at.exception
    assert any("NEEDS ATTENTION" in str(h.proto) for h in at.get("html"))


def _wall_paths(monkeypatch, ip, enabled):
    """The url paths the app offers this screen (captured from st.navigation)."""
    import streamlit as st
    from tests.test_pages import run
    seen = []

    class Nav:
        def run(self):
            pass

    def fake(pages, **kw):
        seen.extend(p.url_path for group in pages.values() for p in group)
        return Nav()
    monkeypatch.setattr(st, "navigation", fake)
    monkeypatch.setattr(config, "FIREWALLS_ENABLED", enabled)
    at = run(ip=ip, monkeypatch=monkeypatch)
    assert not at.exception
    return seen


def test_firewall_wallboard_only_for_viewers_and_only_when_on(app_env, monkeypatch):
    assert "wall-firewalls" in _wall_paths(monkeypatch, "10.0.20.15", True)
    assert "wall-firewalls" not in _wall_paths(monkeypatch, "10.0.20.15", False)   # monitoring off
    assert "wall-firewalls" not in _wall_paths(monkeypatch, "192.168.1.5", True)   # not a viewer network

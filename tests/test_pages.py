"""Renders every page with Streamlit's AppTest, using made-up data."""
import ipaddress

import pyotp
import pytest
from streamlit.testing.v1 import AppTest

from app import access, config, users
from tests.test_users_audit import make_user

MAIN = """
import importlib, app.dashboard as d
d = importlib.reload(d)
d.main()
"""


@pytest.fixture
def app_env(filled, monkeypatch):
    import streamlit as st
    st.cache_resource.clear()
    monkeypatch.setattr(config, "PAGE_REFRESH_MINUTES", 0)
    return filled


def run(ip="10.0.20.15", networks=("10.0.20.0/24",), monkeypatch=None):
    monkeypatch.setattr(access, "client_ip", lambda headers: ip)
    monkeypatch.setattr(config, "VIEWER_NETWORKS", [ipaddress.ip_network(n) for n in networks])
    at = AppTest.from_string(MAIN, default_timeout=90)
    at.run()
    return at


def texts(at):
    return " ".join([m.value for m in at.markdown] + [t.value for t in at.title] + [c.value for c in at.caption]
                    + [e.label for e in at.expander])


def test_viewer_network_sees_cases_without_sign_in(app_env, monkeypatch):
    at = run(monkeypatch=monkeypatch)
    assert not at.exception
    assert "Open cases" in at.title[0].value
    assert any("About this page" in e.label for e in at.expander)
    assert any("What was left off" in e.label for e in at.expander)
    assert len(at.dataframe) == 1
    df = at.dataframe[0].value
    assert "Case ID" in df.columns and "_managed" not in df.columns
    assert at.metric[0].value == "4"            # open cases c1, c2, c5, c6


def test_other_network_must_sign_in(app_env, monkeypatch):
    at = run(ip="192.168.1.5", monkeypatch=monkeypatch)
    assert not at.exception
    assert len(at.dataframe) == 0
    assert any(t.label.startswith("User name") for t in at.text_input)


def test_no_networks_means_sign_in_for_everyone(app_env, monkeypatch):
    at = run(networks=(), monkeypatch=monkeypatch)
    assert len(at.dataframe) == 0 and len(at.text_input) == 3


def test_filters_work(app_env, monkeypatch):
    at = run(monkeypatch=monkeypatch)
    at.multiselect(key="case_sev").set_value(["critical"]).run()
    assert list(at.dataframe[0].value["Case ID"]) == ["c2"]
    at.checkbox(key="case_closed").check().run()
    at.multiselect(key="case_sev").set_value([]).run()
    assert "c3" in set(at.dataframe[0].value["Case ID"])


def test_sign_in_flow_gives_admin_pages(app_env, monkeypatch):
    secret, _ = make_user()
    monkeypatch.setattr(users, "_throttle", users._Throttle())
    at = run(networks=(), monkeypatch=monkeypatch)
    monkeypatch.setattr("time.sleep", lambda s: None)
    at.text_input[0].input("pat")
    at.text_input[1].input("correct horse battery")
    at.text_input[2].input(pyotp.TOTP(secret).now())
    at.button[0].click().run()
    assert not at.exception
    assert at.title[0].value == "Signed in"
    assert at.session_state["account_id"] == "id-pat"


@pytest.mark.parametrize("page", ["page_cases", "page_detections", "page_status", "page_tenants", "page_setup",
                                  "page_sign_in"])
def test_every_page_renders_for_admin(app_env, monkeypatch, page):
    """Runs each page on its own, signed in as an administrator, from outside the viewer networks."""
    make_user()
    monkeypatch.setattr(access, "client_ip", lambda headers: "10.9.9.9")
    script = f"""
import importlib, time
import streamlit as st
st.session_state.setdefault("account_id", "id-pat")
st.session_state.setdefault("username", "pat")
st.session_state.setdefault("last_seen", time.time())
import app.dashboard as d
d = importlib.reload(d)
d.{page}()
"""
    at = AppTest.from_string(script, default_timeout=90)
    at.run()
    assert not at.exception, at.exception
    titles = " ".join(t.value for t in at.title)
    assert titles
    if page in ("page_cases", "page_detections", "page_status", "page_tenants"):
        assert any("About this page" in e.label for e in at.expander)
    if page == "page_status":
        assert [b.label for b in at.button] == ["Pull tenants", "Pull cases", "Pull detections", "Pull everything"]
        at.button[1].click().run()
        from app import db
        assert "cases" in db.pending_requests(app_env)
    if page == "page_setup":
        assert any("Integrity check" in s.value for s in at.success)


def test_admin_pages_refuse_viewer_role(app_env, monkeypatch):
    make_user(name="viv", roles=("viewer",))
    script = """
import time
import streamlit as st
st.session_state.setdefault("account_id", "id-viv")
st.session_state.setdefault("last_seen", time.time())
import importlib, app.dashboard as d
d = importlib.reload(d)
d.page_tenants()
"""
    at = AppTest.from_string(script, default_timeout=90)
    at.run()
    assert any("Administrators only" in e.value for e in at.error)
    assert len(at.button) == 0


def test_customer_group_filter_appears_only_with_groups(app_env, monkeypatch):
    at = run(monkeypatch=monkeypatch)
    assert not [m for m in at.multiselect if m.key == "case_cgroup"]
    assert "Customer group" not in at.dataframe[0].value.columns
    tid = app_env.execute("SELECT tenant_id FROM cases WHERE id='c2'").fetchone()[0]
    app_env.execute("UPDATE tenants SET customer_group='Contoso Group' WHERE id=?", (tid,))
    app_env.commit()
    at = run(monkeypatch=monkeypatch)
    at.multiselect(key="case_cgroup").set_value(["Contoso Group"]).run()
    df = at.dataframe[0].value
    assert set(df["Customer group"]) == {"Contoso Group"} and "c2" in set(df["Case ID"])


def test_cases_start_with_sophos_handled_only_and_label_is_configurable(app_env, monkeypatch):
    monkeypatch.setattr(config, "LABEL_HANDLED_SOPHOS", "Alpha Secure SOC")
    app_env.execute("UPDATE cases SET managed_by='self' WHERE id='c1'")
    app_env.commit()
    at = run(monkeypatch=monkeypatch)
    df = at.dataframe[0].value
    assert "c1" not in set(df["Case ID"]) and set(df["Handled by"]) == {"Alpha Secure SOC"}
    at.multiselect(key="case_handled").set_value([]).run()
    assert "c1" in set(at.dataframe[0].value["Case ID"])

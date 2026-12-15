"""The firewall collector, with made-up firewalls, licences and firmware."""
import datetime as dt
import re
from pathlib import Path

import pytest
import yaml

from app import config, db, fwcollector as fc
from app.sophos import SophosError
from tests.test_pages import app_env  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parent.parent
HOST = "https://api-us01.central.sophos.com"
T1, T2, T3, T4, T5 = (f"{i}1111111-2222-3333-4444-55555555555{i}" for i in range(1, 6))


def fid(n):
    return f"aaaaaaaa-0000-0000-0000-{n:012d}"


def lic(serial, tenant, *subs, last_seen="2026-12-15T10:00:00Z"):
    return {"serialNumber": serial, "tenant": {"id": tenant}, "billingTenant": {"id": tenant},
            "model": "XGS2100", "modelType": "hardware", "lastSeenAt": last_seen,
            "licenses": [{"id": serial, "type": "perpetual", "product": {"code": "BASE"}}]
            + [{"id": f"L{i}", "type": t, "endDate": end, "product": {"code": code}}
               for i, (t, end, code) in enumerate(subs)]}


def fw(n, serial, connected=True, cluster=None, version="21.0.1.272"):
    return {"id": fid(n), "serialNumber": serial, "name": f"FW {n}", "hostname": f"fw{n}.example.test",
            "model": "XGS2100", "firmwareVersion": version, "tenant": {"id": "x"},
            "status": {"connected": connected, "suspended": False, "managingStatus": "approvedByCustomer",
                       "reportingStatus": "approvedByCustomer"},
            "cluster": cluster, "externalIpv4Addresses": ["192.0.2.10"], "stateChangedAt": "2026-12-14T09:00:00Z"}


class FakeFw:
    """Answers like Sophos, from made-up data. Records every call."""

    def __init__(self):
        self.calls = []
        self.licence_pages = [[lic("S1", T1, ("usage", None, "FW-FLEX")), lic("S2", T1, ("term", "2027-01-10", "XSTN"))],
                              [lic("s3", T2, ("trial", "2020-01-01", "T"))]]
        self.fws = {T1: [fw(1, "S1"), fw(2, "S2", connected=False,
                                          cluster={"mode": "activePassive", "status": "fault",
                                                   "peers": [{"id": fid(9), "serialNumber": "s9"}]})],
                    T2: [fw(3, "S3", version="22.0.3.576")]}
        self.refuse = {T2}

    def licences(self, page):
        self.calls.append(("licences", page))
        return {"items": self.licence_pages[page - 1], "pages": {"current": page, "total": len(self.licence_pages)}}

    def firewalls(self, tid, host, page):
        self.calls.append(("firewalls", tid, page))
        if tid in self.refuse:
            raise SophosError("HTTP 403 forbidden", 403)
        return {"items": self.fws.get(tid, []), "pages": {"current": 1, "total": 1}}

    def firmware(self, tid, host, ids):
        self.calls.append(("firmware", tid, list(ids)))
        return {"firewalls": [{"id": i, "serialNumber": "S", "firmwareVersion": "21.0.1.272",
                               "upgradeToVersion": ["22.0.3.576"] if i == fid(1) else []} for i in ids],
                "firmwareVersions": [{"version": "22.0.3.576", "size": "1.2 GB", "news": ["New <b>thing</b>"],
                                      "bugs": ["NC-1 fixed"]}]}


def add_tenant(con, tid, name, status="active", source="console", readable=1, hidden=0):
    con.execute("INSERT INTO tenants (id, name, status, api_host, source, readable, billing_type, last_seen) "
                "VALUES (?,?,?,?,?,?, 'usage', ?)", (tid, name, status, HOST, source, readable, db.now()))
    if hidden:
        db.save_tenant_setting(con, tid, True, "auto", "x")
    con.commit()


@pytest.fixture
def fwdb(con, monkeypatch):
    monkeypatch.setattr(fc.time, "sleep", lambda s: None)
    add_tenant(con, T1, "Contoso")
    add_tenant(con, T2, "Fabrikam")
    add_tenant(con, T3, "Hidden Co", hidden=1)
    add_tenant(con, T4, "Old Co", status="gone")
    add_tenant(con, T5, "Refused Co", readable=0)
    return con


# --------------------------------------------------------------- licences --
@pytest.mark.parametrize("subs,expected", [
    ([("usage", None, "X")], "flex"),
    ([("trial", "2099-01-01", "T"), ("usage", None, "X")], "flex"),
    ([("term", "2099-01-01", "X"), ("usage", None, "Y")], "flex"),
    ([("term", "2099-01-01", "X"), ("trial", "2099-01-01", "T")], "term"),
    ([("term", "2020-01-01", "X")], "term"),                 # ended term is still term (shown as ended)
    ([("trial", "2099-01-01", "T")], "trial"),
    ([("trial", "2020-01-01", "T")], "none"),                # ended trial
    ([], "none"),                                            # base licence only
    ([("subscription", "2099-01-01", "FW-HWAAS-XGS")], "flex"),
])
def test_licence_class(subs, expected):
    assert fc.licence_class(lic("S1", T1, *subs), today="2026-12-15") == expected


def test_term_end_is_the_first_live_term_else_the_last_ended():
    item = lic("S1", T1, ("term", "2027-06-01", "A"), ("term", "2027-01-10", "B"), ("term", "2025-01-01", "C"))
    assert fc.term_end(item, today="2026-12-15") == "2027-01-10"
    assert fc.term_end(lic("S1", T1, ("term", "2025-01-01", "C"), ("term", "2026-01-01", "D")),
                       today="2026-12-15") == "2026-01-01"
    assert fc.term_end(lic("S1", T1, ("usage", None, "X"))) is None


def test_licences_paged_stored_and_replaced(fwdb):
    api = FakeFw()
    assert fc.pull_licences(api, fwdb)[0] == 3
    rows = {r["serial"]: dict(r) for r in fwdb.execute("SELECT * FROM firewall_licences")}
    assert set(rows) == {"S1", "S2", "S3"}                   # serials upper-cased
    assert rows["S1"]["licence_class"] == "flex" and rows["S2"]["term_end"] == "2027-01-10"
    api.licence_pages = [[lic("S1", T1, ("usage", None, "X"))]]
    fc.pull_licences(api, fwdb)
    assert [r[0] for r in fwdb.execute("SELECT serial FROM firewall_licences")] == ["S1"]


def test_empty_or_endless_licence_list_keeps_what_is_stored(fwdb, monkeypatch):
    api = FakeFw()
    fc.pull_licences(api, fwdb)
    api.licence_pages = [[]]
    with pytest.raises(SophosError):
        fc.pull_licences(api, fwdb)
    api.licence_pages = [[lic("S7", T1)]] * 5
    monkeypatch.setitem(fc.MAX_PAGES, "firewall_licences", 2)
    with pytest.raises(SophosError):
        fc.pull_licences(api, fwdb)
    assert fwdb.execute("SELECT COUNT(*) FROM firewall_licences").fetchone()[0] == 3


# -------------------------------------------------------------- customers --
def test_only_listed_visible_readable_customers_with_firewalls_are_asked(fwdb):
    add_tenant(fwdb, "66666666-2222-3333-4444-555555555556", "From Sophos list", source="sophos")
    asked = {t["id"] for t in fc.tenants_to_ask(fwdb)}
    assert asked == {T1, T2}                     # before licences are known: every eligible customer
    fwdb.execute("INSERT INTO firewall_licences (serial, tenant_id, billing_tenant_id) VALUES ('S9', ?, ?)", (T1, T1))
    fwdb.execute("INSERT INTO firewall_licences (serial, tenant_id, billing_tenant_id) VALUES ('SX', ?, ?)", (T3, T3))
    fwdb.commit()
    assert [t["id"] for t in fc.tenants_to_ask(fwdb)] == [T1]


# -------------------------------------------------------------- firewalls --
def test_firewalls_stored_refusals_skipped_and_removed_ones_dropped(fwdb):
    api = FakeFw()
    done, skipped = fc.pull_firewalls(api, fwdb)
    assert (done, skipped) == (1, 1)
    f2 = dict(fwdb.execute("SELECT * FROM firewalls WHERE id=?", (fid(2),)).fetchone())
    assert f2["connected"] == 0 and f2["cluster_status"] == "fault" and f2["peer_serial"] == "S9"
    assert f2["tenant_id"] == T1 and '"192.0.2.10"' in f2["raw"]           # raw JSON kept
    assert db.tenant_pull(fwdb, T2, "firewalls")["last_status"].startswith("HTTP 403")
    assert not any(c[0] == "firewalls" and c[1] in (T3, T4, T5) for c in api.calls)
    api.fws[T1] = [fw(1, "S1")]
    fc.pull_firewalls(api, fwdb)
    assert [r[0] for r in fwdb.execute("SELECT id FROM firewalls")] == [fid(1)]


def test_odd_items_are_ignored(fwdb):
    api = FakeFw()
    api.fws[T1] = [{"id": "../../etc"}, "nope", {"id": fid(5), "status": "weird", "cluster": [1]}]
    assert fc.pull_firewalls(api, fwdb) == (1, 1)
    assert [r[0] for r in fwdb.execute("SELECT id FROM firewalls")] == [fid(5)]


# --------------------------------------------------------------- firmware --
def test_firmware_checked_in_batches_and_stored(fwdb, monkeypatch):
    api = FakeFw()
    fc.pull_firewalls(api, fwdb)
    monkeypatch.setattr(fc, "FIRMWARE_BATCH", 1)
    assert fc.pull_firmware(api, fwdb) == (1, 0)
    assert [len(c[2]) for c in api.calls if c[0] == "firmware"] == [1, 1]
    rows = {r["firewall_id"]: dict(r) for r in fwdb.execute("SELECT * FROM firewall_firmware")}
    assert rows[fid(1)]["upgrade_to"] == "22.0.3.576" and rows[fid(2)]["upgrade_to"] == ""
    v = dict(fwdb.execute("SELECT * FROM firmware_versions").fetchone())
    assert v["version"] == "22.0.3.576" and "New <b>thing</b>" in v["news"]   # stored as text, shown as text


# --------------------------------------------------------------- schedule --
def test_tick_takes_only_firewall_requests_and_waits_for_the_customer_list(con, monkeypatch):
    monkeypatch.setattr(fc.time, "sleep", lambda s: None)
    api = FakeFw()
    assert fc.tick(api, con) == []                           # no customer list yet
    add_tenant(con, T1, "Contoso")
    db.request_pull(con, "cases", "pat")
    assert fc.tick(api, con) == ["fw_licences", "firewalls", "firmware"]
    assert "cases" in db.pending_requests(con)               # left for the main collector
    assert fc.tick(api, con) == []                           # nothing due
    db.request_pull(con, "firmware", "pat")
    assert fc.tick(api, con) == ["firmware"]
    last = db.last_pulls(con, db.FW_KINDS)
    assert last["firmware"]["last"]["requested_by"] == "pat" and last["firewalls"]["last_ok"]
    db.request_pull(con, "fw_all", "pat")
    assert set(db.pending_requests(con)) == {"cases", *db.FW_KINDS}


def test_main_collector_leaves_firewall_requests_alone(con):
    db.request_pull(con, "firewalls", "pat")
    db.request_pull(con, "tenants", "pat")
    assert db.take_requests(con) == {"tenants": "pat"}
    assert set(db.pending_requests(con)) == {"firewalls"}
    with pytest.raises(ValueError):
        db.request_pull(con, "everything", "pat")


def test_firewall_settings_live_in_the_database(con):
    from app import settings
    assert settings.save(con, {"FIREWALLS_EVERY_MINUTES": "30", "FIRMWARE_EVERY_HOURS": "12"},
                         {"id": "a", "username": "a", "roles": ["settings_admin"]}) == []
    assert fc.interval("firewalls") == dt.timedelta(minutes=30) and fc.interval("firmware") == dt.timedelta(hours=12)
    assert settings.save(con, {"FIREWALLS_EVERY_MINUTES": "1"}, {"id": "a", "username": "a"})


# ----------------------------------------------------------------- safety --
def test_firewall_collector_makes_only_its_three_read_calls():
    src = (ROOT / "app" / "fwcollector.py").read_text()
    assert set(re.findall(r"self\._s\.(\w+)", src)) == {"firewall_licences", "firewalls_page", "firmware_check"}
    assert not re.search(r"\._s\.call\b|^import requests|^from requests", src, re.M)


def test_no_sophos_action_other_than_the_firmware_check_anywhere():
    for path in (ROOT / "app").glob("*.py"):
        for m in re.findall(r"/actions/[\w-]+", path.read_text()):
            assert m == "/actions/firmware-upgrade-check", (path.name, m)
        assert not re.search(r"firmware-upgrade(?!-check)", path.read_text()), path.name


def test_firewall_key_reaches_only_the_firewall_collector():
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]
    for name, svc in services.items():
        env = svc.get("environment") or {}
        if name == "fw-collector":
            assert "FW_CLIENT_SECRET" not in env
            assert env["SOPHOS_CLIENT_SECRET"] == "" and env["TENANT_API_KEY"] == ""
            assert svc["command"] == ["python", "-m", "app.fwcollector"]
        elif name != "proxy":
            assert env.get("FW_CLIENT_ID") == "" and env.get("FW_CLIENT_SECRET") == "", name


def test_firewalls_need_the_partner_console_list(monkeypatch):
    monkeypatch.setattr(config, "FIREWALLS_ENABLED", True)
    monkeypatch.setattr(config, "TENANT_SOURCE", "sophos")
    monkeypatch.setattr(config, "FW_CLIENT_ID", "")
    assert any("TENANT_SOURCE=console" in p for p in config.check(need_secret=False))
    assert len(config.check_firewalls()) == 2


def test_data_status_shows_firewall_pulls_and_buttons(app_env, monkeypatch):
    from app import access
    from tests.test_roles_settings import as_user
    from tests.test_users_audit import make_user
    monkeypatch.setattr(access, "client_ip", lambda headers: "10.9.9.9")
    monkeypatch.setattr(config, "FIREWALLS_ENABLED", True)
    make_user("pat", roles=("viewer", "data_operator"))
    at = as_user("pat", "page_status")
    assert "Firewall licences" in set(at.dataframe[0].value["Data"])
    assert [b.label for b in at.button][4:] == ["Pull firewall licences", "Pull firewalls", "Check firmware now",
                                                "Pull all firewall data"]
    at.button(key="pull-firewalls").click().run()
    assert not at.exception and "firewalls" in db.pending_requests(app_env)
    assert any("Firewalls" in e.value for e in at.markdown) or any("Firewalls" in x.label for x in at.expander)
    monkeypatch.setattr(config, "FIREWALLS_ENABLED", False)
    assert len(as_user("pat", "page_status").button) == 4


def test_bad_or_partial_answers_never_wipe_stored_firewalls(fwdb):
    api = FakeFw()
    api.refuse = set()
    fc.pull_firewalls(api, fwdb)
    assert fwdb.execute("SELECT COUNT(*) FROM firewalls").fetchone()[0] == 3
    api.fws[T1] = []                                         # a hiccup: no firewalls listed
    fc.pull_firewalls(api, fwdb)
    assert "kept" in db.tenant_pull(fwdb, T1, "firewalls")["last_status"]
    api.fws[T1] = [fw(1, "S1"), {"id": "bad id"}]            # one unusable item: nothing removed
    fc.pull_firewalls(api, fwdb)
    assert fwdb.execute("SELECT COUNT(*) FROM firewalls WHERE tenant_id=?", (T1,)).fetchone()[0] == 2
    api.fws[T2] = [fw(1, "S1")]                              # another customer claims T1's firewall
    fc.pull_firewalls(api, fwdb)
    assert fwdb.execute("SELECT tenant_id FROM firewalls WHERE id=?", (fid(1),)).fetchone()[0] == T1
    db.save_tenant_setting(fwdb, T2, True, "auto", "boss")   # hidden: its firewalls go
    fc.pull_firewalls(api, fwdb)
    assert fwdb.execute("SELECT COUNT(*) FROM firewalls WHERE tenant_id=?", (T2,)).fetchone()[0] == 0


def test_licence_answer_without_page_count_or_serials_keeps_the_list(fwdb):
    api = FakeFw()
    fc.pull_licences(api, fwdb)
    api.licences = lambda page: {"items": [lic("S1", T1)]}
    with pytest.raises(SophosError):
        fc.pull_licences(api, fwdb)
    api.licences = lambda page: {"items": [{"serialNumber": "!!"}], "pages": {"total": 1}}
    with pytest.raises(SophosError):
        fc.pull_licences(api, fwdb)
    assert fwdb.execute("SELECT COUNT(*) FROM firewall_licences").fetchone()[0] == 3

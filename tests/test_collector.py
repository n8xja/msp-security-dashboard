import datetime as dt

from app import collector, config, db, views
from tests.conftest import CASES, NOW, FakeApi


def test_tenants_stored_with_managed_rule(filled):
    t = {r["id"]: dict(r) for r in filled.execute("SELECT * FROM tenants")}
    assert len(t) == 7
    assert t["t-flex-mdr"]["auto_managed"] == 1 and t["t-term-mdr"]["auto_managed"] == 0
    assert t["t-flex-xdr"]["show_as"] == "Flex XDR Company"


def test_blocked_and_inactive_tenants_are_skipped_not_fatal(filled):
    called = {c[1] for c in FakeApi().calls}  # fresh api has no calls
    assert not called
    st = db.tenant_pull(filled, "t-blocked", "cases")
    assert st["last_status"].startswith("HTTP 403") and st.get("last_ok") is None
    assert db.tenant_pull(filled, "t-suspended", "cases") == {}      # not active: never asked
    sk = views.skipped_tenants(filled)
    assert set(sk["Customer"]) == {"Blocked Access Co"}


def test_cases_incremental_after_first_pull(filled, monkeypatch):
    monkeypatch.setattr(collector.time, "sleep", lambda s: None)
    api = FakeApi()
    collector.pull_cases(api, filled, now=NOW + dt.timedelta(minutes=5))
    after = {c[1]: c[2] for c in api.calls}
    # second pull asks only for changes since the last one (minus a 10-minute overlap)
    assert after["t-flex-mdr"] == (NOW - dt.timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_hidden_tenant_not_pulled(filled, monkeypatch):
    monkeypatch.setattr(collector.time, "sleep", lambda s: None)
    db.save_tenant_setting(filled, "t-flex-mdr", True, "auto", "tester")
    api = FakeApi()
    collector.pull_cases(api, filled, now=NOW)
    assert "t-flex-mdr" not in {c[1] for c in api.calls}


def test_detections_window_first_pull_then_since_last(filled, monkeypatch):
    stored = {r["id"] for r in filled.execute("SELECT id FROM detections")}
    assert stored == {"d1", "d2", "d3", "d4", "d6"}          # d5 is 3 days old: outside the 1-day window
    monkeypatch.setattr(collector.time, "sleep", lambda s: None)
    api = FakeApi()
    collector.pull_detections(api, filled, now=NOW + dt.timedelta(minutes=15))
    since = {c[1]: c[2] for c in api.calls}
    assert since["t-flex-xdr"] == (NOW - dt.timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_schedule_and_manual_requests(con, monkeypatch):
    monkeypatch.setattr(collector.time, "sleep", lambda s: None)
    api = FakeApi()
    assert collector.due(con, NOW) == ["tenants"]               # nothing else until tenants exist
    ran = collector.tick(api, con)
    assert ran == ["tenants", "cases", "detections", "fusion_cases", "fusion_detections"]
    assert collector.due(con, dt.datetime.now(dt.timezone.utc)) == []   # all just ran
    db.request_pull(con, "detections", "pat")
    assert collector.tick(api, con) == ["detections"]
    p = db.last_pulls(con)["detections"]["last_ok"]
    assert p["requested_by"] == "pat" and p["ok"] == 1
    status = views.pull_status(con)
    assert not status["cases"]["overdue"] and not status["cases"]["running"]


def test_failed_pull_is_recorded_and_loop_continues(con):
    class Broken(FakeApi):
        def tenants(self):
            from app.sophos import SophosError
            raise SophosError("Sign-in to Sophos failed (HTTP 401 )")
    assert collector.run_job(Broken(), con, "tenants") is False
    last = db.last_pulls(con)["tenants"]["last"]
    assert last["ok"] == 0 and "Sign-in" in last["message"]


def test_unfinished_pull_marked_interrupted(con):
    db.start_pull(con, "cases")
    db.mark_unfinished_pulls(con)
    assert "Interrupted" in db.last_pulls(con)["cases"]["last"]["message"]


def test_prune_keeps_open_cases(filled, monkeypatch):
    monkeypatch.setattr(config, "RETENTION_DAYS", 7)
    collector.prune(filled, NOW + dt.timedelta(days=30))
    left = {r["id"] for r in filled.execute("SELECT id FROM cases")}
    assert {"c1", "c2", "c5", "c6"} <= left and "c4" not in left
    assert filled.execute("SELECT COUNT(*) FROM detections").fetchone()[0] == 0


def test_one_malformed_item_does_not_stop_other_customers(con, monkeypatch):
    collector.pull_tenants(FakeApi(), con)
    first = next(t["id"] for t in collector.tenants_to_collect(con) if CASES.get(t["id"]))
    api = FakeApi()
    real = api.cases

    def cases(tid, host, updated_after=None):
        items = real(tid, host, updated_after)
        if tid == first:   # odd shapes from Sophos: text where an object was expected, and the reverse
            return [{"id": "bad", "assignee": "someone", "createdAt": {"x": 1}, "name": ["a"]}]
        return items
    monkeypatch.setattr(api, "cases", cases)
    done, skipped = collector.pull_cases(api, con, now=NOW)
    pulled = {c[1] for c in api.calls}
    assert len(pulled) == len(collector.tenants_to_collect(con))   # every customer was still asked
    bad = con.execute("SELECT * FROM cases WHERE id='bad'").fetchone()
    assert bad is not None and bad["created_at"] is None and bad["assignee"] == ""


def test_store_failure_is_isolated_per_customer(con, monkeypatch):
    collector.pull_tenants(FakeApi(), con)
    ids = [t["id"] for t in collector.tenants_to_collect(con) if CASES.get(t["id"])]
    real = collector.store_case

    def store(con_, tid, c, fetched):
        if tid == ids[0]:
            raise ValueError("boom")
        real(con_, tid, c, fetched)
    monkeypatch.setattr(collector, "store_case", store)
    done, skipped = collector.pull_cases(FakeApi(), con, now=NOW)
    assert db.tenant_pull(con, ids[0], "cases")["last_status"].startswith("Couldn't store")
    assert done >= 1 and skipped >= 1


def test_empty_tenant_list_keeps_customers(con):
    collector.pull_tenants(FakeApi(), con)

    class Empty(FakeApi):
        def tenants(self):
            return []
    assert collector.run_job(Empty(), con, "tenants") is False
    assert con.execute("SELECT COUNT(*) FROM tenants WHERE status='gone'").fetchone()[0] == 0


def test_only_xdr_or_mdr_customers_are_asked(con):
    collector.pull_tenants(FakeApi(), con)
    api = FakeApi()
    collector.pull_cases(api, con, now=NOW)
    asked = {c[1] for c in api.calls}
    assert "t-flex-edr" not in asked and "t-fw-only" not in asked          # EDR only, firewall only
    assert {"t-flex-mdr", "t-flex-xdr", "t-term-mdr"} <= asked              # Flex and Term alike
    assert views.left_off(con)["no_xdr"] == 2


def test_everyone_asked_when_no_product_codes_known(con):
    collector.pull_tenants(FakeApi(), con)
    con.execute("UPDATE tenants SET products=''")
    assert "t-flex-edr" in {t["id"] for t in collector.tenants_to_collect(con)}
    assert views.left_off(con)["no_xdr"] == 0

"""Old and new API rows side by side on the pages and wallboards, using made-up data only."""
import datetime as dt

import pytest

from app import access, collector, config, db, display, fusion, rules, settings, views, wallboard
from tests.conftest import NOW, FakeApi
from tests.test_fusion import MOVED, MovedApi, fcase, fdet, moved, pull  # noqa: F401
from tests.test_pages import app_env, texts  # noqa: F401
from tests.test_roles_settings import as_user
from tests.test_users_audit import make_user
from tests.test_wallboard import LABELS


def new(df):
    return df[df["Source"] == "New API"]


def test_both_apis_in_one_table_and_the_old_rows_unchanged(filled):
    old_cases, old_dets = views.cases(filled, NOW), views.detections(filled, NOW)
    assert set(old_cases["Source"]) == set(old_dets["Source"]) == {"Old API"}
    pull(MovedApi(), filled)
    cases, dets = views.cases(filled, NOW), views.detections(filled, NOW)
    assert cases[cases["Source"] == "Old API"].reset_index(drop=True).equals(old_cases)
    kept = dets[dets["Source"] == "Old API"].reset_index(drop=True)
    assert kept.drop(columns="Score").equals(old_dets.drop(columns="Score")) and list(kept["Score"]) == list(old_dets["Score"])
    c = new(cases).iloc[0]
    assert len(new(cases)) == 1                                       # fc2 closed 89 days ago: left off
    assert (c["Severity"], c["Handled by"], c["Case ID"], c["Escalated"], c["Open"]) == ("high", "Sophos", "H-1", "", True)
    d = new(dets).iloc[0]
    assert list(new(dets)["Severity"]) == ["critical", "informational"]          # fd3 is 50 hours old
    assert (d["Rule"], d["Device"], d["MITRE tactic"], d["Score"]) == ("Strange process", "WKS-9", "T1059", 0.8)
    assert "secret-user" not in cases.to_csv() + dets.to_csv()


def test_hidden_customers_and_switched_off_fusion_show_nothing(moved, monkeypatch):  # noqa: F811
    monkeypatch.setattr(config, "FUSION_ENABLED", False)
    assert new(views.cases(moved, NOW)).empty and new(views.detections(moved, NOW)).empty
    assert not views.wall(moved, "cases", NOW)["both"]
    monkeypatch.setattr(config, "FUSION_ENABLED", True)
    assert not new(views.cases(moved, NOW)).empty
    db.save_tenant_setting(moved, MOVED, True, "auto", "tester")
    assert new(views.cases(moved, NOW)).empty and new(views.detections(moved, NOW)).empty


@pytest.mark.parametrize("closed_at,status,updated,is_open,visible", [
    (None, "open", 0, True, True), (None, "", 100, True, True), (None, "closed", 1, False, True),
    (None, "Closed", 30, False, False), (3, "", 0, False, True), (30, "closed", 0, False, False),
    (30, "Open", 0, True, True), (100, "In Progress", 0, True, True)])            # reopened, old closing time left
def test_open_and_recently_closed(closed_at, status, updated, is_open, visible):
    def ago(days):
        return None if days is None else (NOW - dt.timedelta(days=days)).isoformat()
    case = {"closed_at": ago(closed_at), "status": status, "updated_at": ago(updated)}
    assert (rules.new_case_is_open(case), rules.new_case_visible(case, NOW)) == (is_open, visible)


def test_words_for_severity_and_handler():
    assert [rules.new_case_severity(n) for n in (10, 8, 6, 4, 2, None)] == \
        ["critical", "high", "medium", "low", "informational", "informational"]
    assert rules.handled_label("PROVIDER") == config.LABEL_HANDLED_SOPHOS
    assert rules.handled_label("CUSTOMER") == config.LABEL_HANDLED_SELF


def test_a_case_that_does_not_say_who_handles_it_is_never_filtered_away(filled):
    fusion.store_case(filled, MOVED, {**fcase("odd", 10), "managedBy": "PARTNER"}, "now")
    fusion.store_case(filled, MOVED, {**fcase("none", 10), "managedBy": None}, "now")
    fusion.store_case(filled, MOVED, {**fcase("ours", 10), "managedBy": "CUSTOMER"}, "now")
    before = views.wall(filled, "cases", NOW)["totals"]["critical"]
    df = views.handled_by(views.cases(filled, NOW), ["handled_sophos"])
    assert sorted(new(df)["Handled by"]) == ["-", "partner"] and before == 3          # and one from the old API
    assert len(new(views.handled_by(views.cases(filled, NOW), []))) == 3


def test_reopened_case_is_stored_and_kept(filled):
    long_ago = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=config.RETENTION_DAYS + 10)
    fusion.store_case(filled, MOVED, {**fcase("again", 10, closed=long_ago), "primaryStatus": {"name": "Open"}}, "now")
    fusion.store_case(filled, MOVED, fcase("done", 10, closed=long_ago), "now")
    collector.prune(filled)
    assert [r[0] for r in filled.execute("SELECT id FROM fusion_cases")] == ["again"]


@pytest.mark.parametrize("raw,score,word", [(0.9, 0.9, "critical"), ("0.9", 0.9, "critical"), (9, 9.0, "critical"),
                                            (None, None, "informational"), ("x", None, "informational"),
                                            (float("nan"), None, "informational"), (-1, None, "informational")])
def test_odd_scores(raw, score, word):
    assert fusion._score(raw) == score and rules.new_detection_severity(fusion._score(raw)) == word


def test_odd_case_severities_and_a_note_about_unreadable_ones(filled):
    assert [fusion._whole(v) for v in (10.0, "8", 7.5, True, 10 ** 30, None)] == [10, 8, None, None, None, None]

    class Blank(MovedApi):
        def fusion_cases(self, tid):
            return ([fcase("a", None), fcase("b", 10)], "") if tid == MOVED else ([], "")
    out = fusion.pull_cases(Blank(), filled, collector.tenants_to_collect(filled), NOW)
    assert "(1 without a severity we can read" in out[2]


def test_numbers_look_the_same_with_new_rows(moved):  # noqa: F811
    assert [views.number(v) for v in (9.0, 0.65, 0.0, None, 1234567.0)] == ["9", "0.65", "0", "", "1234567"]
    out = views.safe_csv(views.detections(moved, NOW)[["Source", "Score"]])
    assert "Old API,9\n" in out.replace("\r", "") and "New API,0.8" in out and ".0\n" not in out


def test_customers_with_data_go_first_unless_they_failed(moved):  # noqa: F811
    tenants = collector.tenants_to_collect(moved)
    api = MovedApi()
    fusion.pull_cases(api, moved, tenants, NOW + dt.timedelta(minutes=5), everyone=True)
    assert api.calls[0][1] == MOVED
    db.set_tenant_pull(moved, MOVED, "fusion_cases", False, "Network error", "2099-01-01T00:00:00Z")
    assert fusion.to_ask(moved, tenants, "fusion_cases", 5, everyone=True)[0]["id"] == MOVED       # few failed: still early
    moved.execute("INSERT OR IGNORE INTO fusion_tenants (tenant_id) SELECT id FROM tenants")
    for n, t in enumerate(tenants[:-1]):
        db.set_tenant_pull(moved, t["id"], "fusion_cases", False, "Network error", f"2099-01-0{n + 1}T00:00:00Z")
    queue = [t["id"] for t in fusion.to_ask(moved, tenants, "fusion_cases", 5, everyone=True)]
    assert queue == [tenants[i]["id"] for i in (-1, *range(len(tenants) - 1))]


def test_late_when_a_customer_with_data_was_not_reached(moved):  # noqa: F811
    now = dt.datetime.now(dt.timezone.utc)
    moved.execute("UPDATE fusion_tenants SET first_seen='2026-01-01T00:00:00Z'")
    db.finish_pull(moved, db.start_pull(moved, "fusion_cases"), True, 1, 0, "ok")
    db.set_tenant_pull(moved, MOVED, "fusion_cases", True, "ok", fusion._iso(now))
    assert not views.pull_status(moved, now)["fusion_cases"]["overdue"]
    db.set_tenant_pull(moved, MOVED, "fusion_cases", True, "ok", fusion._iso(now - dt.timedelta(minutes=50)))
    assert views.pull_status(moved, now)["fusion_cases"]["overdue"]
    db.set_tenant_pull(moved, MOVED, "fusion_cases", False, "Network error")            # failing doesn't silence it
    assert views.pull_status(moved, now)["fusion_cases"]["overdue"]
    db.set_tenant_pull(moved, MOVED, "fusion_cases", False, "HTTP 403 FORBIDDEN")       # refused: on Data status instead
    assert not views.pull_status(moved, now)["fusion_cases"]["overdue"]
    db.set_tenant_pull(moved, MOVED, "fusion_cases", False, "Network error")
    moved.execute("UPDATE fusion_tenants SET first_seen=?", (fusion._iso(now),))        # only just found
    assert not views.pull_status(moved, now)["fusion_cases"]["overdue"]
    moved.execute("UPDATE fusion_tenants SET first_seen='2026-01-01T00:00:00Z'")
    db.save_tenant_setting(moved, MOVED, True, "auto", "tester")                  # hidden: nobody is waiting for it
    assert not views.pull_status(moved, now)["fusion_cases"]["overdue"]


def test_cases_that_vanish_or_closed_long_ago_do_not_stay_open(filled):
    class Api(MovedApi):
        cases, why = [fcase("a"), fcase("b"), fcase("c")], ""

        def fusion_cases(self, tid):
            return (self.cases, self.why) if tid == MOVED else ([], "")
    api, tenants = Api(), collector.tenants_to_collect(filled)

    def left():
        fusion.pull_cases(api, filled, tenants, NOW, everyone=True)
        return {r[0] for r in filled.execute("SELECT id FROM fusion_cases")}
    assert left() == {"a", "b", "c"}
    api.cases, api.why = [fcase("a")], "Only 1 of 3 could be read"
    assert left() == {"a", "b", "c"}                                  # an incomplete answer removes nothing
    api.why = ""
    api.cases = [fcase("a"), fcase("b", closed=NOW - dt.timedelta(days=4000))]
    assert left() == {"a"}


def test_closed_without_a_closing_time_is_pruned(filled):
    fusion.store_case(filled, MOVED, {**fcase("x"), "primaryStatus": {"name": "closed"}, "updatedAt": "2020-01-01T00:00:00Z"}, "now")
    collector.prune(filled)
    assert filled.execute("SELECT COUNT(*) FROM fusion_cases").fetchone()[0] == 0


def test_same_words_for_both_handlers_hide_nothing(filled, monkeypatch):
    before = views.wall(filled, "cases", NOW)["total"]
    monkeypatch.setattr(config, "LABEL_HANDLED_SELF", config.LABEL_HANDLED_SOPHOS)
    assert views.wall(filled, "cases", NOW)["total"] == before > 0


def test_a_column_already_called_source(con):
    display.save_columns(con, "cases", [{"key": "Case", "label": "source", "show": True}], "pat")
    labels = [c["label"].lower() for c in display.columns(con, "cases")]
    assert len(labels) == len(set(labels)) and "source (new)" in labels


def test_names_without_the_new_api(con, monkeypatch):
    assert views.kind_name("cases") == "Cases (old API)"
    monkeypatch.setattr(config, "FUSION_ENABLED", False)
    assert views.kind_name("cases") == "Cases"
    assert "Source" not in [c["key"] for c in display.columns(con, "cases")]


def test_device_prefers_the_endpoint():
    def device(*things):
        d = {**fdet("x"), "source_entities": [{"subtype": k, "display_name": n} for k, n in things]}
        con = db.connect(":memory:")
        fusion.store_detection(con, "t", d, "now")
        return con.execute("SELECT device FROM fusion_detections").fetchone()[0]
    assert device(("User", "u"), ("ObservedHost", "far"), ("Endpoint", "PC-1")) == "PC-1"
    assert device(("ObservedHost", "far"), ("IpAddress", "10.0.0.1")) == "far"
    assert device(("EmailAddress", "a@example.com"), ("User", "u"), ("Sensor", "s")) == ""


def test_wallboards_count_both_and_warn_when_only_the_new_api_is_late(moved):  # noqa: F811
    w = views.wall(moved, "cases", NOW)
    assert w["totals"]["high"] == 2 and w["total"] == 5               # one more than from the old API alone
    assert views.wall(moved, "detections", NOW)["total"] == 7
    w.update(overdue=False, new_overdue=True, new_last_pulled="09:15")
    page = wallboard.page(w, LABELS)
    assert "Not up to date: cases (new API) last pulled 09:15." in page and "old API" not in page
    w.update(new_overdue=False)
    assert "Not up to date" not in wallboard.page(w, LABELS)


def test_new_api_is_late_only_after_its_waiting_time(con):
    now = dt.datetime.now(dt.timezone.utc)
    for kind in ("cases", "fusion_cases"):
        db.finish_pull(con, db.start_pull(con, kind), True, 1, 0, "ok")
    for minutes, old_late, new_late in ((10, False, False), (20, True, False), (50, True, True)):
        s = views.pull_status(con, now + dt.timedelta(minutes=minutes))
        assert (s["cases"]["overdue"], s["fusion_cases"]["overdue"]) == (old_late, new_late), minutes


def test_new_api_pull_steps_aside_but_not_for_ever(con):
    collector.tick(FakeApi(), con)
    con.commit()
    now = dt.datetime.now(dt.timezone.utc)
    con.execute("UPDATE pulls SET started=? WHERE kind != 'tenants'", (db.now(),))
    con.commit()
    assert collector._step_aside(con, "fusion_cases", now + dt.timedelta(minutes=6))      # cases are due
    assert not collector._step_aside(con, "fusion_cases", now + dt.timedelta(minutes=4))
    assert not collector._step_aside(con, "fusion_cases", now + dt.timedelta(minutes=31))
    assert not collector._step_aside(con, "cases", now + dt.timedelta(minutes=6))


def test_score_setting(con):
    spec = settings.BY_NAME["FUSION_SEVERITY_FROM"]
    assert settings.text(spec, config.FUSION_SEVERITY_FROM) == spec.default
    assert settings.parse(spec, " Critical=0.9, high = 0.7,medium=0.5,low=0.05") == \
        ([("critical", 0.9), ("high", 0.7), ("medium", 0.5), ("low", 0.05)], None)
    for bad in ("", "critical=0.8", "critical=0.6,high=0.8,medium=0.4,low=0.2", "critical=1.5,high=0.6,medium=0.4,low=0.2",
                "critical=0.8,high=0.6,medium=0.4,low=0", "critical=0.8,high=0.6,medium=0.4,low=0.2;x",
                "high=0.8,critical=0.6,medium=0.4,low=0.2", "critical=0.8,high=0.8,medium=0.4,low=0.2"):
        assert settings.parse(spec, bad)[1], bad
    old = config.FUSION_SEVERITY_FROM
    try:
        actor = {"username": "pat", "roles": ["settings_admin"]}
        assert settings.save(con, {"FUSION_SEVERITY_FROM": "critical=0.9,high=0.5,medium=0.4,low=0.2"}, actor) == []
        assert rules.new_detection_severity(0.55) == "high" and rules.new_detection_severity(0.85) == "high"
    finally:
        config.FUSION_SEVERITY_FROM = old


def test_saved_columns_gain_source(con):
    display.save_columns(con, "cases", [{"key": "Case", "label": "Title", "show": True}], "pat")
    assert {"key": "Source", "label": "Source", "show": True} in display.columns(con, "cases")


@pytest.mark.parametrize("page,key", [("page_cases", "case_source"), ("page_detections", "det_source")])
def test_pages_show_both_and_filter_by_source(app_env, monkeypatch, page, key):  # noqa: F811
    monkeypatch.setattr(access, "client_ip", lambda headers: "10.9.9.9")
    now = dt.datetime.now(dt.timezone.utc)
    for n in ("n1", "n2"):
        fusion.store_case(app_env, MOVED, fcase(n), db.now())
        fusion.store_detection(app_env, MOVED, {**fdet(n), "metadata": {
            "title": "New one", "severity": 0.9, "created_at": {"seconds": int(now.timestamp()) - 60}}}, db.now())
    app_env.execute("UPDATE detections SET time=?, severity=9", (db.now(),))
    app_env.commit()
    make_user("pat", roles=("viewer",))
    at = as_user("pat", page)
    assert not at.exception, at.exception
    assert set(at.dataframe[0].value["Source"]) == {"Old API", "New API"}
    at.multiselect(key=key).set_value(["New API"]).run()
    assert not at.exception and list(at.dataframe[0].value["Source"]) == ["New API"] * 2
    assert "secret-user" not in at.dataframe[0].value.to_csv() + texts(at)
    monkeypatch.setattr(config, "FUSION_ENABLED", False)
    at = as_user("pat", page)
    assert not at.exception and "Source" not in at.dataframe[0].value.columns

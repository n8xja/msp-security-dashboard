"""Tests for collecting from Sophos Fusion beside the classic APIs, using made-up data only."""
import datetime as dt

import pytest
import requests

from app import access, collector, config, db, fusion, showtenant, views
from app.sophos import FUSION, Sophos, SophosError
from tests.conftest import CASES, NOW, FakeApi
from tests.test_pages import app_env, texts  # noqa: F401
from tests.test_probe import FakeResponse
from tests.test_roles_settings import as_user
from tests.test_users_audit import make_user

MOVED = "t-flex-mdr"


def ts(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def fcase(cid, sev=8, closed=None, title="Odd sign-in"):
    return {"id": cid, "shortId": "H-1", "title": title, "severity": sev, "createdAt": ts(NOW - dt.timedelta(days=2)),
            "updatedAt": ts(NOW), "closedAt": closed and ts(closed), "managedBy": "PROVIDER", "detectionsCount": 3,
            "primaryStatus": {"name": "open"}, "primaryVerdict": None, "type": {"name": "incident"}}


def fdet(did, sev=0.8, ago=1, title="Strange process"):
    return {"id": did, "status": "OPEN", "sensor_types": ["ENDPOINT"], "attack_technique_ids": ["T1059"],
            "metadata": {"title": title, "severity": sev, "created_at": {"seconds": int((NOW - dt.timedelta(hours=ago)).timestamp())}},
            "source_entities": [{"subtype": "user", "display_name": "secret-user"}, {"subtype": "HOST", "display_name": "WKS-9"}],
            "target_entities": None}


class MovedApi(FakeApi):
    """One customer has moved to Fusion."""
    bad = {}

    def fusion_cases(self, tid):
        super().fusion_cases(tid)
        if tid in self.bad:
            raise self.bad[tid]
        return ([fcase("fc1"), fcase("fc2", 2, NOW - dt.timedelta(days=89))], "") if tid == MOVED else ([], "")

    def fusion_detections(self, tid, since, until):
        super().fusion_detections(tid, since, until)
        return ([fdet("fd1"), fdet("fd2", 0.15), fdet("fd3", 0.7, ago=50)], "") if tid == MOVED else ([], "")


@pytest.fixture
def moved(filled):
    pull(MovedApi(), filled)
    return filled


def pull(api, con, now=NOW, **kw):
    tenants = collector.tenants_to_collect(con)
    return fusion.pull_cases(api, con, tenants, now, **kw), fusion.pull_detections(api, con, tenants, now, **kw)


def asked(api, kind):
    return [c[1] for c in api.calls if c[0] == kind]


# ------------------------------------------------------------------ collecting --
def test_stores_fusion_beside_classic_without_touching_it(filled):
    before = [tuple(r) for t in ("cases", "detections") for r in filled.execute(f"SELECT * FROM {t} ORDER BY id")]
    pull(MovedApi(), filled)
    assert before == [tuple(r) for t in ("cases", "detections") for r in filled.execute(f"SELECT * FROM {t} ORDER BY id")]
    c = dict(filled.execute("SELECT * FROM fusion_cases WHERE id='fc1'").fetchone())
    assert (c["severity"], c["status"], c["managed_by"], c["closed_at"], c["verdict"]) == (8, "open", "PROVIDER", None, "")
    d = dict(filled.execute("SELECT * FROM fusion_detections WHERE id='fd1'").fetchone())
    assert (d["severity"], d["device"], d["techniques"], d["sensors"]) == (0.8, "WKS-9", "T1059", "ENDPOINT")
    assert d["time"].startswith((NOW - dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M"))
    assert [r[0] for r in filled.execute("SELECT tenant_id FROM fusion_tenants")] == [MOVED]


def test_moved_customers_are_always_asked_and_the_rest_take_turns(moved, monkeypatch):
    monkeypatch.setattr(config, "FUSION_CHECK_MINUTES", 60)
    turns = []
    for n in range(1, 13):
        api = FakeApi()
        fusion.pull_cases(api, moved, collector.tenants_to_collect(moved), NOW + dt.timedelta(minutes=5 * n))
        got = asked(api, "fusion_cases")
        assert MOVED in got and len(got) == 2
        turns += [i for i in got if i != MOVED]
    others = {t["id"] for t in collector.tenants_to_collect(moved)} - {MOVED}
    assert set(turns[:len(others)]) == others              # nobody waits longer than a full round
    api = FakeApi()
    pull(api, moved, everyone=True)
    assert set(asked(api, "fusion_cases")) == others | {MOVED}


def test_detections_whole_window_first_then_only_new_then_whole_again_daily(filled):
    whole, new = dt.timedelta(days=7), dt.timedelta(minutes=35)
    for after, back in ((0, whole), (5, new), (10, new), (24 * 60 + 5, whole)):
        now, api = NOW + dt.timedelta(minutes=after), MovedApi()
        pull(api, filled, now)
        since = [c[2] for c in api.calls if c[:2] == ("fusion_detections", MOVED)]
        assert since == [fusion._iso(now - back)], after
    api = MovedApi()
    pull(api, filled, now, everyone=True)                     # asked for: always the whole window
    assert {c[2] for c in api.calls if c[0] == "fusion_detections"} == {fusion._iso(now - whole)}


def test_old_dated_data_is_found_when_a_customer_moves_later(filled):
    for n in range(3):
        pull(FakeApi(), filled, NOW + dt.timedelta(minutes=5 * n))           # nothing there yet
    for n in range(4, 20):
        pull(MovedApi(), filled, NOW + dt.timedelta(minutes=5 * n))
    assert filled.execute("SELECT COUNT(*) FROM fusion_cases").fetchone()[0] == 2
    assert filled.execute("SELECT 1 FROM fusion_detections WHERE id='fd3'").fetchone()       # 50 hours old


def test_gives_way_to_a_due_classic_pull_and_the_rest_come_first_next_time(filled, monkeypatch):
    tenants = collector.tenants_to_collect(filled)
    monkeypatch.setattr(fusion, "MIN_SECONDS", 0)
    api = FakeApi()
    out = fusion.pull_cases(api, filled, tenants, NOW, give_way=lambda: len(api.calls) >= 2)
    assert out[:2] == (2, 0) and f"{len(tenants) - 2} more left" in out[2]
    second = FakeApi()
    fusion.pull_cases(second, filled, tenants, NOW + dt.timedelta(minutes=5), everyone=True)
    assert set(asked(second, "fusion_cases")[-2:]) == set(asked(api, "fusion_cases"))
    monkeypatch.setattr(fusion, "MIN_SECONDS", 45)                 # but it always gets a little time
    assert fusion.pull_cases(FakeApi(), filled, tenants, NOW, everyone=True, give_way=lambda: True) == (len(tenants), 0, "")


def test_collector_tells_fusion_when_a_classic_pull_is_due(con, monkeypatch):
    collector.tick(FakeApi(), con)
    monkeypatch.setattr(fusion, "MIN_SECONDS", 0)
    api = FakeApi()
    assert collector.run_job(api, con, "fusion_cases", "pat") and len(asked(api, "fusion_cases")) > 2     # nothing due
    con.execute("UPDATE pulls SET started='2020-01-01T00:00:00Z' WHERE kind='cases'")
    api = FakeApi()
    collector.run_job(api, con, "fusion_cases", "pat")
    assert asked(api, "fusion_cases") == []


def test_too_many_requests_stops_at_once_and_failing_customers_do_not_starve_the_rest(moved):
    tenants = collector.tenants_to_collect(moved)
    api = MovedApi()
    api.bad = {t["id"]: SophosError("HTTP 429", 429) for t in tenants}
    with pytest.raises(SophosError, match="fewer calls"):
        fusion.pull_cases(api, moved, tenants, NOW)
    assert len(api.calls) == 1
    moved.execute("INSERT OR IGNORE INTO fusion_tenants (tenant_id) SELECT id FROM tenants")      # all in Fusion
    bad, reached = {t["id"] for t in tenants[:3]}, set()
    for n in range(1, 8):
        api = MovedApi()
        api.bad = dict.fromkeys(bad, SophosError("Network error"))
        try:
            fusion.pull_cases(api, moved, tenants, NOW + dt.timedelta(minutes=5 * n))
        except SophosError:
            pass
        reached |= set(asked(api, "fusion_cases"))
    assert reached == {t["id"] for t in tenants}


def test_incomplete_answers_are_kept_but_read_again(filled):
    class Short(MovedApi):
        def fusion_detections(self, tid, since, until):
            rows, _ = super().fusion_detections(tid, since, until)
            return rows, "Only 3 of 900 could be read" if rows else ""
    pull(Short(), filled)
    assert filled.execute("SELECT COUNT(*) FROM fusion_detections").fetchone()[0] == 3
    p = db.tenant_pull(filled, MOVED, "fusion_detections")
    assert p["last_ok"] is None and "3 of 900" in p["last_status"]
    assert filled.execute("SELECT detections_full FROM fusion_tenants").fetchone()[0] is None


@pytest.mark.parametrize("trouble", ["short", "error"])
def test_a_window_too_big_to_read_never_blocks_what_is_new(filled, trouble):
    class Busy(MovedApi):
        big = False

        def fusion_detections(self, tid, since, until):
            rows, _ = super().fusion_detections(tid, since, until)
            if self.big and tid == MOVED:
                if since < fusion._iso(NOW - dt.timedelta(days=2)):
                    if trouble == "error":
                        raise SophosError("Sophos Fusion couldn't finish the detections search")
                    return rows[:1], "Only 10000 of 50000 could be read"
                return [fdet("newest")], ""
            return rows, ""
    pull(MovedApi(), filled)
    later = NOW + dt.timedelta(hours=25)
    api = Busy()
    api.big = True
    pull(api, filled, later)
    assert filled.execute("SELECT 1 FROM fusion_detections WHERE id='newest'").fetchone()
    assert db.tenant_pull(filled, MOVED, "fusion_detections")["last_ok"] == fusion._iso(later)
    api.calls.clear()
    pull(api, filled, later + dt.timedelta(minutes=15))                  # the big read isn't tried again until tomorrow
    assert len([c for c in api.calls if c[:2] == ("fusion_detections", MOVED)]) == 1


def test_long_closed_cases_stay_deleted_but_the_customer_is_listed(filled):
    class Old(MovedApi):
        def fusion_cases(self, tid):
            long_ago = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=config.RETENTION_DAYS + 5)
            return ([fcase("old", closed=long_ago)], "") if tid == MOVED else ([], "")
    fusion.pull_cases(Old(), filled, collector.tenants_to_collect(filled), NOW)
    assert filled.execute("SELECT COUNT(*) FROM fusion_cases").fetchone()[0] == 0
    assert filled.execute("SELECT tenant_id FROM fusion_tenants").fetchone()[0] == MOVED


def test_one_refusal_is_skipped_but_an_outage_stops_the_pull(filled):
    api = MovedApi()
    api.bad = {t["id"]: SophosError("HTTP 403 FORBIDDEN", 403) for t in collector.tenants_to_collect(filled)}
    (done, skipped, _), _ = pull(api, filled)
    assert done == 0 and skipped == len(api.bad) > 3
    api = MovedApi()
    api.bad = {t: SophosError("Network error calling Sophos: ConnectTimeout") for t in
               (x["id"] for x in collector.tenants_to_collect(filled))}
    with pytest.raises(SophosError, match="Stopped after 3 failures"):
        pull(api, filled, everyone=True)
    assert len(asked(api, "fusion_cases")) == 3


def test_a_graphql_refusal_is_about_one_customer(filled):
    api = MovedApi()
    api.bad = {t["id"]: SophosError("HTTP 200 with errors: FORBIDDEN", 200) for t in collector.tenants_to_collect(filled)}
    (done, skipped, _), _ = pull(api, filled)
    assert (done, skipped) == (0, len(api.bad))


def test_a_fusion_outage_leaves_classic_pulls_alone(con, monkeypatch):
    class Down(FakeApi):
        def fusion_cases(self, *a):
            raise SophosError("Network error")
        fusion_detections = fusion_cases
    assert collector.tick(Down(), con)[:3] == ["tenants", "cases", "detections"]
    s = views.pull_status(con)
    assert not s["cases"]["last_failed"] and s["fusion_cases"]["last_failed"] and s["fusion_detections"]["last_failed"]
    assert con.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == sum(len(v) for v in CASES.values())


def test_can_be_switched_off(con, monkeypatch):
    monkeypatch.setattr(config, "FUSION_ENABLED", False)
    api = MovedApi()
    db.request_pull(con, "all", "pat")
    assert collector.tick(api, con) == ["tenants", "cases", "detections"]
    assert not [c for c in api.calls if c[0].startswith("fusion")]
    assert "fusion_cases" not in views.pull_status(con)


def test_a_requested_pull_asks_everyone(moved):
    db.request_pull(moved, "fusion", "pat")
    api = MovedApi()
    collector.run_job(api, moved, "fusion_cases", "pat")
    assert len(asked(api, "fusion_cases")) == len(collector.tenants_to_collect(moved))
    assert set(db.take_requests(moved, db.FUSION_KINDS)) == set(db.FUSION_KINDS)


def test_odd_records_do_not_stop_the_pull(filled):
    class Odd(MovedApi):
        def fusion_cases(self, tid):
            return [{"id": "x", "severity": "high", "primaryStatus": "open", "createdAt": 5, "title": None}], ""

        def fusion_detections(self, tid, since, until):
            return [{"id": "y", "metadata": {"severity": 7, "created_at": {"seconds": "soon"}}, "sensor_types": [1, None],
                     "source_entities": [None, {"subtype": 3}]}, {"id": "z", "metadata": None}], ""
    (done, skipped, _), (d2, s2, _) = pull(Odd(), filled)
    assert skipped == s2 == 0 and done and d2
    assert filled.execute("SELECT COUNT(*) FROM fusion_detections WHERE severity IS NULL").fetchone()[0] == 2 * d2


def test_a_record_that_cannot_be_stored_leaves_the_others(filled):
    class Broken(MovedApi):
        def fusion_cases(self, tid):
            return [fcase("ok1"), fcase("bad", title="\ud800"), {**fcase("big"), "severity": 10 ** 30}, {}], ""
    (done, skipped, note), _ = pull(Broken(), filled)
    assert done and not skipped and note == f"({2 * done} odd records left out)"
    assert {r[0] for r in filled.execute("SELECT id FROM fusion_cases")} == {"ok1", "big"}


def test_an_existing_database_gains_the_fusion_tables(tmp_path):
    path = tmp_path / "old.db"
    con = db.connect(path)
    con.executescript("DROP TABLE fusion_tenants; DROP TABLE fusion_cases; DROP TABLE fusion_detections;")
    con.execute("INSERT INTO cases (tenant_id, id, name) VALUES ('t', 'c', 'kept')")
    con.commit()
    con.close()
    con = db.connect(path)
    assert con.execute("SELECT name FROM cases").fetchone()[0] == "kept"
    assert con.execute("SELECT COUNT(*) FROM fusion_cases").fetchone()[0] == 0


def test_prune_keeps_open_cases(moved):
    collector.prune(moved, NOW + dt.timedelta(days=config.RETENTION_DAYS + 1))
    assert [r[0] for r in moved.execute("SELECT id FROM fusion_cases")] == ["fc1"]
    assert moved.execute("SELECT COUNT(*) FROM fusion_detections").fetchone()[0] == 0


def test_severity_words_follow_sophos_bands():
    want = {1: "critical", 0.8: "critical", 0.799: "high", 0.6: "high", 0.4: "medium", 0.2: "low", 0.199: "informational",
            0: "informational", None: "informational"}
    assert {k: fusion.severity(k) for k in want} == want
    assert fusion._score(0.800000011920929) == 0.8


# ------------------------------------------------------------- the Sophos client --
class Session:
    """A made-up Fusion with this many cases and detections."""

    def __init__(self, n=0, status="OK", short=0):
        self.n, self.status, self.short, self.sent = n, status, short, []

    def post(self, *a, **k):
        return FakeResponse(200, {"access_token": "tok", "expires_in": 3600})

    def request(self, method, url, headers=None, params=None, json=None, timeout=None, **options):
        assert url == FUSION and options == {"allow_redirects": False} and "X-Partner-ID" not in headers
        self.sent.append(json)
        v, rows = json["variables"], [{"id": str(i)} for i in range(self.n - self.short)]
        if "a" in v:
            p = v["a"]["pagination"]["offset"]
            page = rows[(p["page"] - 1) * p["perPage"]:p["page"] * p["perPage"]]
            return FakeResponse(200, {"data": {"cases": {"totalCount": self.n, "cases": page}}})
        page = rows[v["in"]["offset"]:v["in"]["offset"] + v["in"]["limit"]]
        return FakeResponse(200, {"data": {"detectionSearch": {
            "status": self.status, "alerts": {"total_results": self.n, "list": page or None}}}})


def api(session):
    return Sophos("id", "secret", session=session, sleep=lambda s: None)


def test_client_reads_every_page_and_says_when_it_could_not():
    s = Session(1200)
    rows, why = api(s).fusion_detections("t", "A", "B")
    assert len(rows) == 1200 and why == "" and len(s.sent) == 3
    assert "earliest='A' latest='B'" in s.sent[0]["variables"]["in"]["cql_query"]
    rows, why = api(Session(250)).fusion_cases("t")
    assert len(rows) == 250 and why == ""
    assert api(Session(0)).fusion_detections("t", "A", "B") == ([], "") == api(Session(0)).fusion_cases("t")
    rows, why = api(Session(700, short=10)).fusion_detections("t", "A", "B")
    assert len(rows) == 690 and why == "Only 690 of 700 could be read"
    s = Session(50000)
    rows, why = api(s).fusion_detections("t", "A", "B")
    assert len(rows) == 10000 and "of 50000" in why and len(s.sent) == 20


def test_client_sends_only_queries_and_refuses_unfinished_searches():
    s = Session(1)
    api(s).fusion_cases("t")
    api(s).fusion_detections("t", "A", "B")
    assert all(b["query"].startswith("query ") for b in s.sent)
    for status in ("FAILED", "partial"):
        with pytest.raises(SophosError, match="couldn't finish"):
            api(Session(1, status)).fusion_detections("t", "A", "B")


@pytest.mark.parametrize("answer", [FakeResponse(429, {}), requests.ConnectTimeout()])
def test_client_never_waits_and_retries_for_fusion(answer):
    class Busy(Session):
        def request(self, *a, **k):
            self.sent.append(1)
            if isinstance(answer, Exception):
                raise answer
            return answer
    s, waits = Busy(), []
    client = Sophos("id", "secret", session=s, sleep=waits.append)
    for ask in (lambda: client.fusion_cases("t"), lambda: client.fusion_detections("t", "A", "B")):
        with pytest.raises(SophosError):
            ask()
    assert len(s.sent) == 2 and waits == []


# ---------------------------------------------------------------------- pages --
def test_fusion_customers_table(moved):
    row = views.fusion_tenants(moved, NOW).iloc[0].to_dict()
    assert row["Customer"] == "Flex MDR Co" and row["Open Fusion cases"] == 1 and row["Closed Fusion cases"] == 1
    assert row["Fusion detections, 24 h"] == 2 and row["High or critical, 24 h"] == 1
    db.save_tenant_setting(moved, MOVED, True, "auto", "tester")
    assert views.fusion_tenants(moved, NOW).empty                      # hidden customers stay hidden


def test_data_status_lists_fusion_customers_and_other_pages_do_not_change(app_env, monkeypatch):  # noqa: F811
    before = views.cases(app_env).to_json(), views.detections(app_env).to_json(), str(views.wall(app_env, "cases"))
    pull(MovedApi(), app_env)
    db.finish_pull(app_env, db.start_pull(app_env, "fusion_cases"), False, 0, 0, "Stopped after 3 failures")
    assert before == (views.cases(app_env).to_json(), views.detections(app_env).to_json(), str(views.wall(app_env, "cases")))
    monkeypatch.setattr(access, "client_ip", lambda headers: "10.9.9.9")
    make_user("pat", roles=("viewer", "data_operator"))
    page = as_user("pat", "page_status")
    assert not page.exception
    assert any("Customers seen in Sophos Fusion (1)" in s.value for s in page.subheader)
    assert any("Fusion cases pull failed" in w.value for w in page.warning)
    assert "secret-user" not in texts(page) + "".join(d.value.to_json() for d in page.dataframe)
    page.button(key="pull-fusion").click().run()
    assert not page.exception and set(db.pending_requests(app_env)) == set(db.FUSION_KINDS)


def test_show_tenant_prints_fusion_without_user_names(moved, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["x", "Flex MDR"])
    assert showtenant.main() == 0
    out = capsys.readouterr().out
    assert "Strange process  on WKS-9" in out and "Kinds of things these detections name: user 3, HOST 3" in out
    assert "secret-user" not in out

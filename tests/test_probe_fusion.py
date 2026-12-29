"""Tests for the Sophos Fusion probe, using made-up data only."""
import datetime as dt
import pathlib
import re

import pytest

from app import config, probe, probe_fusion
from app.sophos import FUSION, SophosError
from test_probe import CUSTOMER, HOST, SECRET, TENANT_A, TENANT_B, FakeResponse, FakeSession, make_api

NOW = dt.datetime.now(dt.timezone.utc)
RECENT = (NOW - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
UNREADABLE = "tenant-unreadable"


class FusionSession(FakeSession):
    """TENANT_A has moved to Fusion, TENANT_B hasn't. mode: 'ok', 'refused' (401) or 'partner' (needs that header)."""

    def __init__(self, mode="ok"):
        super().__init__()
        self.mode, self.sent, self.tokens = mode, [], 0

    def post(self, *a, **k):
        self.tokens += 1
        return super().post(*a, **k)

    def request(self, method, url, headers=None, params=None, json=None, timeout=None, **options):
        self.options = options
        if url.endswith("/partner/v1/tenants"):
            host = "https://api-us01.central.sophos.com"
            return FakeResponse(200, {"items": [
                {"id": TENANT_B, "name": "Term Only Co", "status": "active", "apiHost": host, "products": [{"code": "XDR-MSP"}]},
                {"id": TENANT_A, "name": CUSTOMER, "status": "active", "apiHost": host, "products": [{"code": "NEWMDR-MSP"}]},
                {"id": "fw", "name": "Firewall Co", "status": "active", "apiHost": host, "products": [{"code": "FW-XGS"}]},
            ], "pages": {"total": 1}})
        if url != FUSION:
            return super().request(method, url, headers, params, json, timeout)
        self.sent.append((headers, json))
        if self.mode == "refused" or (self.mode == "partner" and "X-Partner-ID" not in headers):
            return FakeResponse(401, {"error": "Unauthorized", "message": CUSTOMER})
        if headers["X-Tenant-ID"] == UNREADABLE:
            return FakeResponse(403, {"error": "forbidden"})
        moved, q = headers["X-Tenant-ID"] == TENANT_A, json["query"]
        if "__type" in q:
            return FakeResponse(200, {"data": {"__type": {"fields": [{"name": "id"}, {"name": "shortId"}]}}})
        if "assigneeId" in q:
            return FakeResponse(200, {"data": None, "errors": [
                {"message": 'Cannot query field "assigneeId" on type "Case". ' + CUSTOMER}]})
        if "detectionsCount" in q:
            return FakeResponse(200, {"errors": [{"message": CUSTOMER, "extensions": {"code": "FORBIDDEN"}}]})
        if "detectionSearch" in q:
            rows = [{"id": "det-9", "status": "OPEN", "metadata": {"severity": s, "created_at": {"seconds": 1}}}
                    for s in (0.8, 0.8, 0.3)] if moved else []
            return FakeResponse(200, {"data": {"detectionSearch": {
                "status": "OK", "alerts": {"total_results": len(rows), "list": rows}}}})
        rows = [{"id": "H-1", "severity": 8, "createdAt": RECENT, "updatedAt": RECENT, "managedBy": "PROVIDER",
                 "primaryStatus": {"name": f"{CUSTOMER} special"}, "type": {"name": "investigation"}}] if moved else []
        return FakeResponse(200, {"data": {"cases": {"totalCount": len(rows), "cases": rows}}})


def run(session, wanted=""):
    lines = []
    code = probe_fusion.run_fusion(make_api(session), probe.Report(lines.append), wanted, sleep=lambda s: None)
    return code, "\n".join(lines)


def test_reports_access_data_fields_and_severity():
    code, out = run(FusionSession())
    assert code == 0
    assert "2 of 3" in out                                   # the firewall-only customer isn't asked
    assert "doesn't know: NEWMDR-MSP 1" in out
    assert "OK, using tenant header only" in out
    assert "customers with Fusion data 1 of 2 asked" in out
    assert "has data: 1" in out and "answered, but empty: 1" in out
    assert "0.3-0.4 1, 0.8-0.9 2" in out
    assert "values of managedBy: provider 1" in out
    assert "newest is 1 days old" in out
    assert "field assigneeId: HTTP 200 with errors: Sophos doesn't know 'assigneeId'" in out
    assert "field detectionsCount: HTTP 200 with errors: FORBIDDEN" in out
    assert "schema fields of Case: id, shortId" in out


def test_never_prints_customer_data_ids_or_secrets():
    for mode in ("ok", "refused", "partner"):
        _, out = run(FusionSession(mode))
        for private in (SECRET, CUSTOMER, HOST, TENANT_A, TENANT_B, "partner-1", "H-1", "det-9", "Ransomware"):
            assert private not in out


def test_refused_key_stops_early_without_signing_in_again():
    s = FusionSession("refused")
    code, out = run(s)
    assert code == 1 and "Fusion NOT reachable with this key" in out and "HTTP 401" in out
    assert len(s.sent) == 8 and s.tokens == 1                # 2 customers, 2 header styles, 2 calls each


def test_partner_header_is_used_when_only_that_works():
    s = FusionSession("partner")
    code, out = run(s)
    assert code == 0 and "using tenant + partner header" in out
    assert s.sent[-1][0]["X-Partner-ID"] == "partner-1"


def test_one_refused_customer_does_not_stop_the_rest():
    s = FusionSession()
    rep, api = probe.Report(lambda x: None), make_api(s)
    f = probe_fusion.Fusion(api, lambda x: None)
    rows = probe_fusion.survey(f, [{"id": UNREADABLE}, {"id": TENANT_A}], rep, NOW)
    assert [r[1:] for r in rows] == [(None, None), (1, 3)]


def test_looks_past_refused_customers_before_giving_up():
    s, lines = FusionSession(), []
    f = probe_fusion.Fusion(make_api(s), lambda x: None)
    assert probe_fusion.check_access(f, [{"id": UNREADABLE}] * 5 + [{"id": TENANT_A}], probe.Report(lines.append), NOW)
    s, lines = FusionSession(), []
    f = probe_fusion.Fusion(make_api(s), lambda x: None)
    assert not probe_fusion.check_access(f, [{"id": UNREADABLE}] * 50, probe.Report(lines.append), NOW)
    assert "(20)" in lines[-1] and len(s.sent) == 3 * 4 + 17 * 2


def test_unexpected_values_fields_and_errors_are_never_printed():
    private = ("AcmeCorp", "jsmith", "DC01-ACME", "dc01.acme.local", "203.0.113.9", TENANT_B)

    class Hostile(FusionSession):
        def request(self, method, url, **kw):
            r = super().request(method, url, **kw)
            if url != FUSION:
                return r
            q, body = kw["json"]["query"], r._body
            if "closedAt" in q:
                return FakeResponse(200, {"errors": [{"message": 'Cannot query field "AcmeCorp" on type "jsmith"',
                                                      "extensions": {"code": "dc01.acme.local"}}]})
            if "sensor_types" in q:
                return FakeResponse(403, {"error": TENANT_B})
            for c in ((body.get("data") or {}).get("cases") or {}).get("cases", []):
                c.update(AcmeCorp=1, managedBy="jsmith", primaryStatus={"name": "AcmeCorp"}, type={"name": "DC01-ACME"},
                         createdAt="0001-01-01T00:00:00+23:00")
            s = (body.get("data") or {}).get("detectionSearch")
            if s:
                s["status"] = "AcmeCorp"
                for d in s["alerts"]["list"]:
                    d.update(status="203.0.113.9", AcmeCorp=2)
            return r
    code, out = run(Hostile())
    assert code == 0 and "<other>" in out and "other code" in out
    assert not [p for p in private if p in out]


def test_keeps_from_hammering_sophos_when_rate_limited():
    class Busy(FusionSession):
        def request(self, method, url, **kw):
            if url == FUSION:
                self.sent.append(1)
                return FakeResponse(429, {"error": "tooManyRequests"})
            return super().request(method, url, **kw)
    s = Busy()
    code, out = run(s)
    assert code == 1 and "Not a refusal of the key" in out and "REFUSED" not in out
    assert len(s.sent) == 3 * 8


def test_fusion_calls_follow_no_redirects_and_classic_calls_are_unchanged():
    s = FusionSession()
    api = make_api(s)
    api.fusion_query(TENANT_A, probe_fusion.CASES_COUNT)
    assert s.options == {"allow_redirects": False}
    api.tenants()
    assert s.options == {}


def test_classic_401_still_signs_in_again():
    s = FusionSession()
    real, first = s.request, []

    def expired_once(method, url, **kw):
        if not first:
            first.append(1)
            return FakeResponse(401, {"error": "Unauthorized"})
        return real(method, url, **kw)
    s.request = expired_once
    assert make_api(s).whoami()["idType"] == "partner" and s.tokens == 2


def test_chosen_tenant_only():
    s = FusionSession()
    run(s, TENANT_A)
    assert {h["X-Tenant-ID"] for h, _ in s.sent} == {TENANT_A}
    assert run(FusionSession(), "nope")[0] == 2


def test_only_read_queries_and_nothing_private_is_asked_for():
    s = FusionSession()
    run(s)
    for _, body in s.sent:
        assert body["query"].startswith("query ")
        assert not re.search(r"mutation|title|display_name|raw|entities \{ id|comment", body["query"])
    api = make_api(s)
    for bad in ("mutation X { a }", "query A { a } mutation B { b }", "subscription S { a }", "{ a }"):
        before = len(s.sent)
        with pytest.raises(SophosError, match="Only read-only"):
            api.fusion_query(TENANT_A, bad)
        assert len(s.sent) == before


def test_severity_bands_keep_edges_and_odd_values():
    b = probe_fusion.severity_bands([0, 0.6, 0.6000000238418579, 0.7, 1, 1.0, None, "x", True, 8])
    assert b == {"0.0-0.1": 1, "0.6-0.7": 2, "0.7-0.8": 1, "0.9-1.0": 2, "<other>": 4}


def test_survey_is_capped():
    s = FusionSession()
    f, lines = probe_fusion.Fusion(make_api(s), lambda x: None), []
    probe_fusion.survey(f, [{"id": TENANT_B}] * 70, probe.Report(lines.append), NOW)
    assert "60 (10 more not asked)" in lines[0]


def test_command_line_option_runs_the_fusion_check(monkeypatch):
    seen = []
    monkeypatch.setattr(config, "check", lambda: [])
    monkeypatch.setattr(probe, "Sophos", lambda: "api")
    monkeypatch.setattr(probe, "run_fusion", lambda api, rep, wanted: seen.append("first") or 0)
    monkeypatch.setattr(probe, "run_compare", lambda api, rep, wanted: seen.append("second") or 0)
    assert probe.main(["--fusion"]) == 0 and probe.main(["--fusion-compare"]) == 0 and seen == ["first", "second"]
    script = pathlib.Path(probe.__file__).parents[1].joinpath("probe-api.sh").read_text()
    assert "--fusion) MODE=(python -m app.probe --fusion); OUT=probe-fusion-output.txt" in script
    assert "probe-fusion-output.txt" in pathlib.Path(probe.__file__).parents[1].joinpath(".gitignore").read_text()

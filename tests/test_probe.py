"""Tests for the API probe and the Sophos client, using made-up data only."""
import json

import pytest

from app import config, probe
from app.sophos import Sophos, SophosError

SECRET = "super-secret-value-123"
CUSTOMER = "Acme Dental Group"
HOST = "WKS-RECEPTION-01"
TENANT_A = "11111111-2222-3333-4444-555555555555"
TENANT_B = "66666666-7777-8888-9999-000000000000"


class FakeResponse:
    def __init__(self, status, body=None):
        self.status_code = status
        self._body = body
        self.content = b"" if body is None else json.dumps(body).encode()

    def json(self):
        if self._body is None:
            raise ValueError("no body")
        return self._body


class FakeSession:
    """Answers like Sophos would, from a small table of made-up responses."""

    def __init__(self, cases_status=200, detections_status=201, polls_before_finish=1):
        self.cases_status = cases_status
        self.detections_status = detections_status
        self.polls_left = polls_before_finish
        self.calls = []

    def post(self, url, data=None, timeout=None):
        self.calls.append(("POST", url))
        return FakeResponse(200, {"access_token": "tok", "expires_in": 3600})

    def request(self, method, url, headers=None, params=None, json=None, timeout=None):
        self.calls.append((method, url, dict(params or {})))
        if url.endswith("/whoami/v1"):
            return FakeResponse(200, {"id": "partner-1", "idType": "partner"})
        if url.endswith("/partner/v1/tenants"):
            return FakeResponse(200, {"items": [
                {"id": TENANT_A, "name": CUSTOMER, "billingType": "usage", "status": "active", "managed": True,
                 "dataRegion": "us01", "apiHost": "https://api-us01.central.sophos.com",
                 "products": [{"code": "MDRCOMPLETE", "quantity": 10}]},
                {"id": TENANT_B, "name": "Term Only Co", "billingType": "term", "status": "active",
                 "managed": True, "dataRegion": "eu01", "apiHost": "https://api-eu01.central.sophos.com"},
            ], "pages": {"current": 1, "size": 100, "total": 1, "maxSize": 100}})
        if url.endswith("/licenses/v1/licenses"):
            return FakeResponse(200, {"licenses": [
                {"type": "usage", "product": {"code": "MDRCOMPLETE", "name": "MDR Complete"}}]})
        if url.endswith("/cases/v1/cases"):
            if self.cases_status != 200:
                return FakeResponse(self.cases_status, {"error": "forbidden", "message": f"{CUSTOMER} denied"})
            if (params or {}).get("status") == "new":
                return FakeResponse(400, {"error": "badRequest"})
            return FakeResponse(200, {"items": [
                {"id": "case-1", "name": f"Ransomware on {HOST}", "severity": "high", "status": "investigating",
                 "type": "active_threat", "managedBy": "sophos", "assignee": {"name": "Pat Example"}},
                {"id": "case-2", "name": "Odd login", "severity": "low", "status": "new",
                 "type": "investigation", "managedBy": "self"},
            ], "pages": {"current": 1, "size": 50, "total": 1}})
        if url.endswith("/detections/v1/queries/detections"):
            if self.detections_status not in (200, 201):
                return FakeResponse(self.detections_status, {"error": "forbidden"})
            return FakeResponse(201, {"id": "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0", "status": "pending", "result": "notAvailable"})
        if url.endswith("/detections/v1/queries/detections/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"):
            if self.polls_left > 0:
                self.polls_left -= 1
                return FakeResponse(200, {"id": "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0", "status": "pending", "result": "notAvailable"})
            return FakeResponse(200, {"id": "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0", "status": "finished", "result": "succeeded"})
        if url.endswith("/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0/results"):
            return FakeResponse(200, {"items": [
                {"id": "det-1", "severity": 8, "type": "Process", "device": {"entity": HOST},
                 "detectionLicenses": ["XDR"]}], "pages": {"current": 1}})
        return FakeResponse(404, {"error": "notFound"})


def make_api(session):
    return Sophos("client-id", SECRET, session=session, sleep=lambda s: None)


def run_probe(session, wanted=""):
    lines = []
    code = probe.run(make_api(session), probe.Report(lines.append), wanted)
    return code, "\n".join(lines)


def test_probe_success_prints_shapes_and_categories():
    code, out = run_probe(FakeSession())
    assert code == 0
    assert "cases OK, detections OK" in out
    assert "[].severity: str" in out
    assert "severity: high 1, low 1" in out
    assert "managedBy: sophos 1, self 1" in out
    assert "MDRCOMPLETE: 1" in out
    assert "usage | MDRCOMPLETE | MDR Complete" in out
    assert "option status=new: HTTP 400 badRequest" in out
    assert "option pageSize=100: accepted" in out


def test_probe_never_prints_customer_data_or_secrets():
    for session in (FakeSession(), FakeSession(cases_status=403, detections_status=403)):
        _, out = run_probe(session)
        for private in (SECRET, CUSTOMER, HOST, "Pat Example", "Ransomware", TENANT_A, TENANT_B, "case-1"):
            assert private not in out


def test_probe_reports_forbidden_and_tries_other_tenants():
    code, out = run_probe(FakeSession(cases_status=403, detections_status=403))
    assert code == 1
    assert "FAILED: HTTP 403 forbidden" in out
    assert "4.2 Test tenant" in out          # moved on to the next tenant
    assert "cases NOT reachable, detections NOT reachable" in out


def test_probe_prefers_managed_flex_tenant_and_honours_chosen_tenant():
    tenants = [{"id": "b", "billingType": "term", "status": "active", "managed": True},
               {"id": "c", "billingType": "usage", "status": "suspended", "managed": True},
               {"id": "a", "billingType": "usage", "status": "active", "managed": True}]
    assert [t["id"] for t in probe.pick_tenants(tenants)] == ["a", "b", "c"]
    assert [t["id"] for t in probe.pick_tenants(tenants, "c")] == ["c"]
    assert probe.pick_tenants(tenants, "zzz") == []


def test_detections_query_waits_then_reads_results():
    s = FakeSession(polls_before_finish=2)
    run, results = make_api(s).detections_query(TENANT_A, "https://api-us01.central.sophos.com", {})
    assert run["status"] == "finished" and len(results["items"]) == 1
    polls = [c for c in s.calls if c[1].endswith("/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0")]
    assert len(polls) == 3


def test_retries_on_rate_limit_then_succeeds():
    s = FakeSession()
    real = s.request
    state = {"n": 0}

    def flaky(method, url, **kw):
        if url.endswith("/whoami/v1") and state["n"] < 2:
            state["n"] += 1
            return FakeResponse(429, {"error": "tooManyRequests"})
        return real(method, url, **kw)
    s.request = flaky
    assert make_api(s).whoami()["idType"] == "partner"


def test_non_partner_credential_is_refused():
    s = FakeSession()
    s.request = lambda *a, **k: FakeResponse(200, {"id": "x", "idType": "tenant"})
    with pytest.raises(SophosError, match="not a partner"):
        make_api(s).whoami()


def test_missing_credentials_are_refused():
    with pytest.raises(SophosError):
        Sophos("paste-the-client-id-here", "x")


def test_settings_check(monkeypatch):
    monkeypatch.setattr(config, "SOPHOS_CLIENT_ID", "paste-the-client-id-here")
    monkeypatch.setattr(config, "SOPHOS_CLIENT_SECRET", "")
    monkeypatch.setattr(config, "SOPHOS_CREDENTIAL_CREATED", "12/03/2026")
    monkeypatch.setattr(config, "PROBE_TENANT_ID", "not-a-uuid")
    problems = config.check()
    assert len(problems) == 4
    assert config.credential_state(SECRET) == "set"
    assert all(SECRET not in p for p in problems)


def test_shape_hides_data_like_keys_and_raw_data():
    record = [{"severity": "high",
               "loggedOnUsers": {"user@example.com": 1, "WKS-RECEPTION-01": 2},
               "byIp": {"10.0.0.5": 1},
               "rawData": {"commandLine": "C:/Users/jsmith/AcmePayroll.exe"},
               "process": {"type": "C:/Users/jsmith/AcmePayroll.exe"}}]
    lines = []
    rep = probe.Report(lines.append)
    rep.fields(record, "fields")
    rep.values(record + [{"severity": CUSTOMER, "type": "C:/x y"}], probe.DETECTION_CATEGORIES)
    out = "\n".join(lines)
    for private in ("jsmith", "WKS-RECEPTION", "10.0.0.5", "AcmePayroll", CUSTOMER):
        assert private not in out
    assert "[].loggedOnUsers: <map: 2 keys>" in out
    assert "[].rawData: <not shown>" in out
    assert "severity: high 1, <other> 1" in out


def test_many_distinct_values_are_only_counted():
    items = [{"type": f"kind{i}"} for i in range(30)]
    lines = []
    probe.Report(lines.append).values(items, ("type",))
    assert "30 different values (not listed)" in "\n".join(lines)


def test_error_text_from_sophos_is_not_echoed():
    s = FakeSession(cases_status=403)
    _, out = run_probe(s)
    assert "forbidden" in out and CUSTOMER not in out
    s2 = FakeSession()
    s2.request = lambda *a, **k: FakeResponse(403, {"error": f"Tenant {CUSTOMER} has disabled access"})
    with pytest.raises(SophosError) as e:
        make_api(s2).whoami()
    assert CUSTOMER not in str(e.value) and "HTTP 403" in str(e.value)


def test_token_only_sent_to_sophos_hosts():
    s = FakeSession()
    api = make_api(s)
    for bad in ("http://api-us01.central.sophos.com", "https://evil.example.com", None,
                "https://api-us01.central.sophos.com.evil.com"):
        with pytest.raises(SophosError, match="isn't a Sophos address"):
            api.cases_page(TENANT_A, bad)
    assert not any("evil" in str(c[1]) for c in s.calls)


def test_detections_post_is_not_retried_on_server_error():
    s = FakeSession()
    real = s.request

    posts = []

    def broken(method, url, **kw):
        if method == "POST":
            posts.append(url)
            return FakeResponse(503, {"error": "unavailable"})
        return real(method, url, **kw)
    s.request = broken
    with pytest.raises(SophosError, match="HTTP 503"):
        make_api(s).detections_query(TENANT_A, "https://api-us01.central.sophos.com", {})
    assert len(posts) == 1


def test_unexpected_error_never_shows_traceback(monkeypatch):
    lines = []
    rep = probe.Report(lines.append)
    monkeypatch.setattr(probe, "Report", lambda: rep)
    monkeypatch.setattr(config, "check", lambda: [])
    monkeypatch.setattr(probe, "Sophos", lambda: object())
    monkeypatch.setattr(probe, "run", lambda *a: (_ for _ in ()).throw(KeyError(CUSTOMER)))
    assert probe.main() == 3
    assert "KeyError" in lines[-1] and CUSTOMER not in "\n".join(lines)

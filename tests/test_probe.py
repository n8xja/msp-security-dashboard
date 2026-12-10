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


# ------------------------------------------------------------ firewall probe --
SERIAL = "X2310ABCDEF99"
FW_ID = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb"
GROUP_ID = "cccccccc-1111-2222-3333-dddddddddddd"
PUBLIC_IP = "203.0.113.45"


class FakeFirewallSession(FakeSession):
    """Firewall answers, made up. firmware_status: what the empty permission check returns."""

    def __init__(self, firmware_status=400, alerts_status=200, firewalls_status=200):
        super().__init__()
        self.firmware_status = firmware_status
        self.alerts_status = alerts_status
        self.firewalls_status = firewalls_status
        self.bodies = []

    def request(self, method, url, headers=None, params=None, json=None, timeout=None):
        if url.endswith("/licenses/v1/licenses/firewalls"):
            self.calls.append((method, url, dict(params or {})))
            return FakeResponse(200, {"items": [
                {"serialNumber": SERIAL, "model": "XGS136", "modelType": "hardware", "owner": {"type": "organization"},
                 "tenant": {"id": TENANT_A}, "lastSeenAt": "2026-12-09T10:00:00Z",
                 "licenses": [{"id": SERIAL, "type": "term", "perpetual": False, "product": {"genericCode": "XGS136"}},
                              {"id": "lic-2", "type": "usage", "product": {"genericCode": "XSTREAM"}}]},
                {"serialNumber": "X2310OTHER01", "modelType": "virtual", "owner": {"type": "organization"},
                 "tenant": {"id": TENANT_B},
                 "licenses": [{"id": "X2310OTHER01", "type": "term"}, {"id": "lic-3", "type": "term"}]},
            ], "pages": {"current": 1, "size": 2, "total": 1, "items": 2, "maxSize": 100}})
        if url.endswith("/firewall/v1/firewalls"):
            self.calls.append((method, url, dict(params or {})))
            if self.firewalls_status != 200:
                return FakeResponse(self.firewalls_status, {"error": "forbidden"})
            return FakeResponse(200, {"items": [
                {"id": FW_ID, "serialNumber": SERIAL, "hostname": f"fw.{CUSTOMER.replace(' ', '')}.example",
                 "name": f"{CUSTOMER} edge", "firmwareVersion": "SFOS 21.0.1 MR-1", "model": "XGS136",
                 "externalIpv4Addresses": [PUBLIC_IP], "tenant": {"id": TENANT_A},
                 "group": {"id": GROUP_ID, "name": f"{CUSTOMER} sites"},
                 "cluster": {"id": "x", "mode": "activePassive", "status": "primary",
                             "peers": [{"id": "y", "serialNumber": "X2310PEER"}]},
                 "status": {"managingStatus": "approvedByCustomer", "reportingStatus": "approvedByCustomer",
                            "connected": True, "suspended": False},
                 "geoLocation": {"latitude": "41.1", "longitude": "-73.2"}, "capabilities": ["highAvailability"]},
            ], "pages": {"current": 1, "size": 1, "total": 1, "maxSize": 1000}})
        if url.endswith("/firewall/v1/firewalls/actions/firmware-upgrade-check"):
            self.calls.append((method, url, {}))
            self.bodies.append(json)
            if not json.get("firewalls"):
                return FakeResponse(self.firmware_status, {"error": "badRequest" if self.firmware_status == 400 else "forbidden"})
            return FakeResponse(201, {"firewalls": [
                {"id": FW_ID, "serialNumber": SERIAL, "firmwareVersion": "SFOS 21.0.1 MR-1",
                 "upgradeToVersion": ["SFOS 21.5.0 GA"]}],
                "firmwareVersions": [{"version": "SFOS 21.5.0 GA", "size": "1.1 GB",
                                      "news": [f"Fixes for {CUSTOMER}"], "bugs": []}]})
        if url.endswith(f"/firewall-groups/{GROUP_ID}/firewalls/sync-status"):
            self.calls.append((method, url, {}))
            return FakeResponse(200, {"items": [{"firewall": {"id": FW_ID}, "status": "outOfSync",
                                                 "lastUpdatedAt": "2026-12-09T10:00:00Z"}], "pages": {"current": 1}})
        if url.endswith("/common/v1/alerts"):
            self.calls.append((method, url, dict(params or {})))
            if self.alerts_status != 200:
                return FakeResponse(self.alerts_status, {"error": "forbidden"})
            return FakeResponse(200, {"items": [
                {"id": "al-1", "category": "connectivity", "severity": "high", "product": "firewall",
                 "type": "Event::Firewall::LostConnectionToSophosCentral", "description": f"{CUSTOMER} firewall offline",
                 "managedAgent": {"id": FW_ID, "type": "xgFirewall", "name": f"{CUSTOMER} edge"}}],
                "pages": {"size": 1}})
        return super().request(method, url, headers, params, json, timeout)


def run_fw_probe(session, wanted=""):
    lines = []
    code = probe.run_firewalls(make_api(session), probe.Report(lines.append), wanted)
    return code, "\n".join(lines)


def test_firewall_probe_reports_licences_firmware_sync_and_alerts():
    s = FakeFirewallSession()
    code, out = run_fw_probe(s)
    assert code == 0
    assert "Firewall licences (partner)" in out and "OK, 2 firewalls" in out
    assert "usage: 1" in out and "term: 1" in out          # per-firewall class, base licence left out
    assert "licenses[].type: term 3, usage 1" in out
    assert "status.managingStatus: approvedByCustomer 1" in out
    assert "cluster.status: primary 1" in out
    assert "ALLOWED (empty request refused as invalid" in out
    assert "1 with an upgrade available" in out
    assert "SFOS 21.5.0 GA" in out
    assert "status: outOfSync 1" in out
    assert "managedAgent.type: xgFirewall 1" in out
    assert "firmware check OK" in out and "group sync OK" in out and "alerts OK" in out
    # the permission check asks about nothing; the real check names firewalls
    assert s.bodies[0] == {"firewalls": []} and s.bodies[1] == {"firewalls": [FW_ID]}


def test_firewall_probe_reports_forbidden_firmware_and_alerts():
    code, out = run_fw_probe(FakeFirewallSession(firmware_status=403, alerts_status=403))
    assert code == 0                      # firewalls and licences still readable
    assert "FORBIDDEN for this credential (403)" in out
    assert "firmware check NOT allowed or failed" in out
    assert "alerts not confirmed" in out


def test_firewall_probe_never_prints_customer_data():
    for s in (FakeFirewallSession(), FakeFirewallSession(firmware_status=403, firewalls_status=403)):
        _, out = run_fw_probe(s)
        for private in (SECRET, CUSTOMER, SERIAL, "X2310PEER", FW_ID, GROUP_ID, PUBLIC_IP, TENANT_A, TENANT_B,
                        "41.1", "Fixes for", "CUSTOMER", "offline"):
            assert private not in out, private


def test_firewall_probe_never_calls_a_changing_endpoint():
    s = FakeFirewallSession()
    run_fw_probe(s)
    for call in s.calls:
        method, url = call[0], call[1]
        assert method in ("GET", "POST")
        if method == "POST":
            assert url.endswith(("/oauth2/token", "/firmware-upgrade-check"))
        for bad in ("upgrade-firewalls", "/actions/firmware-upgrade", "run-action", "cancel"):
            assert not url.endswith(bad)


def test_licence_class_ignores_the_base_licence():
    assert probe.licence_class({"serialNumber": "x1", "licenses": [{"id": "X1", "type": "term"}]}) == "base only"
    assert probe.licence_class({"serialNumber": "X1", "licenses": [{"id": "X1", "type": "term"},
                                                                   {"id": "a", "type": "usage"},
                                                                   {"id": "b", "type": "trial"}]}) == "trial+usage"


def test_main_runs_firewall_mode(monkeypatch):
    seen = []
    monkeypatch.setattr(config, "check", lambda: [])
    monkeypatch.setattr(probe, "Sophos", lambda: object())
    monkeypatch.setattr(probe, "run_firewalls", lambda *a: seen.append("fw") or 0)
    monkeypatch.setattr(probe, "run", lambda *a: seen.append("cases") or 0)
    assert probe.main(["--firewalls"]) == 0 and probe.main([]) == 0
    assert seen == ["fw", "cases"]


def test_sophos_client_refuses_oversized_firmware_check():
    api = make_api(FakeFirewallSession())
    with pytest.raises(SophosError):
        api.firmware_check(TENANT_A, "https://api-us01.central.sophos.com", [str(i) for i in range(1001)])
    with pytest.raises(SophosError):
        api.group_sync_status(TENANT_A, "https://api-us01.central.sophos.com", "../../x")


def test_category_output_masks_addresses_hosts_and_serials():
    items = [{"status": {"managingStatus": v}} for v in ("10.0.0.1", "fw1.acme.com", "X2310ABCDEF99", "approvedByCustomer")]
    c = probe.path_categories(items, ("status.managingStatus",))["status.managingStatus"]
    assert c == {"<other>": 3, "approvedByCustomer": 1}
    assert not probe.VERSION.match("Acme HQ Firewall (Berlin)") and probe.VERSION.match("SFOS 21.0.1 MR-1")

"""Tests for the classic and Fusion comparison, using made-up data only."""
import datetime as dt
import re

from app import probe, probe_compare
from app.sophos import FUSION
from test_probe import CUSTOMER, HOST, SECRET, TENANT_A, TENANT_B, FakeResponse, make_api
from test_probe_fusion import FusionSession

NOW = dt.datetime.now(dt.timezone.utc)
SEVERITIES = (0.15, 0.3, 0.6, 0.8, 1.0)


class CompareSession(FusionSession):
    """TENANT_A joined Fusion 3 days ago (one detection of each severity a day); classic stopped then."""

    def request(self, method, url, headers=None, params=None, json=None, timeout=None, **options):
        if url == FUSION and "detectionSearch" in json["query"] and headers["X-Tenant-ID"] == TENANT_A:
            self.sent.append((headers, json))
            q = json["variables"]["in"]["cql_query"]
            low = float(re.search(r"severity >= ([\d.]+)", q)[1])
            since, until = (dt.datetime.fromisoformat(re.search(k + r"='([^']+)'", q)[1].replace("Z", "+00:00"))
                            for k in ("earliest", "latest"))
            days = [NOW - dt.timedelta(days=d, hours=12) for d in range(3)]
            n = sum(1 for d in days if since <= d < until for s in SEVERITIES if s >= low)
            return FakeResponse(200, {"data": {"detectionSearch": {"status": "OK", "alerts": {"total_results": n}}}})
        if url.endswith("/results"):
            old = [(NOW - dt.timedelta(days=d, hours=12)).strftime("%Y-%m-%dT%H:%M:%SZ") for d in (3, 4, 4)]
            return FakeResponse(200, {"items": [{"id": "det-1", "severity": 8, "time": t, "device": {"entity": HOST}}
                                                for t in old], "pages": {"total": 1}})
        return super().request(method, url, headers, params, json, timeout, **options)


def run(session, wanted=""):
    lines = []
    code = probe_compare.run_compare(make_api(session), probe.Report(lines.append), wanted, sleep=lambda s: None)
    return code, "\n".join(lines)


def test_shows_the_change_over_severity_and_case_values():
    code, out = run(CompareSession())
    assert code == 0
    assert "NEWMDR-MSP: 1 of 1" in out and "XDR-MSP: 0 of 1" in out
    assert "classic: 0 0 0 0 0 0 0 0 0 2 1 0 0 0" in out
    assert "Fusion:  0 0 0 0 0 0 0 0 0 0 0 5 5 5" in out
    assert "first data: 3 day(s) back; classic detections since that day ended: 0" in out
    assert "values of severity: 8 3" in out
    assert "0.0: 15, 0.1: 15, 0.2: 12, 0.3: 12, 0.4: 9, 0.5: 9, 0.6: 9, 0.7: 6, 0.8: 6, 0.9: 3, 1.0: 3" in out
    assert "values of managedBy: provider 1" in out and "closedAt: filled in on 0 of 1" in out
    assert "customers with Fusion data 1, compared in full 1" in out


def test_never_prints_customer_data_ids_or_secrets():
    for mode in ("ok", "refused"):
        _, out = run(CompareSession(mode))
        for private in (SECRET, CUSTOMER, HOST, TENANT_A, TENANT_B, "partner-1", "H-1", "det-1"):
            assert private not in out


def test_only_the_tenant_header_and_read_queries_are_sent():
    s = CompareSession()
    run(s)
    assert s.sent and all("X-Partner-ID" not in h and b["query"].startswith("query ") for h, b in s.sent)
    assert not any("title" in b["query"] or "display_name" in b["query"] for _, b in s.sent)


def test_refused_key_and_unreadable_classic_are_reported():
    code, out = run(CompareSession("refused"))
    assert code == 1 and "refused or failed: HTTP 401" in out and "compared in full 0" in out

    class NoClassic(CompareSession):
        def request(self, method, url, **kw):
            if "/detections/v1/" in url or "/cases/v1/" in url:
                return FakeResponse(403, {"error": CUSTOMER.replace(" ", "")})
            return super().request(method, url, **kw)
    code, out = run(NoClassic())
    assert code == 1 and "Classic detections" in out and "HTTP 403" in out and "classic: not read" in out
    assert CUSTOMER.replace(" ", "") not in out


def test_rate_limit_stops_the_check():
    class Busy(CompareSession):
        def request(self, method, url, **kw):
            return FakeResponse(429, {}) if url == FUSION else super().request(method, url, **kw)
    code, out = run(Busy())
    assert code == 1 and "Not a refusal of the key" in out and "Customers asked" in out


def test_long_classic_answers_are_capped_and_said_to_be_incomplete(caplog, capfd):
    class Long(CompareSession):
        def request(self, method, url, **kw):
            r = super().request(method, url, **kw)
            if url.endswith("/results"):
                r._body["pages"]["total"] = 250
            return r
    s = Long()
    code, out = run(s)
    assert code == 1 and "INCOMPLETE" in out and "compared in full 0" in out and "since that day ended" not in out
    assert sum(1 for c in s.calls if c[1].endswith("/results")) <= probe_compare.MAX_PAGES
    assert TENANT_A not in caplog.text + "".join(capfd.readouterr())


def test_failed_days_and_failed_searches_are_not_shown_as_zero():
    class Shaky(CompareSession):
        n = 0

        def request(self, method, url, **kw):
            r = super().request(method, url, **kw)
            if url == FUSION and "detectionSearch" in kw["json"]["query"]:
                self.n += 1
                if self.n == 6:
                    return FakeResponse(503, {"error": "unavailable"})
                if self.n == 7:
                    return FakeResponse(200, {"data": {"detectionSearch": {"status": "FAILED", "alerts": {"total_results": 0}}}})
            return r
    code, out = run(Shaky())
    line = next(x for x in out.splitlines() if "Fusion:  " in x)
    assert line.count("?") == 2 and "5" in line and "search status failed" in out and "compared in full 0" in out


def test_newest_case_does_not_rely_on_order():
    a, b = ((NOW - dt.timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%SZ") for d in (300, 2))
    assert probe_compare.newest([{"createdAt": a}, {"createdAt": b}, {"createdAt": 5}]) == "2 days old"


def test_odd_times_are_left_out():
    odd = [None, 5, "x", "0001-01-01T00:00:00+23:00", (NOW + dt.timedelta(days=1)).isoformat(),
           (NOW - dt.timedelta(days=40)).isoformat(), (NOW - dt.timedelta(hours=1)).isoformat()]
    assert probe_compare.by_day(odd, NOW) == {0: 1}

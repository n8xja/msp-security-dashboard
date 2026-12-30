"""Shared made-up data for the tests. Nothing here is a real customer."""
import datetime as dt

import pytest

from app import config, db
from app.sophos import SophosError

UTC = dt.timezone.utc
# Relative to today: the pages use the real clock, so fixed dates would age out of the windows
NOW = dt.datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
HOST = "https://api-us01.central.sophos.com"


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def tenant(tid, name, billing, codes, status="active", show_as=None):
    return {"id": tid, "name": name, "showAs": show_as, "billingType": billing, "status": status,
            "dataRegion": "us01", "apiHost": HOST, "products": [{"code": c} for c in codes],
            "contact": {"email": "nobody@example.com"}}


TENANTS = [
    tenant("t-flex-mdr", "Flex MDR Co", "usage", ["CIXAMTR-ADV-MSP", "CEMA-MSP"]),
    tenant("t-flex-xdr", "Flex XDR Co", "usage", ["XDR-MSP"], show_as="Flex  XDR   Company"),
    tenant("t-flex-edr", "Flex EDR Co", "usage", ["EDR-MSP"]),
    tenant("t-term-mdr", "Term MDR Co", "term", ["CIXAMTR-ADV-MSP"]),
    tenant("t-fw-only", "Firewall Only Co", "term", ["FW-XGS-MSP"]),
    tenant("t-blocked", "Blocked Access Co", "usage", ["XDR-MSP"]),
    tenant("t-suspended", "Suspended Co", "usage", ["XDR-MSP"], status="suspended"),
]


def case(cid, sev, status, created, updated=None, resolved=None, name=None, managed_by="sophos"):
    return {"id": cid, "name": name or f"Case {cid}", "severity": sev, "status": status, "managedBy": managed_by,
            "createdAt": iso(created), "updatedAt": iso(updated or created),
            "resolvedAt": iso(resolved) if resolved else None, "assignee": {"name": "Analyst"},
            "escalated": False, "verdict": "", "detectionCount": 1}


CASES = {
    "t-flex-mdr": [case("c1", "high", "investigating", NOW - dt.timedelta(days=2)),
                   case("c2", "critical", "new", NOW - dt.timedelta(hours=3)),
                   case("c3", "low", "resolved", NOW - dt.timedelta(days=5), resolved=NOW - dt.timedelta(days=3)),
                   case("c4", "medium", "resolved", NOW - dt.timedelta(days=30), resolved=NOW - dt.timedelta(days=20))],
    "t-term-mdr": [case("c5", "medium", "actionRequired", NOW - dt.timedelta(days=1),
                        name="=HYPERLINK(\"http://evil\")")],
    "t-flex-xdr": [case("c6", "informational", "new", NOW - dt.timedelta(hours=1), name="<b>bold</b> attempt")],
}


def detection(did, sev, when, rule="WIN-EXE-1", device="WKS-1"):
    return {"id": did, "severity": sev, "time": iso(when), "type": "Threat", "detectionRule": rule,
            "attackType": "Execution", "device": {"entity": device, "type": "computer"},
            "mitreAttacks": [{"tactic": {"name": "Execution"}}],
            "entities": [{"attributes": {"username": "secret-user", "command_line": "secret-cmd"}}]}


DETECTIONS = {
    "t-flex-xdr": [detection("d1", 9, NOW - dt.timedelta(hours=1)), detection("d2", 7, NOW - dt.timedelta(hours=2)),
                   detection("d3", 5, NOW - dt.timedelta(hours=3)), detection("d4", 2, NOW - dt.timedelta(hours=4)),
                   detection("d5", 8, NOW - dt.timedelta(days=3))],
    "t-term-mdr": [detection("d6", 10, NOW - dt.timedelta(minutes=30))],
}


class FakeApi:
    """Stands in for app.sophos.Sophos with the made-up data above."""

    def __init__(self):
        self.calls = []

    def tenants(self):
        return TENANTS

    def cases(self, tid, host, updated_after=None):
        self.calls.append(("cases", tid, updated_after))
        if tid == "t-blocked":
            raise SophosError("HTTP 403 forbidden", 403)
        return CASES.get(tid, [])

    def detections(self, tid, host, since, until):
        self.calls.append(("detections", tid, since, until))
        if tid == "t-blocked":
            raise SophosError("HTTP 403 forbidden", 403)
        return [d for d in DETECTIONS.get(tid, []) if since <= d["time"] <= until]

    def fusion_cases(self, tid):
        self.calls.append(("fusion_cases", tid))
        return [], ""

    def fusion_detections(self, tid, since, until):
        self.calls.append(("fusion_detections", tid, since, until))
        return [], ""


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "dashboard.db")
    monkeypatch.setattr(config, "USERS_FILE", tmp_path / "users.json")
    monkeypatch.setattr(config, "AUDIT_FILE", tmp_path / "audit.log")
    monkeypatch.setattr(config, "PAUSE_BETWEEN_TENANTS", 0)
    return tmp_path


@pytest.fixture
def con(data_dir):
    return db.connect()


@pytest.fixture
def filled(con, monkeypatch):
    """A database after one full collection at NOW."""
    from app import collector
    monkeypatch.setattr(collector.time, "sleep", lambda s: None)
    api = FakeApi()
    collector.pull_tenants(api, con)
    collector.pull_cases(api, con, now=NOW)
    collector.pull_detections(api, con, now=NOW)
    return con


@pytest.fixture(autouse=True)
def _restore_db_settings():
    """settings.apply() writes onto the config module; put every value back after each test."""
    from app import settings
    before = {s.name: getattr(config, s.name) for s in settings.SPECS}
    yield
    for name, value in before.items():
        setattr(config, name, value)

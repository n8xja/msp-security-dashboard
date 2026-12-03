from app import config, rules
from tests.conftest import NOW, TENANTS


def by_id(tid):
    return next(t for t in TENANTS if t["id"] == tid)


def test_managed_rule_flex_with_xdr_or_mdr_only():
    assert rules.auto_managed(by_id("t-flex-mdr"))
    assert rules.auto_managed(by_id("t-flex-xdr"))
    assert not rules.auto_managed(by_id("t-flex-edr"))      # EDR alone doesn't count (Tony's decision)
    assert not rules.auto_managed(by_id("t-term-mdr"))      # Term customers are monitor only
    assert not rules.auto_managed(by_id("t-fw-only"))


def test_override_wins():
    assert rules.is_managed(False, "managed")
    assert not rules.is_managed(True, "monitor")
    assert rules.is_managed(True, "auto") and not rules.is_managed(False, "auto")


def test_detection_severity_bands():
    assert [rules.detection_severity(n) for n in (0, 1, 3, 4, 6, 7, 8, 9, 10)] == [
        "informational", "low", "low", "medium", "medium", "high", "high", "critical", "critical"]
    assert rules.detection_severity(None) == "informational"
    assert rules.detection_severity("x") == "informational"


def test_case_visibility_window():
    import datetime as dt
    closed_recent = {"status": "resolved", "resolved_at": (NOW - dt.timedelta(days=6)).isoformat()}
    closed_old = {"status": "resolved", "resolved_at": (NOW - dt.timedelta(days=config.CASES_CLOSED_DAYS + 1)).isoformat()}
    assert rules.case_visible({"status": "new"}, NOW)
    assert rules.case_visible(closed_recent, NOW)
    assert not rules.case_visible(closed_old, NOW)


def test_names_are_normalised():
    assert rules.tenant_name({"showAs": "Flex  XDR   Company", "name": "x"}) == "Flex XDR Company"
    assert rules.tenant_name({"name": " A  B "}) == "A B"

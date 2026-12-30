"""The rules, in one place: who counts as Managed, severity names, open or closed.

Pure functions with no database or Sophos calls, so they are easy to test.
"""
import datetime as dt
import re

from . import config


def norm(text):
    """Collapse runs of whitespace, so names compare the same however Sophos spaced them."""
    return re.sub(r"\s+", " ", str(text or "")).strip()


def tenant_name(t):
    """The name to show: Sophos's 'show as' name if set, else the account name."""
    return norm(t.get("show_as") or t.get("showAs") or t.get("name")) or "(no name)"


def product_codes(tenant):
    return sorted({str(p.get("code", "")).upper().strip() for p in (tenant.get("products") or [])
                   if isinstance(p, dict) and p.get("code")})


def auto_managed(tenant):
    """Managed when billed through MSP Flex (usage) and holding an XDR or MDR product."""
    if str(tenant.get("billingType", "")).lower() != "usage":
        return False
    return any(c in config.MANAGED_PRODUCT_CODES for c in product_codes(tenant))


def handled_label(managed_by, words=None):
    """Sophos's case field managedBy (old API: 'sophos' or 'self') as the words an administrator chose."""
    w = words or {"handled_sophos": config.LABEL_HANDLED_SOPHOS, "handled_self": config.LABEL_HANDLED_SELF}
    v = str(managed_by or "").lower()
    return {"sophos": w["handled_sophos"], "self": w["handled_self"],
            "provider": w["handled_sophos"], "customer": w["handled_self"]}.get(v, v or "-")    # the new API's words


def handler(managed_by):
    """'handled_sophos', 'handled_self', or '' when Sophos doesn't say or names someone else."""
    return {"sophos": "handled_sophos", "provider": "handled_sophos", "self": "handled_self",
            "customer": "handled_self"}.get(str(managed_by or "").lower(), "")


def has_xdr_or_mdr(products):
    """True if a tenant's stored product codes (comma separated) include XDR or MDR."""
    return any(c.strip().upper() in config.COLLECT_PRODUCT_CODES for c in str(products or "").split(","))


def codes_known(rows):
    """False when no tenant has any product codes stored (for example, none could be read yet).
    Then nobody is left out for lack of XDR or MDR, rather than everybody."""
    return any((r["products"] or "").strip() for r in rows)


def is_managed(auto, override):
    """The admin override wins; 'auto' follows the rule."""
    if override == "managed":
        return True
    if override == "monitor":
        return False
    return bool(auto)


def managed_label(managed, words=None):
    w = words or {"managed": config.LABEL_MANAGED, "monitor": config.LABEL_MONITOR}
    return w["managed"] if managed else w["monitor"]


def detection_severity(value):
    """Sophos's detection score (0-10) as a word, using DETECTION_SEVERITY_BANDS."""
    try:
        n = int(value)
    except (TypeError, ValueError):
        return "informational"
    for low, high, name in config.DETECTION_SEVERITY_BANDS:
        if low <= n <= high:
            return name
    return "critical" if n > 10 else "informational"


def case_severity(value):
    v = str(value or "").lower()
    return v if v in config.SEVERITIES else "informational"


def new_api_refused(status):
    """True if this answer means the new API refuses this one customer, not that something is wrong with the API."""
    return bool(re.search(r"^HTTP 40[34]\b|\b(FORBIDDEN|ACCESS_DENIED|PERMISSION_DENIED|TENANT_NOT_FOUND)\b", str(status or "")))


def new_detection_severity(score):
    """The new API's detection score (0 to 1) as a word, using FUSION_SEVERITY_FROM."""
    for name, start in config.FUSION_SEVERITY_FROM:
        if score is not None and score >= start:
            return name
    return "informational"


def new_case_severity(number):
    """The new API's case severity (2, 4, 6, 8, 10) as a word."""
    for start, name in ((10, "critical"), (8, "high"), (6, "medium"), (4, "low")):
        if isinstance(number, int) and number >= start:
            return name
    return "informational"


SEVERITY_RANK = {s: i for i, s in enumerate(config.SEVERITIES)}   # critical = 0 (most urgent)


def case_is_open(status):
    return str(status or "").lower() not in config.CASE_CLOSED_STATUSES


# Statuses that mean someone still has to act: never treated as closed, or open cases would vanish
OPEN_STATUSES = {"new", "open", "reopened", "investigating", "inprogress", "actionrequired", "onhold", "escalated",
                 "acknowledged"}


def plain_status(status):
    return re.sub(r"[\s_-]", "", str(status or "")).lower()


def new_case_is_open(case):
    """A case from the new API. Its status decides; the closing time only if the status is neither open nor closed
    (a reopened case may still carry its old closing time)."""
    status = plain_status(case.get("status"))
    if status in OPEN_STATUSES:
        return True
    return case_is_open(case.get("status")) and status != "closed" and not case.get("closed_at")


def parse_time(text):
    """Sophos ISO time -> aware datetime (UTC), or None."""
    if not text:
        return None
    try:
        return dt.datetime.fromisoformat(str(text).replace("Z", "+00:00")).astimezone(dt.timezone.utc)
    except ValueError:
        return None


def case_visible(case, now=None):
    """Open cases always; closed ones only if closed within CASES_CLOSED_DAYS."""
    if case_is_open(case.get("status")):
        return True
    now = now or dt.datetime.now(dt.timezone.utc)
    closed = parse_time(case.get("resolved_at")) or parse_time(case.get("updated_at"))
    return bool(closed and (now - closed) <= dt.timedelta(days=config.CASES_CLOSED_DAYS))


def new_case_visible(case, now=None):
    """The same window as case_visible, for a case from the new API."""
    if new_case_is_open(case):
        return True
    now = now or dt.datetime.now(dt.timezone.utc)
    closed = parse_time(case.get("closed_at")) or parse_time(case.get("updated_at"))
    return bool(closed and (now - closed) <= dt.timedelta(days=config.CASES_CLOSED_DAYS))


def age_text(start, now=None):
    t = parse_time(start)
    if not t:
        return ""
    now = now or dt.datetime.now(dt.timezone.utc)
    secs = max(0, int((now - t).total_seconds()))
    if secs < 3600:
        return f"{secs // 60} min"
    if secs < 86400:
        return f"{secs // 3600} h"
    return f"{secs // 86400} d"

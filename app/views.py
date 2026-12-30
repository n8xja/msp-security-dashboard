"""Builds the tables the pages show, from the database. No Streamlit here, so
it can be tested with made-up data."""
import datetime as dt
from zoneinfo import ZoneInfo

import pandas as pd

from . import config, db, display, rules

UTC = dt.timezone.utc


def local(text, fmt="%Y-%m-%d %H:%M"):
    """Sophos UTC time -> text in the dashboard's time zone (TZ)."""
    t = rules.parse_time(text)
    if not t:
        return ""
    try:
        return t.astimezone(ZoneInfo(config.TZ)).strftime(fmt)
    except Exception:
        return t.strftime(fmt) + " UTC"


FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def safe_csv(df):
    """CSV that spreadsheet programs won't run as formulas (CSV injection guard).
    Every cell is checked, whatever its column type: pandas 3 keeps text in its own
    string type, not 'object', so a check by column type would miss it."""
    def fix(v):
        return "'" + v if isinstance(v, str) and v.startswith(FORMULA_START) else v
    out = df.astype(object).map(fix)
    out.columns = [fix(str(c)) for c in out.columns]       # column names too (admins can rename them)
    return out.to_csv(index=False)


def tenant_table(con):
    """Every known tenant with its automatic and effective Managed status and admin switches."""
    rows = []
    w = display.words(con)
    for r in con.execute("SELECT t.*, s.hidden, s.managed_override, s.changed_by, s.changed_at "
                         "FROM tenants t LEFT JOIN tenant_settings s ON s.tenant_id = t.id"):
        r = dict(r)
        override = r.get("managed_override") or "auto"
        rows.append({
            "tenant_id": r["id"], "Customer": rules.tenant_name(r),
            "Billing": {"usage": "Flex", "term": "Term", "trial": "Trial"}.get(r["billing_type"], r["billing_type"]),
            "Status": r["status"], "Automatic": rules.managed_label(r["auto_managed"], w),
            "Override": override, "managed": rules.is_managed(r["auto_managed"], override),
            "Show": not bool(r.get("hidden")), "Customer group": r.get("customer_group") or "",
            "Changed by": r.get("changed_by") or "", "Changed": local(r.get("changed_at")),
        })
    df = pd.DataFrame(rows, columns=["tenant_id", "Customer", "Billing", "Status", "Automatic", "Override",
                                     "managed", "Show", "Customer group", "Changed by", "Changed"]).astype({"managed": bool, "Show": bool})
    return df.sort_values("Customer", key=lambda s: s.str.lower()).reset_index(drop=True)


def _visible_tenants(con):
    t = tenant_table(con)
    return t[(t["Show"]) & (t["Status"] == "active")].set_index("tenant_id")


def left_off(con):
    t = tenant_table(con)
    return {"hidden": int((~t["Show"]).sum()), "inactive": int((t["Status"] != "active").sum()),
            "no_xdr": len(without_xdr_or_mdr(con))}


def without_xdr_or_mdr(con):
    """IDs of shown, active customers left out because they have no XDR or MDR."""
    rows = con.execute("SELECT t.id, t.products FROM tenants t LEFT JOIN tenant_settings s ON s.tenant_id = t.id "
                       "WHERE t.status='active' AND COALESCE(s.hidden,0)=0").fetchall()
    if not rules.codes_known(con.execute("SELECT products FROM tenants WHERE status='active'").fetchall()):
        return set()
    return {r["id"] for r in rows if not rules.has_xdr_or_mdr(r["products"])}


def cases(con, now=None):
    now = now or dt.datetime.now(UTC)
    tenants = _visible_tenants(con)
    w = display.words(con)
    rows = []
    for r in con.execute("SELECT * FROM cases"):
        r = dict(r)
        if r["tenant_id"] not in tenants.index or not rules.case_visible(r, now):
            continue
        t = tenants.loc[r["tenant_id"]]
        is_open = rules.case_is_open(r["status"])
        rows.append({
            "Customer": t["Customer"], "Customer group": t["Customer group"],
            "Group": rules.managed_label(t["managed"], w),
            "Severity": rules.case_severity(r["severity"]), "Case": r["name"], "Status": r["status"],
            "Open": is_open, "Handled by": rules.handled_label(r["managed_by"], w), "Assignee": r["assignee"] or "",
            "Escalated": "Yes" if r["escalated"] else "", "Detections": r["detection_count"],
            "Opened": local(r["created_at"]), "Updated": local(r["updated_at"]),
            "Age": rules.age_text(r["created_at"], now) if is_open else "",
            "Case ID": r["id"],
            "_managed": bool(t["managed"]), "_sev": rules.SEVERITY_RANK[rules.case_severity(r["severity"])],
            "_created": r["created_at"] or "", "_tenant": r["tenant_id"],
        })
    cols = ["Customer", "Customer group", "Group", "Severity", "Case", "Status", "Open", "Handled by", "Assignee", "Escalated",
            "Detections", "Opened", "Updated", "Age", "Case ID", "_managed", "_sev", "_created", "_tenant"]
    df = pd.DataFrame(rows, columns=cols).astype({"Open": bool, "_managed": bool, "_sev": int})
    # Managed first, then open before closed, most severe, oldest first
    return df.sort_values(["_managed", "Open", "_sev", "_created"],
                          ascending=[False, False, True, True]).reset_index(drop=True)


def detections(con, now=None):
    now = now or dt.datetime.now(UTC)
    since = (now - dt.timedelta(days=config.DETECTIONS_DAYS)).strftime("%Y-%m-%dT%H:%M:%S")
    tenants = _visible_tenants(con)
    w = display.words(con)
    rows = []
    for r in con.execute("SELECT tenant_id, id, time, severity, type, rule, attack_type, device, device_type, "
                         "tactics FROM detections WHERE time >= ?", (since,)):
        r = dict(r)
        if r["tenant_id"] not in tenants.index:
            continue
        t = tenants.loc[r["tenant_id"]]
        sev = rules.detection_severity(r["severity"])
        rows.append({
            "Customer": t["Customer"], "Customer group": t["Customer group"],
            "Group": rules.managed_label(t["managed"], w),
            "Time": local(r["time"]), "Severity": sev, "Score": r["severity"], "Rule": r["rule"],
            "Type": r["type"], "Attack": r["attack_type"], "Device": r["device"], "Device type": r["device_type"],
            "MITRE tactic": r["tactics"],
            "_managed": bool(t["managed"]), "_sev": rules.SEVERITY_RANK[sev], "_time": r["time"] or "",
            "_tenant": r["tenant_id"],
        })
    cols = ["Customer", "Customer group", "Group", "Time", "Severity", "Score", "Rule", "Type", "Attack", "Device", "Device type",
            "MITRE tactic", "_managed", "_sev", "_time", "_tenant"]
    df = pd.DataFrame(rows, columns=cols).astype({"_managed": bool, "_sev": int})
    return df.sort_values(["_managed", "_sev", "_time"], ascending=[False, True, False]).reset_index(drop=True)


def wall(con, kind, now=None, rows=None):
    """What a wallboard screen shows ('cases' or 'detections'): severity totals, then one
    line per customer, worst first. Plain values only; the page escapes them.

    Cases: open cases handled by whoever the Cases page starts with (Admin -> Columns
    and labels), plus how many are New and how many closed recently.
    Detections: every severity in the last DETECTIONS_DAYS, with the latest time.
    Only shown, active customers with XDR or MDR count; those with nothing to show
    are counted, not listed.
    """
    now = now or dt.datetime.now(UTC)
    rows = rows or config.WALL_ROWS
    w = display.words(con)
    if kind == "cases":
        df = cases(con, now)
        handled = {"sophos": [w["handled_sophos"]], "self": [w["handled_self"]], "all": None}[w["cases_default_handled"]]
        if handled:
            df = df[df["Handled by"].isin(handled)]
        closed = df[~df["Open"]]
        df = df[df["Open"]]
    else:
        df = detections(con, now)
        closed = df.iloc[0:0]
    t = _visible_tenants(con)
    t = t[~t.index.isin(without_xdr_or_mdr(con))]
    lines = []
    for tid, cust in t.iterrows():
        mine = df[df["_tenant"] == tid]
        counts = {s: int((mine["Severity"] == s).sum()) for s in config.SEVERITIES}
        line = {"customer": cust["Customer"], "group": rules.managed_label(cust["managed"], w),
                "counts": counts, "total": len(mine), "worst": next((s for s in config.SEVERITIES if counts[s]), None)}
        if kind == "cases":
            line["new"] = int((mine["Status"].str.lower() == "new").sum())
            line["closed"] = int((closed["_tenant"] == tid).sum())
        else:
            line["latest"] = local(mine["_time"].max(), "%H:%M") if len(mine) else ""
        lines.append(line)
    busy = sorted((ln for ln in lines if ln["total"]),
                  key=lambda ln: tuple(-ln["counts"][s] for s in config.SEVERITIES) + (ln["customer"].lower(),))
    status = pull_status(con, now)[kind]
    out = {"kind": kind, "totals": {s: sum(ln["counts"][s] for ln in busy) for s in config.SEVERITIES},
           "total": sum(ln["total"] for ln in busy), "lines": busy[:rows], "more_busy": max(0, len(busy) - rows),
           "quiet": len(lines) - len(busy), "last_pulled": status["last_ok_short"], "overdue": status["overdue"],
           "handled": w["cases_default_handled"], "words": w}
    if kind == "cases":
        out["new"] = sum(ln["new"] for ln in busy)
        out["closed"] = sum(ln["closed"] for ln in lines)
    return out


KIND_NAMES = {"tenants": "Tenants", "cases": "Cases", "detections": "Detections",
              "fusion_cases": "Fusion cases", "fusion_detections": "Fusion detections",
              "fw_licences": "Firewall licences", "firewalls": "Firewalls", "firmware": "Firmware updates"}


def pull_status(con, now=None):
    """Per kind: last successful pull, whether it's overdue, running, next due."""
    now = now or dt.datetime.now(UTC)
    every = {"tenants": dt.timedelta(hours=config.TENANTS_EVERY_HOURS),
             "cases": dt.timedelta(minutes=config.CASES_EVERY_MINUTES),
             "detections": dt.timedelta(minutes=config.DETECTIONS_EVERY_MINUTES),
             "fw_licences": dt.timedelta(hours=config.TENANTS_EVERY_HOURS),
             "firewalls": dt.timedelta(minutes=config.FIREWALLS_EVERY_MINUTES),
             "firmware": dt.timedelta(hours=config.FIRMWARE_EVERY_HOURS)}
    every.update(fusion_cases=every["cases"], fusion_detections=every["detections"])
    kinds = db.collector_kinds() + (db.FW_KINDS if config.FIREWALLS_ENABLED else ())
    out = {}
    pulls = db.last_pulls(con, kinds)
    pending = db.pending_requests(con)
    for kind in kinds:
        p = pulls[kind]
        ok_t = rules.parse_time((p["last_ok"] or {}).get("finished"))
        last_start = rules.parse_time((p["last"] or {}).get("started"))
        out[kind] = {
            "last_ok": local((p["last_ok"] or {}).get("finished")) if ok_t else "never",
            "last_ok_short": local((p["last_ok"] or {}).get("finished"), "%H:%M") if ok_t else "never",
            "overdue": ok_t is None or (now - ok_t) > 2 * every[kind] + dt.timedelta(minutes=5),
            "running": p["running"] is not None,
            "requested": kind in pending,
            "next": local(db.now() if last_start is None else
                          (last_start + every[kind]).strftime("%Y-%m-%dT%H:%M:%SZ")),
            "last_message": (p["last"] or {}).get("message") or "",
            "last_failed": bool(p["last"] and p["last"].get("finished") and not p["last"].get("ok")),
        }
    return out


def tenant_source(con):
    """Where the customer list came from, for the Data status page."""
    row = con.execute("SELECT source, COUNT(*) n FROM tenants WHERE status='active' GROUP BY source "
                      "ORDER BY n DESC LIMIT 1").fetchone()
    if row is None:
        return "not pulled yet"
    return {"console": "Partner Console", "sophos": "Sophos"}.get(row["source"], "Sophos")


def has_customer_groups(con):
    return con.execute("SELECT 1 FROM tenants WHERE customer_group IS NOT NULL AND customer_group != '' "
                       "LIMIT 1").fetchone() is not None


def skipped_tenants(con):
    rows = []
    left_out = without_xdr_or_mdr(con)
    for r in con.execute("SELECT p.*, t.name, t.show_as FROM tenant_pull p JOIN tenants t ON t.id = p.tenant_id "
                         "LEFT JOIN tenant_settings s ON s.tenant_id = t.id "
                         "WHERE p.last_status != 'ok' AND t.status='active' AND COALESCE(s.hidden,0)=0"):
        r = dict(r)
        if r["kind"] in ("cases", "detections", *db.FUSION_KINDS) and r["tenant_id"] in left_out:
            continue                   # not asked any more: no XDR or MDR
        if r["kind"] in db.FW_KINDS and not config.FIREWALLS_ENABLED:
            continue
        if r["kind"] in db.FUSION_KINDS and not config.FUSION_ENABLED:
            continue
        what = KIND_NAMES[r["kind"]] if r["kind"] in db.FUSION_KINDS else r["kind"]
        rows.append({"Customer": rules.tenant_name(r), "What": what, "Why": r["last_status"],
                     "Last tried": local(r["last_try"]), "Last success": local(r["last_ok"]) or "never"})
    return pd.DataFrame(rows, columns=["Customer", "What", "Why", "Last tried", "Last success"])


def fusion_tenants(con, now=None):
    """Shown, active customers that Sophos Fusion has returned something for, with classic beside it."""
    now = now or dt.datetime.now(UTC)
    since = (now - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S")
    serious = min(start for name, start in config.FUSION_SEVERITY_FROM if name in ("critical", "high"))
    rows = []
    for r in con.execute(
            "SELECT t.name, t.show_as, f.first_seen, "
            "(SELECT COUNT(*) FROM fusion_cases c WHERE c.tenant_id = t.id AND c.closed_at IS NULL) open_cases, "
            "(SELECT COUNT(*) FROM fusion_cases c WHERE c.tenant_id = t.id AND c.closed_at IS NOT NULL) closed_cases, "
            "(SELECT COUNT(*) FROM fusion_detections d WHERE d.tenant_id = t.id AND d.time >= ?) fusion, "
            "(SELECT COUNT(*) FROM fusion_detections d WHERE d.tenant_id = t.id AND d.time >= ? AND d.severity >= ?) serious, "
            "(SELECT COUNT(*) FROM detections d WHERE d.tenant_id = t.id AND d.time >= ?) classic "
            "FROM fusion_tenants f JOIN tenants t ON t.id = f.tenant_id LEFT JOIN tenant_settings s ON s.tenant_id = t.id "
            "WHERE t.status = 'active' AND COALESCE(s.hidden, 0) = 0", (since, since, serious, since)):
        r = dict(r)
        rows.append({"Customer": rules.tenant_name(r), "First seen in Fusion": local(r["first_seen"]),
                     "Open Fusion cases": r["open_cases"], "Closed Fusion cases": r["closed_cases"],
                     "Fusion detections, 24 h": r["fusion"], "High or critical, 24 h": r["serious"],
                     "Classic detections, 24 h": r["classic"]})
    df = pd.DataFrame(rows, columns=["Customer", "First seen in Fusion", "Open Fusion cases", "Closed Fusion cases",
                                     "Fusion detections, 24 h", "High or critical, 24 h", "Classic detections, 24 h"])
    return df.sort_values("Customer", key=lambda c: c.str.lower()).reset_index(drop=True)


def credential_age(created_text, today=None):
    """(days_left, message) for the Sophos key, or (None, message) if the date isn't set."""
    if not created_text:
        return None, "Not recorded. Run  bash setup.sh  to add the date the API key was made."
    try:
        created = dt.date.fromisoformat(created_text)
    except ValueError:
        return None, "The date in SOPHOS_CREDENTIAL_CREATED isn't valid."
    y, m = divmod(created.month - 1 + config.CREDENTIAL_LIFETIME_MONTHS, 12)
    try:
        expires = created.replace(year=created.year + y, month=m + 1)
    except ValueError:
        expires = created.replace(year=created.year + y, month=m + 1, day=28)
    left = (expires - (today or dt.date.today())).days
    return left, f"Made {created}, stops working about {expires} ({left} days from now)."

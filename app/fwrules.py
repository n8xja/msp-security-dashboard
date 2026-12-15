"""The firewall rules and the tables the Firewalls pages show.

Reads only the database (the firewall collector fills it). Everything that came
from Sophos is shown as plain table text, never as HTML or Markdown.

Rules, as agreed:
- Licence per firewall: Flex (any usage subscription), else Term, else Trial,
  else None (see fwcollector.licence_class). An HA pair takes the better of its two.
- A customer's firewall Group is Managed when any of its firewalls is Flex,
  unless a Firewall manager set the customer's firewall flag (Admin: Firewalls).
  This flag is separate from the Cases and Detections Managed flag.
- Needs attention, most urgent first: disconnected, HA fault, update available
  or term ending within FW_TERM_WARN_DAYS (or ended), term ending within
  FW_TERM_NOTICE_DAYS, then everything else.
- HA pairs show as one row.
"""
import datetime as dt
import re

import pandas as pd

from . import config, display, rules, views

UTC = dt.timezone.utc
LICENCE_NAMES = {"flex": "Flex", "term": "Term", "trial": "Trial", "none": "None"}
LICENCE_RANK = {"flex": 0, "term": 1, "trial": 2, "none": 3}
# Attention levels (lower = more urgent); the names are what the page shows
ATTENTION = {0: "Disconnected", 1: "HA fault", 2: "Update or term soon", 3: "Term ending", 4: ""}
COLUMNS = ["Customer", "Firewall", "Model", "Licence", "Group", "Connection", "HA", "Firmware", "Update to",
           "Term ends", "Licences last reported", "Customer group", "Serial"]


def version_key(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or ""))


def newest(versions):
    vs = [v for v in (versions or "").split(",") if v]
    return max(vs, key=version_key) if vs else ""


def group_word(managed, w):
    """The same Managed / Monitor only words as the other pages (Admin: Columns and labels)."""
    return w["managed"] if managed else w["monitor"]


def is_managed(auto, override):
    return {"managed": True, "monitor": False}.get(override, bool(auto))


def _ago(when, now):
    t = rules.parse_time(when)
    if not t:
        return ""
    mins = int((now - t).total_seconds() // 60)
    if mins < 60:
        return f"{max(mins, 0)} min"
    if mins < 48 * 60:
        return f"{mins // 60} h"
    return f"{mins // 1440} days"


def _term_text(end, today):
    if not end:
        return "", None
    try:
        days = (dt.date.fromisoformat(end) - today).days
    except ValueError:
        return "", None
    if days < 0:
        return f"Ended {-days} days ago", days
    return f"{days} days", days


# -------------------------------------------------------------------- data --
def customers(con):
    """Customers the firewall pages may show: active, on the Partner Console list, not hidden.
    {tenant_id: row} with the firewall flag and the automatic rule."""
    out = {}
    for r in con.execute(
            "SELECT t.id, t.name, t.show_as, t.customer_group, COALESCE(s.fw_override, 'auto') fw_override, "
            "s.fw_changed_by, s.fw_changed_at FROM tenants t LEFT JOIN tenant_settings s ON s.tenant_id = t.id "
            "WHERE t.status='active' AND t.source='console' AND COALESCE(s.hidden, 0) = 0"):
        out[r["id"]] = dict(r, classes=set())
    for r in con.execute("SELECT tenant_id, billing_tenant_id, licence_class FROM firewall_licences"):
        for tid in {r["tenant_id"], r["billing_tenant_id"]}:
            if tid in out:
                out[tid]["classes"].add(r["licence_class"])
    for c in out.values():
        c["auto"] = "flex" in c["classes"]
        c["managed"] = is_managed(c["auto"], c["fw_override"])
    return out


def _fold(rows):
    """HA pairs (same customer and cluster) become one row."""
    singles, pairs = [], {}
    for r in rows:
        if r["cluster_id"]:
            pairs.setdefault((r["tenant_id"], r["cluster_id"]), []).append(r)
        else:
            singles.append([r])
    return singles + list(pairs.values())


def firewalls(con, now=None):
    """One row per firewall (HA pairs folded), most urgent first, with hidden helper columns
    (_attention, _managed, _licence, _term_days)."""
    now = now or dt.datetime.now(UTC)
    today = now.date()
    w = display.words(con)
    cust = customers(con)
    rows = [dict(r) for r in con.execute(
        "SELECT f.*, l.licence_class, l.term_end, l.last_seen_at, w.upgrade_to, w.checked_at "
        "FROM firewalls f LEFT JOIN firewall_licences l ON l.serial = f.serial "
        "LEFT JOIN firewall_firmware w ON w.firewall_id = f.id")]
    rows = [r for r in rows if r["tenant_id"] in cust]
    out = []
    for group in _fold(rows):
        group.sort(key=lambda r: (r["cluster_status"] != "primary", r["serial"] or ""))
        first = group[0]
        c = cust[first["tenant_id"]]
        pair = len(group) > 1
        down = [r for r in group if r["connected"] == 0]
        fault = any(r["cluster_status"] == "fault" for r in group)
        licence = min((r["licence_class"] or "none" for r in group), key=lambda k: LICENCE_RANK.get(k, 9))
        ends = sorted(r["term_end"] for r in group if r["term_end"] and r["licence_class"] == "term")
        term_text, term_days = _term_text(ends[0] if ends else None, today)
        update = newest(",".join(r["upgrade_to"] or "" for r in group))
        seen = min((rules.parse_time(r["last_seen_at"]) for r in group if r["last_seen_at"]), default=None)
        stale = seen is None or now - seen > dt.timedelta(hours=config.FW_STALE_HOURS)
        if down:
            since = max((r["state_changed_at"] for r in down if r["state_changed_at"]), default=None)
            conn = ("Disconnected" if len(down) == len(group) else f"{len(down)} of {len(group)} disconnected") \
                + (f" {_ago(since, now)}" if since else "")
        else:
            conn = "Connected"
        if any(r["suspended"] for r in group):
            conn += " (management suspended)"
        if down:
            level = 0
        elif fault:
            level = 1
        elif update or (term_days is not None and term_days <= config.FW_TERM_WARN_DAYS):
            level = 2
        elif term_days is not None and term_days <= config.FW_TERM_NOTICE_DAYS:
            level = 3
        else:
            level = 4
        out.append({
            "Customer": rules.tenant_name(c),
            "Firewall": (first["name"] or first["hostname"] or first["serial"] or "") + (" (pair)" if pair else ""),
            "Model": (first["model"] or "") + (f" ×{len(group)}" if pair else ""),
            "Licence": LICENCE_NAMES.get(licence, "None"),
            "Group": group_word(c["managed"], w),
            "Connection": conn,
            "HA": ("Fault" if fault else "OK") if first["cluster_mode"] else "",
            "Firmware": first["firmware"] or "",
            "Update to": update,
            "Term ends": term_text,
            "Licences last reported": (views.local(seen.isoformat()) if seen else "never")
            + (" (late)" if stale else ""),
            "Customer group": c["customer_group"] or "",
            "Serial": ", ".join(r["serial"] or "" for r in group),
            "_attention": level, "_managed": c["managed"], "_licence": licence, "_term_days": term_days,
        })
    df = pd.DataFrame(out, columns=COLUMNS + ["_attention", "_managed", "_licence", "_term_days"])
    if df.empty:
        return df
    return df.sort_values(["_attention", "_managed", "Customer", "Firewall"], ascending=[True, False, True, True],
                          kind="stable").reset_index(drop=True)


def tiles(df):
    term = df["_term_days"]
    return {
        "Disconnected": int((df["_attention"] == 0).sum()),
        "HA fault": int((df["HA"] == "Fault").sum()),
        "Update available": int((df["Update to"] != "").sum()),
        f"Term ends within {config.FW_TERM_WARN_DAYS} days": int(((term.notna()) & (term <= config.FW_TERM_WARN_DAYS)
                                                                  & (term >= 0)).sum()),
        "Flex / Term / Trial": " / ".join(str(int((df["_licence"] == k).sum())) for k in ("flex", "term", "trial")),
    }


def left_off(con):
    """Counts of firewalls in the licence list that the page doesn't show, by reason."""
    shown_tenants = set(customers(con))
    stored = {r[0] for r in con.execute("SELECT serial FROM firewalls")}
    tenants = {r["id"]: dict(r) for r in con.execute(
        "SELECT t.id, t.status, t.source, t.readable, COALESCE(s.hidden, 0) hidden FROM tenants t "
        "LEFT JOIN tenant_settings s ON s.tenant_id = t.id")}
    out = {"hidden": 0, "not_listed": 0, "inactive": 0, "refused": 0, "not_read": 0}
    for r in con.execute("SELECT serial, tenant_id FROM firewall_licences"):
        t = tenants.get(r["tenant_id"])
        if t is None or t["source"] != "console":
            out["not_listed"] += 1
        elif t["hidden"]:
            out["hidden"] += 1
        elif t["status"] != "active":
            out["inactive"] += 1
        elif t["readable"] == 0:
            out["refused"] += 1
        elif r["serial"] not in stored and r["tenant_id"] in shown_tenants:
            out["not_read"] += 1
    return out


def admin_table(con):
    """One row per customer that has firewalls or firewall licences, for Admin: Firewalls."""
    have = {r[0] for r in con.execute("SELECT tenant_id FROM firewalls UNION SELECT tenant_id FROM firewall_licences "
                                      "UNION SELECT billing_tenant_id FROM firewall_licences")}
    rows = []
    w = display.words(con)
    for tid, c in customers(con).items():
        if tid not in have:
            continue
        rows.append({
            "tenant_id": tid, "Customer": rules.tenant_name(c),
            "Firewall licences": " + ".join(LICENCE_NAMES[k] for k in ("flex", "term", "trial", "none")
                                            if k in c["classes"]) or "None",
            "Rule says": group_word(c["auto"], w), "Override": c["fw_override"],
            "Shown as": group_word(c["managed"], w),
            "Changed by": c["fw_changed_by"] or "", "Changed": views.local(c["fw_changed_at"]),
        })
    return pd.DataFrame(rows, columns=["tenant_id", "Customer", "Firewall licences", "Rule says", "Override",
                                       "Shown as", "Changed by", "Changed"]).sort_values("Customer", kind="stable")

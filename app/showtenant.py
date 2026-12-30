"""Prints what the dashboard has stored about one customer (bash show-tenant.sh NAME).

Shows how the rules read the data: billing type, product codes, the Managed
rule and any override, pull status, and the cases and detections stored.
Never prints the Sophos secret. Contact details are left out.
"""
import json
import sys
from collections import Counter

from . import config, db, fusion, rules, views


def print(*parts):    # noqa: A001  text from Sophos may hold terminal control characters: drop them
    import builtins
    builtins.print("".join(c for c in " ".join(map(str, parts)) if c.isprintable() or c == "\n"))


def main():
    if len(sys.argv) < 2:
        print('Usage:  bash show-tenant.sh "Customer name"')
        return 1
    q = sys.argv[1].lower()
    con = db.connect()
    matches = [dict(r) for r in con.execute("SELECT * FROM tenants") if q in rules.tenant_name(dict(r)).lower()]
    if not matches:
        print("No customer name contains that text. Try a shorter part of the name.")
        return 1
    if len(matches) > 5:
        print(f"{len(matches)} customers match; showing the first 5. Type more of the name to narrow it down.")
    for t in matches[:5]:
        s = db.tenant_setting(con, t["id"])
        managed = rules.is_managed(t["auto_managed"], s["managed_override"])
        codes = [c for c in (t["products"] or "").split(",") if c]
        print("=" * 70)
        print(f"Customer:        {rules.tenant_name(t)}  (account name: {t['name']})")
        print(f"Tenant ID:       {t['id']}")
        print(f"Billing type:    {t['billing_type']}    Status: {t['status']}    Region: {t['data_region']}")
        print(f"List from:       {t.get('source') or 'sophos'}    Customer group: {t.get('customer_group') or '-'}    "
              f"Sophos access: {'refused (per Partner Console)' if t.get('readable') == 0 else 'ok or not known'}")
        print(f"Product codes:   {', '.join(codes) or '(none)'}")
        hits = [c for c in codes if c in config.MANAGED_PRODUCT_CODES]
        print(f"Managed rule:    {'MATCHES' if t['auto_managed'] else 'no match'}"
              f"{' (' + ', '.join(hits) + ')' if hits else ''}"
              f"{'' if t['billing_type'] == 'usage' else ' (not Flex billed)'}")
        print(f"Admin override:  {s['managed_override']}    Shown: {'no (hidden)' if s['hidden'] else 'yes'}")
        print(f"Result:          {rules.managed_label(managed)}")
        for kind in ("cases", "detections", *db.FUSION_KINDS):
            p = db.tenant_pull(con, t["id"], kind)
            print(f"Last {views.kind_name(kind):<21} ok: {views.local(p.get('last_ok')) or 'never'}   "
                  f"last try: {views.local(p.get('last_try')) or 'never'} ({p.get('last_status') or '-'})")
        print("\nOld API cases stored (newest first):")
        for c in con.execute("SELECT * FROM cases WHERE tenant_id=? ORDER BY created_at DESC LIMIT 20", (t["id"],)):
            shown = "shown" if rules.case_visible(dict(c)) else "not shown (closed too long ago)"
            print(f"  {views.local(c['created_at'])}  {c['severity']:<13} {c['status']:<15} {c['id']}  {shown}")
            print(f"      {c['name']}")
        print("\nOld API detections stored (newest 20):")
        for d in con.execute("SELECT * FROM detections WHERE tenant_id=? ORDER BY time DESC LIMIT 20", (t["id"],)):
            print(f"  {views.local(d['time'])}  score {d['severity']} = {rules.detection_severity(d['severity']):<13} "
                  f"{d['rule']}  on {d['device']}")
        print("\nNew API cases stored (newest 20):")
        for c in con.execute("SELECT * FROM fusion_cases WHERE tenant_id=? ORDER BY created_at DESC LIMIT 20", (t["id"],)):
            print(f"  {views.local(c['created_at'])}  severity {c['severity']}  {c['status']:<15} {c['short_id']}  "
                  f"{'open' if rules.new_case_is_open(dict(c)) else 'closed'}  handled by {c['managed_by'] or '-'}")
            print(f"      {c['name']}")
        print("\nNew API detections stored (newest 20):")
        rows = [dict(r) for r in con.execute("SELECT * FROM fusion_detections WHERE tenant_id=? ORDER BY time DESC", (t["id"],))]
        for d in rows[:20]:
            print(f"  {views.local(d['time'])}  score {d['severity']} = {rules.new_detection_severity(d['severity']):<13} "
                  f"{d['title']}  on {d['device'] or '-'}")
        kinds = Counter(k or "(none)" for d in rows for k, _ in fusion.entities(json.loads(d["raw"])))
        if rows:
            print("Kinds of things these detections name: " + (", ".join(f"{k} {n}" for k, n in kinds.most_common(10)) or "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())

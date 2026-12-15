"""Prints what the dashboard has stored about one firewall (bash show-firewall.sh SERIAL).

Shows the firewall as Sophos sent it and as the dashboard reads it: customer,
connection, HA, firmware and updates offered, and licences (Flex, term or
trial). Never prints a Sophos key. Contains the firewall's public addresses,
so treat the output as confidential.
"""
import json
import sys

from . import db, rules, views
from .showtenant import print   # noqa: A004  (drops terminal control characters)


def _raw(text):
    try:
        return json.dumps(json.loads(text or "null"), indent=2, sort_keys=True)
    except ValueError:
        return "(unreadable)"


def main():
    if len(sys.argv) < 2:
        print("Usage:  bash show-firewall.sh SERIAL   (or part of the firewall's name)")
        return 1
    q = sys.argv[1].strip()
    con = db.connect()
    rows = [dict(r) for r in con.execute(
        "SELECT * FROM firewalls WHERE serial = ? OR LOWER(name) LIKE ? OR LOWER(hostname) LIKE ? ORDER BY serial",
        (q.upper(), f"%{q.lower()}%", f"%{q.lower()}%"))]
    lic_only = None
    if not rows:
        lic_only = con.execute("SELECT * FROM firewall_licences WHERE serial=?", (q.upper(),)).fetchone()
        if lic_only is None:
            print("No firewall with that serial number or name is stored. Check the serial in Sophos Central, "
                  "and that the firewall collector has run (Data status page).")
            return 1
        rows = [{"serial": lic_only["serial"], "tenant_id": lic_only["tenant_id"], "id": None}]
        print("Only the licence list knows this firewall: it hasn't been read from the customer yet "
              "(customer hidden, refused, or not pulled yet).")
    if len(rows) > 5:
        print(f"{len(rows)} firewalls match; showing the first 5. Type the full serial number to see one.")
    for f in rows[:5]:
        t = con.execute("SELECT * FROM tenants WHERE id=?", (f["tenant_id"],)).fetchone()
        s = db.tenant_setting(con, f["tenant_id"])
        lic = con.execute("SELECT * FROM firewall_licences WHERE serial=?", (f["serial"],)).fetchone()
        fw = con.execute("SELECT * FROM firewall_firmware WHERE firewall_id=?", (f["id"],)).fetchone()
        print("=" * 70)
        print(f"Firewall:        {f.get('name') or '-'}  (hostname {f.get('hostname') or '-'})")
        print(f"Serial / ID:     {f['serial']}  /  {f['id'] or '-'}")
        print(f"Customer:        {rules.tenant_name(dict(t)) if t else '(not in the customer list)'}"
              f"    Shown: {'no (hidden)' if s['hidden'] else 'yes'}")
        if f.get("id"):
            print(f"Model:           {f['model']}    Firmware: {f['firmware']}")
            print(f"Connected:       {'yes' if f['connected'] else 'NO'}    Suspended: {'yes' if f['suspended'] else 'no'}"
                  f"    Managing: {f['managing_status']}    Reporting: {f['reporting_status']}")
            print(f"HA cluster:      {f['cluster_mode'] or 'not clustered'}  status {f['cluster_status'] or '-'}"
                  f"  peer {f['peer_serial'] or '-'}")
            print(f"State changed:   {views.local(f['state_changed_at']) or '-'}    Read: {views.local(f['fetched_at'])}")
        if fw:
            print(f"Firmware check:  current {fw['current']}, offered: {fw['upgrade_to'] or 'none (up to date)'}"
                  f"    checked {views.local(fw['checked_at'])}")
        else:
            print("Firmware check:  not checked yet")
        if lic:
            print(f"Licence:         {lic['licence_class'].upper()}    term ends: {lic['term_end'] or '-'}"
                  f"    last seen by Sophos: {views.local(lic['last_seen_at']) or 'never'}")
            for x in json.loads(lic["raw"] or "{}").get("licenses") or []:
                if isinstance(x, dict):
                    print(f"  - {x.get('type')!s:<10} {(x.get('product') or {}).get('code')!s:<30} "
                          f"{x.get('startDate')!s:.10} to {x.get('endDate')!s:.10}")
        else:
            print("Licence:         not in Sophos's firewall licence list")
        for kind in ("firewalls", "firmware"):
            p = db.tenant_pull(con, f["tenant_id"], kind)
            print(f"Customer's last {kind:<9} ok: {views.local(p.get('last_ok')) or 'never'}"
                  f"   last try: {views.local(p.get('last_try')) or 'never'} ({p.get('last_status') or '-'})")
        if f.get("id"):
            print("\nAs Sophos sent it (firewall):")
            print(_raw(con.execute("SELECT raw FROM firewalls WHERE id=?", (f["id"],)).fetchone()[0]))
        if fw:
            print("\nAs Sophos sent it (firmware check):")
            print(_raw(fw["raw"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

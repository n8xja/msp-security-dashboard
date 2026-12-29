"""API probe: checks what your read-only Sophos credential can reach.

Run it with:  bash probe-api.sh                (cases and detections)
              bash probe-api.sh --firewalls    (firewalls, firewall licences, firmware check, alerts)
              bash probe-api.sh --fusion       (the new Sophos Fusion API, see probe_fusion.py)
              bash probe-api.sh --fusion-compare   (classic and Fusion side by side, see probe_compare.py)

It prints only HTTP status codes, field names, counts and Sophos's own
category values (such as severity or licence type). It never prints customer
names, IDs, case titles, device names, user names or secrets, so the output is
safe to paste into a chat.
"""
import datetime as dt
import logging
import re
import sys
from collections import Counter

from . import config
from .probe_compare import run_compare
from .probe_fusion import run_fusion
from .rules import product_codes
from .sophos import Sophos, SophosError, safe_word

# Field names are printed only if they look like ordinary programming names.
# A key such as an email, host name, path or ID is shown as <map: N keys> instead.
SAFE_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,40}$")
# Category values are printed only if they look like short code words.
SAFE_VALUE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")
MAX_KEYS = 50          # a map bigger than this is shown as <map: N keys>
MAX_DISTINCT = 10      # a field with more distinct values than this shows only the count
MAX_DEPTH = 5
NOT_SHOWN = {"rawData"}  # free-form Sophos data: never looked into

# Category fields printed for each kind of record: top-level fields of each record only.
TENANT_CATEGORIES = ("billingType", "status", "managed", "dataRegion", "dataGeography", "primary")
CASE_CATEGORIES = ("severity", "status", "type", "managedBy")
DETECTION_CATEGORIES = ("severity", "type", "category", "detectionLicenses", "mitreAttackTactic",
                        "investigationStatus")
# Firewall category fields, as dotted paths into each record (nested values are allowed here).
# Only Sophos enum fields belong in these lists: never a name, host name, serial, ID or address.
FIREWALL_LICENCE_CATEGORIES = ("modelType", "owner.type", "licenses[].type", "licenses[].perpetual",
                               "licenses[].product.genericCode")
FIREWALL_CATEGORIES = ("status.managingStatus", "status.reportingStatus", "status.managing", "status.reporting",
                       "status.connected", "status.suspended", "cluster.mode", "cluster.status", "capabilities[]",
                       "createdBy.type", "createdBy.accountType")
SYNC_CATEGORIES = ("status",)
ALERT_CATEGORIES = ("category", "severity", "type", "product", "managedAgent.type", "status")
# Firmware versions look like "SFOS 21.0.1 MR-1-Build123": shown, since they say nothing about a customer
VERSION = re.compile(r"^(SFOS )?[0-9][0-9A-Za-z._-]{0,30}( (GA|MR|EAP|Build)[0-9A-Za-z._-]{0,20})?$")
# Values that look like an address, host name or serial are never printed, even from a category field
LOOKS_PRIVATE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$|\..*\.|^(?=.*\d)[A-Za-z0-9]{10,}$")


def shape(obj, path="", out=None, depth=0):
    """Field names and types, e.g. '[].severity: str'. Never values."""
    out = {} if out is None else out
    if depth > MAX_DEPTH:
        return out
    if isinstance(obj, dict):
        if len(obj) > MAX_KEYS or not all(isinstance(k, str) and SAFE_KEY.match(k) for k in obj):
            out[path or "(top)"] = f"<map: {len(obj)} keys>"
            return out
        for k, v in obj.items():
            p = f"{path}.{k}" if path else k
            if k in NOT_SHOWN:
                out[p] = "<not shown>"
            else:
                shape(v, p, out, depth + 1)
    elif isinstance(obj, list):
        out.setdefault(f"{path}[]", "list")
        for item in obj[:25]:
            shape(item, f"{path}[]", out, depth + 1)
    else:
        out.setdefault(path, type(obj).__name__)
    return out


def categories(items, keys):
    """Counts of category values, e.g. {'severity': Counter({'high': 3})}.

    Only the named top-level fields of each record, and only values that look
    like code words; anything else is counted as <other>.
    """
    seen = {}
    for it in items:
        if not isinstance(it, dict):
            continue
        for k in keys:
            if k not in it:
                continue
            v = it[k]
            vals = v if isinstance(v, list) else [v]
            for x in vals:
                x = str(x) if isinstance(x, (str, int, bool)) else ""
                seen.setdefault(k, Counter())[x if SAFE_VALUE.match(x) else "<other>"] += 1
    return seen


def dig(obj, path):
    """Values at a dotted path, where 'x[]' steps into every item of a list x."""
    vals = [obj]
    for part in path.split("."):
        nxt = []
        many = part.endswith("[]")
        key = part[:-2] if many else part
        for v in vals:
            v = v.get(key) if isinstance(v, dict) else None
            if many:
                nxt += v if isinstance(v, list) else []
            elif v is not None:
                nxt.append(v)
        vals = nxt
    return vals


def path_categories(items, paths):
    """Like categories(), for dotted paths; only code-word values, anything else counted as <other>."""
    seen = {}
    for it in items:
        for path in paths:
            for x in dig(it, path):
                x = str(x) if isinstance(x, (str, int, bool)) else ""
                ok = SAFE_VALUE.match(x) and not LOOKS_PRIVATE.search(x)
                seen.setdefault(path, Counter())[x if ok else "<other>"] += 1
    return seen


class Report:
    def __init__(self, write=print):
        self.write = write

    def line(self, label, result):
        self.write(f"{label:.<34} {result}")

    def detail(self, text):
        self.write(f"    {text}")

    def fields(self, obj, title="fields"):
        s = shape(obj)
        self.detail(f"{title}:")
        for k in sorted(s):
            self.detail(f"  {k}: {s[k]}")

    def values(self, items, keys, title="values seen", nested=False):
        c = path_categories(items, keys) if nested else categories(items, keys)
        if not c:
            return
        self.detail(f"{title}:")
        for k in sorted(c):
            if len(c[k]) > MAX_DISTINCT:
                self.detail(f"  {k}: {len(c[k])} different values (not listed)")
                continue
            vals = ", ".join(f"{v} {n}" for v, n in c[k].most_common())
            self.detail(f"  {k}: {vals}")


def product_name(value):
    """Sophos product names (e.g. 'MDR Complete'); anything unusual is hidden."""
    value = value if isinstance(value, str) else ""
    return value if re.match(r"^[A-Za-z0-9 _.:()+&/-]{1,60}$", value) else "<other>"


def pick_tenants(tenants, wanted_id=""):
    """Tenants to try, best first: the one named in .env, else active managed Flex ones."""
    if wanted_id:
        return [t for t in tenants if t.get("id") == wanted_id]

    def rank(t):
        xdr = any(c in config.COLLECT_PRODUCT_CODES for c in product_codes(t))
        return (t.get("status", "active") != "active", not xdr, t.get("managed") is False,
                t.get("billingType") != "usage")
    return sorted(tenants, key=rank)[:3]


def probe_cases(api, t, rep):
    host = t.get("apiHost")
    try:
        d = api.cases_page(t["id"], host)
    except SophosError as e:
        rep.line("  Cases (cases/v1/cases)", f"FAILED: {e}")
        return False
    items = d.get("items") or []
    rep.line("  Cases (cases/v1/cases)", f"OK, {len(items)} cases on the first page")
    rep.fields({k: v for k, v in d.items() if k != "items"}, "response fields (besides items)")
    rep.fields(items, "case fields")
    rep.values(items, CASE_CATEGORIES)
    # Which query options does Sophos accept? 200 = accepted, 400 = not.
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    tries = {"pageSize=100": {"pageSize": 100}, "page=2": {"page": 2, "pageSize": 5},
             "pageTotal=true": {"pageTotal": "true"}, "createdAfter=7 days ago": {"createdAfter": since},
             "updatedAfter=7 days ago": {"updatedAfter": since}, "status=new": {"status": "new"},
             "sort=createdAt:desc": {"sort": "createdAt:desc"}}
    for label, params in tries.items():
        try:
            d2 = api.cases_page(t["id"], host, params)
            rep.detail(f"option {label}: accepted, {len(d2.get('items') or [])} items")
        except SophosError as e:
            rep.detail(f"option {label}: {e}")
    return True


def probe_detections(api, t, rep):
    now = dt.datetime.now(dt.timezone.utc)
    body = {"from": (now - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "to": now.strftime("%Y-%m-%dT%H:%M:%S.000Z")}
    try:
        run, results = api.detections_query(t["id"], t.get("apiHost"), body)
    except SophosError as e:
        rep.line("  Detections (last 24 hours)", f"FAILED: {e}")
        return False
    items = results.get("items") or []
    rep.line("  Detections (last 24 hours)", f"OK, {len(items)} on the first page")
    rep.fields(run, "query run fields")
    rep.fields({k: v for k, v in results.items() if k != "items"}, "results fields (besides items)")
    rep.fields(items, "detection fields")
    rep.values(items, DETECTION_CATEGORIES)
    return True


def run(api, rep, wanted_id=""):
    """Runs every check. Returns 0 if cases and detections both worked on some tenant."""
    try:
        api.token()
        rep.line("1. Sign-in to Sophos", "OK")
        me = api.whoami()
        rep.line("2. Who am I", f"OK ({me.get('idType')})")
        tenants = api.tenants()
    except SophosError as e:
        rep.line("Stopped", str(e))
        return 2
    rep.line("3. Tenant list", f"OK, {len(tenants)} tenants")
    rep.values(tenants, TENANT_CATEGORIES, "tenant categories")
    rep.fields(tenants[:25], "tenant fields")
    codes = Counter(str(p.get("code")) for t in tenants for p in (t.get("products") or [])
                    if isinstance(p, dict) and SAFE_VALUE.match(str(p.get("code"))))
    if codes:
        rep.detail("product codes on tenants (code: number of tenants):")
        for code, n in sorted(codes.items()):
            rep.detail(f"  {code}: {n}")

    chosen = pick_tenants(tenants, wanted_id)
    if not chosen:
        rep.line("4. Test tenant", "none found" + (" (check PROBE_TENANT_ID)" if wanted_id else ""))
        return 2
    cases_ok = detections_ok = False
    for n, t in enumerate(chosen, 1):
        rep.write("")
        rep.line(f"4.{n} Test tenant", f"tenant {n} of {len(chosen)}, billingType {safe_word(t.get('billingType'))}, "
                 f"managed {safe_word(str(t.get('managed')))}, region {safe_word(t.get('dataRegion'))}")
        try:
            lic = api.tenant_licenses(t["id"])
            rep.line("  Licences", f"OK, {len(lic)} licences")
            rep.fields(lic, "licence fields")
            rows = sorted({(safe_word(x.get("type")) or "<other>",
                            safe_word((x.get("product") or {}).get("code")) or "<other>",
                            product_name((x.get("product") or {}).get("name")))
                           for x in lic if isinstance(x, dict)})
            rep.detail("licences (type | product code | product name):")
            for r in rows:
                rep.detail("  " + " | ".join(r))
        except SophosError as e:
            rep.line("  Licences", f"FAILED: {e}")
        cases_ok = probe_cases(api, t, rep) or cases_ok
        detections_ok = probe_detections(api, t, rep) or detections_ok
        if cases_ok and detections_ok:
            break
    rep.write("")
    rep.line("Result", f"cases {'OK' if cases_ok else 'NOT reachable'}, "
             f"detections {'OK' if detections_ok else 'NOT reachable'}")
    return 0 if cases_ok and detections_ok else 1


# ---------------------------------------------------------------- firewalls --
def licence_class(item):
    """How a firewall is licensed, from its own subscriptions: 'usage', 'term', 'trial', a mix, or 'base only'.

    The base licence (named after the firewall model, id equal to the serial) is left out: every firewall has one.
    """
    serial = str(item.get("serialNumber") or "").upper()
    subs = [x for x in (item.get("licenses") or []) if isinstance(x, dict) and str(x.get("id") or "").upper() != serial]
    kinds = sorted({safe_word(x.get("type")) or "<other>" for x in subs})
    return "+".join(kinds) if kinds else "base only"


def probe_firewall_licences(api, rep):
    """Partner-wide firewall licence list. Returns the items read (first pages only)."""
    items, page = [], 1
    try:
        while page <= 5:                       # enough to see the shapes; the collector reads everything
            d = api.firewall_licences(page)
            got = [i for i in (d.get("items") or []) if isinstance(i, dict)]
            items += got
            pages = d.get("pages") if isinstance(d.get("pages"), dict) else {}
            total, count = pages.get("total"), pages.get("items")
            num = lambda x: x if isinstance(x, int) and not isinstance(x, bool) else "?"  # noqa: E731
            if page == 1:
                rep.line("2. Firewall licences (partner)", f"OK, {num(count)} firewalls in {num(total)} page(s)")
                rep.fields({k: v for k, v in d.items() if k != "items"}, "response fields (besides items)")
            if not got or not isinstance(total, int) or page >= total:
                break
            page += 1
    except SophosError as e:
        rep.line("2. Firewall licences (partner)", f"FAILED: {e}")
        return []
    rep.fields(items[:25], "firewall licence fields")
    rep.values(items, FIREWALL_LICENCE_CATEGORIES, nested=True)
    kinds = Counter(licence_class(i) for i in items)
    rep.detail("subscription types per firewall (base licence left out):")
    for k, n in kinds.most_common():
        rep.detail(f"  {k}: {n}")
    rep.detail(f"with billingTenant: {sum(1 for i in items if isinstance(i.get('billingTenant'), dict))}, "
               f"with tenant: {sum(1 for i in items if isinstance(i.get('tenant'), dict))}, "
               f"with lastSeenAt: {sum(1 for i in items if i.get('lastSeenAt'))}")
    return items


def firewall_tenants(licences, tenants, wanted_id=""):
    """Up to 3 tenants that have firewalls, as tenant records (for their API host)."""
    by_id = {t.get("id"): t for t in tenants}
    if wanted_id:
        return [by_id[wanted_id]] if wanted_id in by_id else []
    counts = Counter()
    for i in licences:
        for k in ("tenant", "billingTenant"):
            tid = (i.get(k) or {}).get("id") if isinstance(i.get(k), dict) else None
            if tid in by_id:
                counts[tid] += 1
                break
    return [by_id[t] for t, _ in counts.most_common(3)]


def probe_firmware(api, t, rep, firewalls):
    host = t.get("apiHost")
    # Permission check first: an empty list asks about nothing. 403 = this credential may not use it.
    try:
        api.firmware_check(t["id"], host, [])
        rep.line("  Firmware check (permission)", "ALLOWED (empty request accepted)")
    except SophosError as e:
        if e.status == 403:
            rep.line("  Firmware check (permission)", "FORBIDDEN for this credential (403)")
            return False
        if e.status not in (400, 422):
            rep.line("  Firmware check (permission)", f"FAILED: {e}")
            return False
        rep.line("  Firmware check (permission)", f"ALLOWED (empty request refused as invalid: {e})")
    ids = [f["id"] for f in firewalls if isinstance(f.get("id"), str)][:50]
    if not ids:
        return True
    try:
        d = api.firmware_check(t["id"], host, ids)
    except SophosError as e:
        rep.line("  Firmware check (real)", f"FAILED: {e}")
        return False
    fws = [f for f in (d.get("firewalls") or []) if isinstance(f, dict)]
    rep.line("  Firmware check (real)", f"OK, {len(fws)} firewalls answered, "
             f"{sum(1 for f in fws if f.get('upgradeToVersion'))} with an upgrade available")
    rep.fields({k: (v[:5] if isinstance(v, list) else v) for k, v in d.items()}, "response fields")
    current = Counter(f.get("firmwareVersion") if VERSION.match(str(f.get("firmwareVersion") or "")) else "<other>"
                      for f in fws)
    rep.detail("current versions: " + ", ".join(f"{v} {n}" for v, n in current.most_common(MAX_DISTINCT)))
    offered = sorted({v for f in fws for v in (f.get("upgradeToVersion") or []) if isinstance(v, str) and VERSION.match(v)})
    rep.detail("versions offered: " + (", ".join(offered[:MAX_DISTINCT]) or "none"))
    return True


def probe_firewall_tenant(api, t, rep):
    host = t.get("apiHost")
    try:
        d = api.firewalls_page(t["id"], host, {"pageTotal": "true", "pageSize": 100})
    except SophosError as e:
        rep.line("  Firewalls (firewall/v1)", f"FAILED: {e}")
        return {}
    fws = [f for f in (d.get("items") or []) if isinstance(f, dict)]
    rep.line("  Firewalls (firewall/v1)", f"OK, {len(fws)} firewalls on the first page")
    rep.fields({k: v for k, v in d.items() if k != "items"}, "response fields (besides items)")
    rep.fields(fws, "firewall fields")
    rep.values(fws, FIREWALL_CATEGORIES, nested=True)
    for label, params in {"pageSize=1000": {"pageSize": 1000}, "page=2": {"page": 2, "pageSize": 1}}.items():
        try:
            d2 = api.firewalls_page(t["id"], host, params)
            rep.detail(f"option {label}: accepted, {len(d2.get('items') or [])} items, "
                       f"maxSize {safe_word((d2.get('pages') or {}).get('maxSize'))}")
        except SophosError as e:
            rep.detail(f"option {label}: {e}")
    result = {"firewalls": True, "firmware": probe_firmware(api, t, rep, fws)}
    groups = sorted({f["group"]["id"] for f in fws if isinstance(f.get("group"), dict) and isinstance(f["group"].get("id"), str)})
    if groups:
        try:
            s = api.group_sync_status(t["id"], host, groups[0])
            items = [i for i in (s.get("items") or []) if isinstance(i, dict)]
            rep.line("  Group sync status", f"OK, {len(items)} firewalls in the first group")
            rep.fields(items, "sync fields")
            rep.values(items, SYNC_CATEGORIES)
            result["sync"] = True
        except SophosError as e:
            rep.line("  Group sync status", f"FAILED: {e}")
    else:
        rep.line("  Group sync status", "not tried (no firewall here is in a group)")
    try:
        a = api.alerts_page(t["id"], host, {"product": "firewall", "pageSize": 100})
        items = [i for i in (a.get("items") or []) if isinstance(i, dict)]
        rep.line("  Firewall alerts (common/v1)", f"OK, {len(items)} open firewall alerts")
        rep.fields(items, "alert fields")
        rep.values(items, ALERT_CATEGORIES, nested=True)
        result["alerts"] = True
    except SophosError as e:
        rep.line("  Firewall alerts (common/v1)", f"FAILED: {e}")
    return result


def run_firewalls(api, rep, wanted_id=""):
    """Firewall checks. Returns 0 if firewalls and licences were readable on some tenant."""
    try:
        api.token()
        me = api.whoami()
        rep.line("1. Sign-in and who am I", f"OK ({safe_word(me.get('idType'))})")
    except SophosError as e:
        rep.line("Stopped", str(e))
        return 2
    licences = probe_firewall_licences(api, rep)
    try:
        # Only to find each tenant's API host for this one-off check. The dashboard itself takes its
        # customer list from the Partner Console.
        tenants = api.tenants()
    except SophosError as e:
        rep.line("Stopped", f"tenant API hosts not readable: {e}")
        return 2
    chosen = firewall_tenants(licences, tenants, wanted_id)
    if not chosen:
        rep.line("3. Test tenant", "none with firewalls found" + (" (check PROBE_TENANT_ID)" if wanted_id else ""))
        return 1 if licences else 2
    results = []
    for n, t in enumerate(chosen, 1):
        rep.write("")
        rep.line(f"3.{n} Test tenant", f"tenant {n} of {len(chosen)}, billingType {safe_word(t.get('billingType'))}, "
                 f"region {safe_word(t.get('dataRegion'))}")
        results.append(probe_firewall_tenant(api, t, rep))
    ok = lambda k: any(r.get(k) for r in results)  # noqa: E731
    rep.write("")
    rep.line("Result", f"licences {'OK' if licences else 'NOT reachable'}, firewalls {'OK' if ok('firewalls') else 'NOT reachable'}, "
             f"firmware check {'OK' if ok('firmware') else 'NOT allowed or failed'}, "
             f"group sync {'OK' if ok('sync') else 'not confirmed'}, alerts {'OK' if ok('alerts') else 'not confirmed'}")
    return 0 if licences and ok("firewalls") else 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    checks = {"--firewalls": (" (firewalls)", run_firewalls), "--fusion": (" (Sophos Fusion)", run_fusion),
              "--fusion-compare": (" (classic and Fusion compared)", run_compare)}
    title, check = next((checks[a] for a in argv if a in checks), ("", run))
    rep = Report()
    rep.write("MSP Security Dashboard: API probe" + title)
    rep.write("Prints status codes, field names and category values only. "
              "No customer names, IDs or secrets.\n")
    problems = config.check()
    if problems:
        for p in problems:
            rep.write(f"Settings problem: {p}")
        return 2
    try:
        api = Sophos()
    except SophosError as e:
        rep.write(str(e))
        return 2
    try:
        return check(api, rep, config.PROBE_TENANT_ID)
    except KeyboardInterrupt:
        rep.write("Stopped by you before the end.")
        return 3
    except Exception as e:  # never show a traceback: it could quote Sophos data
        rep.write(f"Stopped by an unexpected error ({type(e).__name__}). Paste this output into the chat.")
        return 3


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)       # log lines may hold a tenant ID, and this output gets shared
    sys.exit(main())

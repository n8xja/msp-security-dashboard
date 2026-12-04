"""API probe: checks what your read-only Sophos credential can reach.

Run it with:  bash probe-api.sh

It prints only HTTP status codes, field names, counts and Sophos's own
category values (such as severity or licence type). It never prints customer
names, IDs, case titles, device names, user names or secrets, so the output is
safe to paste into a chat.
"""
import datetime as dt
import re
import sys
from collections import Counter

from . import config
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

    def values(self, items, keys, title="values seen"):
        c = categories(items, keys)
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


def main():
    rep = Report()
    rep.write("MSP Security Dashboard: API probe")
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
        return run(api, rep, config.PROBE_TENANT_ID)
    except Exception as e:  # never show a traceback: it could quote Sophos data
        rep.write(f"Stopped by an unexpected error ({type(e).__name__}). Paste this output into the chat.")
        return 3


if __name__ == "__main__":
    sys.exit(main())

"""Second Sophos Fusion check: the classic APIs and Fusion side by side.

Run it with:  bash probe-api.sh --fusion-compare

The first check (probe_fusion.py) showed the read-only key works on Fusion.
This one asks every customer with XDR or MDR whether Fusion holds anything,
then compares the two systems for those that do:
  1. detections per day in each, to see whether the classic API goes quiet,
  2. how detection severities are spread in each, to choose the cut-offs,
  3. which values real Fusion cases have.

It only reads, and prints counts and known words only (see probe_fusion.py).
"""
import datetime as dt
import time
from collections import Counter

from .probe_fusion import (CASES_OPTION, CASES_SAMPLE, PAUSE, UTC, XDR_LIKE, Fusion, RateLimited, _age, _count, _dict,
                           _iso, _rows, _try, candidates, dig, show_values, survey)
from .rules import parse_time, product_codes
from .sophos import SophosError, check_host, safe_word

MAX_ASKED = 300         # customers asked whether Fusion holds anything (2 calls each)
MAX_PAGES = 20          # pages of 100 classic detections read for one customer
MAX_COMPARED = 8        # customers with Fusion data compared in detail
DAYS = 14
STEPS = tuple(i / 10 for i in range(11))        # 0.0, 0.1 ... 1.0
CASE_FIELDS = ("managedBy", "type { name }", "primaryVerdict { name }", "secondaryStatus { name }", "closedAt")


def fusion_count(fusion, t, since, until, at_least=0.0):
    """How many Fusion detections between two times, at or above a severity."""
    cql = f"from alert where severity >= {at_least:.1f} earliest='{_iso(since)}' latest='{_iso(until)}'"
    total = _count(_dict(fusion.detections(t, None, cql=cql).get("alerts")).get("total_results"))
    if total is None:
        raise SophosError("no count given")
    return total


def classic_detections(api, t, since, until, sleep):
    """(detections, True if that is all of them). Slower than the collector's own read, to leave it room."""
    run, first = api.detections_query(t["id"], t.get("apiHost"), {"from": _iso(since), "to": _iso(until)})
    items, pages = _rows(first.get("items")), _count(_dict(first.get("pages")).get("total"))
    base = f"{check_host(t.get('apiHost'))}/detections/v1/queries/detections/{run['id']}/results"
    for page in range(2, min(pages or 1, MAX_PAGES) + 1):
        sleep(PAUSE)
        items += _rows(api.call("GET", base, {"X-Tenant-ID": t["id"]}, {"page": page, "pageSize": 100}).get("items"))
    return items, (pages or 1) <= MAX_PAGES and (pages is not None or len(items) < 100)


def newest(items):
    return _age(max((i["createdAt"] for i in items if isinstance(i.get("createdAt"), str)), default=None), dt.datetime.now(UTC))


def show_products(rep, everyone, found):
    """XDR and MDR product codes of customers with Fusion data against all customers: is there a telltale code?"""
    def tally(tenants):
        return Counter(c for t in tenants for c in product_codes(t) if XDR_LIKE.search(c) and safe_word(c) and len(c) <= 32)
    total, moved = tally(everyone), tally(found)
    rep.detail("XDR and MDR product codes (customers with Fusion data, of all customers with that code):")
    for code in sorted(total):
        rep.detail(f"  {code}: {moved[code]} of {total[code]}")


def by_day(times, now):
    """How many times fall in each of the last DAYS 24-hour periods; period 0 is the last 24 hours."""
    out = Counter()
    for text in times:
        try:
            t = parse_time(text if isinstance(text, str) else None)
        except (OverflowError, ValueError):
            t = None
        if t and 0 <= (now - t).total_seconds() < DAYS * 86400:
            out[int((now - t).total_seconds() // 86400)] += 1
    return out


def classic_status(e):
    return f"HTTP {e.status}" if e.status else "no usable answer"


def compare_detections(fusion, api, t, rep, now):
    """Prints both systems per day and per severity. Returns True if both could be read completely."""
    whole = False
    try:
        old, whole = classic_detections(api, t, now - dt.timedelta(days=DAYS), now, fusion.sleep)
    except SophosError as e:
        rep.line("  Classic detections", f"FAILED: {classic_status(e)}")
        old = None
    old_days = by_day([d.get("time") or d.get("sensorGeneratedAt") for d in old or []], now)
    new_days, problems = {}, set()
    for day in range(DAYS):
        until = now - dt.timedelta(days=day)
        n, why = _try(lambda: fusion_count(fusion, t, until - dt.timedelta(days=1), until))
        if why:
            problems.add(why)
        new_days[day] = n
    if problems:
        rep.line("  Fusion detections", "some days FAILED (shown as ?): " + ", ".join(sorted(problems)))
    rep.line("  Detections per 24 hours", "oldest first, the last one is the past 24 hours")
    rep.detail("classic: " + ("not read" if old is None else " ".join(str(old_days[d]) for d in reversed(range(DAYS)))))
    rep.detail("Fusion:  " + " ".join("?" if new_days[d] is None else str(new_days[d]) for d in reversed(range(DAYS))))
    if old is not None and not whole:
        rep.detail(f"classic is INCOMPLETE: only the first {len(old)} were read, so its days can look too low")
    if whole and not problems and any(new_days.values()):
        first = max(d for d, n in new_days.items() if n)
        rep.detail(f"Fusion's first data: {first + 1} day(s) back{' or earlier' if first == DAYS - 1 else ''}; "
                   f"classic detections since that day ended: {sum(old_days[d] for d in range(first))}")
    if old:
        rep.detail("classic severity (0 to 10):")
        show_values(rep, old, "severity")
    since, counts = now - dt.timedelta(days=DAYS), []
    for step in STEPS:
        n, why = _try(lambda: fusion_count(fusion, t, since, now, step))
        if why:
            problems.add(why)
        counts.append(f"{step:.1f}: {'?' if why else n}")
    rep.detail("Fusion severity, how many at or above: " + ", ".join(counts))
    return whole and not problems


def compare_cases(fusion, api, t, rep, now):
    """Newest case in each system, and the values Fusion's cases have."""
    try:
        old = _rows(api.cases_page(t["id"], t.get("apiHost"), {"sort": "createdAt:desc", "pageSize": 1}).get("items"))
        rep.line("  Classic cases", f"newest is {_age(old[0].get('createdAt') if old else None, now)}")
    except SophosError as e:
        rep.line("  Classic cases", f"FAILED: {classic_status(e)}")
    c, why = _try(lambda: fusion.cases(t, CASES_SAMPLE, 100))
    if why:
        rep.line("  Fusion cases", f"FAILED: {why}")
        return False
    items = _rows(c.get("cases"))
    rep.line("  Fusion cases", f"{_count(c.get('totalCount'))} in all, {len(items)} read, newest is "
             f"{newest(items)}")
    if not items:
        return True
    show_values(rep, items, "severity")
    show_values(rep, items, "primaryStatus.name")
    for field in CASE_FIELDS:
        d, why = _try(lambda: fusion.cases(t, CASES_OPTION % field, 100))
        rows = _rows(_dict(d).get("cases"))
        if why:
            rep.detail(f"  {field}: {why}")
        elif field == "closedAt":
            closed = sum(1 for i in rows if dig(i, "closedAt"))
            rep.detail(f"  closedAt: filled in on {closed} of {len(rows)}")
        else:
            show_values(rep, rows, field.replace(" { ", ".").replace(" }", ""))
    return True


def run_compare(api, rep, wanted_id="", sleep=time.sleep):
    """Returns 0 if at least one customer could be compared in full."""
    now = dt.datetime.now(UTC)
    try:
        api.token()
        api.whoami()
        tenants = candidates(api.tenants(), wanted_id)
    except SophosError as e:
        rep.line("Stopped", f"couldn't sign in or read the customer list: {classic_status(e)}")
        return 2
    rep.line("1. Customers with XDR or MDR", str(len(tenants)))
    if not tenants:
        rep.line("Stopped", "no customer to ask" + (" (check PROBE_TENANT_ID)" if wanted_id else ""))
        return 2
    rep.write(f"Asking each one. Expect about {max(1, round(len(tenants[:MAX_ASKED]) * 3.5 / 60))} quiet minutes here...")
    fusion, done, found = Fusion(api, sleep), 0, []
    try:
        found = [r for r in survey(fusion, tenants, rep, now, MAX_ASKED, "2") if r[1] or r[2]]
        show_products(rep, tenants, [r[0] for r in found])
        # Those with cases first: they are the rarest, and the first check missed them
        found.sort(key=lambda r: (bool(r[1]), r[2] or 0), reverse=True)
        for n, (t, _, _) in enumerate(found[:MAX_COMPARED], 1):
            rep.write("")
            rep.line(f"3.{n} Compared customer", f"{n} of {min(len(found), MAX_COMPARED)}")
            detections = compare_detections(fusion, api, t, rep, now)
            cases = compare_cases(fusion, api, t, rep, now)
            done += detections and cases
    except RateLimited:
        rep.line("Stopped", "Sophos says too many calls (HTTP 429). Not a refusal of the key: try again in an hour")
    rep.write("")
    rep.line("Result", f"customers with Fusion data {len(found)}, compared in full {done}")
    return 0 if done else 1

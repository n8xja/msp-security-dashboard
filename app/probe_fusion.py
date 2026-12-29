"""Sophos Fusion check: what the new GraphQL API answers to your read-only key.

Run it with:  bash probe-api.sh --fusion

Sophos is moving customers from the classic Cases and Detections APIs to Sophos
Fusion. Once a customer has moved, the classic APIs still answer but have
nothing new. This check finds out, before any of the dashboard is changed:
  1. whether a read-only partner key may read Fusion for a customer,
  2. how many customers already have data in Fusion,
  3. which fields and severity numbers Fusion returns.

It only reads. Like the other probes it prints status codes, field names,
counts and known category values only; any value or field it doesn't know is
only counted, because it could hold customer text. The Fusion queries never ask
for titles or device names. (The classic answers, read for comparison, do hold
them; they are never printed.) The names in Sophos's own schema are printed too.
"""
import datetime as dt
import re
import time
from collections import Counter

from . import config
from .rules import has_xdr_or_mdr, parse_time, product_codes
from .sophos import SophosError, safe_word

UTC = dt.timezone.utc
MAX_TENANTS = 60        # customers asked in step 4 (2 calls each)
MAX_ACCESS_TRIES = 20   # customers tried in step 3 before deciding the key is refused
PAUSE = 1.3             # seconds between Fusion calls: the dashboard shares Sophos's 100 calls a minute
XDR_LIKE = re.compile(r"XDR|MDR|MTR")
RATE_LIMIT_STOPS = 3    # calls refused as "too many" before the whole check stops
SCHEMA_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,40}$")

CASES_COUNT = "query ProbeCases($a: CasesArguments!) { cases(arguments: $a) { totalCount cases { createdAt } } }"
CASES_SAMPLE = ("query ProbeCases($a: CasesArguments!) { cases(arguments: $a) { totalCount "
                "cases { id severity createdAt updatedAt primaryStatus { name } } } }")
CASES_OPTION = "query ProbeCases($a: CasesArguments!) { cases(arguments: $a) { cases { id %s } } }"
DETECTIONS_COUNT = ("query ProbeDetections($in: SearchRequestInput) { detectionSearch(in: $in) "
                    "{ status alerts { total_results } } }")
DETECTIONS_SAMPLE = ("query ProbeDetections($in: SearchRequestInput) { detectionSearch(in: $in) "
                     "{ status alerts { total_results list { id status metadata { severity created_at { seconds } } } } } }")
DETECTIONS_OPTION = ("query ProbeDetections($in: SearchRequestInput) { detectionSearch(in: $in) "
                     "{ alerts { list { id %s } } } }")
TYPE_FIELDS = "query ProbeType($n: String!) { __type(name: $n) { fields { name } } }"

# Extra fields the dashboard would like, tried one at a time so one refusal doesn't hide the rest
CASE_OPTIONS = ("managedBy", "closedAt", "detectionsCount", "assigneeId", "type { name }",
                "primaryVerdict { name }", "secondaryStatus { name }")
DETECTION_OPTIONS = ("sensor_types", "attack_technique_ids", "alerting_rules { id }", "source_entities { subtype }",
                     "target_entities { subtype }", "metadata { first_seen_at { seconds } }")
# The only words printed as values. Status and type names could be a company's own, so others are only counted.
WORDS = {w.replace(" ", ""): w for w in (
    "new", "open", "active", "in progress", "investigating", "awaiting action", "action required", "on hold", "pending",
    "suspended", "handed off", "acknowledged", "closed", "resolved", "archived", "reopened",
    "provider", "customer", "sophos", "self", "partner",
    "security investigation", "investigation", "incident", "threat hunt", "health", "managed", "active threat",
    "true positive", "true positive benign", "true positive malicious", "false positive", "benign", "malicious",
    "suspicious", "inconclusive", "authorized activity", "not actionable", "other", "suppressed", "none",
    "draft", "waiting", "waiting on customer", "awaiting customer", "customer action required", "in review", "escalated",
    "triage", "done", "completed", "cancelled", "duplicate", "remediated", "contained", "threat", "vulnerability",
    "compliance", "not set", "undetermined", "unknown", "no threat found", "mdr investigation", "xdr investigation",
    "ok", "success", "partial", "failed", "error", "running", "finished", "timeout")}
BAD_SEARCH = ("failed", "error", "timeout", "running", "pending", "partial", "cancelled")
TYPES = ("Case", "Alert2", "AlertsMetadata")


def _iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _cql(days, now):
    return f"from alert where severity >= 0.0 earliest='{_iso(now - dt.timedelta(days=days))}' latest='{_iso(now)}'"


def _dict(v):
    return v if isinstance(v, dict) else {}


def _rows(v):
    return [i for i in v if isinstance(i, dict)] if isinstance(v, list) else []


def _count(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _age(text, now):
    try:
        t = parse_time(text)
    except (OverflowError, ValueError):
        t = None
    return "none" if not t else f"{max(0, (now - t).days)} days old"


def known(value):
    """A value fit to print: a small whole number or a word from WORDS; '<other>' for anything else."""
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 10:
        return str(value)
    return WORDS.get(re.sub(r"[_\s-]", "", value).lower(), "<other>") if isinstance(value, str) else "<other>"


def show_values(rep, items, path):
    found = Counter(known(v) for i in items for v in dig(i, path))
    if found:
        rep.detail(f"  values of {path}: " + ", ".join(f"{v} {n}" for v, n in found.most_common()))


def show_fields(rep, items, paths, title):
    """How many records have each field we asked for, and its type. Unasked fields are not looked at."""
    rep.detail(f"{title}:")
    for path in paths:
        got = [v for i in items for v in dig(i, path)]
        kinds = ", ".join(sorted({type(v).__name__ for v in got})) or "-"
        rep.detail(f"  {path}: {len(got)} of {len(items)} ({kinds})")


class RateLimited(Exception):
    """Sophos keeps refusing calls as too many; stop rather than compete with the dashboard."""


def severity_bands(values):
    """Counts of 0-1 severities in steps of 0.1, e.g. {'0.8-0.9': 3}. Anything else is '<other>'."""
    out = Counter()
    for v in values:
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 1:
            out["<other>"] += 1
            continue
        low = min(9, int(round(v, 4) * 10 + 1e-6))
        out[f"{low / 10:.1f}-{(low + 1) / 10:.1f}"] += 1
    return out


def dig(obj, path):
    """The value at a dotted path, as a list of none or one."""
    for key in path.split("."):
        obj = obj.get(key) if isinstance(obj, dict) else None
    return [] if obj is None else [obj]


class Fusion:
    """The Fusion calls, spaced out, with the header style found to work in step 3."""

    def __init__(self, api, sleep=time.sleep):
        self.api, self.sleep, self.partner_header, self.limited = api, sleep, False, 0

    def ask(self, tenant, document, variables, partner_header=None):
        self.sleep(PAUSE)
        both = self.partner_header if partner_header is None else partner_header
        try:
            return self.api.fusion_query(tenant["id"], document, variables, both)
        except SophosError as e:
            self.limited += e.status == 429
            if self.limited >= RATE_LIMIT_STOPS:
                raise RateLimited() from None
            raise

    def cases(self, tenant, document=CASES_COUNT, size=1, **kw):
        d = self.ask(tenant, document, {"a": {"pagination": {"offset": {"page": 1, "perPage": size}}}}, **kw)
        if not isinstance(d.get("cases"), dict):
            raise SophosError("no cases in the answer")
        return d["cases"]

    def detections(self, tenant, now, document=DETECTIONS_COUNT, size=1, days=7, cql="", **kw):
        d = self.ask(tenant, document, {"in": {"cql_query": cql or _cql(days, now), "limit": size, "offset": 0}}, **kw)
        if not isinstance(d.get("detectionSearch"), dict):
            raise SophosError("no detections in the answer")
        state = known(d["detectionSearch"].get("status"))
        if state in BAD_SEARCH:          # a failed search also says "0 detections", which would mislead
            raise SophosError(f"search status {state}")
        return d["detectionSearch"]


def _try(call):
    """(answer, '') or (None, a short safe reason)."""
    try:
        return call(), ""
    except SophosError as e:
        return None, str(e)


def candidates(tenants, wanted_id=""):
    """Customers worth asking: active, with an XDR or MDR product (or a new product name that looks like one)."""
    if wanted_id:
        return [t for t in tenants if t.get("id") == wanted_id]
    return [t for t in tenants if t.get("id") and t.get("status", "active") == "active" and
            (has_xdr_or_mdr(",".join(product_codes(t))) or any(XDR_LIKE.search(c) for c in product_codes(t)))]


def unknown_codes(tenants):
    """XDR- or MDR-looking product codes the dashboard's settings don't list, with how many customers have each."""
    return Counter(c for t in tenants for c in product_codes(t)
                   if XDR_LIKE.search(c) and c not in config.COLLECT_PRODUCT_CODES and safe_word(c))


def check_access(fusion, tenants, rep, now):
    """Tries customers with and without the partner header, printing the first 3. True if any call was answered."""
    works = {False: 0, True: 0}
    for n, t in enumerate(tenants[:3], 1):
        for both in (False, True):
            name = "tenant + partner header" if both else "tenant header only"
            for kind, call in (("cases", lambda: fusion.cases(t, partner_header=both)),
                               ("detections", lambda: fusion.detections(t, now, partner_header=both))):
                answer, why = _try(call)
                works[both] += answer is not None
                rep.detail(f"customer {n}, {name}, {kind}: {'answered' if answer is not None else why}")
    # Refusals may only mean these customers haven't moved yet: look a little further for one that answers
    tried = min(3, len(tenants))
    for t in tenants[3:MAX_ACCESS_TRIES]:
        if any(works.values()):
            break
        tried += 1
        for both in (False, True):
            works[both] += _try(lambda: fusion.cases(t, partner_header=both))[0] is not None
    fusion.partner_header = works[True] > works[False]
    ok = any(works.values())
    rep.line("3. Fusion access", ("OK, using " + ("tenant + partner header" if fusion.partner_header else "tenant header only"))
             if ok else f"REFUSED for every customer tried ({tried})")
    return ok


def survey(fusion, tenants, rep, now, most=MAX_TENANTS, step="4"):
    """Asks each customer how much Fusion holds. Returns [(tenant, cases, detections)], None = not readable."""
    rows, answers, stopped = [], {"cases": Counter(), "detections": Counter()}, None
    for t in tenants[:most]:
        got = {}
        for kind, call in (("cases", lambda: fusion.cases(t).get("totalCount")),
                           ("detections", lambda: _dict(fusion.detections(t, now).get("alerts")).get("total_results"))):
            try:
                total, why = _try(call)
            except RateLimited as e:
                stopped = e
                break
            got[kind] = _count(total)
            answers[kind]["refused or failed: " + why if why else "no count given" if got[kind] is None
                          else "has data" if got[kind] else "answered, but empty"] += 1
        if stopped:
            break
        rows.append((t, got["cases"], got["detections"]))
    more = len(tenants) - len(rows)
    rep.line(f"{step}. Customers asked", f"{len(rows)}" + (f" ({more} more not asked)" if more > 0 else ""))
    for kind, title in (("cases", "Fusion cases, any age"), ("detections", "Fusion detections, last 7 days")):
        rep.detail(f"{title} (number of customers):")
        for text, n in answers[kind].most_common():
            rep.detail(f"  {text}: {n}")
    if stopped:                          # after showing what was learned so far
        raise stopped
    return rows


def classic(api, t, rep, now):
    """The same customer through the classic APIs, to see whether they have gone quiet."""
    def attempt(call):
        try:
            return call(), ""
        except SophosError as e:       # the status only: the classic error word isn't checked against a known list
            return None, f"HTTP {e.status}" if e.status else "no usable answer"
    d, why = attempt(lambda: api.cases_page(t["id"], t.get("apiHost"), {"sort": "createdAt:desc", "pageSize": 1}))
    items = _rows(_dict(d).get("items"))
    rep.line("  Classic cases", f"FAILED: {why}" if why else
             f"newest is {_age(items[0].get('createdAt') if items else None, now)}")
    body = {"from": _iso(now - dt.timedelta(days=7)), "to": _iso(now)}
    d, why = attempt(lambda: api.detections_query(t["id"], t.get("apiHost"), body)[1])
    items = _rows(_dict(d).get("items"))
    rep.line("  Classic detections, 7 days", f"FAILED: {why}" if why else
             f"{len(items)}{' or more' if len(items) >= 100 else ''}")
    if items:
        rep.detail("classic severity (0 to 10), first page:")
        show_values(rep, items, "severity")


def closer_look(fusion, api, t, rep, now):
    """Fields and values for one customer. Returns (cases readable, detections readable)."""
    classic(api, t, rep, now)
    c, c_why = _try(lambda: fusion.cases(t, CASES_SAMPLE, 100))
    if c is None:
        rep.line("  Fusion cases", f"FAILED: {c_why}")
    else:
        items = _rows(c.get("cases"))
        rep.line("  Fusion cases", f"OK, {_count(c.get('totalCount'))} in all, newest is "
                 f"{_age(items[0].get('createdAt') if items else None, now)}")
        show_fields(rep, items, ("id", "severity", "createdAt", "updatedAt", "primaryStatus.name"), "case fields")
        show_values(rep, items, "severity")
        show_values(rep, items, "primaryStatus.name")
        for option in CASE_OPTIONS:
            d, why = _try(lambda: fusion.cases(t, CASES_OPTION % option, 100))
            rep.detail(f"field {option}: {why or 'accepted'}")
            path = option.replace(" { ", ".").replace(" }", "")
            if d is not None and option not in ("closedAt", "assigneeId", "detectionsCount"):
                show_values(rep, _rows(d.get("cases")), path)
    s, s_why = _try(lambda: fusion.detections(t, now, DETECTIONS_SAMPLE, 100))
    if s is None:
        rep.line("  Fusion detections, 7 days", f"FAILED: {s_why}")
    else:
        alerts = _dict(s.get("alerts"))
        items = _rows(alerts.get("list"))
        rep.line("  Fusion detections, 7 days", f"OK, {_count(alerts.get('total_results'))} in all, "
                 f"{len(items)} read, search status {known(s.get('status'))}")
        show_fields(rep, items, ("id", "status", "metadata.severity", "metadata.created_at.seconds"), "detection fields")
        show_values(rep, items, "status")
        bands = severity_bands([_dict(i.get("metadata")).get("severity") for i in items])
        if bands:
            rep.detail("Fusion severity (0 to 1): " + ", ".join(f"{b} {n}" for b, n in sorted(bands.items())))
        for option in DETECTION_OPTIONS:
            _, why = _try(lambda: fusion.detections(t, now, DETECTIONS_OPTION % option, 5))
            rep.detail(f"field {option}: {why or 'accepted'}")
    return c is not None, s is not None


def type_fields(fusion, t, rep):
    """Field names from Sophos's own schema, if it allows asking (says nothing about a customer)."""
    for name in TYPES:
        d, why = _try(lambda: fusion.ask(t, TYPE_FIELDS, {"n": name}))
        names = sorted(f["name"] for f in _rows(_dict(_dict(d).get("__type")).get("fields"))
                       if isinstance(f.get("name"), str) and SCHEMA_NAME.match(f["name"]))
        rep.detail(f"schema fields of {name}: {', '.join(names) if names else why or 'not given'}")


def run_fusion(api, rep, wanted_id="", sleep=time.sleep):
    try:
        return _run(api, rep, wanted_id, sleep)
    except RateLimited:
        rep.line("Stopped", "Sophos says too many calls (HTTP 429). Not a refusal of the key: try again in an hour")
        return 1


def _run(api, rep, wanted_id, sleep):
    """Every Fusion check. Returns 0 if cases and detections were both readable for some customer."""
    now = dt.datetime.now(UTC)
    try:
        api.token()
        me = api.whoami()
        rep.line("1. Sign-in and who am I", f"OK ({safe_word(me.get('idType'))})")
        tenants = api.tenants()
    except SophosError as e:
        rep.line("Stopped", str(e))
        return 2
    chosen = candidates(tenants, wanted_id)
    rep.line("2. Customers with XDR or MDR", f"{len(chosen)} of {len(tenants)}")
    codes = unknown_codes(tenants)
    rep.detail("XDR or MDR product codes the dashboard doesn't know: " +
               (", ".join(f"{c} {n}" for c, n in sorted(codes.items())) or "none"))
    if not chosen:
        rep.line("Stopped", "no customer to ask" + (" (check PROBE_TENANT_ID)" if wanted_id else ""))
        return 2
    fusion = Fusion(api, sleep)
    if not check_access(fusion, chosen, rep, now):
        rep.write("")
        rep.line("Result", "Fusion NOT reachable with this key")
        return 1
    rows = survey(fusion, chosen, rep, now)
    # One customer with the most in Fusion, and one with nothing there, to compare
    with_data = sorted((r for r in rows if r[1] or r[2]), key=lambda r: (bool(r[1]) + bool(r[2]), r[2] or 0), reverse=True)
    without = [r for r in rows if not (r[1] or r[2])]
    looks = [("has data in Fusion", with_data[0][0])] if with_data else []
    looks += [("nothing seen in Fusion", without[0][0])] if without else []
    cases_ok = detections_ok = False
    for n, (label, t) in enumerate(looks, 1):
        rep.write("")
        rep.line(f"5.{n} Closer look", label)
        c, d = closer_look(fusion, api, t, rep, now)
        cases_ok, detections_ok = cases_ok or c, detections_ok or d
    rep.write("")
    type_fields(fusion, looks[0][1], rep)
    rep.write("")
    rep.line("Result", f"Fusion cases {'OK' if cases_ok else 'NOT reachable'}, "
             f"Fusion detections {'OK' if detections_ok else 'NOT reachable'}, "
             f"customers with Fusion data {len(with_data)} of {len(rows)} asked")
    return 0 if cases_ok and detections_ok else 1

"""Collects cases and detections from Sophos Fusion, beside the classic ones (part of the collector).

Sophos is moving customers to Fusion a few at a time. A customer that hasn't moved
simply has nothing there, so:
  - customers seen in Fusion are asked at every pull (same schedule as the classic pulls),
  - the rest are asked in turns, each about every FUSION_CHECK_MINUTES, so a newly
    moved customer is found without thousands of extra calls,
  - a pull asked for on Data status asks everyone,
  - whoever has waited longest goes first, so a few failing customers can't hold up the rest.

The classic pulls share this loop, so Fusion must not hold them up: one attempt per call, stop
at the first "too many requests", and give way once a classic pull is due (after MIN_SECONDS).
Customers not reached then come first next time.

Fusion data goes into its own tables (fusion_cases, fusion_detections). A Fusion
problem shows on Data status and never touches the classic data.
"""
import datetime as dt
import json
import logging
import math
import re
import time

from . import config, db, rules
from .sophos import SophosError

log = logging.getLogger("collector")
UTC = dt.timezone.utc
OVERLAP = dt.timedelta(minutes=30)    # Fusion may list a detection a little after it happened
FIRST_LOOK = dt.timedelta(days=7)     # how far back detections are read for a customer the first time
FIRST_NEW = dt.timedelta(days=1)      # read instead when that is too much for one go
FIRST_PAUSE = 1.0                     # seconds between customers when many are asked at once
MIN_SECONDS = 45                      # a pull gets at least this long, even if a classic pull is due
FULL_EVERY = dt.timedelta(hours=24)   # how often the whole detections window is read again
STOP_AFTER = 3                        # failures in a row (not refusals) before a pull gives up
COMPUTER = ("endpoint", "observedhost", "host")      # kinds of things that are computers, best first


def _iso(t):
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _s(v):
    return rules.norm(v) if isinstance(v, str) else ""


def _d(v):
    return v if isinstance(v, dict) else {}


def _rows(v):
    return [i for i in v if isinstance(i, dict)] if isinstance(v, list) else []


def _number(v):
    """A number, also when it came as text ("0.9"); None for anything else."""
    try:
        v = float(v) if isinstance(v, (int, float, str)) and not isinstance(v, bool) else None
    except (ValueError, OverflowError):
        return None
    return v if v is not None and math.isfinite(v) else None


def _whole(v):
    v = _number(v)
    return int(v) if v is not None and v == int(v) and abs(v) < 2 ** 53 else None


def _time(v):
    """A Fusion {seconds} time as text, or None."""
    seconds = _d(v).get("seconds")
    try:
        return _iso(dt.datetime.fromtimestamp(int(seconds), UTC))
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _id(record):
    if not isinstance(record.get("id"), str) or not record["id"]:
        raise ValueError("no ID")
    return record["id"]


def _score(v):
    """A Fusion severity (0 to 1), or None. Above the scale is kept, and so counts as critical."""
    v = _number(v)
    return round(v, 4) if v is not None and v >= 0 else None


severity = rules.new_detection_severity


def entities(d):
    """[(kind, name)] of the things a detection names (computers, users...)."""
    return [(_s(e.get("subtype")), _s(e.get("display_name")))
            for key in ("source_entities", "target_entities") for e in _rows(d.get(key))]


def store_case(con, tenant_id, c, fetched):
    """Stores one case. Returns True if its severity couldn't be read."""
    closed, status, severity = (rules.parse_time(_s(c.get("closedAt"))), _s(_d(c.get("primaryStatus")).get("name")),
                                _whole(c.get("severity")))
    is_open = rules.new_case_is_open({"status": status, "closed_at": closed})
    if closed and not is_open and closed < dt.datetime.now(UTC) - dt.timedelta(days=config.RETENTION_DAYS):
        # Already past the retention limit. An older copy, perhaps still open, goes too
        con.execute("DELETE FROM fusion_cases WHERE tenant_id=? AND id=?", (tenant_id, _id(c)))
        return False
    con.execute(
        "INSERT OR REPLACE INTO fusion_cases (tenant_id, id, short_id, name, severity, status, managed_by, type, verdict, "
        "detection_count, created_at, updated_at, closed_at, raw, fetched_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (tenant_id, _id(c), _s(c.get("shortId")), _s(c.get("title")), severity, status,
         _s(c.get("managedBy")), _s(_d(c.get("type")).get("name")),
         _s(_d(c.get("primaryVerdict")).get("name")), _whole(c.get("detectionsCount")),
         _s(c.get("createdAt")) or None, _s(c.get("updatedAt")) or None, _s(c.get("closedAt")) or None,
         json.dumps(c, separators=(",", ":")), fetched))
    return severity is None


def store_detection(con, tenant_id, d, fetched):
    """Stores one detection. Returns True if its severity couldn't be read."""
    meta = _d(d.get("metadata"))
    score = _score(meta.get("severity"))
    named = entities(d)
    device = next((name for want in COMPUTER for kind, name in named if name and kind.lower() == want), "")
    con.execute(
        "INSERT OR REPLACE INTO fusion_detections (tenant_id, id, time, severity, title, status, device, techniques, sensors, "
        "raw, fetched_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (tenant_id, _id(d), _time(meta.get("created_at")) or fetched, score, _s(meta.get("title")),
         _s(d.get("status")), device, ", ".join(_s(x) for x in d.get("attack_technique_ids") or [] if _s(x)),
         ", ".join(_s(x) for x in d.get("sensor_types") or [] if _s(x)), json.dumps(d, separators=(",", ":")), fetched))
    return score is None


def to_ask(con, tenants, kind, every, everyone=False):
    """Which of these customers to ask now: those with data first, then those never asked and a share of the rest,
    each longest wait first. Of those with data that failed last time only two come right after the ones that
    didn't: fewer than STOP_AFTER, so they can't stop every pull before it reaches the rest."""
    seen = {r["tenant_id"] for r in con.execute("SELECT tenant_id FROM fusion_tenants")}
    pulls = {r["tenant_id"]: r for r in
             con.execute("SELECT tenant_id, last_try, last_status FROM tenant_pull WHERE kind=?", (kind,))}
    tried = {i: p["last_try"] or "" for i, p in pulls.items()}
    first = {i for i in seen if i not in pulls or pulls[i]["last_status"] == "ok"}
    queue = sorted(tenants, key=lambda t: tried.get(t["id"], ""))
    second = [t["id"] for t in queue if t["id"] in seen - first][:STOP_AFTER - 1]
    queue.sort(key=lambda t: 0 if t["id"] in first else 1 if t["id"] in second else 2)      # keeps the order within each
    if everyone:
        return queue
    rest = [t["id"] for t in queue if t["id"] not in seen and t["id"] in tried]
    waiting = set(rest[math.ceil(len(rest) * min(1, every / max(1, config.FUSION_CHECK_MINUTES))):])
    return [t for t in queue if t["id"] not in waiting]


def _store(con, tenant_id, items, store):
    """Stores one customer's records. Returns how many were too odd to store, and how many had no readable severity."""
    fetched, odd, unrated = db.now(), 0, 0
    for i in items:
        try:
            unrated += bool(store(con, tenant_id, i, fetched))
        except (ValueError, TypeError, OverflowError):     # e.g. broken characters; the others still count
            odd += 1
    if items:
        con.execute("INSERT INTO fusion_tenants (tenant_id, first_seen, last_data) VALUES (?,?,?) "
                    "ON CONFLICT(tenant_id) DO UPDATE SET last_data=excluded.last_data", (tenant_id, fetched, fetched))
    return odd, unrated


def _pull(con, tenants, kind, every, everyone, now, give_way, read, store):
    asked = to_ask(con, tenants, kind, every, everyone)
    done = skipped = in_a_row = odd = unrated = 0
    left = ""
    started = time.monotonic()
    pause = config.PAUSE_BETWEEN_TENANTS if len(asked) < 40 else max(FIRST_PAUSE, config.PAUSE_BETWEEN_TENANTS)
    for n, t in enumerate(asked):
        if give_way and time.monotonic() - started >= MIN_SECONDS and give_way():
            left = f"({len(asked) - n} more left for the next pulls, to let the classic pulls run)"
            break
        problem, items, busy = "", [], False
        try:
            items, problem = read(t)
            in_a_row = 0
        except SophosError as e:
            problem, busy = str(e), e.status == 429
            in_a_row = 0 if e.status in (403, 404) or rules.new_api_refused(problem) else in_a_row + 1
        try:
            bad, blank = _store(con, t["id"], items, store)
            unrated += blank
            if bad:
                odd += bad
                log.warning("%s: %s odd records left out for %s", kind, bad, rules.tenant_name(t))
        except Exception as e:     # one customer's trouble must not stop every customer after it
            con.rollback()
            problem = f"Couldn't store the data ({type(e).__name__})"
            log.error("%s not stored for %s (%s)", kind, rules.tenant_name(t), type(e).__name__)
        # On a problem last_ok stays where it was, so the next pull reads the same stretch again
        db.set_tenant_pull(con, t["id"], kind, not problem, problem or "ok", _iso(now))
        con.commit()
        if problem:
            log.warning("%s: problem for %s: %s", kind, rules.tenant_name(t), problem)
            skipped += 1
        else:
            done += 1
        if busy:
            raise SophosError("Sophos asked for fewer calls, so this pull stopped early. Classic data isn't affected", 429)
        if in_a_row >= STOP_AFTER:
            raise SophosError(f"Stopped after {STOP_AFTER} failures in a row (last: {problem}). Classic data isn't affected")
        time.sleep(pause)
    return done, skipped, " ".join(filter(None, (
        left, f"({odd} odd records left out)" if odd else "",
        f"({unrated} without a severity we can read, shown as informational)" if unrated else "")))


def pull_cases(api, con, tenants, now=None, everyone=False, give_way=None):
    """Every case, every time: there are few, and a moved customer's old cases may arrive with old dates."""
    def read(t):
        items, problem = api.fusion_cases(t["id"])
        if not problem:             # the whole list: a case no longer on it mustn't stay open here for ever
            have = {i.get("id") for i in items}
            gone = [(t["id"], r["id"]) for r in con.execute("SELECT id FROM fusion_cases WHERE tenant_id=?", (t["id"],))
                    if r["id"] not in have]
            con.executemany("DELETE FROM fusion_cases WHERE tenant_id=? AND id=?", gone)
        return items, problem

    return _pull(con, tenants, "fusion_cases", config.CASES_EVERY_MINUTES, everyone, now or dt.datetime.now(UTC), give_way,
                 read, store_case)


def pull_detections(api, con, tenants, now=None, everyone=False, give_way=None):
    """The whole window until a customer has data there, and once a day after that; otherwise only what is new."""
    now = now or dt.datetime.now(UTC)
    window = now - max(FIRST_LOOK, dt.timedelta(days=config.DETECTIONS_DAYS))
    fresh = set()       # customers whose whole window was asked for this time

    def read(t):
        last = rules.parse_time(db.tenant_pull(con, t["id"], "fusion_detections").get("last_ok"))
        row = con.execute("SELECT detections_full FROM fusion_tenants WHERE tenant_id=?", (t["id"],)).fetchone()
        full = rules.parse_time(row["detections_full"]) if row and row["detections_full"] else None
        items = []
        if not last or not full or everyone or now - full >= FULL_EVERY:
            try:
                items, problem = api.fusion_detections(t["id"], _iso(window), _iso(now))
            except SophosError as e:
                if not last or e.status in (403, 404, 429):
                    raise
                problem = str(e)
            fresh.add(t["id"])
            if not problem:
                return items, ""
            log.warning("fusion_detections: whole window not read for %s: %s", rules.tenant_name(t), problem)
        # Too much for one go, or not the time for it: what is new must still get through
        more, problem = api.fusion_detections(t["id"], _iso(max(window, last - OVERLAP) if last else now - FIRST_NEW), _iso(now))
        return items + more, problem

    try:
        return _pull(con, tenants, "fusion_detections", config.DETECTIONS_EVERY_MINUTES, everyone, now, give_way, read,
                     store_detection)
    finally:
        # Only where this pull ended well for the customer (last_ok is now); otherwise the next pull tries again
        con.executemany("UPDATE fusion_tenants SET detections_full=?1 WHERE tenant_id=?2 AND EXISTS (SELECT 1 FROM tenant_pull p "
                        "WHERE p.tenant_id=?2 AND p.kind='fusion_detections' AND p.last_ok=?1)", [(_iso(now), i) for i in fresh])
        con.commit()


def prune(con, cutoff):
    """The same retention as the classic data: open cases are always kept."""
    con.execute("DELETE FROM fusion_detections WHERE time < ?", (cutoff,))
    old = [(r["tenant_id"], r["id"]) for r in con.execute(
        "SELECT tenant_id, id, status, closed_at FROM fusion_cases WHERE COALESCE(closed_at, updated_at) < ?", (cutoff,)) if not rules.new_case_is_open(dict(r))]
    con.executemany("DELETE FROM fusion_cases WHERE tenant_id=? AND id=?", old)

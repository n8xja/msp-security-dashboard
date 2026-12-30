"""The collector: the only part that talks to Sophos.

Runs three schedules, one pull at a time so they never overlap:
  tenants     every TENANTS_EVERY_HOURS     (tenant list, product codes, Managed rule)
  cases       every CASES_EVERY_MINUTES     (only cases changed since the last pull)
  detections  every DETECTIONS_EVERY_MINUTES
  fusion_cases, fusion_detections   on the same two schedules, from Sophos Fusion (see app/fusion.py)

Admins can ask for a pull now from the dashboard; the request waits in the
database and is picked up within a few seconds.

Hidden tenants, and tenants that aren't active, are skipped. A tenant that
refuses access (403/404) is skipped and logged by name; it never stops the run.
"""
import datetime as dt
import json
import logging
import sys
import time

from . import config, db, fusion, rules, settings
from .sophos import Sophos, SophosError
from .tenantapi import TenantApi, TenantApiError

log = logging.getLogger("collector")
UTC = dt.timezone.utc
OVERLAP = dt.timedelta(minutes=10)    # re-read a little of the previous window, in case of clock drift


def iso(t):
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _j(v):
    return json.dumps(v, separators=(",", ":"), default=str)


def _s(v):
    """A text field from Sophos, or None. Anything that isn't plain text or a number is ignored."""
    if isinstance(v, str):
        return v
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return str(v)
    return None


def _d(v):
    return v if isinstance(v, dict) else {}


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


# ------------------------------------------------------------------ tenants --
def pull_tenants(api, con):
    """The customer list, from the Partner Console (TENANT_SOURCE=console) or from Sophos."""
    if config.TENANT_SOURCE == "console":
        return pull_tenants_from_console(console_api(), con, sophos=api)
    return pull_tenants_from_sophos(api, con)


def console_api():
    return TenantApi()


def pull_tenants_from_sophos(api, con):
    tenants = api.tenants()
    if not tenants:
        # Almost certainly a Sophos glitch: don't mark every customer as gone.
        raise SophosError("Sophos returned an empty tenant list; kept the previous list")
    seen = db.now()
    for t in tenants:
        if not isinstance(t, dict) or not t.get("id"):
            continue
        codes = rules.product_codes(t)
        con.execute(
            "INSERT INTO tenants (id, name, show_as, billing_type, status, data_region, api_host, products, "
            "auto_managed, first_seen, last_seen, raw, readable, source) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,NULL,'sophos') "
            "ON CONFLICT(id) DO UPDATE SET name=excluded.name, show_as=excluded.show_as, "
            "billing_type=excluded.billing_type, status=excluded.status, data_region=excluded.data_region, "
            "api_host=excluded.api_host, products=excluded.products, auto_managed=excluded.auto_managed, "
            "last_seen=excluded.last_seen, raw=excluded.raw, readable=NULL, customer_group=NULL, source='sophos'",
            (str(t["id"]), rules.norm(_s(t.get("name"))), rules.norm(_s(t.get("showAs"))), _s(t.get("billingType")),
             _s(t.get("status")) or "active", _s(t.get("dataRegion")), _s(t.get("apiHost")), ",".join(codes),
             1 if rules.auto_managed(t) else 0, seen, seen, _j(t)))
    # Tenants no longer in the partner account stay in the database (history), but
    # are no longer collected: their last_seen stops moving.
    con.execute("UPDATE tenants SET status='gone' WHERE last_seen < ?", (seen,))
    con.commit()
    return len(tenants), 0


REFUSED = "Sophos refuses access (Partner Console)"


def _sophos_codes(api):
    """{tenant id: product codes} from Sophos's partner tenant list (about 2 calls), or None."""
    if api is None:
        return None
    try:
        return {str(t["id"]): rules.product_codes(t) for t in api.tenants() if isinstance(t, dict) and t.get("id")}
    except SophosError as e:
        log.warning("product codes from Sophos not available: %s", e)
        return None


def pull_tenants_from_console(tapi, con, sophos=None):
    """Reads the Partner Console's Tenant API. On any problem (stale, unreachable, empty)
    it raises, and the list already stored is kept as it is.

    Product codes come from the console's productCodes field. A console that doesn't
    send it yet: the codes are read from Sophos's partner tenant list instead (about 2
    calls), and if that fails too, each customer keeps the Managed status it had."""
    tenants, status = tapi.tenants()
    if not tenants:
        raise TenantApiError("The Partner Console returned no customers; kept the previous list")
    from_sophos = None
    if any(not isinstance(t.get("productCodes"), list) for t in tenants):
        from_sophos = _sophos_codes(sophos)
    seen = db.now()
    without_codes = used_sophos = 0
    for t in tenants:
        tid = t["id"]
        billing = _s(t.get("billingType"))
        codes_raw = t.get("productCodes")
        has_codes = isinstance(codes_raw, list)
        if not has_codes and from_sophos is not None and tid in from_sophos:
            codes_raw, has_codes = from_sophos[tid], True
            used_sophos += 1
        if not has_codes:
            without_codes += 1
        codes = rules.product_codes({"products": [{"code": c} for c in codes_raw if isinstance(c, str)]}) \
            if has_codes else []
        readable = t.get("readable")
        values = {
            "id": tid, "name": rules.norm(_s(t.get("name"))), "show_as": rules.norm(_s(t.get("displayName"))),
            "billing_type": billing, "status": "active" if t.get("active") is True else "gone",
            "data_region": _s(t.get("dataRegion")), "api_host": _s(t.get("apiHost")),
            "products": ",".join(codes),
            "auto_managed": 1 if rules.auto_managed({"billingType": billing,
                                                     "products": [{"code": c} for c in codes]}) else 0,
            "first_seen": seen, "last_seen": seen, "raw": _j(t),
            "readable": None if readable is None else (1 if readable is True else 0),
            "customer_group": rules.norm(_s(t.get("group"))) or None, "source": "console",
        }
        update = [k for k in values if k not in ("id", "first_seen")]
        if not has_codes:
            # The console doesn't send product codes yet: keep the Managed status we already had.
            update = [k for k in update if k not in ("products", "auto_managed")]
        cols = ", ".join(values)
        con.execute(f"INSERT INTO tenants ({cols}) VALUES ({','.join('?' * len(values))}) "     # fixed column names
                    f"ON CONFLICT(id) DO UPDATE SET {', '.join(f'{k}=excluded.{k}' for k in update)}",
                    tuple(values.values()))
        if values["readable"] == 0 and values["status"] == "active":
            for kind in ("cases", "detections"):
                db.set_tenant_pull(con, tid, kind, False, REFUSED)
    con.execute("UPDATE tenants SET status='gone' WHERE last_seen < ?", (seen,))
    con.commit()
    collected = status.get("lastSuccessfulCollection")
    note = "from Partner Console" + (f" (its list collected {collected[:16].replace('T', ' ')})"
                                     if isinstance(collected, str) and rules.parse_time(collected) else "")
    if used_sophos:
        note += f"; product codes for {used_sophos} read from Sophos (the console doesn't send them yet)"
    if without_codes:
        note += f"; {without_codes} without product codes, so their Managed status was kept"
    return len(tenants), 0, note


def tenants_to_collect(con):
    """Active tenants seen in the last tenant pull, not hidden by an admin, not refused by
    Sophos (per the Partner Console), and holding XDR or MDR: only those have cases and
    detections, so asking the others would only waste calls."""
    rows = [dict(r) for r in con.execute(
        "SELECT t.* FROM tenants t LEFT JOIN tenant_settings s ON s.tenant_id = t.id "
        "WHERE t.status = 'active' AND COALESCE(s.hidden, 0) = 0 AND COALESCE(t.readable, 1) = 1 "
        "ORDER BY t.name")]
    if not rules.codes_known(con.execute("SELECT products FROM tenants WHERE status='active'").fetchall()):
        log.warning("no product codes known for any customer yet; asking every customer")
        return rows
    return [t for t in rows if rules.has_xdr_or_mdr(t["products"])]


# -------------------------------------------------------------------- cases --
def store_case(con, tenant_id, c, fetched):
    con.execute(
        "INSERT OR REPLACE INTO cases (tenant_id, id, name, severity, status, managed_by, assignee, escalated, "
        "verdict, detection_count, created_at, updated_at, resolved_at, raw, fetched_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (tenant_id, _s(c.get("id")), rules.norm(_s(c.get("name"))), rules.case_severity(_s(c.get("severity"))),
         _s(c.get("status")) or "", _s(c.get("managedBy")) or "", rules.norm(_s(_d(c.get("assignee")).get("name"))),
         1 if c.get("escalated") is True else 0, _s(c.get("verdict")) or "", _int(c.get("detectionCount")),
         _s(c.get("createdAt")), _s(c.get("updatedAt")), _s(c.get("resolvedAt")), _j(c), fetched))


def pull_cases(api, con, now=None):
    now = now or dt.datetime.now(UTC)
    done = skipped = 0
    for t in tenants_to_collect(con):
        last = db.tenant_pull(con, t["id"], "cases").get("last_ok")
        since = rules.parse_time(last)
        try:
            items = api.cases(t["id"], t["api_host"], iso(since - OVERLAP) if since else None)
        except SophosError as e:
            db.set_tenant_pull(con, t["id"], "cases", False, str(e))
            con.commit()
            log.warning("cases skipped for %s: %s", rules.tenant_name(t), e)
            skipped += 1
            continue
        fetched = db.now()
        try:
            for c in items:
                if _s(c.get("id")):
                    store_case(con, t["id"], c, fetched)
        except Exception as e:     # one odd item must not stop every customer after this one
            con.rollback()
            db.set_tenant_pull(con, t["id"], "cases", False, f"Couldn't store the data ({type(e).__name__})")
            con.commit()
            log.exception("cases not stored for %s", rules.tenant_name(t))
            skipped += 1
            continue
        db.set_tenant_pull(con, t["id"], "cases", True, "ok", iso(now))
        con.commit()
        done += 1
        time.sleep(config.PAUSE_BETWEEN_TENANTS)
    return done, skipped


# --------------------------------------------------------------- detections --
def store_detection(con, tenant_id, d, fetched):
    attacks = d.get("mitreAttacks") if isinstance(d.get("mitreAttacks"), list) else []
    tactics = sorted({rules.norm(_s(_d(_d(m).get("tactic")).get("name"))) for m in attacks} - {""})
    dev = _d(d.get("device"))
    con.execute(
        "INSERT OR REPLACE INTO detections (tenant_id, id, time, severity, type, rule, attack_type, device, "
        "device_type, tactics, raw, fetched_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (tenant_id, _s(d.get("id")), _s(d.get("time")) or _s(d.get("sensorGeneratedAt")), _int(d.get("severity")),
         rules.norm(_s(d.get("type"))), rules.norm(_s(d.get("detectionRule"))), rules.norm(_s(d.get("attackType"))),
         rules.norm(_s(dev.get("entity"))), rules.norm(_s(dev.get("type"))), ", ".join(tactics), _j(d), fetched))


def pull_detections(api, con, now=None):
    now = now or dt.datetime.now(UTC)
    window_start = now - dt.timedelta(days=config.DETECTIONS_DAYS)
    done = skipped = 0
    for t in tenants_to_collect(con):
        last = rules.parse_time(db.tenant_pull(con, t["id"], "detections").get("last_ok"))
        since = max(window_start, last - OVERLAP) if last else window_start
        try:
            items = api.detections(t["id"], t["api_host"], iso(since), iso(now))
        except SophosError as e:
            db.set_tenant_pull(con, t["id"], "detections", False, str(e))
            con.commit()
            log.warning("detections skipped for %s: %s", rules.tenant_name(t), e)
            skipped += 1
            continue
        fetched = db.now()
        try:
            for d in items:
                if _s(d.get("id")):
                    store_detection(con, t["id"], d, fetched)
        except Exception as e:     # one odd item must not stop every customer after this one
            con.rollback()
            db.set_tenant_pull(con, t["id"], "detections", False, f"Couldn't store the data ({type(e).__name__})")
            con.commit()
            log.exception("detections not stored for %s", rules.tenant_name(t))
            skipped += 1
            continue
        db.set_tenant_pull(con, t["id"], "detections", True, "ok", iso(now))
        con.commit()
        done += 1
        time.sleep(config.PAUSE_BETWEEN_TENANTS)
    return done, skipped


# ----------------------------------------------------------------- tidy up --
def prune(con, now=None):
    """Keep only RETENTION_DAYS of history. Open cases are always kept."""
    now = now or dt.datetime.now(UTC)
    cutoff = iso(now - dt.timedelta(days=config.RETENTION_DAYS))
    con.execute("DELETE FROM detections WHERE time < ?", (cutoff,))
    marks = ",".join("?" * len(config.CASE_CLOSED_STATUSES)) or "''"
    con.execute(f"DELETE FROM cases WHERE LOWER(status) IN ({marks}) AND COALESCE(resolved_at, updated_at) < ?",
                (*config.CASE_CLOSED_STATUSES, cutoff))
    fusion.prune(con, cutoff)
    con.execute("DELETE FROM pulls WHERE started < ?", (cutoff,))
    con.commit()


# ---------------------------------------------------------------- schedule --
def _fusion(pull):
    """A Fusion pull that gives way as soon as a classic pull is due."""
    return lambda api, con, **kw: pull(api, con, tenants_to_collect(con),
                                       give_way=lambda: any(k in db.KINDS for k in due(con)), **kw)


JOBS = {"tenants": pull_tenants, "cases": pull_cases, "detections": pull_detections,
        "fusion_cases": _fusion(fusion.pull_cases),
        "fusion_detections": _fusion(fusion.pull_detections)}


def interval(kind):
    return {"tenants": dt.timedelta(hours=config.TENANTS_EVERY_HOURS),
            "cases": dt.timedelta(minutes=config.CASES_EVERY_MINUTES),
            "detections": dt.timedelta(minutes=config.DETECTIONS_EVERY_MINUTES)}[kind.removeprefix("fusion_")]


def due(con, now=None):
    """Kinds whose schedule has come round (or that never ran), tenants first."""
    now = now or dt.datetime.now(UTC)
    out = []
    has_tenants = con.execute("SELECT 1 FROM tenants LIMIT 1").fetchone() is not None
    for kind in db.collector_kinds():
        if kind != "tenants" and not has_tenants:
            continue
        last = con.execute("SELECT started FROM pulls WHERE kind=? ORDER BY id DESC LIMIT 1", (kind,)).fetchone()
        started = rules.parse_time(last["started"]) if last else None
        if started is None or now - started >= interval(kind):
            out.append(kind)
    return out


def run_job(api, con, kind, requested_by=None):
    pull_id = db.start_pull(con, kind, requested_by)
    log.info("pull %s started%s", kind, f" (asked for by {requested_by})" if requested_by else "")
    try:
        # A Fusion pull somebody asked for asks every customer, not just this turn's share
        extra = {"everyone": True} if requested_by and kind in db.FUSION_KINDS else {}
        done, skipped, *note = JOBS[kind](api, con, **extra)
    except (SophosError, TenantApiError) as e:
        db.finish_pull(con, pull_id, False, 0, 0, str(e))
        log.error("pull %s failed: %s", kind, e)
        return False
    except Exception as e:  # keep running; record only the kind of error
        db.finish_pull(con, pull_id, False, 0, 0, f"Unexpected error ({type(e).__name__})")
        log.exception("pull %s failed unexpectedly", kind)
        return False
    msg = f"{done} tenants pulled" + (f", {skipped} skipped" if skipped else "") + (f" {note[0]}" if note else "")
    db.finish_pull(con, pull_id, True, done, skipped, msg)
    log.info("pull %s finished: %s", kind, msg)
    return True


def _step_aside(con, kind, now=None):
    """True if a new API pull should wait because an old API pull is due, for at most FUSION_WAIT_MINUTES."""
    if kind not in db.FUSION_KINDS or not any(k in db.KINDS for k in due(con, now)):
        return False
    last = con.execute("SELECT started FROM pulls WHERE kind=? ORDER BY id DESC LIMIT 1", (kind,)).fetchone()
    started = rules.parse_time(last["started"]) if last else None
    return started is not None and \
        (now or dt.datetime.now(UTC)) - started < dt.timedelta(minutes=config.FUSION_WAIT_MINUTES)


def tick(api, con, now=None):
    """One pass of the loop: tenants, then cases, then detections, each if asked for or due."""
    settings.apply(con)          # settings saved on Admin -> Settings take effect without a restart
    requested = db.take_requests(con, db.KINDS + db.FUSION_KINDS)
    ran = []
    for kind in db.collector_kinds():
        if kind in requested or (kind in due(con, now) and not _step_aside(con, kind, now)):
            run_job(api, con, kind, requested.get(kind))
            ran.append(kind)
    if "tenants" in ran:
        prune(con, now)
    return ran


def main():
    logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    problems = config.check(need_tenant_key=True)
    for p in problems:
        log.error("Setting problem: %s", p)
    if any("SOPHOS_CLIENT" in p for p in problems):
        log.error("Waiting: fix the settings above (bash setup.sh), then bash start.sh")
        while True:
            time.sleep(3600)
    con = db.connect()
    db.mark_unfinished_pulls(con, db.KINDS + db.FUSION_KINDS)
    settings.apply(con)
    api = Sophos()
    log.info("Collector started: cases every %s min, detections every %s min, tenants every %s h",
             config.CASES_EVERY_MINUTES, config.DETECTIONS_EVERY_MINUTES, config.TENANTS_EVERY_HOURS)
    while True:
        try:
            tick(api, con)
        except Exception:
            log.exception("collector loop error; trying again shortly")
        time.sleep(10)


if __name__ == "__main__":
    main()

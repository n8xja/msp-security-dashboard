"""The firewall collector (fw-collector): the only part that reads firewalls from Sophos.

Runs in its own container with its own read-only Sophos key (FW_CLIENT_ID /
FW_CLIENT_SECRET), and only when FIREWALLS_ENABLED=true. Three schedules, one
pull at a time:
  fw_licences  every TENANTS_EVERY_HOURS     partner-wide firewall licence list (Flex, term, trial)
  firewalls    every FIREWALLS_EVERY_MINUTES each customer's firewalls and their connection state
  firmware     every FIRMWARE_EVERY_HOURS    which firmware updates each firewall can take

Customers come from the Partner Console's list (the tenants the main collector
stored from the console's Tenant API), never from Sophos's tenant listing. Only
customers that are active, not hidden by a super admin, not refused by Sophos,
and that have at least one firewall licence are asked. A customer that refuses
access (403/404) is skipped and named on Data status; it never stops the run.

FirewallApi below is the complete list of Sophos calls this container can make:
three reads (the firmware check is a POST, but it only asks which updates are
available; it never schedules or starts one). A test fails if anything else
appears here.
"""
import datetime as dt
import json
import logging
import re
import sys
import time

from . import config, db, rules, settings
from .sophos import FIRMWARE_BATCH, MAX_PAGES, Sophos, SophosError

log = logging.getLogger("fw-collector")
UTC = dt.timezone.utc
FW_ID = re.compile(r"^[0-9a-fA-F-]{8,64}$")
SERIAL = re.compile(r"^[A-Za-z0-9-]{2,40}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}")
VERSION = re.compile(r"^[0-9][0-9A-Za-z._ -]{0,40}$")
MAX_TEXT = 2000          # longest release-note line kept


class FirewallApi:
    """The only Sophos calls the firewall collector makes."""

    def __init__(self, sophos):
        self._s = sophos

    def licences(self, page):
        return self._s.firewall_licences(page, 100)

    def firewalls(self, tenant_id, api_host, page):
        return self._s.firewalls_page(tenant_id, api_host, {"page": page, "pageSize": 1000, "pageTotal": "true"})

    def firmware(self, tenant_id, api_host, ids):
        return self._s.firmware_check(tenant_id, api_host, ids)


# ------------------------------------------------------------------ helpers --
def _j(v):
    return json.dumps(v, separators=(",", ":"), default=str)


def _s(v, limit=200):
    if isinstance(v, str):
        return rules.norm(v)[:limit]
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return str(v)
    return None


def _d(v):
    return v if isinstance(v, dict) else {}


def _l(v):
    return v if isinstance(v, list) else []


def _bool(v):
    return 1 if v is True else 0 if v is False else None


def _serial(v):
    s = _s(v)
    return s.upper() if s and SERIAL.match(s) else None


def _date(v):
    return v[:10] if isinstance(v, str) and DATE.match(v) else None


def _pages(d):
    total = _d(d.get("pages")).get("total")
    return total if isinstance(total, int) and not isinstance(total, bool) else None


# ----------------------------------------------------------------- licences --
def licence_class(item, today=None):
    """flex | term | trial | none, from the firewall's own subscriptions.

    The base licence (id equal to the serial, or type perpetual) every firewall has is left out.
    Subscriptions that have ended don't count, except a term one: a firewall whose term has
    run out is still 'term' (its term_end shows when it ended). Any Flex subscription (type
    usage, or a Hardware-as-a-Service product) makes the firewall Flex."""
    today = today or dt.date.today().isoformat()
    serial = _serial(item.get("serialNumber")) or ""
    subs = [x for x in _l(item.get("licenses")) if isinstance(x, dict)
            and str(x.get("id") or "").upper() != serial and x.get("type") != "perpetual"]
    live = [x for x in subs if (_date(x.get("endDate")) or "9999-12-31") >= today]

    def is_flex(x):
        p = _d(x.get("product"))
        codes = f"{p.get('code') or ''} {p.get('genericCode') or ''}".upper()
        return x.get("type") == "usage" or "HWAAS" in codes

    if any(is_flex(x) for x in live):
        return "flex"
    if any(x.get("type") == "term" for x in subs):
        return "term"
    if any(x.get("type") == "trial" for x in live):
        return "trial"
    return "none"


def term_end(item, today=None):
    """The end date of the term subscription that runs out first; if every term has ended, the latest end."""
    today = today or dt.date.today().isoformat()
    ends = sorted(d for d in (_date(x.get("endDate")) for x in _l(item.get("licenses"))
                              if isinstance(x, dict) and x.get("type") == "term") if d)
    if not ends:
        return None
    live = [d for d in ends if d >= today]
    return live[0] if live else ends[-1]


def pull_licences(api, con):
    """The partner-wide firewall licence list. Only a complete read replaces what is stored."""
    items, page, total = [], 1, None
    while True:
        d = api.licences(page)
        items += [i for i in _l(d.get("items")) if isinstance(i, dict)]
        total = _pages(d)
        if total is None:
            raise SophosError("Sophos didn't say how many pages of firewall licences there are; kept the previous list")
        if page >= total:
            break
        if page >= MAX_PAGES["firewall_licences"]:
            raise SophosError(f"The firewall licence list has more than {MAX_PAGES['firewall_licences']} pages; "
                              "kept the previous list")
        page += 1
    if not items:
        raise SophosError("Sophos returned no firewall licences; kept the previous list")
    fetched = db.now()
    seen = set()
    for i in items:
        serial = _serial(i.get("serialNumber"))
        if not serial:
            continue
        seen.add(serial)
        con.execute(
            "INSERT OR REPLACE INTO firewall_licences (serial, tenant_id, billing_tenant_id, model, model_type, "
            "last_seen_at, licence_class, term_end, raw, fetched_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (serial, _s(_d(i.get("tenant")).get("id")), _s(_d(i.get("billingTenant")).get("id")),
             _s(i.get("model")), _s(i.get("modelType")), _s(i.get("lastSeenAt")),
             licence_class(i), term_end(i), _j(i), fetched))
    if not seen:
        con.rollback()
        raise SophosError("No usable firewall licences in Sophos's answer; kept the previous list")
    marks = ",".join("?" * len(seen))
    con.execute(f"DELETE FROM firewall_licences WHERE serial NOT IN ({marks})", tuple(seen))   # marks: '?' only
    con.commit()
    return len(seen), 0, "firewall licences"


# ---------------------------------------------------------------- customers --
def tenants_to_ask(con):
    """Customers from the Partner Console list that are active, not hidden, not refused by
    Sophos, and (once licences are known) have at least one firewall licence."""
    rows = [dict(r) for r in con.execute(
        "SELECT t.* FROM tenants t LEFT JOIN tenant_settings s ON s.tenant_id = t.id "
        "WHERE t.status = 'active' AND t.source = 'console' AND COALESCE(s.hidden, 0) = 0 "
        "AND COALESCE(t.readable, 1) = 1 ORDER BY t.name")]
    with_fw = {r[0] for r in con.execute(
        "SELECT tenant_id FROM firewall_licences UNION SELECT billing_tenant_id FROM firewall_licences")}
    if not with_fw:
        return rows                    # licences not read yet: ask everyone once
    return [t for t in rows if t["id"] in with_fw]


def _skip(con, t, kind, e):
    db.set_tenant_pull(con, t["id"], kind, False, str(e))
    con.commit()
    log.warning("%s skipped for %s: %s", kind, rules.tenant_name(t), e)


# ---------------------------------------------------------------- firewalls --
def store_firewall(con, tenant_id, f, fetched):
    st, cl = _d(f.get("status")), _d(f.get("cluster"))
    peers = [_serial(_d(p).get("serialNumber")) for p in _l(cl.get("peers"))]
    con.execute(
        "INSERT OR REPLACE INTO firewalls (id, tenant_id, serial, name, hostname, model, firmware, connected, "
        "suspended, managing_status, reporting_status, cluster_id, cluster_mode, cluster_status, peer_serial, "
        "group_id, state_changed_at, raw, fetched_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (f["id"], tenant_id, _serial(f.get("serialNumber")), _s(f.get("name")), _s(f.get("hostname")),
         _s(f.get("model")), _s(f.get("firmwareVersion")), _bool(st.get("connected")), _bool(st.get("suspended")),
         _s(st.get("managingStatus")), _s(st.get("reportingStatus")), _s(cl.get("id")), _s(cl.get("mode")),
         _s(cl.get("status")), next((p for p in peers if p), None), _s(_d(f.get("group")).get("id")),
         _s(f.get("stateChangedAt")), _j(f), fetched))


def pull_firewalls(api, con):
    done = skipped = 0
    asked = tenants_to_ask(con)
    # Customers no longer asked (hidden by a super admin, gone, refused, or without firewall
    # licences): drop their firewalls, so an old "connected" state never lingers
    marks = ",".join("?" * len(asked)) or "''"
    ids = [t["id"] for t in asked]
    con.execute(f"DELETE FROM firewall_firmware WHERE tenant_id NOT IN ({marks})", ids)    # marks: '?' only
    con.execute(f"DELETE FROM firewalls WHERE tenant_id NOT IN ({marks})", ids)
    con.commit()
    for t in asked:
        items, page, complete = [], 1, True
        try:
            while True:
                d = api.firewalls(t["id"], t["api_host"], page)
                items += [f for f in _l(d.get("items")) if isinstance(f, dict)]
                total = _pages(d)
                if total is None:
                    complete = False      # can't tell whether there were more pages
                    break
                if page >= total:
                    break
                if page >= MAX_PAGES["firewalls"]:
                    raise SophosError(f"More than {MAX_PAGES['firewalls']} pages of firewalls")
                page += 1
        except SophosError as e:
            _skip(con, t, "firewalls", e)
            skipped += 1
            continue
        fetched = db.now()
        stored = con.execute("SELECT COUNT(*) FROM firewalls WHERE tenant_id=?", (t["id"],)).fetchone()[0]
        if not items and stored:
            _skip(con, t, "firewalls", "Sophos listed no firewalls this time; kept the ones already stored")
            skipped += 1
            continue
        try:
            keep = []
            for f in items:
                if not (isinstance(f.get("id"), str) and FW_ID.match(f["id"])):
                    complete = False
                    continue
                owner = con.execute("SELECT tenant_id FROM firewalls WHERE id=?", (f["id"],)).fetchone()
                if owner and owner[0] != t["id"]:
                    complete = False      # already stored for another customer: never moved silently
                    continue
                store_firewall(con, t["id"], f, fetched)
                keep.append(f["id"])
            # Firewalls removed from Sophos Central are removed here too, after a complete, clean read only
            if complete:
                marks = ",".join("?" * len(keep)) or "''"
                con.execute(f"DELETE FROM firewalls WHERE tenant_id=? AND id NOT IN ({marks})", (t["id"], *keep))
                con.execute(f"DELETE FROM firewall_firmware WHERE tenant_id=? AND firewall_id NOT IN ({marks})",
                            (t["id"], *keep))
        except Exception as e:     # one odd item must not stop every customer after this one
            con.rollback()
            _skip(con, t, "firewalls", f"Couldn't store the data ({type(e).__name__})")
            skipped += 1
            continue
        db.set_tenant_pull(con, t["id"], "firewalls", True, "ok")
        con.commit()
        done += 1
        time.sleep(config.PAUSE_BETWEEN_TENANTS)
    return done, skipped


# ----------------------------------------------------------------- firmware --
def _texts(v):
    return [rules.norm(x)[:MAX_TEXT] for x in _l(v) if isinstance(x, str)][:200]


def store_firmware(con, tenant_id, d, checked):
    for v in _l(d.get("firmwareVersions")):
        v = _d(v)
        ver = _s(v.get("version"))
        if ver and VERSION.match(ver):
            con.execute("INSERT OR REPLACE INTO firmware_versions (version, size, news, bugs, seen_at) "
                        "VALUES (?,?,?,?,?)", (ver, _s(v.get("size"), 40), _j(_texts(v.get("news"))),
                                               _j(_texts(v.get("bugs"))), checked))
    n = 0
    for f in _l(d.get("firewalls")):
        f = _d(f)
        if not (isinstance(f.get("id"), str) and FW_ID.match(f["id"])):
            continue
        offered = [x for x in (_s(u) for u in _l(f.get("upgradeToVersion"))) if x and VERSION.match(x)]
        con.execute("INSERT OR REPLACE INTO firewall_firmware (firewall_id, tenant_id, current, upgrade_to, "
                    "checked_at, raw) VALUES (?,?,?,?,?,?)",
                    (f["id"], tenant_id, _s(f.get("firmwareVersion")), ",".join(offered), checked, _j(f)))
        n += 1
    return n


def pull_firmware(api, con):
    done = skipped = 0
    asked = {t["id"]: t for t in tenants_to_ask(con)}
    for tid in sorted({r[0] for r in con.execute("SELECT DISTINCT tenant_id FROM firewalls")} & set(asked)):
        t = asked[tid]
        ids = [r[0] for r in con.execute("SELECT id FROM firewalls WHERE tenant_id=? ORDER BY id", (tid,))]
        checked = db.now()
        try:
            for i in range(0, len(ids), FIRMWARE_BATCH):
                store_firmware(con, tid, api.firmware(tid, t["api_host"], ids[i:i + FIRMWARE_BATCH]), checked)
        except SophosError as e:
            con.rollback()
            _skip(con, t, "firmware", e)
            skipped += 1
            continue
        except Exception as e:
            con.rollback()
            _skip(con, t, "firmware", f"Couldn't store the data ({type(e).__name__})")
            skipped += 1
            continue
        db.set_tenant_pull(con, tid, "firmware", True, "ok")
        con.commit()
        done += 1
        time.sleep(config.PAUSE_BETWEEN_TENANTS)
    return done, skipped


# ---------------------------------------------------------------- schedule --
JOBS = {"fw_licences": pull_licences, "firewalls": pull_firewalls, "firmware": pull_firmware}


def interval(kind):
    return {"fw_licences": dt.timedelta(hours=config.TENANTS_EVERY_HOURS),
            "firewalls": dt.timedelta(minutes=config.FIREWALLS_EVERY_MINUTES),
            "firmware": dt.timedelta(hours=config.FIRMWARE_EVERY_HOURS)}[kind]


def due(con, now=None):
    """Kinds whose schedule has come round (or that never ran). Nothing until the customer list exists."""
    now = now or dt.datetime.now(UTC)
    if con.execute("SELECT 1 FROM tenants WHERE source='console' LIMIT 1").fetchone() is None:
        return []
    out = []
    for kind in db.FW_KINDS:
        last = con.execute("SELECT started FROM pulls WHERE kind=? ORDER BY id DESC LIMIT 1", (kind,)).fetchone()
        started = rules.parse_time(last["started"]) if last else None
        if started is None or now - started >= interval(kind):
            out.append(kind)
    return out


def run_job(api, con, kind, requested_by=None):
    pull_id = db.start_pull(con, kind, requested_by)
    log.info("pull %s started%s", kind, f" (asked for by {requested_by})" if requested_by else "")
    try:
        done, skipped, *note = JOBS[kind](api, con)
    except SophosError as e:
        con.rollback()
        db.finish_pull(con, pull_id, False, 0, 0, str(e))
        log.error("pull %s failed: %s", kind, e)
        return False
    except Exception as e:  # keep running; record only the kind of error
        con.rollback()
        db.finish_pull(con, pull_id, False, 0, 0, f"Unexpected error ({type(e).__name__})")
        log.exception("pull %s failed unexpectedly", kind)
        return False
    what = note[0] if note else "customers"
    msg = f"{done} {what} pulled" + (f", {skipped} skipped" if skipped else "")
    db.finish_pull(con, pull_id, True, done, skipped, msg)
    log.info("pull %s finished: %s", kind, msg)
    return True


def tick(api, con, now=None):
    """One pass: licences, then firewalls, then firmware, each if asked for or due."""
    settings.apply(con)
    requested = db.take_requests(con, db.FW_KINDS)
    ran = []
    is_due = due(con, now)
    for kind in db.FW_KINDS:
        if kind in requested or kind in is_due:
            run_job(api, con, kind, requested.get(kind))
            ran.append(kind)
    return ran


def _idle(reason):
    log.info(reason)
    while True:
        time.sleep(3600)


def main():
    logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if not config.FIREWALLS_ENABLED:
        _idle("The firewall module is off (FIREWALLS_ENABLED is not true). Nothing to do.")
    problems = config.check_firewalls()
    for p in problems:
        log.error("Setting problem: %s", p)
    if problems:
        _idle("Waiting: fix the settings above (bash setup.sh), then bash start.sh")
    con = db.connect()
    db.mark_unfinished_pulls(con, db.FW_KINDS)
    settings.apply(con)
    api = FirewallApi(Sophos(config.FW_CLIENT_ID, config.FW_CLIENT_SECRET, names="FW_CLIENT_ID and FW_CLIENT_SECRET"))
    log.info("Firewall collector started: firewalls every %s min, firmware every %s h, licences every %s h",
             config.FIREWALLS_EVERY_MINUTES, config.FIRMWARE_EVERY_HOURS, config.TENANTS_EVERY_HOURS)
    while True:
        try:
            tick(api, con)
        except Exception:
            log.exception("firewall collector loop error; trying again shortly")
        time.sleep(10)


if __name__ == "__main__":
    main()

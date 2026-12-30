"""Settings kept in the database and changed on Admin -> Settings and audit, instead of in .env.

Only settings the dashboard doesn't need in order to start live here: schedules, day
counts, wallboard sizes and the product codes behind the Managed rule. Secrets, the
server name and ports, the customer-list source, branding, and everything that decides
who may see the dashboard (VIEWER_NETWORKS, sign-in and lockout limits) stay in .env,
so nobody can loosen them from a web page.

How a value is chosen, for each setting below:
1. the value saved in the database (table settings), if it is valid;
2. otherwise the .env value, if there is one (older installs);
3. otherwise the built-in default.

On first start after the update, any of these still set in .env to something other than
the default is copied into the database once (and audit-logged), so nothing changes; Admin -> Settings and audit then says the
.env line can be removed. The dashboard never edits .env itself.

apply() writes the chosen values onto the config module, so the rest of the code keeps
reading config.CASES_EVERY_MINUTES and so on. The collector calls it before each pass
and the web pages on each page load, so a saved change takes effect without a restart.
"""
import json
import os
import re
from dataclasses import dataclass

from . import config, db, rules

CODE = re.compile(r"^[A-Z0-9][A-Z0-9._-]{0,63}$")
STATUS = re.compile(r"^[a-z][a-zA-Z0-9_-]{0,40}$")
MAX_ITEMS = 50
MAX_TEXT = 600
# Settings that change who is collected and who counts as Managed: super admin only
SUPER_ADMIN_GROUPS = {"Managed rule"}


@dataclass(frozen=True)
class Spec:
    name: str
    group: str
    label: str
    kind: str                 # int | codes | statuses | severities | bands | starts
    default: object
    low: int = 0
    high: int = 0
    help: str = ""


SPECS = [
    Spec("CASES_EVERY_MINUTES", "Schedule", "Pull cases every (minutes)", "int", 5, 1, 1440),
    Spec("DETECTIONS_EVERY_MINUTES", "Schedule", "Pull detections every (minutes)", "int", 15, 1, 1440),
    Spec("FUSION_CHECK_MINUTES", "Schedule", "Look for more customers in the new Sophos API every (minutes)", "int", 60, 15, 1440,
         help="Customers with data there are read as often as cases and detections. The rest are asked "
              "in turns, each about this often."),
    Spec("TENANTS_EVERY_HOURS", "Schedule", "Pull the customer list every (hours)", "int", 24, 1, 168),
    Spec("FIREWALLS_EVERY_MINUTES", "Schedule", "Pull the firewall list every (minutes)", "int", 15, 5, 1440),
    Spec("FIRMWARE_EVERY_HOURS", "Schedule", "Check firewalls for firmware updates every (hours)", "int", 6, 1, 168),
    Spec("CASES_CLOSED_DAYS", "What the pages show", "Show closed cases for (days)", "int", 7, 0, 365),
    Spec("DETECTIONS_DAYS", "What the pages show", "Collect detections from the last (days)", "int", 1, 1, 30),
    Spec("RETENTION_DAYS", "What the pages show", "Keep cases and detections for (days)", "int", 90, 7, 3650),
    Spec("PAGE_REFRESH_MINUTES", "What the pages show", "Refresh open pages every (minutes, 0 = never)", "int",
         5, 0, 120),
    Spec("DETECTIONS_DEFAULT_SEVERITIES", "What the pages show", "Detections page starts with these severities",
         "severities", ["critical", "high"]),
    Spec("CASE_CLOSED_STATUSES", "What the pages show", "Case statuses that mean closed", "statuses",
         ["resolved", "closed"]),
    Spec("DETECTION_SEVERITY_BANDS", "What the pages show", "Detection score bands", "bands",
         "informational=0-0,low=1-3,medium=4-6,high=7-8,critical=9-10",
         help="Sophos scores detections 0 to 10. Each band names the scores it covers, for example high=7-8."),
    Spec("FUSION_SEVERITY_FROM", "What the pages show", "Detection score starts, new API", "starts",
         "critical=0.8,high=0.6,medium=0.4,low=0.2",
         help="The new API scores detections 0 to 1. Each word starts at its score; anything lower is informational."),
    Spec("WALL_REFRESH_SECONDS", "Wallboards", "Wallboards refresh every (seconds)", "int", 30, 10, 600),
    Spec("WALL_ROWS", "Wallboards", "Customers listed on a wallboard", "int", 14, 3, 50),
    Spec("MANAGED_PRODUCT_CODES", "Managed rule", "Product codes that make a Flex customer Managed", "codes",
         ["XDR-MSP", "SVRXDR-MSP", "CIXAMTR-ADV-MSP", "SVRCIXAMTR-ADV-MSP", "CIXAMTR-STD-MSP",
          "SVRCIXAMTR-STD-MSP", "MDR-BUNDLE-MSP", "SVRMDR-BUNDLE-MSP"]),
    Spec("COLLECT_PRODUCT_CODES", "Managed rule", "Product codes whose customers have cases and detections "
         "(empty = the same as above)", "codes", []),
    Spec("FW_TERM_WARN_DAYS", "Firewalls", "Firewall term ending soon: within (days, amber)", "int", 30, 1, 365),
    Spec("FW_TERM_NOTICE_DAYS", "Firewalls", "Firewall term ending: within (days, light yellow)", "int", 90, 1, 730),
    Spec("FW_STALE_HOURS", "Firewalls", "Flag a firewall that hasn't reported its licences for (hours)", "int",
         24, 1, 720),
    Spec("CREDENTIAL_WARN_DAYS", "Reminders", "Warn this many days before the Sophos key expires", "int",
         60, 1, 365),
]
BY_NAME = {s.name: s for s in SPECS}
# What .env gave (or the built-in default), captured before any database value is applied
_BASE = {s.name: getattr(config, s.name) for s in SPECS}


def _base(name):
    """The .env value, or the built-in default if .env doesn't set it."""
    if name == "COLLECT_PRODUCT_CODES" and not os.environ.get(name, "").strip():
        return []                 # "same as the Managed codes", worked out in apply()
    return _BASE[name]


def text(spec, value):
    """A value as people type it: 30, or XDR-MSP, EDR-MSP."""
    if spec.kind == "int":
        return str(value)
    if spec.kind == "bands":
        return ",".join(f"{name}={lo}-{hi}" for lo, hi, name in value) if isinstance(value, list) else str(value)
    if spec.kind == "starts":
        return ",".join(f"{name}={start:g}" for name, start in value) if isinstance(value, list) else str(value)
    return ", ".join(value)


def parse(spec, raw):
    """(value, None) if raw is valid for this setting, else (None, plain-words problem)."""
    raw = str(raw if raw is not None else "").strip()
    if len(raw) > MAX_TEXT:
        return None, f"{spec.label}: too long (at most {MAX_TEXT} characters)."
    if spec.kind == "int":
        try:
            v = int(raw)
        except ValueError:
            return None, f"{spec.label}: type a whole number from {spec.low} to {spec.high}."
        if not spec.low <= v <= spec.high:
            return None, f"{spec.label}: must be from {spec.low} to {spec.high}."
        return v, None
    if spec.kind == "bands":
        try:
            bands = config._bands(raw)
        except ValueError:
            return None, f"{spec.label}: should look like {spec.default}."
        scores = [s for lo, hi, _ in bands for s in range(lo, hi + 1)]
        if (len(bands) > len(config.SEVERITIES) or any(not 0 <= lo <= hi <= 10 for lo, hi, _ in bands)
                or len(scores) != len(set(scores)) or len({n for _, _, n in bands}) != len(bands)):
            return None, f"{spec.label}: each score 0 to 10 at most once, each name once, low number first."
        return bands, None
    if spec.kind == "starts":
        found = re.findall(r"(\w+)\s*=\s*([01](?:\.\d{1,4})?)", raw)
        starts = [(name.lower(), float(score)) for name, score in found]
        if (re.sub(r"\s", "", raw).lower() != ",".join(f"{n}={s}" for n, s in found).lower()
                or [n for n, _ in starts] != config.SEVERITIES[:4]
                or not all(1 >= a > b > 0 for (_, a), (_, b) in zip(starts, starts[1:]))):
            return None, f"{spec.label}: should look like {spec.default}, each score lower than the one before."
        return starts, None
    items = [p.strip() for p in raw.replace("\n", ",").split(",") if p.strip()]
    if len(items) > MAX_ITEMS:
        return None, f"{spec.label}: at most {MAX_ITEMS} entries."
    if spec.kind == "codes":
        items = list(dict.fromkeys(i.upper() for i in items))
        bad = [i for i in items if not CODE.match(i)]
        if bad:
            return None, f"{spec.label}: '{bad[0][:40]}' isn't a Sophos product code (letters, digits, - . _)."
        if spec.name == "MANAGED_PRODUCT_CODES" and not items:
            return None, f"{spec.label}: list at least one code."
        return items, None
    if spec.kind == "statuses":
        items = list(dict.fromkeys(i.lower() for i in items))
        if not items or any(not STATUS.match(i) for i in items):
            return None, f"{spec.label}: list one or more status words, such as resolved, closed."
        still_open = [i for i in items if rules.plain_status(i) in rules.OPEN_STATUSES]
        if still_open:
            return None, f"{spec.label}: '{still_open[0]}' means the case is still open."
        return items, None
    if spec.kind == "severities":
        items = list(dict.fromkeys(i.lower() for i in items))
        if not items or any(i not in config.SEVERITIES for i in items):
            return None, f"{spec.label}: choose from {', '.join(config.SEVERITIES)}."
        return items, None
    raise ValueError(spec.kind)


def _encode(spec, value):
    return json.dumps(text(spec, value))


def _stored(con):
    rows = {}
    for r in con.execute("SELECT name, value, changed_by, changed_at FROM settings"):
        rows[r["name"]] = dict(r)
    return rows


def values(con):
    """{name: (value, source)} where source is 'saved', '.env' or 'default'."""
    stored = _stored(con)
    out = {}
    for spec in SPECS:
        row = stored.get(spec.name)
        if row is not None:
            try:
                v, problem = parse(spec, json.loads(row["value"]))
            except (TypeError, ValueError):
                v, problem = None, "unreadable"
            if problem is None:
                out[spec.name] = (v, "saved")
                continue
        env_set = bool(os.environ.get(spec.name, "").strip())
        out[spec.name] = (_base(spec.name), ".env" if env_set else "default")
    return out


def import_env(con):
    """Copies settings still in .env into the database, once each. Returns the names copied."""
    from . import audit
    stored = _stored(con)
    copied = []
    for spec in SPECS:
        if spec.name in stored or not os.environ.get(spec.name, "").strip():
            continue
        if text(spec, _base(spec.name)) == text(spec, spec.default):
            continue              # the same as the default: nothing to keep
        cur = con.execute("INSERT OR IGNORE INTO settings (name, value, changed_by, changed_at) VALUES (?,?,?,?)",
                          (spec.name, _encode(spec, _base(spec.name)), "copied from .env", db.now()))
        if cur.rowcount:          # the other container may have copied it a moment ago
            copied.append(spec.name)
    con.commit()
    if copied:
        audit.record("settings copied from .env", None, None, names=",".join(copied))
    return copied


_imported = set()      # databases already checked for .env values by this process
_applied = set()       # names this process set from the database


def apply(con):
    """Puts every saved setting onto the config module (unsaved ones keep their .env or default value)."""
    if str(config.DB_PATH) not in _imported:
        import_env(con)
        _imported.add(str(config.DB_PATH))
    vals = values(con)
    for name, (value, source) in vals.items():
        if source == "saved":
            setattr(config, name, value)
            _applied.add(name)
        elif name in _applied:            # a saved value was removed or is no longer valid
            setattr(config, name, _base(name))
            _applied.discard(name)
    collect, source = vals["COLLECT_PRODUCT_CODES"]
    if not collect and (source == "saved" or not os.environ.get("COLLECT_PRODUCT_CODES", "").strip()):
        config.COLLECT_PRODUCT_CODES = list(config.MANAGED_PRODUCT_CODES)


def save(con, changes, actor, ip=None):
    """Saves {name: typed text}. Checks every value first: nothing is saved if any is invalid.
    Returns a list of problems (empty when saved). Every change is audit-logged with old and new values."""
    from . import audit
    current = values(con)
    parsed, problems = {}, []
    roles = (actor or {}).get("roles") or []
    for name, raw in changes.items():
        spec = BY_NAME.get(name)
        if spec is None:
            problems.append(f"Unknown setting {name}.")
            continue
        v, problem = parse(spec, raw)
        if not problem and spec.group in SUPER_ADMIN_GROUPS and "super_admin" not in roles \
                and text(spec, v) != text(spec, current[name][0]):
            problem = f"{spec.label}: only a super admin can change this."
        if problem:
            problems.append(problem)
        elif text(spec, v) != text(spec, current[name][0]):
            parsed[name] = v
    if problems:
        return problems
    who = (actor or {}).get("username")
    try:
        for name, v in parsed.items():
            con.execute("INSERT INTO settings (name, value, changed_by, changed_at) VALUES (?,?,?,?) "
                        "ON CONFLICT(name) DO UPDATE SET value=excluded.value, changed_by=excluded.changed_by, "
                        "changed_at=excluded.changed_at", (name, _encode(BY_NAME[name], v), who, db.now()))
        con.commit()
    except Exception:
        con.rollback()
        raise
    for name, v in parsed.items():        # logged once saved, so the log never shows a change that didn't happen
        spec = BY_NAME[name]
        audit.record("setting changed", actor, ip, setting=name, was=text(spec, current[name][0]),
                     now=text(spec, v))
    apply(con)
    return []


def reset(con, name, actor, ip=None):
    """Back to the built-in default (the .env line, if still there, is ignored from now on)."""
    spec = BY_NAME[name]
    return save(con, {name: text(spec, spec.default)}, actor, ip)


def env_leftovers(con=None):
    """Names still set in .env. After import_env() each was either copied here or was the default
    (or invalid), so its .env line does nothing and can be removed."""
    return [s.name for s in SPECS if os.environ.get(s.name, "").strip()]

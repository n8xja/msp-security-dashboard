"""The local database (SQLite in the data folder).

The collector writes Sophos data here; the web dashboard reads it and writes
only the admin settings (tenant switches, pull requests). Every query uses
parameters, never text glued together, so nothing from Sophos or a user can
change a query.
"""
import datetime as dt
import sqlite3

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT, show_as TEXT, billing_type TEXT, status TEXT,
    data_region TEXT, api_host TEXT,
    products TEXT,                 -- comma-separated product codes
    auto_managed INTEGER,          -- 1 if the Managed rule matches
    first_seen TEXT, last_seen TEXT,
    raw TEXT,
    readable INTEGER,              -- 0 if Sophos refuses access (Partner Console's readable flag)
    customer_group TEXT,           -- the Partner Console's group, or NULL
    source TEXT                    -- console | sophos
);
CREATE TABLE IF NOT EXISTS tenant_settings (
    tenant_id TEXT PRIMARY KEY,
    hidden INTEGER NOT NULL DEFAULT 0,
    managed_override TEXT NOT NULL DEFAULT 'auto',   -- auto | managed | monitor
    changed_by TEXT, changed_at TEXT
);
CREATE TABLE IF NOT EXISTS cases (
    tenant_id TEXT, id TEXT,
    name TEXT, severity TEXT, status TEXT, managed_by TEXT, assignee TEXT,
    escalated INTEGER, verdict TEXT, detection_count INTEGER,
    created_at TEXT, updated_at TEXT, resolved_at TEXT,
    raw TEXT, fetched_at TEXT,
    PRIMARY KEY (tenant_id, id)
);
CREATE TABLE IF NOT EXISTS detections (
    tenant_id TEXT, id TEXT,
    time TEXT, severity INTEGER, type TEXT, rule TEXT, attack_type TEXT,
    device TEXT, device_type TEXT, tactics TEXT,
    raw TEXT, fetched_at TEXT,
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS detections_time ON detections (time);
CREATE TABLE IF NOT EXISTS pulls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT, started TEXT, finished TEXT, ok INTEGER,
    tenants_done INTEGER, tenants_skipped INTEGER, message TEXT, requested_by TEXT
);
CREATE TABLE IF NOT EXISTS tenant_pull (
    tenant_id TEXT, kind TEXT,
    last_ok TEXT,                  -- when this tenant was last pulled successfully
    last_status TEXT,              -- 'ok', or why it was skipped (e.g. 'HTTP 403 forbidden')
    last_try TEXT,
    PRIMARY KEY (tenant_id, kind)
);
CREATE TABLE IF NOT EXISTS display_settings (
    key TEXT PRIMARY KEY,          -- columns:cases | columns:detections | words
    value TEXT,                    -- JSON, see app/display.py
    changed_by TEXT, changed_at TEXT
);
CREATE TABLE IF NOT EXISTS settings (
    name TEXT PRIMARY KEY,         -- a setting from app/settings.py SPECS
    value TEXT,                    -- JSON text, as typed on Admin -> Settings and audit
    changed_by TEXT, changed_at TEXT
);
CREATE TABLE IF NOT EXISTS pull_requests (
    kind TEXT PRIMARY KEY,         -- tenants | cases | detections
    requested_at TEXT, requested_by TEXT
);
"""

KINDS = ("tenants", "cases", "detections")


def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def connect(path=None):
    config.DATA_DIR.mkdir(parents=True, exist_ok=True) if path is None else None
    con = sqlite3.connect(str(path or config.DB_PATH), timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=30000")
    con.executescript(SCHEMA)
    _migrate(con)
    return con


# Columns added after the first release: (table, column, type)
_ADDED = [("tenants", "readable", "INTEGER"), ("tenants", "customer_group", "TEXT"), ("tenants", "source", "TEXT")]


def _migrate(con):
    for table, column, kind in _ADDED:
        have = {r[1] for r in con.execute(f"PRAGMA table_info({table})")}
        if column not in have:
            con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")   # fixed names above, never user input
    con.commit()


# ------------------------------------------------------------ pull requests --
def request_pull(con, kind, who):
    kinds = KINDS if kind == "all" else (kind,)
    for k in kinds:
        if k not in KINDS:
            raise ValueError(k)
        con.execute("INSERT OR REPLACE INTO pull_requests (kind, requested_at, requested_by) VALUES (?,?,?)",
                    (k, now(), who))
    con.commit()


def take_requests(con):
    """{kind: requested_by} for every pending request, and clears them."""
    rows = {r["kind"]: r["requested_by"] for r in con.execute("SELECT * FROM pull_requests")}
    con.execute("DELETE FROM pull_requests")
    con.commit()
    return rows


def pending_requests(con):
    return {r["kind"]: dict(r) for r in con.execute("SELECT * FROM pull_requests")}


# --------------------------------------------------------------- pull log --
def start_pull(con, kind, requested_by=None):
    cur = con.execute("INSERT INTO pulls (kind, started, requested_by) VALUES (?,?,?)", (kind, now(), requested_by))
    con.commit()
    return cur.lastrowid


def finish_pull(con, pull_id, ok, done, skipped, message=""):
    con.execute("UPDATE pulls SET finished=?, ok=?, tenants_done=?, tenants_skipped=?, message=? WHERE id=?",
                (now(), 1 if ok else 0, done, skipped, message[:500], pull_id))
    con.commit()


def last_pulls(con):
    """{kind: {'last_ok': row or None, 'running': row or None, 'last': row or None}}"""
    out = {}
    for k in KINDS:
        ok = con.execute("SELECT * FROM pulls WHERE kind=? AND ok=1 ORDER BY id DESC LIMIT 1", (k,)).fetchone()
        last = con.execute("SELECT * FROM pulls WHERE kind=? ORDER BY id DESC LIMIT 1", (k,)).fetchone()
        running = last if last is not None and last["finished"] is None else None
        out[k] = {"last_ok": dict(ok) if ok else None, "last": dict(last) if last else None,
                  "running": dict(running) if running else None}
    return out


def mark_unfinished_pulls(con):
    """At collector start: any pull still 'running' was interrupted (e.g. a restart)."""
    con.execute("UPDATE pulls SET finished=?, ok=0, message='Interrupted (the collector restarted)' "
                "WHERE finished IS NULL", (now(),))
    con.commit()


def set_tenant_pull(con, tenant_id, kind, ok, status, when=None):
    when = when or now()
    if ok:
        con.execute("INSERT INTO tenant_pull (tenant_id, kind, last_ok, last_status, last_try) VALUES (?,?,?,?,?) "
                    "ON CONFLICT(tenant_id, kind) DO UPDATE SET last_ok=excluded.last_ok, "
                    "last_status=excluded.last_status, last_try=excluded.last_try",
                    (tenant_id, kind, when, "ok", when))
    else:
        con.execute("INSERT INTO tenant_pull (tenant_id, kind, last_status, last_try) VALUES (?,?,?,?) "
                    "ON CONFLICT(tenant_id, kind) DO UPDATE SET last_status=excluded.last_status, "
                    "last_try=excluded.last_try", (tenant_id, kind, status[:200], when))


def tenant_pull(con, tenant_id, kind):
    r = con.execute("SELECT * FROM tenant_pull WHERE tenant_id=? AND kind=?", (tenant_id, kind)).fetchone()
    return dict(r) if r else {}


# ------------------------------------------------------------ admin switches --
def tenant_setting(con, tenant_id):
    r = con.execute("SELECT * FROM tenant_settings WHERE tenant_id=?", (tenant_id,)).fetchone()
    return dict(r) if r else {"tenant_id": tenant_id, "hidden": 0, "managed_override": "auto"}


def save_tenant_setting(con, tenant_id, hidden, override, who):
    if override not in ("auto", "managed", "monitor"):
        raise ValueError(override)
    con.execute("INSERT INTO tenant_settings (tenant_id, hidden, managed_override, changed_by, changed_at) "
                "VALUES (?,?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET hidden=excluded.hidden, "
                "managed_override=excluded.managed_override, changed_by=excluded.changed_by, "
                "changed_at=excluded.changed_at", (tenant_id, 1 if hidden else 0, override, who, now()))
    con.commit()

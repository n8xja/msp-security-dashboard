#!/usr/bin/env python3
# Copied from msp-partner-console/examples/tenant-api (MIT). Only change: "productCodes"
# added to FIELDS, the field this dashboard asked the console to add (see the plan).
"""Stand-in for the Tenant API, for building and testing tools away from the real server.

It serves made-up data with the same endpoints, options, fields, errors and key check as the real
API (a test in the console's repo compares the two). It needs only Python 3.9+, nothing to install.

    python3 mock_server.py                      # http://127.0.0.1:8099, key: mpc_demo_key
    python3 mock_server.py --port 9000 --data my-tenants.json --groups "Contoso Group,Fabrikam"

Differences from the real API, on purpose:
- Plain HTTP on this computer only (127.0.0.1). The real API is HTTPS on a private Docker network;
  your tool must trust api-ca.crt there (see API.md). Keep the address and CA file as settings.
- One fixed demo key, no rate limits, no failed-attempt blocking.
- Simulate problems with --stale (old data), --failed (last collection failed), --empty (503).
"""
import argparse
import datetime as dt
import hmac
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

API_VERSION = "1"
FIELDS = ("id", "name", "displayName", "billingType", "dataRegion", "apiHost", "active", "readable",
          "firstSeen", "lastSeen", "billingTypeLabel", "group", "productCodes")
LABELS = {"usage": "Flex", "term": "Term", "trial": "Trial"}
TENANT_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
REGION_RE = re.compile(r"^[a-z0-9]{2,8}$")
STALE_HOURS = 48


class Problem(Exception):
    def __init__(self, status, message, headers=None):
        self.status, self.message, self.headers = status, message, headers or {}


def make_handler(data, key, groups, port=None):
    allowed_hosts = None if port is None else {f"127.0.0.1:{port}", f"localhost:{port}"}

    def group_of(t):
        name = (t.get("displayName") or "").lower()
        return next((g for g in groups if name.startswith(g.lower())), None)

    def shape(t, fields):
        full = dict(t, billingTypeLabel=LABELS.get(t.get("billingType"), t.get("billingType")), group=group_of(t))
        return {k: full.get(k) for k in fields}

    def meta():
        last_ok, stale = data.get("lastSuccessfulCollection"), True
        if last_ok:
            age = dt.datetime.now() - dt.datetime.fromisoformat(last_ok)
            stale = age.total_seconds() > STALE_HOURS * 3600
        return {"lastCollection": data.get("lastCollection"), "lastSuccessfulCollection": last_ok, "stale": stale}

    def fields_param(q):
        value = q.get("fields", [None])[-1]
        if not value:
            return FIELDS
        want = [f.strip() for f in value.split(",") if f.strip()]
        if any(f not in FIELDS for f in want) or len(want) > len(FIELDS):
            raise Problem(400, "Unknown field requested. Allowed: " + ", ".join(FIELDS))
        return tuple(dict.fromkeys(["id"] + want))

    class Handler(BaseHTTPRequestHandler):
        server_version = "mock"
        sys_version = ""

        def send(self, status, body, headers=None):
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            try:
                self.send(200, self.route())
            except Problem as p:
                self.send(p.status, {"error": p.message}, p.headers)

        def route(self):
            # Only answer requests addressed to this computer (stops web pages using DNS rebinding)
            if allowed_hosts is not None and self.headers.get("Host", "") not in allowed_hosts:
                raise Problem(400, "Invalid request")
            u = urlparse(self.path)
            q = parse_qs(u.query, keep_blank_values=True)
            known = u.path in ("/api/v1/status", "/api/v1/tenants") or u.path.startswith("/api/v1/tenants/")
            if not known:
                raise Problem(404, "Not found")
            scheme, _, given = self.headers.get("Authorization", "").partition(" ")
            if scheme.lower() != "bearer" or not hmac.compare_digest(given.strip().encode(), key.encode()):
                raise Problem(401, "Missing, invalid, expired or revoked API key", {"WWW-Authenticate": "Bearer"})
            if data.get("tenants") is None:
                raise Problem(503, "No tenant data yet; the console has not finished a collection")
            tenants = data["tenants"]
            if u.path == "/api/v1/status":
                return {"apiVersion": API_VERSION, **meta(),
                        "tenants": {"total": len(tenants), "active": sum(1 for t in tenants if t.get("active")),
                                    "inactive": sum(1 for t in tenants if not t.get("active")),
                                    "unreadable": sum(1 for t in tenants
                                                      if t.get("active") and t.get("readable") is False)}}
            if u.path == "/api/v1/tenants":
                one = lambda k: q.get(k, [None])[-1]  # noqa: E731
                bt, region, group, include = one("billingType"), one("region"), one("group"), one("include")
                if bt is not None and bt not in LABELS:
                    raise Problem(400, "billingType must be usage, term or trial")
                if region is not None and not REGION_RE.match(region):
                    raise Problem(400, "region must be a Sophos region code such as us03")
                if group is not None and len(group) > 64:
                    raise Problem(400, "group is too long")
                if include not in (None, "inactive"):
                    raise Problem(400, "include must be inactive")
                cols = fields_param(q)
                out = [shape(t, cols) for t in tenants
                       if (t.get("active") or include == "inactive")
                       and (not bt or t.get("billingType") == bt)
                       and (not region or (t.get("dataRegion") or "").lower() == region)
                       and (group is None or (group_of(t) or "").lower() == group.lower())]
                return {"apiVersion": API_VERSION, **meta(), "count": len(out), "tenants": out}
            tid = u.path.rsplit("/", 1)[-1]
            if not TENANT_ID_RE.match(tid):
                raise Problem(400, "Invalid tenant ID")
            cols = fields_param(q)
            t = next((x for x in tenants if x.get("id") == tid), None)
            if t is None:
                raise Problem(404, "Tenant not found")
            return {"apiVersion": API_VERSION, **meta(), "tenant": shape(t, cols)}

        def do_HEAD(self):
            self.send(405, {"error": "Request not allowed"})

        do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD

        def log_message(self, fmt, *args):
            # Escape control characters, so a request can't send escape codes to your terminal
            print("mock:", (fmt % args).translate(self._control_char_table))

    return Handler


def main():
    here = Path(__file__).parent
    p = argparse.ArgumentParser(description="Stand-in Tenant API with made-up data")
    p.add_argument("--port", type=int, default=8099)
    p.add_argument("--data", default=str(here / "sample-tenants.json"))
    p.add_argument("--key", default="mpc_demo_key")
    p.add_argument("--groups", default="Contoso Group", help="like GROUP_PREFIXES: comma-separated")
    p.add_argument("--stale", action="store_true", help="pretend the last success was 3 days ago")
    p.add_argument("--failed", action="store_true", help="pretend the latest collection failed")
    p.add_argument("--empty", action="store_true", help="pretend no collection has finished (503)")
    a = p.parse_args()
    if Path(a.data).resolve() != (here / "sample-tenants.json").resolve() and a.key == "mpc_demo_key":
        p.error("with your own --data, also choose your own --key (the demo key is public)")
    data = json.loads(Path(a.data).read_text())
    now = dt.datetime.now().replace(microsecond=0)
    if not a.stale:  # keep the sample looking fresh, whatever day you run it
        data["lastSuccessfulCollection"] = (now - dt.timedelta(hours=2)).isoformat()
        data["lastCollection"] = {"startedAt": (now - dt.timedelta(hours=2, minutes=12)).isoformat(),
                                  "finishedAt": data["lastSuccessfulCollection"], "status": "ok"}
    else:
        data["lastSuccessfulCollection"] = (now - dt.timedelta(days=3)).isoformat()
    if a.failed:
        data["lastCollection"] = {"startedAt": (now - dt.timedelta(hours=1)).isoformat(),
                                  "finishedAt": (now - dt.timedelta(minutes=50)).isoformat(), "status": "failed"}
    if a.empty:
        data["tenants"] = None
    groups = [g.strip() for g in a.groups.split(",") if g.strip()]
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(data, a.key, groups, a.port))
    print(f"Mock Tenant API on http://127.0.0.1:{a.port}  (key: {a.key})  Ctrl+C to stop")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

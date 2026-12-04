"""Reads the customer list from the Partner Console's Tenant API.

Follows the rules in the console's API.md (msp-partner-console):
- HTTPS only, trusting the console's own api-ca.crt; plain http only to this
  computer (the console's stand-in server, for testing). Certificate checking
  is never switched off.
- The key is never logged, printed or put in an error message.
- Only network errors, 429 and 5xx are retried; every wait is capped at 5
  minutes; 4xx and certificate errors are never retried.
- /status is checked first, and a stale list is refused.
- Unknown fields are ignored; tenants are matched by id.
"""
import json
import re
import time
from urllib.parse import urlsplit

import requests

from . import config

LOCAL_HOSTS = {"127.0.0.1", "localhost"}
TENANT_ID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")  # Sophos IDs
MAX_BYTES = 20 * 1024 * 1024   # far more than any real list; stops a broken answer filling memory
SAFE_TEXT = re.compile(r"[^A-Za-z0-9 .,:;'()/_-]")
TIMEOUT = (5, 15)              # seconds to connect, seconds to read (API.md)
MAX_WAIT = 300                 # never wait longer than this between retries
ATTEMPTS = 4


class TenantApiError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def _safe(text, limit=120):
    """Error text from the console, cut down to plain characters."""
    return SAFE_TEXT.sub("", str(text or ""))[:limit]


class TenantApi:
    def __init__(self, url=None, key=None, ca=None, session=None, sleep=time.sleep):
        self.url = (url or config.TENANT_API_URL).rstrip("/")
        self.key = key if key is not None else config.TENANT_API_KEY
        ca = ca or config.TENANT_API_CA
        parts = urlsplit(self.url)
        if parts.scheme == "https":
            self.verify = ca
        elif parts.scheme == "http" and parts.hostname in LOCAL_HOSTS:
            self.verify = True                 # the local stand-in server only
        else:
            raise TenantApiError("TENANT_API_URL must start with https:// (plain http only to this computer)")
        if not config.TENANT_API_KEY_FORMAT.fullmatch(self.key or ""):
            raise TenantApiError("TENANT_API_KEY is missing or not a Partner Console key (it starts with mpc_)")
        self.http = session or requests.Session()
        self.sleep = sleep

    def _get(self, path, params=None):
        for attempt in range(1, ATTEMPTS + 1):
            last = attempt == ATTEMPTS
            try:
                r = self.http.get(self.url + path, params=params, timeout=TIMEOUT, verify=self.verify, stream=True,
                                  allow_redirects=False, headers={"Authorization": f"Bearer {self.key}"})
            except requests.exceptions.SSLError:
                raise TenantApiError("Certificate check failed: is TENANT_API_CA the console's api-ca.crt?") from None
            except (requests.ConnectionError, requests.Timeout):
                if last:
                    raise TenantApiError("Partner Console unreachable (network error or timeout). Is its "
                                         "Tenant API on, and is the dashboard on the partner-api network?") from None
                self.sleep(min(2 ** attempt, MAX_WAIT))
                continue
            except requests.RequestException:
                raise TenantApiError("The Tenant API request could not be made; check the settings") from None
            if r.status_code == 200:
                try:
                    body = b""
                    for chunk in r.iter_content(65536):
                        body += chunk
                        if len(body) > MAX_BYTES:
                            raise TenantApiError("The Tenant API answer was far too large; ignored it")
                    data = json.loads(body)
                except (ValueError, requests.RequestException):
                    raise TenantApiError("The Tenant API answer was not readable") from None
                if not isinstance(data, dict):
                    raise TenantApiError("The Tenant API answer was not in the expected shape")
                return data
            if r.status_code == 429 and not last:
                try:
                    wait = int(r.headers.get("Retry-After", 60))
                except (TypeError, ValueError):
                    wait = 60
                self.sleep(min(max(wait, 1), MAX_WAIT))
                continue
            if r.status_code >= 500 and not last:
                self.sleep(min(2 ** attempt * (30 if r.status_code == 503 else 1), MAX_WAIT))
                continue
            hint = {401: "the key is wrong, expired or revoked; make a new one with  bash add-api-client.sh",
                    503: "the console hasn't finished its first collection yet"}.get(r.status_code, "")
            try:
                message = _safe(r.json().get("error"))
            except (ValueError, AttributeError):
                message = ""
            raise TenantApiError(f"Tenant API answered {r.status_code}" + (f": {hint or message}" if hint or message
                                                                            else ""), r.status_code)
        raise TenantApiError("Tenant API: gave up after retries")

    def status(self):
        return self._get("/api/v1/status")

    def tenants(self):
        """Every tenant the console knows, active and inactive. Refuses a stale list."""
        st = self.status()
        if st.get("stale") is not False:
            raise TenantApiError("The Partner Console's customer list is more than 48 hours old (its daily "
                                 "collection is failing); keeping the list we already have")
        data = self._get("/api/v1/tenants", {"include": "inactive"})
        items = data.get("tenants")
        if not isinstance(items, list):
            raise TenantApiError("The Tenant API answer had no tenant list")
        out = [t for t in items if isinstance(t, dict) and isinstance(t.get("id"), str)
               and TENANT_ID.fullmatch(t["id"])]
        return out, st

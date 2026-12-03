"""Small read-only client for the Sophos Central API.

All calls to Sophos go through this one class. It only reads; nothing here can
change anything in Sophos Central. (The detections search is a POST, but it
only starts a read-only query.)

Behaviour, per the house standards:
- Token refreshed 2 minutes before it expires.
- 429 and 5xx: wait and retry with growing delays. 401: get a new token, retry.
- Gives up after 8 attempts with a clear error.
- Error messages carry the HTTP status and Sophos's error code only, never
  the response body, so no customer data ends up in logs.
"""
import re
import time

import requests

from . import config

ID_URL = "https://id.sophos.com/api/v2/oauth2/token"
GLOBAL = "https://api.central.sophos.com"
ATTEMPTS = 8
TIMEOUT = (10, 60)          # seconds to connect, seconds to wait for an answer
SAFE_WORD = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
# Tenant hosts come from Sophos's tenant list; only ever send our token to a real Sophos host.
SOPHOS_HOST = re.compile(r"^https://api-[a-z0-9]+\.central\.sophos\.com$")


class SophosError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def safe_word(value):
    """The value if it is a short code word (like 'forbidden'), else '' (it might hold customer text)."""
    value = str(value) if isinstance(value, (str, int)) else ""
    return value if SAFE_WORD.match(value) else ""


def _error_code(r):
    """Sophos's short error code (e.g. 'forbidden'), never any other body text."""
    try:
        d = r.json()
    except ValueError:
        return ""
    if isinstance(d, dict):
        return safe_word(d.get("error") or d.get("code") or "")
    return ""


def check_host(api_host):
    if not isinstance(api_host, str) or not SOPHOS_HOST.match(api_host.rstrip("/")):
        raise SophosError("The tenant's API host isn't a Sophos address; skipped for safety")
    return api_host.rstrip("/")


class Sophos:
    def __init__(self, client_id=None, client_secret=None, session=None, sleep=time.sleep):
        self.client_id = client_id or config.SOPHOS_CLIENT_ID
        self.client_secret = client_secret or config.SOPHOS_CLIENT_SECRET
        if config.credential_state(self.client_id) == "missing" or \
                config.credential_state(self.client_secret) == "missing":
            raise SophosError("SOPHOS_CLIENT_ID and SOPHOS_CLIENT_SECRET must be set in the .env file")
        self.session = session or requests.Session()
        self.sleep = sleep
        self._token = None
        self._token_expires = 0
        self.partner_id = None

    # ---- sign-in ------------------------------------------------------------
    def token(self):
        if self._token and time.time() < self._token_expires - 120:
            return self._token
        for attempt in range(3):
            try:
                r = self.session.post(ID_URL, data={
                    "grant_type": "client_credentials", "client_id": self.client_id,
                    "client_secret": self.client_secret, "scope": "token"}, timeout=TIMEOUT)
            except requests.RequestException as e:
                if attempt == 2:
                    raise SophosError(f"Network error signing in to Sophos: {type(e).__name__}")
                self.sleep(5)
                continue
            if r.status_code == 429 or r.status_code >= 500:
                self.sleep(5)
                continue
            break
        if r.status_code != 200:
            raise SophosError(f"Sign-in to Sophos failed (HTTP {r.status_code} {_error_code(r)}). "
                              "Check SOPHOS_CLIENT_ID and SOPHOS_CLIENT_SECRET in .env.", r.status_code)
        try:
            d = r.json()
            self._token = d["access_token"]
            self._token_expires = time.time() + int(d.get("expires_in", 3600))
        except (ValueError, KeyError, TypeError):
            raise SophosError("Sophos sign-in answered in an unexpected format")
        return self._token

    def whoami(self):
        d = self.call("GET", f"{GLOBAL}/whoami/v1")
        if d.get("idType") != "partner":
            raise SophosError(f"These credentials belong to a {safe_word(d.get('idType')) or 'non-partner'}, not a partner. "
                              "Create the credential in Sophos Central Partner instead.")
        self.partner_id = d["id"]
        return d

    # ---- one HTTP call, with retries -------------------------------------------
    def call(self, method, url, headers=None, params=None, json=None, ok=(200, 201)):
        """Returns the JSON body (a dict). Raises SophosError (with .status) for anything else.

        GETs are retried on 429, 5xx and network errors. A POST (which starts a
        query) is retried only on 429, so a slow server can't make us start the
        same query twice.
        """
        last = "no answer"
        for attempt in range(ATTEMPTS):
            final = attempt == ATTEMPTS - 1
            h = {"Authorization": f"Bearer {self.token()}", "Accept": "application/json", **(headers or {})}
            try:
                r = self.session.request(method, url, headers=h, params=params, json=json, timeout=TIMEOUT)
            except requests.RequestException as e:
                if final or method != "GET":
                    raise SophosError(f"Network error calling Sophos: {type(e).__name__}")
                last = type(e).__name__
                self.sleep(2 * (attempt + 1))
                continue
            retry = r.status_code == 429 or (r.status_code >= 500 and method == "GET")
            if retry and not final:
                last = f"HTTP {r.status_code}"
                self.sleep(self._wait(r, attempt))
                continue
            if r.status_code == 401 and not final:
                self._token = None
                continue
            if r.status_code not in ok:
                raise SophosError(f"HTTP {r.status_code} {_error_code(r)}".strip(), r.status_code)
            try:
                d = r.json() if r.content else {}
            except ValueError:
                raise SophosError(f"HTTP {r.status_code} with an answer that isn't JSON")
            if not isinstance(d, dict):
                raise SophosError("Sophos answered in an unexpected format")
            return d
        raise SophosError(f"Gave up after {ATTEMPTS} attempts (last: {last})", 429)

    @staticmethod
    def _wait(r, attempt):
        """Seconds to wait before retrying: Sophos's Retry-After if given, else growing delays."""
        try:
            return min(60, max(1, int(r.headers.get("Retry-After", ""))))
        except (ValueError, TypeError, AttributeError):
            return min(30, 2 ** attempt)

    def _partner(self):
        if not self.partner_id:
            self.whoami()
        return {"X-Partner-ID": self.partner_id}

    # ---- partner level ------------------------------------------------------
    def tenants(self):
        """Every tenant in the partner account (page-number paging)."""
        out, page = [], 1
        while True:
            d = self.call("GET", f"{GLOBAL}/partner/v1/tenants", self._partner(),
                          {"pageTotal": "true", "pageSize": 100, "page": page})
            out += d.get("items", [])
            if page >= ((d.get("pages") or {}).get("total") or 1):
                return out
            page += 1

    # ---- tenant level (raise SophosError with .status 403/404 if access is off) ----
    @staticmethod
    def _tenant(tenant_id):
        return {"X-Tenant-ID": tenant_id}

    def tenant_licenses(self, tenant_id):
        d = self.call("GET", f"{GLOBAL}/licenses/v1/licenses", self._tenant(tenant_id))
        lic = d.get("licenses")
        return lic if isinstance(lic, list) else []

    def cases_page(self, tenant_id, api_host, params=None):
        """One page of the classic Cases API (raw response)."""
        return self.call("GET", f"{check_host(api_host)}/cases/v1/cases", self._tenant(tenant_id), params)

    def detections_query(self, tenant_id, api_host, body, wait_seconds=120, poll_every=3):
        """Starts a detections query, waits for it, and returns (run_info, first_results_page).

        The classic Detections API runs queries in the background: POST starts
        it, GET on the run tells when it's finished, then the results are read.
        """
        base = f"{check_host(api_host)}/detections/v1/queries/detections"
        run = self.call("POST", base, self._tenant(tenant_id), json=body)
        run_id = run.get("id")
        if not run_id:
            raise SophosError("Sophos didn't return a query ID for the detections search")
        waited = 0
        while run.get("status") != "finished":
            if waited >= wait_seconds:
                raise SophosError(f"Detections query still '{safe_word(run.get('status'))}' after {wait_seconds} seconds")
            self.sleep(poll_every)
            waited += poll_every
            run = self.call("GET", f"{base}/{run_id}", self._tenant(tenant_id))
        if run.get("result") != "succeeded":
            raise SophosError(f"Detections query finished with result '{safe_word(run.get('result'))}'")
        results = self.call("GET", f"{base}/{run_id}/results", self._tenant(tenant_id),
                            {"page": 1, "pageSize": 100})
        return run, results

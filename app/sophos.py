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
import logging
import re
import time

import requests

from . import config

ID_URL = "https://id.sophos.com/api/v2/oauth2/token"
GLOBAL = "https://api.central.sophos.com"
FUSION = "https://api.taegis.sophos.com/graphql"     # Sophos Fusion: one address for every region
ATTEMPTS = 8
TIMEOUT = (10, 60)          # seconds to connect, seconds to wait for an answer
SAFE_WORD = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
# Tenant hosts come from Sophos's tenant list; only ever send our token to a real Sophos host.
SOPHOS_HOST = re.compile(r"https://api-[a-z0-9]+\.central\.sophos\.com")      # used with fullmatch
# Search states that mean the answer isn't complete, though it arrives as HTTP 200
FUSION_UNFINISHED = {"FAILED", "ERROR", "TIMEOUT", "RUNNING", "PENDING", "PARTIAL", "CANCELLED"}
FUSION_CASE_PAGE, FUSION_DETECTION_PAGE = 100, 500
FUSION_ONCE = {"attempts": 1, "timeout": (10, 30)}      # the collector's Fusion calls never wait and retry
FUSION_SECONDS = 60                                     # no further pages for one customer after this long
FUSION_CASES = """query DashboardCases($a: CasesArguments!) { cases(arguments: $a) { totalCount cases {
  id shortId title severity createdAt updatedAt closedAt managedBy assigneeId detectionsCount
  primaryStatus { name } primaryVerdict { name } type { name } } } }"""
FUSION_DETECTIONS = """query DashboardDetections($in: SearchRequestInput) { detectionSearch(in: $in) { status alerts {
  total_results list { id status sensor_types attack_technique_ids
  metadata { title severity created_at { seconds } first_seen_at { seconds } }
  source_entities { display_name subtype } target_entities { display_name subtype } } } } }"""
RUN_ID = re.compile(r"[0-9a-fA-F-]{8,64}")                                       # a query ID (UUID)
MAX_PAGES = {"tenants": 100, "cases": 200, "detections": 100, "firewall_licences": 100, "firewalls": 50,
             "fusion_cases": 50, "fusion_detections": 20}
FIRMWARE_BATCH = 1000       # Sophos's limit on firewalls per firmware check
log = logging.getLogger("collector")


def _total(d):
    """pages.total from a response, or 1 if it is missing or not a whole number."""
    t = (d.get("pages") or {}).get("total") if isinstance(d.get("pages"), dict) else None
    return t if isinstance(t, int) and not isinstance(t, bool) and t > 0 else 1


def _items(d):
    items = d.get("items")
    return [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []


def _capped(kind, total, who=""):
    cap = MAX_PAGES[kind]
    if total > cap:
        log.warning("%s: Sophos reported %s pages%s; only the first %s are read", kind, total, who, cap)
    return min(total, cap)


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


# The only error words from Sophos Fusion ever shown; anything else could hold customer text
FUSION_CODES = {w.replace("_", "").lower(): w for w in (
    "UNAUTHENTICATED", "UNAUTHORIZED", "FORBIDDEN", "ACCESS_DENIED", "PERMISSION_DENIED", "NOT_FOUND", "BAD_REQUEST",
    "BAD_USER_INPUT", "INVALID_ARGUMENT", "GRAPHQL_VALIDATION_FAILED", "GRAPHQL_PARSE_FAILED", "VALIDATION_ERROR",
    "INTERNAL", "INTERNAL_SERVER_ERROR", "UNAVAILABLE", "TOO_MANY_REQUESTS", "RATE_LIMITED", "TIMEOUT",
    "INVALID_TOKEN", "TENANT_NOT_FOUND", "INTROSPECTION_DISABLED")}
GRAPHQL_NAME_ERROR = re.compile(r'^(?:Cannot query field|Unknown argument|Unknown type) "([A-Za-z_]\w{0,40})"')


def _fusion_code(value):
    """A known error word, 'other code' for anything else, '' for nothing."""
    text = str(value or "")
    return FUSION_CODES.get(re.sub(r"[_\s-]", "", text).lower(), "other code") if text else ""


def _graphql_errors(errors, document):
    """GraphQL errors as known words, plus names we sent ourselves that Sophos doesn't have. Never the message."""
    out = []
    for e in errors if isinstance(errors, list) else []:
        e = e if isinstance(e, dict) else {}
        ext = e.get("extensions") if isinstance(e.get("extensions"), dict) else {}
        word = _fusion_code(ext.get("code")) or "no code"
        m = GRAPHQL_NAME_ERROR.match(str(e.get("message") or ""))
        if m and m.group(1) in re.findall(r"\w+", document):
            word = f"Sophos doesn't know '{m.group(1)}'"
        if word not in out:
            out.append(word)
    return ", ".join(out[:3]) or "no code"


def check_host(api_host):
    if not isinstance(api_host, str) or not SOPHOS_HOST.fullmatch(api_host.rstrip("/")):
        raise SophosError("The tenant's API host isn't a Sophos address; skipped for safety")
    return api_host.rstrip("/")


class Sophos:
    def __init__(self, client_id=None, client_secret=None, session=None, sleep=time.sleep,
                 names="SOPHOS_CLIENT_ID and SOPHOS_CLIENT_SECRET"):
        self.client_id = client_id or config.SOPHOS_CLIENT_ID
        self.client_secret = client_secret or config.SOPHOS_CLIENT_SECRET
        self.names = names
        if config.credential_state(self.client_id) == "missing" or \
                config.credential_state(self.client_secret) == "missing":
            raise SophosError(f"{names} must be set in the .env file")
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
                              f"Check {self.names} in .env.", r.status_code)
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
    def call(self, method, url, headers=None, params=None, json=None, ok=(200, 201),
             renew_token=True, attempts=ATTEMPTS, timeout=TIMEOUT, **options):
        """Returns the JSON body (a dict). Raises SophosError (with .status) for anything else.

        GETs are retried on 429, 5xx and network errors. A POST (which starts a
        query) is retried only on 429, so a slow server can't make us start the
        same query twice. renew_token=False: a 401 is an answer, not a reason
        to sign in again (for an API that may not accept this key at all).
        """
        last = "no answer"
        for attempt in range(attempts):
            final = attempt == attempts - 1
            h = {"Authorization": f"Bearer {self.token()}", "Accept": "application/json", **(headers or {})}
            try:
                r = self.session.request(method, url, headers=h, params=params, json=json, timeout=timeout,
                                         **options)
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
            if r.status_code == 401 and renew_token and not final:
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
        raise SophosError(f"Gave up after {attempts} attempts (last: {last})", 429)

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
            items = _items(d)
            out += items
            if not items or page >= _capped("tenants", _total(d)):
                return out
            page += 1

    def firewall_licences(self, page=1, page_size=100):
        """One page of the partner-wide firewall licence list (licenses/v1/licenses/firewalls, raw response)."""
        return self.call("GET", f"{GLOBAL}/licenses/v1/licenses/firewalls", self._partner(),
                         {"page": page, "pageSize": page_size, "pageTotal": "true"})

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
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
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

    # ---- firewalls (Firewall Management API, tenant level) --------------------------
    def firewalls_page(self, tenant_id, api_host, params=None):
        """One page of a tenant's firewalls (firewall/v1/firewalls, raw response)."""
        return self.call("GET", f"{check_host(api_host)}/firewall/v1/firewalls", self._tenant(tenant_id), params)

    def firmware_check(self, tenant_id, api_host, firewall_ids):
        """Which firmware each firewall can upgrade to (raw response).

        A POST, but it only asks: it never schedules or starts an upgrade. Sophos accepts up to
        1,000 firewalls per call.
        """
        ids = list(firewall_ids)
        if len(ids) > FIRMWARE_BATCH:
            raise SophosError(f"At most {FIRMWARE_BATCH} firewalls per firmware check")
        return self.call("POST", f"{check_host(api_host)}/firewall/v1/firewalls/actions/firmware-upgrade-check",
                         self._tenant(tenant_id), json={"firewalls": ids})

    def group_sync_status(self, tenant_id, api_host, group_id):
        """Whether each firewall in a group matches the group's settings (raw response)."""
        if not isinstance(group_id, str) or not RUN_ID.fullmatch(group_id):
            raise SophosError("Not a firewall group ID")
        return self.call("GET", f"{check_host(api_host)}/firewall/v1/firewall-groups/{group_id}/firewalls/sync-status",
                         self._tenant(tenant_id))

    def alerts_page(self, tenant_id, api_host, params=None):
        """One page of a tenant's open alerts (common/v1/alerts, raw response)."""
        return self.call("GET", f"{check_host(api_host)}/common/v1/alerts", self._tenant(tenant_id), params)

    # ---- Sophos Fusion (GraphQL, tenant level) -----------------------------------
    def fusion_query(self, tenant_id, document, variables=None, partner_header=False, **options):
        """Runs one read-only GraphQL query for a tenant and returns its 'data'.

        Sophos reports GraphQL errors with HTTP 200, so those are raised here as SophosError too.
        Only documents that are a single plain query are sent: never a mutation (a change).
        """
        if not document.startswith("query ") or re.search(r"\b(mutation|subscription)\b", document):
            raise SophosError("Only read-only queries may be sent to Sophos Fusion")
        headers = {**(self._partner() if partner_header else {}), **self._tenant(tenant_id)}
        try:
            d = self.call("POST", FUSION, headers, json={"query": document, "variables": variables or {}},
                          renew_token=False, allow_redirects=False, **options)
        except SophosError as e:
            m = re.match(r"HTTP \d+ (.+)", str(e))
            if m and e.status:
                raise SophosError(f"HTTP {e.status} {_fusion_code(m.group(1))}", e.status) from None
            raise
        if d.get("errors"):
            raise SophosError(f"HTTP 200 with errors: {_graphql_errors(d['errors'], document)}", 200)
        if not isinstance(d.get("data"), dict):
            raise SophosError("Sophos Fusion answered without any data")
        return d["data"]

    def _fusion_pages(self, kind, size, read):
        """Reads every page. Returns (records, '') or (what was read, why it isn't all of it)."""
        found, got, total, started = {}, 0, 0, time.monotonic()
        for page in range(MAX_PAGES[kind]):
            rows, total = read(page)
            if not isinstance(rows, list) or not isinstance(total, int) or isinstance(total, bool):
                raise SophosError("Sophos Fusion answered in an unexpected format")
            for n, r in enumerate(rows, got):
                r = r if isinstance(r, dict) else {}
                found[r["id"] if isinstance(r.get("id"), str) else n] = r      # one without an ID is left out when storing
            got += len(rows)
            if len(rows) < size or (page + 1) * size >= total or time.monotonic() - started > FUSION_SECONDS:
                break
        return list(found.values()), f"Only {got} of {total} could be read" if got < total else ""

    def fusion_cases(self, tenant_id):
        """All of a tenant's Fusion cases. Asked once, without retries: the next pull comes soon enough."""
        def read(page):
            a = {"pagination": {"offset": {"page": page + 1, "perPage": FUSION_CASE_PAGE}}}
            d = self.fusion_query(tenant_id, FUSION_CASES, {"a": a}, **FUSION_ONCE).get("cases")
            d = d if isinstance(d, dict) else {}
            return d.get("cases"), d.get("totalCount")
        return self._fusion_pages("fusion_cases", FUSION_CASE_PAGE, read)

    def fusion_detections(self, tenant_id, since, until):
        """A tenant's Fusion detections between two times (ISO, UTC), whatever their severity."""
        def read(page):
            d = self.fusion_query(tenant_id, FUSION_DETECTIONS, {"in": {
                "cql_query": f"from alert where severity >= 0.0 earliest='{since}' latest='{until}'",
                "limit": FUSION_DETECTION_PAGE, "offset": page * FUSION_DETECTION_PAGE}},
                **FUSION_ONCE).get("detectionSearch")
            d = d if isinstance(d, dict) else {}
            if str(d.get("status") or "").upper() in FUSION_UNFINISHED:
                raise SophosError("Sophos Fusion couldn't finish the detections search")
            alerts = d.get("alerts") if isinstance(d.get("alerts"), dict) else {}
            rows, total = alerts.get("list"), alerts.get("total_results")
            return ([] if rows is None and total == 0 else rows), total
        return self._fusion_pages("fusion_detections", FUSION_DETECTION_PAGE, read)

    # ---- full reads used by the collector ----------------------------------------
    def cases(self, tenant_id, api_host, updated_after=None, page_size=50):
        """Every case for a tenant, or only those updated after a time (ISO, UTC).

        Sophos refuses page sizes over 50 here (checked with the probe).
        """
        out, page = [], 1
        while True:
            params = {"page": page, "pageSize": page_size, "pageTotal": "true"}
            if updated_after:
                params["updatedAfter"] = updated_after
            d = self.cases_page(tenant_id, api_host, params)
            items = _items(d)
            out += items
            if not items or page >= _capped("cases", _total(d), f" for tenant {tenant_id}"):
                return out
            page += 1

    def detections(self, tenant_id, api_host, since, until):
        """Every detection between two times (ISO, UTC), reading all result pages."""
        body = {"from": since, "to": until}
        run, first = self.detections_query(tenant_id, api_host, body)
        out = _items(first)
        last = _capped("detections", _total(first), f" for tenant {tenant_id}")
        base = f"{check_host(api_host)}/detections/v1/queries/detections/{run['id']}/results"
        page = 2
        while page <= last:
            d = self.call("GET", base, self._tenant(tenant_id), {"page": page, "pageSize": 100})
            items = _items(d)
            if not items:
                break
            out += items
            page += 1
        return out

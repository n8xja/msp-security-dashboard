"""Settings, read once from the environment (the .env file).

Every setting has a default. A setting that is filled in but invalid keeps
its default AND is listed by check(), so the Setup check page and the
collector log can name it. Nothing invalid is ever used silently.
"""
import ipaddress
import os
import re
from pathlib import Path

PROBLEMS = []          # filled in while reading settings; see check()


def _env(name, default=""):
    return os.environ.get(name, default).strip().strip('"').strip("'")


def _int(name, default, low, high):
    raw = _env(name)
    if raw == "":
        return default
    try:
        v = int(raw)
        if low <= v <= high:
            return v
    except ValueError:
        pass
    PROBLEMS.append(f"{name}={raw} is not a whole number from {low} to {high}; using {default}.")
    return default


def _list(name, default):
    return [p.strip() for p in _env(name, default).split(",") if p.strip()]


# ------------------------------------------------------------------ storage --
DATA_DIR = Path(_env("DATA_DIR", "/data"))
DB_PATH = DATA_DIR / "dashboard.db"
USERS_FILE = DATA_DIR / "users.json"
AUDIT_FILE = DATA_DIR / "audit.log"
BRANDING_DIR = Path(_env("BRANDING_DIR", "/branding"))

# --------------------------------------------------------------- Sophos API --
SOPHOS_CLIENT_ID = _env("SOPHOS_CLIENT_ID")
SOPHOS_CLIENT_SECRET = _env("SOPHOS_CLIENT_SECRET")
SOPHOS_CREDENTIAL_CREATED = _env("SOPHOS_CREDENTIAL_CREATED")
PROBE_TENANT_ID = _env("PROBE_TENANT_ID")
CREDENTIAL_LIFETIME_MONTHS = 36
CREDENTIAL_WARN_DAYS = _int("CREDENTIAL_WARN_DAYS", 60, 1, 365)

# ------------------------------------------------------- customer list source --
# console = the Partner Console's Tenant API (see API.md in msp-partner-console);
# sophos  = the Sophos partner tenant list. Unset means sophos, so older installs keep working.
TENANT_SOURCE = _env("TENANT_SOURCE", "sophos").lower() or "sophos"
if TENANT_SOURCE not in ("console", "sophos"):
    PROBLEMS.append(f"TENANT_SOURCE={TENANT_SOURCE} must be console or sophos; using sophos.")
    TENANT_SOURCE = "sophos"
TENANT_API_URL = _env("TENANT_API_URL", "https://partner-console-api:8443").rstrip("/")
TENANT_API_KEY = _env("TENANT_API_KEY")
TENANT_API_CA = _env("TENANT_API_CA", "/certs/api-ca.crt")
TENANT_API_KEY_FORMAT = re.compile(r"mpc_[A-Za-z0-9_-]{8,200}")

# ---------------------------------------------------------------- firewalls --
# The firewall module (Firewalls page, fw-collector). Off unless FIREWALLS_ENABLED=true.
# fw-collector has its own read-only Sophos key, FW_CLIENT_ID / FW_CLIENT_SECRET; it is
# the only container that receives it.
_fw = _env("FIREWALLS_ENABLED", "false").lower()
FIREWALLS_ENABLED = _fw in ("true", "yes", "1", "on")
if _fw not in ("true", "yes", "1", "on", "false", "no", "0", "off", ""):
    PROBLEMS.append(f"FIREWALLS_ENABLED={_fw} should be true or false; using false.")
FW_CLIENT_ID = _env("FW_CLIENT_ID")
FW_CLIENT_SECRET = _env("FW_CLIENT_SECRET")
FW_CREDENTIAL_CREATED = _env("FW_CREDENTIAL_CREATED")
FIREWALLS_EVERY_MINUTES = _int("FIREWALLS_EVERY_MINUTES", 15, 5, 1440)
FIRMWARE_EVERY_HOURS = _int("FIRMWARE_EVERY_HOURS", 6, 1, 168)
FW_TERM_WARN_DAYS = _int("FW_TERM_WARN_DAYS", 30, 1, 365)        # amber: term ends within this many days
FW_TERM_NOTICE_DAYS = _int("FW_TERM_NOTICE_DAYS", 90, 1, 730)    # light yellow
FW_STALE_HOURS = _int("FW_STALE_HOURS", 24, 1, 720)              # licences not reported for longer: flagged

# ----------------------------------------------------------------- schedule --
CASES_EVERY_MINUTES = _int("CASES_EVERY_MINUTES", 5, 1, 1440)
DETECTIONS_EVERY_MINUTES = _int("DETECTIONS_EVERY_MINUTES", 15, 1, 1440)
TENANTS_EVERY_HOURS = _int("TENANTS_EVERY_HOURS", 24, 1, 168)
# Sophos Fusion, read beside the classic Cases and Detections APIs (see app/fusion.py). On unless FUSION_ENABLED=false.
_fusion = _env("FUSION_ENABLED", "true").lower()
FUSION_ENABLED = _fusion not in ("false", "no", "0", "off")
if _fusion not in ("true", "yes", "1", "on", "false", "no", "0", "off", ""):
    PROBLEMS.append(f"FUSION_ENABLED={_fusion} should be true or false; using true.")
FUSION_CHECK_MINUTES = _int("FUSION_CHECK_MINUTES", 60, 15, 1440)
# Sophos's published bands for Fusion's 0-1 severity: each word starts at this score; lower is informational
FUSION_SEVERITY_FROM = [("critical", 0.8), ("high", 0.6), ("medium", 0.4), ("low", 0.2)]
FUSION_WAIT_MINUTES = 30             # longest a new API pull steps aside for the old API's; also its extra time before it counts as late
PAUSE_BETWEEN_TENANTS = 0.3          # seconds; being polite to the Sophos API

# ------------------------------------------------------------- what's shown --
CASES_CLOSED_DAYS = _int("CASES_CLOSED_DAYS", 7, 0, 365)
DETECTIONS_DAYS = _int("DETECTIONS_DAYS", 1, 1, 30)
RETENTION_DAYS = _int("RETENTION_DAYS", 90, 7, 3650)
PAGE_REFRESH_MINUTES = _int("PAGE_REFRESH_MINUTES", 5, 0, 120)   # 0 = never
# Wallboard screens (/wall-cases, /wall-detections): seconds between refreshes, customers listed
WALL_REFRESH_SECONDS = _int("WALL_REFRESH_SECONDS", 30, 10, 600)
WALL_ROWS = _int("WALL_ROWS", 14, 3, 50)
# Case statuses that mean "closed". Everything else counts as open.
CASE_CLOSED_STATUSES = [s.lower() for s in _list("CASE_CLOSED_STATUSES", "resolved,closed")]

SEVERITIES = ["critical", "high", "medium", "low", "informational"]
DETECTIONS_DEFAULT_SEVERITIES = [s.lower() for s in _list("DETECTIONS_DEFAULT_SEVERITIES", "critical,high")]
if any(s not in SEVERITIES for s in DETECTIONS_DEFAULT_SEVERITIES):
    PROBLEMS.append("DETECTIONS_DEFAULT_SEVERITIES may only list: " + ", ".join(SEVERITIES) + "; using critical,high.")
    DETECTIONS_DEFAULT_SEVERITIES = ["critical", "high"]


def _bands(raw):
    """'low=1-3,medium=4-6,...' -> [(low, high, name), ...]"""
    out = []
    for part in raw.split(","):
        m = re.fullmatch(r"\s*(\w+)\s*=\s*(\d+)\s*-\s*(\d+)\s*", part)
        if not m or m.group(1).lower() not in SEVERITIES:
            raise ValueError(part)
        out.append((int(m.group(2)), int(m.group(3)), m.group(1).lower()))
    return out


_DEFAULT_BANDS = "informational=0-0,low=1-3,medium=4-6,high=7-8,critical=9-10"
try:
    DETECTION_SEVERITY_BANDS = _bands(_env("DETECTION_SEVERITY_BANDS", _DEFAULT_BANDS))
except ValueError:
    PROBLEMS.append("DETECTION_SEVERITY_BANDS should look like " + _DEFAULT_BANDS + "; using that.")
    DETECTION_SEVERITY_BANDS = _bands(_DEFAULT_BANDS)

# ------------------------------------------------------------ managed rule --
# A tenant is Managed when it is billed through MSP Flex (billingType "usage")
# and has at least one of these product codes. Admins can override per tenant.
MANAGED_PRODUCT_CODES = [c.upper() for c in _list(
    "MANAGED_PRODUCT_CODES",
    "XDR-MSP,SVRXDR-MSP,CIXAMTR-ADV-MSP,SVRCIXAMTR-ADV-MSP,CIXAMTR-STD-MSP,SVRCIXAMTR-STD-MSP,"
    "MDR-BUNDLE-MSP,SVRMDR-BUNDLE-MSP")]
# Cases and detections exist only for customers with XDR or MDR (Flex or Term alike);
# others are not asked at all. Same codes as the Managed rule unless set.
COLLECT_PRODUCT_CODES = [c.upper() for c in _list("COLLECT_PRODUCT_CODES", "")] or list(MANAGED_PRODUCT_CODES)
LABEL_MANAGED = _env("LABEL_MANAGED", "Managed")
# Who works a case ("Handled by" on the Cases page): Sophos's MDR team, or your own team
LABEL_HANDLED_SOPHOS = _env("LABEL_HANDLED_SOPHOS", "Sophos")[:40] or "Sophos"
LABEL_HANDLED_SELF = _env("LABEL_HANDLED_SELF", "Self")[:40] or "Self"
CASES_DEFAULT_HANDLED_BY = _env("CASES_DEFAULT_HANDLED_BY", "sophos").lower()
if CASES_DEFAULT_HANDLED_BY not in ("sophos", "self", "all"):
    PROBLEMS.append(f"CASES_DEFAULT_HANDLED_BY={CASES_DEFAULT_HANDLED_BY} must be sophos, self or all; using sophos.")
    CASES_DEFAULT_HANDLED_BY = "sophos"
LABEL_MONITOR = _env("LABEL_MONITOR", "Monitor only")

# ------------------------------------------------------------ who can view --
VIEWER_NETWORKS = []
for _n in _list("VIEWER_NETWORKS", ""):
    try:
        VIEWER_NETWORKS.append(ipaddress.ip_network(_n, strict=False))
    except ValueError:
        PROBLEMS.append(f"VIEWER_NETWORKS entry '{_n}' is not an address or range like 10.0.20.0/24; ignored.")

AUTH_METHOD = _env("AUTH_METHOD", "local").lower()
if AUTH_METHOD != "local":
    PROBLEMS.append(f"AUTH_METHOD={AUTH_METHOD} is not available yet; using local.")
    AUTH_METHOD = "local"
SESSION_IDLE_MINUTES = _int("SESSION_IDLE_MINUTES", 30, 5, 720)
SIGNIN_MAX_FAILURES = _int("SIGNIN_MAX_FAILURES", 5, 3, 20)
SIGNIN_LOCKOUT_MINUTES = _int("SIGNIN_LOCKOUT_MINUTES", 15, 1, 1440)
SIGNIN_MAX_PER_IP_PER_MINUTE = _int("SIGNIN_MAX_PER_IP_PER_MINUTE", 10, 3, 100)

# ----------------------------------------------------------------- branding --
BRAND_NAME = _env("BRAND_NAME", "MSP Security Dashboard")
BRAND_ORG = _env("BRAND_ORG")
BRAND_TAGLINE = _env("BRAND_TAGLINE")
BRAND_FOOTER = _env("BRAND_FOOTER")
BRAND_LOGO = _env("BRAND_LOGO")
BRAND_ICON = _env("BRAND_ICON", "🛡️")
THEME = _env("THEME", "auto").lower()
if THEME not in ("auto", "light", "dark"):
    PROBLEMS.append(f"THEME={THEME} should be auto, light or dark; using auto.")
    THEME = "auto"
BRAND_COLOR = _env("BRAND_COLOR", "#2563eb")
if not re.fullmatch(r"#[0-9a-fA-F]{3}([0-9a-fA-F]{3})?", BRAND_COLOR):
    PROBLEMS.append(f"BRAND_COLOR={BRAND_COLOR} is not a colour like #2563eb; using #2563eb.")
    BRAND_COLOR = "#2563eb"
TZ = _env("TZ", "UTC") or "UTC"


def branding_file(name):
    """Full path of a readable file in the branding folder, or None. Never raises."""
    if not name or "/" in name or "\\" in name or name.startswith("."):
        return None
    try:
        p = (BRANDING_DIR / name).resolve()
        p.relative_to(BRANDING_DIR.resolve())
        if p.is_file() and os.access(p, os.R_OK):
            return p
    except (OSError, ValueError):
        pass
    return None


# -------------------------------------------------------------------- checks --
PLACEHOLDER = "paste-the-client"
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def credential_state(value):
    """'set' or 'missing'. Never returns the value itself."""
    return "missing" if not value or value.startswith(PLACEHOLDER) else "set"


def check_firewalls():
    """Problems that stop fw-collector (its own key). Empty means it can run."""
    problems = []
    if credential_state(FW_CLIENT_ID) == "missing" or credential_state(FW_CLIENT_SECRET) == "missing":
        problems.append("FW_CLIENT_ID and FW_CLIENT_SECRET (the firewall collector's read-only Sophos key) "
                        "are missing. Run  bash setup.sh  and answer the firewall questions.")
    if TENANT_SOURCE != "console":
        problems.append("The firewall module needs TENANT_SOURCE=console (the Partner Console's customer list).")
    return problems


def check(need_secret=True, need_tenant_key=False):
    """Plain-words list of settings problems. Empty means all good.

    The web container never has the Sophos secret, so it calls check(need_secret=False).
    """
    problems = list(PROBLEMS)
    if need_secret:
        if credential_state(SOPHOS_CLIENT_ID) == "missing":
            problems.append("SOPHOS_CLIENT_ID is missing. Run  bash setup.sh  and paste your read-only API client ID.")
        if credential_state(SOPHOS_CLIENT_SECRET) == "missing":
            problems.append("SOPHOS_CLIENT_SECRET is missing. Run  bash setup.sh  and paste your read-only API client secret.")
    if SOPHOS_CREDENTIAL_CREATED and not re.match(r"^\d{4}-\d{2}-\d{2}$", SOPHOS_CREDENTIAL_CREATED):
        problems.append("SOPHOS_CREDENTIAL_CREATED must look like 2026-12-03.")
    if FW_CREDENTIAL_CREATED and not re.match(r"^\d{4}-\d{2}-\d{2}$", FW_CREDENTIAL_CREATED):
        problems.append("FW_CREDENTIAL_CREATED must look like 2026-12-03.")
    if FIREWALLS_ENABLED and TENANT_SOURCE != "console":
        problems.append("FIREWALLS_ENABLED=true needs the customer list from the Partner Console "
                        "(TENANT_SOURCE=console): firewalls are only read for customers the console lists. "
                        "Run  bash setup.sh  and answer y to the Partner Console question.")
    if PROBE_TENANT_ID and not UUID.match(PROBE_TENANT_ID):
        problems.append("PROBE_TENANT_ID must be a tenant ID like 1a2b3c4d-1111-2222-3333-444455556666, or empty.")
    # Only the collector receives the Partner Console key; the probe and web never do.
    if need_tenant_key and TENANT_SOURCE == "console":
        if not TENANT_API_KEY_FORMAT.fullmatch(TENANT_API_KEY):
            problems.append("TENANT_API_KEY is missing or doesn't look like a Partner Console key (it starts "
                            "with mpc_). Run  bash setup.sh  and paste the key from  bash add-api-client.sh.")
        if not (TENANT_API_URL.startswith("https://") or
                re.fullmatch(r"http://(127\.0\.0\.1|localhost)(:\d+)?", TENANT_API_URL)):
            problems.append("TENANT_API_URL must start with https:// (plain http only to this computer, for testing).")
    docker_nets = ipaddress.ip_network("172.16.0.0/12")
    risky = [str(n) for n in VIEWER_NETWORKS if n.version == 4 and n.overlaps(docker_nets)]
    if risky:
        problems.append(f"VIEWER_NETWORKS includes {', '.join(risky)}, which overlaps Docker's own addresses "
                        "(172.16.0.0/12). Visitors over IPv6, or from the server itself, can appear with a "
                        "Docker address, so they could view without signing in. Use your office's real "
                        "network instead.")
    return problems

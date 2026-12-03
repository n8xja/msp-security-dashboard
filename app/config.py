"""Settings, read once from the environment (the .env file).

Every setting has a default. A setting that is filled in but invalid is
reported by check(), never silently replaced.
"""
import os
import re


def _get(name, default=""):
    return os.environ.get(name, default).strip()


SOPHOS_CLIENT_ID = _get("SOPHOS_CLIENT_ID")
SOPHOS_CLIENT_SECRET = _get("SOPHOS_CLIENT_SECRET")
SOPHOS_CREDENTIAL_CREATED = _get("SOPHOS_CREDENTIAL_CREATED")
PROBE_TENANT_ID = _get("PROBE_TENANT_ID")

PLACEHOLDER = "paste-the-client"
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def credential_state(value):
    """'set' or 'missing'. Never returns the value itself."""
    return "missing" if not value or value.startswith(PLACEHOLDER) else "set"


def check():
    """List of problems with the settings, in plain words. Empty means all good."""
    problems = []
    if credential_state(SOPHOS_CLIENT_ID) == "missing":
        problems.append("SOPHOS_CLIENT_ID is missing. Paste your read-only API client ID into .env.")
    if credential_state(SOPHOS_CLIENT_SECRET) == "missing":
        problems.append("SOPHOS_CLIENT_SECRET is missing. Paste your read-only API client secret into .env.")
    if SOPHOS_CREDENTIAL_CREATED and not re.match(r"^\d{4}-\d{2}-\d{2}$", SOPHOS_CREDENTIAL_CREATED):
        problems.append("SOPHOS_CREDENTIAL_CREATED must look like 2026-12-03.")
    if PROBE_TENANT_ID and not UUID.match(PROBE_TENANT_ID):
        problems.append("PROBE_TENANT_ID must be a tenant ID like 1a2b3c4d-1111-2222-3333-444455556666, or empty.")
    return problems

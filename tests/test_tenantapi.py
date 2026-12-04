"""The customer list from the Partner Console's Tenant API, tested against the
console's own stand-in server (tests/tenant_api/mock_server.py) and made-up tenants."""
import datetime as dt
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from app import collector, config, db, tenantapi, views
from tests.conftest import NOW, FakeApi
from tests.tenant_api import mock_server

KEY = "mpc_test_key_0123456789"
SAMPLE = Path(__file__).parent / "tenant_api" / "sample-tenants.json"
EAST, WEST, FABRIKAM, NORTHWIND, TAILSPIN, WIDE, ADVENTURE = (
    f"0b1e6a52-7d1c-4c55-9a0e-1f0a3c2b9d0{i}" for i in range(1, 8))


def fresh_data(stale=False, drop_codes=False):
    data = json.loads(SAMPLE.read_text())
    when = dt.datetime.now().replace(microsecond=0) - (dt.timedelta(days=3) if stale else dt.timedelta(hours=2))
    data["lastSuccessfulCollection"] = when.isoformat()
    if drop_codes:
        for t in data["tenants"]:
            t.pop("productCodes", None)
    return data


@pytest.fixture
def console(monkeypatch):
    """Starts the stand-in server; returns a function that swaps its data."""
    state = {"data": fresh_data()}

    class Proxy(dict):
        def get(self, k, default=None):
            return state["data"].get(k, default)

        def __getitem__(self, k):
            return state["data"][k]

    srv = ThreadingHTTPServer(("127.0.0.1", 0), mock_server.make_handler(Proxy(), KEY, ["Contoso Group"]))
    srv.RequestHandlerClass = mock_server.make_handler(Proxy(), KEY, ["Contoso Group"], srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    monkeypatch.setattr(config, "TENANT_SOURCE", "console")
    monkeypatch.setattr(collector, "console_api", lambda: tenantapi.TenantApi(url=url, key=KEY, sleep=lambda s: None))
    yield lambda **kw: state.update(data=fresh_data(**kw))
    srv.shutdown()


def tenant(con, tid):
    return dict(con.execute("SELECT * FROM tenants WHERE id=?", (tid,)).fetchone())


def test_console_list_sets_managed_groups_and_skips(con, console):
    assert collector.run_job(None, con, "tenants") is True
    assert tenant(con, EAST)["auto_managed"] == 1                 # Flex + XDR
    assert tenant(con, WEST)["auto_managed"] == 0                 # Flex + EDR only
    assert tenant(con, FABRIKAM)["auto_managed"] == 0             # MDR but Term
    assert tenant(con, EAST)["customer_group"] == "Contoso Group"
    assert tenant(con, EAST)["show_as"] == "Contoso Group - East" and tenant(con, EAST)["source"] == "console"
    assert tenant(con, ADVENTURE)["status"] == "gone"             # inactive in the console
    ids = {t["id"] for t in collector.tenants_to_collect(con)}
    assert WIDE not in ids and ADVENTURE not in ids and EAST in ids   # unreadable and inactive not asked
    skipped = views.skipped_tenants(con)
    assert "Wide World Importers" in set(skipped["Customer"])
    msg = db.last_pulls(con)["tenants"]["last_ok"]["message"]
    assert "from Partner Console" in msg and "without product codes" not in msg
    assert views.tenant_source(con) == "Partner Console"


def test_cases_show_customer_group(con, console):
    collector.run_job(None, con, "tenants")
    con.execute("INSERT INTO cases (tenant_id, id, name, severity, status, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?)", (EAST, "c1", "Test", "high", "new", "2026-12-03T10:00:00Z",
                                           "2026-12-03T10:00:00Z"))
    df = views.cases(con, now=NOW)
    assert list(df["Customer group"]) == ["Contoso Group"]
    assert views.has_customer_groups(con)


def test_console_without_product_codes_keeps_managed_status(con, console):
    collector.run_job(None, con, "tenants")
    console(drop_codes=True)                         # an older console, without the new field
    assert collector.run_job(None, con, "tenants") is True
    assert tenant(con, EAST)["auto_managed"] == 1 and "XDR-MSP" in tenant(con, EAST)["products"]
    assert "without product codes" in db.last_pulls(con)["tenants"]["last_ok"]["message"]


def test_stale_console_keeps_previous_list(con, console):
    collector.run_job(None, con, "tenants")
    before = con.execute("SELECT COUNT(*) FROM tenants WHERE status='active'").fetchone()[0]
    console(stale=True)
    assert collector.run_job(None, con, "tenants") is False
    last = db.last_pulls(con)["tenants"]["last"]
    assert "48 hours" in last["message"]
    assert con.execute("SELECT COUNT(*) FROM tenants WHERE status='active'").fetchone()[0] == before
    assert views.pull_status(con)["tenants"]["last_failed"]


def test_wrong_key_is_not_retried_and_never_shown(con, console, monkeypatch):
    calls = []
    url = collector.console_api().url
    monkeypatch.setattr(collector, "console_api",
                        lambda: tenantapi.TenantApi(url=url, key="mpc_wrong_key_9999", sleep=calls.append))
    assert collector.run_job(None, con, "tenants") is False
    msg = db.last_pulls(con)["tenants"]["last"]["message"]
    assert "401" in msg and "mpc_" not in msg and calls == []


def test_unreachable_console_keeps_list(con, monkeypatch):
    collector.pull_tenants_from_sophos(FakeApi(), con)
    monkeypatch.setattr(config, "TENANT_SOURCE", "console")
    waits = []
    monkeypatch.setattr(collector, "console_api",
                        lambda: tenantapi.TenantApi(url="http://127.0.0.1:9", key=KEY, sleep=waits.append))
    assert collector.run_job(None, con, "tenants") is False
    assert "unreachable" in db.last_pulls(con)["tenants"]["last"]["message"]
    assert len(waits) == tenantapi.ATTEMPTS - 1 and max(waits) <= tenantapi.MAX_WAIT
    assert con.execute("SELECT COUNT(*) FROM tenants WHERE source='sophos'").fetchone()[0] > 0


def test_https_required_except_this_computer():
    with pytest.raises(tenantapi.TenantApiError):
        tenantapi.TenantApi(url="http://partner-console-api:8443", key=KEY)
    with pytest.raises(tenantapi.TenantApiError):
        tenantapi.TenantApi(url="https://partner-console-api:8443", key="not-a-key")
    api = tenantapi.TenantApi(url="https://partner-console-api:8443", key=KEY, ca="/certs/api-ca.crt")
    assert api.verify == "/certs/api-ca.crt"


def test_bad_tenant_ids_and_api_hosts_are_not_trusted(con, console, monkeypatch):
    data = fresh_data()
    data["tenants"][0]["id"] = "../../etc"
    data["tenants"][1]["apiHost"] = "https://evil.example.com"
    console()

    class Fixed(tenantapi.TenantApi):
        def tenants(self):
            return [t for t in data["tenants"] if tenantapi.TENANT_ID.fullmatch(t["id"])], {"stale": False}
    url = collector.console_api().url
    monkeypatch.setattr(collector, "console_api", lambda: Fixed(url=url, key=KEY))
    collector.run_job(None, con, "tenants")
    assert con.execute("SELECT COUNT(*) FROM tenants WHERE id='../../etc'").fetchone()[0] == 0
    from app.sophos import SophosError, check_host
    with pytest.raises(SophosError):
        check_host(tenant(con, WEST)["api_host"])     # the Sophos token never goes there


def test_codes_from_sophos_while_console_has_none(con, console):
    console(drop_codes=True)                   # today's console: no productCodes field

    class SophosCodes:
        def tenants(self):
            return [{"id": EAST, "products": [{"code": "MDR-BUNDLE-MSP"}]},
                    {"id": WEST, "products": [{"code": "EDR-MSP"}]}]
    assert collector.run_job(SophosCodes(), con, "tenants") is True
    assert tenant(con, EAST)["auto_managed"] == 1 and tenant(con, WEST)["auto_managed"] == 0
    msg = db.last_pulls(con)["tenants"]["last_ok"]["message"]
    assert "read from Sophos" in msg and "without product codes" in msg   # the others had no Sophos entry


def test_only_the_collector_checks_the_console_key(monkeypatch):
    monkeypatch.setattr(config, "TENANT_SOURCE", "console")
    monkeypatch.setattr(config, "TENANT_API_KEY", "")        # blanked, as in the probe and web containers
    assert not any("TENANT_API_KEY" in p for p in config.check())
    assert any("TENANT_API_KEY" in p for p in config.check(need_tenant_key=True))
    monkeypatch.setattr(config, "TENANT_API_KEY", KEY)
    assert not any("TENANT_API_KEY" in p for p in config.check(need_tenant_key=True))

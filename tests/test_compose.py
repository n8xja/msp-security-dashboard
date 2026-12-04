"""The Docker Compose files must be valid YAML (a stray ': ' breaks every docker command)."""
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("name", sorted(p.name for p in ROOT.glob("docker-compose*.yml")))
def test_compose_file_is_valid_yaml(name):
    data = yaml.safe_load((ROOT / name).read_text())
    assert isinstance(data, dict) and "services" in data


def test_console_addon_mounts_certificate_from_setting():
    data = yaml.safe_load((ROOT / "docker-compose.console.yml").read_text())
    vol = data["services"]["collector"]["volumes"][0]
    assert vol["source"].startswith("${PARTNER_CONSOLE_DIR:?") and vol["source"].endswith("/api-certs/api-ca.crt")
    assert vol["bind"]["create_host_path"] is False and vol["read_only"] is True

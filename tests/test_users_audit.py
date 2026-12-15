import json
import time

import pyotp
import pytest

from app import access, audit, config, users


def make_user(name="pat", roles=("viewer", "admin"), password="correct horse battery"):
    import bcrypt
    secret = pyotp.random_base32()
    codes, hashes = users.new_recovery_codes()
    u = {"id": f"id-{name}", "username": name, "roles": list(roles), "auth_method": "local",
         "hash": bcrypt.hashpw(password.encode(), bcrypt.gensalt(4)).decode(),
         "totp_secret": secret, "totp_last_used": 0, "recovery": hashes}
    all_users = users.load()
    all_users[name] = u
    users.save(all_users)
    return secret, codes


def test_sign_in_needs_password_and_code(data_dir):
    secret, codes = make_user()
    code = pyotp.TOTP(secret).now()
    acc, msg = users.attempt("pat", "wrong password!!", code, "10.0.0.9")
    assert acc is None
    acc, msg = users.attempt("pat", "correct horse battery", "000000", "10.0.0.9")
    assert acc is None
    acc, msg = users.attempt("PAT", "correct horse battery", code, "10.0.0.9")
    assert acc == {"id": "id-pat", "username": "pat", "roles": list(users.ROLES), "method": "local"}  # old "admin" = every role
    # the same code can't be used twice
    acc, _ = users.attempt("pat", "correct horse battery", code, "10.0.0.9")
    assert acc is None


def test_recovery_code_works_once(data_dir):
    _, codes = make_user()
    assert users.check_code("pat", codes[0])
    assert not users.check_code("pat", codes[0])
    assert len(users.load()["pat"]["recovery"]) == 9


def test_lockout_after_failures(data_dir, monkeypatch):
    monkeypatch.setattr(users, "_throttle", users._Throttle())
    make_user()
    for _ in range(config.SIGNIN_MAX_FAILURES):
        users.attempt("pat", "nope nope nope", "123456", "10.0.0.7")
    acc, msg = users.attempt("pat", "correct horse battery", "123456", "10.0.0.8")
    assert acc is None and "Too many failed sign-ins" in msg


def test_users_file_private_and_no_secrets_in_public_view(data_dir):
    make_user()
    import os
    assert oct(os.stat(config.USERS_FILE).st_mode)[-3:] == "600"
    pub = users.public(users.load()["pat"])
    assert set(pub) == {"id", "username", "roles", "method"}


def test_audit_chain_detects_tampering(data_dir):
    for i in range(3):
        audit.record("event", {"id": "x", "username": "pat"}, "10.0.0.1", n=i)
    ok, msg = audit.verify()
    assert ok and msg.startswith("All 3 entries are linked correctly")
    lines = config.AUDIT_FILE.read_text().splitlines()
    e = json.loads(lines[1]); e["details"]["n"] = 99
    lines[1] = json.dumps(e, sort_keys=True, separators=(",", ":"))
    config.AUDIT_FILE.write_text("\n".join(lines) + "\n")
    ok, msg = audit.verify()
    assert not ok and "line 3" in msg


def test_sign_in_and_failures_are_audited_without_password(data_dir):
    secret, _ = make_user()
    users.attempt("pat", "correct horse battery", "999999", "10.0.0.3")
    text = config.AUDIT_FILE.read_text()
    assert "sign-in failed" in text and "correct horse" not in text and "999999" not in text


def test_viewer_networks_and_client_ip(monkeypatch):
    import ipaddress
    monkeypatch.setattr(config, "VIEWER_NETWORKS", [ipaddress.ip_network("10.0.20.0/24")])
    assert access.on_viewer_network("10.0.20.15")
    assert not access.on_viewer_network("10.0.21.1")
    assert not access.on_viewer_network("unknown")
    assert access.client_ip({"X-Forwarded-For": "10.0.20.15"}) == "10.0.20.15"
    assert access.client_ip({"X-Forwarded-For": "not-an-ip"}) == "unknown"
    monkeypatch.setattr(config, "VIEWER_NETWORKS", [])
    assert not access.on_viewer_network("10.0.20.15")      # default: sign-in required everywhere


def test_session_idle_timeout_and_removed_account(data_dir, monkeypatch):
    make_user()
    s = access.Session({}, "10.0.0.1")
    s.sign_in({"id": "id-pat", "username": "pat"})
    assert s.is_admin()
    s.state["last_seen"] = time.time() - config.SESSION_IDLE_MINUTES * 60 - 5
    assert s.account() is None and s.state.get("timed_out")
    s.sign_in({"id": "id-pat", "username": "pat"})
    all_users = users.load(); all_users.pop("pat"); users.save(all_users)
    assert s.account() is None                               # removed accounts are signed out at once


def test_code_cannot_be_used_twice_and_reuse_is_not_a_failure(data_dir, monkeypatch):
    import pyotp
    monkeypatch.setattr(users, "_throttle", users._Throttle())
    secret, codes = make_user()
    code = pyotp.TOTP(secret).now()
    acc, _ = users.attempt("pat", "correct horse battery", code, "10.0.0.1")
    assert acc
    acc, msg = users.attempt("pat", "correct horse battery", code, "10.0.0.1")
    assert acc is None and "already been used" in msg
    assert not users._throttle.by_user.get("pat")          # not counted towards lockout


def test_users_file_update_rereads_under_lock(data_dir):
    make_user()
    with users.update() as u:
        u["pat"]["roles"] = ["viewer"]
    assert users.load()["pat"]["roles"] == ["viewer"]
    assert not list(data_dir.glob("*.tmp"))


def test_recovery_codes_are_salted():
    codes, hashes = users.new_recovery_codes(2)
    assert all("$" in h for h in hashes) and hashes[0].split("$")[0] != hashes[1].split("$")[0]
    assert users._code_matches(hashes[0], codes[0].upper()) and not users._code_matches(hashes[0], codes[1])


def test_refused_attempts_are_audited_at_most_once_a_minute(data_dir, monkeypatch):
    monkeypatch.setattr(users, "_throttle", users._Throttle())
    monkeypatch.setattr(config, "SIGNIN_MAX_PER_IP_PER_MINUTE", 3)
    for i in range(10):
        users.attempt(f"nobody{i}", "x" * 12, "000000", "10.9.9.9")   # a new user name each time
    refused = [e for e in audit.read(100) if e["event"] == "sign-in refused (locked)"]
    assert len(refused) == 1


def test_usernames_are_restricted():
    assert users.valid_username("pat.smith@example.com")
    assert not users.valid_username("Pat") and not users.valid_username("a**b") and not users.valid_username("x\x1b[2J")


def test_backspace_typed_as_a_character_still_erases():
    # some terminals send ^H (or ^?) that the server doesn't treat as Backspace
    assert users.erase_keys("pass\x08\x08ss\x7fwd") == "paswd"
    assert users.erase_keys("\x08\x7fok") == "ok"
    assert users.erase_keys(None) == ""

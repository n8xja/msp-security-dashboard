"""Sign-in accounts, stored in data/users.json (mode 600).

Passwords are never stored, only bcrypt hashes. Every account has an
authenticator-app code (TOTP) set up when it is created, and ten one-time
recovery codes, stored hashed. Accounts are created only on the server:

    python -m app.users add <username>      (asks the questions)
    python -m app.users password <username>
    python -m app.users reset-mfa <username>
    python -m app.users remove <username>
    python -m app.users list

Each account has a stable internal ID. The user name, roles and any future
single sign-on identity (for example Entra ID's tenant and object IDs) are
fields on it, so switching sign-in method later keeps everyone's history.
"""
import contextlib
import fcntl
import getpass
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sys
import tempfile
import threading
import time
import uuid
from collections import defaultdict, deque

import bcrypt
import pyotp

from . import audit, config, db

MIN_LENGTH = 12
MAX_BYTES = 72
ROLES = ("viewer", "admin")
ISSUER = "Security Dashboard"
USERNAME = re.compile(r"[a-z0-9._@-]{1,100}")
RECOVERY_ITERATIONS = 100_000

log = logging.getLogger("signin")
if not log.handlers:
    _h = logging.StreamHandler(sys.stdout)
    _h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(_h)
    log.setLevel(logging.INFO)

_DUMMY_HASH = bcrypt.hashpw(b"not-a-real-password", bcrypt.gensalt())
_file_lock = threading.Lock()


# ------------------------------------------------------------------- storage --
def load():
    try:
        if config.USERS_FILE.exists():
            d = json.loads(config.USERS_FILE.read_text())
            return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        log.error("users file could not be read")
    return {}


@contextlib.contextmanager
def _locked():
    """Holds data/users.lock, shared by the web container and the server command line,
    so two writers can't overwrite each other's changes."""
    config.USERS_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(config.USERS_FILE.with_suffix(".lock"), os.O_RDWR | os.O_CREAT, 0o600)
    with _file_lock:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def _write(users):
    fd, tmp = tempfile.mkstemp(prefix=".users-", suffix=".tmp", dir=config.USERS_FILE.parent)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(users, indent=2))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, config.USERS_FILE)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


@contextlib.contextmanager
def update():
    """Read, change and save users.json as one step:  with update() as users: ..."""
    with _locked():
        users = load()
        yield users
        _write(users)


def save(users):
    """Replaces the whole file. Prefer update(), which re-reads under the lock."""
    with _locked():
        _write(users)


def public(u):
    """What the rest of the app may know about a signed-in person (no hashes or secrets)."""
    return {"id": u["id"], "username": u["username"], "roles": list(u.get("roles", [])),
            "method": u.get("auth_method", "local")}


def _norm_code(code):
    return (code or "").replace("-", "").replace(" ", "").strip().lower()


def _hash_code(code, salt=None):
    """Salted, slow hash of a recovery code: 'salt$hash'."""
    salt = salt or secrets.token_hex(8)
    h = hashlib.pbkdf2_hmac("sha256", _norm_code(code).encode(), salt.encode(), RECOVERY_ITERATIONS).hex()
    return f"{salt}${h}"


def _code_matches(stored, code):
    salt, _, _ = stored.partition("$")
    return bool(salt) and hmac.compare_digest(stored, _hash_code(code, salt))


def new_recovery_codes(n=10):
    codes = [f"{secrets.token_hex(4)}-{secrets.token_hex(4)}" for _ in range(n)]
    return codes, [_hash_code(c) for c in codes]


def valid_username(name):
    return bool(USERNAME.fullmatch(name or ""))


# ------------------------------------------------------------ password step --
def check_password(username, password):
    """The account if user name and password match, else None. Same timing either way."""
    pw = (password or "").encode()
    u = load().get((username or "").strip().lower())
    if not u or u.get("disabled") or len(pw) > MAX_BYTES:
        bcrypt.checkpw(b"x", _DUMMY_HASH)
        return None
    try:
        return u if bcrypt.checkpw(pw, u["hash"].encode()) else None
    except (ValueError, KeyError):
        return None


REUSED = "reused"


def check_code(username, code):
    """True if code is the current authenticator code, or an unused recovery code (then used up).
    REUSED if it is an authenticator code that was already used. Otherwise False.
    The check and the 'used' mark happen under the file lock, so a code can't work twice."""
    name = (username or "").strip().lower()
    code = (code or "").strip().replace(" ", "")
    if not code:
        return False
    with update() as users:
        u = users.get(name)
        if not u:
            return False
        if code.isdigit() and len(code) == 6:
            totp = pyotp.TOTP(u.get("totp_secret", ""))
            last = u.get("totp_last_used", 0)
            for offset in (-1, 0, 1):          # allow 30 seconds of clock difference either way
                step = int(time.time() // 30) + offset
                if hmac.compare_digest(totp.at(step * 30), code):
                    if step <= last:
                        return REUSED
                    u["totp_last_used"] = step  # a code can't be used twice
                    return True
            return False
        remaining = u.get("recovery", [])
        for stored in remaining:
            if _code_matches(stored, code):
                remaining.remove(stored)
                u["recovery"] = remaining
                used = public(u)
                break
        else:
            return False
    audit.record("recovery code used", used, remaining=len(remaining))
    return True


# --------------------------------------------------------- sign-in throttle --
class _Throttle:
    """Shared by every browser session, so a new tab doesn't reset the count."""

    def __init__(self):
        self.lock = threading.Lock()
        self.by_user = defaultdict(deque)
        self.by_ip = defaultdict(deque)
        self.locked_until = {}
        self.last_refusal_logged = {}

    @staticmethod
    def _trim(q, now, window):
        while q and now - q[0] > window:
            q.popleft()

    def _tidy(self, now):
        """Forget old entries, so made-up user names or addresses can't grow memory for ever."""
        if len(self.by_ip) + len(self.by_user) + len(self.locked_until) < 5000:
            return
        for d, window in ((self.by_ip, 60), (self.by_user, config.SIGNIN_LOCKOUT_MINUTES * 60)):
            for k in [k for k, q in d.items() if not q or now - q[-1] > window]:
                del d[k]
        for k in [k for k, t in self.locked_until.items() if t <= now]:
            del self.locked_until[k]

    def blocked(self, user, ip):
        """(seconds to wait, what is blocked: 'user' or 'address'), or (0, None)."""
        now = time.time()
        with self.lock:
            self._tidy(now)
            until = self.locked_until.get(user, 0)
            if until > now:
                return int(until - now) + 1, "user"
            q = self.by_ip[ip]
            self._trim(q, now, 60)
            if len(q) >= config.SIGNIN_MAX_PER_IP_PER_MINUTE:
                return int(60 - (now - q[0])) + 1, "address"
            q.append(now)                 # every attempt from an address counts, not only failures
        return 0, None

    def should_log_refusal(self, key):
        """At most one 'refused' audit line per key (a user name and address, or an address) per minute."""
        now = time.time()
        with self.lock:
            if len(self.last_refusal_logged) > 10000:
                self.last_refusal_logged.clear()
            if now - self.last_refusal_logged.get(key, 0) < 60:
                return False
            self.last_refusal_logged[key] = now
            return True

    def failed(self, user, ip):
        now = time.time()
        window = config.SIGNIN_LOCKOUT_MINUTES * 60
        with self.lock:
            q = self.by_user[user]
            q.append(now)
            self._trim(q, now, window)
            if len(q) >= config.SIGNIN_MAX_FAILURES:
                self.locked_until[user] = now + window
                q.clear()
                return True
        return False

    def succeeded(self, user):
        with self.lock:
            self.by_user.pop(user, None)
            self.locked_until.pop(user, None)


_throttle = _Throttle()


def attempt(username, password, code, ip="unknown"):
    """Full sign-in check (password AND authenticator code) with brute-force protection.

    Returns (account or None, message). Every attempt is logged and audited,
    never with the password or code.
    """
    user = (username or "").strip().lower()[:100]
    wait, what = _throttle.blocked(user, ip)
    if wait:
        # Over the address limit: one line per address, whatever user names are tried.
        if _throttle.should_log_refusal(("ip", ip) if what == "address" else (user, ip)):
            audit.record("sign-in refused (locked)", {"id": None, "username": user}, ip)
        return None, f"Too many failed sign-ins. Please wait {max(1, round(wait / 60))} minute(s) and try again."
    u = check_password(user, password)
    ok = check_code(user, code) if u else False
    if ok == REUSED:
        # Right password and a genuine code that was just used: not counted as a failure.
        audit.record("sign-in refused (code already used)", public(u), ip)
        return None, "That code has already been used. Wait for the next code in your app (up to 30 seconds), then try again."
    if ok:
        _throttle.succeeded(user)
        audit.record("sign-in", public(u), ip)
        log.info("sign-in ok: user=%r ip=%s", user, ip)
        return public(u), ""
    locked = _throttle.failed(user, ip)
    audit.record("sign-in failed", {"id": (u or {}).get("id"), "username": user}, ip, locked=locked)
    log.warning("sign-in failed: user=%r ip=%s%s", user, ip, " (now locked)" if locked else "")
    if locked:
        return None, f"Too many failed sign-ins. This user name is locked for {config.SIGNIN_LOCKOUT_MINUTES} minutes."
    return None, "That user name, password and code did not match."


def current(account_id):
    """The account as it is now (roles may have changed), or None if removed or disabled."""
    for u in load().values():
        if u.get("id") == account_id and not u.get("disabled"):
            return public(u)
    return None


# ------------------------------------------------------------ management --
def _ask_password(name):
    while True:
        p1 = getpass.getpass(f"Password for {name} ({MIN_LENGTH} to {MAX_BYTES} characters; nothing shows as you type): ")
        if len(p1) < MIN_LENGTH:
            print(f"That is shorter than {MIN_LENGTH} characters. Please try again.")
            continue
        if len(p1.encode()) > MAX_BYTES:
            print(f"That is longer than {MAX_BYTES} characters. Please try again.")
            continue
        if getpass.getpass("Type the same password again: ") != p1:
            print("The two passwords did not match. Please try again.")
            continue
        return bcrypt.hashpw(p1.encode(), bcrypt.gensalt()).decode()


def _setup_mfa(u, name):
    """New authenticator secret and recovery codes into u; prints the QR code and codes once."""
    secret = pyotp.random_base32()
    uri = pyotp.TOTP(secret).provisioning_uri(name=name, issuer_name=config.BRAND_NAME or ISSUER)
    print("\nSet up the authenticator app (Microsoft Authenticator, Google Authenticator or similar):")
    print("  1. In the app, choose Add account (or +), then Scan a QR code.")
    print("  2. Scan this code:\n")
    try:
        import segno
        segno.make(uri, error="m").terminal(compact=True)
    except Exception:
        print("  (QR code could not be drawn here; use the key below)")
    print(f"\n  Can't scan? Choose 'Enter a setup key' and type:  {secret}\n")
    for _ in range(3):
        code = input("  3. Type the 6-digit code the app now shows: ").strip().replace(" ", "")
        if pyotp.TOTP(secret).verify(code, valid_window=1):
            break
        print("  That code didn't match. Check the phone's clock is right, and try the newest code.")
    else:
        print("Stopped: the code never matched. Nothing was saved. Run the same command again.")
        sys.exit(1)
    codes, hashes = new_recovery_codes()
    u["totp_secret"] = secret
    u["totp_last_used"] = 0
    u["recovery"] = hashes
    print("\nRecovery codes: each works once, instead of the app code, if the phone is lost.")
    print("Write them down or print them now and keep them somewhere safe. They are NOT shown again.\n")
    for c in codes:
        print("   ", c)
    print()


def _clean(text):
    """User names printed to the terminal: no control characters."""
    return "".join(c for c in str(text) if c.isprintable())


def main():
    cmds = ("add", "password", "reset-mfa", "remove", "list")
    if len(sys.argv) < 2 or sys.argv[1] not in cmds:
        print(__doc__)
        sys.exit(1)
    cmd = sys.argv[1]
    users = load()
    if cmd == "list":
        if not users:
            print("No users yet.")
        for u in sorted(users.values(), key=lambda x: x["username"]):
            print(f"{_clean(u['username']):<30} {', '.join(u.get('roles', [])):<15} "
                  f"recovery codes left: {len(u.get('recovery', []))}")
        return
    if len(sys.argv) < 3:
        print(f"Please give a user name, for example:  {cmd} pat")
        sys.exit(1)
    name = sys.argv[2].strip().lower()
    if not valid_username(name):
        print("User names can use only lower-case letters, digits and . _ @ - (1 to 100 characters).")
        sys.exit(1)
    actor = {"id": None, "username": "server command line"}
    if cmd == "remove":
        with update() as fresh:
            u = fresh.pop(name, None)
        if u is None:
            print(f"There is no user called {name}.")
            sys.exit(1)
        audit.record("user removed", actor, user=name, user_id=u["id"])
        print(f"Removed {name}.")
        return
    if cmd in ("password", "reset-mfa"):
        if name not in users:
            print(f"There is no user called {name}. To add them:  bash add-user.sh {name}")
            sys.exit(1)
        change = {}
        if cmd == "password":
            change["hash"] = _ask_password(name)
        else:
            _setup_mfa(change, name)
        with update() as fresh:          # questions first, then a short locked re-read and save
            if name not in fresh:
                print(f"{name} was removed meanwhile. Nothing was saved.")
                sys.exit(1)
            fresh[name].update(change)
            user_id = fresh[name]["id"]
        audit.record("password changed" if cmd == "password" else "MFA reset", actor, user=name, user_id=user_id)
        print("Saved.")
        return
    # add
    if name in users:
        print(f"{name} already exists. To change their password:  bash add-user.sh --password {name}")
        sys.exit(1)
    admin = input(f"Is {name} an administrator (can hide customers and change settings)? [y/N] ").strip().lower()
    roles = ["viewer", "admin"] if admin.startswith("y") else ["viewer"]
    u = {"id": str(uuid.uuid4()), "username": name, "roles": roles, "auth_method": "local",
         "external_ids": {}, "created": db.now()}
    u["hash"] = _ask_password(name)
    _setup_mfa(u, name)
    with update() as fresh:
        if name in fresh:
            print(f"{name} was added by someone else meanwhile. Nothing was saved.")
            sys.exit(1)
        fresh[name] = u
    audit.record("user added", actor, user=name, user_id=u["id"], roles=roles)
    print(f"Saved. {name} can now sign in as {' and '.join(roles)}.")


if __name__ == "__main__":
    main()

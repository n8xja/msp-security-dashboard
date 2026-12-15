"""The one place that decides who is signed in and what they may see.

Pages never check passwords or sessions themselves; they ask this module.
That keeps one door to change when single sign-on is added later
(AUTH_METHOD=entra), without touching pages.
"""
import ipaddress
import time

from . import config, users


def client_ip(headers):
    """The visitor's address as the HTTPS proxy saw it.

    nginx appends the real connection address as the LAST X-Forwarded-For
    entry, and the web container can only be reached through nginx, so a
    browser can't fake it by sending its own header.
    """
    try:
        xff = (headers or {}).get("X-Forwarded-For", "")
        ip = xff.split(",")[-1].strip()
        ipaddress.ip_address(ip)
        return ip
    except (ValueError, AttributeError):
        return "unknown"


def on_viewer_network(ip):
    """True if this address may view the dashboard pages without signing in."""
    if not config.VIEWER_NETWORKS or ip == "unknown":
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in config.VIEWER_NETWORKS)


DOCKER_NETS = ipaddress.ip_network("172.16.0.0/12")


def single_client(ip):
    """True if the address looks like one real computer, not one many visitors share
    (Docker's own addresses, this server, or unknown)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_unspecified or addr.is_link_local
                or (addr.version == 4 and addr in DOCKER_NETS))


class Session:
    """Wraps Streamlit's per-browser session state (a dict-like object)."""

    def __init__(self, state, ip):
        self.state = state
        self.ip = ip

    def account(self, touch=True):
        """The signed-in account (fresh from the users file), or None.

        Signs out after SESSION_IDLE_MINUTES without a click, or if the account
        was removed or disabled. Role changes take effect on the next click.
        """
        acc_id = self.state.get("account_id")
        if not acc_id:
            return None
        now = time.time()
        if now - self.state.get("last_seen", now) > config.SESSION_IDLE_MINUTES * 60:
            self.sign_out(reason="idle")
            self.state["timed_out"] = True
            return None
        acc = users.current(acc_id)
        if acc is None:
            self.sign_out(reason="account removed")
            return None
        if touch:
            self.state["last_seen"] = now
        return acc

    def try_sign_in(self, username, password, code):
        """Checks the sign-in form. Returns (True, "") or (False, message to show)."""
        account, message = users.attempt(username, password, code, self.ip)
        if not account:
            return False, message
        self.sign_in(account)
        return True, ""

    def has_any_users(self):
        return bool(users.load())

    def sign_in(self, account):
        for k in list(self.state.keys()):
            del self.state[k]               # fresh session after sign-in
        self.state["account_id"] = account["id"]
        self.state["username"] = account["username"]
        self.state["last_seen"] = time.time()

    def sign_out(self, reason="signed out"):
        acc_id = self.state.get("account_id")
        if acc_id:
            from . import audit
            audit.record("sign-out", {"id": acc_id, "username": self.state.get("username")}, self.ip, reason=reason)
        for k in list(self.state.keys()):
            del self.state[k]

    def can_view(self, touch=True):
        """Viewer network, or a signed-in account with at least one role. An account whose roles
        were all taken away sees only what the viewer network allows (checked fresh each time)."""
        if on_viewer_network(self.ip):
            return True
        acc = self.account(touch)
        return bool(acc and acc["roles"])

    def has(self, role, touch=True):
        """True if the signed-in account has this role, read fresh from the users file.
        Every admin page and button asks this on the server; hiding a button is never the check."""
        acc = self.account(touch)
        return bool(acc and role in acc["roles"])

    def is_admin(self, touch=True):
        """True if the account has any admin role (used only to decide whether to list the Admin menu)."""
        acc = self.account(touch)
        return bool(acc and any(r in users.ADMIN_ROLES for r in acc["roles"]))

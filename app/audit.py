"""Tamper-evident audit log (data/audit.log), one JSON line per event.

Each line carries the SHA-256 of the line before it, so editing or deleting a
line in the middle breaks the chain, and `bash audit.sh verify` reports where.
The chain has no secret key: it can't show that the newest lines were cut off,
or that someone with write access to data/ rewrote the whole file. Every new
entry is also printed to standard output: for the web and collector that is the
container log (docker logs), a second copy kept outside data/.

Records point to the account's internal ID (not just the user name), so a
later switch to single sign-on keeps everyone's history.
"""
import fcntl
import hashlib
import json
import logging
import os
import sys
import threading

from . import config, db

_lock = threading.Lock()
log = logging.getLogger("audit")
if not log.handlers:
    _h = logging.StreamHandler(sys.stdout)
    _h.setFormatter(logging.Formatter("%(asctime)s AUDIT %(message)s"))
    log.addHandler(_h)
    log.setLevel(logging.INFO)
    log.propagate = False
GENESIS = "0" * 64


def _hash(line):
    return hashlib.sha256(line.encode()).hexdigest()


def _last_hash(path):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 65536))
            lines = f.read().decode(errors="replace").splitlines()
        return _hash(lines[-1]) if lines else GENESIS
    except FileNotFoundError:
        return GENESIS


def record(event, actor=None, ip=None, method="local", **details):
    """Adds one event. actor is a dict with 'id' and 'username', or None (system)."""
    path = config.AUDIT_FILE
    entry = {"time": db.now(), "event": event,
             "actor_id": (actor or {}).get("id"), "actor": (actor or {}).get("username"),
             "ip": ip, "method": method, "details": details}
    with _lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a") as f:
            # The file lock is shared with the other containers, so two processes
            # never link two new lines to the same previous line.
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                entry["prev"] = _last_hash(path)
                line = json.dumps(entry, sort_keys=True, separators=(",", ":"), default=str)
                f.write(line + "\n")
                f.flush()
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    log.info("%s hash=%s", line, _hash(line)[:16])
    return entry


def verify(path=None):
    """(ok, message). Checks every line's link to the one before it."""
    path = path or config.AUDIT_FILE
    prev = GENESIS
    try:
        with open(path) as f:
            for n, line in enumerate(f, 1):
                line = line.rstrip("\n")
                try:
                    entry = json.loads(line)
                except ValueError:
                    return False, f"Line {n} is damaged (not readable)."
                if entry.get("prev") != prev:
                    return False, f"The chain breaks at line {n}: a line before it was changed or removed."
                prev = _hash(line)
    except FileNotFoundError:
        return True, "No audit log yet (nothing has been recorded)."
    count = n if prev != GENESIS else 0
    return True, (f"All {count} entries are linked correctly. (This can't show lines cut from the end; "
                  f"compare the newest entry with the container log if in doubt.)")


def read(limit=200, path=None):
    path = path or config.AUDIT_FILE
    try:
        with open(path) as f:
            lines = f.readlines()[-limit:]
    except FileNotFoundError:
        return []
    out = []
    for line in reversed(lines):
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def _clean(text):
    return "".join(c for c in str(text) if c.isprintable())


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "verify":
        ok, msg = verify()
        print(("OK: " if ok else "PROBLEM: ") + msg)
        sys.exit(0 if ok else 1)
    for e in reversed(read(50)):
        print(_clean(" ".join([str(e.get("time", ""))[:19].replace("T", " "), str(e.get("event")),
                               str(e.get("actor") or "-"), str(e.get("ip") or "-"),
                               json.dumps(e.get("details") or {})])))


if __name__ == "__main__":
    main()

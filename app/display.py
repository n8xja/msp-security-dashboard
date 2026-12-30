"""Which columns the Cases and Detections pages show, in what order, under what
names, and the words used for "Handled by" and "Group".

Set by administrators on Admin -> Columns and labels and stored in the database
(table display_settings). The matching .env settings (LABEL_MANAGED,
LABEL_MONITOR, LABEL_HANDLED_SOPHOS, LABEL_HANDLED_SELF, CASES_DEFAULT_HANDLED_BY)
are only the starting values until an administrator saves this page.
"""
import json
import re

from . import config, db

# Every column a page can show, in the default order (the keys never change; labels do)
COLUMNS = {
    "cases": ["Customer", "Customer group", "Group", "Source", "Severity", "Case", "Status", "Handled by", "Assignee",
              "Escalated", "Detections", "Opened", "Updated", "Age", "Case ID"],
    "detections": ["Customer", "Customer group", "Group", "Source", "Time", "Severity", "Score", "Rule", "Type", "Attack",
                   "Device", "Device type", "MITRE tactic"],
}
WORD_KEYS = ("managed", "monitor", "handled_sophos", "handled_self")
HANDLED_DEFAULTS = ("sophos", "self", "all")
MAX_LABEL = 40
# Plain words only: no Markdown (* _ [ ] ! ` # : < > | ~), which Streamlit would format or turn into links
NOT_ALLOWED = re.compile(r"[^\w .,&'/()+-]|_")


def _env_words():
    return {"managed": config.LABEL_MANAGED, "monitor": config.LABEL_MONITOR,
            "handled_sophos": config.LABEL_HANDLED_SOPHOS, "handled_self": config.LABEL_HANDLED_SELF,
            "cases_default_handled": config.CASES_DEFAULT_HANDLED_BY}


def _stored(con, key):
    row = con.execute("SELECT value FROM display_settings WHERE key=?", (key,)).fetchone()
    if not row:
        return None
    try:
        return json.loads(row["value"])
    except (TypeError, ValueError):
        return None


def words(con):
    """The words in use: what an administrator saved, else the .env values."""
    out = _env_words()
    saved = _stored(con, "words")
    if isinstance(saved, dict):
        for k in WORD_KEYS:
            if isinstance(saved.get(k), str) and clean_label(saved[k]):
                out[k] = clean_label(saved[k])
        if saved.get("cases_default_handled") in HANDLED_DEFAULTS:
            out["cases_default_handled"] = saved["cases_default_handled"]
    return out


def columns(con, page):
    """[{key, label, show}] in display order. Columns added in later versions appear at the end, shown."""
    saved = _stored(con, f"columns:{page}")
    known = [k for k in COLUMNS[page] if k != "Source" or config.FUSION_ENABLED]
    out, seen = [], set()
    if isinstance(saved, list):
        for c in saved:
            if isinstance(c, dict) and c.get("key") in known and c["key"] not in seen:
                seen.add(c["key"])
                out.append({"key": c["key"], "label": clean_label(c.get("label")) or c["key"],
                            "show": c.get("show") is not False})
    used = {c["label"].lower() for c in out}
    for k in known:
        if k not in seen:
            label = k                  # an administrator may already have given another column this name
            while label.lower() in used:
                label += " (new)"
            used.add(label.lower())
            out.append({"key": k, "label": label, "show": True})
    return out


def clean_label(text):
    """Plain text only: printable characters, spaces collapsed, at most MAX_LABEL long."""
    t = NOT_ALLOWED.sub("", "".join(ch for ch in str(text or "") if ch.isprintable()))
    return " ".join(t.split())[:MAX_LABEL]


def check_columns(rows):
    """Problems with a page's column choices, in plain words (empty = fine)."""
    problems = []
    labels = [clean_label(r.get("label")) for r in rows]
    if any(not lab for lab in labels):
        problems.append("Every column needs a name.")
    shown = [lab.lower() for r, lab in zip(rows, labels) if r.get("show")]
    if not shown:
        problems.append("Show at least one column.")
    if len(set(shown)) != len(shown):
        problems.append("Two shown columns have the same name.")
    return problems


def check_words(w):
    problems = []
    for k in WORD_KEYS:
        if not clean_label(w.get(k)):
            problems.append("Every word needs some text.")
            break
    if clean_label(w.get("managed")).lower() == clean_label(w.get("monitor")).lower():
        problems.append("The Managed and Monitor only words must differ.")
    if clean_label(w.get("handled_sophos")).lower() == clean_label(w.get("handled_self")).lower():
        problems.append("The two Handled by words must differ.")
    if w.get("cases_default_handled") not in HANDLED_DEFAULTS:
        problems.append("Choose which cases the Cases page starts with.")
    return problems


def save(con, key, value, who):
    con.execute("INSERT INTO display_settings (key, value, changed_by, changed_at) VALUES (?,?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, changed_by=excluded.changed_by, "
                "changed_at=excluded.changed_at", (key, json.dumps(value), who, db.now()))
    con.commit()


def save_columns(con, page, rows, who):
    value = [{"key": r["key"], "label": clean_label(r["label"]), "show": bool(r["show"])}
             for r in rows if r.get("key") in COLUMNS[page]]
    save(con, f"columns:{page}", value, who)
    return value


def save_words(con, w, who):
    value = {k: clean_label(w[k]) for k in WORD_KEYS}
    value["cases_default_handled"] = w["cases_default_handled"]
    save(con, "words", value, who)
    return value


def apply(df, cols):
    """The table as shown: chosen columns, in order, under their labels."""
    keep = [c for c in cols if c["show"] and c["key"] in df.columns]
    return df[[c["key"] for c in keep]].rename(columns={c["key"]: c["label"] for c in keep})

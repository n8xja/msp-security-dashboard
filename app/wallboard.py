"""The wallboard screens (/wall-cases and /wall-detections): a dark, large-print page
for a TV in kiosk mode. Needs no clicks: it refreshes itself.

Builds the page as HTML from views.wall(). Every value that came from Sophos, the
Partner Console, .env or an administrator is escaped here, so a customer name like
"<b>x</b>" shows as text. No Streamlit here, so it can be tested.
"""
import datetime as dt
import html
import re
from zoneinfo import ZoneInfo

import pandas as pd

from . import config

# Severity colours (background, text)
SEV = {"critical": ("Critical", "#d63d00", "#fff"), "high": ("High", "#ec6500", "#000"),
       "medium": ("Medium", "#ff8f00", "#000"), "low": ("Low", "#696a6b", "#fff"),
       "informational": ("Info", "#9aa0a6", "#000")}
TINT = {"critical": "#d63d0080", "high": "#ec650066", "medium": "#ff8f004d", "low": "#696a6b40",
        "informational": "#dadce033"}
COLOUR = re.compile(r"#[0-9a-fA-F]{3}([0-9a-fA-F]{3})?")

# Hides Streamlit's own menus and sidebar on these pages only, and paints the page dark.
# Sized from the screen width, so it fills a 1080p or 4K screen the same way.
CSS = """<style>
[data-testid="stSidebar"],[data-testid="stSidebarCollapsedControl"],[data-testid="stHeader"],
[data-testid="stToolbar"],[data-testid="stDecoration"],[data-testid="stStatusWidget"]{display:none!important}
[data-testid="stApp"],[data-testid="stAppViewContainer"],[data-testid="stMain"]{background:#0b0f17!important}
[data-testid="stMainBlockContainer"]{padding:0!important;max-width:100%!important}
.wall{font-family:Arial,Helvetica,sans-serif;font-size:1.25vw;color:#e6e9ef;background:#0b0f17;
 height:100vh;overflow:hidden;display:flex;flex-direction:column}
.wall *{box-sizing:border-box}
.wall .hd{display:flex;align-items:center;justify-content:space-between;padding:.6em 1.2em;background:#111827;
 border-bottom:.2em solid var(--brand)}
.wall .brand{font-size:1.25em;font-weight:bold} .wall .ttl{font-size:1.45em;font-weight:bold}
.wall .meta{font-size:.85em;text-align:right;line-height:1.4}
.wall .pill{display:inline-block;padding:0 .5em;border-radius:.6em;border:1px solid #fff8}
.wall .late{background:#d63d00;color:#fff;font-size:1.1em;font-weight:bold;padding:.4em 1.2em}
.wall .body{flex:1;min-height:0;display:flex;gap:.75em;padding:.75em}
.wall .left{flex:0 0 24.5%;background:#151b26;border-radius:.4em;padding:.6em}
.wall .right{flex:1;background:#151b26;border-radius:.4em;padding:.6em;overflow:hidden}
.wall h2{margin:.15em 0 .5em;font-size:1em;letter-spacing:.05em;color:#9aa4b2;font-weight:bold}
.wall h2.c{text-align:center}
.wall .tiles{display:grid;grid-template-columns:1fr 1fr;gap:.6em}
.wall .tile{border-radius:.4em;padding:.6em;text-align:center;font-size:.92em;height:6.2em;display:flex;
 flex-direction:column;justify-content:center}
.wall .tile b{display:block;font-size:2.8em;line-height:1}
.wall .tile.zero{opacity:.3}
.wall table{border-collapse:collapse;width:100%}
.wall th,.wall td{padding:.38em .5em;border-bottom:1px solid #263041;border-right:1px solid #263041}
.wall th{background:#1d2533;color:#9aa4b2;text-align:right;font-size:.85em;white-space:nowrap;line-height:1.2}
.wall th.l,.wall td.l{text-align:left}
.wall td.n{white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums;width:4.6em}
.wall td.g{font-size:.75em;color:#9aa4b2;white-space:nowrap;width:1%}
.wall td{line-height:1.25}
.wall td.new{background:#066fd8;color:#fff;font-weight:bold}
.wall .more{font-size:.85em;color:#6b7686;padding:.5em}
.wall .none{font-size:1.4em;color:#57ee9b;padding:1em .5em}
.wall .ft{display:flex;justify-content:space-between;padding:.45em 1.2em;background:#111827;color:#9aa4b2;
 font-size:.75em;border-top:1px solid #263041}
</style>"""


def e(text):
    return html.escape(str(text if text is not None else ""), quote=True)


def _tile(value, label, bg, fg, dim=False):
    return (f'<div class="tile{" zero" if dim else ""}" style="background:{bg};color:{fg}">'
            f"<b>{int(value)}</b>{e(label)}</div>")


def _bands():
    names = {s: SEV[s][0] for s in SEV}
    return " · ".join(f"{names[n]} {lo}" + (f"–{hi}" if hi != lo else "")
                      for lo, hi, n in sorted(config.DETECTION_SEVERITY_BANDS))


def page(data, labels, address="", now=None):
    """The whole wallboard as one HTML block. labels: {'Customer': ..., 'Group': ...} as
    set on Admin -> Columns and labels; address: the screen's own web address, shown small."""
    brand = config.BRAND_COLOR if COLOUR.fullmatch(config.BRAND_COLOR or "") else "#2563eb"
    icon = config.BRAND_ICON if config.BRAND_ICON and len(config.BRAND_ICON) <= 4 else ""
    now = now or dt.datetime.now(dt.timezone.utc)
    try:
        clock = now.astimezone(ZoneInfo(config.TZ)).strftime("%A %b %-d · %H:%M")
    except Exception:
        clock = now.strftime("%A %b %-d · %H:%M UTC")
    cases = data["kind"] == "cases"
    w = data["words"]
    if cases:
        title = "Open cases"
        who = {"sophos": w["handled_sophos"], "self": w["handled_self"]}.get(data["handled"])
        foot = (f"Showing open cases handled by {who}" if who else "Showing all open cases") + \
            " · Customers with XDR or MDR only"
        quiet = "with no open cases"
    else:
        days = config.DETECTIONS_DAYS
        title = "Detections, last " + (f"{days} days" if days > 1 else "24 hours")
        foot = "Severity from Sophos's 0–10 score: " + _bands() + (" · new API scores 0–1" if data["both"] else "")
        quiet = "with no detections in " + (f"{days} days" if days > 1 else "24 hours")
    what = "Cases" if cases else "Detections"

    tiles = "".join(_tile(data["totals"][s], lab, bg, fg, not data["totals"][s]) for s, (lab, bg, fg) in SEV.items())
    if cases:
        tiles += _tile(data["new"], "New", "#066fd8", "#fff")
        tiles += _tile(data["closed"], f"Closed ({config.CASES_CLOSED_DAYS} days)", "#57ee9b", "#000")
        tiles += _tile(data["total"], "Total open", "#2a3344", "#fff")
    else:
        tiles += _tile(data["total"], "Total" + (" (24 h)" if config.DETECTIONS_DAYS == 1 else ""), "#2a3344", "#fff")

    extra = ["New", f"Closed {config.CASES_CLOSED_DAYS} d"] if cases else ["Latest"]
    head = (f'<tr><th class="l">{e(labels.get("Customer", "Customer"))}</th>'
            f'<th class="l">{e(labels.get("Group", "Group"))}</th>'
            + "".join(f"<th>{e(SEV[s][0])}</th>" for s in SEV) + "".join(f"<th>{e(x)}</th>" for x in extra) + "</tr>")
    body = ""
    for ln in data["lines"]:
        tint = f' style="background:{TINT[ln["worst"]]}"' if ln["worst"] else ""
        row = (f'<td class="l"{tint}><b>{e(ln["customer"])}</b></td><td class="g l">{e(ln["group"])}</td>'
               + "".join(f'<td class="n"{tint}>{int(ln["counts"][s])}</td>' for s in SEV))
        if cases:
            row += (f'<td class="n{" new" if ln["new"] else ""}">{int(ln["new"])}</td>'
                    f'<td class="n">{int(ln["closed"])}</td>')
        else:
            row += f'<td class="n">{e(ln["latest"] or "–")}</td>'
        body += f"<tr>{row}</tr>"

    more = []
    if data["more_busy"]:
        more.append(f"and {data['more_busy']} more customer(s) not listed")
    if data["quiet"]:
        more.append(f"{data['quiet']} XDR/MDR customer(s) {quiet}")
    if data["lines"]:
        table = f"<table>{head}{body}</table>"
    else:
        table = f'<div class="none">Nothing {"open" if cases else "detected"} right now.</div>'
    behind = [f'{what.lower()}{" (old API)" if data["both"] else ""} last pulled {data["last_pulled"]}'] if data["overdue"] else []
    if data["new_overdue"]:
        behind.append(f'{what.lower()} (new API) last pulled {data["new_last_pulled"]}')
    late = (f'<div class="late">⚠ Not up to date: {e(", ".join(behind))}. '
            "Check Data status.</div>" if behind else "")
    addr = f'<br><span class="pill">{e(address)}</span>' if address else ""
    return (f'<div class="wall" style="--brand:{brand}">'
            f'<div class="hd"><div class="brand">{e(icon)} {e(config.BRAND_NAME)}</div><div class="ttl">{e(title)}</div>'
            f'<div class="meta">{e(what)} last pulled {e(data["last_pulled"])} · refreshes every '
            f"{config.WALL_REFRESH_SECONDS} s{addr}</div></div>{late}"
            f'<div class="body"><div class="left"><h2 class="c">SUMMARY</h2><div class="tiles">{tiles}</div></div>'
            f'<div class="right"><h2>BY CUSTOMER · worst severity first</h2>{table}'
            f'<div class="more">{e(" · ".join(more))}</div></div></div>'
            f'<div class="ft"><span>{e(foot)}</span><span>{e(clock)}</span></div></div>')


# ------------------------------------------------------------------ firewalls --
FW_TINT = {0: "#d63d0080", 1: "#d63d0080", 2: "#ec650059", 3: "#ff8f0033"}


def _clock(now):
    try:
        return now.astimezone(ZoneInfo(config.TZ)).strftime("%A %b %-d · %H:%M")
    except Exception:
        return now.strftime("%A %b %-d · %H:%M UTC")


def firewall_page(df, status, address="", now=None, rows=None):
    """The /wall-firewalls screen. df: fwrules.firewalls(); status: views.pull_status() entries for
    'firewalls' and 'firmware'. Firewalls needing attention are listed (most urgent first); the
    rest are counted. No serial numbers, IP addresses or locations: anyone on the viewer networks
    can see this screen."""
    brand = config.BRAND_COLOR if COLOUR.fullmatch(config.BRAND_COLOR or "") else "#2563eb"
    icon = config.BRAND_ICON if config.BRAND_ICON and len(config.BRAND_ICON) <= 4 else ""
    now = now or dt.datetime.now(dt.timezone.utc)
    rows = rows or config.WALL_ROWS
    fw, fm = status["firewalls"], status["firmware"]
    n = len(df)
    if n:
        term = df["_term_days"]
        c = {"down": int((df["_attention"] == 0).sum()), "fault": int((df["HA"] == "Fault").sum()),
             "update": int((df["Update to"] != "").sum()),
             "term": int((term.notna() & (term <= config.FW_TERM_WARN_DAYS) & (term >= 0)).sum()),
             "flex": int((df["_licence"] == "flex").sum()), "termfw": int((df["_licence"] == "term").sum())}
    else:
        c = dict.fromkeys(("down", "fault", "update", "term", "flex", "termfw"), 0)
    tiles = "".join([
        _tile(c["down"], "Disconnected", "#d63d00", "#fff", not c["down"]),
        _tile(c["fault"], "HA fault", "#d63d00", "#fff", not c["fault"]),
        _tile(c["update"], "Update available", "#ec6500", "#000", not c["update"]),
        _tile(c["term"], f"Term ends ≤ {config.FW_TERM_WARN_DAYS} days", "#ff8f00", "#000", not c["term"]),
        _tile(c["flex"], "Flex firewalls", "#2a3344", "#fff"),
        _tile(c["termfw"], "Term firewalls", "#2a3344", "#fff"),
        _tile(n - c["down"], "Connected", "#57ee9b", "#000"),
        _tile(n, "Total firewalls", "#2a3344", "#fff"),
    ])
    need = df[df["_attention"] < 4] if n else df
    cols = ["Customer", "Firewall", "Licence · Group", "Connection", "HA", "Firmware", "Update to", "Term ends"]
    head = "<tr>" + "".join(f'<th class="l">{e(c)}</th>' for c in cols) + "</tr>"
    body = ""
    for _, r in need.head(rows).iterrows():
        tint = f' style="background:{FW_TINT[int(r["_attention"])]}"'
        def v(k, blank=""):
            return blank if pd.isna(r[k]) or r[k] == "" else r[k]
        cells = [v("Customer"), v("Firewall"), f'{v("Licence")} · {v("Group")}', v("Connection"),
                 v("HA", "–"), v("Firmware"), v("Update to", "–"), v("Term ends", "–")]
        body += "<tr>" + "".join(f'<td class="l"{tint if i < 2 else ""}>{"<b>" if i == 0 else ""}{e(c)}'
                                 f'{"</b>" if i == 0 else ""}</td>' for i, c in enumerate(cells)) + "</tr>"
    more = []
    if len(need) > rows:
        more.append(f"and {len(need) - rows} more needing attention")
    if n - len(need):
        more.append(f"{n - len(need)} firewall(s) connected, up to date, with no term ending in "
                    f"{config.FW_TERM_NOTICE_DAYS} days")
    table = f"<table>{head}{body}</table>" if len(need) else \
        '<div class="none">Every firewall is connected and up to date.</div>'
    late = (f'<div class="late">⚠ Not up to date: firewalls last pulled {e(fw["last_ok_short"])}. '
            "Check Data status.</div>" if fw["overdue"] else "")
    addr = f'<br><span class="pill">{e(address)}</span>' if address else ""
    return (f'<div class="wall" style="--brand:{brand}">'
            f'<div class="hd"><div class="brand">{e(icon)} {e(config.BRAND_NAME)}</div><div class="ttl">Firewalls</div>'
            f'<div class="meta">Firewalls last pulled {e(fw["last_ok_short"])} · firmware checked '
            f'{e(fm["last_ok_short"])} · refreshes every {config.WALL_REFRESH_SECONDS} s{addr}</div></div>{late}'
            f'<div class="body"><div class="left"><h2 class="c">SUMMARY</h2><div class="tiles">{tiles}</div></div>'
            f'<div class="right"><h2>NEEDS ATTENTION · disconnected and HA faults first</h2>{table}'
            f'<div class="more">{e(" · ".join(more))}</div></div></div>'
            f'<div class="ft"><span>Customers on the Partner Console list · Group = firewall Managed flag '
            f'(Flex = Managed unless changed)</span><span>{e(_clock(now))}</span></div></div>')

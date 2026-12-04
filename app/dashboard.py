"""Web dashboard (Streamlit). Started by the web container; open it in a browser.

Who sees what is decided only by app/access.py. Nothing from Sophos or a user
is rendered as HTML, except on the wallboards, where app/wallboard.py escapes
every value first.
"""
import sys
import threading
from urllib.parse import urlsplit
import time
from pathlib import Path

import pandas as pd
import streamlit as st

# Streamlit puts only this file's folder on the import path; add the project folder.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import access, audit, config, db, display, pagehelp, views, wallboard  # noqa: E402

_icon = config.branding_file(config.BRAND_ICON)
st.set_page_config(page_title=config.BRAND_NAME, page_icon=str(_icon) if _icon else (config.BRAND_ICON or None),
                   layout="wide")
_logo = config.branding_file(config.BRAND_LOGO)
if _logo:
    st.logo(str(_logo))

IP = access.client_ip(st.context.headers)
SESSION = access.Session(st.session_state, IP)

RED = "background-color:rgba(220,70,70,0.18)"
AMBER = "background-color:rgba(230,160,30,0.20)"
SEV_STYLE = {"critical": RED + ";font-weight:600", "high": RED, "medium": AMBER}


_local = threading.local()


def con():
    """A database connection for this thread. Streamlit runs every page run and every
    auto-refresh in its own thread, and SQLite connections can't be shared between
    threads, so each thread opens its own (closed when the thread ends)."""
    c = getattr(_local, "con", None)
    if c is None:
        c = _local.con = db.connect()
    return c


# ------------------------------------------------------------------ helpers --
def page_help(text):
    with st.expander("ℹ️ About this page: what's included, and what isn't"):
        st.markdown(text)


def last_pulled(kinds):
    """'Cases last pulled 3:20 PM' under each title; amber warning when a pull is overdue."""
    status = views.pull_status(con())
    parts = [f"{k.capitalize()} last pulled {status[k]['last_ok_short']}" for k in kinds]
    late = [k for k in kinds if status[k]["overdue"]]
    if late:
        st.warning(" · ".join(parts) + f". Pull overdue for: {', '.join(late)}. See Data status.", icon="⏱️")
    else:
        st.caption(" · ".join(parts) + f" ({config.TZ})")


def footer():
    if config.BRAND_FOOTER:
        st.divider()
        st.caption(config.BRAND_FOOTER)


def still_allowed():
    """Inside an auto-refresh: stop showing data if the session has timed out."""
    if not SESSION.can_view(touch=False):
        st.rerun(scope="app")


def sev_style(col):
    return [SEV_STYLE.get(v, "") for v in col]


def table(df, name, hide=(), page=None):
    """Shows a table and its CSV download. With page ('cases' or 'detections') the columns,
    their order and names follow Admin -> Columns and labels; the CSV matches the screen."""
    shown = df[[c for c in df.columns if not c.startswith("_") and c not in hide]]
    sev = "Severity"
    if page:
        cols = display.columns(con(), page)
        sev = next((c["label"] for c in cols if c["key"] == "Severity" and c["show"]), None)
        shown = display.apply(shown, cols)
    styled = shown.style.apply(sev_style, subset=[sev]) if sev in shown.columns else shown
    st.dataframe(styled, use_container_width=True, hide_index=True)
    st.download_button("Download CSV", views.safe_csv(shown), file_name=f"{name}.csv", mime="text/csv",
                       key=f"dl-{name}")


def _label(page, key):
    """A column's name as an administrator set it (used for the matching filter too)."""
    return next((c["label"] for c in display.columns(con(), page) if c["key"] == key), key)


def has_groups():
    return views.has_customer_groups(con())


def customer_group_filter(df, key, page):
    """A 'Customer group' filter (groups from the Partner Console), only when there are groups."""
    names = sorted(g for g in df["Customer group"].unique() if g)
    if not names:
        return []
    return st.multiselect(_label(page, "Customer group"), names, key=key,
                          help="Groups of related customers, as set in the Partner Console")


def refresh_every():
    return f"{config.PAGE_REFRESH_MINUTES}m" if config.PAGE_REFRESH_MINUTES else None


# -------------------------------------------------------------------- pages --
def page_cases():
    st.title("Open cases: what needs attention now")
    page_help(pagehelp.cases(display.words(con())))
    df_all = views.cases(con())
    cgroups = customer_group_filter(df_all, "case_cgroup", "cases")
    c1, c2, c3, c4 = st.columns(4)
    customers = c1.multiselect(_label("cases", "Customer"), sorted(df_all["Customer"].unique()), key="case_cust")
    w = display.words(con())
    # Filters hold codes, shown with the current words, so a change of words never strands a filter
    groups = c2.multiselect(_label("cases", "Group"), ["managed", "monitor"], format_func=w.get, key="case_group")
    sevs = c3.multiselect(_label("cases", "Severity"), config.SEVERITIES, key="case_sev")
    show_closed = c4.checkbox(f"Show closed in the last {config.CASES_CLOSED_DAYS} days", key="case_closed")
    handled_default = {"sophos": ["handled_sophos"], "self": ["handled_self"], "all": []}[w["cases_default_handled"]]
    handled = st.multiselect(_label("cases", "Handled by"), ["handled_sophos", "handled_self"], format_func=w.get,
                             default=handled_default, key="case_handled",
                             help="Who works the case. Clear it to see every case.")

    @st.fragment(run_every=refresh_every())
    def body():
        still_allowed()
        last_pulled(["cases"])
        df = views.cases(con())
        now_w = display.words(con())
        if handled:
            df = df[df["Handled by"].isin([now_w[c] for c in handled])]
        open_df = df[df["Open"]]
        m = st.columns(4)
        m[0].metric("Open cases", len(open_df))
        m[1].metric("Critical", int((open_df["Severity"] == "critical").sum()))
        m[2].metric("High", int((open_df["Severity"] == "high").sum()))
        m[3].metric(f"Closed, last {config.CASES_CLOSED_DAYS} days", int((~df["Open"]).sum()))
        if not show_closed:
            df = df[df["Open"]]
        if cgroups:
            df = df[df["Customer group"].isin(cgroups)]
        if customers:
            df = df[df["Customer"].isin(customers)]
        if groups:
            df = df[df["Group"].isin([now_w[c] for c in groups])]
        if sevs:
            df = df[df["Severity"].isin(sevs)]
        if df.empty:
            st.info("No cases match. That's good news, unless a pull is overdue (see the line above) "
                    "or filters are hiding them.")
        else:
            table(df, "cases", hide=("Open",) + (() if has_groups() else ("Customer group",)), page="cases")
        off = views.left_off(con())
        with st.expander("What was left off"):
            st.write(f"- {off['hidden']} customer(s) hidden by an administrator\n"
                     f"- {off['inactive']} customer(s) not active in your partner account\n"
                     f"- {off['no_xdr']} customer(s) without XDR or MDR (Sophos has no cases for them)\n"
                     f"- Customers Sophos refused: see Data status")
    body()
    footer()


def page_detections():
    st.title("Detections: the last " + (f"{config.DETECTIONS_DAYS} days" if config.DETECTIONS_DAYS > 1 else "24 hours"))
    page_help(pagehelp.detections(display.words(con())))
    df_all = views.detections(con())
    cgroups = customer_group_filter(df_all, "det_cgroup", "detections")
    c1, c2, c3 = st.columns(3)
    customers = c1.multiselect(_label("detections", "Customer"), sorted(df_all["Customer"].unique()), key="det_cust")
    w = display.words(con())
    groups = c2.multiselect(_label("detections", "Group"), ["managed", "monitor"], format_func=w.get, key="det_group")
    sevs = c3.multiselect(_label("detections", "Severity"), config.SEVERITIES, default=config.DETECTIONS_DEFAULT_SEVERITIES, key="det_sev")

    @st.fragment(run_every=refresh_every())
    def body():
        still_allowed()
        last_pulled(["detections"])
        df = views.detections(con())
        m = st.columns(4)
        for i, s in enumerate(["critical", "high", "medium", "low"]):
            m[i].metric(s.capitalize(), int((df["Severity"] == s).sum()))
        total = len(df)
        if cgroups:
            df = df[df["Customer group"].isin(cgroups)]
        if customers:
            df = df[df["Customer"].isin(customers)]
        if groups:
            now_w = display.words(con())
            df = df[df["Group"].isin([now_w[c] for c in groups])]
        if sevs:
            df = df[df["Severity"].isin(sevs)]
        if df.empty:
            st.info("No detections match. Tick more severities above to see lower ones.")
        else:
            table(df, "detections", hide=() if has_groups() else ("Customer group",), page="detections")
        off = views.left_off(con())
        with st.expander("What was left off"):
            st.write(f"- {total - len(df)} detection(s) hidden by the filters above\n"
                     f"- {off['hidden']} customer(s) hidden by an administrator\n"
                     f"- {off['inactive']} customer(s) not active in your partner account\n"
                     f"- {off['no_xdr']} customer(s) without XDR or MDR (Sophos has no detections for them)\n"
                     "- User names, command lines and locations (kept on the server, not shown)")
    body()
    footer()


def page_status():
    st.title("Data status: is the dashboard up to date?")
    page_help(pagehelp.status())
    admin = SESSION.is_admin()

    @st.fragment(run_every=refresh_every() if not admin else None)
    def body():
        still_allowed()
        status = views.pull_status(con())
        rows = [{"Data": k.capitalize(), "Last successful pull": s["last_ok"],
                 "State": "Running now" if s["running"] else ("Asked for" if s["requested"] else
                                                              ("Overdue" if s["overdue"] else "OK")),
                 "Next scheduled": s["next"], "Last result": s["last_message"]}
                for k, s in status.items()]
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
        st.caption(f"Customer list comes from: {views.tenant_source(con())}"
                   + (" (TENANT_SOURCE=console)" if config.TENANT_SOURCE == "console" else ""))
        t = status["tenants"]
        if t["last_failed"]:
            st.warning("The last customer-list pull failed, so the list from "
                       f"{t['last_ok']} is still in use. Reason: {t['last_message']}", icon="⚠️")
        sk = views.skipped_tenants(con())
        st.subheader(f"Customers skipped at the last pull ({len(sk)})")
        if sk.empty:
            st.caption("None. Every shown customer answered.")
        else:
            table(sk, "skipped")
    body()

    if admin:
        st.subheader("Pull now")
        st.caption("Asks the collector to pull straight away (it starts within about 10 seconds). "
                   "A pull that is already running isn't started twice.")
        cols = st.columns(4)
        for i, kind in enumerate(["tenants", "cases", "detections", "all"]):
            label = "Pull everything" if kind == "all" else f"Pull {kind}"
            if cols[i].button(label, key=f"pull-{kind}", use_container_width=True):
                acc = SESSION.account()        # re-check on the server at the moment of the click
                if not acc or "admin" not in acc["roles"]:
                    st.error("Administrators only.")
                    st.stop()
                db.request_pull(con(), kind, acc["username"])
                audit.record("pull requested", acc, IP, kind=kind)
                st.success(f"Asked for: {label.lower()}. Refresh this page in a minute to see it finish.")
    footer()


def page_tenants():
    acc = SESSION.account()
    if not acc or "admin" not in acc["roles"]:
        st.error("Administrators only.")
        st.stop()
    st.title("Admin: customers shown and managed status")
    page_help(pagehelp.tenants(display.words(con())))
    df = views.tenant_table(con())
    if df.empty:
        st.info("No customers yet. The tenant list is pulled when the collector first starts; "
                "or press Pull tenants on the Data status page.")
        return
    q = st.text_input("Find a customer", key="tenant_find")
    view = df[df["Customer"].str.contains(q, case=False, regex=False)] if q else df
    edited = st.data_editor(
        view[["tenant_id", "Customer", "Billing", "Status", "Automatic", "Override", "Show", "Changed by", "Changed"]],
        hide_index=True, use_container_width=True, key=f"tenant_editor-{q}",
        disabled=["tenant_id", "Customer", "Billing", "Status", "Automatic", "Changed by", "Changed"],
        column_config={
            "tenant_id": None,
            "Override": st.column_config.SelectboxColumn(options=["auto", "managed", "monitor"], required=True,
                                                         help="auto follows the rule; managed or monitor fixes it"),
            "Show": st.column_config.CheckboxColumn(help="Untick to hide this customer everywhere"),
        })
    if st.button("Save changes", type="primary"):
        acc = SESSION.account()            # re-check on the server at the moment of saving
        if not acc or "admin" not in acc["roles"]:
            st.error("Administrators only.")
            st.stop()
        before = view.set_index("tenant_id")
        changed = 0
        for _, row in edited.iterrows():
            b = before.loc[row["tenant_id"]]
            if bool(row["Show"]) != bool(b["Show"]) or row["Override"] != b["Override"]:
                db.save_tenant_setting(con(), row["tenant_id"], not row["Show"], row["Override"], acc["username"])
                audit.record("tenant setting changed", acc, IP, tenant_id=row["tenant_id"],
                             tenant=row["Customer"], show=bool(row["Show"]), override=row["Override"],
                             was_show=bool(b["Show"]), was_override=b["Override"])
                changed += 1
        st.success(f"Saved {changed} change(s)." if changed else "Nothing had changed.")
        if changed:
            time.sleep(0.5)
            st.rerun()


def page_display():
    acc = SESSION.account()
    if not acc or "admin" not in acc["roles"]:
        st.error("Administrators only.")
        st.stop()
    st.title("Admin: columns and labels")
    page_help(pagehelp.display())
    c = con()
    w = display.words(c)

    st.subheader("Words")
    with st.form("display-words"):
        a, b = st.columns(2)
        new_w = {
            "managed": a.text_input("Group: managed customers", w["managed"], max_chars=display.MAX_LABEL, key="w_managed"),
            "monitor": b.text_input("Group: everyone else", w["monitor"], max_chars=display.MAX_LABEL, key="w_monitor"),
            "handled_sophos": a.text_input("Handled by: Sophos MDR team", w["handled_sophos"],
                                           max_chars=display.MAX_LABEL, key="w_handled_sophos"),
            "handled_self": b.text_input("Handled by: your own team", w["handled_self"], max_chars=display.MAX_LABEL, key="w_handled_self"),
        }
        choices = {"sophos": "Only cases handled by Sophos MDR", "self": "Only cases your own team handles",
                   "all": "All cases"}
        new_w["cases_default_handled"] = st.radio(
            "The Open cases page starts with", list(choices), format_func=choices.get, horizontal=True,
            index=list(choices).index(w["cases_default_handled"]), key="w_cases_default")
        if st.form_submit_button("Save words", type="primary"):
            _save_display(lambda acc: _save_words(c, w, new_w, acc))

    for page, title in (("cases", "Open cases page"), ("detections", "Detections page")):
        st.subheader(f"Columns on the {title}")
        st.caption("Untick a column to hide it, rename it, or change the order numbers. "
                   "Download CSV gives the same columns, in the same order, with the same names.")
        cols = display.columns(c, page)
        frame = pd.DataFrame([{"Column": x["key"], "Show": x["show"], "Name shown": x["label"], "Order": i + 1}
                              for i, x in enumerate(cols)])
        edited = st.data_editor(
            frame, hide_index=True, use_container_width=True, key=f"display-{page}", disabled=["Column"],
            column_config={"Name shown": st.column_config.TextColumn(max_chars=display.MAX_LABEL, required=True),
                           "Order": st.column_config.NumberColumn(min_value=1, max_value=99, step=1, required=True)})
        a, b = st.columns(2)
        if a.button("Save columns", key=f"save-{page}", type="primary"):
            rows = [{"key": r["Column"], "show": bool(r["Show"]), "label": r["Name shown"], "order": r["Order"]}
                    for _, r in edited.sort_values(["Order"], kind="stable").iterrows()]
            _save_display(lambda acc: _save_columns(c, page, cols, rows, acc))
        if b.button("Back to the standard columns", key=f"reset-{page}"):
            rows = [{"key": k, "show": True, "label": k} for k in display.COLUMNS[page]]
            _save_display(lambda acc: _save_columns(c, page, cols, rows, acc))


def _save_display(do):
    acc = SESSION.account()            # re-check on the server at the moment of saving
    if not acc or "admin" not in acc["roles"]:
        st.error("Administrators only.")
        st.stop()
    problems = do(acc)
    if problems:
        for p in problems:
            st.error(p)
        return
    for k in [k for k in st.session_state if str(k).startswith(("display-", "w_"))]:
        del st.session_state[k]        # show what was saved, not the old edits
    st.success("Saved. Every page uses it from now on.")
    time.sleep(0.5)
    st.rerun()


def _save_words(c, old, new, acc):
    problems = display.check_words(new)
    if problems:
        return problems
    saved = display.save_words(c, new, acc["username"])
    changes = {k: f"{old[k]} -> {saved[k]}" for k in saved if saved[k] != old.get(k)}
    if changes:
        audit.record("display words changed", acc, IP, **changes)
    return []


def _save_columns(c, page, old, rows, acc):
    problems = display.check_columns(rows)
    if problems:
        return problems
    saved = display.save_columns(c, page, rows, acc["username"])
    describe = lambda cols: ", ".join(f'{x["key"]}="{x["label"]}"' + ("" if x["show"] else " (hidden)")  # noqa: E731
                                      for x in cols)
    if describe(saved) != describe(old):
        audit.record("display columns changed", acc, IP, page=page, was=describe(old), now=describe(saved))
    return []


def page_setup():
    acc = SESSION.account()
    if not acc or "admin" not in acc["roles"]:
        st.error("Administrators only.")
        st.stop()
    st.title("Admin: setup check and audit log")
    problems = config.check(need_secret=False)
    st.subheader("Settings")
    if problems:
        for p in problems:
            st.error(p)
    else:
        st.success("All settings are valid.")
    days, msg = views.credential_age(config.SOPHOS_CREDENTIAL_CREATED)
    if days is None or days < config.CREDENTIAL_WARN_DAYS:
        st.warning(f"Sophos API key: {msg} Make a new read-only key and run  bash setup.sh.")
    else:
        st.write(f"Sophos API key: {msg}")
    st.write(f"People can view without signing in from: "
             f"{', '.join(str(n) for n in config.VIEWER_NETWORKS) or 'nowhere (sign-in required everywhere)'}")
    st.subheader("Audit log (newest first)")
    ok, message = audit.verify()
    (st.success if ok else st.error)(f"Integrity check: {message}")
    rows = [{"Time": views.local(e.get("time")), "Event": e.get("event"), "By": e.get("actor") or "",
             "From": e.get("ip") or "", "Details": ", ".join(f"{k}={v}" for k, v in (e.get("details") or {}).items())}
            for e in audit.read(300)]
    if rows:
        table(pd.DataFrame(rows), "audit")


def page_sign_in():
    acc = SESSION.account()
    if acc:
        st.title("Signed in")
        st.text(f"Signed in as {acc['username']} ({', '.join(acc['roles'])}).")
        st.write(f"You'll be signed out after {config.SESSION_IDLE_MINUTES} minutes without a click.")
        st.write("Choose a page in the menu on the left.")
        if st.button("Sign out"):
            SESSION.sign_out()
            st.rerun()
        return
    st.title(config.BRAND_NAME)
    if config.BRAND_TAGLINE:
        st.write(config.BRAND_TAGLINE)
    if st.session_state.pop("timed_out", False):
        st.info("You were signed out after a period of inactivity. Please sign in again.")
    with st.form("signin"):
        u = st.text_input("User name")
        p = st.text_input("Password", type="password")
        c = st.text_input("Code from your authenticator app (or a recovery code)", max_chars=20)
        ok = st.form_submit_button("Sign in")
    if ok:
        time.sleep(1)  # slows down guessing
        signed_in, message = SESSION.try_sign_in(u, p, c)
        if signed_in:
            st.rerun()
        else:
            st.error(message)
    if not SESSION.has_any_users():
        st.info("No users have been set up yet. On the server, run:  bash add-user.sh yourname")
    if access.single_client(IP):
        st.caption(f"This computer's address, as the dashboard sees it: {IP}. A wallboard screen at this address can "
                   "show the pages without signing in once an administrator adds it to the viewer networks "
                   "(bash setup.sh, question 7).")
    else:
        st.caption(f"This computer reaches the dashboard through a shared address ({IP}). Never add it to the "
                   "viewer networks: everyone arriving the same way would see every customer without signing in.")
    footer()


def _wall_address(page):
    """The screen's own address without any query, shown small so whoever sets up a TV can copy it."""
    try:
        u = urlsplit(st.context.url or "")
        return f"{u.scheme}://{u.netloc}/{page}" if u.netloc else f"/{page}"
    except (ValueError, AttributeError):
        return f"/{page}"


@st.cache_data(ttl=config.WALL_REFRESH_SECONDS, show_spinner=False, max_entries=4)
def wall_data(kind):
    """The same for every screen, so worked out once per refresh however many screens are open."""
    return views.wall(con(), kind)


def wall(kind):
    """A wallboard: dark, large print, no menus, refreshes itself (no clicks needed)."""
    st.html(wallboard.CSS)
    page = f"wall-{kind}"

    @st.fragment(run_every=f"{config.WALL_REFRESH_SECONDS}s")
    def body():
        still_allowed()
        labels = {k: _label(kind, k) for k in ("Customer", "Group")}
        st.html(wallboard.page(wall_data(kind), labels, _wall_address(page)))
    body()


def page_wall_cases():
    wall("cases")


def page_wall_detections():
    wall("detections")


# --------------------------------------------------------------- navigation --
def main():
    if config.BRAND_ORG:
        st.sidebar.markdown(f"**{config.BRAND_ORG}**")
    st.sidebar.caption("Light or dark: use the ⋮ menu at the top right.")
    viewer = SESSION.can_view()
    admin = SESSION.is_admin()
    pages = {}
    if viewer:
        pages["Dashboard"] = [st.Page(page_cases, title="Open cases", icon="🗂️", url_path="cases", default=True),
                              st.Page(page_detections, title="Detections", icon="🚨", url_path="detections"),
                              st.Page(page_status, title="Data status", icon="⏱️", url_path="status")]
        pages["Wallboard (TV screens)"] = [
            st.Page(page_wall_cases, title="Cases wall", icon="📺", url_path="wall-cases"),
            st.Page(page_wall_detections, title="Detections wall", icon="📺", url_path="wall-detections")]
    if admin:
        pages["Admin"] = [st.Page(page_tenants, title="Customers", icon="🏢", url_path="admin-customers"),
                          st.Page(page_display, title="Columns and labels", icon="🧱", url_path="admin-display"),
                          st.Page(page_setup, title="Setup and audit", icon="🔒", url_path="admin-setup")]
    pages["Account"] = [st.Page(page_sign_in, title="Sign out" if SESSION.account(touch=False) else "Sign in",
                                icon="🔑", url_path="sign-in", default=not viewer)]
    on_wall = urlsplit(st.context.url or "").path.rstrip("/").rsplit("/", 1)[-1].startswith("wall-")
    st.navigation(pages, position="hidden" if on_wall else "sidebar").run()


if __name__ == "__main__":     # Streamlit runs this file as __main__
    main()

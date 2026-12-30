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

from app import access, audit, config, db, display, fwrules, pagehelp, settings, users, views, wallboard  # noqa: E402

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
    parts = [f"{views.kind_name(k)} last pulled {status[k]['last_ok_short']}" for k in kinds if k in status]
    late = [views.kind_name(k) for k in kinds if k in status and status[k]["overdue"]]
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


def need(*roles):
    """Stops the page unless the signed-in account has one of these roles (checked on the server,
    fresh from the users file, at the moment of the click). Returns the account."""
    acc = SESSION.account()
    if not acc or not any(r in acc["roles"] for r in roles):
        st.error("Administrators only: this needs the "
                 + " or ".join(users.ROLE_NAMES[r] for r in roles) + " role.")
        st.stop()
    return acc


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
    styled = shown.style.format(views.number, subset=[c for c in shown.columns if shown[c].dtype.kind == "f"])
    if sev in shown.columns:
        styled = styled.apply(sev_style, subset=[sev])
    st.dataframe(styled, width="stretch", hide_index=True)
    st.download_button("Download CSV", views.safe_csv(shown), file_name=f"{name}.csv", mime="text/csv",
                       key=f"dl-{name}")


def _label(page, key):
    """A column's name as an administrator set it (used for the matching filter too)."""
    return next((c["label"] for c in display.columns(con(), page) if c["key"] == key), key)


def source_filter(place, page, key):
    """Which Sophos API the rows came from. Only when the new API is read as well."""
    if not config.FUSION_ENABLED:
        return []
    return place.multiselect(_label(page, "Source"), [views.OLD_API, views.NEW_API], key=key,
                             help="Both of Sophos's APIs are read. The same thing can appear once from each.")


def hidden_columns():
    return (() if has_groups() else ("Customer group",)) + (() if config.FUSION_ENABLED else ("Source",))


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
    h1, h2 = st.columns([3, 1]) if config.FUSION_ENABLED else (st, None)
    sources = source_filter(h2, "cases", "case_source")
    handled = h1.multiselect(_label("cases", "Handled by"), ["handled_sophos", "handled_self"], format_func=w.get,
                             default=handled_default, key="case_handled",
                             help="Who works the case. Clear it to see every case. Cases that don't say are always shown.")

    @st.fragment(run_every=refresh_every())
    def body():
        still_allowed()
        last_pulled(["cases", "fusion_cases"])
        df = views.cases(con())
        now_w = display.words(con())
        df = views.handled_by(df, handled)
        open_df = df[df["Open"]]
        m = st.columns(4)
        m[0].metric("Open cases", len(open_df))
        m[1].metric("Critical", int((open_df["Severity"] == "critical").sum()))
        m[2].metric("High", int((open_df["Severity"] == "high").sum()))
        m[3].metric(f"Closed, last {config.CASES_CLOSED_DAYS} days", int((~df["Open"]).sum()))
        if sources:
            df = df[df["Source"].isin(sources)]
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
            table(df, "cases", hide=("Open",) + hidden_columns(), page="cases")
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
    c1, c2, c3, *c4 = st.columns(4 if config.FUSION_ENABLED else 3)
    sources = source_filter(c4[0] if c4 else None, "detections", "det_source")
    customers = c1.multiselect(_label("detections", "Customer"), sorted(df_all["Customer"].unique()), key="det_cust")
    w = display.words(con())
    groups = c2.multiselect(_label("detections", "Group"), ["managed", "monitor"], format_func=w.get, key="det_group")
    sevs = c3.multiselect(_label("detections", "Severity"), config.SEVERITIES, default=config.DETECTIONS_DEFAULT_SEVERITIES, key="det_sev")

    @st.fragment(run_every=refresh_every())
    def body():
        still_allowed()
        last_pulled(["detections", "fusion_detections"])
        df = views.detections(con())
        m = st.columns(4)
        for i, s in enumerate(["critical", "high", "medium", "low"]):
            m[i].metric(s.capitalize(), int((df["Severity"] == s).sum()))
        total = len(df)
        if sources:
            df = df[df["Source"].isin(sources)]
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
            table(df, "detections", hide=hidden_columns(), page="detections")
        off = views.left_off(con())
        with st.expander("What was left off"):
            st.write(f"- {total - len(df)} detection(s) hidden by the filters above\n"
                     f"- {off['hidden']} customer(s) hidden by an administrator\n"
                     f"- {off['inactive']} customer(s) not active in your partner account\n"
                     f"- {off['no_xdr']} customer(s) without XDR or MDR (Sophos has no detections for them)\n"
                     "- User names, command lines and locations (kept on the server, not shown)")
    body()
    footer()


# See-through tints (like RED/AMBER above) so the theme's own text colour stays readable
# in both light and dark themes. Solid light colours made white dark-theme text hard to read.
FW_TINT = {0: RED, 1: RED, 2: AMBER, 3: "background-color:rgba(230,200,40,0.12)"}


def page_firewalls():
    st.title("Firewalls: which need attention today?")
    page_help(pagehelp.firewalls())
    df_all = fwrules.firewalls(con())
    w = display.words(con())
    has_cg = bool((df_all["Customer group"] != "").any()) if not df_all.empty else False
    cols = st.columns(5 if has_cg else 4)
    customers = cols[0].multiselect("Customer", sorted(df_all["Customer"].unique()), key="fw_cust")
    groups = cols[1].multiselect("Group", ["managed", "monitor"], format_func=w.get, key="fw_group")
    licences = cols[2].multiselect("Licence", list(fwrules.LICENCE_NAMES), format_func=fwrules.LICENCE_NAMES.get,
                                   key="fw_licence")
    cgroups = cols[3].multiselect("Customer group", sorted(set(df_all["Customer group"]) - {""}),
                                  key="fw_cgroup") if has_cg else []
    attention_only = cols[-1].checkbox("Needs attention only", key="fw_attention",
                                       help="Disconnected, HA fault, update available or term ending")

    @st.fragment(run_every=refresh_every())
    def body():
        still_allowed()
        last_pulled(["firewalls", "firmware", "fw_licences"])
        df = fwrules.firewalls(con())
        if df.empty:
            st.info("No firewalls yet. The firewall collector reads them a few minutes after it starts; "
                    "Data status shows when it last ran. Customers must be on the Partner Console list.")
            return
        m = st.columns(5)
        for i, (label, value) in enumerate(fwrules.tiles(df).items()):
            m[i].metric(label, value)
        if customers:
            df = df[df["Customer"].isin(customers)]
        if groups:
            df = df[df["_managed"].isin([g == "managed" for g in groups])]
        if licences:
            df = df[df["_licence"].isin(licences)]
        if cgroups:
            df = df[df["Customer group"].isin(cgroups)]
        if attention_only:
            df = df[df["_attention"] < 4]
        if df.empty:
            st.info("No firewalls match these filters.")
        else:
            df = df.reset_index(drop=True)
            # Serial numbers only for people signed in, not for a screen on the viewer networks
            signed_in = SESSION.account(touch=False) is not None
            shown = df[[c for c in fwrules.COLUMNS if (has_cg or c != "Customer group")
                        and (signed_in or c != "Serial")]]
            levels = df["_attention"].tolist()
            styled = shown.style.apply(lambda row: [FW_TINT.get(levels[row.name], "")] * len(row), axis=1)
            st.dataframe(styled, width="stretch", hide_index=True)
            st.download_button("Download CSV", views.safe_csv(shown), file_name="firewalls.csv", mime="text/csv",
                               key="dl-firewalls")
            st.caption(f"Red: disconnected or HA fault · Amber: update available, or term ends within "
                       f"{config.FW_TERM_WARN_DAYS} days or has ended · Light yellow: term ends within "
                       f"{config.FW_TERM_NOTICE_DAYS} days")
        off = fwrules.left_off(con())
        with st.expander(f"What was left off ({sum(off.values())})"):
            st.write(f"- {off['hidden']} firewall(s) of customers hidden by a super admin (Admin: Customers)\n"
                     f"- {off['not_listed']} firewall(s) whose customer isn't on the Partner Console list\n"
                     f"- {off['inactive']} firewall(s) of customers no longer active\n"
                     f"- {off['refused']} firewall(s) of customers that refuse partner access\n"
                     f"- {off['not_read']} firewall(s) in the licence list but not read from the customer yet "
                     "(see Data status for customers that were skipped)")
    body()
    footer()


def page_admin_firewalls():
    acc = need("firewall_manager")
    st.title("Admin: which customers' firewalls do we manage?")
    page_help(pagehelp.admin_firewalls())
    df = fwrules.admin_table(con())
    if df.empty:
        st.info("No customers with firewalls yet. The firewall collector fills this in once it has run.")
        return
    q = st.text_input("Find a customer", key="fw_admin_find")
    view = (df[df["Customer"].str.contains(q, case=False, regex=False)] if q else df).reset_index(drop=True)
    edited = st.data_editor(
        view, hide_index=True, width="stretch", key=f"fw_admin-{q}",
        disabled=["tenant_id", "Customer", "Firewall licences", "Rule says", "Shown as", "Changed by", "Changed"],
        column_config={
            "tenant_id": None,
            "Override": st.column_config.SelectboxColumn(
                options=["auto", "managed", "monitor"], required=True,
                help="auto follows the rule (Managed when any firewall is Flex); managed or monitor fixes it"),
        })
    if st.button("Save changes", type="primary", key="fw_admin_save"):
        acc = need("firewall_manager")      # re-check on the server at the moment of saving
        before = view.set_index("tenant_id")
        shown = fwrules.customers(con())       # fresh: names and visibility come from the database, not the browser
        todo = []
        for _, row in edited.iterrows():
            tid = row["tenant_id"]
            if tid not in before.index or tid not in shown or row["Override"] not in ("auto", "managed", "monitor"):
                st.error("One of these customers can't be changed (hidden meanwhile?). Nothing was saved.")
                st.stop()
            was = shown[tid]["fw_override"]
            if row["Override"] != before.loc[tid, "Override"]:
                todo.append((tid, row["Override"], was))
        saved = []
        try:
            for tid, new, was in todo:
                db.save_fw_override(con(), tid, new, acc["username"])
                name = fwrules.rules.tenant_name(shown[tid])
                audit.record("firewall flag changed", acc, IP, tenant_id=tid, tenant=name, override=new,
                             was_override=was)
                saved.append(name)
        except Exception as e:
            st.error(f"Saving stopped ({type(e).__name__}). Saved so far: {', '.join(saved) or 'none'}.")
            st.stop()
        st.success(f"Saved {len(todo)} change(s)." if todo else "Nothing had changed.")
        if todo:
            time.sleep(0.5)
            st.rerun()


def page_status():
    st.title("Data status: is the dashboard up to date?")
    page_help(pagehelp.status())
    admin = SESSION.has("data_operator")

    @st.fragment(run_every=refresh_every() if not admin else None)
    def body():
        still_allowed()
        status = views.pull_status(con())
        rows = [{"Data": views.kind_name(k), "Last successful pull": s["last_ok"],
                 "State": "Running now" if s["running"] else ("Asked for" if s["requested"] else
                                                              ("Overdue" if s["overdue"] else "OK")),
                 "Next scheduled": s["next"], "Last result": s["last_message"]}
                for k, s in status.items()]
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
        st.caption(f"Customer list comes from: {views.tenant_source(con())}"
                   + (" (TENANT_SOURCE=console)" if config.TENANT_SOURCE == "console" else ""))
        t = status["tenants"]
        if t["last_failed"]:
            st.warning("The last customer-list pull failed, so the list from "
                       f"{t['last_ok']} is still in use. Reason: {t['last_message']}", icon="⚠️")
        for k in db.FUSION_KINDS:
            if k in status and status[k]["last_failed"]:
                st.warning(f"The last {views.kind_name(k)} pull failed. Data from the old API isn't "
                           f"affected. Reason: {status[k]['last_message']}", icon="⚠️")
        if config.FUSION_ENABLED:
            fu = views.fusion_tenants(con())
            st.subheader(f"Customers with data in the new API ({len(fu)})")
            st.caption("These also appear on the Open cases, Detections and wallboard pages, marked New API. Being listed doesn't "
                       "prove Sophos has upgraded a customer, only that the new API has returned something for it.")
            if fu.empty:
                st.caption("None yet. After an update, the first look at every customer takes a few minutes.")
            else:
                table(fu, "fusion")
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
            if cols[i].button(label, key=f"pull-{kind}", width="stretch"):
                acc = need("data_operator")    # re-check on the server at the moment of the click
                db.request_pull(con(), kind, acc["username"])
                audit.record("pull requested", acc, IP, kind=kind)
                st.success(f"Asked for: {label.lower()}. Refresh this page in a minute to see it finish.")
        if config.FUSION_ENABLED:
            st.caption("New API (asks every customer, so it takes a few minutes):")
            if st.button("Pull new API now", key="pull-fusion"):
                acc = need("data_operator")    # re-check on the server at the moment of the click
                db.request_pull(con(), "fusion", acc["username"])
                audit.record("pull requested", acc, IP, kind="fusion")
                st.success("Asked for: cases and detections from the new API. Refresh this page in a few minutes.")
        if config.FIREWALLS_ENABLED:
            st.caption("Firewalls (the firewall collector):")
            cols = st.columns(4)
            for i, (kind, label) in enumerate([("fw_licences", "Pull firewall licences"),
                                               ("firewalls", "Pull firewalls"),
                                               ("firmware", "Check firmware now"),
                                               ("fw_all", "Pull all firewall data")]):
                if cols[i].button(label, key=f"pull-{kind}", width="stretch"):
                    acc = need("data_operator")    # re-check on the server at the moment of the click
                    db.request_pull(con(), kind, acc["username"])
                    audit.record("pull requested", acc, IP, kind=kind)
                    st.success(f"Asked for: {label.lower()}. Refresh this page in a minute to see it finish.")
    footer()


def page_tenants():
    acc = need("customer_manager", "super_admin")
    can_override, can_hide = "customer_manager" in acc["roles"], "super_admin" in acc["roles"]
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
        hide_index=True, width="stretch", key=f"tenant_editor-{q}",
        disabled=["tenant_id", "Customer", "Billing", "Status", "Automatic", "Changed by", "Changed"]
        + ([] if can_override else ["Override"]) + ([] if can_hide else ["Show"]),
        column_config={
            "tenant_id": None,
            "Override": st.column_config.SelectboxColumn(options=["auto", "managed", "monitor"], required=True,
                                                         help="auto follows the rule; managed or monitor fixes it"),
            "Show": st.column_config.CheckboxColumn(help="Untick to hide this customer everywhere (super admin only)"),
        })
    if not can_hide:
        st.caption("Only a super admin can hide or show customers.")
    if not can_override:
        st.caption("Only a customer manager can change the Managed override.")
    if st.button("Save changes", type="primary"):
        acc = need("customer_manager", "super_admin")     # re-check on the server at the moment of saving
        can_override, can_hide = "customer_manager" in acc["roles"], "super_admin" in acc["roles"]
        before = view.set_index("tenant_id")
        todo = []
        for _, row in edited.iterrows():
            b = before.loc[row["tenant_id"]]
            show_changed = bool(row["Show"]) != bool(b["Show"])
            override_changed = row["Override"] != b["Override"]
            if (show_changed and not can_hide) or (override_changed and not can_override):
                st.error("You don't have the role for one of these changes. Nothing was saved.")
                st.stop()
            if show_changed or override_changed:
                todo.append((row, b))
        changed = 0
        for row, b in todo:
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
    need("settings_admin")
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
            frame, hide_index=True, width="stretch", key=f"display-{page}", disabled=["Column"],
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
    acc = need("settings_admin")       # re-check on the server at the moment of saving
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
    need("settings_admin")
    st.title("Admin: settings, setup check and audit log")
    page_help(pagehelp.setup())
    problems = config.check(need_secret=False)
    st.subheader("Setup check (.env)")
    if problems:
        for p in problems:
            st.error(p)
    else:
        st.success("All .env settings are valid.")
    days, msg = views.credential_age(config.SOPHOS_CREDENTIAL_CREATED)
    if days is None or days < config.CREDENTIAL_WARN_DAYS:
        st.warning(f"Sophos API key: {msg} Make a new read-only key and run  bash setup.sh.")
    else:
        st.write(f"Sophos API key: {msg}")
    if config.FIREWALLS_ENABLED:
        days, msg = views.credential_age(config.FW_CREDENTIAL_CREATED)
        if days is None or days < config.CREDENTIAL_WARN_DAYS:
            st.warning(f"Firewall API key: {msg} Make a new read-only key and run  bash setup.sh.")
        else:
            st.write(f"Firewall API key: {msg}")
    st.write(f"People can view without signing in from: "
             f"{', '.join(str(n) for n in config.VIEWER_NETWORKS) or 'nowhere (sign-in required everywhere)'}")
    settings_editor()
    st.subheader("Audit log (newest first)")
    ok, message = audit.verify()
    (st.success if ok else st.error)(f"Integrity check: {message}")
    rows = [{"Time": views.local(e.get("time")), "Event": e.get("event"), "By": e.get("actor") or "",
             "From": e.get("ip") or "", "Details": ", ".join(f"{k}={v}" for k, v in (e.get("details") or {}).items())}
            for e in audit.read(300)]
    if rows:
        table(pd.DataFrame(rows), "audit")


def settings_editor():
    """The database settings, grouped, each with where its value comes from."""
    c = con()
    st.subheader("Settings")
    st.caption("Saved here, in the database, and used from the next page load or collector pass; no restart. "
               "Secrets, the server name and ports, branding, and who may view without signing in stay in .env.")
    left = settings.env_leftovers(c)
    if left:
        st.info("These .env lines are no longer used (the values were copied here) and can be removed: "
                + ", ".join(left))
    vals = settings.values(c)
    with st.form("settings"):
        typed = {}
        for group in dict.fromkeys(s.group for s in settings.SPECS):
            st.markdown(f"**{group}**")
            if group in settings.SUPER_ADMIN_GROUPS:
                st.caption("Only a super admin can change these: they decide which customers are pulled "
                           "and who counts as Managed.")
            for spec in [s for s in settings.SPECS if s.group == group]:
                value, source = vals[spec.name]
                typed[spec.name] = st.text_input(
                    spec.label, settings.text(spec, value), key=f"set_{spec.name}", max_chars=settings.MAX_TEXT,
                    disabled=spec.group in settings.SUPER_ADMIN_GROUPS and not SESSION.has("super_admin"),
                    help=(spec.help + " " if spec.help else "") + f"{spec.name}. Now from: {source}. "
                    f"Default: {settings.text(spec, spec.default) or '(empty)'}.")
        if st.form_submit_button("Save settings", type="primary"):
            acc = need("settings_admin")   # re-check on the server at the moment of saving
            problems = settings.save(c, typed, acc, IP)
            if problems:
                for p in problems:
                    st.error(p)
            else:
                st.success("Saved.")


def page_users():
    acc = need("super_admin")
    st.title("Admin: who can do what?")
    page_help(pagehelp.users_page())
    people = users.accounts()
    if not people:
        st.info("No accounts yet. On the server, run:  bash add-user.sh NAME")
        return
    frame = pd.DataFrame([{"Account": p["username"],
                           **{users.ROLE_NAMES[r]: r in p["roles"] for r in users.ROLES},
                           "MFA": "Set up" if p["mfa"] else "Not set up", "Disabled": "Yes" if p["disabled"] else ""}
                          for p in people])
    shown_before = st.session_state.get("users_shown")     # what the person saw and ticked against
    st.session_state["users_shown"] = frame.to_dict("records")
    edited = st.data_editor(
        frame, hide_index=True, width="stretch", key="users_editor",
        disabled=["Account", "MFA", "Disabled"],
        column_config={users.ROLE_NAMES[r]: st.column_config.CheckboxColumn(help=users.ROLE_HELP[r])
                       for r in users.ROLES})
    st.caption("Your own row can't be changed here. Accounts are added, reset and removed only on the server "
               "(bash add-user.sh).")
    if st.button("Save roles", type="primary"):
        acc = need("super_admin")          # re-check on the server at the moment of saving
        if shown_before != st.session_state["users_shown"]:
            # the edits are by row: if accounts were added or changed meanwhile, a tick could land on someone else
            st.session_state.pop("users_editor", None)
            st.error("Accounts or roles changed while you were editing, so nothing was saved. "
                     "The list below is up to date: make your changes again.")
            st.stop()
        before = frame.set_index("Account")
        changed, problems = 0, []
        for _, row in edited.iterrows():
            name = row["Account"]
            new = [r for r in users.ROLES if bool(row[users.ROLE_NAMES[r]])]
            old = [r for r in users.ROLES if bool(before.loc[name, users.ROLE_NAMES[r]])]
            if new == old:
                continue
            try:
                users.set_roles(name, new, acc, IP, expect=old)
                changed += 1
            except users.RoleError as e:
                problems.append(f"{name}: {e}")
        for p in problems:
            st.error(p)
        if changed:
            st.success(f"Saved roles for {changed} account(s). They apply on each person's next click.")
            del st.session_state["users_editor"]
            time.sleep(0.5)
            st.rerun()
        elif not problems:
            st.info("Nothing had changed.")


def page_sign_in():
    acc = SESSION.account()
    if acc:
        st.title("Signed in")
        st.text(f"Signed in as {acc['username']} ({', '.join(users.ROLE_NAMES[r] for r in acc['roles']) or 'no roles'}).")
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


@st.cache_data(ttl=config.WALL_REFRESH_SECONDS, show_spinner=False)
def wall_fw_data():
    """Worked out once per refresh however many screens are open."""
    return fwrules.firewalls(con()), views.pull_status(con())


def page_wall_firewalls():
    """The firewall wallboard: same kiosk rules as the others (viewer networks, no clicks)."""
    st.html(wallboard.CSS)

    @st.fragment(run_every=f"{config.WALL_REFRESH_SECONDS}s")
    def body():
        still_allowed()
        df, status = wall_fw_data()
        st.html(wallboard.firewall_page(df, status, _wall_address("wall-firewalls")))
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
    settings.apply(con())                  # saved settings take effect on every page load
    viewer = SESSION.can_view()            # an account with no roles sees only what the viewer network allows
    acc = SESSION.account(touch=False)
    roles = set(acc["roles"]) if acc else set()
    pages = {}
    if viewer:
        pages["Dashboard"] = [st.Page(page_cases, title="Open cases", icon="🗂️", url_path="cases", default=True),
                              st.Page(page_detections, title="Detections", icon="🚨", url_path="detections"),
                              st.Page(page_status, title="Data status", icon="⏱️", url_path="status")]
        if config.FIREWALLS_ENABLED:
            pages["Dashboard"].insert(2, st.Page(page_firewalls, title="Firewalls", icon="🧱", url_path="firewalls"))
        pages["Wallboard (TV screens)"] = [
            st.Page(page_wall_cases, title="Cases wall", icon="📺", url_path="wall-cases"),
            st.Page(page_wall_detections, title="Detections wall", icon="📺", url_path="wall-detections")]
        if config.FIREWALLS_ENABLED:
            pages["Wallboard (TV screens)"].append(
                st.Page(page_wall_firewalls, title="Firewalls wall", icon="📺", url_path="wall-firewalls"))
    admin = []
    if roles & {"customer_manager", "super_admin"}:
        admin.append(st.Page(page_tenants, title="Customers", icon="🏢", url_path="admin-customers"))
    if "firewall_manager" in roles and config.FIREWALLS_ENABLED:
        admin.append(st.Page(page_admin_firewalls, title="Firewalls", icon="🔥", url_path="admin-firewalls"))
    if "settings_admin" in roles:
        admin += [st.Page(page_display, title="Columns and labels", icon="🧱", url_path="admin-display"),
                  st.Page(page_setup, title="Settings and audit", icon="🔒", url_path="admin-setup")]
    if "super_admin" in roles:
        admin.append(st.Page(page_users, title="Users and roles", icon="👥", url_path="admin-users"))
    if admin:
        pages["Admin"] = admin
    pages["Account"] = [st.Page(page_sign_in, title="Sign out" if SESSION.account(touch=False) else "Sign in",
                                icon="🔑", url_path="sign-in", default=not viewer)]
    on_wall = urlsplit(st.context.url or "").path.rstrip("/").rsplit("/", 1)[-1].startswith("wall-")
    st.navigation(pages, position="hidden" if on_wall else "sidebar").run()


if __name__ == "__main__":     # Streamlit runs this file as __main__
    main()

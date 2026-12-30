"""Text for the "About this page" boxes, built from the live settings so the
numbers quoted always match this installation."""
from . import config


def _bands():
    return ", ".join(f"{name} {lo}-{hi}" if lo != hi else f"{name} {lo}"
                     for lo, hi, name in config.DETECTION_SEVERITY_BANDS)


def _defaults():
    from . import display
    return display._env_words()


def managed_rule(w=None):
    w = w or _defaults()
    return (f"**{w['managed']}** means the customer is billed through MSP Flex and has an XDR or MDR "
            f"product (codes: {', '.join(config.MANAGED_PRODUCT_CODES)}). Everyone else is "
            f"**{w['monitor']}**, including Term customers. An administrator can override this per "
            "customer; the Admin page shows both the automatic result and the override.")


def _handled_default(w):
    return {"sophos": f'The page starts with only "{w["handled_sophos"]}" cases; clear the Handled by filter to see all.',
            "self": f'The page starts with only "{w["handled_self"]}" cases; clear the Handled by filter to see all.',
            "all": ""}[w['cases_default_handled']]


def _both(what):
    if not config.FUSION_ENABLED:
        return ""
    more = ("The new API doesn't say who a case is assigned to by name, or whether it was escalated, so those are blank."
            if what == "cases" else
            "For the new API, Rule is the detection's title and MITRE tactic lists technique numbers (like T1059). It has "
            "no Type or Attack, and Device is blank when Sophos names no computer, for example for email.")
    return f"""**Source:** Sophos is replacing its API, and both are read. "Old API" and "New API" say where a row came from.
The same thing can appear twice, once from each, so counts can include it twice. {more}

"""


def _new_scores():
    if not config.FUSION_ENABLED:
        return ""
    return ("The new API scores them 0 to 1 instead: "
            + ", ".join(f"{name} from {start:g}" for name, start in config.FUSION_SEVERITY_FROM)
            + ", the rest informational.\n")


def cases(w=None):
    w = w or _defaults()
    return f"""
**Where it comes from:** Sophos Central cases for each customer, pulled every {config.CASES_EVERY_MINUTES} minutes.

**What's included:** every open case, and cases closed in the last {config.CASES_CLOSED_DAYS} days
(closed means status: {', '.join(config.CASE_CLOSED_STATUSES)}). Most severe first, then oldest first.
"Handled by" shows whether Sophos's MDR team ("{w['handled_sophos']}") or your own team
("{w['handled_self']}") works the case; one that doesn't say is always shown. {_handled_default(w)}

**What's left out, and why:**
- Customers an administrator has hidden, and customers that aren't active in your partner account.
- Customers without XDR or MDR (Flex or Term): Sophos has no cases or detections for them, so they aren't asked.
- Customers that refused partner access when last asked (listed on the Data status page).
- Cases closed more than {config.CASES_CLOSED_DAYS} days ago.

{managed_rule(w)}

{_both("cases")}Sophos's case has no web link, so use the case ID to find it in Sophos Central.
"""


def detections(w=None):
    w = w or _defaults()
    return f"""
**Where it comes from:** Sophos Central detections for each customer, pulled every
{config.DETECTIONS_EVERY_MINUTES} minutes, covering the last {config.DETECTIONS_DAYS} day(s).

**Severity:** Sophos scores detections 0 to 10. They are named like this: {_bands()}.
{_new_scores()}High and critical are ticked by default; tick the others to see them.

**What's left out, and why:**
- Customers an administrator has hidden, or that aren't active.
- Customers without detections access (usually no XDR, EDR or MDR); see Data status.
- Details such as user names, command lines and locations: they are kept privately on the
  server but not shown here.

{_both("detections")}{managed_rule(w)}
"""


def _source():
    return ("from your Partner Console's Tenant API (no Sophos calls)" if config.TENANT_SOURCE == "console"
            else "from Sophos")


def _console_notes():
    if config.TENANT_SOURCE != "console":
        return ""
    return """
- Customers the Partner Console marks as refused by Sophos aren't asked at all (shown as skipped), which saves
  Sophos calls. They are tried again once the console sees access is back.
- If the console can't be reached, or its own list is more than 48 hours old, the dashboard keeps the list it
  already has and shows a warning here. Cases and detections carry on."""


def status():
    return f"""
**What this shows:** when the dashboard last pulled each kind of data from Sophos, and anything it skipped.

- Tenant list: every {config.TENANTS_EVERY_HOURS} hours, {_source()}. Cases: every {config.CASES_EVERY_MINUTES} minutes.
  Detections: every {config.DETECTIONS_EVERY_MINUTES} minutes.
- A customer is "skipped" when Sophos refuses access (for example partner access switched off, or no XDR).
  The reason is shown; it is tried again at the next pull.{_console_notes()}
- Data older than {config.RETENTION_DAYS} days is removed automatically (open cases are always kept).{_fusion_notes()}{_firewall_notes()}
"""


def _fusion_notes():
    if not config.FUSION_ENABLED:
        return ""
    return f"""
- **Old API and new API:** Sophos is replacing the API the dashboard reads, so it reads both. Customers with data in the
  new API are read there as often as in the old one, or a little later: the old API goes first. The rest are asked in
  turns, aiming for every {config.FUSION_CHECK_MINUTES} minutes each; on a busy day it can take a few hours. A customer is listed once the new API returns a case or
  detection for it. That doesn't prove Sophos has upgraded it, and a quiet customer isn't listed."""


def _firewall_notes():
    if not config.FIREWALLS_ENABLED:
        return ""
    return f"""
- **Firewalls** are read by their own collector with its own read-only key: the firewall licence list every
  {config.TENANTS_EVERY_HOURS} hours, each customer's firewalls every {config.FIREWALLS_EVERY_MINUTES} minutes,
  and firmware updates every {config.FIRMWARE_EVERY_HOURS} hours. Only customers in the Partner Console's list
  that have a firewall licence, aren't hidden, and haven't refused access are asked."""


def tenants(w=None):
    w = w or _defaults()
    return f"""
**What this does:** hide a customer from every page, or override whether it counts as managed.

- **Show:** untick to hide a customer everywhere. Hidden customers are not pulled from Sophos at all.
- **Override:** *Automatic* follows the rule below; *Managed* or *Monitor only* fixes it.

{managed_rule(w)}

Every change is written to the audit log with your name and the time.
"""


def display():
    return """
**What this does:** chooses the words and columns the Open cases and Detections pages use, for everyone.

- Names and words are plain text: letters, numbers, spaces and . , & ' / ( ) + - only.
- **Words:** what managed customers and everyone else are called (the Group column), and the two
  "Handled by" names. Also which cases the Open cases page starts with.
- **Columns:** tick to show, untick to hide, type a new name, and number them for their order.
  Filters at the top of each page use the same names.
- Download CSV gives exactly the shown columns, in that order, with these names.
- Every change is recorded in the audit log, with who made it.
- Until this page is first saved, the words come from the settings file (.env).
"""


def setup():
    return """
**What this does:** checks the settings file, holds the settings you can change here, and shows the audit log.

- **Setup check (.env):** the values the dashboard needs to start (Sophos key, server name and ports,
  branding, who may view without signing in, sign-in rules). These stay in the .env file on the server
  on purpose, so nobody can loosen them from a web page. Change them with  bash setup.sh  or by editing .env.
- **Settings:** schedules, day counts, wallboard sizes and the product codes behind the Managed rule.
  They are saved in the database and used from the next page load or collector pass, with no restart.
  The Managed rule product codes can only be changed by a super admin. Each one says where its value comes from now: *saved* (here), *.env* (an older line still in the
  settings file) or *default*. Nothing is saved if any value is invalid.
- On the first start after an update, settings still in .env are copied here once, so nothing changes.
  This page then lists the .env lines you can delete.
- **Audit log:** every sign-in, role change, setting change and Pull now, newest first. The integrity
  check proves nobody has edited or removed entries.
- Needs the Settings admin role.
"""


def users_page():
    from . import users
    roles = "\n".join(f"- **{users.ROLE_NAMES[r]}:** {users.ROLE_HELP[r]}" for r in users.ROLES)
    return f"""
**What this does:** chooses what each person may do. Tick a box to give a role, untick to take it away.

{roles}

- A person can have several roles, and every role can also view the pages. An account with no roles
  at all sees nothing more than a screen on the viewer networks would.
- Every role except Viewer needs the authenticator-app code at sign-in.
- Changes apply on the person's next click. Every change is written to the audit log.
- You can't change your own roles here, and the last super admin can't be removed. Accounts are added,
  reset and removed only on the server:  bash add-user.sh NAME  (and  bash add-user.sh --roles NAME
  if every super admin is locked out).
- Firewall manager covers every customer except the ones a super admin has hidden on Admin: Customers.
"""


def firewalls():
    return f"""
**What this shows:** every Sophos firewall of the customers on your Partner Console list, most urgent first.
HA pairs show as one row.

- **Licence** comes from each firewall's own subscriptions: **Flex** (a usage subscription), else **Term**,
  else **Trial**, else **None**. An ended trial no longer counts; an ended term still shows, with when it ended.
- **Group** is the customer's *firewall* Managed flag: Managed when any of its firewalls is Flex, unless a
  Firewall manager changed it on Admin: Firewalls. It is separate from the group on Cases and Detections.
- **Update to** is the newest firmware Sophos offers that firewall, checked every {config.FIRMWARE_EVERY_HOURS}
  hours. This dashboard never starts an upgrade.
- **Connection** is read every {config.FIREWALLS_EVERY_MINUTES} minutes. "Management suspended" means Sophos
  Central isn't currently managing that firewall.
- **Licences last reported** is when the firewall last told Sophos about its licences; "(late)" after
  {config.FW_STALE_HOURS} hours.
- Order: disconnected, then HA fault, then update available or term ending within {config.FW_TERM_WARN_DAYS} days
  (or ended), then term ending within {config.FW_TERM_NOTICE_DAYS} days, then the rest. Managed before Monitor only.
- **Left off:** customers hidden by a super admin, customers not on the Partner Console list (a customer hidden
  in the Partner Console is still on its list), inactive customers and customers that refuse partner access.
  See "What was left off" below the table.
"""


def admin_firewalls():
    return """
**What this does:** chooses, per customer, whether their firewalls count as **Managed** or **Monitor only**.

- **Rule says:** Managed when any of the customer's firewalls has a Flex (usage) subscription; otherwise
  Monitor only.
- **Override:** *auto* follows the rule; *managed* or *monitor* fixes it for this customer.
- This flag affects only the Firewalls page (and the firewall wallboard), never Cases or Detections.
- Lists every customer on the Partner Console list that has firewalls, except those a super admin hid on
  Admin: Customers.
- Needs the Firewall manager role. Every change is written to the audit log with your name and the time.
"""

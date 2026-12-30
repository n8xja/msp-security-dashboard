# MSP Security Dashboard for Sophos Central partners

A self-hosted web console for Sophos Central MSP partners. It reads every customer (tenant) in your partner account through the Sophos Central API, **read-only**, and shows their **cases** and recent **detections**, most urgent first. Each customer is marked **Managed** (billed through MSP Flex with XDR or MDR) or **Monitor only** (everyone else, including Term customers).

> **Not affiliated with Sophos.** This is an independent community project. Sophos and Sophos Central are trademarks of Sophos Ltd. Nothing here is supported or endorsed by Sophos.

## What it shows

| Page | What you get |
|---|---|
| **Open cases** | Every open case plus those closed in the last 7 days, managed customers first, then most severe and oldest. Customer, group, severity, status, who handles it (Sophos MDR or your team), assignee, opened, updated, age and case ID. Tiles for open, critical, high and recently closed. Filters by customer, group and severity. |
| **Detections** | The last 24 hours. Sophos's 0-10 score is named critical, high, medium or low; high and critical are shown by default. The new API's 0-1 score gets the same names. Rule, device, attack type and MITRE tactic. User names, command lines and locations stay on the server and are never shown. |
| **Wallboards** (`/wall-cases`, `/wall-detections`, and `/wall-firewalls` when firewall monitoring is on) | For a TV in the SOC: dark, large print, no menus, refreshes itself every 30 seconds, so a screen in kiosk mode needs no clicks. Severity tiles, then one line per customer, worst first; customers with nothing open are counted, not listed. The Firewalls wall shows firewall tiles (disconnected, HA fault, update available, term ending, Flex and Term counts) and lists only the firewalls that need attention, with no serial numbers or IP addresses. A red banner appears if the data stops updating. |
| **Firewalls** (when firewall monitoring is on) | Every firewall of the customers on the Partner Console list, most urgent first: disconnected, HA fault, firmware update available, term ending. HA pairs show as one row. Licence (Flex, Term, Trial) from each firewall's own subscriptions; Group is the customer's firewall Managed flag (Managed when any firewall is Flex). Tiles, filters, Download CSV, "What was left off". Serial numbers only for people signed in. |
| **Data status** | When tenants, cases and detections were last pulled, which customers Sophos refused and why, and which customers have data in Sophos's **new API**. People with the Data operator role get **Pull now** buttons. |
| **Admin: Customers** | Super admins hide a customer from every page (it's no longer pulled at all); customer managers override Managed / Monitor only. Shows both the automatic result and the override. |
| **Admin: Firewalls** | Firewall managers set each customer's firewall flag: follow the rule, or fix it as Managed or Monitor only. Separate from the Cases and Detections flag. Audited. |
| **Admin: Columns and labels** | Choose, rename and order the columns of the Open cases and Detections pages (Download CSV follows), and name the Managed / Monitor only and Handled by groups. Every change is in the audit log. |
| **Admin: Settings and audit** | The settings you can change on the web (schedules, day counts, wallboard sizes, the Managed product codes), the `.env` setup check, Sophos key age, viewer networks, and the tamper-evident audit log with its integrity check. |
| **Admin: Users and roles** | Super admins tick which roles each person has (see Roles below). Accounts themselves are still added only on the server. |

Every page has an **About this page** box saying what's included and, as important, what's left out. The cases, detections and audit tables have a Download CSV button (every cell guarded against spreadsheet formula injection). Open pages refresh their tables in place every few minutes. Light and dark themes in your brand colour.

## Key rules

- **Managed** = billed through MSP Flex (`billingType` usage) **and** holding one of `MANAGED_PRODUCT_CODES` (XDR and MDR codes by default; EDR alone doesn't count). An administrator can override any customer.
- **Pulls:** cases every 5 minutes (only cases changed since the last pull), detections every 15 minutes, tenant list every 24 hours. All of these can be changed, and administrators can pull now.
- **Old API and new API:** Sophos is replacing the API the dashboard was built on (its new platform is called Sophos Fusion). The dashboard reads **both** with the same read-only key and shows both on the Open cases, Detections and wallboard pages; a **Source** column and filter say "Old API" or "New API". The same thing can appear once from each, so counts can include it twice. Customers with data in the new API are read there about as often as in the old one, the rest in turns (within an hour if there is time, a few hours at most on a busy day); the old API's pulls go first. If a customer with data in the new API waits too long, the pages and wallboards say so. `FUSION_ENABLED=false` in `.env` goes back to the old API alone.
- **Customer list from your Partner Console (optional):** if the server also runs the [MSP Partner Console](https://github.com/n8xja/msp-partner-console) with its Tenant API on, the customer list and customer groups come from it instead of Sophos, over a private Docker network. Product codes for the Managed rule come from the console too once it sends them; until then they are read from Sophos (about 2 calls a day). Customers Sophos refuses are skipped, and a **Customer group** filter appears on the pages. `bash setup.sh` asks.
- **Who can look:** everyone must sign in, unless they're on an address listed in `VIEWER_NETWORKS` (for example a wallboard). Admin pages always need sign-in **and** an authenticator code.
- **Roles** are tick boxes, so each person gets only what they need. Every role except Viewer needs the authenticator code; every change is in the audit log.

  | Role | May |
  |---|---|
  | Viewer | See Cases, Detections, the wallboards and Data status |
  | Firewall manager | Set each customer's firewall Managed / Monitor only flag |
  | Customer manager | Set the Cases and Detections Managed / Monitor only override |
  | Data operator | Use the Pull now buttons |
  | Settings admin | Change settings, columns and labels; read the audit log |
  | Super admin | Hide or show customers; give and take away roles (not their own) |

  Accounts made before roles existed as "admin" keep every role.
- **Settings:** values the dashboard needs to start (secrets, server name and ports, who may view without signing in, sign-in rules, branding) stay in `.env`. Everything else is changed on **Admin: Settings and audit** and kept in the database, with no restart.
- **Hidden** and inactive customers are never pulled. Customers that refuse partner access are skipped, named on Data status, and tried again next time.

## Install

**[INSTALL.md](INSTALL.md)** walks through it step by step for people who have never used Linux or Docker (Rocky Linux 9/10, AlmaLinux, Red Hat, Ubuntu 22.04/24.04). In short:

| Script | Does |
|---|---|
| `sudo bash install-docker.sh` | Installs Docker from Docker's official source |
| `bash setup.sh` | Asks for your Sophos key, time zone, dashboard name, server name and viewer networks; writes `.env`; starts the dashboard; creates your admin account |
| `bash start.sh` / `stop.sh` / `status.sh` | Start (or apply settings), stop, show state and recent messages |
| `bash add-user.sh NAME` | Add a person (password + authenticator app, and which roles); also `--roles`, `--password`, `--reset-mfa`, `--remove`, `--list` |
| `bash update.sh` | Get the newest version and rebuild with fresh base images |
| `bash open-firewall.sh` | Open the ports in firewalld or ufw |
| `bash audit.sh` / `audit.sh verify` | Show the audit log / check it hasn't been tampered with |
| `bash show-tenant.sh NAME` | Everything stored about one customer and how the rules read it |
| `bash show-firewall.sh SERIAL` | Everything stored about one firewall: connection, HA, firmware updates offered, licences |
| `sudo bash probe-api.sh` | Check what your read-only key can reach (safe-to-share output); `--firewalls` checks firewalls, firewall licences, firmware updates and firewall alerts; `--fusion` checks the new Sophos Fusion API; `--fusion-compare` puts the older API and Fusion side by side |

Every setting and the branding options are in **[CUSTOMIZING.md](CUSTOMIZING.md)**. Security design and how to report a problem: **[SECURITY.md](SECURITY.md)**.

## How it works

| Container | Job |
|---|---|
| `collector` | Python. The only part holding the Sophos secret, and the only one that calls Sophos (read-only). Stores everything in SQLite (`data/dashboard.db`), keeping `RETENTION_DAYS` (90) of history; open cases are always kept. |
| `fw-collector` | Python. Only when `FIREWALLS_ENABLED=true`: reads each listed customer's firewalls (every 15 minutes), firmware updates (every 6 hours) and the partner-wide firewall licence list (daily) with its **own** read-only key, which no other container receives. Its only Sophos calls are those three reads. Otherwise it just waits. |
| `web` | Streamlit dashboard. Reads the database; writes only admin settings and pull requests. Has no Sophos secret. |
| `proxy` | nginx. HTTPS only (TLS 1.2/1.3), self-signed certificate made on first start and replaceable with your own CA's, security headers, rate limits. Port 80 only redirects. |

Sophos APIs used (read-only): `whoami/v1`, `partner/v1/tenants` (unless the Partner Console provides the list), `cases/v1/cases` and `detections/v1/queries/detections` (per tenant, on the tenant's regional host), and the new API (Sophos Fusion, GraphQL) at `api.taegis.sophos.com` (queries only). With firewall monitoring on: `licenses/v1/licenses/firewalls` (partner), `firewall/v1/firewalls` and `firewall/v1/firewalls/actions/firmware-upgrade-check` (per tenant; the check only asks which updates are available, it never starts one). Sophos marks the classic Cases and Detections REST APIs as deprecated; all Sophos calls live in `app/sophos.py` and the new API's in the same place, so the old one can be dropped once every customer has moved.

## Running the tests

```
pip install -r requirements-dev.txt
python -m pytest -q
```

The tests use made-up data only. They cover every rule (including the customers the rules leave out), the collector's schedules and skips, sign-in with MFA and lockout, the audit chain, and render every page.

## Your data stays yours

`.env` (your Sophos secret), `data/` (customer data, accounts, audit log), `certs/` and `branding/` are never uploaded to GitHub.

## License

MIT. See [LICENSE](LICENSE).

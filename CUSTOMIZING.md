# Customizing the MSP Security Dashboard

Everything company-specific lives in two places on your server, and neither is ever uploaded to GitHub:

- **`.env`**, the settings file. `bash setup.sh` fills in the important lines by asking questions. For the rest: `nano .env`, change the line, save (**Ctrl + O**, **Enter**), exit (**Ctrl + X**), then `bash start.sh`.
- **`branding/`**, a folder for your logo and icon files.

Any setting you leave out uses its default. A setting that is filled in but not valid is **not** silently ignored: it is listed on the **Admin: Settings and audit** page and in the collector's log (`bash status.sh`), and the default is used until you fix it.

After an update, run `bash setup.sh`: it adds any new settings to your `.env` with their defaults, without changing the ones you have.

## Sophos API credential

| Setting | Default | What it does |
|---|---|---|
| `SOPHOS_CLIENT_ID` | `paste-the-client-id-here` | Your read-only Sophos Central Partner API client ID. Asked by setup.sh. |
| `SOPHOS_CLIENT_SECRET` | `paste-the-client-secret-here` | Its secret. Only the collector and the probe receive it; screens show it only as set or missing. Asked by setup.sh. |
| `SOPHOS_CREDENTIAL_CREATED` | (empty) | The date the key was made (YYYY-MM-DD). Sophos keys last 36 months; the Setup page warns you before then. |
| `CREDENTIAL_WARN_DAYS` | `60` | How many days before the key expires the warning starts. Set on the web page (see below). |

## Web address and who can see it

| Setting | Default | What it does |
|---|---|---|
| `SERVER_NAME` | `security-dashboard` | The server's name as people type it; used in the self-signed certificate. |
| `HTTPS_PORT` | `443` | The secure web port. Asked by setup.sh, which checks it's free and suggests 8443 if another program (such as the Partner Console) uses 443. |
| `HTTP_PORT` | `80` | The plain web port; it only redirects to HTTPS. Asked by setup.sh, which suggests 8080 if 80 is taken. |
| `LISTEN_ADDRESS` | (empty) | Optional: listen on only this one of the server's addresses. |
| `VIEWER_NETWORKS` | (empty) | Addresses or ranges (comma separated) that may view the dashboard pages without signing in, e.g. a wallboard. Empty means everyone signs in. Admin pages always need sign-in and an authenticator code. Never list Docker's own 172.16.0.0/12 addresses. |

## Where the customer list comes from

| Setting | Default | What it does |
|---|---|---|
| `TENANT_SOURCE` | `sophos` (setup.sh suggests `console` when it finds the Partner Console) | `console` reads the customer list from the MSP Partner Console's Tenant API on this server, with no Sophos calls for it; `sophos` reads it from Sophos. Asked by setup.sh. |
| `PARTNER_CONSOLE_DIR` | (empty) | The Partner Console's folder, for example `/home/you/msp-partner-console`. Its public certificate `api-certs/api-ca.crt` is given to the collector. Asked by setup.sh. |
| `TENANT_API_KEY` | (empty) | This dashboard's key for the Tenant API (starts with `mpc_`), made with `bash add-api-client.sh add security-dashboard` in the console's folder. Only the collector receives it. Asked by setup.sh. If the console replaces its certificate, run `bash start.sh` here afterwards. |
| `TENANT_API_URL` | `https://partner-console-api:8443` | The Tenant API's address on the private network. Change only if the console's `.env` sets `TENANT_API_HOSTNAME`. |
| `TENANT_API_NETWORK` | `partner-api` | The console's private network. Change only if the console's `.env` sets it differently. |
| `COMPOSE_FILE` | `docker-compose.yml` | Set by setup.sh: adds `docker-compose.console.yml` when the console is used. Don't change by hand. |

## Firewalls

| Setting | Default | What it does |
|---|---|---|
| `FUSION_ENABLED` | `true` | `false` stops the dashboard reading and showing Sophos's new API (Sophos Fusion). The old API's cases and detections carry on either way. Run `bash start.sh` after changing it. |
| `FIREWALLS_ENABLED` | `false` | `true` turns on the firewall collector. Needs `TENANT_SOURCE=console`. Asked by setup.sh (question 9). |
| `FW_CLIENT_ID`, `FW_CLIENT_SECRET` | (empty) | The firewall collector's own **read-only** Sophos key. Only the `fw-collector` container receives it; screens show it only as set or missing. Asked by setup.sh. |
| `FW_CREDENTIAL_CREATED` | (empty) | The date the firewall key was made (YYYY-MM-DD); the Setup page warns `CREDENTIAL_WARN_DAYS` before it expires. |

How often firewalls and firmware updates are read is set on the web page (next section).

## Settings you change on the web page

The settings in the next three tables (schedules, what the pages show, the Managed product codes) and `CREDENTIAL_WARN_DAYS` are **no longer set in `.env`**. Someone with the **Settings admin** role changes them on **Admin → Settings and audit**: type the new value and press **Save settings**. They're kept in the database and used from the next page load or collector pass, with no restart. The **Managed rule** product codes can only be changed by a **Super admin**, because they decide which customers are pulled and who counts as Managed. Every change is in the audit log with the old and new value. If any value is wrong, nothing is saved and the page says which one and why.

Next to each setting the page says where its value comes from now: **saved** (on that page), **.env** (an older line still in the settings file), or **default**.

**After updating from an older version:** if your `.env` still sets one of these to something other than the default, it is copied to the database the first time the dashboard starts, so nothing changes. The page then lists the `.env` lines that can be removed (they do nothing any more). The dashboard never edits `.env` itself.

Everything else on this page (secrets, the server name and ports, who may view without signing in, sign-in rules, branding, the customer-list source) stays in `.env`, because the dashboard needs it to start or because it decides who may see it.

## How often data is pulled from Sophos

| Setting | Default | What it does |
|---|---|---|
| `CASES_EVERY_MINUTES` | `5` | How often cases are pulled. Only cases changed since the last pull are fetched. |
| `DETECTIONS_EVERY_MINUTES` | `15` | How often detections are pulled. |
| `FUSION_CHECK_MINUTES` | `60` | How often to look for more customers with data in Sophos's new API (15 to 1440). Customers with data there are read about as often as cases and detections. |
| `TENANTS_EVERY_HOURS` | `24` | How often the customer list and product codes are pulled (and, with firewall monitoring on, the firewall licence list). |
| `FIREWALLS_EVERY_MINUTES` | `15` | With firewall monitoring on: how often each customer's firewalls and their connection state are read (5 to 1440). |
| `FW_TERM_WARN_DAYS` | `30` | Firewalls page: a term ending within this many days (or already ended) is amber and counted in the tile. |
| `FW_TERM_NOTICE_DAYS` | `90` | Firewalls page: a term ending within this many days is light yellow. |
| `FW_STALE_HOURS` | `24` | Firewalls page: "(late)" when a firewall hasn't reported its licences to Sophos for this long. |
| `FIRMWARE_EVERY_HOURS` | `6` | With firewall monitoring on: how often firewalls are checked for firmware updates (1 to 168). The check only asks; it never starts an update. |
| `PAGE_REFRESH_MINUTES` | `5` | How often open pages refresh their tables in place (no browser reload). 0 turns it off. |
| `WALL_REFRESH_SECONDS` | `30` | How often the wallboard pages (`/wall-cases`, `/wall-detections`, `/wall-firewalls`) refresh, 10 to 600. They only read the dashboard's own database, never Sophos. |
| `WALL_ROWS` | `14` | How many customers a wallboard lists (3 to 50). Fourteen fit a 1080p or 4K TV; the rest are counted on an "and N more" line. |

## What the pages show

| Setting | Default | What it does |
|---|---|---|
| `CASES_CLOSED_DAYS` | `7` | How many days closed cases stay on the Open cases page (when 'Show closed' is ticked). |
| `CASE_CLOSED_STATUSES` | `resolved,closed` | Sophos case statuses that count as closed; all others count as open. |
| `DETECTIONS_DAYS` | `1` | How many days of detections are pulled and shown. |
| `DETECTIONS_DEFAULT_SEVERITIES` | `critical,high` | Severities ticked when the Detections page opens. Any of critical, high, medium, low, informational. |
| `DETECTION_SEVERITY_BANDS` | `informational=0-0,low=1-3,medium=4-6,high=7-8,critical=9-10` | How Sophos's 0-10 detection score is named. Check against Sophos Central and adjust if needed. |
| `FUSION_SEVERITY_FROM` | `critical=0.8,high=0.6,medium=0.4,low=0.2` | How the new API's 0-1 detection score is named: each word starts at its score, anything lower is informational. These are Sophos's published values. |
| `RETENTION_DAYS` | `90` | Cases and detections older than this are deleted. Open cases are always kept. |

## Managed or monitor only

The words below (`LABEL_*` and `CASES_DEFAULT_HANDLED_BY`) are only the starting values. Administrators change them, and choose, rename and order the columns of the Open cases and Detections pages, on **Admin → Columns and labels**. Once that page is saved, it wins over these settings.

| Setting | Default | What it does |
|---|---|---|
| `MANAGED_PRODUCT_CODES` | `XDR-MSP,SVRXDR-MSP,CIXAMTR-ADV-MSP,SVRCIXAMTR-ADV-MSP,CIXAMTR-STD-MSP,SVRCIXAMTR-STD-MSP,MDR-BUNDLE-MSP,SVRMDR-BUNDLE-MSP` | A customer billed through MSP Flex with any of these product codes counts as Managed. Find codes with `bash show-tenant.sh NAME`. |
| `COLLECT_PRODUCT_CODES` | (same as `MANAGED_PRODUCT_CODES`) | Only customers with one of these product codes (XDR or MDR, Flex or Term alike) are asked for cases and detections; Sophos has none for the others, so this saves calls. If no product codes are known yet, every customer is asked. |
| `LABEL_MANAGED` | `Managed` | The word shown for managed customers. |
| `LABEL_MONITOR` | `Monitor only` | The word shown for everyone else. |
| `LABEL_HANDLED_SOPHOS` | `Sophos` | On the Cases page, the "Handled by" word for cases Sophos's MDR team works, for example `Alpha Secure SOC`. |
| `LABEL_HANDLED_SELF` | `Self` | The "Handled by" word for cases your own team works. |
| `CASES_DEFAULT_HANDLED_BY` | `sophos` | Which cases the Cases page shows at first: `sophos`, `self` or `all`. The Handled by filter on the page changes it. |

## Sign-in

| Setting | Default | What it does |
|---|---|---|
| `AUTH_METHOD` | `local` | How people sign in. Only `local` (password plus authenticator app) exists today; the code is ready for single sign-on such as Microsoft Entra ID later. |
| `SESSION_IDLE_MINUTES` | `30` | Signed-in people are signed out after this long without a click. |
| `SIGNIN_MAX_FAILURES` | `5` | Wrong sign-ins before a user name is locked. |
| `SIGNIN_LOCKOUT_MINUTES` | `15` | How long the lock lasts. |
| `SIGNIN_MAX_PER_IP_PER_MINUTE` | `10` | Sign-in attempts (successful or not) allowed from one address per minute. Raise it if many staff sign in from behind one shared office address. |

## Look and feel

| Setting | Default | What it does |
|---|---|---|
| `BRAND_NAME` | `MSP Security Dashboard` | The dashboard's name (browser tab, sign-in page, authenticator app entry). Asked by setup.sh. |
| `BRAND_ORG` | (empty) | Your company name, shown at the top of the menu. |
| `BRAND_TAGLINE` | (empty) | A short line under the name on the sign-in page. |
| `BRAND_FOOTER` | (empty) | A line at the bottom of every page, e.g. who to call. |
| `BRAND_LOGO` | (empty) | A file name in the branding folder (PNG, JPG or SVG), shown at the top of the menu. |
| `BRAND_ICON` | `🛡️` | An emoji, or a file name in the branding folder, for the browser tab. |
| `BRAND_COLOR` | `#2563eb` | Accent colour, like #2563eb, used in both light and dark themes. |
| `THEME` | `auto` | auto (follow each viewer's device), light or dark. Each person can switch in the ⋮ menu. |

## Time

| Setting | Default | What it does |
|---|---|---|
| `TZ` | `UTC` | Time zone for times on screen, like America/New_York. Asked by setup.sh. |

## API probe

| Setting | Default | What it does |
|---|---|---|
| `PROBE_TENANT_ID` | (empty) | Optional: the tenant the API probe tests. Empty picks an active Flex customer. |

## Branding files

Put your logo and icon in the `branding` folder inside the project folder, for example with WinSCP or:

```
cp ~/alpha-logo.png ~/msp-security-dashboard/branding/
```

Then set `BRAND_LOGO=alpha-logo.png` in `.env` and run `bash start.sh`. Only plain file names are accepted (no folders), and a missing or unreadable file is simply skipped.

## Planned settings (not active yet)

When single sign-on with Microsoft Entra ID is added, it will use `AUTH_METHOD=entra` (or `both`), `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, a client secret, and a redirect address of `https://SERVER_NAME[:HTTPS_PORT]/oauth2callback`. Accounts already have stable internal IDs, so everyone keeps their roles and history. Local administrators stay available as a "break-glass" sign-in.

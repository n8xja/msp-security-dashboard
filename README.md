# MSP Security Dashboard for Sophos Central partners

A self-hosted web console for Sophos Central MSP partners. It reads every customer (tenant) in your partner account through the Sophos Central API, **read-only**, and shows their open **cases** and recent **detections** on two pages, most urgent first. Each customer is marked **Managed** (on MSP Flex XDR or MDR) or **Monitor only**.

> **Not affiliated with Sophos.** This is an independent community project. Sophos and Sophos Central are trademarks of Sophos Ltd. Nothing here is supported or endorsed by Sophos.

## Status: in development

| Part | State |
|---|---|
| API probe (`probe-api.sh`): checks what your read-only key can reach | **Ready** |
| Collector: pulls tenants, cases and detections on separate schedules | Next |
| Pages: Open cases, Detections, Data status | Next |
| Admin area (sign-in with MFA): hide a customer, override managed or monitor only, pull now | Next |
| HTTPS proxy, scripts, full install guide | Next |

## Planned pages

| Page | What you get |
|---|---|
| **Open cases** | All open cases plus those closed in the last 7 days, most severe and oldest first, with customer, managed group, severity, status, assignee and age. |
| **Detections** | The last 24 hours, high and critical shown by default, with filters for medium and low. |
| **Data status** | When tenants, cases and detections were last pulled, which customers were skipped and why. |
| **Admin** | Hide or show a customer, override managed or monitor only, pull fresh data now, setup checklist. |

Every page has an **About this page** box explaining what's included and what's left out. Everything company-specific (name, logo, colours, labels) comes from your own `.env` and `branding/` folder, which are never uploaded.

## Install

**[INSTALL.md](INSTALL.md)** walks through it step by step for people who have never used Linux or Docker. Rocky Linux 9/10 and Ubuntu 22.04/24.04.

You need a Linux server, a **read-only** Sophos Central Partner API credential, and a web browser on the same network. Three scripts do the work:

| Script | Does |
|---|---|
| `sudo bash install-docker.sh` | Installs Docker from Docker's official source (Rocky, AlmaLinux, Red Hat, Ubuntu) |
| `bash setup.sh` | Makes the private folders and asks for your Sophos key, key date and time zone; writes them to `.env` |
| `sudo bash probe-api.sh` | Checks what your read-only key can reach; output is safe to share |
| `bash update.sh` | Gets the newest version and rebuilds |

## Running the tests

On any computer with Python 3.12:

```
pip install -r requirements-dev.txt
python -m pytest -q
```

The tests use made-up data only.

## Your data stays yours

- Your API secret lives only in `.env` on your server, which `.gitignore` keeps out of Git.
- Collected data (`data/`), certificates (`certs/`) and branding files (`branding/`) are also kept out of Git.

## License

MIT. See [LICENSE](LICENSE).

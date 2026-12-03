# Security

## Reporting a problem

Please report security problems **privately** through GitHub: on this project's page, open **Security → Report a vulnerability**. Don't open a public issue.

We welcome good-faith security research on your own installation. We won't take legal action against anyone who reports a problem in good faith, avoids harming other people's data, and gives us reasonable time to fix it before talking about it publicly. Once fixed, serious problems get a public GitHub Security Advisory.

## How it is protected (secure by default)

This project follows CISA's [Secure by Design](https://www.cisa.gov/securebydesign) principles.

- **Read-only.** It uses a read-only Sophos API credential and cannot change anything in Sophos Central.
- **Secrets stay put.** The Sophos secret lives only in `.env` (mode 600, never in Git) and is given only to the container that talks to Sophos. Screens, logs and diagnostics show it only as "set" or "missing".
- **No default passwords.** Nothing ships with an account, password, key or certificate.
- **Ordinary-user containers.** Containers run as user 1000, can't gain privileges, and have all Linux capabilities removed.
- **The API probe** prints only status codes, field names and Sophos category values, never customer names, IDs or secrets.

## Planned, with the dashboard

- Every page needs sign-in unless the visitor is on a network listed in `VIEWER_NETWORKS` (empty by default). Admin pages always need sign-in **and** an authenticator-app code.
- HTTPS only, with security headers, request limits and a tamper-evident audit log of admin changes.

## Known trade-offs

- **Viewing without sign-in.** If you list networks in `VIEWER_NETWORKS`, anyone on those networks can read the cases and detections of every customer you show, without signing in. Keep those ranges as narrow as possible (for example, only the wallboard's address).
- **Deprecated Sophos API.** The classic Cases and Detections REST APIs are marked deprecated by Sophos. The Sophos calls live in one file (`app/sophos.py`) so they can move to Sophos's newer API.

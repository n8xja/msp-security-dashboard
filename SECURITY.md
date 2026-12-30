# Security

## Reporting a problem

Please report security problems **privately** through GitHub: on this project's page, open **Security → Report a vulnerability**. Don't open a public issue.

We welcome good-faith security research on your own installation. We won't take legal action against anyone who reports a problem in good faith, avoids harming other people's data, and gives us reasonable time to fix it before talking about it publicly. Serious problems (critical, high, or actively exploited) get a public GitHub Security Advisory with a CVE request once fixed, and release notes mark security fixes clearly. `bash update.sh` installs every fix.

## What it protects

- A **read-only** Sophos Central Partner API key that can see every customer.
- Customers' security data: case titles, device names, and (stored but never shown) user names, command lines and locations from detections.
- Sign-in accounts and the audit log.

## Threat model and trust boundaries

```
browsers ──HTTPS──▶ proxy (nginx) ──▶ web (Streamlit) ──reads──▶ data/ (SQLite, users, audit)
                                                                    ▲
                     Sophos Central ◀──HTTPS, read-only── collector ┘  (only container with the Sophos secret
                                                            │                and the Tenant API key)
             Partner Console Tenant API ◀──HTTPS, read-only─┘  (optional; private "partner-api" Docker network)
```

| Threat | Defence |
|---|---|
| Someone on the wrong network views customer incidents | `VIEWER_NETWORKS` is empty by default, so everyone must sign in. The visitor's address comes from nginx's own connection (`X-Forwarded-For` is overwritten, not appended), and the web container is reachable only through nginx. |
| Stolen or guessed password | bcrypt hashes (12-72 characters), plus an authenticator code (TOTP) on **every** account, each code works once (checked and marked used under a file lock), per-user lockout, a per-address limit on every attempt, constant-time checks for unknown users. |
| Lost phone | Ten one-time recovery codes, stored salted and slow-hashed (PBKDF2); `add-user.sh --reset-mfa` on the server. Every MFA change is audited. |
| Malicious text in Sophos data (from an attacker-named file, host or case) | Shown as plain table text. The wallboard pages are the one place the app builds HTML: every value in them (customer names, labels, the page address) is HTML-escaped in `app/wallboard.py`, the brand colour must look like `#2563eb`, and Streamlit then sanitises the result with DOMPurify (JavaScript is never allowed); tested with `<img onerror>` and `<script>` names. The only CSV export is the page's Download CSV button, which prefixes every cell starting with `= + - @`, tab or CR with an apostrophe (tables' own export buttons are switched off). Terminal tools strip control characters. |
| SQL injection, path traversal, shell injection | Parameterised queries only; one safe helper for branding files; scripts never build commands from data; `setup.sh` validates every answer and writes `.env` without shell interpretation. |
| A fake or compromised Tenant API (TENANT_SOURCE=console) | Only the collector joins the console's private network. HTTPS is required, trusting only the console's own `api-ca.crt`; certificate checking is never switched off, and plain http is refused except to this computer. The key (`TENANT_API_KEY`) is blanked for the web, tools and probe containers, and never logged or shown. Everything from the API is treated as untrusted text: tenant IDs are checked, the Sophos host for each tenant is still checked against `https://api-*.central.sophos.com` before the Sophos token is sent, and unknown fields are ignored. A stale or failed list is refused and the previous list kept. |
| Firewall key misused | The firewall collector has its own read-only key (`FW_CLIENT_ID` / `FW_CLIENT_SECRET`), given only to the `fw-collector` container; every other container gets it blanked, and `fw-collector` gets the cases key and the Partner Console key blanked. Its client (`FirewallApi` in `app/fwcollector.py`) exposes exactly three calls: the firewall licence list, each customer's firewall list, and the firmware *check*. Tests fail if it calls anything else, or if any code anywhere names a Sophos action other than the firmware check. Firewall names, hostnames and release notes are stored as plain text; `show-firewall.sh` strips terminal control characters. |
| Firewall details seen without sign-in | The Firewalls page shows names, models, firmware and status to viewer-network screens, but never public IP addresses or locations (kept only for `show-firewall.sh`), and serial numbers only to people signed in. The `/wall-firewalls` TV page never shows serial numbers or IP addresses, even to people signed in. The firewall Managed flag can only be changed by the Firewall manager role, checked again on save, and every change is audited. |
| Sophos secret leaks | Only in `.env` (mode 600) and the collector/probe containers; the web container gets it blanked. Shown only as "set" or "missing". Error messages never echo Sophos response bodies. The firewall probe (`probe-api.sh --firewalls`) calls only read endpoints plus Sophos's firmware *check* (a POST that only asks which updates are available); a test fails if any upgrade, action, cancel or delete endpoint is ever called. The secret is only sent to `id.sophos.com`, and the token only to `api.central.sophos.com` and `https://api-*.central.sophos.com` hosts, plus `api.taegis.sophos.com` (Sophos Fusion). Fusion gets only fixed read queries: the Sophos client refuses any GraphQL change (mutation) and follows no redirects. The Fusion probes (`probe-api.sh --fusion`, `--fusion-compare`) print only values on a fixed list. |
| Quiet admin changes | Hash-chained audit log (`data/audit.log`, mode 600); `bash audit.sh verify` finds an edited or deleted line in the middle. Entries made by the web and collector containers are also printed to their container logs, a second copy outside `data/` (changes made with `add-user.sh` are printed on the admin's screen instead). |
| Outdated software | Pinned dependencies, Dependabot, base images rebuilt with `--pull` by `bash update.sh`. |
| Container escape or abuse | Python containers run as uid 10001 with no Linux capabilities. The nginx proxy keeps only CHOWN, SETUID, SETGID, NET_BIND_SERVICE and DAC_OVERRIDE (to bind ports and read the certificate) and serves as its own unprivileged user. Every container has `no-new-privileges`, a read-only root filesystem, and memory and process limits. |

## Hardening in place

- HTTPS only: TLS 1.2 and 1.3, self-signed certificate generated per installation (no shared keys), replaceable with your own CA's. Port 80 only redirects.
- Headers: HSTS, `nosniff`, `X-Frame-Options SAMEORIGIN`, `Referrer-Policy no-referrer`, a CSP with `frame-ancestors 'self'`, a restrictive Permissions-Policy, COOP. `server_tokens off`; per-address request and connection limits.
- Streamlit: XSRF protection on, tiny upload limit, file watcher off, usage statistics off, error details limited to the error type.
- No default accounts, passwords, keys or certificates. Accounts are created only on the server's command line.
- Sessions end after `SESSION_IDLE_MINUTES` (30) without a click, and immediately when an account is removed. Role changes take effect on the next click. Admin actions are re-checked on the server when they happen, not just hidden.
- Roles are separate tick boxes (Viewer, Firewall manager, Customer manager, Data operator, Settings admin, Super admin), read fresh from `users.json` on every click. Only a super admin changes roles, never their own, and the last super admin can't be removed; `add-user.sh --roles` on the server is the break-glass way back. An account with every role taken away sees no more than a viewer-network screen.
- Settings that decide who may see the dashboard (`VIEWER_NETWORKS`, sign-in and lockout limits, session timeout), secrets, the server name and ports stay in `.env`, so nobody can loosen them from a web page. Only schedules, day counts, wallboard sizes and product codes are changed on the web (Settings admin role), each one validated and audit-logged.
- Collect only what's needed: hidden customers aren't pulled; data older than `RETENTION_DAYS` (90) is deleted; sensitive detection details are stored but never displayed.
- Logging on by default: sign-ins, failures, lockouts, sign-outs, account and MFA changes, customer setting changes, role changes, setting changes, column and label changes and pull requests, kept indefinitely in the audit log. INSTALL.md explains how to review it.

## Known limitations and trade-offs

- **Viewing without sign-in.** Addresses in `VIEWER_NETWORKS` can read the cases and detections of every visible customer. Keep the list as narrow as possible (one wallboard address, not a whole office network). The wallboard pages show the same data as the Cases and Detections pages, no more. The sign-in page shows each visitor the address the dashboard sees for them, and warns instead when it is a shared Docker or local address; `bash setup.sh` refuses viewer networks that overlap Docker's 172.16.0.0/12.
- **Two Sophos APIs.** The old Cases and Detections REST APIs are marked deprecated by Sophos. The dashboard also reads the new API (Sophos Fusion, GraphQL) and shows both, because Sophos says a customer it has upgraded gets no new data through the old one. With `FUSION_ENABLED=false` such a customer can look quiet without an error.
- **Titles come from Sophos as they are.** Case titles and, for the new API, detection titles (the Rule column) are shown unchanged, also on screens that need no sign-in (`VIEWER_NETWORKS`). The dashboard never adds user names, but can't promise that Sophos never puts one in a title.
- **Self-signed certificate** until you install one from your own CA; browsers warn until then.
- **Raw Sophos data is stored** (as JSON, in `data/`, owned by uid 10001 with mode 700, so readable only by the dashboard and the server's root/sudo users) so rules can be refined later without re-collecting. Detections include user names and command lines; Fusion detections include the names of the users and computers involved.
- **Dependencies are pinned by version, not by hash**, and the base images by tag, not digest. Dependabot keeps both current.
- **The audit chain has no secret key.** It shows edits or deletions in the middle of the file, but not lines cut from the end, or a whole file rewritten by someone who can write to `data/` (root on the server, or an attacker inside the web or collector container). Compare the newest entry with `docker compose logs web collector` if in doubt.
- **Lockout can be used against you.** Anyone who can reach the sign-in page and knows a user name can lock that name out for `SIGNIN_LOCKOUT_MINUTES` by guessing wrongly. That's the price of stopping password guessing; an administrator can still sign in from the server with `add-user.sh` if needed. Refusals are written to the audit log at most once a minute per name and address (or per address, once an address is over its limit), and container logs are capped at 30 MB each, so this can't fill the disk.
- **Visitor addresses through Docker.** nginx listens on IPv4. Visitors over IPv6, or connecting from the server itself, reach it through Docker's proxy and appear with a Docker address (172.16.0.0/12). They share one sign-in throttle, and must never be put in `VIEWER_NETWORKS`; the Setup page warns if they are.
- **Firewall.** Ports that Docker publishes bypass ufw rules on Ubuntu (firewalld on Rocky handles them). Limit who can reach the server with your network firewall, or set `LISTEN_ADDRESS`.
- **The Partner Console decides who is collected** when `TENANT_SOURCE=console`. Anyone who controls the console (or its tenant file) can hide customers from this dashboard or mark them unreadable, or change their Managed status through product codes. It can't make the dashboard send the Sophos token anywhere but Sophos. Other containers on the `partner-api` network can reach this dashboard's collector, which listens on no port.
- **Single sign-on** (Microsoft Entra ID) is planned, not built; local sign-in with MFA is used until then.

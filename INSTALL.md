# Installing the MSP Security Dashboard

This guide is written for someone who has never used Docker or Linux before. Go slowly, do one step at a time, and copy and paste the commands exactly. Nothing here can harm your Sophos account: the dashboard can only **read** from Sophos, never change anything.

**About 30 minutes** the first time, most of it waiting. Scripts do almost everything; you mostly copy, paste and answer questions. Have your phone handy for step 8.

---

## What you are setting up

A small website that runs on your Linux server. Every few minutes it downloads your customers' **cases** and **detections** from Sophos Central and shows them on two pages, most urgent first, marked **Managed** (customers on MSP Flex XDR or MDR) or **Monitor only**. A password-protected admin area lets you hide a customer or override whether they count as managed.

It runs in **Docker**, which keeps the website in its own sealed box on the server, so it doesn't interfere with anything else.

## What you need before you start

1. **The Linux server** in your data center, and a user name and password that can sign in to it and use `sudo` (run commands as administrator). This guide covers two kinds of Linux:
   - **Rocky Linux 9 or 10** (Red Hat family; AlmaLinux and Red Hat Enterprise Linux work the same way), or
   - **Ubuntu Server 22.04 or 24.04**.

   **Not sure which one you have?** After you connect in step 3, type `cat /etc/os-release` and look at the `NAME=` line. The scripts work out which one you have.
2. **The server's address**, for example `10.0.0.25`. Your network person can tell you.
3. **A computer on the same network** (Windows or Mac) to do the setup from and to view the dashboard.
4. **A phone** with Microsoft Authenticator or Google Authenticator (free), for signing in.
5. **The project's page on GitHub:** https://github.com/n8xja/msp-security-dashboard

---

## Step 1: Create a read-only Sophos API credential

The dashboard needs its own key to read from Sophos. Don't reuse a key you've shared anywhere else, and don't reuse the key from another tool: one key per job makes it easy to switch one off without breaking the others.

1. Sign in to **Sophos Central Partner** in your web browser.
2. Go to **Settings & Policies → API Credentials**. (Sophos sometimes moves this menu. If you can't find it, search the Sophos help for "API credentials".)
3. Click **Add Credential**.
4. **Name:** `Security dashboard`. **Role:** choose the **read-only** role (it's called something like *Partner Read-Only* or *Service Principal Read-Only*). Don't pick an admin role: the dashboard never needs one.
5. Click **Add**. Sophos shows a **Client ID** and a **Client Secret**.
6. Copy both into a Notepad window for now, and **don't save** that Notepad file. Close it without saving once you've finished step 7. **The secret is only shown once.** If you lose it, delete the credential and make a new one.
7. Write down **today's date**. Sophos keys stop working after 36 months, and the dashboard will remind you before then.

> Keep the secret private. Don't email it, don't paste it into a chat, and never put it on GitHub. In step 7 you paste it into a script that keeps it in a private settings file on the server.

---

## Step 2: (Nothing to do)

You'll download the project straight onto the server in step 5. All your own details (Sophos key, name, logo, colours) stay in files on the server that are never uploaded anywhere.

---

## Step 3: Connect to the server

You type commands to the server from your own computer.

**Windows:** click Start, type `PowerShell`, and open **Windows PowerShell**.
**Mac:** open **Terminal** (in Applications → Utilities).

Type this, putting in your own server user name and address, then press **Enter**:

```
ssh yourname@10.0.0.25
```

- If it asks *"Are you sure you want to continue connecting?"*, type `yes` and press Enter.
- Type your server password and press Enter. **Nothing appears while you type a password.** That's normal.

You're connected when the line ends with something like `yourname@servername:~$`. Every command from here on is typed in this window.

> **Tips:** to paste into this window, **right-click** (Windows) or press **Command+V** (Mac). If you're asked for a password after a command that starts with `sudo`, type your server password again.

---

## Step 4: Install Git

Git is the program that downloads the project from GitHub. Paste the line for your kind of Linux and press Enter. (Not sure which? Type `cat /etc/os-release` and look at the `NAME=` line.)

**Rocky Linux, AlmaLinux or Red Hat:**

```
sudo dnf install -y git
```

**Ubuntu:**

```
sudo apt-get update && sudo apt-get install -y git
```

If you're asked for a password, type your server password (nothing shows while you type) and press Enter. If you're asked `Is this ok [y/N]:`, type `y` and press Enter.

---

## Step 5: Download the project to the server (with Git)

### What Git and "cloning" are, in plain words

The project's files live on **GitHub**, a website for sharing software. **Git** is the program (installed in step 4) that copies them to your server. Copying a project from GitHub with Git is called **cloning**, and the copy on your server is a **clone**.

A clone isn't just a download. It remembers where it came from, so later one command (`bash update.sh`) can fetch the latest version without starting over. Your own settings, data and logos are kept separate and are never touched by an update.

You only clone once. After that, you update.

### 5.1 Make sure you're in your home folder

The clone goes into a new folder inside whichever folder you're currently in. Your **home folder** is the simplest place. Type:

```
cd ~
```

(`~` is short for "my home folder".) To see where you are, type `pwd`. It answers with something like `/home/yourname`.

### 5.2 Check that Git is installed

```
git --version
```

You should see something like `git version 2.43.0`. Any number is fine. If it says `command not found`, go back to step 4.

### 5.3 Clone the project

Paste this line exactly and press Enter:

```
git clone https://github.com/n8xja/msp-security-dashboard.git
```

**What you should see**, finishing in a few seconds:

```
Cloning into 'msp-security-dashboard'...
remote: Enumerating objects: ...
Receiving objects: 100% ...
Resolving deltas: 100% ...
```

The last line may differ slightly. What matters is that the `$` prompt comes back with no line starting with `fatal:`.

> **Is the project set to Private on GitHub?** Then the server has to sign in to GitHub first (once only): run `gh auth login` and answer with the arrow keys and Enter: **GitHub.com**, **HTTPS**, **Yes**, **Login with a web browser**. It shows an 8-character code (like `ABCD-1234`). On your own computer go to https://github.com/login/device, type the code and approve.
> Then run the `git clone` line above again.

### 5.4 Go into the project folder and look around

Cloning made a folder called `msp-security-dashboard`. Go into it:

```
cd msp-security-dashboard
```

List what's inside:

```
ls
```

You should see names including `INSTALL.md`, `README.md`, `app`, `install-docker.sh`, `setup.sh` and `probe-api.sh`. If you do, the clone worked.

> **Remember this:** every time you come back to the server, type `cd ~/msp-security-dashboard` first. All the commands in this guide are run from inside that folder.

### 5.5 If the clone didn't work

| What you see | What it means and what to do |
|---|---|
| `git: command not found` | Git isn't installed yet. Do step 4 again, then try 5.3. |
| `fatal: destination path 'msp-security-dashboard' already exists` | You've already cloned it. Nothing's wrong. Type `cd ~/msp-security-dashboard` and carry on. To get the newest version, use `bash update.sh`. |
| It asks for a `Username for 'https://github.com'` | GitHub couldn't find a public project at that address. Either the address has a typo (check it letter by letter; capital letters matter), or the project is private and you need the sign-in in the box under 5.3. Press **Ctrl + C** to cancel, fix it, and try again. |
| `fatal: repository '...' not found` | Same as above: a typo in the address, or a private project you haven't signed in to. |
| `Could not resolve host: github.com` or `Failed to connect` | The server can't reach the internet. Ask your network team to allow the server to reach `github.com` on port 443 (HTTPS). |
| `SSL certificate problem` | Your network inspects encrypted traffic. Ask your network team to add their certificate to the server, or to let `github.com` through without inspection. |

### Good to know about your clone

- **Don't edit the project's program files on the server.** Change things through `.env` and the `branding` folder, which updates never touch. If a program file was edited, `bash update.sh` may stop with a message about "local changes". To throw those edits away and match GitHub again, run `git checkout -- .` (your `.env`, data and branding are not affected, because Git doesn't track them).
- **To see which version you have:** `git log -1 --oneline` shows the latest change you have, with a short description.
- **To check for differences from GitHub:** `git status` should say `nothing to commit, working tree clean`.

---

## Step 6: Install Docker (one command)

From inside the project folder (`cd ~/msp-security-dashboard`), run:

```
sudo bash install-docker.sh
```

It works out which Linux you have, adds Docker's official software source, installs Docker, and starts it (and makes it start by itself after every reboot). It takes a few minutes and prints a lot of text; that's normal.

- **Rocky only:** if Podman (Red Hat's own container tool) is installed, the script asks whether anyone runs containers with it, because it has to remove it. If you're not sure, answer `y` to stop and ask your colleagues first.
- If it asks whether to accept a "GPG key", type `y` and press Enter. That's Docker's signature on its software.

**It worked when** the last lines say `Docker version ...`, `Docker Compose version ...` and `Docker is installed and running.`

> **About SELinux (Rocky):** leave it switched on. The project is built to work with it.

---

## Step 7: Answer the setup questions

```
bash setup.sh
```

(No `sudo` in front: the script asks for your server password itself when it needs it.)

It prepares the project's private folders, then asks these questions. Have your Client ID and Client Secret from step 1 ready.

| It asks | What to type |
|---|---|
| `1. Sophos API Client ID` | Paste the Client ID (right-click on Windows, **Command+V** on Mac), press Enter. |
| `2. Sophos API Client Secret` | Paste the Client Secret and press Enter. **Nothing appears while you paste.** That's on purpose. |
| `3. Date you created the API key` | Press Enter if it was today; otherwise type the date like `2026-12-03`. |
| `4. Time zone` | Press Enter if the suggestion is right; otherwise type yours, like `America/New_York`. |
| `5. Name shown at the top of the dashboard` | Your dashboard's name, for example `Alpha Secure Dashboard`. |
| `6. The server's name` | Press Enter to accept, or type the name people will use, like `dashboard.example.local`. |
| `6b. HTTPS port` and `HTTP port` | Press Enter to accept the suggestions. The script checks which ports are free: if this server also runs the Partner Console (which uses 443 and 80), it suggests 8443 and 8080 instead. Then the dashboard's address ends in `:8443`, for example `https://dashboard.example.local:8443`. |
| `7. Viewer networks` | The computers that may look at the cases and detections pages **without signing in**, such as a wallboard screen (`10.0.20.15`) or a whole network (`10.0.20.0/24`). Several are separated by commas. Type `none` if everyone should sign in. Keep this as small as you can: anyone at those addresses sees every customer's security cases. |
| `8. Use the Partner Console?` | `y` if this server also runs the MSP Partner Console (see "Customer list from the Partner Console" below). Then press Enter to accept its folder, and paste the key it tells you to make. **Nothing appears while you paste the key.** Type `n` if the server has no Partner Console: the customer list then comes from Sophos. |
| `Run the API probe first?` | `y` the very first time (see below), otherwise press Enter. |
| `Start (or restart) the dashboard now?` | Press Enter. |

Your answers go only into a settings file called `.env` on the server, which only you can read and which is never uploaded anywhere. **To change an answer later** (for example a new Sophos key, or another wallboard), run `bash setup.sh` again and press Enter to keep the others.

### Customer list from the Partner Console

If this server also runs the MSP Partner Console, the dashboard can read the customer list from the console instead of asking Sophos for it. Do these two things in the console's folder **before** question 8:

1. Turn its Tenant API on: in the console's `.env`, set `TENANT_API_ENABLED=true`, then run `bash start.sh` there.
2. Make a key for this dashboard, and copy it when it's shown (it's shown once):
   ```
   cd ~/msp-partner-console
   bash add-api-client.sh add security-dashboard
   cd ~/msp-security-dashboard
   ```

The key lasts a year. The console's **API clients** page warns before it expires; then run `bash add-api-client.sh rotate security-dashboard` there and `bash setup.sh` here to paste the new key.

### The API probe (optional, first time)

The probe asks Sophos what your read-only key can see and prints **only status codes, field names and categories**. It never prints customer names, IDs, case titles, device names or your secret, so it's safe to share. It ends with a line like `Result.... cases OK, detections OK`. To run it again any time: `sudo bash probe-api.sh`.

### The firewall probe (before turning on firewall monitoring)

Before turning on firewall monitoring, this check shows what your read-only key can see about firewalls:

```
cd ~/msp-security-dashboard
sudo bash probe-api.sh --firewalls
```

It reads your partner-wide firewall licence list, then up to 3 customers that have firewalls: their firewall list, a **firmware check** (which only asks which updates are available; it never starts one), group sync status and open firewall alerts. Like the other probe it prints **only status codes, field names, counts and category values** (for example `term`, `usage`, `approvedByCustomer`, or a firmware version number). It never prints customer names, firewall names, serial numbers, IDs or IP addresses. To find each customer's API address it reads the tenant list from Sophos once; the dashboard itself still takes its customer list from the Partner Console.

The last line looks like `Result.... licences OK, firewalls OK, firmware check OK, group sync OK, alerts OK`. The copy is saved in `probe-firewalls-output.txt`. Paste everything into the chat.

**What `firmware check NOT allowed` means:** your read-only key isn't allowed to ask about firmware updates. A read-only partner key has been enough so far; if yours says this, send us the output.

### The Sophos Fusion probe (before the move to the new API)

Sophos is moving customers to a new system called **Sophos Fusion**. Sophos says that once a customer has moved, the older addresses this dashboard reads still answer but have nothing new. This check shows what your read-only key can see in Fusion, and how many customers already have data there. It changes nothing in Sophos or on the dashboard:

```
cd ~/msp-security-dashboard
sudo bash probe-api.sh --fusion
```

It takes about 5 minutes, because it asks up to 60 customers slowly so the dashboard's own pulls aren't held up. It prints **only status codes, field names, counts and category values**. It never prints customer names, IDs, case titles or device names.

The last line looks like `Result.... Fusion cases OK, Fusion detections OK, customers with Fusion data 4 of 60 asked`. The copy is saved in `probe-fusion-output.txt`. Paste everything into the chat, also if it says `NOT reachable`: that answer is just as useful.

**The second Fusion check.** Once the first check says `OK`, this one compares the older API with Fusion for customers that have data in both:

```
cd ~/msp-security-dashboard
sudo bash probe-api.sh --fusion-compare
```

It takes about 15 minutes, with a few quiet minutes near the start while it asks every customer. It prints only counts and known category words, never names, IDs or titles. The last line looks like `Result.... customers with Fusion data 9, compared in full 8`. The copy is saved in `probe-fusion-compare-output.txt`.

### Turning on firewall monitoring

The firewall collector (`fw-collector`) reads your customers' firewalls: whether they're connected, high-availability (HA) faults, which firmware updates are available, and whether each is on Flex, term or trial licensing. It needs two things:

1. **The customer list from the Partner Console** (question 8 answered `y`). Firewalls are only read for customers the console lists. Sophos's own tenant list is never used for them.
2. **A read-only API key of its own.** Make a second key exactly as in **Step 1**, named `Security dashboard firewalls`, with the same **read-only** role. A separate key means you can replace or switch off either one without touching the other. (If you'd rather not, setup lets you type `same` to reuse the first key.)

Then run `bash setup.sh` again. Press **Enter** to keep your earlier answers, and at question 9 answer `y`, then paste the new key's Client ID, its secret, and the date you made it. Setup restarts the dashboard.

**What to check:**
- `bash status.sh` lists `fw-collector` as running. Its recent lines say "Firewall collector started".
- After a few minutes, **Data status** shows rows for **Firewall licences**, **Firewalls** and **Firmware updates**, each with a time under "Last successful pull". Customers Sophos refused are listed under "skipped", with "firewalls" in the What column.
- `bash show-firewall.sh SERIAL` (a serial number from Sophos Central) prints everything stored about that firewall: connection, HA, the firmware updates offered, and its licences (Flex, term or trial). The output contains the firewall's public addresses, so treat it as confidential.

Then open the **Firewalls** page (in the menu under Dashboard) and **Admin → Firewalls** (needs the Firewall manager role).

---

## Step 8: Create your administrator account

The first time the dashboard starts, it asks for your user name and walks you through this. (To add more people later: `bash add-user.sh theirname`.)

1. **User name:** for example your first name, in lower case, no spaces.
2. **Roles:** the first account is asked "Give every role, including Super admin?" Press **Enter** (yes) for yourself. For everyone after that you'll see a numbered list of roles: type the numbers they need, for example `1,3`, or just press **Enter** for view-only. You can change roles later on **Admin → Users and roles**.
3. **Password:** 12 characters or more. Nothing shows while you type. Type it twice.
4. **Authenticator app:** every account needs one, so a stolen password alone isn't enough.
   - On your phone, open **Microsoft Authenticator** or **Google Authenticator** (free in the app store).
   - Tap **+** (Add account), then **Scan a QR code**, and point the phone at the square pattern on the screen.
   - Can't scan? Choose "Enter a setup key" and type the key shown under the pattern.
   - Type the 6-digit code the app now shows, and press Enter.
5. **Recovery codes:** ten codes appear. **Write them down or print them now** and keep them somewhere safe. Each one works once instead of the app code if your phone is lost. They are not shown again.

| To do this | Run |
|---|---|
| Add a person | `bash add-user.sh pat` |
| Change someone's password | `bash add-user.sh --password pat` |
| New phone or lost phone | `bash add-user.sh --reset-mfa pat` |
| Remove a person | `bash add-user.sh --remove pat` |
| List everyone | `bash add-user.sh --list` |
| Change someone's roles (also works if no super admin can sign in) | `bash add-user.sh --roles pat` |

---

## Step 9: Open the dashboard

At the end, `start.sh` prints the address, for example:

```
Open  https://10.0.0.25  in a web browser
```

Type that into a browser on a computer on your network.

- **The first time,** the browser warns that the connection "is not private" or the certificate "is not trusted". That's expected: the dashboard made its own certificate. Click **Advanced**, then **Proceed** (or **Accept the risk and continue**). To get rid of the warning for good, see **"Using a certificate from your own CA"** below.
- **Can't reach it at all from another computer?** The server's firewall is probably blocking it. Run `bash open-firewall.sh` and try again.
- On a **viewer network** (question 7) you go straight to the Open cases page. Everywhere else, sign in with your user name, password and the 6-digit code from your phone.
- The first pull of all your customers takes a few minutes. The **Data status** page shows when each pull last finished.

**What to check on the real system the first time:**
1. **Data status:** tenants, cases and detections each show a time under "Last successful pull". The "skipped" list names customers Sophos refused, and why. Under the table, "Customer list comes from" says **Partner Console** if you answered `y` to question 8, and the number of customers matches the console.
2. **Admin → Customers:** pick three customers you know. Check that the "Automatic" column says Managed for the MDR or XDR Flex ones and Monitor only for Term ones. If one is wrong, set the Override and tell us which product it has.
3. **Open cases:** compare one customer with Sophos Central. The same open cases should show, with the same severity.
4. **Detections:** compare one detection's severity word with what Sophos Central shows. If the bands are off, they can be changed (`DETECTION_SEVERITY_BANDS` in CUSTOMIZING.md).

---

## Everyday use

All commands are run from the project folder: first type `cd ~/msp-security-dashboard`.

| To do this | Run |
|---|---|
| Start, or apply changed settings | `bash start.sh` |
| Stop | `bash stop.sh` |
| See whether it's running, and the latest messages | `bash status.sh` |
| Change the Sophos key, time zone, name or viewer networks | `bash setup.sh` |
| Get the newest version (including security fixes) | `bash update.sh`, then `bash setup.sh` if the update notes mention new settings |
| See the audit log | `bash audit.sh` |
| Check nobody has tampered with the audit log | `bash audit.sh verify` |
| See everything stored about one customer | `bash show-tenant.sh "part of their name"` (confidential output) |
| See everything stored about one firewall | `bash show-firewall.sh SERIAL` (confidential output) |
| Check what the Sophos key can reach | `sudo bash probe-api.sh` |

The dashboard starts by itself after the server reboots.

### Putting a wallboard on a TV

There are two wallboard pages (three with firewall monitoring on), one per screen:

- `https://<server address>/wall-cases`: open cases, by customer
- `https://<server address>/wall-detections`: detections from the last 24 hours, by customer
- `https://<server address>/wall-firewalls`: firewalls that need attention (only when firewall monitoring is on)

1. Give the TV's computer (or stick) a fixed address on your network, for example `10.0.20.15`.
2. Run `bash setup.sh` and add that address at question **7. Viewer networks**. This lets that one screen show the pages **without signing in**. Then `bash start.sh`.
3. On the TV's computer, open the address in a browser in kiosk (full-screen) mode. For example Chrome or Edge: `chrome --kiosk https://<server address>/wall-cases`. If you're still using the self-signed certificate, accept its warning once first, or install your own CA's certificate on the TV computer (see "Using a certificate from your own CA").
4. Leave it. The page updates itself every 30 seconds and needs no clicks.

A screen that is **not** on the viewer list gets the sign-in page instead, and is signed out again after `SESSION_IDLE_MINUTES` without a click, so kiosk screens must be on the list. **Never sign in on a TV**: the wallboards have no menu, so there is no Sign out button there. Signed-in people also find the wallboards in the menu under **Wallboard (TV screens)**.

The Cases wall shows the same cases the Cases page starts with (Admin → Columns and labels, "The Open cases page starts with"), and uses the names set there for the Customer and Group columns and the Managed / Monitor only words.

### What the audit log records

Every sign-in, failed sign-in and lockout, sign-out, account change, hidden or shown customer, managed override, column or label change, and "Pull now" request, with who, when and from which address. Look for: many "sign-in failed" lines for one user name or from one address (someone guessing passwords), sign-ins at odd hours, or customer changes nobody remembers making. Entries are kept for good; `bash audit.sh verify` says whether any line in the middle was changed or removed. It can't tell if the newest lines were cut off, so entries made by the dashboard are also copied to its container log: `sudo docker compose logs web collector | grep AUDIT` shows the recent ones.

---

## Using a certificate from your own CA

1. Get a certificate and private key for the server's name from your CA, as two files in PEM format (text files starting with `-----BEGIN`).
2. Copy them into the project's `certs` folder, named exactly `server.crt` (the certificate, with any intermediate certificates after it) and `server.key` (the private key):

   ```
   sudo cp yourcert.crt ~/msp-security-dashboard/certs/server.crt
   sudo cp yourkey.key ~/msp-security-dashboard/certs/server.key
   sudo chmod 600 ~/msp-security-dashboard/certs/server.key
   ```

3. Run `bash start.sh`. The dashboard uses them from now on.

---

## Opening ports in the server's firewall

`bash open-firewall.sh` opens the dashboard's ports (443 and 80, or whatever `HTTPS_PORT` and `HTTP_PORT` say) in firewalld (Rocky) or ufw (Ubuntu). Port 80 only redirects to the secure address. On Ubuntu, Docker opens its ports past ufw by itself, so ufw can't be used to close the dashboard off; use your network firewall, or `LISTEN_ADDRESS` in `.env`. To close a port you no longer use: `bash open-firewall.sh --close 8443`.

---

## What's backed up, and what isn't

Back up these from the project folder: `.env` (your settings and Sophos secret: keep the backup private), `data/` (users, audit log, the database) and `certs/`. Everything else comes from GitHub. The database can be rebuilt from Sophos at any time (only the history older than Sophos keeps would be lost), but `data/users.json` and `data/audit.log` cannot.

---

## If something goes wrong

| What you see | What it means and what to do |
|---|---|
| `Settings problem: SOPHOS_CLIENT_ID is missing` | Run `bash setup.sh` again and paste the ID. |
| `Sign-in to Sophos failed (HTTP 400 ...)` or `(HTTP 401 ...)` | The ID or secret is wrong, has a space in it, or the key was deleted. Run `bash setup.sh` again and paste them carefully. If in doubt, make a new key (step 1). |
| `These credentials belong to a tenant, not a partner` | The key was made inside one customer's Sophos Central, not in Sophos Central **Partner**. Make a new one in Partner (step 1). |
| A customer listed as skipped with `HTTP 403` | Sophos refused that customer. Usually they turned off partner access, or have no XDR, EDR or MDR (needed for detections). It's tried again at every pull. |
| A wallboard TV shows the sign-in page | That screen's address isn't in the viewer networks. The sign-in page shows, at the bottom, the address the dashboard sees for that screen. Add it with `bash setup.sh` (question 7), then `bash start.sh`. |
| A wallboard shows a red **Not up to date** banner | The last pull is overdue. Open Data status (signed in) and see "If something goes wrong" for the message shown there. |
| `permission denied while trying to connect to the Docker daemon` | You left out `sudo` in front of a command that needs it, such as `sudo bash probe-api.sh`. |
| `Please run this without sudo` | Run the same command again without `sudo` in front. |
| `The settings file (.env) belongs to another user` | Run the `sudo chown` line it prints, then `bash setup.sh` again. |
| `Network error calling Sophos` | The server can't reach Sophos. Ask your network team to allow `id.sophos.com`, `api.central.sophos.com` and `*.central.sophos.com` on port 443. |
| While building: `SSL: CERTIFICATE_VERIFY_FAILED` | Your network inspects encrypted traffic, so the build can't download its parts. Ask your network team to let the server reach `pypi.org`, `files.pythonhosted.org` and `registry-1.docker.io` without inspection. |
| `network partner-api declared as external, but could not be found` | The Partner Console's Tenant API is off. Set `TENANT_API_ENABLED=true` in the console's `.env` and run `bash start.sh` in the console's folder, then here. Or run `bash setup.sh` and answer `n` to question 8. |
| Data status: "Partner Console unreachable" or "more than 48 hours old" | The dashboard keeps using the customer list it already has. Check the console with `bash status.sh` in its folder. |
| Data status: "Tenant API answered 401" | The key is wrong, expired or revoked. Make a new one (`bash add-api-client.sh add security-dashboard` in the console's folder) and run `bash setup.sh` here. |
| Data status: "product codes ... read from Sophos" | Normal until the Partner Console's Tenant API sends product codes itself. Nothing to do. |
| Data status: "without product codes" | Neither the console nor Sophos gave product codes for those customers, so they keep the Managed status they had. Check the Sophos key with `bash status.sh`; set an Override on Admin → Customers if one is wrong. |
| `failed to bind host port ... address already in use` or `Port 80 (HTTP_PORT) is already used` | Another program, often the Partner Console, already uses that port. Run `bash setup.sh`, press Enter at each question until 6b, and accept the free ports it suggests. Then run `bash open-firewall.sh` so other computers can reach the new port. |
| `Docker is not installed yet` | Run `sudo bash install-docker.sh` (step 6). |
| The browser says "This site can't be reached" | Check `bash status.sh` shows `proxy` and `web` as running. Then run `bash open-firewall.sh`. |
| The page shows "Pull overdue" in amber | The collector is stuck or Sophos is refusing it. Run `bash status.sh` and look at the last lines from the collector. |
| "That user name, password and code did not match" | Check the phone's clock is set automatically (the code depends on it), and use the newest code. Five failures lock the user name for 15 minutes. |
| Lost phone | On the server: `bash add-user.sh --reset-mfa yourname`, or sign in with one of your recovery codes instead of the app code. |
| `Too many failed sign-ins` | Wait the time shown. If it wasn't you, check `bash audit.sh`. |
| `That code has already been used` | Each authenticator code works once. Wait for the app to show the next code (up to 30 seconds) and sign in again. |

---

## Appendix: installing Docker by hand

Only needed if `install-docker.sh` (step 6) stopped with an error you can't fix. First check which Linux you have:

```
cat /etc/os-release
```

- If the `NAME=` line says **Rocky Linux**, **AlmaLinux** or **Red Hat**, follow **A**.
- If it says **Ubuntu**, follow **B**.

Paste **one box at a time** and press Enter after each. Wait until the `$` prompt comes back before pasting the next one. Some boxes take a few minutes and print a lot of text; that's normal. If you're asked `Is this ok [y/N]:`, type `y` and press Enter.

### A. Rocky Linux 9 or 10 (and other Red Hat family)

**1. Install the basic tools** (Git, the nano text editor, and the add-on that manages software sources):

```
sudo dnf install -y git nano dnf-plugins-core
```

**2. Remove Podman,** Red Hat's own container tool, which clashes with Docker. If it says *"No packages marked for removal"*, that's fine.

```
sudo dnf remove -y podman runc buildah
```

> If someone already runs other containers on this server with Podman, stop and ask them first. This removes it.

**3. Add Docker's official software source:**

```
sudo dnf config-manager --add-repo https://download.docker.com/linux/rocky/docker-ce.repo
```

> **Red Hat Enterprise Linux or AlmaLinux:** use `https://download.docker.com/linux/rhel/docker-ce.repo` instead.

**4. Install Docker:**

```
sudo dnf install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

If it asks whether to accept a "GPG key", type `y` and press Enter. That's Docker's signature on its software.

**5. Start Docker, and have it start by itself after every reboot:**

```
sudo systemctl enable --now docker
```

**6. Install the GitHub tool:**

```
sudo dnf config-manager --add-repo https://cli.github.com/packages/rpm/gh-cli.repo
```

```
sudo dnf install -y gh --repo gh-cli
```

**7. Open the server's firewall for the dashboard.** Rocky has a firewall switched on by default, and it would block the web page.

```
sudo firewall-cmd --permanent --add-service=https --add-service=http
```

```
sudo firewall-cmd --reload
```

Both should answer `success`.

> These two lines open the standard web ports (443 and 80). The dashboard uses them.

> **About SELinux:** Rocky has an extra security layer called SELinux that is switched on. Leave it on. The project is built to work with it.

Now skip down to **"Check it worked"** below.

### B. Ubuntu 22.04 or 24.04

Paste one box at a time.

**1. Basic tools:**

```
sudo apt-get update && sudo apt-get install -y ca-certificates curl git nano
```

**2. Docker's signing key:**

```
sudo install -m 0755 -d /etc/apt/keyrings && sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc && sudo chmod a+r /etc/apt/keyrings/docker.asc
```

**3. Docker's software source:**

```
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" | sudo tee /etc/apt/sources.list.d/docker.list
```

**4. Install and start Docker:**

```
sudo apt-get update && sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin && sudo systemctl enable --now docker
```

### Check it worked (both kinds of Linux)

```
sudo docker --version
```

You should see something like `Docker version 29...`. Any version number is fine.

```
sudo docker compose version
```

You should see something like `Docker Compose version v2...`.

---


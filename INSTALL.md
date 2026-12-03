# Installing the MSP Security Dashboard

This guide is written for someone who has never used Docker or Linux before. Go slowly, do one step at a time, and copy and paste the commands exactly. Nothing here can harm your Sophos account: the dashboard can only **read** from Sophos, never change anything.

> **This project is still being built.** Today this guide takes you as far as the **API probe** (step 7), a short check of what your Sophos key can see. The dashboard itself comes next, and this guide will grow with it.

**About 45 minutes** the first time. Most of that is waiting.

---

## What you are setting up

A small website that runs on your Linux server. Every few minutes it downloads your customers' **cases** and **detections** from Sophos Central and shows them on two pages, most urgent first, marked **Managed** (customers on MSP Flex XDR or MDR) or **Monitor only**. A password-protected admin area lets you hide a customer or override whether they count as managed.

It runs in **Docker**, which keeps the website in its own sealed box on the server, so it doesn't interfere with anything else.

## What you need before you start

1. **The Linux server** in your data center, and a user name and password that can sign in to it and use `sudo` (run commands as administrator). This guide covers two kinds of Linux:
   - **Rocky Linux 9 or 10** (Red Hat family; AlmaLinux and Red Hat Enterprise Linux work the same way), or
   - **Ubuntu Server 22.04 or 24.04**.

   **Not sure which one you have?** After you connect in step 3, type `cat /etc/os-release` and look at the `NAME=` line. Only step 4 is different between them; every other step is the same.
2. **The server's address**, for example `10.0.0.25`. Your network person can tell you.
3. **A computer on the same network** (Windows or Mac) to do the setup from.
4. **The project's page on GitHub:** https://github.com/n8xja/msp-security-dashboard

---

## Step 1: Create a read-only Sophos API credential

The dashboard needs its own key to read from Sophos. Don't reuse a key you've shared anywhere else, and don't reuse the key from another tool: one key per job makes it easy to switch one off without breaking the others.

1. Sign in to **Sophos Central Partner** in your web browser.
2. Go to **Settings & Policies → API Credentials**. (Sophos sometimes moves this menu. If you can't find it, search the Sophos help for "API credentials".)
3. Click **Add Credential**.
4. **Name:** `Security dashboard`. **Role:** choose the **read-only** role (it's called something like *Partner Read-Only* or *Service Principal Read-Only*). Don't pick an admin role: the dashboard never needs one.
5. Click **Add**. Sophos shows a **Client ID** and a **Client Secret**.
6. Copy both into a Notepad window for now, and **don't save** that Notepad file. Close it without saving once the values are in `.env` (step 6). **The secret is only shown once.** If you lose it, delete the credential and make a new one.
7. Write down **today's date**. Sophos keys stop working after 36 months, and the dashboard will remind you before then.

> Keep the secret private. Don't email it, don't paste it into a chat, and never put it on GitHub. In step 6 it goes into a settings file on the server only.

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

## Step 4: Install Docker and Git

First check which Linux you have:

```
cat /etc/os-release
```

- If the `NAME=` line says **Rocky Linux**, **AlmaLinux** or **Red Hat**, follow **4A**.
- If it says **Ubuntu**, follow **4B**.

Paste **one box at a time** and press Enter after each. Wait until the `$` prompt comes back before pasting the next one. Some boxes take a few minutes and print a lot of text; that's normal. If you're asked `Is this ok [y/N]:`, type `y` and press Enter.

### 4A. Rocky Linux 9 or 10 (and other Red Hat family)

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

> These two lines open the standard web ports (443 and 80). The dashboard will use them once it is built.

> **About SELinux:** Rocky has an extra security layer called SELinux that is switched on. Leave it on. The project is built to work with it.

Now skip down to **"Check it worked"** below.

### 4B. Ubuntu 22.04 or 24.04

**1. Install Docker.** This downloads Docker's official installer:

```
curl -fsSL https://get.docker.com | sudo sh
```

**2. Install Git and the GitHub tool:**

```
sudo apt-get update && sudo apt-get install -y git gh
```

**3. If your Ubuntu firewall is switched on,** let the dashboard through (it's harmless if the firewall is off):

```
sudo ufw allow 443/tcp && sudo ufw allow 80/tcp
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

You should see something like `git version 2.43.0`. Any number is fine. If it says `command not found`, go back to step 4 and run the line that installs Git.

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

You should see names including `INSTALL.md`, `README.md`, `app`, `docker-compose.yml`, `setup.sh` and `probe-api.sh`. If you do, the clone worked.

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

## Step 6: Put in your settings

Run the preparation script:

```
bash setup.sh
```

It creates a settings file called `.env`, and the private folders `data` and `certs`. It may ask for your server password (that's the `sudo` inside it).

Open the settings file in the simple text editor **nano**:

```
nano .env
```

Use the **arrow keys** to move (the mouse doesn't work here):

1. Go to the line `SOPHOS_CLIENT_ID=paste-the-client-id-here`. Delete `paste-the-client-id-here` and paste your Client ID from step 1 in its place. (To paste: **right-click** on Windows, **Command+V** on Mac.)
2. Do the same on the `SOPHOS_CLIENT_SECRET=` line with your Client Secret.
3. On the `SOPHOS_CREDENTIAL_CREATED=` line, type the date from step 1 like this: `2026-12-03`.
4. Change `TZ=UTC` to your time zone, for example `TZ=America/New_York`.
5. Make sure there are **no spaces** around any `=` sign.
6. **Save:** press **Ctrl + O**, then **Enter**.
7. **Exit:** press **Ctrl + X**.

---

## Step 7: Run the API probe

The probe asks Sophos what your read-only key can see: your tenant list, and the licences, cases and detections of one customer. It **only prints status codes, field names and categories** (like "severity: high 3"). It never prints customer names, IDs, case titles, device names or your secret: anything that doesn't look like a plain Sophos code word is shown as `<other>`. So the result is safe to share.

```
sudo bash probe-api.sh
```

The first time, it spends a minute or two building, then prints a report that starts like this:

```
MSP Security Dashboard: API probe
1. Sign-in to Sophos.............. OK
2. Who am I....................... OK (partner)
3. Tenant list.................... OK, 87 tenants
```

and ends with a line like:

```
Result............................ cases OK, detections OK
```

A copy is saved in a file called `probe-output.txt` in the project folder. To show it again later: `cat probe-output.txt`.

**What to do with it:** copy everything from `MSP Security Dashboard: API probe` down to the `Result` line, and paste it into the project chat.

**Want to test one particular customer?** Find their tenant ID in Sophos Central, put it on the `PROBE_TENANT_ID=` line in `.env` (step 6 shows how to edit), and run the probe again. Normally the probe picks a customer for you: an active Flex customer you manage.

### If the probe didn't work

| What you see | What it means and what to do |
|---|---|
| `Settings problem: SOPHOS_CLIENT_ID is missing` | The ID wasn't pasted into `.env`. Do step 6 again. |
| `Sign-in to Sophos failed (HTTP 400 ...)` or `(HTTP 401 ...)` | The ID or secret is wrong, has a space in it, or the credential was deleted. Check `.env` (step 6). If in doubt, make a new credential (step 1). |
| `These credentials belong to a tenant, not a partner` | The key was made inside one customer's Sophos Central, not in Sophos Central **Partner**. Make a new one in Partner (step 1). |
| `Cases ... FAILED: HTTP 403` | Sophos refused this customer. Usually the customer has turned off partner access, or doesn't have XDR or MDR. The probe tries up to three customers before giving up. Paste the output into the chat either way. |
| `permission denied while trying to connect to the Docker daemon` | You left out `sudo` at the start. Run `sudo bash probe-api.sh`. |
| `Network error calling Sophos` | The server can't reach Sophos. Ask your network team to allow `id.sophos.com`, `api.central.sophos.com` and `*.central.sophos.com` on port 443. |
| `The settings file (.env) doesn't exist yet` | Run `bash setup.sh` first (step 6). |
| While building: `SSL: CERTIFICATE_VERIFY_FAILED` or `self-signed certificate in certificate chain` | Your network inspects encrypted traffic, so the build can't download its Python parts. Ask your network team to let the server reach `pypi.org` and `files.pythonhosted.org` without inspection. |

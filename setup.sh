#!/bin/bash
# One-time preparation, and the place to change your Sophos key later.
# Asks you a few questions and writes the answers into the settings file (.env).
# Safe to run again: press Enter to keep any answer you gave before.
#
#   bash setup.sh
set -eo pipefail
cd "$(dirname "$0")"

if [ "$(id -u)" -eq 0 ]; then
  echo "Please run this without sudo:  bash setup.sh   (it asks for sudo itself where needed)"
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is not installed yet. Run this first:  sudo bash install-docker.sh"
  exit 1
fi

# Hidden answers can't use the line editor (read -e), so apply Backspace / Delete here: on some
# terminals the key arrives as a ^H or ^? character instead of erasing.
erase_keys() {
  local in="$1" out="" c i
  for ((i = 0; i < ${#in}; i++)); do
    c="${in:i:1}"
    if [[ "$c" == $'\b' || "$c" == $'\x7f' ]]; then out="${out%?}"; else out+="$c"; fi
  done
  printf '%s' "$out"
}

# --- Folders -----------------------------------------------------------------
mkdir -p data certs branding
# The dashboard runs as user number 10001 inside its containers; let it write its data folder.
# Only that user (and root) can read it: it will hold your customers' security data.
if [ "$(stat -c %u:%a data)" != "10001:700" ]; then
  sudo chown -R 10001:10001 data
  sudo chmod 700 data
fi
# The certificate's private key: readable by the server's administrator only
chmod 700 certs 2>/dev/null || sudo chmod 700 certs

# --- Settings file -------------------------------------------------------------
umask 077
if [ ! -f .env ]; then
  install -m 600 .env.example .env
  echo "Created the settings file (.env)."
fi
if [ ! -O .env ]; then
  echo "The settings file (.env) belongs to another user (perhaps setup.sh was run with sudo once)."
  echo "Fix it with:  sudo chown $USER .env   then run  bash setup.sh  again."
  exit 1
fi
chmod 600 .env

# Read a setting's current value from .env
current() { grep -E "^$1=" .env | tail -1 | cut -d= -f2- || true; }

# Write a setting into .env without the shell ever interpreting the value
tmp=""
trap 'rm -f "$tmp"' EXIT   # never leave a temporary copy of the settings behind
set_value() {
  tmp=$(mktemp .env.XXXXXX)
  KEY="$1" VALUE="$2" awk '
    BEGIN { k = ENVIRON["KEY"]; v = ENVIRON["VALUE"]; done = 0 }
    index($0, k "=") == 1 { print k "=" v; done = 1; next }
    { print }
    END { if (!done) print k "=" v }' .env > "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" .env
  tmp=""
}

# Settings added in newer versions: copy any missing lines (with their
# defaults) from .env.example, without touching the ones you already have.
added=0
while IFS= read -r line; do
  key="${line%%=*}"
  if [[ "$line" =~ ^[A-Z_]+= ]] && ! grep -qE "^${key}=" .env; then
    printf '%s\n' "$line" >> .env
    added=$((added + 1))
  fi
done < .env.example
[ "$added" -gt 0 ] && echo "Added $added new setting(s) to .env with their default values."

echo
echo "A few questions. Your answers go only into .env on this server."
echo "Press Enter to keep the value shown in [brackets]."
echo

# 1. Client ID
old=$(current SOPHOS_CLIENT_ID)
[[ "$old" == paste-the-client* ]] && old=""
while true; do
  read -e -r -p "1. Sophos API Client ID${old:+ [keep current]}: " answer
  answer="${answer//[[:space:]]/}"
  if [ -z "$answer" ] && [ -n "$old" ]; then break; fi
  if [[ "$answer" =~ ^[A-Za-z0-9-]{8,80}$ ]]; then set_value SOPHOS_CLIENT_ID "$answer"; break; fi
  echo "   That doesn't look like a Client ID. Copy it again from Sophos Central (step 1 in INSTALL.md)."
done

# 2. Client secret (not shown on screen while you paste it)
old=$(current SOPHOS_CLIENT_SECRET)
[[ "$old" == paste-the-client* ]] && old=""
while true; do
  read -r -s -p "2. Sophos API Client Secret (nothing shows while you paste)${old:+ [keep current]}: " answer
  echo
  answer=$(erase_keys "$answer")
  answer="${answer//[[:space:]]/}"
  if [ -z "$answer" ] && [ -n "$old" ]; then break; fi
  if [[ "$answer" =~ ^[A-Za-z0-9._~+/=-]{8,200}$ ]]; then
    set_value SOPHOS_CLIENT_SECRET "$answer"
    echo "   Secret saved."
    break
  fi
  echo "   That doesn't look like a Client Secret. Copy it again from where you noted it."
done

# 3. The date the key was made
old=$(current SOPHOS_CREDENTIAL_CREATED)
default="${old:-$(date +%F)}"
while true; do
  read -e -r -p "3. Date you created the API key, like 2026-12-03 [$default]: " answer
  answer="${answer:-$default}"
  if [[ "$answer" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && [ "$(date -d "$answer" +%F 2>/dev/null)" = "$answer" ]; then set_value SOPHOS_CREDENTIAL_CREATED "$answer"; break; fi
  echo "   Please type it as year-month-day, for example 2026-12-03."
done

# 4. Time zone
old=$(current TZ)
detected=$(timedatectl show -p Timezone --value 2>/dev/null || true)
if [ -z "$old" ] || [ "$old" = "UTC" ]; then default="${detected:-UTC}"; else default="$old"; fi
while true; do
  read -e -r -p "4. Time zone for times on screen, like America/New_York [$default]: " answer
  answer="${answer:-$default}"
  if [[ "$answer" =~ ^[A-Za-z0-9_+/-]{1,60}$ ]] && { [ "$answer" = "UTC" ] || [ -f "/usr/share/zoneinfo/$answer" ]; }; then
    set_value TZ "$answer"; break
  fi
  echo "   Unknown time zone. Examples: America/New_York, America/Chicago, Europe/London."
done

# 5. Dashboard name
old=$(current BRAND_NAME)
read -e -r -p "5. Name shown at the top of the dashboard [${old:-MSP Security Dashboard}]: " answer
answer="${answer:-${old:-MSP Security Dashboard}}"
answer="${answer//[^A-Za-z0-9 .&()-]/}"
set_value BRAND_NAME "${answer:0:60}"

# 6. Server name (for the certificate)
old=$(current SERVER_NAME)
[ "$old" = "security-dashboard" ] && old=""
default="${old:-$(hostname -f 2>/dev/null || hostname)}"
while true; do
  read -e -r -p "6. The server's name as people will type it in a browser [$default]: " answer
  answer="${answer:-$default}"
  if [[ "$answer" =~ ^[A-Za-z0-9.-]{1,253}$ ]]; then set_value SERVER_NAME "$answer"; break; fi
  echo "   Letters, numbers, dots and dashes only, for example dashboard.example.local"
done

# 6b. Web ports (another program, such as the Partner Console, may already use 443 or 80)
source ./ports.sh
echo "6b. Web ports. Checking which ones are free on this server..."
for kind in HTTPS HTTP; do
  if [ "$kind" = HTTPS ]; then inside=443; candidates="443 8443 9443 10443"; else inside=80; candidates="80 8080 8081 8880"; fi
  old=$(current ${kind}_PORT)
  old="${old:-$inside}"
  if ! port_taken "$old" "$inside"; then default="$old"; else default=$(first_free_port "$inside" $candidates); fi
  [ "$old" != "$default" ] && echo "   Port $old is already used by $(port_user "$old")."
  while true; do
    label="secure web port (https)"; [ "$kind" = HTTP ] && label="plain web port (only redirects to https)"
    read -e -r -p "   ${kind} port, the ${label} [${default}]: " answer
    answer="${answer:-$default}"
    if ! [[ "$answer" =~ ^[0-9]{1,5}$ ]] || [ "$answer" -lt 1 ] || [ "$answer" -gt 65535 ]; then
      echo "   Please type a number from 1 to 65535."; continue
    fi
    if [ "$kind" = HTTP ] && [ "$answer" = "$(current HTTPS_PORT)" ]; then
      echo "   That's the https port. Choose a different one."; continue
    fi
    if port_taken "$answer" "$inside"; then
      echo "   Port $answer is already used by $(port_user "$answer"). Choose another, for example $(first_free_port "$inside" $candidates)."
      continue
    fi
    set_value ${kind}_PORT "$answer"; break
  done
done

# 7. Who may view without signing in
docker_overlap() {     # true if any entry overlaps Docker's 172.16.0.0/12
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import ipaddress,sys
d=ipaddress.ip_network("172.16.0.0/12")
for e in sys.argv[1].split(","):
    try:
        n=ipaddress.ip_network(e,strict=False)
    except ValueError:
        continue
    if n.version==4 and n.overlaps(d):
        sys.exit(0)
sys.exit(1)' "$1"
    return
  fi
  local e
  IFS=',' read -ra _entries <<< "$1"
  for e in "${_entries[@]}"; do
    [[ "$e" =~ ^172\.(1[6-9]|2[0-9]|3[01])\. || "$e" =~ ^(0\.0\.0\.0|172\.0\.0\.0)/ ]] && return 0
  done
  return 1
}
old=$(current VIEWER_NETWORKS)
echo "7. Which computers may VIEW the cases and detections pages without signing in?"
echo "   Type address ranges separated by commas (for example a wallboard: 10.0.20.15,"
echo "   or a whole network: 10.0.20.0/24). Type  none  so everyone must sign in."
while true; do
  read -e -r -p "   Viewer networks [${old:-none}]: " answer
  answer="${answer:-${old:-none}}"
  answer="${answer//[[:space:]]/}"
  [ "$answer" = "none" ] && answer=""
  if [ -n "$answer" ] && ! [[ "$answer" =~ ^[0-9a-fA-F.:/,]{3,500}$ ]]; then
    echo "   That doesn't look like addresses. Example: 10.0.20.0/24,10.0.30.15"
    continue
  fi
  if docker_overlap "$answer"; then
    echo "   Not allowed: that includes Docker's own addresses (172.16.0.0 to 172.31.255.255)."
    echo "   Visitors over IPv6, or from the server itself, can appear with those addresses, so they"
    echo "   would see every customer without signing in. Use your office's real addresses instead."
    continue
  fi
  set_value VIEWER_NETWORKS "$answer"; break
done

# 8. Where the customer list comes from
old=$(current TENANT_SOURCE)
echo "8. Customer list: does this server also run the MSP Partner Console with its Tenant API on?"
echo "   If yes, the dashboard reads the customer list from it instead of from Sophos."
# Suggest yes when the console is found next to this project, or was chosen before
default="n"
if [ "$old" = "console" ] || [ -f "$HOME/msp-partner-console/api-certs/api-ca.crt" ]; then default="y"; fi
read -e -r -p "   Use the Partner Console? [${default^^}/$([ "$default" = y ] && echo n || echo y)] " answer
answer="${answer:-$default}"
if [[ "$answer" =~ ^[Yy] ]]; then
  old=$(current PARTNER_CONSOLE_DIR)
  default="${old:-$HOME/msp-partner-console}"
  while true; do
    read -e -r -p "   The Partner Console's folder [$default] (or n to use Sophos instead): " answer
    answer="${answer:-$default}"
    if [[ "$answer" =~ ^[Nn]$ ]]; then break; fi
    if [[ "$answer" =~ ^/[A-Za-z0-9._/-]{1,250}$ ]] && [ -f "$answer/api-certs/api-ca.crt" ]; then break; fi
    echo "   No api-certs/api-ca.crt there. Check the folder, and that TENANT_API_ENABLED=true in the"
    echo "   console's .env and it has been restarted (bash start.sh in the console's folder)."
  done
fi
if [[ "$answer" =~ ^/ ]] && [ -f "$answer/api-certs/api-ca.crt" ]; then
  perm=$(stat -c %A "$answer/api-certs/api-ca.crt")
  if [ "${perm:7:1}" != "r" ]; then
    echo "   Note: making api-ca.crt readable by the dashboard (it is a public certificate, no secret)."
    sudo chmod a+r "$answer/api-certs/api-ca.crt"
  fi
  set_value PARTNER_CONSOLE_DIR "$answer"
  old=$(current TENANT_API_KEY)
  echo "   In the console's folder, make a key for this dashboard (once):"
  echo "       bash add-api-client.sh add security-dashboard"
  while true; do
    read -r -s -p "   Paste that key (nothing shows while you paste)${old:+ [keep current]}: " answer
    echo
    answer=$(erase_keys "$answer")
    answer="${answer//[[:space:]]/}"
    if [ -z "$answer" ] && [ -n "$old" ]; then break; fi
    if [[ "$answer" =~ ^mpc_[A-Za-z0-9_-]{8,200}$ ]]; then set_value TENANT_API_KEY "$answer"; echo "   Key saved."; break; fi
    echo "   That doesn't look like a Partner Console key (it starts with mpc_)."
  done
  set_value TENANT_SOURCE console
  set_value COMPOSE_FILE "docker-compose.yml:docker-compose.console.yml"
else
  set_value TENANT_SOURCE sophos
  set_value COMPOSE_FILE "docker-compose.yml"
fi

# 9. Firewall monitoring (its own collector and its own read-only key)
echo
echo "9. Firewalls: show your customers' Sophos firewalls (connection, HA, firmware updates, Flex or term)?"
old=$(current FIREWALLS_ENABLED)
if [ "$(current TENANT_SOURCE)" != "console" ]; then
  echo "   This needs the customer list from the Partner Console (question 8), so it stays off."
  set_value FIREWALLS_ENABLED false
  set_value FW_CLIENT_ID ""
  set_value FW_CLIENT_SECRET ""
else
  default="n"; [ "$old" = "true" ] && default="y"
  read -e -r -p "   Turn on firewall monitoring? [${default^^}/$([ "$default" = y ] && echo n || echo y)] " answer
  answer="${answer:-$default}"
  if [[ "$answer" =~ ^[Yy] ]]; then
    echo "   The firewall collector uses its own read-only Sophos API key, so each key can be"
    echo "   replaced or switched off on its own (INSTALL.md, \"Turning on firewall monitoring\")."
    echo "   Type  same  to use the key from questions 1 and 2 instead."
    old=$(current FW_CLIENT_ID)
    while true; do
      read -e -r -p "   Firewall key Client ID${old:+ [keep current]}: " answer
      answer="${answer//[[:space:]]/}"
      if [ -z "$answer" ] && [ -n "$old" ]; then break; fi
      if [ "$answer" = "same" ]; then
        if ! [[ "$(current SOPHOS_CLIENT_ID)" =~ ^[A-Za-z0-9-]{8,80}$ ]] || ! [[ "$(current SOPHOS_CLIENT_SECRET)" =~ ^[A-Za-z0-9._~+/=-]{8,200}$ ]]; then
          echo "   The key from questions 1 and 2 isn't set yet. Paste a Client ID instead."
          continue
        fi
        echo "   Note: the firewall collector will then hold the same key as the main collector."
        set_value FW_CLIENT_ID "$(current SOPHOS_CLIENT_ID)"
        set_value FW_CLIENT_SECRET "$(current SOPHOS_CLIENT_SECRET)"
        set_value FW_CREDENTIAL_CREATED "$(current SOPHOS_CREDENTIAL_CREATED)"
        echo "   Using the same key."
        break
      fi
      if [[ "$answer" =~ ^[A-Za-z0-9-]{8,80}$ ]]; then
        set_value FW_CLIENT_ID "$answer"
        oldsecret=$(current FW_CLIENT_SECRET)
        while true; do
          read -r -s -p "   Firewall key Client Secret (nothing shows while you paste)${oldsecret:+ [keep current]}: " answer
          echo
          answer=$(erase_keys "$answer")
          answer="${answer//[[:space:]]/}"
          if [ -z "$answer" ] && [ -n "$oldsecret" ]; then break; fi
          if [[ "$answer" =~ ^[A-Za-z0-9._~+/=-]{8,200}$ ]]; then set_value FW_CLIENT_SECRET "$answer"; echo "   Secret saved."; break; fi
          echo "   That doesn't look like a Client Secret. Copy it again from where you noted it."
        done
        default="$(current FW_CREDENTIAL_CREATED)"; default="${default:-$(date +%F)}"
        while true; do
          read -e -r -p "   Date you created the firewall key, like 2026-12-03 [$default]: " answer
          answer="${answer:-$default}"
          if [[ "$answer" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && [ "$(date -d "$answer" +%F 2>/dev/null)" = "$answer" ]; then set_value FW_CREDENTIAL_CREATED "$answer"; break; fi
          echo "   Please type it as year-month-day, for example 2026-12-03."
        done
        break
      fi
      echo "   That doesn't look like a Client ID. Copy it again from Sophos Central, or type  same."
    done
    set_value FIREWALLS_ENABLED true
  else
    set_value FIREWALLS_ENABLED false
    set_value FW_CLIENT_ID ""          # a key that isn't used shouldn't sit in any container
    set_value FW_CLIENT_SECRET ""
  fi
fi

echo
echo "Settings saved in .env (only you can read it)."
echo
read -e -r -p "Run the API probe first (recommended the first time)? [y/N] " answer
if [[ "$answer" =~ ^[Yy] ]]; then
  sudo bash probe-api.sh || true
  echo
fi
read -e -r -p "Start (or restart) the dashboard now? [Y/n] " answer
if [[ ! "$answer" =~ ^[Nn] ]]; then
  bash start.sh
else
  echo "When you're ready, run:  bash start.sh"
fi

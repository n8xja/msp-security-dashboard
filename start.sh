#!/bin/bash
# Builds (if needed) and starts the dashboard. It also starts by itself after a reboot.
set -eo pipefail
cd "$(dirname "$0")"
if [ ! -f .env ] || grep -q "paste-the-client" .env; then
  echo "The Sophos API key isn't set up yet. Run:  bash setup.sh"
  exit 1
fi
# Logos must be readable by the dashboard (some servers make new files owner-only)
mkdir -p branding && chmod -R a+rX branding
chmod 600 .env
mkdir -p data certs
# The dashboard runs as user 10001 inside its containers (older versions used 1000)
[ "$(stat -c %u data)" = "10001" ] || sudo chown -R 10001:10001 data
sudo chmod 700 data certs

echo "Building and starting (the first time takes a few minutes)..."
sudo docker compose up -d --build --remove-orphans

setting() { v=$(grep -E "^$1=" .env | tail -1 | cut -d= -f2- | tr -d '"'"'"' '); echo "${v:-$2}"; }
PORT=$(setting HTTPS_PORT 443)
NAME=$(setting SERVER_NAME "")
ADDR=$(setting LISTEN_ADDRESS "$(hostname -I | awk '{print $1}')")
[ "$PORT" = "443" ] && SUFFIX="" || SUFFIX=":$PORT"
echo
echo "Started."
echo "  Open  https://$ADDR$SUFFIX  in a web browser${NAME:+ (or https://$NAME$SUFFIX if your DNS knows that name)}."
echo "  The first pull of all customers takes a few minutes; see the Data status page."
echo "  Can't reach it from another computer? Run:  bash open-firewall.sh"

# First time: there must be an administrator to sign in with
if ! sudo docker compose --profile tools run --rm --no-deps -T tools python -m app.users list 2>/dev/null | grep -q ', admin'; then
  echo
  echo "There is no administrator account yet. Let's create yours now."
  read -r -p "Your user name for the dashboard (for example your first name): " who
  [ -n "$who" ] && bash add-user.sh "$who"
fi

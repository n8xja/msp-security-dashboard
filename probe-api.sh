#!/bin/bash
# Checks what your read-only Sophos API credential can reach.
# Prints only status codes, field names and categories: safe to paste into a chat.
set -eo pipefail
cd "$(dirname "$0")"

if [ ! -f .env ]; then
  echo "The settings file (.env) doesn't exist yet. Run:  bash setup.sh"
  exit 1
fi

echo "Building the probe (the first time takes a minute or two)..."
docker compose build --pull --quiet collector     # the image the probe shares
echo
# The report is only readable by you (it describes your Sophos setup)
umask 077
docker compose --profile tools run --rm probe | tee probe-output.txt
[ -n "$SUDO_USER" ] && chown "$SUDO_USER" probe-output.txt
echo
echo "Saved a copy in probe-output.txt. Copy everything above into the chat."

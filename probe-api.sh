#!/bin/bash
# Checks what your read-only Sophos API credential can reach.
# Prints only status codes, field names and categories: safe to paste into a chat.
#   sudo bash probe-api.sh               cases and detections
#   sudo bash probe-api.sh --firewalls   firewalls, firewall licences, firmware check, firewall alerts
set -eo pipefail
cd "$(dirname "$0")"

if [ ! -f .env ]; then
  echo "The settings file (.env) doesn't exist yet. Run:  bash setup.sh"
  exit 1
fi

# Only one option is accepted, so nothing else typed here reaches the container
MODE=()
OUT=probe-output.txt
case "${1:-}" in
  "") ;;
  --firewalls) MODE=(python -m app.probe --firewalls); OUT=probe-firewalls-output.txt ;;
  *) echo "Unknown option: $1   (use no option, or --firewalls)"; exit 1 ;;
esac

echo "Building the probe (the first time takes a minute or two)..."
docker compose build --pull --quiet collector     # the image the probe shares
echo
# The report is only readable by you (it describes your Sophos setup)
umask 077
rm -f "$OUT"            # a fresh file: never write through an old one or keep its permissions
docker compose --profile tools run --rm probe "${MODE[@]}" | tee "$OUT"
[ -n "$SUDO_USER" ] && chown "$SUDO_USER" "$OUT"
echo
echo "Saved a copy in $OUT. Copy everything above into the chat."

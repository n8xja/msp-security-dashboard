#!/bin/bash
# Gets the newest version from GitHub, rebuilds with fresh base images (so
# security fixes are picked up) and restarts. Your .env, data and branding
# are never touched. New settings: run  bash setup.sh  afterwards to add them.
set -eo pipefail
cd "$(dirname "$0")"

git pull --ff-only
chmod -R u=rwX,go=rX app .streamlit nginx
chmod a+r ports.sh
[ "$(stat -c %u data 2>/dev/null)" = "10001" ] || sudo chown -R 10001:10001 data   # owner changed from 1000
sudo docker compose build --pull
sudo docker compose up -d --remove-orphans
# The image is shared, so add-user.sh, audit.sh and the probe now use the new code too.
echo "Updated to: $(git log -1 --oneline)"

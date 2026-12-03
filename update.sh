#!/bin/bash
# Gets the newest version from GitHub and rebuilds. Your .env, data and
# branding are never touched (Git doesn't track them).
set -e
cd "$(dirname "$0")"

git pull --ff-only
# Hardened servers (umask 077) can leave new files readable by their owner only
chmod -R u=rwX,go=rX app
# Rebuild with fresh base images so security fixes are picked up
sudo docker compose --profile tools build --pull
echo "Updated to: $(git log -1 --oneline)"

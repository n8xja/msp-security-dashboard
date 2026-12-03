#!/bin/bash
# Shows whether everything is running, and the latest messages.
cd "$(dirname "$0")"
sudo docker compose ps
echo
echo "---- Last 25 lines from the collector (the part that talks to Sophos) ----"
sudo docker compose logs --tail 25 collector
echo
echo "---- Last 10 lines from the web dashboard ----"
sudo docker compose logs --tail 10 web

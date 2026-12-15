#!/bin/bash
# Prints what the dashboard has stored about one firewall, to help check the
# rules: connection, HA, firmware updates offered and licences (Flex, term or
# trial). Contains the firewall's public addresses, so treat the output as
# confidential. Never shows a Sophos key.
#   bash show-firewall.sh SERIAL          (or part of the firewall's name)
cd "$(dirname "$0")"
if [ -z "$1" ]; then echo 'Usage:  bash show-firewall.sh SERIAL'; exit 1; fi
sudo docker compose --profile tools run --rm --no-deps tools python -m app.showfirewall "$1"

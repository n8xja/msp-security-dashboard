#!/bin/bash
# Prints what the dashboard has stored about one customer, to help check the
# rules. Contains that customer's case and detection details, so treat the
# output as confidential. Never shows your Sophos secret.
#   bash show-tenant.sh "Part of the customer's name"
cd "$(dirname "$0")"
if [ -z "$1" ]; then echo 'Usage:  bash show-tenant.sh "Customer name"'; exit 1; fi
sudo docker compose --profile tools run --rm --no-deps tools python -m app.showtenant "$1"

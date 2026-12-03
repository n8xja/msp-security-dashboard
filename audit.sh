#!/bin/bash
# The audit log: sign-ins, failed sign-ins, admin changes, pull requests.
#   bash audit.sh            show the latest 50 entries
#   bash audit.sh verify     check nobody has changed or deleted entries
cd "$(dirname "$0")"
sudo docker compose --profile tools run --rm --no-deps tools python -m app.audit "$@"

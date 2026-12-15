#!/bin/bash
# Sign-in accounts. Every account gets a password AND an authenticator-app code.
#   bash add-user.sh pat                  add an account (asks which roles they get)
#   bash add-user.sh --roles pat          change pat's roles (also works when no super admin can sign in)
#   bash add-user.sh --password pat       change pat's password
#   bash add-user.sh --reset-mfa pat      new authenticator code (e.g. lost phone)
#   bash add-user.sh --remove pat         remove the account
#   bash add-user.sh --list               list accounts
cd "$(dirname "$0")"
run() { sudo docker compose --profile tools run --rm --no-deps tools python -m app.users "$@"; }
case "$1" in
  --password)  run password "$2" ;;
  --reset-mfa) run reset-mfa "$2" ;;
  --remove)    run remove "$2" ;;
  --roles)     run roles "$2" ;;
  --list)      run list ;;
  ""|-*)       sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
  *)           run add "$1" ;;
esac

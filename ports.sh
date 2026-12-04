# Helpers to find web ports that nothing else on this server is using.
# Used by setup.sh and start.sh (sourced, not run on its own).

# True if something OTHER than this dashboard's own proxy listens on TCP port $1.
# $2 is the proxy's port inside its container (443 or 80), to recognise our own.
port_taken() {
  local p="$1" inside="$2"
  if sudo docker compose port proxy "$inside" 2>/dev/null | grep -qE ":${p}\$"; then
    return 1        # it's this dashboard's own proxy: fine
  fi
  if command -v ss >/dev/null 2>&1; then
    ss -ltnH 2>/dev/null | awk '{print $4}' | grep -qE ":${p}\$" && return 0
  fi
  # Something answering on this computer at that port
  timeout 2 bash -c "exec 3<>/dev/tcp/127.0.0.1/${p}" 2>/dev/null && return 0
  # Docker can publish a port without a visible listener; check running containers too
  sudo docker ps --format '{{.Ports}}' 2>/dev/null | tr ',' '\n' | grep -qE ":${p}->" && return 0
  return 1
}

# What is using port $1, in a few words (for messages)
port_user() {
  local p="$1" name
  name=$(sudo docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -E ":${p}->" | awk '{print $1}' | head -1)
  if [ -n "$name" ]; then echo "the container '$name'"; else echo "another program on this server"; fi
}

# First port from the list that is free: first_free_port 443 443 8443 9443 10443
first_free_port() {
  local inside="$1"; shift
  for p in "$@"; do
    port_taken "$p" "$inside" || { echo "$p"; return; }
  done
  echo ""
}

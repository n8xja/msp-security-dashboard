#!/bin/bash
# Installs Docker (from Docker's own software source) and the small tools this
# project needs. Works on Rocky Linux 9/10, AlmaLinux, Red Hat 9/10 and
# Ubuntu 22.04/24.04. Safe to run again: anything already installed is skipped.
#
#   sudo bash install-docker.sh
set -eo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run this with sudo:  sudo bash install-docker.sh"
  exit 1
fi

. /etc/os-release
echo "This server runs: ${PRETTY_NAME}"

case "$ID" in
  rocky|almalinux|rhel)
    # Basic tools
    dnf install -y git nano dnf-plugins-core
    # Podman (Red Hat's own container tool) clashes with Docker
    if rpm -q podman >/dev/null 2>&1; then
      echo
      echo "Podman is installed. It clashes with Docker and will be removed."
      read -e -r -p "Is anyone running containers with Podman on this server? [y/N] " answer
      if [[ "$answer" =~ ^[Yy] ]]; then
        echo "Stopped. Check with whoever runs those containers first."
        exit 1
      fi
      # dnf lists everything it would remove and asks you to confirm
      dnf remove podman runc buildah
    fi
    # Docker's official software source
    if [ "$ID" = "rocky" ]; then
      repo="https://download.docker.com/linux/rocky/docker-ce.repo"
    else
      repo="https://download.docker.com/linux/rhel/docker-ce.repo"
    fi
    dnf config-manager --add-repo "$repo"
    dnf install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    ;;
  ubuntu)
    if command -v snap >/dev/null 2>&1 && snap list docker >/dev/null 2>&1; then
      echo "Docker is installed as a 'snap' package, which clashes with Docker's official version."
      echo "Remove it first with:  sudo snap remove docker   then run this script again."
      exit 1
    fi
    # Packages that clash with Docker's official version (Docker's own advice)
    for p in docker.io docker-doc docker-compose docker-compose-v2 podman-docker containerd runc; do
      apt-get remove -y "$p" >/dev/null 2>&1 || true
    done
    apt-get update
    apt-get install -y ca-certificates curl git nano
    # Docker's official software source, checked with Docker's signing key
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${UBUNTU_CODENAME:-$VERSION_CODENAME} stable" \
      > /etc/apt/sources.list.d/docker.list
    apt-get update
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    ;;
  *)
    echo "Sorry, this script knows Rocky, AlmaLinux, Red Hat and Ubuntu only."
    echo "See the appendix in INSTALL.md to install Docker by hand."
    exit 1
    ;;
esac

# Start Docker now, and by itself after every reboot
systemctl enable --now docker

echo
docker --version
docker compose version
echo
echo "Docker is installed and running."
echo "Next:  bash setup.sh"

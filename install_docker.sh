#!/bin/bash
# Script to install Docker and Docker Compose on an Ubuntu/Debian/Mint system

echo "[*] Updating apt package index..."
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg

echo "[*] Adding Docker's official GPG key..."
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg

echo "[*] Setting up the repository..."
# Detect if Linux Mint
OS_ID=$(. /etc/os-release && echo "$ID")
VERSION_CODENAME=$(. /etc/os-release && echo "$VERSION_CODENAME")

# If linuxmint, use the upstream ubuntu codename. For 'zena' (Mint 22), the base is 'noble' (Ubuntu 24.04).
if [ "$OS_ID" = "linuxmint" ]; then
    VERSION_CODENAME=$(. /etc/os-release && echo "$UBUNTU_CODENAME")
    if [ -z "$VERSION_CODENAME" ]; then
        # Hard fallback for Zena specifically if UBUNTU_CODENAME is somehow missing
        if [ "$(. /etc/os-release && echo "$VERSION_CODENAME")" = "zena" ]; then
            VERSION_CODENAME="noble"
        fi
    fi
fi

echo \
  "deb [arch=\"$(dpkg --print-architecture)\" signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
  \"$VERSION_CODENAME\" stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

echo "[*] Installing Docker Engine..."
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# In standard bash scripts, $USER is the user who ran sudo, but to be sure we can get the non-root user
REAL_USER=${SUDO_USER:-$USER}

echo "[*] Adding current user ($REAL_USER) to the docker group..."
sudo usermod -aG docker $REAL_USER

echo "[!] IMPORTANT: You must log out and log back in, or run 'newgrp docker' for group changes to take effect."
echo "[*] Testing Docker installation..."
sudo docker run hello-world

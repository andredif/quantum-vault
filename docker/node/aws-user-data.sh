#!/bin/bash
# EC2 user data for a Quantum Vault testnet node (Ubuntu 24.04, t3.small or larger).
#
# Paste it as "User data" when launching the instance (edit the three lines below),
# or run it once with sudo on a fresh Ubuntu 24.04 host. It installs Docker, adds
# 2 GB of swap (t3.small has 2 GB of RAM), writes /opt/quantum-vault/{docker-compose.yml,.env}
# with this instance's public IP and, for full nodes, starts the node.
# Validators: the node is NOT started; create the keys first (docker/node/README.md).
set -euxo pipefail

QV_NAME="${QV_NAME:-qv-$(hostname -s)}"
QV_ROLE="${QV_ROLE:-full}"          # full | validator | archive
QV_REF="${QV_REF:-main}"            # branch or tag of andredif/quantum-vault with docker/node/

export DEBIAN_FRONTEND=noninteractive

# Swap: SLH-DSA attestation signing and the Wasm executor peak above 1 GB.
if ! swapon --show | grep -q /swapfile; then
	fallocate -l 2G /swapfile
	chmod 600 /swapfile
	mkswap /swapfile
	swapon /swapfile
	echo '/swapfile none swap sw 0 0' >> /etc/fstab
	sysctl -w vm.swappiness=10
	echo 'vm.swappiness=10' > /etc/sysctl.d/99-qv.conf
fi

apt-get update
apt-get install -y docker.io docker-compose-v2 curl
systemctl enable --now docker
usermod -aG docker ubuntu || true

DIR=/opt/quantum-vault
mkdir -p "$DIR/keys"
cd "$DIR"
curl -fsSL "https://raw.githubusercontent.com/andredif/quantum-vault/${QV_REF}/docker/node/docker-compose.yml" -o docker-compose.yml
curl -fsSL "https://raw.githubusercontent.com/andredif/quantum-vault/${QV_REF}/docker/node/.env.example" -o .env.example

# Public IPv4 from the instance metadata (IMDSv2); with an Elastic IP, associate it first.
TOKEN=$(curl -sf -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 300' || true)
PUBLIC_IP=$(curl -sf -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4 || true)

if [ ! -e .env ]; then
	cp .env.example .env
	sed -i "s|^QV_NAME=.*|QV_NAME=${QV_NAME}|; s|^QV_ROLE=.*|QV_ROLE=${QV_ROLE}|" .env
	[ -n "$PUBLIC_IP" ] && echo "QV_PUBLIC_ADDR=/ip4/${PUBLIC_IP}/tcp/30333" >> .env
fi
chown -R 1000:1000 "$DIR"
chmod 700 "$DIR/keys"

docker compose pull node
if [ "$QV_ROLE" != "validator" ]; then
	docker compose up -d node
fi

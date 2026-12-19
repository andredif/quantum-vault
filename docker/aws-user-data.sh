#!/bin/bash
# EC2 user data for Quantum Vault hosts (Ubuntu 24.04 LTS, x86_64).
#
# Paste it as "User data" when launching the instance (edit the lines below), or
# run it once with sudo on a fresh Ubuntu 24.04 host. It installs Docker, adds swap,
# downloads the files of the chosen layout into /opt/quantum-vault and pulls the image.
#
#   QV_LAYOUT=node        one node (t3.small+); full nodes start right away (docker/node/)
#   QV_LAYOUT=validators  the four genesis validators (t3.medium; docker/validators/)
#   QV_LAYOUT=gateway     archive node + RPC + stats API + website (t3.medium; docker/gateway/)
#
# Validators and the gateway are NOT started: they need keys and the chain spec
# first (docker/LIVE.md). Log: /var/log/cloud-init-output.log.
set -euxo pipefail

QV_LAYOUT="${QV_LAYOUT:-node}"
QV_REF="${QV_REF:-main}"           # branch or tag of andredif/quantum-vault
QV_NAME="${QV_NAME:-qv-$(hostname -s)}"   # layout `node` only
QV_ROLE="${QV_ROLE:-full}"                # layout `node` only: full | validator | archive

RAW="https://raw.githubusercontent.com/andredif/quantum-vault/${QV_REF}/docker"
case "$QV_LAYOUT" in
node) FILES="docker-compose.yml .env.example"; SWAP=2G ;;
validators) FILES="docker-compose.yml init.sh .env.example"; SWAP=4G ;;
gateway) FILES="docker-compose.yml Caddyfile .env.example site/index.html"; SWAP=2G ;;
*) echo "QV_LAYOUT must be node, validators or gateway" >&2; exit 1 ;;
esac

export DEBIAN_FRONTEND=noninteractive

# Swap: SLH-DSA attestation signing and the Wasm executor peak above 1 GB per node.
if ! swapon --show | grep -q /swapfile; then
	fallocate -l "$SWAP" /swapfile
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
mkdir -p "$DIR/keys" "$DIR/chainspec"
cd "$DIR"
for f in $FILES; do
	mkdir -p "$(dirname "$f")"
	curl -fsSL "$RAW/$QV_LAYOUT/$f" -o "$f"
done
[ -e init.sh ] && chmod +x init.sh

if [ "$QV_LAYOUT" = node ] && [ ! -e .env ]; then
	# Public IPv4 from the instance metadata (IMDSv2); associate the Elastic IP first.
	TOKEN=$(curl -sf -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 300' || true)
	PUBLIC_IP=$(curl -sf -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4 || true)
	cp .env.example .env
	sed -i "s|^QV_NAME=.*|QV_NAME=${QV_NAME}|; s|^QV_ROLE=.*|QV_ROLE=${QV_ROLE}|" .env
	[ -n "$PUBLIC_IP" ] && echo "QV_PUBLIC_ADDR=/ip4/${PUBLIC_IP}/tcp/30333" >> .env
fi
chown -R 1000:1000 "$DIR"
chmod 700 "$DIR/keys"

docker compose pull
if [ "$QV_LAYOUT" = node ] && [ "$QV_ROLE" != validator ]; then
	docker compose up -d
fi

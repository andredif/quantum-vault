#!/usr/bin/env bash
# Build the web app (its own Dockerfile, a Node server) and serve it on https://<QV_DOMAIN>.
#
#   ./deploy-webapp.sh [git URL] [branch]
#   ./deploy-webapp.sh git@github.com:andredif/quantum-vault-without-bridges.git main
#
# Clones (first time) or pulls into ./webapp-src, builds the `webapp` service with the
# VITE_* values of .env (QV_DOMAIN, QV_NETWORK_NAME, QV_GENESIS, …), starts it and points
# Caddy at it (QV_SITE=webapp, COMPOSE_PROFILES=webapp in .env). Run it again to deploy
# a new version. A private repository needs a read-only deploy key (docker/LIVE.md).
set -euo pipefail
cd "$(dirname "$0")"

URL=${1:-git@github.com:andredif/quantum-vault-without-bridges.git}
BRANCH=${2:-main}

if [ -d webapp-src/.git ]; then
	git -C webapp-src fetch --depth 1 origin "$BRANCH"
	git -C webapp-src checkout -q -B "$BRANCH" FETCH_HEAD
else
	git clone --depth 1 --branch "$BRANCH" "$URL" webapp-src
fi

touch .env
set_env() { # key value
	if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else echo "$1=$2" >> .env; fi
}
set_env QV_SITE webapp
# Keep the other profiles (init-faucet.sh adds `faucet`).
profiles=$(sed -n 's/^COMPOSE_PROFILES=//p' .env)
case ",$profiles," in
*,webapp,*) ;;
*) set_env COMPOSE_PROFILES "${profiles:+$profiles,}webapp" ;;
esac

docker compose build webapp
docker compose up -d webapp caddy
echo "deployed $(git -C webapp-src rev-parse --short HEAD) to https://$(sed -n 's/^QV_DOMAIN=//p' .env)"

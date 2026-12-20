#!/usr/bin/env bash
# Build a static web app from its git repository and serve it on https://<QV_DOMAIN>.
#
#   ./deploy-site.sh <git URL> [branch] [build output dir]
#   ./deploy-site.sh git@github.com:andredif/quantum-vault-web.git main dist
#
# Clones (first time) or pulls into ./webapp-src, builds in a throw-away node:22
# container (`npm ci && npm run build`), copies the output (default dist/) into
# ./webapp and points Caddy at it (QV_SITE_DIR=./webapp in .env). No restart: Caddy
# serves the new files at once. Run it again to deploy a new version.
# A private repository: add a read-only deploy key first (docker/LIVE.md).
set -euo pipefail
cd "$(dirname "$0")"

URL=${1:?usage: ./deploy-site.sh <git URL> [branch] [build output dir]}
BRANCH=${2:-main}
OUT=${3:-dist}

if [ -d webapp-src/.git ]; then
	git -C webapp-src fetch --depth 1 origin "$BRANCH"
	git -C webapp-src checkout -q -B "$BRANCH" FETCH_HEAD
else
	git clone --depth 1 --branch "$BRANCH" "$URL" webapp-src
fi

docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e CI=1 -v "$PWD/webapp-src:/app" -w /app node:22 \
	sh -c 'npm ci --no-audit --no-fund && npm run build'

[ -d "webapp-src/$OUT" ] || { echo "no webapp-src/$OUT after the build (pass the output dir)" >&2; exit 1; }
mkdir -p webapp
rsync -a --delete "webapp-src/$OUT/" webapp/

touch .env
if grep -q '^QV_SITE_DIR=' .env; then
	sed -i 's|^QV_SITE_DIR=.*|QV_SITE_DIR=./webapp|' .env
else
	echo 'QV_SITE_DIR=./webapp' >> .env
	docker compose up -d caddy   # remount the site directory once
fi
echo "deployed $(git -C webapp-src rev-parse --short HEAD) to https://$(sed -n 's/^QV_DOMAIN=//p' .env)"

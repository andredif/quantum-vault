#!/usr/bin/env bash
# Create the account of the testnet faucet and start it. Run it again at any time: an
# existing key is kept, and the address is printed again.
#
#   ./init-faucet.sh
#
# Then fund the printed address from the sudo wallet (docker/LIVE.md, "Faucet"). The sudo
# key itself never comes to this host.
set -euo pipefail
cd "$(dirname "$0")"

mkdir -p keys/faucet
sudo chown 1000:1000 keys/faucet 2>/dev/null || chown 1000:1000 keys/faucet 2>/dev/null || true
chmod 700 keys/faucet 2>/dev/null || sudo chmod 700 keys/faucet
# The directory belongs to uid 1000: look inside from the container.
account=$(docker compose run --rm --no-deps -T -v "$PWD/keys/faucet:/keys" --entrypoint bash node -c '
	[ -s /keys/faucet.account.txt ] || qv-entrypoint new-account faucet >/dev/null
	sed -n "s/^Account (SS58): *//p" /keys/faucet.account.txt')
[ -n "$account" ] || { echo "could not create keys/faucet/faucet.suri" >&2; exit 1; }

touch .env
profiles=$(sed -n 's/^COMPOSE_PROFILES=//p' .env)
case ",$profiles," in
*,faucet,*) ;;
*)
	if grep -q '^COMPOSE_PROFILES=' .env; then
		sed -i "s|^COMPOSE_PROFILES=.*|COMPOSE_PROFILES=${profiles:+$profiles,}faucet|" .env
	else
		echo "COMPOSE_PROFILES=faucet" >> .env
	fi
	;;
esac

docker compose up -d faucet
# Recreated, not reloaded: after `git pull` the mounted Caddyfile is a new file.
docker compose up -d --no-deps --force-recreate caddy
echo
echo "faucet account: $account"
echo "Fund it from the sudo wallet, then: curl -s https://api.$(sed -n 's/^QV_DOMAIN=//p' .env)/faucet"

#!/usr/bin/env bash
# Verify that the vendored, post-quantum sp-consensus-grandpa is the one in use
# and that it is exactly upstream + our patch. See vendor/README.md.
set -euo pipefail
cd "$(dirname "$0")/.."

UPSTREAM_VERSION="32.0.0"
fail() { echo "check-vendor: $*" >&2; exit 1; }

# 1. Only the patched (path) copy may be in the lockfile.
entries=$(grep -c '^name = "sp-consensus-grandpa"$' Cargo.lock || true)
[ "$entries" = "1" ] || fail "expected 1 sp-consensus-grandpa in Cargo.lock, found $entries (patch ignored?)"
block=$(grep -A3 '^name = "sp-consensus-grandpa"$' Cargo.lock)
echo "$block" | grep -q "version = \"$UPSTREAM_VERSION\"" || fail "sp-consensus-grandpa is not $UPSTREAM_VERSION"
if echo "$block" | grep -q '^source = '; then
  fail "sp-consensus-grandpa comes from a registry, not vendor/ (patch not applied)"
fi

# 2. vendor/ = upstream + patch (needs the upstream package in the cargo cache).
upstream=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/sp-consensus-grandpa-$UPSTREAM_VERSION 2>/dev/null | head -1 || true)
if [ -n "$upstream" ]; then
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  cp -r "$upstream/src" "$upstream/Cargo.toml" "$tmp/"
  patch -s -p1 -d "$tmp" < vendor/sp-consensus-grandpa.patch
  diff -r "$tmp/src" vendor/sp-consensus-grandpa/src > /dev/null || fail "vendored src differs from upstream + patch"
  diff "$tmp/Cargo.toml" vendor/sp-consensus-grandpa/Cargo.toml > /dev/null || fail "vendored Cargo.toml differs from upstream + patch"
  echo "check-vendor: OK (sp-consensus-grandpa $UPSTREAM_VERSION + patch)"
else
  echo "check-vendor: lockfile OK; upstream $UPSTREAM_VERSION not in cargo cache, skipped content check (run 'cargo fetch')"
fi

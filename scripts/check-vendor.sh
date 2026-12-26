#!/usr/bin/env bash
# Verify that every vendored, post-quantum crate is the one in use and that it is
# exactly upstream + our patch. See vendor/README.md.
#
#   scripts/check-vendor.sh          check (CI)
#   scripts/check-vendor.sh --regen  rewrite vendor/<crate>.patch from vendor/<crate>/
set -euo pipefail
cd "$(dirname "$0")/.."

# crate  upstream-version
CRATES="
sp-consensus-grandpa 32.0.0
snow 0.9.7
litep2p 0.17.0
sc-network 0.62.0
sc-consensus-grandpa 0.47.0
kvdb-rocksdb 0.21.0
"
# Files of the published package that are kept in vendor/ (the rest is tests,
# benches, examples and docs, not needed to build the crate).
KEEP='^(src|build\.rs|res|Cargo\.toml|LICENSE.*|README\.md)$'

fail() { echo "check-vendor: $*" >&2; exit 1; }
regen=0; [ "${1:-}" = "--regen" ] && regen=1
registry="${CARGO_HOME:-$HOME/.cargo}/registry/src"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

# Upstream package, trimmed like vendor/<crate>/ (plus the reference manifest).
upstream_tree() { # crate version dest
  local src; src=$(ls -d "$registry"/*/"$1-$2" 2>/dev/null | head -1 || true)
  [ -n "$src" ] || return 1
  mkdir -p "$3"
  for f in "$src"/* "$src"/.[!.]*; do
    [ -e "$f" ] || continue
    b=$(basename "$f")
    if [[ "$b" =~ $KEEP ]]; then cp -r "$f" "$3/"; fi
  done
  cp "$src/Cargo.toml" "$3/Cargo.toml.upstream-orig"
}

checked=0; skipped=0
while read -r crate version; do
  [ -n "$crate" ] || continue

  # 1. Only the patched (path) copy may be in the lockfile.
  entries=$(grep -c "^name = \"$crate\"$" Cargo.lock || true)
  [ "$entries" = "1" ] || fail "expected 1 $crate in Cargo.lock, found $entries (patch ignored?)"
  block=$(grep -A3 "^name = \"$crate\"$" Cargo.lock)
  echo "$block" | grep -q "version = \"$version\"" || fail "$crate is not $version"
  if echo "$block" | grep -q '^source = '; then
    fail "$crate comes from a registry, not vendor/ (patch not applied)"
  fi

  # 2. vendor/<crate> = upstream + patch (needs the upstream package in the cargo cache).
  up="$tmp/$crate/a"
  if ! upstream_tree "$crate" "$version" "$up"; then
    echo "check-vendor: $crate lockfile OK; $version not in cargo cache, content check skipped (run 'cargo fetch')"
    skipped=$((skipped + 1)); continue
  fi
  if [ $regen = 1 ]; then
    (cd "$tmp/$crate" && cp -r "$OLDPWD/vendor/$crate" b && diff -ruN a b || true) \
      | sed -E 's/^(---|\+\+\+) ([^\t]+)\t.*$/\1 \2/' > "vendor/$crate.patch"
    echo "check-vendor: regenerated vendor/$crate.patch ($(grep -c '^+++ ' "vendor/$crate.patch") files)"
  fi
  patch -s -p1 -d "$up" < "vendor/$crate.patch" || fail "vendor/$crate.patch does not apply to upstream $version"
  diff -r "$up" "vendor/$crate" > /dev/null || fail "vendor/$crate differs from upstream $version + patch"
  checked=$((checked + 1))
done <<< "$CRATES"

echo "check-vendor: OK ($checked crates = upstream + patch$([ $skipped -gt 0 ] && echo ", $skipped skipped"))"

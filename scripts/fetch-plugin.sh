#!/usr/bin/env bash
# Print the directory of the Traefik plugin source the end-to-end tests mount:
#   - $PLUGIN_DIR when set (a local checkout of traefik-modsec-plugin);
#   - otherwise .cache/plugin, checked out at the commit pinned in plugin.lock.
#
#   export PLUGIN_DIR=$(scripts/fetch-plugin.sh)
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -n "${PLUGIN_DIR:-}" ]; then
  [ -f "$PLUGIN_DIR/.traefik.yml" ] || { echo "PLUGIN_DIR=$PLUGIN_DIR: no .traefik.yml" >&2; exit 1; }
  (cd "$PLUGIN_DIR" && pwd)
  exit 0
fi

repo=$(awk '/^repo: /{print $2}' plugin.lock)
commit=$(awk '/^commit: /{print $2}' plugin.lock)
dir=.cache/plugin
if [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null)" != "$commit" ]; then
  echo "plugin: fetching $commit" >&2
  rm -rf "$dir" && mkdir -p "$dir"
  git -C "$dir" init -q
  git -C "$dir" fetch -q --depth 1 "$repo" "$commit"
  git -C "$dir" -c advice.detachedHead=false checkout -q FETCH_HEAD
fi
(cd "$dir" && pwd)

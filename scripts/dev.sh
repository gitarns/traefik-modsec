#!/usr/bin/env bash
# Run Rust tooling: locally when installed (rustup picks the Rust version from
# rust-toolchain.toml), otherwise, or with DEV_DOCKER=1, in a container.
#
#   scripts/dev.sh cargo test
#   scripts/dev.sh cargo build --release
#   scripts/dev.sh shell                 (a shell in the Rust image)
#
# Caches (cargo registry, target) live in named Docker volumes.
set -euo pipefail
cd "$(dirname "$0")/.."

RUST_IMAGE=${RUST_IMAGE:-rust:1.100.1-slim-bookworm}
root=$(pwd)
# Homebrew's rustup is keg-only: scripts run by bash do not see the PATH set in ~/.zshrc.
for d in /opt/homebrew/opt/rustup/bin /usr/local/opt/rustup/bin "$HOME/.cargo/bin"; do
  [ -d "$d" ] && case ":$PATH:" in *":$d:"*) ;; *) PATH="$d:$PATH" ;; esac
done
export PATH
# Named volumes start as a copy of the image's content; keyed by image so a bump starts clean.
rustup_vol="traefik-modsec-rustup-${RUST_IMAGE//[^a-zA-Z0-9.]/_}"

tty=()
[ -t 0 ] && [ -t 1 ] && tty=(-it)

case "${1:-}" in
  cargo)
    if [ -z "${DEV_DOCKER:-}" ] && command -v cargo >/dev/null; then
      exec "$@"
    fi
    exec docker run --rm ${tty[@]+"${tty[@]}"} \
      -v "$root":/work -w /work \
      -v traefik-modsec-cargo:/usr/local/cargo/registry \
      -v "$rustup_vol":/usr/local/rustup \
      -v traefik-modsec-target:/work/target \
      -e CARGO_TERM_COLOR=always \
      "$RUST_IMAGE" "$@"
    ;;
  shell)
    exec docker run --rm -it \
      -v "$root":/work -w /work \
      -v traefik-modsec-cargo:/usr/local/cargo/registry \
      -v "$rustup_vol":/usr/local/rustup \
      -v traefik-modsec-target:/work/target \
      "$RUST_IMAGE" bash
    ;;
  *)
    echo "usage: $0 cargo <args> | shell" >&2
    exit 2
    ;;
esac

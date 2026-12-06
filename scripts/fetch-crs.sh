#!/usr/bin/env bash
# Fetch the pinned OWASP CRS release into rules/crs/, verified twice:
#   1. GPG signature against the CRS project key (pinned fingerprint below,
#      published at https://coreruleset.org/docs/1-getting-started/1-1-crs-installation/);
#   2. SHA-256 against rules/crs.lock (recorded on the first verified fetch).
# Runs gpg in a container: no local gpg needed.
#
#   scripts/fetch-crs.sh               rules only (minimal release archive)
#   scripts/fetch-crs.sh --with-tests  also the regression corpus (full source
#                                      archive) into rules/crs-tests/
set -euo pipefail
cd "$(dirname "$0")/.."

CRS_VERSION=${CRS_VERSION:-4.31.0}
CRS_KEY_FPR=36006F0E0BA167832158821138EEACA1AB8A6E72
releases="https://github.com/coreruleset/coreruleset/releases/download/v${CRS_VERSION}"
lock=rules/crs.lock

with_tests=false
[ "${1:-}" = "--with-tests" ] && with_tests=true

# Under the project, not $TMPDIR: Docker VMs (colima, Docker Desktop) share /Users, not /var/folders.
mkdir -p .cache
work=$(mktemp -d .cache/crs-fetch.XXXXXX)
work=$(cd "$work" && pwd)
trap 'rm -rf "$work"' EXIT

curl -fsSL -o "$work/security.asc" https://coreruleset.org/security.asc

# verify <file> <signature>: import the key, refuse it unless its fingerprint is the pinned one, verify.
verify() {
  docker run --rm -v "$work":/w -w /w debian:bookworm-slim bash -euo pipefail -c "
    apt-get update -qq >/dev/null && apt-get install -y -qq gnupg >/dev/null 2>&1
    export GNUPGHOME=\$(mktemp -d)
    gpg --batch --quiet --import security.asc
    gpg --batch --with-colons --fingerprint | awk -F: '/^fpr:/{print \$10}' | grep -qx '$CRS_KEY_FPR' \
      || { echo 'CRS key fingerprint mismatch' >&2; exit 1; }
    gpg --batch --status-fd 1 --verify '$2' '$1' 2>/dev/null \
      | grep -q '^\[GNUPG:\] VALIDSIG $CRS_KEY_FPR' \
      || { echo 'CRS signature invalid: $1' >&2; exit 1; }
  "
  echo "  signature: good (key $CRS_KEY_FPR)"
}

# pin <key> <file>: compare the file's sha256 with the lock, or record it.
pin() {
  local sum
  sum=$(shasum -a 256 "$2" | awk '{print $1}')
  if grep -q "^$1: " "$lock" 2>/dev/null; then
    grep -q "^$1: ${sum}$" "$lock" || { echo "$1 differs from $lock" >&2; exit 1; }
    echo "  sha256: matches $lock ($1)"
  else
    echo "$1: ${sum}" >> "$lock"
    echo "  sha256: recorded in $lock ($1)"
  fi
}

if ! grep -q "^version: ${CRS_VERSION}$" "$lock" 2>/dev/null; then
  cat > "$lock" <<EOF
# Pinned OWASP CRS release, written by scripts/fetch-crs.sh after verified fetches.
# sha256: the minimal release archive; source_sha256: the tag's source archive (tests).
version: ${CRS_VERSION}
archive: coreruleset-${CRS_VERSION}-minimal.tar.gz
url: ${releases}/coreruleset-${CRS_VERSION}-minimal.tar.gz
key_fingerprint: ${CRS_KEY_FPR}
EOF
fi

# Rules: the minimal release archive.
archive="coreruleset-${CRS_VERSION}-minimal.tar.gz"
echo "CRS ${CRS_VERSION} rules (${archive})"
curl -fsSL -o "$work/$archive" "$releases/$archive"
curl -fsSL -o "$work/$archive.asc" "$releases/$archive.asc"
verify "$archive" "$archive.asc"
pin sha256 "$work/$archive"
rm -rf rules/crs && mkdir -p rules/crs
tar -xzf "$work/$archive" -C rules/crs --strip-components=1
cp rules/crs/crs-setup.conf.example rules/crs/crs-setup.conf
echo "  rules/crs: $(ls rules/crs/rules/*.conf | wc -l | tr -d ' ') rule files"

if $with_tests; then
  # Regression corpus: GitHub's source archive of the tag, signed by CRS as coreruleset-<v>.tar.gz.
  src="coreruleset-${CRS_VERSION}.tar.gz"
  echo "CRS ${CRS_VERSION} regression corpus (${src})"
  curl -fsSL -o "$work/$src" "https://github.com/coreruleset/coreruleset/archive/refs/tags/v${CRS_VERSION}.tar.gz"
  curl -fsSL -o "$work/$src.asc" "$releases/$src.asc"
  verify "$src" "$src.asc"
  pin source_sha256 "$work/$src"
  rm -rf rules/crs-tests && mkdir -p rules/crs-tests
  tar -xzf "$work/$src" -C rules/crs-tests --strip-components=3 "coreruleset-${CRS_VERSION}/tests/regression"
  echo "  rules/crs-tests: $(find rules/crs-tests -name '*.yaml' | wc -l | tr -d ' ') YAML files"
fi

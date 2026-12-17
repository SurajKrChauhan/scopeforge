#!/usr/bin/env bash
# Build a byte-stable source archive for a fixed Git commit.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 VERSION OUTPUT.tar.gz" >&2
  exit 2
fi

version="$1"
output="$2"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]]; then
  echo "Version must be a safe semantic-version string." >&2
  exit 2
fi
if ! git rev-parse --verify HEAD >/dev/null 2>&1; then
  echo "Run this script from a Git checkout with HEAD." >&2
  exit 2
fi

mkdir -p "$(dirname "$output")"
temporary="$(mktemp "${output}.tmp.XXXXXX")"
cleanup() { rm -f "$temporary"; }
trap cleanup EXIT

# Git archive fixes file metadata to the commit; gzip -n omits variable name/time.
git archive --format=tar --prefix="scopeforge-${version}/" HEAD | gzip -n > "$temporary"
mv -- "$temporary" "$output"
trap - EXIT
echo "Created deterministic source archive: $output"

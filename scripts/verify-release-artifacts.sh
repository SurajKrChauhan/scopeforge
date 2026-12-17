#!/usr/bin/env bash
# Verify release artifact integrity and GitHub-signed build provenance.
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: verify-release-artifacts.sh [--repo OWNER/REPO] [--checksums FILE] FILE...

Verifies every supplied file against SHA256SUMS, then checks its GitHub
artifact attestation and expected release-validation workflow identity.
All artifact files listed in the checksum manifest must be present beside it.
USAGE
}

repo="SurajKrChauhan/scopeforge"
checksums=""
files=()

while (($#)); do
  case "$1" in
    --repo)
      (($# >= 2)) || { usage >&2; exit 2; }
      repo="$2"
      shift 2
      ;;
    --checksums)
      (($# >= 2)) || { usage >&2; exit 2; }
      checksums="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      while (($#)); do files+=("$1"); shift; done
      ;;
    -*)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      files+=("$1")
      shift
      ;;
  esac
done

if [[ ! "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  echo "Repository must use OWNER/REPO format." >&2
  exit 2
fi
if (("${#files[@]}" == 0)); then
  usage >&2
  exit 2
fi
command -v gh >/dev/null 2>&1 || { echo "GitHub CLI (gh) is required." >&2; exit 2; }
command -v sha256sum >/dev/null 2>&1 || { echo "sha256sum is required." >&2; exit 2; }

if [[ -z "$checksums" ]]; then
  checksums="$(dirname -- "${files[0]}")/SHA256SUMS"
fi
[[ -f "$checksums" ]] || { echo "Checksum manifest not found: $checksums" >&2; exit 1; }

# Verify the complete manifest first; missing or modified entries fail closed.
(
  cd -- "$(dirname -- "$checksums")"
  sha256sum --check --status "$(basename -- "$checksums")"
) || { echo "SHA-256 verification failed." >&2; exit 1; }

signer="$repo/.github/workflows/release-validation.yml"
manifest_dir="$(cd -- "$(dirname -- "$checksums")" && pwd -P)"
for artifact in "${files[@]}"; do
  [[ -f "$artifact" ]] || { echo "Artifact not found: $artifact" >&2; exit 1; }
  artifact_dir="$(cd -- "$(dirname -- "$artifact")" && pwd -P)"
  if [[ "$artifact_dir" != "$manifest_dir" ]]; then
    echo "Artifact must be stored beside the checksum manifest: $artifact" >&2
    exit 1
  fi
  artifact_name="$(basename -- "$artifact")"
  manifest_entry="$(cd -- "$manifest_dir" && sha256sum -- "$artifact_name")"
  if ! grep -Fqx -- "$manifest_entry" "$checksums"; then
    echo "Artifact is not listed in the checksum manifest: $artifact_name" >&2
    exit 1
  fi
  echo "Verifying provenance: $artifact"
  gh attestation verify "$artifact" --repo "$repo" --signer-workflow "$signer"
done

echo "All supplied artifacts passed checksum and provenance verification."

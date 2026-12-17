#!/usr/bin/env python3
"""Validate a Git archive before it becomes a release source artifact."""
import argparse
import re
import tarfile
from pathlib import PurePosixPath

FORBIDDEN_NAMES = {".npmrc", ".pypirc", "credentials", "credentials.json", "secrets.json", "service-account.json", "id_rsa", "id_ed25519"}
FORBIDDEN_SUFFIXES = (".sqlite", ".sqlite3", ".db", ".pem", ".key", ".p12", ".pfx")
PRIVATE_KEY_MARKER = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")


def validate_archive(path: str) -> None:
    with tarfile.open(path, "r:gz") as archive:
        for member in archive.getmembers():
            name = member.name
            candidate = PurePosixPath(name)
            if candidate.is_absolute() or not name or any(part in {".", ".."} for part in candidate.parts):
                raise ValueError(f"unsafe archive path: {name!r}")
            if not (member.isfile() or member.isdir()):
                raise ValueError(f"unsupported archive entry type: {name!r}")
            basename = candidate.name.lower()
            if basename.startswith(".env") or basename in FORBIDDEN_NAMES or basename.endswith(FORBIDDEN_SUFFIXES):
                raise ValueError(f"forbidden secret or local-state path: {name}")
            if member.isfile():
                stream = archive.extractfile(member)
                if stream is not None:
                    overlap = b""
                    while chunk := stream.read(65536):
                        sample = overlap + chunk
                        if PRIVATE_KEY_MARKER.search(sample):
                            raise ValueError(f"private-key material detected in source archive: {name}")
                        overlap = sample[-128:]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    args = parser.parse_args()
    try:
        validate_archive(args.archive)
    except (OSError, tarfile.TarError, ValueError) as exc:
        parser.exit(1, f"Release source archive validation failed: {exc}\n")
    print("Release source archive passed structural and sensitive-content checks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
